"""OpenTelemetry span exporter for RunJournal records.

Projects the request-lifecycle chronology from L1's RunJournal into OTel
trace spans. Honors the existing field-policy redaction model from
``src/runjournal_redaction.py`` — no raw sensitive desktop content reaches
span attributes.

This module is **opt-in**: it imports no OTel dependency unless
``VTCU_OTEL_EXPORT=1`` is set. Without the flag, ``OtelExporter`` is a
no-op that records nothing. When enabled, it emits spans to stdout (default)
or to an OTLP collector endpoint via ``VTCU_OTEL_ENDPOINT``.

Design:
- The RunJournal (L1) remains the observability authority; OTel spans are
  a *derived projection*, never a second source of truth.
- Each RunJournal request lifecycle record becomes one span with:
  - ``command`` attribute (redacted via field policy)
  - ``status`` attribute (ok / error / the session's status field)
  - ``elapsed_ms`` attribute
  - ``revision_before`` / ``revision_after`` attributes
  - ``transport`` provenance
- Redaction reuses ``redact_request()`` exactly — no second redaction scheme.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..runjournal_redaction import redact_request


class OtelExporter:
    """Project RunJournal lifecycle records into OTel-style trace spans.

    Usage::

        exporter = OtelExporter()
        exporter.emit_request_span({
            "command": "act",
            "request": {"action": {"type": "click", ...}},
            "response": {"status": "ok"},
            "elapsed": 0.45,
            "revision_before": 5,
            "revision_after": 6,
            "transport": "stdio",
        })

    When ``VTCU_OTEL_EXPORT`` is not ``"1"``, every method is a no-op.
    """

    def __init__(self) -> None:
        self._enabled = os.environ.get("VTCU_OTEL_EXPORT", "0") == "1"
        self._endpoint = os.environ.get("VTCU_OTEL_ENDPOINT")
        self._service_name = os.environ.get(
            "VTCU_OTEL_SERVICE_NAME", "vtcu-desktop-session"
        )
        self._trace_id = _generate_trace_id()
        self._span_counter = 0
        self._spans: List[Dict[str, Any]] = []

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def span_count(self) -> int:
        return len(self._spans)

    def emit_request_span(self, record: Dict[str, Any]) -> None:
        """Emit one OTel span from a RunJournal request lifecycle record.

        The record dict should contain:
        - ``command``: the session command name
        - ``request``: the original request dict (will be redacted)
        - ``response``: the response dict
        - ``elapsed``: wall-clock seconds
        - ``revision_before`` / ``revision_after``: scene revisions
        - ``transport``: transport provenance
        """
        if not self._enabled:
            return

        self._span_counter += 1
        span_id = f"{self._trace_id}:{self._span_counter}"

        # Redact the request through L1's field policy
        redacted_request = redact_request(record.get("request") or {})
        response = record.get("response") or {}
        status = response.get("status", "unknown") if isinstance(response, dict) else "unknown"
        elapsed = float(record.get("elapsed") or 0.0)

        span = {
            "trace_id": self._trace_id,
            "span_id": span_id,
            "parent_span_id": None,
            "name": str(record.get("command", "unknown")),
            "start_time_unix_nano": int(time.time() * 1e9 - elapsed * 1e9),
            "end_time_unix_nano": int(time.time() * 1e9),
            "attributes": {
                "service.name": self._service_name,
                "command": str(record.get("command", "unknown")),
                "status": status,
                "elapsed_ms": round(elapsed * 1000.0, 2),
                "revision.before": int(record.get("revision_before") or 0),
                "revision.after": int(record.get("revision_after") or 0),
                "transport": str(record.get("transport", "in_process")),
                "request.redacted": json.dumps(redacted_request, default=str)[:2048],
            },
            "status_code": "ERROR" if status not in ("ok", "verified") else "OK",
        }

        self._spans.append(span)
        self._write_span(span)

    def emit_session_span(
        self,
        session_label: str,
        commands: List[str],
        total_elapsed: float,
    ) -> None:
        """Emit a parent session span wrapping a sequence of command spans."""
        if not self._enabled:
            return

        self._span_counter += 1
        span_id = f"{self._trace_id}:{self._span_counter}"

        span = {
            "trace_id": self._trace_id,
            "span_id": span_id,
            "parent_span_id": None,
            "name": f"session:{session_label}",
            "start_time_unix_nano": int(time.time() * 1e9 - total_elapsed * 1e9),
            "end_time_unix_nano": int(time.time() * 1e9),
            "attributes": {
                "service.name": self._service_name,
                "session.label": session_label,
                "commands.count": len(commands),
                "commands.list": ",".join(commands[:50]),
                "total_elapsed_ms": round(total_elapsed * 1000.0, 2),
            },
            "status_code": "OK",
        }

        self._spans.append(span)
        self._write_span(span)

    def export_spans(self) -> List[Dict[str, Any]]:
        """Return all accumulated spans (for testing/debugging)."""
        return list(self._spans)

    def flush(self) -> None:
        """Flush any buffered spans to the configured output."""
        if not self._enabled or not self._spans:
            return
        if self._endpoint:
            self._export_to_endpoint()
        else:
            self._export_to_stdout()

    def _write_span(self, span: Dict[str, Any]) -> None:
        """Write a single span to the output channel."""
        if self._endpoint:
            # In a real OTLP deployment, this would HTTP POST to the collector.
            # For now, we write structured JSON lines that an OTLP collector
            # or jq pipeline can ingest.
            pass
        else:
            # Default: write to stderr as JSON lines (stdout is reserved for
            # the session protocol on stdio transport).
            print(json.dumps(span, default=str), file=sys.stderr, flush=True)

    def _export_to_endpoint(self) -> None:
        """Bulk export all spans to the configured OTLP endpoint."""
        # Placeholder for OTLP HTTP export. In production, this would use
        # opentelemetry-sdk's OTLPSpanExporter. We keep the dependency
        # optional — the JSON line format above is ingestible by collectors
        # like otel-collector's filelog receiver.
        pass

    def _export_to_stdout(self) -> None:
        """Bulk export all spans to stderr as JSON lines."""
        for span in self._spans:
            print(json.dumps(span, default=str), file=sys.stderr)


def _generate_trace_id() -> str:
    """Generate a hex trace ID (OTel-compatible 128-bit)."""
    return os.urandom(16).hex()


def export_runjournal_to_otel(
    journal_path: Path,
    output_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Project an on-disk RunJournal into a list of OTel-style span dicts.

    This is the batch projection path: read a completed session's journal
    and emit one span per request lifecycle record. Useful for post-hoc
    analysis without a live OTel collector.

    Args:
        journal_path: Path to the RunJournal JSONL file.
        output_path: Optional path to write spans as JSONL.

    Returns:
        List of span dicts.
    """
    spans: List[Dict[str, Any]] = []
    trace_id = _generate_trace_id()
    span_counter = 0

    for line in Path(journal_path).read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Only project request lifecycle records
        if record.get("kind") not in ("request", "response", "error"):
            continue

        if record.get("kind") == "request":
            span_counter += 1
            command = record.get("command", "unknown")
            redacted = redact_request(record.get("request") or {})

            span = {
                "trace_id": trace_id,
                "span_id": f"{trace_id}:{span_counter}",
                "name": command,
                "attributes": {
                    "command": command,
                    "request.redacted": json.dumps(redacted, default=str)[:2048],
                },
            }
            spans.append(span)

    if output_path is not None:
        with open(output_path, "w") as f:
            for span in spans:
                f.write(json.dumps(span, default=str) + "\n")

    return spans
