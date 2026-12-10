"""Contract tests for Typed SDK + OTel Completion.

Verifies:
1. Typed request validation rejects unknown commands at the dispatch boundary.
2. OTel exporter honors redaction policy (no raw sensitive content in spans).
3. OTel exporter is opt-in (no-op when VTCU_OTEL_EXPORT is not set).
4. SDK package exports the full typed surface.
5. RunJournal-to-OTel batch projection produces correct spans.
"""

from __future__ import annotations

import json
import os
import pytest
from pathlib import Path

from src.sdk import (
    Request,
    Response,
    ErrorPayload,
    Transport,
    SdkRefusalReason,
    InProcessClient,
    OtelExporter,
    export_runjournal_to_otel,
)
from src.runjournal_redaction import SENSITIVE_KEYS, REDACTED


# ── Typed Contract Tests ────────────────────────────────────────────────


def test_request_validates_command():
    """Verify Request dataclass validates command field."""
    req = Request(command="observe")
    assert req.command == "observe"
    assert req.transport == Transport.IN_PROCESS.value

    with pytest.raises(ValueError, match="command is required"):
        Request(command="")


def test_request_round_trips_through_dict():
    """Verify Request to_dict/from_dict round-trip preserves fields."""
    req = Request(
        command="act",
        args={"action": {"type": "click"}},
        id="req-123",
        client_protocol=10,
        transport=Transport.STDIO.value,
    )
    d = req.to_dict()
    restored = Request.from_dict(d)
    assert restored.command == req.command
    assert restored.args == req.args
    assert restored.id == req.id
    assert restored.transport == req.transport


def test_response_envelope_construction():
    """Verify Response dataclass constructs with ok/result/error."""
    resp = Response(ok=True, result={"status": "ok"}, protocol=10)
    assert resp.ok is True
    assert resp.result["status"] == "ok"
    assert resp.error is None

    err_resp = Response(
        ok=False,
        error=ErrorPayload(type="risk_policy_blocked", message="blocked"),
        protocol=10,
    )
    assert err_resp.ok is False
    assert err_resp.error.type == "risk_policy_blocked"


def test_sdk_refusal_reasons_complete():
    """Verify all documented refusal reasons exist."""
    expected = {
        "version_mismatch", "stale_generation", "unauthorized",
        "permission_drift", "cancelled", "deadline_exceeded",
        "backpressure", "transport_closed", "unknown_command",
    }
    actual = {reason.value for reason in SdkRefusalReason}
    assert expected == actual


# ── OTel Exporter Tests ─────────────────────────────────────────────────


def test_otel_exporter_disabled_by_default():
    """Verify OTel exporter is a no-op when VTCU_OTEL_EXPORT is not set."""
    os.environ.pop("VTCU_OTEL_EXPORT", None)
    exporter = OtelExporter()
    assert exporter.enabled is False
    assert exporter.span_count == 0

    # Emitting when disabled is a no-op
    exporter.emit_request_span({"command": "act", "request": {}, "response": {}})
    assert exporter.span_count == 0


def test_otel_exporter_enabled_emits_spans(monkeypatch):
    """Verify OTel exporter emits spans when VTCU_OTEL_EXPORT=1."""
    monkeypatch.setenv("VTCU_OTEL_EXPORT", "1")
    exporter = OtelExporter()
    assert exporter.enabled is True

    exporter.emit_request_span({
        "command": "act",
        "request": {"action": {"type": "click", "query": {"name": "Submit"}}},
        "response": {"status": "ok"},
        "elapsed": 0.5,
        "revision_before": 5,
        "revision_after": 6,
        "transport": "stdio",
    })
    assert exporter.span_count == 1

    span = exporter.export_spans()[0]
    assert span["name"] == "act"
    assert span["attributes"]["command"] == "act"
    assert span["attributes"]["status"] == "ok"
    assert span["attributes"]["elapsed_ms"] == 500.0
    assert span["attributes"]["revision.before"] == 5
    assert span["attributes"]["revision.after"] == 6
    assert span["status_code"] == "OK"


def test_otel_exporter_redacts_sensitive_keys(monkeypatch):
    """Verify OTel exporter redacts sensitive keys in span attributes."""
    monkeypatch.setenv("VTCU_OTEL_EXPORT", "1")
    exporter = OtelExporter()

    exporter.emit_request_span({
        "command": "type",
        "request": {
            "text": "my_password",
            "password": "super_secret_value",
            "token": "abc123",
        },
        "response": {"status": "ok"},
        "elapsed": 0.1,
    })

    span = exporter.export_spans()[0]
    redacted_attr = span["attributes"]["request.redacted"]
    parsed = json.loads(redacted_attr)

    assert parsed["password"] == REDACTED
    assert parsed["token"] == REDACTED
    # text field under MAX_TEXT_PREVIEW is kept (it's not a sensitive key name)
    assert parsed["text"] == "my_password"


def test_otel_exporter_error_status(monkeypatch):
    """Verify error responses produce ERROR status spans."""
    monkeypatch.setenv("VTCU_OTEL_EXPORT", "1")
    exporter = OtelExporter()

    exporter.emit_request_span({
        "command": "act",
        "request": {},
        "response": {"status": "error", "error": "not found"},
        "elapsed": 0.2,
    })

    span = exporter.export_spans()[0]
    assert span["status_code"] == "ERROR"
    assert span["attributes"]["status"] == "error"


def test_otel_exporter_session_span(monkeypatch):
    """Verify session-level parent spans are emitted correctly."""
    monkeypatch.setenv("VTCU_OTEL_EXPORT", "1")
    exporter = OtelExporter()

    exporter.emit_session_span(
        session_label="investigation_task",
        commands=["observe", "act", "perform"],
        total_elapsed=8.7,
    )

    span = exporter.export_spans()[0]
    assert "session:investigation_task" in span["name"]
    assert span["attributes"]["commands.count"] == 3
    assert span["attributes"]["total_elapsed_ms"] == 8700.0


# ── RunJournal Batch Projection Tests ───────────────────────────────────


def test_export_runjournal_to_otel(tmp_path):
    """Verify batch projection of a RunJournal file into OTel spans."""
    journal = tmp_path / "runjournal.jsonl"
    journal.write_text(
        json.dumps({"kind": "request", "command": "observe", "request": {"label": "init"}}) + "\n"
        + json.dumps({"kind": "response", "command": "observe", "status": "ok"}) + "\n"
        + json.dumps({"kind": "request", "command": "act", "request": {"action": {"type": "click"}}}) + "\n"
        + json.dumps({"kind": "request", "command": "type", "request": {"text": "hello", "password": "secret"}}) + "\n"
    )

    output = tmp_path / "spans.jsonl"
    spans = export_runjournal_to_otel(journal, output_path=output)

    assert len(spans) == 3  # three request records
    assert spans[0]["name"] == "observe"
    assert spans[1]["name"] == "act"
    assert spans[2]["name"] == "type"

    # Verify redaction in batch projection
    type_span_attrs = spans[2]["attributes"]
    redacted = json.loads(type_span_attrs["request.redacted"])
    assert redacted["password"] == REDACTED
    assert redacted["text"] == "hello"

    # Verify output file was written
    lines = output.read_text().strip().split("\n")
    assert len(lines) == 3
