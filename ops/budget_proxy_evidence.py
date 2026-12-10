"""Read and judge the evidence a budget proxy leaves behind.

``ops/dispatch_budget_proxy.py`` writes one receipt and one event log per
collection. This module is the independent reader: it reopens both, checks
that they agree with each other, and says whether a task stayed inside its
request, mutation and time budget. The proxy itself uses only
:func:`is_task_mutation`, to decide which calls spend the mutation budget.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Mapping

from src.sdk.navigation_contract import canonical_json_bytes

_TASK_MUTATION_TOOLS = frozenset(
    {
        "act",
        "type",
        "fill_form",
        "perform",
        "launch",
        "activate",
        "close_activation",
        "close_launch",
        "mission_run",
        "mission_resume",
        "recover",
        "scroll_into_view",
        "compositor_click",
        "compositor_invoke",
        "compositor_focus",
        "compositor_key",
    }
)
_READ_ONLY_ACT_TYPES = frozenset(
    {
        "assert_not_text",
        "assert_screenshot_changed",
        "assert_text",
        "assert_visual",
        "diagnostics",
        "discover",
        "list_windows",
        "screenshot",
        "visual_probe",
        "wait",
    }
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def is_task_mutation(tool: str, request: Mapping[str, Any]) -> bool:
    """Classify actual task mutation instead of treating every act as input."""

    if tool == "find":
        realization = request.get("realization")
        return isinstance(realization, Mapping) and realization.get("enabled") is True
    if tool not in _TASK_MUTATION_TOOLS:
        return False
    if tool != "act":
        return True
    action_type = _mapping(_mapping(request).get("action")).get("type")
    return (
        isinstance(action_type, str)
        and bool(action_type)
        and action_type not in _READ_ONLY_ACT_TYPES
    )
BUDGET_PROXY_SCHEMA = "vtcu.real_agent_budget_proxy/2"
BUDGET_PROXY_EVENT_SCHEMA = "vtcu.real_agent_budget_proxy_event/2"


def read_budget_proxy_evidence(work_root: str | Path) -> dict[str, Any]:
    """Retain native records and byte hashes without private filesystem paths."""
    root = Path(work_root)
    evidence: dict[str, Any] = {
        "present": False, "receipt": None, "events": None,
        "receipt_sha256": None, "log_sha256": None,
    }
    for filename, key, hash_key in (
        ("budget-proxy-receipt.json", "receipt", "receipt_sha256"),
        ("budget-proxy.jsonl", "events", "log_sha256"),
    ):
        try:
            payload = (root/filename).read_bytes()
        except OSError:
            continue
        evidence["present"] = True
        evidence[hash_key] = sha256_bytes(payload)
        try:
            if key == "receipt":
                value = json.loads(payload)
                if isinstance(value, dict):
                    evidence[key] = value
            elif not payload or payload.endswith(b"\n"):
                rows = [json.loads(line) for line in payload.splitlines()]
                if all(isinstance(row, dict) for row in rows):
                    evidence[key] = rows
        except (ValueError, UnicodeDecodeError):
            pass
    return evidence


def _typed_signed_int(value: Any) -> int | None:
    return value if type(value) is int else None


def _typed_bool(value: Any) -> bool | None:
    return value if type(value) is bool else None


def validate_budget_proxy_evidence(
    evidence: Mapping[str, Any], *, task: Mapping[str, Any], collection_id: str,
) -> list[str]:
    """Reopen portable proof, including failure records, without trusting verdicts."""
    errors: list[str] = []
    if not isinstance(evidence, Mapping) or evidence.get("present") is not True:
        return ["budget proxy receipt is missing"]
    receipt, events = evidence.get("receipt"), evidence.get("events")
    if not isinstance(receipt, Mapping) or not isinstance(events, list):
        return ["budget proxy receipt or journal is malformed"]
    if not all(isinstance(row, Mapping) for row in events):
        return ["budget proxy journal contains non-object rows"]
    try:
        log_digest = sha256_bytes(b"".join(canonical_json_bytes(row)+b"\n" for row in events))
        receipt_digest = sha256_bytes(canonical_json_bytes(receipt)+b"\n")
    except (ValueError, TypeError):
        return ["budget proxy evidence is not canonical JSON"]
    if receipt_digest != evidence.get("receipt_sha256"):
        errors.append("budget proxy receipt bytes disagree with embedded digest")
    if log_digest != evidence.get("log_sha256") or log_digest != receipt.get("log_sha256"):
        errors.append("budget proxy journal bytes disagree with embedded digest")
    if receipt.get("schema") != BUDGET_PROXY_SCHEMA:
        errors.append("budget proxy receipt schema changed")
    if not isinstance(collection_id, str) or not collection_id or receipt.get("collection_id") != collection_id:
        errors.append("budget proxy collection_id binding changed")
    counts = ("request_count", "mutation_count", "refusal_count", "max_requests", "max_mutations")
    if any(type(receipt.get(key)) is not int or receipt[key] < 0 for key in counts):
        return errors + ["budget proxy counters must be nonnegative integers"]
    if type(receipt.get("child_return_code")) is not int:
        errors.append("budget proxy child_return_code must be an integer")
    if type(receipt.get("forced")) is not bool or type(receipt.get("log_truncated")) is not bool:
        errors.append("budget proxy forced/truncated flags must be booleans")
    if type(receipt.get("task_stopped")) is not bool:
        errors.append("budget proxy task_stopped must be a boolean")
    if receipt.get("log_truncated") is True:
        errors.append("budget proxy journal was truncated")
    if "inflight_outcome" not in receipt or receipt["inflight_outcome"] not in (None, "unknown"):
        errors.append("budget proxy inflight outcome must be explicit null or unknown")
    reason = receipt.get("termination_reason")
    clean_reasons = {"stream_closed", "child_disconnected", "shutdown_requested"}
    if not isinstance(reason, str) or reason not in clean_reasons | {
        "deadline_exceeded", "proxy_terminated", "transport_disconnected", "protocol_error",
    }:
        errors.append("budget proxy termination reason is invalid")
    budget = _mapping(task.get("budget"))
    for key in ("max_requests", "max_mutations"):
        if type(budget.get(key)) is not int or budget[key] < 0 or receipt[key] != budget[key]:
            errors.append(f"budget proxy {key} disagrees with task")
    started, deadline = receipt.get("started_monotonic"), receipt.get("deadline_monotonic")
    duration = budget.get("deadline_seconds")
    if any(type(value) not in (int, float) or not math.isfinite(value) for value in (started, deadline, duration)):
        errors.append("budget proxy clocks and task deadline must be finite numbers")
    elif duration <= 0 or deadline <= started or not math.isclose(deadline-started, duration, rel_tol=0, abs_tol=1e-6):
        errors.append("budget proxy duration disagrees with task deadline")
    terminal = [index for index, row in enumerate(events) if row.get("kind") == "termination"]
    if terminal != [len(events)-1]:
        errors.append("budget proxy journal must have exactly one terminal event last")
    elif events[-1].get("reason") != reason or events[-1].get("forced") is not receipt.get("forced"):
        errors.append("budget proxy terminal event disagrees with receipt")
    requests = mutations = refusals = 0
    pending = None
    failed = False
    task_stopped = False
    last_request = None
    required_budget_stop = None
    for index, row in enumerate(events):
        if row.get("schema") != BUDGET_PROXY_EVENT_SCHEMA or row.get("collection_id") != collection_id:
            errors.append(f"budget proxy event {index} identity changed")
        kind = row.get("kind")
        if required_budget_stop is not None and (
            kind != "task_stop" or row.get("reason") != "budget_refusal"
            or row.get("request_sha256") != required_budget_stop
        ):
            errors.append("budget proxy budget refusal omitted its immediate task stop")
        if kind == "admission":
            if pending is not None:
                errors.append("budget proxy admission has no dispatch follow-up")
            mutation = row.get("mutation")
            if type(mutation) is not bool or row.get("child_dispatched") is not False:
                errors.append("budget proxy admission certainty or mutation type is invalid")
            if type(row.get("post_stop_read")) is not bool:
                errors.append("budget proxy read-only admission flag is invalid")
            if task_stopped and (mutation is not False or row.get("post_stop_read") is not True):
                errors.append("budget proxy admitted task input after terminal stop")
            requests += 1
            mutations += int(mutation is True)
            if (type(row.get("request_count")) is not int or row["request_count"] != requests
                    or type(row.get("mutation_count")) is not int or row["mutation_count"] != mutations):
                errors.append("budget proxy admission counters disagree with exact progression")
            digest = row.get("request_sha256")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                errors.append("budget proxy admission request hash is invalid")
            pending = row
        elif kind in {"dispatched", "admission_failed"}:
            if pending is None or row.get("request_sha256") != pending.get("request_sha256"):
                errors.append("budget proxy dispatch has no preceding matching admission")
            if kind == "dispatched":
                if row.get("child_dispatched") is not True:
                    errors.append("budget proxy dispatched certainty is invalid")
            else:
                failed = True
                certainty = row.get("child_dispatched")
                if "child_dispatched" not in row or (certainty is not False and certainty is not None):
                    errors.append("budget proxy failed admission certainty is invalid")
                if certainty is None and receipt.get("inflight_outcome") != "unknown":
                    errors.append("budget proxy partial write lost its unknown outcome")
            pending = None
            last_request = row.get("request_sha256")
        elif kind == "refusal":
            refusals += 1
            refusal = row.get("reason")
            last_request = row.get("request_sha256")
            if not isinstance(last_request, str) or not _SHA256_RE.fullmatch(last_request):
                errors.append("budget proxy refusal request hash is invalid")
            if not task_stopped and refusal in {"max_requests", "max_mutations", "deadline_exceeded"}:
                required_budget_stop = last_request
            if row.get("child_dispatched") is not False:
                errors.append("budget proxy refusal must precede child dispatch")
            if (refusal not in {"max_requests", "max_mutations", "deadline_exceeded", "task_stopped"}
                    or (refusal == "task_stopped" and not task_stopped)
                    or (refusal == "max_requests" and requests != receipt["max_requests"])
                    or (refusal == "max_mutations" and mutations != receipt["max_mutations"])):
                errors.append("budget proxy refusal disagrees with admission counters")
        elif kind == "task_stop":
            if task_stopped or row.get("request_sha256") != last_request or not last_request:
                errors.append("budget proxy task stop has no exact preceding request")
            if row.get("reason") not in {
                "budget_refusal", "terminal_result", "unknown_mutation",
                "conflicting_mutation_outcomes", "malformed_tool_result",
            }:
                errors.append("budget proxy task stop reason is invalid")
            task_stopped = True
            required_budget_stop = None
        elif kind not in {"termination", "malformed_request", "malformed_child_notification", "malformed_child_response"}:
            errors.append(f"budget proxy event {index} kind is invalid")
    if pending is not None:
        errors.append("budget proxy admission has no dispatch follow-up")
    if (requests, mutations, refusals) != tuple(receipt[key] for key in counts[:3]):
        errors.append("budget proxy journal totals disagree with receipt")
    if task_stopped is not receipt.get("task_stopped"):
        errors.append("budget proxy task stop disagrees with journal")
    if requests > receipt["max_requests"] or mutations > receipt["max_mutations"]:
        errors.append("budget proxy admitted counters exceeded registered limits")
    if failed and reason in clean_reasons and receipt.get("inflight_outcome") is None:
        errors.append("budget proxy cannot report clean termination after failed admission")
    return errors


def task_budget_exceeded(
    task: Mapping[str, Any],
    metrics: Mapping[str, Any],
    *,
    budget_proxy_evidence: Mapping[str, Any],
    collection_id: str,
) -> bool:
    """Share the collector's verdict semantics with any independent reopening.

    Both the collector and the validator go through this implementation so
    that a tampered or missing evidence cannot drift between two verdicts.
    Invalid or missing evidence immediately reports the budget as exceeded:
    an unverified dispatch boundary cannot support task success.
    """
    if not isinstance(collection_id, str) or not collection_id:
        return True
    evidence_errors = validate_budget_proxy_evidence(
        budget_proxy_evidence, task=task, collection_id=collection_id,
    )
    if evidence_errors:
        return True
    budget = _mapping(task.get("budget"))
    receipt = _mapping(budget_proxy_evidence.get("receipt"))
    proxy_termination = str(receipt.get("termination_reason") or "")
    child_return_code = _typed_signed_int(receipt.get("child_return_code"))
    forced = _typed_bool(receipt.get("forced"))
    truncated = _typed_bool(receipt.get("log_truncated"))
    inflight = receipt.get("inflight_outcome")
    # Only missing fields can trip the falsy-default branch because
    # validate_budget_proxy_evidence has already rejected malformed receipts.
    max_turns = budget.get("max_turns")
    max_recoveries = budget.get("max_recoveries")
    max_full_observations = budget.get("max_full_observations")
    max_context_bytes = budget.get("max_context_bytes")
    deadline_seconds = budget.get("deadline_seconds")
    return (
        int(metrics.get("request_count") or 0) > int(budget.get("max_requests") or 0)
        or (max_turns is not None and int(metrics.get("turn_count") or 0) > int(max_turns))
        or (deadline_seconds is not None and float(metrics.get("wall_seconds") or 0.0) > float(deadline_seconds))
        or int(metrics.get("task_mutation_count") or 0) > int(budget.get("max_mutations") or 0)
        or (max_recoveries is not None and int(metrics.get("recovery_attempt_count") or 0) > int(max_recoveries))
        or (max_full_observations is not None and int(metrics.get("full_observation_count") or 0) > int(max_full_observations))
        or (max_context_bytes is not None and int(metrics.get("agent_visible_context_bytes") or 0) > int(max_context_bytes))
        or int(receipt.get("request_count") or 0) > int(budget.get("max_requests") or 0)
        or int(receipt.get("mutation_count") or 0) > int(budget.get("max_mutations") or 0)
        or int(receipt.get("max_requests") or 0) != int(budget.get("max_requests") or 0)
        or int(receipt.get("max_mutations") or 0) != int(budget.get("max_mutations", 0) or 0)
        or proxy_termination not in {"stream_closed", "child_disconnected", "shutdown_requested"}
        or forced is True
        or (child_return_code is not None and child_return_code != 0)
        or truncated is True
        or inflight is not None
    )
