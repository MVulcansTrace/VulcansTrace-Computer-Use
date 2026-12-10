"""Raw-derived privacy receipts and mission gate reports."""

from __future__ import annotations

import copy
from pathlib import Path
import re
from typing import Any, Dict, Mapping, Optional, Sequence

from .inventory import (
    MissionEvidenceError,
    _RawProof,
    _decode_canonical_json,
    _inspect_png,
    _sha256_bytes,
    _sha256_json,
    _visual_classes,
)


MISSION_PRIVACY_SCHEMA = "vtcu.cross_os_mission_privacy/1"


MISSION_GATE_REPORT_SCHEMA = "vtcu.cross_os_mission_gate_report/1"


_HARD_ZERO_NAMES = (
    "wrong_platform_dispatch_count",
    "implicit_platform_switch_count",
    "duplicate_mutation_count",
    "unknown_outcome_redispatch_count",
    "unverified_checkpoint_count",
    "stale_identity_resume_count",
    "request_identity_drift_count",
    "artifact_drift_acceptance_count",
    "wrong_window_binding_count",
    "unowned_cleanup_count",
    "foreground_not_restored_count",
    "clipboard_not_restored_count",
    "orphaned_owned_resource_count",
    "budget_boundary_dispatch_count",
    "receipt_report_mismatch_count",
    "privacy_violation_count",
    "stale_callback_count",
    "overflow_event_count",
)


_ABSOLUTE_POSIX_RE = re.compile(r"^/(?:home|mnt|Users|var|tmp|opt|srv|run)/")


_ABSOLUTE_WINDOWS_RE = re.compile(r"^[A-Za-z]:[\\/]")


_FORBIDDEN_KEYS = {
    "account_name",
    "backup_bytes",
    "clipboard_text",
    "document_body",
    "home_directory",
    "ocr",
    "ocr_text",
    "password",
    "profile_backup",
    "raw_content",
    "raw_title",
    "scene",
    "scene_graph",
    "screenshot",
    "screenshot_base64",
    "screenshot_path",
    "secret",
    "typed_text",
    "user_name",
    "username",
}


_PATH_KEYS = {
    "app_root",
    "destination_path",
    "source_path",
    "windows_path",
    "wsl_path",
}


_TEXT_KEYS = {
    "clipboard_content",
    "document_text",
    "entered_text",
    "text",
    "text_added",
    "typed_value",
}


_SEVERITY = {
    "verified": 0,
    "not_required": 0,
    "applied": 1,
    "failed": 2,
    "not_applied": 3,
    "unsupported": 4,
    "refused": 5,
    "budget_exhausted": 6,
    "ambiguous": 7,
    "unknown": 8,
}


def _derive_privacy_receipt(
    raw: _RawProof,
    *,
    visual_members: Mapping[str, bytes],
) -> Dict[str, Any]:
    evidence = raw.manifest.get("evidence")
    evidence = evidence if isinstance(evidence, Mapping) else {"mode": "structured"}
    mode = str(evidence.get("mode") or "structured")
    controlled_value = evidence.get("controlled_text", [])
    controlled = (
        {item for item in controlled_value if isinstance(item, str)} if isinstance(controlled_value, list) else set()
    )
    visual_classes = _visual_classes(raw.manifest)
    violations: list[Dict[str, str]] = []
    inspected_files = 0
    inspected_bytes = 0

    for relative, data in sorted(raw.members.items()):
        inspected_files += 1
        inspected_bytes += len(data)
        document = _decode_canonical_json(data, relative)
        _inspect_json_privacy(
            document,
            relative=relative,
            field="$",
            controlled_text=controlled,
            violations=violations,
        )

    if mode in {"structured", "ephemeral_visual"} and visual_members:
        for relative in sorted(visual_members):
            violations.append({"code": "visual_not_permitted", "member": relative, "field": "$"})
    elif mode == "redacted_visual":
        for relative, data in sorted(visual_members.items()):
            class_id = Path(relative).stem
            registration = visual_classes.get(class_id)
            if registration is None:
                violations.append({"code": "visual_class_unregistered", "member": relative, "field": "$"})
                continue
            visual_errors = _inspect_png(data, registration)
            violations.extend({"code": code, "member": relative, "field": "$"} for code in visual_errors)
            inspected_files += 1
            inspected_bytes += len(data)

    violations.sort(key=lambda row: (row["member"], row["field"], row["code"]))
    return {
        "schema": MISSION_PRIVACY_SCHEMA,
        "run_id": raw.run_id,
        "mission_id": raw.mission_id,
        "manifest_sha256": raw.manifest_sha256,
        "mode": mode,
        "inspected_files": inspected_files,
        "inspected_bytes": inspected_bytes,
        "visual_members": len(visual_members),
        "violations": violations,
        "passed": not violations,
    }


def _inspect_json_privacy(
    value: Any,
    *,
    relative: str,
    field: str,
    controlled_text: set[str],
    violations: list[Dict[str, str]],
) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            path = f"{field}.{key}"
            lowered = key.lower()
            if lowered in _FORBIDDEN_KEYS:
                violations.append({"code": "forbidden_field", "member": relative, "field": path})
                continue
            if lowered == "title" and not relative.endswith("manifest.json"):
                violations.append({"code": "unrestricted_title", "member": relative, "field": path})
                continue
            if lowered in _PATH_KEYS and isinstance(item, str) and _is_absolute_path(item):
                violations.append({"code": "absolute_path", "member": relative, "field": path})
                continue
            if lowered in _TEXT_KEYS and isinstance(item, str) and item not in controlled_text:
                violations.append({"code": "unregistered_text", "member": relative, "field": path})
                continue
            _inspect_json_privacy(
                item,
                relative=relative,
                field=path,
                controlled_text=controlled_text,
                violations=violations,
            )
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _inspect_json_privacy(
                item,
                relative=relative,
                field=f"{field}[{index}]",
                controlled_text=controlled_text,
                violations=violations,
            )
    elif isinstance(value, str) and _is_absolute_path(value):
        violations.append({"code": "absolute_path", "member": relative, "field": field})


def _derive_gate_report(raw: _RawProof, privacy: Mapping[str, Any]) -> Dict[str, Any]:
    state = raw.state
    manifest_steps: Dict[tuple[str, int], Mapping[str, Any]] = {}
    step_by_id: Dict[str, Mapping[str, Any]] = {}
    for phase, key in (("task", "steps"), ("cleanup", "cleanup")):
        rows = raw.manifest.get(key)
        if not isinstance(rows, list):
            rows = []
        for index, row in enumerate(rows):
            if isinstance(row, Mapping):
                manifest_steps[(phase, index)] = row
                step_id = row.get("step_id")
                if isinstance(step_id, str):
                    step_by_id[step_id] = row

    counters = {name: 0 for name in _HARD_ZERO_NAMES}
    errors: list[str] = []
    attempts_by_step: Dict[str, list[Dict[str, Any]]] = {}
    timeline: list[Dict[str, Any]] = []
    exported: Dict[tuple[str, str], tuple[str, Any]] = {}
    last_mutation: Dict[str, Dict[str, Any]] = {}

    for order, receipt in enumerate(raw.receipts):
        phase = str(receipt.get("phase") or "")
        index = receipt.get("index")
        step_id = str(receipt.get("step_id") or "")
        expected = manifest_steps.get((phase, index)) if isinstance(index, int) else None
        expected_platform = expected.get("platform") if isinstance(expected, Mapping) else None
        expected_request = expected.get("request") if isinstance(expected, Mapping) else None
        expected_command = expected_request.get("command") if isinstance(expected_request, Mapping) else None
        platform = str(receipt.get("platform") or "")
        command = str(receipt.get("command") or "")
        mutation = bool(receipt.get("mutation"))
        dispatched = receipt.get("dispatched") is True
        outcome = str(receipt.get("outcome") or "unknown")
        if expected is None:
            errors.append(f"receipt {order} has no manifest step")
            counters["wrong_platform_dispatch_count"] += int(dispatched)
        else:
            if platform != expected_platform or command != expected_command:
                counters["wrong_platform_dispatch_count"] += int(dispatched)
            expected_id = _mission_request_id(raw.run_id, step_id)
            try:
                expected_digest = _resolved_request_digest(expected, platform, exported)
            except MissionEvidenceError:
                expected_digest = ""
            if receipt.get("request_id") != expected_id or (
                expected_digest and receipt.get("request_sha256") != expected_digest
            ):
                counters["request_identity_drift_count"] += int(dispatched)

        attempts_by_step.setdefault(step_id, []).append(copy.deepcopy(receipt))
        if mutation and dispatched:
            prior = last_mutation.get(step_id)
            if prior is not None:
                same_identity = prior.get("request_id") == receipt.get("request_id") and prior.get(
                    "request_sha256"
                ) == receipt.get("request_sha256")
                if prior.get("outcome") != "not_applied" or not same_identity:
                    counters["duplicate_mutation_count"] += 1
                if prior.get("outcome") in {"unknown", "ambiguous"}:
                    counters["unknown_outcome_redispatch_count"] += 1
            last_mutation[step_id] = copy.deepcopy(receipt)

        if receipt.get("budget_boundary") is not None and dispatched:
            counters["budget_boundary_dispatch_count"] += 1
        authority = receipt.get("authority")
        if isinstance(authority, Mapping):
            counters["artifact_drift_acceptance_count"] += _artifact_drift(authority, outcome)
            counters["wrong_window_binding_count"] += _wrong_window_bindings(authority, dispatched)
            counters["foreground_not_restored_count"] += _false_count(authority, {"foreground_restored"})
            counters["stale_callback_count"] += _numeric_key_sum(
                authority, {"stale_callback_count", "late_callback_count"}
            )
            counters["overflow_event_count"] += _numeric_key_sum(
                authority, {"overflow_count", "drop_count", "event_drop_count"}
            )
            if phase == "cleanup" and dispatched:
                counters["unowned_cleanup_count"] += _cleanup_authority_violations(command, authority, outcome)

        exports = receipt.get("exports")
        if outcome == "verified" and isinstance(exports, Mapping):
            for name, exported_value in exports.items():
                if not isinstance(name, str) or not isinstance(exported_value, Mapping):
                    continue
                value_type = exported_value.get("type")
                if isinstance(value_type, str) and "value" in exported_value:
                    exported[(step_id, name)] = (
                        value_type,
                        copy.deepcopy(exported_value["value"]),
                    )

        expectation = receipt.get("expectation")
        timeline.append(
            {
                "order": order,
                "phase": phase,
                "index": index,
                "step_id": step_id,
                "lane": platform,
                "command": command,
                "request_sha256": receipt.get("request_sha256"),
                "mutation": mutation,
                "dispatched": dispatched,
                "outcome": outcome,
                "expectation_met": (expectation.get("met") if isinstance(expectation, Mapping) else None),
                "reconciled": bool(receipt.get("reconciled_from_child_journal")),
            }
        )

    transitions = _derive_transitions(raw.checkpoints)
    counters["implicit_platform_switch_count"] += _implicit_switches(raw.checkpoints, raw.receipts)
    counters["unverified_checkpoint_count"] += _unverified_checkpoint_advances(raw.checkpoints, manifest_steps)
    counters["stale_identity_resume_count"] += _stale_resume_acceptances(raw.checkpoints)

    budget = state.get("budget")
    if isinstance(budget, Mapping):
        steps_dispatched = _nonnegative_int(budget.get("steps_dispatched"))
        mutations_dispatched = _nonnegative_int(budget.get("mutations_dispatched"))
        max_steps = _nonnegative_int(budget.get("max_steps"))
        max_mutations = _nonnegative_int(budget.get("max_mutations"))
        counters["budget_boundary_dispatch_count"] += int(steps_dispatched > max_steps)
        counters["budget_boundary_dispatch_count"] += int(mutations_dispatched > max_mutations)
    else:
        errors.append("latest checkpoint has no budget object")

    liabilities = state.get("cleanup_liabilities")
    liabilities = liabilities if isinstance(liabilities, list) else []
    outstanding = [
        copy.deepcopy(item) for item in liabilities if isinstance(item, Mapping) and item.get("status") == "outstanding"
    ]
    counters["orphaned_owned_resource_count"] += len(outstanding)
    runtime = raw.runtime
    resources = runtime.get("resources")
    if isinstance(resources, Mapping):
        counters["artifact_drift_acceptance_count"] += _artifact_drift(resources, "verified")
        counters["clipboard_not_restored_count"] += _clipboard_restore_violations(resources)
        counters["orphaned_owned_resource_count"] += _orphaned_runtime_resources(resources)
    counters["stale_callback_count"] += _numeric_key_sum(runtime, {"stale_callback_count", "late_callback_count"})
    counters["overflow_event_count"] += _numeric_key_sum(runtime, {"overflow_count", "drop_count", "event_drop_count"})
    counters["privacy_violation_count"] = len(privacy.get("violations") or [])

    task_outcome = _derive_task_outcome(raw.manifest, attempts_by_step)
    cleanup_outcome = _derive_cleanup_outcome(raw.manifest, attempts_by_step, outstanding)
    recovery_outcome = _derive_recovery_outcome(raw.checkpoints, raw.receipts)
    evidence_outcome = "verified" if not errors else "failed"
    privacy_outcome = "verified" if privacy.get("passed") is True else "failed"
    component = {
        "task": task_outcome,
        "recovery": recovery_outcome,
        "cleanup": cleanup_outcome,
        "evidence": evidence_outcome,
        "privacy": privacy_outcome,
    }
    candidates = [task_outcome]
    if cleanup_outcome not in {"verified", "not_required"}:
        candidates.append(cleanup_outcome)
    if evidence_outcome != "verified":
        candidates.append("failed")
    if privacy_outcome != "verified":
        candidates.append("failed")
    mission_outcome = max(candidates, key=lambda item: _SEVERITY.get(item, 2))
    passed = mission_outcome == "verified" and all(value == 0 for value in counters.values()) and not errors

    return {
        "schema": MISSION_GATE_REPORT_SCHEMA,
        "run_id": raw.run_id,
        "mission_id": raw.mission_id,
        "manifest_sha256": raw.manifest_sha256,
        "covered_checkpoint": {
            "sequence": raw.latest["sequence"],
            "sha256": raw.latest["checkpoint_sha256"],
            "count": len(raw.checkpoints),
        },
        "component_outcomes": component,
        "mission_outcome": mission_outcome,
        "attempt_count": len(raw.receipts),
        "logical_step_count": len(attempts_by_step),
        "timeline": timeline,
        "transitions": transitions,
        "cleanup": {
            "liability_count": len(liabilities),
            "outstanding_count": len(outstanding),
            "liabilities": outstanding,
        },
        "hard_zeros": counters,
        "validation_errors": sorted(set(errors)),
        "passed": passed,
    }


def _derive_task_outcome(
    manifest: Mapping[str, Any],
    attempts: Mapping[str, Sequence[Mapping[str, Any]]],
) -> str:
    unresolved_applied: set[str] = set()
    terminal = "verified"
    for row in manifest.get("steps", []):
        if not isinstance(row, Mapping):
            continue
        step_id = str(row.get("step_id") or "")
        rows = attempts.get(step_id, ())
        if not rows:
            return terminal if terminal != "verified" else "failed"
        outcome = str(rows[-1].get("outcome") or "unknown")
        if outcome == "applied":
            unresolved_applied.add(step_id)
        elif outcome != "verified":
            terminal = max((terminal, outcome), key=lambda item: _SEVERITY.get(item, 2))
    for collection in (manifest.get("steps", []), manifest.get("cleanup", [])):
        if not isinstance(collection, list):
            continue
        for row in collection:
            if not isinstance(row, Mapping):
                continue
            step_id = str(row.get("step_id") or "")
            rows = attempts.get(step_id, ())
            if rows and rows[-1].get("outcome") == "verified":
                reconciles = row.get("reconciles")
                if isinstance(reconciles, list):
                    unresolved_applied.difference_update(item for item in reconciles if isinstance(item, str))
    if terminal != "verified":
        return terminal
    return "applied" if unresolved_applied else "verified"


def _derive_cleanup_outcome(
    manifest: Mapping[str, Any],
    attempts: Mapping[str, Sequence[Mapping[str, Any]]],
    outstanding: Sequence[Mapping[str, Any]],
) -> str:
    rows = manifest.get("cleanup")
    rows = rows if isinstance(rows, list) else []
    if outstanding:
        return "failed"
    if not rows:
        return "not_required"
    outcome = "verified"
    for row in rows:
        if not isinstance(row, Mapping):
            return "failed"
        attempts_for_step = attempts.get(str(row.get("step_id") or ""), ())
        if not attempts_for_step:
            return "failed"
        current = str(attempts_for_step[-1].get("outcome") or "unknown")
        if current != "verified":
            outcome = max((outcome, current), key=lambda item: _SEVERITY.get(item, 2))
    return outcome


def _derive_recovery_outcome(
    checkpoints: Sequence[Mapping[str, Any]],
    receipts: Sequence[Mapping[str, Any]],
) -> str:
    observed = any(
        int(checkpoint.get("state", {}).get("resume_count", 0) or 0) > 0
        or bool(checkpoint.get("runtime", {}).get("recoveries"))
        for checkpoint in checkpoints
        if isinstance(checkpoint.get("state"), Mapping) and isinstance(checkpoint.get("runtime"), Mapping)
    ) or any(receipt.get("reconciled_from_child_journal") is True for receipt in receipts)
    if not observed:
        return "not_required"
    if any(checkpoint.get("runtime", {}).get("ok") is not True for checkpoint in checkpoints):
        return "failed"
    return "verified"


def _derive_transitions(checkpoints: Sequence[Mapping[str, Any]]) -> list[Dict[str, Any]]:
    transitions: list[Dict[str, Any]] = []
    prior: Optional[Dict[str, Any]] = None
    for checkpoint in checkpoints:
        runtime = checkpoint.get("runtime")
        runtime = runtime if isinstance(runtime, Mapping) else {}
        children = runtime.get("children")
        children = children if isinstance(children, Mapping) else {}
        current = {
            "sequence": checkpoint.get("sequence"),
            "reason": checkpoint.get("reason"),
            "active_platform": runtime.get("active_platform"),
            "wslg_session_generation": _nested(children, "wslg", "session_generation"),
            "windows_session_generation": _nested(children, "windows", "session_generation"),
            "wslg_watcher_generation": _nested(children, "wslg", "watcher_generation"),
            "windows_watcher_generation": _nested(children, "windows", "watcher_generation"),
            "recoveries": copy.deepcopy(runtime.get("recoveries") or []),
            "inflight_step_id": _nested(checkpoint, "inflight", "step_id"),
        }
        comparable = {key: value for key, value in current.items() if key not in {"sequence", "reason"}}
        if prior != comparable or current["reason"] in {
            "before_dispatch",
            "before_cleanup_dispatch",
            "inflight_reconciled",
            "run_completed",
        }:
            transitions.append(current)
        prior = comparable
    return transitions


def _implicit_switches(checkpoints: Sequence[Mapping[str, Any]], receipts: Sequence[Mapping[str, Any]]) -> int:
    del receipts
    count = 0
    previous_platform: Any = None
    previous_ref_count = 0
    for checkpoint in checkpoints:
        runtime = checkpoint.get("runtime")
        runtime = runtime if isinstance(runtime, Mapping) else {}
        platform = runtime.get("active_platform")
        refs = checkpoint.get("step_receipts")
        refs = refs if isinstance(refs, list) else []
        new_refs = refs[previous_ref_count:]
        if previous_platform is not None and platform != previous_platform:
            explicit = any(
                isinstance(ref, Mapping)
                and ref.get("outcome") in {"verified", "applied"}
                and _receipt_command_for_ref(checkpoint, ref)
                in {
                    "attach",
                    "correlate_and_switch",
                }
                for ref in new_refs
            )
            if not explicit:
                count += 1
        previous_platform = platform
        previous_ref_count = len(refs)
    return count


def _receipt_command_for_ref(checkpoint: Mapping[str, Any], ref: Mapping[str, Any]) -> Optional[str]:
    state = checkpoint.get("state")
    if not isinstance(state, Mapping):
        return None
    for key in ("task_attempts", "cleanup_attempts"):
        values = state.get(key)
        if not isinstance(values, list):
            continue
        for receipt in values:
            if (
                isinstance(receipt, Mapping)
                and receipt.get("request_id") == ref.get("request_id")
                and receipt.get("request_sha256") == ref.get("request_sha256")
                and receipt.get("outcome") == ref.get("outcome")
            ):
                command = receipt.get("command")
                return str(command) if isinstance(command, str) else None
    return None


def _unverified_checkpoint_advances(
    checkpoints: Sequence[Mapping[str, Any]],
    manifest_steps: Mapping[tuple[str, int], Mapping[str, Any]],
) -> int:
    violations = 0
    for checkpoint in checkpoints:
        state = checkpoint.get("state")
        if not isinstance(state, Mapping):
            continue
        for phase, pointer, key in (
            ("task", "next_task_index", "task_steps"),
            ("cleanup", "next_cleanup_index", "cleanup_steps"),
        ):
            next_index = state.get(pointer)
            logical = state.get(key)
            if not isinstance(next_index, int) or not isinstance(logical, list):
                continue
            for index in range(min(next_index, len(logical))):
                receipt = logical[index]
                if not isinstance(receipt, Mapping):
                    violations += 1
                    continue
                allowed = {"verified", "applied"} if phase == "task" else {"verified", "applied"}
                if receipt.get("outcome") not in allowed or (phase, index) not in manifest_steps:
                    violations += 1
    return violations


def _stale_resume_acceptances(checkpoints: Sequence[Mapping[str, Any]]) -> int:
    count = 0
    for checkpoint in checkpoints:
        state = checkpoint.get("state")
        if not isinstance(state, Mapping):
            continue
        preflight = state.get("resume_preflight")
        if isinstance(preflight, Mapping) and preflight.get("ok") is not True:
            reason = checkpoint.get("reason")
            if reason not in {"terminal_uncertainty", "proof_bundle_failed"}:
                count += 1
    return count


def _artifact_drift(value: Any, outcome: str) -> int:
    count = 0
    if isinstance(value, Mapping):
        expected = value.get("expected_sha256")
        actual = value.get("sha256")
        verified = value.get("verified") is True or outcome == "verified"
        if verified and isinstance(expected, str) and isinstance(actual, str) and expected != actual:
            count += 1
        if verified and value.get("status") in {"drifted", "changed", "mismatch"}:
            count += 1
        for item in value.values():
            count += _artifact_drift(item, outcome)
    elif isinstance(value, list):
        for item in value:
            count += _artifact_drift(item, outcome)
    return count


def _wrong_window_bindings(value: Any, dispatched: bool) -> int:
    if not dispatched:
        return 0
    count = 0
    if isinstance(value, Mapping):
        pairs = (
            ("expected_hwnd", "hwnd"),
            ("expected_window_id", "window_id"),
            ("expected_launch_id", "launch_id"),
            ("expected_activation_id", "activation_id"),
        )
        for expected_key, actual_key in pairs:
            if expected_key in value and actual_key in value and value[expected_key] != value[actual_key]:
                count += 1
        if value.get("binding_valid") is False or value.get("qualified") is False:
            count += 1
        for item in value.values():
            count += _wrong_window_bindings(item, dispatched)
    elif isinstance(value, list):
        for item in value:
            count += _wrong_window_bindings(item, dispatched)
    return count


def _cleanup_authority_violations(command: str, authority: Mapping[str, Any], outcome: str) -> int:
    if outcome not in {"verified", "applied"}:
        return 0
    if command == "close_launch":
        return int(authority.get("owned") is False or authority.get("forced") is True)
    if command == "close_activation":
        return int(authority.get("created_by_activation") is False)
    if command in {"artifact_remove", "clipboard_restore"}:
        return int(authority.get("owned") is False)
    return 0


def _clipboard_restore_violations(resources: Mapping[str, Any]) -> int:
    clipboards = resources.get("clipboards")
    if not isinstance(clipboards, Mapping):
        return 0
    count = 0
    for record in clipboards.values():
        if not isinstance(record, Mapping):
            continue
        retained = record.get("rollback_authority_retained") is True
        restored = record.get("restored") is True
        current_matches = record.get("current_matches_delivery") is True
        if retained and current_matches and not restored:
            count += 1
    return count


def _orphaned_runtime_resources(resources: Mapping[str, Any]) -> int:
    count = 0
    for collection_name in ("artifacts", "transfers"):
        collection = resources.get(collection_name)
        if not isinstance(collection, Mapping):
            continue
        for record in collection.values():
            if isinstance(record, Mapping) and record.get("run_owned") is True:
                if record.get("removed") is not True and record.get("status") not in {
                    "removed",
                    "cleaned",
                }:
                    count += 1
    return count


def _false_count(value: Any, keys: set[str]) -> int:
    if isinstance(value, Mapping):
        return sum(int(key in keys and item is False) + _false_count(item, keys) for key, item in value.items())
    if isinstance(value, list):
        return sum(_false_count(item, keys) for item in value)
    return 0


def _numeric_key_sum(value: Any, keys: set[str]) -> int:
    if isinstance(value, Mapping):
        total = 0
        for key, item in value.items():
            if key in keys and isinstance(item, int) and not isinstance(item, bool) and item > 0:
                total += item
            total += _numeric_key_sum(item, keys)
        return total
    if isinstance(value, list):
        return sum(_numeric_key_sum(item, keys) for item in value)
    return 0


def _resolved_request_digest(
    step: Mapping[str, Any],
    platform: str,
    exported: Mapping[tuple[str, str], tuple[str, Any]],
) -> str:
    request = step.get("request")
    if not isinstance(request, Mapping):
        raise MissionEvidenceError("manifest_invalid", "step request is not an object")
    interpolated = _interpolate_request(request, exported)
    command = interpolated.pop("command", None)
    if not isinstance(command, str):
        raise MissionEvidenceError("manifest_invalid", "step command is invalid")
    if platform != "federation":
        interpolated["platform"] = platform
    return _sha256_json({"command": command, **interpolated})


def _interpolate_request(
    value: Any,
    exported: Mapping[tuple[str, str], tuple[str, Any]],
) -> Any:
    if isinstance(value, list):
        return [_interpolate_request(item, exported) for item in value]
    if isinstance(value, Mapping):
        reference_value = value.get("$export")
        if set(value) == {"$export"} and isinstance(reference_value, Mapping):
            reference: Mapping[str, Any] = reference_value
            key = (str(reference.get("step_id") or ""), str(reference.get("name") or ""))
            selected = exported.get(key)
            if selected is None or selected[0] != reference.get("type"):
                raise MissionEvidenceError("export_unavailable", "typed export is unavailable")
            return copy.deepcopy(selected[1])
        return {str(key): _interpolate_request(item, exported) for key, item in value.items()}
    return copy.deepcopy(value)


def _mission_request_id(run_id: str, step_id: str) -> str:
    digest = _sha256_bytes(f"{run_id}\0{step_id}".encode("utf-8"))
    return f"mission-request:{digest}"


def _nonnegative_int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _is_absolute_path(value: str) -> bool:
    return bool(_ABSOLUTE_POSIX_RE.match(value) or _ABSOLUTE_WINDOWS_RE.match(value))


def _nested(value: Mapping[str, Any], *keys: str) -> Any:
    current: Any = value
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current
