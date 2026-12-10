"""Mission proof-bundle creation, reopening, validation, and reporting."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import re
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

from ..mission_checkpoint import (
    MISSION_CHECKPOINT_SCHEMA,
    carries_completion,
    composite_completion_error,
)
from .inventory import (
    MissionEvidenceError,
    _RawProof,
    _atomic_replace_file,
    _canonical_json_bytes,
    _decode_canonical_json,
    _fsync_directory,
    _fsync_directory_tree,
    _make_private_directory,
    _prepare_visual_members,
    _read_regular_bytes,
    _remove_staging_tree,
    _require_exact_keys,
    _require_id,
    _require_real_directory,
    _require_sequence,
    _require_sha256,
    _sha256_bytes,
    _sha256_json,
    _validate_exact_inventory,
    _validate_member_path,
    _visual_classes,
    _write_private_file,
)
from .privacy_gate import (
    MISSION_GATE_REPORT_SCHEMA,
    _derive_gate_report,
    _derive_privacy_receipt,
)
from .renderer import _render_html_bytes


MISSION_BUNDLE_SCHEMA = "vtcu.cross_os_mission_bundle/1"


MISSION_MANIFEST_SCHEMA = "vtcu.cross_os_mission_manifest/1"


MISSION_STEP_SCHEMA = "vtcu.cross_os_mission_step/1"


PROOF_DIRECTORY_NAME = "proof-bundle"


_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


_CHECKPOINT_RE = re.compile(r"^checkpoints/checkpoint-(\d{8})\.json$")


_STEP_RE = re.compile(r"^steps/step-(\d{8})-([0-9a-f]{16})\.json$")


_SAFE_CONTROLLED_TEXT_RE = re.compile(r"^[A-Z][A-Z0-9_.:-]{2,127}$")


_JSON_KINDS = {
    "manifest",
    "latest",
    "checkpoint",
    "step_receipt",
    "privacy",
    "gate_report",
}


_KNOWN_FEDERATION_COMMANDS = {
    "artifact_status",
    "attach_correlated",
    "clipboard_delivery_status",
    "correlate_window",
    "correlations",
    "deliver_clipboard",
    "register_shared_artifact",
    "restore_clipboard",
    "status",
    "transfer_file",
    "transfer_status",
    "verify_shared_artifact_open",
    "windows",
}


_NESTED_MISSION_COMMANDS = {
    "mission_validate",
    "mission_run",
    "mission_status",
    "mission_resume",
    "close",
    "hello",
}


_EXPORT_TYPES = {
    "activation_id",
    "array",
    "artifact_id",
    "attach",
    "boolean",
    "delivery_id",
    "integer",
    "launch_id",
    "number",
    "object",
    "path",
    "scene_revision",
    "sha256",
    "string",
    "windows_hwnd",
    "wslg_window_id",
}


@dataclass(frozen=True)
class MissionProofValidation:
    """One independently reopened proof and its raw-derived verdicts."""

    bundle_path: Path
    bundle_sha256: str
    gate_report: Dict[str, Any]
    privacy_receipt: Dict[str, Any]
    html_sha256: str

    @property
    def passed(self) -> bool:
        return self.gate_report.get("passed") is True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": MISSION_GATE_REPORT_SCHEMA,
            "status": "valid",
            "valid": True,
            "passed": self.passed,
            "bundle": str(self.bundle_path),
            "bundle_sha256": self.bundle_sha256,
            "html_sha256": self.html_sha256,
            "gate_report": copy.deepcopy(self.gate_report),
            "privacy": copy.deepcopy(self.privacy_receipt),
        }


def create_mission_proof_bundle(
    checkpoint_root: str | Path,
    *,
    run_id: str,
    manifest: Mapping[str, Any],
    visuals: Optional[Mapping[str, str | Path]] = None,
) -> MissionProofValidation:
    """Snapshot and independently validate one terminal durable mission run."""

    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise MissionEvidenceError("invalid_run_id", "run_id has an invalid shape")
    root = Path(checkpoint_root).expanduser().resolve(strict=False)
    run_path = root / f"run-{_sha256_bytes(run_id.encode('utf-8'))}"
    bundle_path = run_path / PROOF_DIRECTORY_NAME
    if bundle_path.exists() or bundle_path.is_symlink():
        validation = validate_mission_proof_bundle(bundle_path)
        if validation.gate_report.get("run_id") != run_id:
            raise MissionEvidenceError(
                "existing_bundle_run_drift",
                "the existing proof bundle belongs to another run",
            )
        expected_manifest = _normalize_manifest(manifest)
        expected_digest = _sha256_json(expected_manifest)
        if validation.gate_report.get("manifest_sha256") != expected_digest:
            raise MissionEvidenceError(
                "existing_bundle_manifest_drift",
                "the existing proof bundle binds another manifest",
            )
        return validation

    source = _open_raw_proof(run_path, manifest=manifest, expected_run_id=run_id)
    state = source.state
    if state.get("status") != "completed":
        raise MissionEvidenceError(
            "mission_not_terminal",
            "a proof bundle can be sealed only from a completed mission checkpoint",
            status=state.get("status"),
        )

    staging = run_path / f".{PROOF_DIRECTORY_NAME}.tmp-{secrets.token_hex(8)}"
    _make_private_directory(staging)
    try:
        _make_private_directory(staging / "checkpoints")
        _make_private_directory(staging / "steps")
        output_members: Dict[str, bytes] = {}
        manifest_bytes = _canonical_json_bytes(source.manifest)
        output_members["manifest.json"] = manifest_bytes
        output_members["latest.json"] = source.members["latest.json"]
        for relative in source.checkpoint_members + source.receipt_members:
            output_members[relative] = source.members[relative]

        visual_members = _prepare_visual_members(source.manifest, visuals or {})
        if visual_members:
            _make_private_directory(staging / "visual")
            output_members.update(visual_members)

        for relative, data in sorted(output_members.items()):
            _write_private_file(staging / relative, data)

        staged = _open_raw_proof(staging, expected_run_id=run_id)
        privacy = _derive_privacy_receipt(staged, visual_members=visual_members)
        privacy_bytes = _canonical_json_bytes(privacy)
        _write_private_file(staging / "privacy.json", privacy_bytes)
        output_members["privacy.json"] = privacy_bytes

        gate = _derive_gate_report(staged, privacy)
        gate_bytes = _canonical_json_bytes(gate)
        _write_private_file(staging / "gate-report.json", gate_bytes)
        output_members["gate-report.json"] = gate_bytes

        html_bytes = _render_html_bytes(gate)
        _write_private_file(staging / "report.html", html_bytes)
        output_members["report.html"] = html_bytes

        index = _bundle_index(staged, output_members)
        index_bytes = _canonical_json_bytes(index)
        _write_private_file(staging / "bundle.json", index_bytes)
        sidecar = (_sha256_bytes(index_bytes) + "\n").encode("ascii")
        _write_private_file(staging / "bundle.json.sha256", sidecar)
        _fsync_directory_tree(staging)
        try:
            os.rename(staging, bundle_path)
        except OSError as exc:
            raise MissionEvidenceError(
                "bundle_publish_failed",
                f"proof bundle publication failed: {type(exc).__name__}",
            ) from exc
        _fsync_directory(run_path)
    except Exception:
        _remove_staging_tree(staging)
        raise

    return validate_mission_proof_bundle(bundle_path)


def validate_mission_proof_bundle(bundle_path: str | Path) -> MissionProofValidation:
    """Independently reopen, derive, and byte-compare one proof bundle."""

    root = Path(bundle_path).expanduser().resolve(strict=False)
    _require_real_directory(root, "bundle")
    index_bytes = _read_regular_bytes(root / "bundle.json", root)
    sidecar = _read_regular_bytes(root / "bundle.json.sha256", root)
    index_digest = _sha256_bytes(index_bytes)
    if sidecar != (index_digest + "\n").encode("ascii"):
        raise MissionEvidenceError(
            "bundle_sidecar_drift",
            "bundle.json bytes do not match bundle.json.sha256",
        )
    index = _decode_canonical_json(index_bytes, "bundle.json")
    _require_exact_keys(
        "bundle",
        index,
        {
            "schema",
            "run_id",
            "mission_id",
            "manifest_sha256",
            "evidence_mode",
            "covered_checkpoint",
            "members",
        },
    )
    if index.get("schema") != MISSION_BUNDLE_SCHEMA:
        raise MissionEvidenceError("schema_mismatch", "unsupported mission bundle schema")
    run_id = _require_id("bundle.run_id", index.get("run_id"))
    mission_id = _require_id("bundle.mission_id", index.get("mission_id"))
    manifest_sha256 = _require_sha256("bundle.manifest_sha256", index.get("manifest_sha256"))
    evidence_mode = index.get("evidence_mode")
    if evidence_mode not in {"structured", "redacted_visual", "ephemeral_visual"}:
        raise MissionEvidenceError("invalid_evidence_mode", "bundle evidence mode is invalid")
    covered = index.get("covered_checkpoint")
    if not isinstance(covered, Mapping):
        raise MissionEvidenceError("corrupt_bundle", "covered_checkpoint must be an object")
    _require_exact_keys("bundle.covered_checkpoint", covered, {"sequence", "sha256"})
    covered_sequence = _require_sequence("bundle.covered_checkpoint.sequence", covered.get("sequence"))
    covered_sha256 = _require_sha256("bundle.covered_checkpoint.sha256", covered.get("sha256"))

    member_rows = index.get("members")
    if not isinstance(member_rows, list) or not member_rows:
        raise MissionEvidenceError("corrupt_bundle", "bundle members must be a non-empty array")
    indexed: Dict[str, Dict[str, Any]] = {}
    previous = ""
    for position, raw_row in enumerate(member_rows):
        if not isinstance(raw_row, Mapping):
            raise MissionEvidenceError("corrupt_bundle", f"members[{position}] must be an object")
        row = dict(raw_row)
        _require_exact_keys(f"members[{position}]", row, {"path", "kind", "bytes", "sha256"})
        relative = _validate_member_path(row.get("path"))
        if relative <= previous:
            raise MissionEvidenceError("member_order_drift", "bundle member inventory must be unique and lexical")
        previous = relative
        kind = row.get("kind")
        if kind not in _JSON_KINDS | {"html_report", "visual"}:
            raise MissionEvidenceError("member_kind_invalid", f"invalid member kind for {relative}")
        byte_count = row.get("bytes")
        if isinstance(byte_count, bool) or not isinstance(byte_count, int) or byte_count < 0:
            raise MissionEvidenceError("member_size_invalid", f"invalid member size for {relative}")
        digest = _require_sha256(f"members[{position}].sha256", row.get("sha256"))
        data = _read_regular_bytes(root / relative, root)
        if len(data) != byte_count:
            raise MissionEvidenceError("member_size_drift", f"bundle member size changed: {relative}")
        actual = _sha256_bytes(data)
        if actual != digest:
            raise MissionEvidenceError(
                "member_digest_drift",
                f"bundle member bytes changed: {relative}",
                expected_sha256=digest,
                actual_sha256=actual,
            )
        if kind in _JSON_KINDS:
            _decode_canonical_json(data, relative)
        indexed[relative] = row

    _validate_exact_inventory(root, indexed)
    raw = _open_raw_proof(root, expected_run_id=run_id)
    if raw.mission_id != mission_id:
        raise MissionEvidenceError("mission_id_drift", "bundle mission_id changed")
    if raw.manifest_sha256 != manifest_sha256:
        raise MissionEvidenceError("manifest_digest_drift", "bundle manifest digest changed")
    if raw.latest.get("sequence") != covered_sequence:
        raise MissionEvidenceError("checkpoint_head_drift", "covered checkpoint sequence changed")
    if raw.latest.get("checkpoint_sha256") != covered_sha256:
        raise MissionEvidenceError("checkpoint_head_drift", "covered checkpoint digest changed")
    mode = str(raw.manifest.get("evidence", {}).get("mode", "structured"))
    if mode != evidence_mode:
        raise MissionEvidenceError("evidence_mode_drift", "manifest and bundle evidence modes differ")

    expected_reachable = {
        "manifest.json",
        "latest.json",
        *raw.checkpoint_members,
        *raw.receipt_members,
        "privacy.json",
        "gate-report.json",
        "report.html",
    }
    visual_members = {
        path: _read_regular_bytes(root / path, root) for path, row in indexed.items() if row["kind"] == "visual"
    }
    expected_reachable.update(visual_members)
    if set(indexed) != expected_reachable:
        raise MissionEvidenceError(
            "bundle_reachability_drift",
            "bundle index does not exactly match reachable proof members",
            missing=sorted(expected_reachable - set(indexed)),
            extra=sorted(set(indexed) - expected_reachable),
        )
    _validate_member_kinds(indexed, raw, visual_members)

    privacy = _derive_privacy_receipt(raw, visual_members=visual_members)
    persisted_privacy = _decode_canonical_json(_read_regular_bytes(root / "privacy.json", root), "privacy.json")
    if _canonical_json_bytes(persisted_privacy) != _canonical_json_bytes(privacy):
        raise MissionEvidenceError(
            "privacy_receipt_mismatch",
            "stored privacy receipt differs from byte-level reinspection",
        )

    gate = _derive_gate_report(raw, privacy)
    persisted_gate = _decode_canonical_json(_read_regular_bytes(root / "gate-report.json", root), "gate-report.json")
    if _canonical_json_bytes(persisted_gate) != _canonical_json_bytes(gate):
        raise MissionEvidenceError(
            "gate_report_mismatch",
            "stored gate report differs from independently reopened raw receipts",
        )

    expected_html = _render_html_bytes(gate)
    actual_html = _read_regular_bytes(root / "report.html", root)
    if actual_html != expected_html:
        raise MissionEvidenceError(
            "html_report_mismatch",
            "stored HTML differs from deterministic raw-receipt rendering",
        )
    return MissionProofValidation(
        bundle_path=root,
        bundle_sha256=index_digest,
        gate_report=gate,
        privacy_receipt=privacy,
        html_sha256=_sha256_bytes(expected_html),
    )


def write_mission_html_report(
    bundle_path: str | Path,
    output: str | Path,
) -> MissionProofValidation:
    """Validate a bundle first, then atomically write its deterministic report."""

    validation = validate_mission_proof_bundle(bundle_path)
    destination = Path(output).expanduser().resolve(strict=False)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise MissionEvidenceError("unsafe_report_path", "HTML output must not be a symlink")
    _atomic_replace_file(destination, _render_html_bytes(validation.gate_report), mode=0o600)
    return validation


def _open_raw_proof(
    root: Path,
    *,
    manifest: Optional[Mapping[str, Any]] = None,
    expected_run_id: Optional[str] = None,
) -> _RawProof:
    _require_real_directory(root, "proof source")
    members: Dict[str, bytes] = {}
    if manifest is None:
        manifest_bytes = _read_regular_bytes(root / "manifest.json", root)
        manifest_doc = _decode_canonical_json(manifest_bytes, "manifest.json")
        members["manifest.json"] = manifest_bytes
    else:
        manifest_doc = _normalize_manifest(manifest)
        members["manifest.json"] = _canonical_json_bytes(manifest_doc)
    manifest_doc = _normalize_manifest(manifest_doc)
    manifest_bytes = _canonical_json_bytes(manifest_doc)
    manifest_digest = _sha256_json(manifest_doc)

    latest_bytes = _read_regular_bytes(root / "latest.json", root)
    latest = _decode_canonical_json(latest_bytes, "latest.json")
    members["latest.json"] = latest_bytes
    _require_exact_keys(
        "latest",
        latest,
        {
            "version",
            "run_id",
            "mission_id",
            "manifest_sha256",
            "sequence",
            "checkpoint",
            "checkpoint_sha256",
        },
    )
    if latest.get("version") != 1:
        raise MissionEvidenceError("version_mismatch", "unsupported checkpoint pointer version")
    run_id = _require_id("latest.run_id", latest.get("run_id"))
    mission_id = _require_id("latest.mission_id", latest.get("mission_id"))
    if expected_run_id is not None and run_id != expected_run_id:
        raise MissionEvidenceError("run_id_drift", "checkpoint pointer run_id changed")
    if manifest_doc.get("mission_id") != mission_id:
        raise MissionEvidenceError("mission_id_drift", "manifest and checkpoint mission_id differ")
    if _require_sha256("latest.manifest_sha256", latest.get("manifest_sha256")) != manifest_digest:
        raise MissionEvidenceError("manifest_digest_drift", "manifest bytes differ from checkpoint")
    latest_sequence = _require_sequence("latest.sequence", latest.get("sequence"))
    current_relative = _validate_checkpoint_path(latest.get("checkpoint"))
    current_digest = _require_sha256("latest.checkpoint_sha256", latest.get("checkpoint_sha256"))

    reversed_chain: list[tuple[str, Dict[str, Any]]] = []
    seen: set[str] = set()
    expected_sequence = latest_sequence
    while True:
        if current_relative in seen:
            raise MissionEvidenceError("checkpoint_cycle", "checkpoint chain contains a cycle")
        seen.add(current_relative)
        raw = _read_regular_bytes(root / current_relative, root)
        actual_digest = _sha256_bytes(raw)
        if actual_digest != current_digest:
            raise MissionEvidenceError(
                "checkpoint_digest_drift",
                f"checkpoint bytes changed: {current_relative}",
            )
        checkpoint = _decode_canonical_json(raw, current_relative)
        _validate_checkpoint(
            checkpoint,
            run_id=run_id,
            mission_id=mission_id,
            manifest_sha256=manifest_digest,
            expected_sequence=expected_sequence,
        )
        members[current_relative] = raw
        reversed_chain.append((current_relative, checkpoint))
        previous = checkpoint.get("previous")
        if previous is None:
            break
        if not isinstance(previous, Mapping):
            raise MissionEvidenceError("corrupt_checkpoint", "previous must be an object or null")
        _require_exact_keys("checkpoint.previous", previous, {"file", "sha256"})
        current_relative = _validate_checkpoint_path(f"checkpoints/{previous.get('file')}")
        current_digest = _require_sha256("checkpoint.previous.sha256", previous.get("sha256"))
        expected_sequence = _sequence_from_checkpoint(current_relative)
        if expected_sequence >= int(checkpoint["sequence"]):
            raise MissionEvidenceError("checkpoint_order_drift", "checkpoint chain does not move backward")

    reversed_chain.reverse()
    checkpoint_members = tuple(item[0] for item in reversed_chain)
    checkpoints = tuple(copy.deepcopy(item[1]) for item in reversed_chain)
    prior_refs: list[Dict[str, Any]] = []
    for checkpoint in checkpoints:
        refs = checkpoint.get("step_receipts")
        if not isinstance(refs, list):
            raise MissionEvidenceError("corrupt_checkpoint", "step_receipts must be an array")
        normalized_refs = [dict(item) for item in refs if isinstance(item, Mapping)]
        if len(normalized_refs) != len(refs):
            raise MissionEvidenceError("corrupt_step_reference", "step reference is not an object")
        if normalized_refs[: len(prior_refs)] != prior_refs:
            raise MissionEvidenceError(
                "step_reference_history_drift",
                "checkpoint step receipt inventory is not append-only",
            )
        prior_refs = normalized_refs

    receipts: list[Dict[str, Any]] = []
    receipt_members: list[str] = []
    for index, ref in enumerate(prior_refs):
        _require_exact_keys(
            f"step_receipts[{index}]",
            ref,
            {
                "file",
                "sha256",
                "phase",
                "index",
                "step_id",
                "request_id",
                "request_sha256",
                "outcome",
            },
        )
        relative = _validate_step_path(ref.get("file"))
        if relative in receipt_members:
            raise MissionEvidenceError("duplicate_step_member", "a detached step member is referenced twice")
        digest = _require_sha256(f"step_receipts[{index}].sha256", ref.get("sha256"))
        match = _STEP_RE.fullmatch(relative)
        assert match is not None
        if match.group(2) != digest[:16]:
            raise MissionEvidenceError(
                "step_filename_digest_drift",
                f"detached step filename no longer matches its digest: {relative}",
            )
        raw = _read_regular_bytes(root / relative, root)
        if _sha256_bytes(raw) != digest:
            raise MissionEvidenceError("step_receipt_digest_drift", f"detached step bytes changed: {relative}")
        receipt = _decode_canonical_json(raw, relative)
        if receipt.get("schema") != MISSION_STEP_SCHEMA:
            raise MissionEvidenceError("step_schema_mismatch", f"invalid step schema: {relative}")
        for key in ("phase", "index", "step_id", "request_id", "request_sha256", "outcome"):
            if receipt.get(key) != ref.get(key):
                raise MissionEvidenceError(
                    "step_receipt_identity_drift",
                    f"detached step {key} differs from its reference",
                    file=relative,
                )
        members[relative] = raw
        receipt_members.append(relative)
        receipts.append(copy.deepcopy(receipt))

    return _RawProof(
        root=root,
        manifest=manifest_doc,
        manifest_sha256=manifest_digest,
        run_id=run_id,
        mission_id=mission_id,
        latest=copy.deepcopy(latest),
        checkpoints=checkpoints,
        checkpoint_members=checkpoint_members,
        receipts=tuple(receipts),
        receipt_members=tuple(receipt_members),
        members=members,
    )


def _normalize_manifest(value: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise MissionEvidenceError("manifest_invalid", "mission manifest must be an object")
    root = copy.deepcopy(dict(value))
    allowed_root = {"schema", "mission_id", "budget", "evidence", "steps", "cleanup"}
    if set(root) - allowed_root:
        raise MissionEvidenceError("manifest_invalid", "mission manifest has unknown fields")
    if set(root) & {"schema", "mission_id", "budget", "steps", "cleanup"} != {
        "schema",
        "mission_id",
        "budget",
        "steps",
        "cleanup",
    }:
        raise MissionEvidenceError("manifest_invalid", "mission manifest is missing fields")
    if root.get("schema") != MISSION_MANIFEST_SCHEMA:
        raise MissionEvidenceError("manifest_invalid", "mission manifest schema changed")
    _require_id("manifest.mission_id", root.get("mission_id"))

    budget = root.get("budget")
    if not isinstance(budget, Mapping):
        raise MissionEvidenceError("manifest_invalid", "mission budget must be an object")
    _require_exact_keys(
        "manifest.budget",
        budget,
        {"deadline_seconds", "max_steps", "max_mutations"},
    )
    deadline = budget.get("deadline_seconds")
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or not 0 < float(deadline) <= 3600:
        raise MissionEvidenceError("manifest_invalid", "mission deadline is invalid")
    for key in ("max_steps", "max_mutations"):
        item = budget.get(key)
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise MissionEvidenceError("manifest_invalid", f"mission {key} is invalid")

    evidence = root.get("evidence", {"mode": "structured"})
    if not isinstance(evidence, Mapping):
        raise MissionEvidenceError("manifest_invalid", "mission evidence must be an object")
    unknown_evidence = set(evidence) - {"mode", "controlled_text", "visual_classes"}
    if unknown_evidence:
        raise MissionEvidenceError("manifest_invalid", "mission evidence has unknown fields")
    mode = evidence.get("mode", "structured")
    if mode not in {"structured", "redacted_visual", "ephemeral_visual"}:
        raise MissionEvidenceError("manifest_invalid", "mission evidence mode is invalid")
    controlled = evidence.get("controlled_text", [])
    if not isinstance(controlled, list) or len(controlled) != len(
        {item for item in controlled if isinstance(item, str)}
    ):
        raise MissionEvidenceError("manifest_invalid", "controlled_text must be unique")
    if any(not isinstance(item, str) or not _SAFE_CONTROLLED_TEXT_RE.fullmatch(item) for item in controlled):
        raise MissionEvidenceError("manifest_invalid", "controlled_text token is invalid")
    visual_classes = evidence.get("visual_classes", [])
    if not isinstance(visual_classes, list):
        raise MissionEvidenceError("manifest_invalid", "visual_classes must be an array")
    if visual_classes and mode != "redacted_visual":
        raise MissionEvidenceError("manifest_invalid", "visual classes require redacted_visual mode")
    _visual_classes({**root, "evidence": dict(evidence)})

    task_rows = root.get("steps")
    cleanup_rows = root.get("cleanup")
    if not isinstance(task_rows, list) or not task_rows or len(task_rows) > 100:
        raise MissionEvidenceError("manifest_invalid", "mission steps are invalid")
    if not isinstance(cleanup_rows, list) or len(cleanup_rows) > 50:
        raise MissionEvidenceError("manifest_invalid", "mission cleanup is invalid")

    known_exports: Dict[tuple[str, str], str] = {}
    known_ids: set[str] = set()
    task_ids: set[str] = set()
    for phase, rows in (("task", task_rows), ("cleanup", cleanup_rows)):
        for index, raw_step in enumerate(rows):
            if not isinstance(raw_step, Mapping):
                raise MissionEvidenceError("manifest_invalid", "mission step is not an object")
            step = dict(raw_step)
            unknown = set(step) - {
                "step_id",
                "platform",
                "request",
                "expect",
                "exports",
                "reconciles",
            }
            if unknown or not {"step_id", "platform", "request"} <= set(step):
                raise MissionEvidenceError("manifest_invalid", "mission step fields are invalid")
            step_id = _require_id(f"manifest.{phase}[{index}].step_id", step.get("step_id"))
            if step_id in known_ids:
                raise MissionEvidenceError("manifest_invalid", "mission step id is duplicated")
            platform = step.get("platform")
            if platform not in {"wslg", "windows", "federation"}:
                raise MissionEvidenceError("manifest_invalid", "mission platform is invalid")
            request = step.get("request")
            if not isinstance(request, Mapping):
                raise MissionEvidenceError("manifest_invalid", "mission request is not an object")
            command = request.get("command")
            if not isinstance(command, str) or not command or command in _NESTED_MISSION_COMMANDS:
                raise MissionEvidenceError("manifest_invalid", "mission command is invalid")
            if set(request) & {"id", "client_protocol", "deadline_mono", "transport"}:
                raise MissionEvidenceError("manifest_invalid", "mission request owns reserved fields")
            if platform == "federation" and command not in _KNOWN_FEDERATION_COMMANDS:
                raise MissionEvidenceError("manifest_invalid", "federation route is invalid")
            if platform != "federation" and command in _KNOWN_FEDERATION_COMMANDS:
                raise MissionEvidenceError("manifest_invalid", "child route is invalid")
            requested_platform = request.get("platform")
            if platform != "federation" and requested_platform is not None and requested_platform != platform:
                raise MissionEvidenceError("manifest_invalid", "request platform drifted")
            _validate_manifest_value(request, known_exports)

            expectation = step.get("expect")
            if expectation is not None:
                if not isinstance(expectation, Mapping) or set(expectation) != {"all"}:
                    raise MissionEvidenceError("manifest_invalid", "step expectation is invalid")
                conditions = expectation.get("all")
                if not isinstance(conditions, list) or not conditions:
                    raise MissionEvidenceError("manifest_invalid", "step expectation is empty")
                _validate_manifest_value(expectation, known_exports)

            exports = step.get("exports", {})
            if not isinstance(exports, Mapping):
                raise MissionEvidenceError("manifest_invalid", "step exports are invalid")
            for name, raw_export in exports.items():
                export_name = _require_id("manifest.export.name", name)
                if not isinstance(raw_export, Mapping):
                    raise MissionEvidenceError("manifest_invalid", "export spec is invalid")
                _require_exact_keys("manifest.export", raw_export, {"path", "type"})
                export_type = raw_export.get("type")
                if export_type not in _EXPORT_TYPES:
                    raise MissionEvidenceError("manifest_invalid", "export type is invalid")
                _validate_manifest_path(raw_export.get("path"))
                known_exports[(step_id, export_name)] = str(export_type)

            reconciles = step.get("reconciles", [])
            if not isinstance(reconciles, list) or len(reconciles) != len(
                {item for item in reconciles if isinstance(item, str)}
            ):
                raise MissionEvidenceError("manifest_invalid", "reconciles is invalid")
            if any(item not in task_ids for item in reconciles):
                raise MissionEvidenceError("manifest_invalid", "reconciles unknown task step")
            known_ids.add(step_id)
            if phase == "task":
                task_ids.add(step_id)

    root.setdefault("evidence", {"mode": "structured"})
    _canonical_json_bytes(root)
    return root


def _validate_manifest_value(
    value: Any,
    known_exports: Mapping[tuple[str, str], str],
) -> None:
    if value is None or isinstance(value, (bool, int, float, str)):
        return
    if isinstance(value, list):
        for item in value:
            _validate_manifest_value(item, known_exports)
        return
    if isinstance(value, Mapping):
        reference = value.get("$export")
        if set(value) == {"$export"}:
            if not isinstance(reference, Mapping) or set(reference) != {
                "step_id",
                "name",
                "type",
            }:
                raise MissionEvidenceError("manifest_invalid", "export reference is invalid")
            key = (str(reference.get("step_id") or ""), str(reference.get("name") or ""))
            if known_exports.get(key) != reference.get("type"):
                raise MissionEvidenceError("manifest_invalid", "export reference is unavailable")
            return
        if any(not isinstance(key, str) for key in value):
            raise MissionEvidenceError("manifest_invalid", "JSON object key is invalid")
        for item in value.values():
            _validate_manifest_value(item, known_exports)
        return
    raise MissionEvidenceError("manifest_invalid", "manifest value is not JSON-compatible")


def _validate_manifest_path(value: Any) -> None:
    if not isinstance(value, list) or not value or len(value) > 16:
        raise MissionEvidenceError("manifest_invalid", "export path is invalid")
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise MissionEvidenceError("manifest_invalid", "export path segment is invalid")
        if isinstance(item, int) and item < 0:
            raise MissionEvidenceError("manifest_invalid", "export path index is negative")
        if isinstance(item, str) and (not item or len(item) > 128):
            raise MissionEvidenceError("manifest_invalid", "export path key is invalid")


def _validate_checkpoint(
    checkpoint: Mapping[str, Any],
    *,
    run_id: str,
    mission_id: str,
    manifest_sha256: str,
    expected_sequence: int,
) -> None:
    _require_exact_keys(
        "checkpoint",
        checkpoint,
        {
            "schema",
            "run_id",
            "mission_id",
            "manifest_sha256",
            "sequence",
            "reason",
            "previous",
            "runtime",
            "inflight",
            "state",
            "step_receipts",
        },
    )
    if checkpoint.get("schema") != MISSION_CHECKPOINT_SCHEMA:
        raise MissionEvidenceError("schema_mismatch", "invalid checkpoint schema")
    if checkpoint.get("run_id") != run_id or checkpoint.get("mission_id") != mission_id:
        raise MissionEvidenceError("checkpoint_identity_drift", "checkpoint identity changed")
    if checkpoint.get("manifest_sha256") != manifest_sha256:
        raise MissionEvidenceError("manifest_digest_drift", "checkpoint manifest digest changed")
    if _require_sequence("checkpoint.sequence", checkpoint.get("sequence")) != expected_sequence:
        raise MissionEvidenceError("checkpoint_sequence_drift", "checkpoint sequence changed")
    if not isinstance(checkpoint.get("reason"), str) or not checkpoint.get("reason"):
        raise MissionEvidenceError("corrupt_checkpoint", "checkpoint reason is invalid")
    if not isinstance(checkpoint.get("runtime"), Mapping):
        raise MissionEvidenceError("corrupt_checkpoint", "checkpoint runtime is not an object")
    if not isinstance(checkpoint.get("state"), Mapping):
        raise MissionEvidenceError("corrupt_checkpoint", "checkpoint state is not an object")
    inflight = checkpoint.get("inflight")
    if inflight is not None and not isinstance(inflight, Mapping):
        raise MissionEvidenceError("corrupt_checkpoint", "checkpoint inflight is invalid")
    # A sealed completion record carries registered keys, digests and enums
    # around one projected step receipt, or the bundle is refused.
    if isinstance(inflight, Mapping) and carries_completion(inflight):
        reason = composite_completion_error(inflight)
        if reason is not None:
            raise MissionEvidenceError(
                "corrupt_checkpoint",
                "checkpoint in-flight completion record is invalid",
                reason=reason,
            )


def _bundle_index(raw: _RawProof, members: Mapping[str, bytes]) -> Dict[str, Any]:
    rows = []
    for relative, data in sorted(members.items()):
        rows.append(
            {
                "path": relative,
                "kind": _member_kind(relative),
                "bytes": len(data),
                "sha256": _sha256_bytes(data),
            }
        )
    return {
        "schema": MISSION_BUNDLE_SCHEMA,
        "run_id": raw.run_id,
        "mission_id": raw.mission_id,
        "manifest_sha256": raw.manifest_sha256,
        "evidence_mode": str(raw.manifest.get("evidence", {}).get("mode", "structured")),
        "covered_checkpoint": {
            "sequence": raw.latest["sequence"],
            "sha256": raw.latest["checkpoint_sha256"],
        },
        "members": rows,
    }


def _member_kind(relative: str) -> str:
    if relative == "manifest.json":
        return "manifest"
    if relative == "latest.json":
        return "latest"
    if relative.startswith("checkpoints/"):
        return "checkpoint"
    if relative.startswith("steps/"):
        return "step_receipt"
    if relative.startswith("visual/"):
        return "visual"
    if relative == "privacy.json":
        return "privacy"
    if relative == "gate-report.json":
        return "gate_report"
    if relative == "report.html":
        return "html_report"
    raise MissionEvidenceError("member_kind_invalid", f"unknown bundle member {relative}")


def _validate_member_kinds(
    indexed: Mapping[str, Mapping[str, Any]],
    raw: _RawProof,
    visual_members: Mapping[str, bytes],
) -> None:
    expected = {
        "manifest.json": "manifest",
        "latest.json": "latest",
        "privacy.json": "privacy",
        "gate-report.json": "gate_report",
        "report.html": "html_report",
        **{path: "checkpoint" for path in raw.checkpoint_members},
        **{path: "step_receipt" for path in raw.receipt_members},
        **{path: "visual" for path in visual_members},
    }
    for path, kind in expected.items():
        if indexed.get(path, {}).get("kind") != kind:
            raise MissionEvidenceError("member_kind_drift", f"member kind changed: {path}")


def _validate_checkpoint_path(value: Any) -> str:
    relative = _validate_member_path(value)
    if not _CHECKPOINT_RE.fullmatch(relative):
        raise MissionEvidenceError("unsafe_checkpoint_path", "checkpoint path is invalid")
    return relative


def _validate_step_path(value: Any) -> str:
    relative = _validate_member_path(value)
    if not _STEP_RE.fullmatch(relative):
        raise MissionEvidenceError("unsafe_step_path", "step receipt path is invalid")
    return relative


def _sequence_from_checkpoint(relative: str) -> int:
    match = _CHECKPOINT_RE.fullmatch(relative)
    if match is None:
        raise MissionEvidenceError("unsafe_checkpoint_path", "checkpoint path is invalid")
    return int(match.group(1))
