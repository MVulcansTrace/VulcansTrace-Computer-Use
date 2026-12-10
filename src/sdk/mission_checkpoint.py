"""Crash-readable, tamper-evident persistence for federated mission execution.

This keeps execution state separate from proof bundles.  Each update writes
one immutable checkpoint, then atomically advances a small ``latest.json``
pointer.  Detached step receipts are immutable and SHA-256 addressed from every
later checkpoint.  A crash can therefore leave only an unreferenced file; it
can never make a partial write authoritative.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

MISSION_CHECKPOINT_SCHEMA = "vtcu.cross_os_mission_checkpoint/1"
MISSION_CHECKPOINT_POINTER_VERSION = 1
#: The completion record an in-flight step carries once a composite route -
#: one logical step the router serves with several child requests - has
#: composed its whole response, committed before that response returns to the
#: runner's ordinary receipt commit; a step receipt's ``composite_completion``
#: binding names it too. The only version written: each child row keeps
#: ``effect_unresolved`` - whether the route left that child's effect
#: unresolved - and a frame no one could state keeps ``mutation: null``,
#: whatever reason declined the completion.
MISSION_COMPOSITE_COMPLETION_SCHEMA = "vtcu.cross_os_mission_composite_completion/2"
#: The version written earlier, read and never written. Its child rows
#: carry no effect of their own, and record a frame no one could state as
#: ``mutation: false``: a binding of this version that declined its
#: completion cannot show what its first decline reason masked.
MISSION_COMPOSITE_COMPLETION_V1_SCHEMA = "vtcu.cross_os_mission_composite_completion/1"
#: The routes that publish one, and the one child command each forwards.
COMPOSITE_COMPLETION_ROUTES: Mapping[str, str] = MappingProxyType(
    {"workspace_find": "find", "navigation_brief": "brief"}
)
#: What became of one child request a route sent: the child answered
#: (``answered``, or ``answered_error`` with an error response), the send
#: raised so delivery is unknown (``raised``), or the child's adapter refused
#: it before any frame (``adapter_refused``).
COMPOSITE_CHILD_DISPOSITIONS = frozenset(
    {"answered", "answered_error", "raised", "adapter_refused"}
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_CHECKPOINT_FILE_RE = re.compile(r"^checkpoint-(\d{8})\.json$")
_STEP_FILE_RE = re.compile(r"^step-(\d{8})-([0-9a-f]{16})\.json$")
_COMPOSITE_CHILD_PLATFORMS = frozenset({"wslg", "windows"})
_COMPLETION_KEYS = frozenset(
    {"schema", "route", "prepared_checkpoint", "children", "receipt", "receipt_sha256"}
)
_COMPLETION_CHILD_KEYS_V1 = frozenset(
    {"ordinal", "platform", "command", "request_sha256", "mutation", "disposition"}
)
_COMPLETION_CHILD_KEYS = _COMPLETION_CHILD_KEYS_V1 | {"effect_unresolved"}
#: Dispositions whose child's effect the route never learned: the child
#: answered with an error, or the send raised and delivery is unknown.
_UNANSWERED_DISPOSITIONS = frozenset({"answered_error", "raised"})


class MissionCheckpointError(ValueError):
    """A fail-closed checkpoint creation or reopening refusal."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": str(self), **copy.deepcopy(self.details)}


@dataclass(frozen=True)
class LoadedMissionCheckpoint:
    """One fully reopened latest checkpoint and its verified chain."""

    run_id: str
    mission_id: str
    manifest_sha256: str
    sequence: int
    checkpoint_sha256: str
    checkpoint_path: Path
    run_path: Path
    state: Dict[str, Any]
    runtime: Dict[str, Any]
    inflight: Optional[Dict[str, Any]]
    step_receipts: Tuple[Dict[str, Any], ...]
    checkpoint_count: int
    #: The latest checkpoint's reason and its ``previous`` link, and the
    #: in-flight record of the checkpoint that link names: what a completion
    #: record is bound to (the prepared checkpoint it directly follows).
    reason: str
    previous: Optional[Dict[str, Any]]
    previous_inflight: Optional[Dict[str, Any]]


class MissionCheckpointJournal:
    """Append immutable checkpoint state below one configured mission root."""

    def __init__(
        self,
        root: str | Path,
        *,
        run_id: str,
        mission_id: Optional[str] = None,
        manifest_sha256: Optional[str] = None,
        create: bool = False,
    ) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise MissionCheckpointError("invalid_run_id", "run_id has an invalid shape")
        self.root = Path(root).expanduser().resolve(strict=False)
        self.run_id = run_id
        self.run_path = self.root / f"run-{_sha256_bytes(run_id.encode('utf-8'))}"
        self.checkpoints_path = self.run_path / "checkpoints"
        self.steps_path = self.run_path / "steps"
        self.latest_path = self.run_path / "latest.json"
        self._mission_id = mission_id
        self._manifest_sha256 = manifest_sha256
        self._step_receipts: list[Dict[str, Any]] = []
        self._latest_checkpoint_file: Optional[str] = None
        self._latest_checkpoint_sha256: Optional[str] = None
        self._latest_sequence = -1
        self._next_sequence = 0

        if create:
            if not isinstance(mission_id, str) or not mission_id:
                raise MissionCheckpointError(
                    "invalid_mission_id", "mission_id is required when creating a journal"
                )
            _require_sha256("manifest_sha256", manifest_sha256)
            self._create_directories()
            if self.latest_path.exists() or self.latest_path.is_symlink():
                raise MissionCheckpointError(
                    "run_exists", "a mission journal already exists for this run_id"
                )
            self._refresh_next_sequence()
        else:
            loaded = self.load(root, run_id)
            self._mission_id = loaded.mission_id
            self._manifest_sha256 = loaded.manifest_sha256
            self._latest_checkpoint_file = loaded.checkpoint_path.name
            self._latest_checkpoint_sha256 = loaded.checkpoint_sha256
            self._latest_sequence = loaded.sequence
            self._step_receipts = [
                {
                    key: copy.deepcopy(value)
                    for key, value in item.items()
                    if key != "receipt"
                }
                for item in loaded.step_receipts
            ]
            self._refresh_next_sequence()

    @property
    def mission_id(self) -> str:
        assert self._mission_id is not None
        return self._mission_id

    @property
    def manifest_sha256(self) -> str:
        assert self._manifest_sha256 is not None
        return self._manifest_sha256

    def append(
        self,
        *,
        state: Mapping[str, Any],
        runtime: Mapping[str, Any],
        reason: str,
        inflight: Optional[Mapping[str, Any]] = None,
        step_receipt: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Persist one immutable state update and atomically advance latest."""

        if not isinstance(reason, str) or not reason:
            raise MissionCheckpointError("invalid_reason", "checkpoint reason is required")
        _require_json("state", state)
        _require_json("runtime", runtime)
        if inflight is not None:
            _require_json("inflight", inflight)
            if carries_completion(inflight):
                reason_code = composite_completion_error(inflight)
                if (
                    reason_code is None
                    and inflight["completion"]["schema"] != MISSION_COMPOSITE_COMPLETION_SCHEMA
                ):
                    # A `/1` record is read as it was written, never written:
                    # its rows cannot carry the per-child effects a `/2` record keeps.
                    reason_code = "completion_schema_unsupported"
                if reason_code is not None:
                    raise MissionCheckpointError(
                        "invalid_completion_record",
                        "in-flight completion record is not well formed",
                        reason=reason_code,
                    )
                # A completion is the outcome of one prepared dispatch, so it
                # can only be written directly after that dispatch's
                # prepared checkpoint, which it names.
                prepared = inflight["completion"]["prepared_checkpoint"]
                if (
                    self._latest_checkpoint_file is None
                    or prepared["sequence"] != self._latest_sequence
                    or prepared["sha256"] != self._latest_checkpoint_sha256
                ):
                    raise MissionCheckpointError(
                        "completion_prepared_checkpoint_mismatch",
                        "a completion record must directly follow the prepared "
                        "checkpoint it names",
                    )

        sequence = self._next_sequence
        self._next_sequence += 1
        receipt_refs = [copy.deepcopy(item) for item in self._step_receipts]
        if step_receipt is not None:
            _require_json("step_receipt", step_receipt)
            receipt_bytes = _canonical_json_bytes(step_receipt)
            receipt_digest = _sha256_bytes(receipt_bytes)
            receipt_file = f"step-{sequence:08d}-{receipt_digest[:16]}.json"
            receipt_path = self.steps_path / receipt_file
            _write_immutable(receipt_path, receipt_bytes)
            ref = {
                "file": f"steps/{receipt_file}",
                "sha256": receipt_digest,
                "phase": step_receipt.get("phase"),
                "index": step_receipt.get("index"),
                "step_id": step_receipt.get("step_id"),
                "request_id": step_receipt.get("request_id"),
                "request_sha256": step_receipt.get("request_sha256"),
                "outcome": step_receipt.get("outcome"),
            }
            receipt_refs.append(ref)

        checkpoint_file = f"checkpoint-{sequence:08d}.json"
        checkpoint: Dict[str, Any] = {
            "schema": MISSION_CHECKPOINT_SCHEMA,
            "run_id": self.run_id,
            "mission_id": self.mission_id,
            "manifest_sha256": self.manifest_sha256,
            "sequence": sequence,
            "reason": reason,
            "previous": (
                {
                    "file": self._latest_checkpoint_file,
                    "sha256": self._latest_checkpoint_sha256,
                }
                if self._latest_checkpoint_file is not None
                else None
            ),
            "runtime": copy.deepcopy(dict(runtime)),
            "inflight": copy.deepcopy(dict(inflight)) if inflight is not None else None,
            "state": copy.deepcopy(dict(state)),
            "step_receipts": receipt_refs,
        }
        checkpoint_bytes = _canonical_json_bytes(checkpoint)
        checkpoint_digest = _sha256_bytes(checkpoint_bytes)
        checkpoint_path = self.checkpoints_path / checkpoint_file
        _write_immutable(checkpoint_path, checkpoint_bytes)

        pointer = {
            "version": MISSION_CHECKPOINT_POINTER_VERSION,
            "run_id": self.run_id,
            "mission_id": self.mission_id,
            "manifest_sha256": self.manifest_sha256,
            "sequence": sequence,
            "checkpoint": f"checkpoints/{checkpoint_file}",
            "checkpoint_sha256": checkpoint_digest,
        }
        _atomic_replace(self.latest_path, _canonical_json_bytes(pointer))

        self._step_receipts = receipt_refs
        self._latest_checkpoint_file = checkpoint_file
        self._latest_checkpoint_sha256 = checkpoint_digest
        self._latest_sequence = sequence
        return {
            "schema": MISSION_CHECKPOINT_SCHEMA,
            "sequence": sequence,
            "checkpoint": str(checkpoint_path),
            "checkpoint_sha256": checkpoint_digest,
            "latest": str(self.latest_path),
            "step_receipt_count": len(receipt_refs),
        }

    @classmethod
    def load(cls, root: str | Path, run_id: str) -> LoadedMissionCheckpoint:
        """Reopen the entire chain and every referenced detached receipt."""

        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise MissionCheckpointError("invalid_run_id", "run_id has an invalid shape")
        root_path = Path(root).expanduser().resolve(strict=False)
        run_path = root_path / f"run-{_sha256_bytes(run_id.encode('utf-8'))}"
        latest_path = run_path / "latest.json"
        pointer = _read_json_file(latest_path, run_path)
        _require_exact_keys(
            "latest",
            pointer,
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
        if pointer.get("version") != MISSION_CHECKPOINT_POINTER_VERSION:
            raise MissionCheckpointError("version_mismatch", "unsupported latest pointer version")
        if pointer.get("run_id") != run_id:
            raise MissionCheckpointError("run_id_drift", "latest pointer run_id changed")
        mission_id = pointer.get("mission_id")
        if not isinstance(mission_id, str) or not mission_id:
            raise MissionCheckpointError("corrupt_pointer", "latest pointer mission_id is invalid")
        manifest_sha256 = _require_sha256(
            "latest.manifest_sha256", pointer.get("manifest_sha256")
        )
        latest_sequence = _require_sequence("latest.sequence", pointer.get("sequence"))
        checkpoint_ref = _validate_relative_file(
            "latest.checkpoint", pointer.get("checkpoint"), "checkpoints", _CHECKPOINT_FILE_RE
        )
        pointer_digest = _require_sha256(
            "latest.checkpoint_sha256", pointer.get("checkpoint_sha256")
        )

        current_file = checkpoint_ref
        current_digest = pointer_digest
        expected_sequence = latest_sequence
        chain: list[Tuple[Path, str, Dict[str, Any]]] = []
        seen: set[str] = set()
        while True:
            if current_file in seen:
                raise MissionCheckpointError("checkpoint_cycle", "checkpoint chain contains a cycle")
            seen.add(current_file)
            checkpoint_path = run_path / current_file
            raw = _read_regular_bytes(checkpoint_path, run_path)
            actual_digest = _sha256_bytes(raw)
            if actual_digest != current_digest:
                raise MissionCheckpointError(
                    "checkpoint_digest_drift",
                    "checkpoint bytes do not match their retained SHA-256",
                    file=current_file,
                    expected_sha256=current_digest,
                    actual_sha256=actual_digest,
                )
            checkpoint = _decode_json(raw, str(checkpoint_path))
            _validate_checkpoint(
                checkpoint,
                run_id=run_id,
                mission_id=mission_id,
                manifest_sha256=manifest_sha256,
                expected_sequence=expected_sequence,
            )
            chain.append((checkpoint_path, actual_digest, checkpoint))
            previous = checkpoint.get("previous")
            if previous is None:
                break
            if not isinstance(previous, Mapping):
                raise MissionCheckpointError(
                    "corrupt_checkpoint", "checkpoint previous link must be an object or null"
                )
            _require_exact_keys("checkpoint.previous", previous, {"file", "sha256"})
            current_file = _validate_relative_file(
                "checkpoint.previous.file",
                f"checkpoints/{previous.get('file')}",
                "checkpoints",
                _CHECKPOINT_FILE_RE,
            )
            current_digest = _require_sha256(
                "checkpoint.previous.sha256", previous.get("sha256")
            )
            expected_sequence = _sequence_from_checkpoint_file(current_file)
            if expected_sequence >= int(checkpoint["sequence"]):
                raise MissionCheckpointError(
                    "checkpoint_order_drift", "checkpoint chain does not move backward"
                )

        chain.reverse()
        if chain[0][2].get("previous") is not None:
            raise MissionCheckpointError("checkpoint_chain_truncated", "first checkpoint is not a root")
        latest_path_value, latest_digest, latest = chain[-1]
        refs = latest.get("step_receipts")
        if not isinstance(refs, list):
            raise MissionCheckpointError(
                "corrupt_checkpoint", "step_receipts must be an array"
            )
        verified_refs: list[Dict[str, Any]] = []
        for index, raw_ref in enumerate(refs):
            if not isinstance(raw_ref, Mapping):
                raise MissionCheckpointError(
                    "corrupt_step_reference", f"step_receipts[{index}] must be an object"
                )
            ref = dict(raw_ref)
            required = {
                "file",
                "sha256",
                "phase",
                "index",
                "step_id",
                "request_id",
                "request_sha256",
                "outcome",
            }
            _require_exact_keys(f"step_receipts[{index}]", ref, required)
            relative = _validate_relative_file(
                f"step_receipts[{index}].file",
                ref.get("file"),
                "steps",
                _STEP_FILE_RE,
            )
            digest = _require_sha256(
                f"step_receipts[{index}].sha256", ref.get("sha256")
            )
            receipt_path = run_path / relative
            receipt_raw = _read_regular_bytes(receipt_path, run_path)
            actual = _sha256_bytes(receipt_raw)
            if actual != digest:
                raise MissionCheckpointError(
                    "step_receipt_digest_drift",
                    "detached step receipt bytes changed",
                    file=relative,
                    expected_sha256=digest,
                    actual_sha256=actual,
                )
            receipt = _decode_json(receipt_raw, str(receipt_path))
            for key in (
                "phase",
                "index",
                "step_id",
                "request_id",
                "request_sha256",
                "outcome",
            ):
                if receipt.get(key) != ref.get(key):
                    raise MissionCheckpointError(
                        "step_receipt_identity_drift",
                        f"detached step receipt {key} does not match its reference",
                        file=relative,
                    )
            verified_refs.append({**ref, "receipt": receipt})

        state = latest.get("state")
        runtime = latest.get("runtime")
        inflight = latest.get("inflight")
        if not isinstance(state, Mapping) or not isinstance(runtime, Mapping):
            raise MissionCheckpointError(
                "corrupt_checkpoint", "latest checkpoint state/runtime must be objects"
            )
        if inflight is not None and not isinstance(inflight, Mapping):
            raise MissionCheckpointError(
                "corrupt_checkpoint", "latest checkpoint inflight must be an object or null"
            )
        previous_link = latest.get("previous")
        previous_inflight = chain[-2][2].get("inflight") if len(chain) > 1 else None
        return LoadedMissionCheckpoint(
            run_id=run_id,
            mission_id=mission_id,
            manifest_sha256=manifest_sha256,
            sequence=latest_sequence,
            checkpoint_sha256=latest_digest,
            checkpoint_path=latest_path_value,
            run_path=run_path,
            state=copy.deepcopy(dict(state)),
            runtime=copy.deepcopy(dict(runtime)),
            inflight=copy.deepcopy(dict(inflight)) if inflight is not None else None,
            step_receipts=tuple(verified_refs),
            checkpoint_count=len(chain),
            reason=str(latest["reason"]),
            previous=(
                copy.deepcopy(dict(previous_link))
                if isinstance(previous_link, Mapping)
                else None
            ),
            previous_inflight=(
                copy.deepcopy(dict(previous_inflight))
                if isinstance(previous_inflight, Mapping)
                else None
            ),
        )

    def _create_directories(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.run_path.mkdir(mode=0o700)
        self.checkpoints_path.mkdir(mode=0o700)
        self.steps_path.mkdir(mode=0o700)
        for path in (self.root, self.run_path, self.checkpoints_path, self.steps_path):
            if path.is_symlink() or not path.is_dir():
                raise MissionCheckpointError(
                    "unsafe_journal_path", "mission journal path must be a real directory", path=str(path)
                )

    def _refresh_next_sequence(self) -> None:
        highest = self._latest_sequence
        if self.checkpoints_path.is_dir():
            for candidate in self.checkpoints_path.iterdir():
                match = _CHECKPOINT_FILE_RE.fullmatch(candidate.name)
                if match:
                    highest = max(highest, int(match.group(1)))
        self._next_sequence = highest + 1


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
        raise MissionCheckpointError("schema_mismatch", "checkpoint schema is unsupported")
    if checkpoint.get("run_id") != run_id or checkpoint.get("mission_id") != mission_id:
        raise MissionCheckpointError("checkpoint_identity_drift", "checkpoint run identity changed")
    if checkpoint.get("manifest_sha256") != manifest_sha256:
        raise MissionCheckpointError("manifest_digest_drift", "checkpoint manifest digest changed")
    sequence = _require_sequence("checkpoint.sequence", checkpoint.get("sequence"))
    if sequence != expected_sequence:
        raise MissionCheckpointError("checkpoint_order_drift", "checkpoint sequence/file disagree")
    if not isinstance(checkpoint.get("reason"), str) or not checkpoint.get("reason"):
        raise MissionCheckpointError("corrupt_checkpoint", "checkpoint reason is invalid")
    inflight = checkpoint.get("inflight")
    if isinstance(inflight, Mapping) and carries_completion(inflight):
        reason_code = composite_completion_error(inflight)
        if reason_code is not None:
            raise MissionCheckpointError(
                "corrupt_completion_record",
                "checkpoint in-flight completion record is not well formed",
                reason=reason_code,
            )


def carries_completion(inflight: Mapping[str, Any]) -> bool:
    """Whether an in-flight record claims a completion (and so must be one)."""
    return "completion" in inflight or inflight.get("dispatch_state") == "completed"


def completion_sha256(value: Mapping[str, Any]) -> str:
    """The canonical SHA-256 a completion record names its receipt by, and a
    step receipt names its completion record by."""
    return _sha256_bytes(_canonical_json_bytes(value))


def composite_completion_error(inflight: Mapping[str, Any]) -> Optional[str]:
    """``None`` when ``inflight`` is a well-formed completed in-flight record,
    otherwise a reason code.

    Structure only: registered keys, digests and enums around one projected
    step receipt the record names by digest, by the rules of the record's own
    version (``/2``, or ``/1`` as an earlier build wrote it). Whether the
    record is about the step it sits under is the resuming runner's
    question."""
    if inflight.get("dispatch_state") != "completed":
        return "completion_state_invalid"
    record = inflight.get("completion")
    if not isinstance(record, Mapping) or set(record) != _COMPLETION_KEYS:
        return "completion_record_malformed"
    schema = record.get("schema")
    if schema not in (MISSION_COMPOSITE_COMPLETION_SCHEMA, MISSION_COMPOSITE_COMPLETION_V1_SCHEMA):
        return "completion_schema_unsupported"
    route = record.get("route")
    command = COMPOSITE_COMPLETION_ROUTES.get(route) if isinstance(route, str) else None
    if command is None or inflight.get("command") != command:
        return "completion_route_invalid"
    prepared = record.get("prepared_checkpoint")
    if (
        not isinstance(prepared, Mapping)
        or set(prepared) != {"sequence", "sha256"}
        or isinstance(prepared.get("sequence"), bool)
        or not isinstance(prepared.get("sequence"), int)
        or prepared["sequence"] < 0
        or not isinstance(prepared.get("sha256"), str)
        or not _SHA256_RE.fullmatch(prepared["sha256"])
    ):
        return "completion_prepared_checkpoint_invalid"
    reason = composite_children_error(
        record.get("children"), schema=str(schema), command=command, published=True
    )
    if reason is not None:
        return reason
    receipt = record.get("receipt")
    if not isinstance(receipt, Mapping):
        return "completion_receipt_malformed"
    if record.get("receipt_sha256") != completion_sha256(receipt):
        return "completion_receipt_digest_mismatch"
    return None


def composite_child_unresolved(child: Mapping[str, Any]) -> bool:
    """Whether one ``/2`` child row leaves an effect its composite step must
    account for unresolved: the child may have requested a mutation -
    ``mutation`` true, or ``null`` because no one could state its frame -
    and the route never learned its effect: the child did not answer
    (``answered_error``, ``raised``), or its own answer published execution
    evidence it could not resolve (``effect_unresolved``). No completion
    record may carry such a child, and a run that retains one holds its
    mission context (D2-S). A value other than the row's typed ones is never
    read as resolved."""
    return child.get("mutation") is not False and (
        child.get("effect_unresolved") is not False or child.get("disposition") != "answered"
    )


def composite_children_error(
    children: Any,
    *,
    schema: str,
    command: str,
    published: bool,
) -> Optional[str]:
    """``None`` when ``children`` are well-formed child rows of ``schema``,
    in send order, for a route that forwards ``command``; otherwise a reason
    code.

    A ``/2`` row is ``ordinal``, ``platform``, ``command``,
    ``request_sha256``, ``mutation``, ``disposition`` and
    ``effect_unresolved``. An adapter refusal sent no frame: no digest,
    nothing requested, nothing unresolved. A child that did not answer has
    its effect unresolved. A frame no one could state has no digest and no
    classification (``mutation: null``); a frame whose digest could not be
    computed keeps the classification its arguments state. ``published``
    rows - a committed completion record's, or a binding's that names one -
    state and journal every frame a child received, and leave nothing
    unresolved that the step must account for
    (``composite_child_unresolved``); a binding that declined its completion
    may keep both.

    ``/1`` rows carry no effect of their own; they are well formed only as a
    published completion's, by the rules they were written under."""
    if not isinstance(children, list):
        return "completion_children_invalid"
    if schema == MISSION_COMPOSITE_COMPLETION_V1_SCHEMA:
        return _v1_children_error(children, command)
    if schema != MISSION_COMPOSITE_COMPLETION_SCHEMA:
        return "completion_schema_unsupported"
    for ordinal, child in enumerate(children, start=1):
        if not isinstance(child, Mapping) or set(child) != _COMPLETION_CHILD_KEYS:
            return "completion_children_invalid"
        digest = child.get("request_sha256")
        mutation = child.get("mutation")
        disposition = child.get("disposition")
        unresolved = child.get("effect_unresolved")
        if (
            isinstance(child.get("ordinal"), bool)
            or child.get("ordinal") != ordinal
            or child.get("platform") not in _COMPOSITE_CHILD_PLATFORMS
            or child.get("command") != command
            or disposition not in COMPOSITE_CHILD_DISPOSITIONS
            or not (mutation is None or isinstance(mutation, bool))
            or not isinstance(unresolved, bool)
            or not (digest is None or (isinstance(digest, str) and _SHA256_RE.fullmatch(digest)))
        ):
            return "completion_children_invalid"
        if disposition == "adapter_refused":
            if digest is not None or mutation is not False or unresolved:
                return "completion_children_invalid"
            continue
        if published and composite_child_unresolved(child):
            return "completion_child_effect_unresolved"
        if (
            (disposition in _UNANSWERED_DISPOSITIONS and not unresolved)
            or (mutation is None and digest is not None)
            or (published and digest is None)
        ):
            return "completion_children_invalid"
    return None


def _v1_children_error(children: list[Any], command: str) -> Optional[str]:
    """``/1`` child rows, by the rules a published ``/1`` record was
    validated under when it was written."""
    for ordinal, child in enumerate(children, start=1):
        if not isinstance(child, Mapping) or set(child) != _COMPLETION_CHILD_KEYS_V1:
            return "completion_children_invalid"
        digest = child.get("request_sha256")
        disposition = child.get("disposition")
        if (
            isinstance(child.get("ordinal"), bool)
            or child.get("ordinal") != ordinal
            or child.get("platform") not in _COMPOSITE_CHILD_PLATFORMS
            or child.get("command") != command
            or not isinstance(child.get("mutation"), bool)
            or disposition not in COMPOSITE_CHILD_DISPOSITIONS
        ):
            return "completion_children_invalid"
        if disposition == "adapter_refused":
            if digest is not None or child["mutation"]:
                return "completion_children_invalid"
        elif not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            return "completion_children_invalid"
        # A mutating child whose effect the route never learned leaves the
        # step's effect unresolved; no completion record states one.
        if child["mutation"] and disposition != "answered":
            return "completion_child_effect_unresolved"
    return None


def _require_json(name: str, value: Any) -> None:
    try:
        _canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise MissionCheckpointError("non_json_value", f"{name} is not canonical JSON: {exc}") from exc


def _require_exact_keys(name: str, value: Mapping[str, Any], expected: set[str]) -> None:
    actual = set(value)
    if actual != expected:
        raise MissionCheckpointError(
            "field_drift",
            f"{name} fields differ from the frozen contract",
            missing=sorted(expected - actual),
            unknown=sorted(actual - expected),
        )


def _require_sequence(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MissionCheckpointError("invalid_sequence", f"{name} must be a non-negative integer")
    return value


def _require_sha256(name: str, value: Any) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise MissionCheckpointError("invalid_digest", f"{name} must be a lowercase SHA-256")
    return value


def _validate_relative_file(
    name: str,
    value: Any,
    directory: str,
    filename_pattern: re.Pattern[str],
) -> str:
    if not isinstance(value, str):
        raise MissionCheckpointError("invalid_path", f"{name} must be a string")
    path = Path(value)
    if path.is_absolute() or len(path.parts) != 2 or path.parts[0] != directory:
        raise MissionCheckpointError("unsafe_path", f"{name} leaves its registered directory")
    if not filename_pattern.fullmatch(path.parts[1]):
        raise MissionCheckpointError("invalid_path", f"{name} has an invalid filename")
    return path.as_posix()


def _sequence_from_checkpoint_file(relative: str) -> int:
    match = _CHECKPOINT_FILE_RE.fullmatch(Path(relative).name)
    assert match is not None
    return int(match.group(1))


def _read_json_file(path: Path, root: Path) -> Dict[str, Any]:
    return _decode_json(_read_regular_bytes(path, root), str(path))


def _read_regular_bytes(path: Path, root: Path) -> bytes:
    try:
        resolved_root = root.resolve(strict=True)
        resolved = path.resolve(strict=True)
        resolved.relative_to(resolved_root)
        metadata = path.lstat()
    except (OSError, ValueError) as exc:
        raise MissionCheckpointError(
            "missing_checkpoint_file", "required mission journal file is absent or escaped", path=str(path)
        ) from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise MissionCheckpointError(
            "unsafe_checkpoint_file", "mission journal member must be a regular file", path=str(path)
        )
    try:
        return path.read_bytes()
    except OSError as exc:
        raise MissionCheckpointError(
            "checkpoint_read_failed", "mission journal member could not be read", path=str(path)
        ) from exc


def _decode_json(raw: bytes, source: str) -> Dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MissionCheckpointError(
            "corrupt_json", "mission journal member is not valid UTF-8 JSON", path=source
        ) from exc
    if not isinstance(value, dict):
        raise MissionCheckpointError("corrupt_json", "mission journal member must be an object", path=source)
    if _canonical_json_bytes(value) != raw:
        raise MissionCheckpointError(
            "noncanonical_json", "mission journal member bytes are not canonical", path=source
        )
    return value


def _canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_immutable(path: Path, content: bytes) -> None:
    if path.exists() or path.is_symlink():
        existing = _read_regular_bytes(path, path.parent.parent)
        if existing == content:
            return
        raise MissionCheckpointError(
            "immutable_file_drift", "refusing to replace differing immutable journal bytes", path=str(path)
        )
    _atomic_replace(path, content, replace=False)


def _atomic_replace(path: Path, content: bytes, *, replace: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.parent / f".{path.name}.{os.getpid()}.{hashlib.sha256(content).hexdigest()[:12]}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(temp, flags, 0o600)
    except FileExistsError:
        try:
            temp.unlink()
        except OSError as exc:
            raise MissionCheckpointError(
                "temporary_file_collision", "could not clear a stale checkpoint temporary file", path=str(temp)
            ) from exc
        fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temp, path)
        else:
            try:
                os.link(temp, path)
            except FileExistsError as exc:
                raise MissionCheckpointError(
                    "immutable_file_drift",
                    "immutable mission journal member already exists",
                    path=str(path),
                ) from exc
            temp.unlink()
        _fsync_directory(path.parent)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        try:
            os.fsync(fd)
        except OSError:
            pass
    finally:
        os.close(fd)


__all__ = [
    "COMPOSITE_CHILD_DISPOSITIONS",
    "COMPOSITE_COMPLETION_ROUTES",
    "MISSION_CHECKPOINT_SCHEMA",
    "MISSION_COMPOSITE_COMPLETION_SCHEMA",
    "MISSION_COMPOSITE_COMPLETION_V1_SCHEMA",
    "LoadedMissionCheckpoint",
    "MissionCheckpointError",
    "MissionCheckpointJournal",
    "carries_completion",
    "completion_sha256",
    "composite_child_unresolved",
    "composite_children_error",
    "composite_completion_error",
]
