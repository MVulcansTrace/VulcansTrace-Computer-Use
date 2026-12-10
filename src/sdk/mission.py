"""Bounded, proof-carrying orchestration over one federated desktop client.

W7 missions are an ordered envelope around existing public requests. This
module deliberately does not add an action language: each step carries the
same flat request shape accepted by the JSONL session protocol. The runner
adds routing, bounded sequencing, typed exports, certainty preservation,
cleanup-liability accounting, and durable checkpoint/resume authority.

Durable state is an execution journal, not a cached scene and not the proof
bundle. Resume always reopens the checkpoint chain, revalidates fresh runtime
and native identity authority, and refuses uncertain dispatch rather than
manufacturing permission to repeat it.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from .contracts import ErrorPayload, Request, Response, Transport
from ..platform.dispatch_scope import evidence_on
from ..runjournal import command_request_digest
from .mission_checkpoint import (
    COMPOSITE_CHILD_DISPOSITIONS,
    COMPOSITE_COMPLETION_ROUTES,
    MISSION_COMPOSITE_COMPLETION_SCHEMA,
    LoadedMissionCheckpoint,
    MissionCheckpointError,
    MissionCheckpointJournal,
    carries_completion,
    completion_sha256,
    composite_completion_error,
)
from .mission_admission import (
    BLOCKING_LIFECYCLES,
    CheckpointRootMissionDomain,
    DomainRun,
    LIFECYCLE_INTERRUPTED,
    MissionAdmissionError,
    ProcessLocalMissionDomain,
    admission_report,
    mission_lifecycle,
    retry_execution_evidence,
    scan_checkpoint_root,
)

MISSION_MANIFEST_SCHEMA = "vtcu.cross_os_mission_manifest/1"
MISSION_STEP_SCHEMA = "vtcu.cross_os_mission_step/1"
MISSION_RECEIPT_SCHEMA = "vtcu.cross_os_mission_receipt/1"
MISSION_PLATFORMS = ("wslg", "windows", "federation")
MISSION_COMMANDS = (
    "mission_validate",
    "mission_run",
    "mission_status",
    "mission_resume",
)
MISSION_EVIDENCE_MODES = ("structured", "redacted_visual", "ephemeral_visual")

_MAX_TASK_STEPS = 100
_MAX_CLEANUP_STEPS = 50
_MAX_DEADLINE_SECONDS = 3600.0
_MAX_RETAINED_RUNS = 16
_MAX_VALUE_DEPTH = 16
_MAX_PATH_DEPTH = 16
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_CONTROLLED_TEXT_RE = re.compile(r"^[A-Z][A-Z0-9_.:-]{2,127}$")
_MAX_VISUAL_BYTES = 16 * 1024 * 1024
_MAX_VISUAL_DIMENSION = 8192
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# These commands observe or query authority without changing desktop or
# router-owned resource state.  Unknown/additive commands are conservatively
# charged to the mutation budget until deliberately classified here.
_READ_ONLY_COMMANDS = frozenset(
    {
        "applications",
        "artifact_status",
        "brief",
        "by_label",
        "by_role",
        "changed_since",
        "children_of",
        "clipboard_delivery_status",
        "correlations",
        "events",
        "find",
        "navigation_route",
        "get_node",
        "history",
        "latest_state",
        "observe",
        "recall",
        "status",
        "transfer_status",
        "wait_delta",
        "wait_for",
        "watch_status",
        "windows",
        "ancestor_path",
    }
)


def _request_is_mutation(
    command: str,
    request: Mapping[str, Any],
) -> bool:
    """Classify conditional commands from their exact serialized request."""

    if command == "find":
        realization = request.get("realization")
        return bool(
            isinstance(realization, Mapping)
            and realization.get("enabled") is True
        )
    return command not in _READ_ONLY_COMMANDS

# Successful receipts from these operations contain their own exact
# postcondition/lifecycle proof.  Other mutations must expose an explicit
# certainty field, native verification receipt, or mission-level expectation.
_INTRINSICALLY_VERIFIED_COMMANDS = frozenset(
    {
        "correlate_window",
        "deliver_clipboard",
        "register_shared_artifact",
        "transfer_file",
        "verify_shared_artifact_open",
    }
)

_TERMINAL_OUTCOMES = frozenset(
    {
        "ambiguous",
        "budget_exhausted",
        "failed",
        "not_applied",
        "refused",
        "unknown",
        "unsupported",
    }
)
_ALLOWED_OUTCOMES = _TERMINAL_OUTCOMES | {"applied", "verified"}
_REFUSAL_ERROR_TYPES = frozenset(
    {
        "ActivePlatformRequired",
        "AlreadyRestored",
        "MissionInterpolationError",
        "MissionValidationError",
        "PermissionError",
        "SdkRefusal",
        "Unsupported",
        "ValueError",
    }
)
_TRANSPORT_ERROR_MARKERS = (
    "connection",
    "transport",
    "timeout",
    "brokenpipe",
    "eof",
)

_EXPORT_TYPES = frozenset(
    {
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
)


MISSION_MANIFEST_JSON_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "VulcansTrace cross-OS mission manifest",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "mission_id", "budget", "steps", "cleanup"],
    "properties": {
        "schema": {"const": MISSION_MANIFEST_SCHEMA},
        "mission_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "budget": {
            "type": "object",
            "additionalProperties": False,
            "required": ["deadline_seconds", "max_steps", "max_mutations"],
            "properties": {
                "deadline_seconds": {
                    "type": "number",
                    "exclusiveMinimum": 0,
                    "maximum": _MAX_DEADLINE_SECONDS,
                },
                "max_steps": {"type": "integer", "minimum": 0},
                "max_mutations": {"type": "integer", "minimum": 0},
            },
        },
        "evidence": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {"type": "string", "enum": list(MISSION_EVIDENCE_MODES)},
                "controlled_text": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 3, "maxLength": 128},
                    "uniqueItems": True,
                },
                "visual_classes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "class_id",
                            "kind",
                            "max_bytes",
                            "max_width",
                            "max_height",
                        ],
                        "properties": {
                            "class_id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 128,
                            },
                            "kind": {"enum": ["crop", "screenshot"]},
                            "max_bytes": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": _MAX_VISUAL_BYTES,
                            },
                            "max_width": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": _MAX_VISUAL_DIMENSION,
                            },
                            "max_height": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": _MAX_VISUAL_DIMENSION,
                            },
                        },
                    },
                },
            },
        },
        "steps": {
            "type": "array",
            "minItems": 1,
            "maxItems": _MAX_TASK_STEPS,
            "items": {"$ref": "#/$defs/step"},
        },
        "cleanup": {
            "description": (
                "Ordered after task steps. The active attachment carries into "
                "cleanup; add an explicit attach before lane-specific cleanup."
            ),
            "type": "array",
            "maxItems": _MAX_CLEANUP_STEPS,
            "items": {"$ref": "#/$defs/step"},
        },
    },
    "$defs": {
        "step": {
            "type": "object",
            "additionalProperties": False,
            "required": ["step_id", "platform", "request"],
            "properties": {
                "step_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "platform": {
                    "type": "string",
                    "enum": list(MISSION_PLATFORMS),
                    "description": (
                        "Authority lane for this step; it never switches the "
                        "active attachment."
                    ),
                },
                "request": {
                    "type": "object",
                    "required": ["command"],
                    "properties": {"command": {"type": "string", "minLength": 1}},
                    "description": (
                        "Exact public request with command and every tool field "
                        "as siblings. Do not wrap tool fields in arguments. "
                        "Consume a prior typed export at the exact later value "
                        "as {$export:{step_id:'producer',name:'bundle_path',"
                        "type:'path'}}."
                    ),
                },
                "expect": {"$ref": "#/$defs/postcondition"},
                "exports": {
                    "type": "object",
                    "additionalProperties": {
                        "$ref": "#/$defs/exportSpec"
                    },
                    "description": (
                        "Map each new output name to {path:[response,...],"
                        "type:<registered type>}. Do not put $export, step_id, "
                        "name, or value inside this producer declaration."
                    ),
                    "examples": [
                        {
                            "bundle_path": {
                                "path": ["artifact", "path"],
                                "type": "path",
                            }
                        }
                    ],
                },
                "reconciles": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "uniqueItems": True,
                },
            },
        },
        "postcondition": {
            "type": "object",
            "additionalProperties": False,
            "required": ["all"],
            "properties": {
                "all": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"$ref": "#/$defs/postconditionCondition"},
                }
            },
            "description": (
                "Conditions over this step's response, not session-level "
                "wait/observe expectations."
            ),
            "examples": [
                {
                    "all": [
                        {
                            "path": ["outcome"],
                            "equals": "applied",
                        }
                    ]
                }
            ],
        },
        "postconditionCondition": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {
                "path": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": _MAX_PATH_DEPTH,
                    "items": {
                        "anyOf": [
                            {"type": "string", "minLength": 1},
                            {"type": "integer", "minimum": 0},
                        ]
                    },
                },
                "equals": {
                    "description": "Exact JSON value required at path."
                },
                "equals_export": {"$ref": "#/$defs/exportRef"},
                "exists": {"type": "boolean"},
            },
            "oneOf": [
                {"required": ["equals"]},
                {"required": ["equals_export"]},
                {"required": ["exists"]},
            ],
        },
        "exportSpec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path", "type"],
            "properties": {
                "path": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "anyOf": [
                            {"type": "string"},
                            {"type": "integer", "minimum": 0},
                        ]
                    },
                },
                "type": {
                    "type": "string",
                    "enum": sorted(_EXPORT_TYPES),
                },
            },
        },
        "exportRef": {
            "type": "object",
            "additionalProperties": False,
            "required": ["$export"],
            "properties": {
                "$export": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["step_id", "name", "type"],
                    "properties": {
                        "step_id": {"type": "string", "minLength": 1},
                        "name": {"type": "string", "minLength": 1},
                        "type": {
                            "type": "string",
                            "enum": sorted(_EXPORT_TYPES),
                        },
                    },
                }
            },
        },
    },
}


class MissionValidationError(ValueError):
    """A precise, pre-dispatch mission contract refusal."""

    def __init__(self, path: str, message: str, *, code: str = "invalid") -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.code = code
        self.message = message

    def to_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "code": self.code, "message": self.message}


class MissionResumeError(ValueError):
    """A typed, pre-mutation durable-resume refusal."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": str(self), **copy.deepcopy(self.details)}


@dataclass(frozen=True)
class MissionExportSpec:
    name: str
    value_type: str
    path: Tuple[str | int, ...]


@dataclass(frozen=True)
class MissionStep:
    step_id: str
    platform: str
    request: Dict[str, Any]
    expect: Optional[Dict[str, Any]]
    exports: Tuple[MissionExportSpec, ...]
    reconciles: Tuple[str, ...]
    mutation: bool
    phase: str


@dataclass(frozen=True)
class MissionBudget:
    deadline_seconds: float
    max_steps: int
    max_mutations: int


@dataclass(frozen=True)
class ValidatedMission:
    mission_id: str
    digest: str
    manifest: Dict[str, Any]
    budget: MissionBudget
    evidence_mode: str
    steps: Tuple[MissionStep, ...]
    cleanup: Tuple[MissionStep, ...]


@dataclass(frozen=True)
class MissionValidation:
    valid: bool
    report: Dict[str, Any]
    mission: Optional[ValidatedMission] = None


@dataclass(frozen=True)
class _ExportedValue:
    value_type: str
    value: Any
    step_id: str


@dataclass(frozen=True)
class CompositeChildSend:
    """One child request a composite route sent while serving a mission
    step, as the router reports it to the step's completion sink.

    ``frame_args`` are the arguments of the frame the child receives - after
    the child adapter's own normalization - copied when it was sent, or
    ``None`` when no frame is known: the adapter refused the request before
    any frame (``adapter_refused``) or could not state its frame.
    ``effect_unresolved`` says the child's own answer published execution
    evidence it could not resolve (an unknown invocation or effect, or
    unresolved effects). The completion row the runner keeps for the send
    (``_completion_children``) also counts a child that did not answer as
    leaving its effect unresolved."""

    platform: str
    command: str
    frame_args: Optional[Mapping[str, Any]]
    disposition: str
    effect_unresolved: bool = False


@dataclass(frozen=True)
class _RecoveredStep:
    """An in-flight step's committed completion, restored on resume for the
    ordinary step loop to consume in place of a dispatch."""

    phase: str
    index: int
    receipt: Dict[str, Any]
    exports: Dict[str, _ExportedValue]


class MissionStepCompletion:
    """The runner's completion sink for one durable step dispatch.

    ``MissionRunner`` creates one per dispatched step and hands it to the
    router's step dispatcher as an argument of that one call; it is never
    stored where another request could reach it. A composite route serving
    the step calls ``publish`` once, after composing its whole response and
    before returning it. The sink finalizes the step's receipt by the
    runner's own rules - classification, expectation, typed exports,
    execution evidence, the deadline judged at this moment - and commits it,
    with the child requests the route really sent, as the in-flight step's
    completion record, directly after the step's prepared checkpoint. The
    runner then consumes that same receipt; a resume after a lost response
    consumes the committed record instead, once, without dispatching.

    A route whose evidence cannot support recovery (a child frame it cannot
    state, a mutating child whose effect it never learned) is finalized but
    not committed: its crash stays uncertain. The live receipt's binding
    still keeps every child's row - its own effect and, for a frame no one
    could state, an unknown classification - whichever reason declined it,
    and admission reads those rows. A commit that fails is held in
    ``failure`` and stops the run with the step in flight."""

    def __init__(
        self,
        *,
        finalize: Callable[
            [Response, float], Tuple[Dict[str, Any], Dict[str, _ExportedValue]]
        ],
        commit: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        inflight: Mapping[str, Any],
        prepared: Mapping[str, Any],
        clock: Callable[[], float],
    ) -> None:
        self._finalize = finalize
        self._commit = commit
        self._inflight = copy.deepcopy(dict(inflight))
        self._prepared = {
            "sequence": prepared["sequence"],
            "sha256": prepared["checkpoint_sha256"],
        }
        self._clock = clock
        self._called = False
        self.finalized: Optional[Tuple[Dict[str, Any], Dict[str, _ExportedValue]]] = None
        self.failure: Optional[BaseException] = None

    def publish(
        self,
        *,
        route: str,
        response: Response,
        sends: Sequence[CompositeChildSend],
    ) -> None:
        try:
            if self._called:
                raise MissionCheckpointError(
                    "completion_already_published",
                    "one step dispatch publishes at most one completion",
                )
            self._called = True
            self._publish(route, response, sends)
        except Exception as exc:
            self.failure = exc
            raise

    def _publish(
        self,
        route: str,
        response: Response,
        sends: Sequence[CompositeChildSend],
    ) -> None:
        command = COMPOSITE_COMPLETION_ROUTES.get(route)
        if command is None or command != self._inflight.get("command"):
            raise MissionCheckpointError(
                "completion_route_invalid",
                "the completing route does not serve this step's command",
                route=route if route in COMPOSITE_COMPLETION_ROUTES else None,
            )
        receipt, exports = self._finalize(response, self._clock())
        children, declined = _completion_children(command, sends)
        binding: Dict[str, Any] = {
            "schema": MISSION_COMPOSITE_COMPLETION_SCHEMA,
            "route": route,
            "source": "dispatch",
            "children": children,
        }
        if declined is not None:
            binding["published"] = False
            binding["reason"] = declined
            receipt["composite_completion"] = binding
            self.finalized = (receipt, exports)
            return
        projected = _project_step_receipt(receipt)
        record = {
            "schema": MISSION_COMPOSITE_COMPLETION_SCHEMA,
            "route": route,
            "prepared_checkpoint": dict(self._prepared),
            "children": copy.deepcopy(children),
            "receipt": projected,
            "receipt_sha256": completion_sha256(projected),
        }
        checkpoint = self._commit(
            {**self._inflight, "dispatch_state": "completed", "completion": record}
        )
        binding["published"] = True
        binding["checkpoint"] = {
            "sequence": checkpoint["sequence"],
            "sha256": checkpoint["checkpoint_sha256"],
        }
        binding["completion_sha256"] = completion_sha256(record)
        receipt["composite_completion"] = binding
        self.finalized = (receipt, exports)


class MissionManifestValidator:
    """Validate a mission against the currently negotiated router surface."""

    def __init__(
        self,
        *,
        child_commands: Iterable[str],
        federation_commands: Iterable[str],
    ) -> None:
        self._child_commands = frozenset(str(item) for item in child_commands)
        self._federation_commands = frozenset(
            str(item) for item in federation_commands
        ) | {"status", "windows"}

    def validate(self, manifest: Any) -> MissionValidation:
        try:
            mission = self._validate(manifest)
        except MissionValidationError as exc:
            return MissionValidation(
                valid=False,
                report={
                    "schema": MISSION_MANIFEST_SCHEMA,
                    "status": "invalid",
                    "valid": False,
                    "errors": [exc.to_dict()],
                    "dispatch_allowed": False,
                },
            )
        return MissionValidation(
            valid=True,
            mission=mission,
            report={
                "schema": MISSION_MANIFEST_SCHEMA,
                "status": "valid",
                "valid": True,
                "mission_id": mission.mission_id,
                "manifest_sha256": mission.digest,
                "task_steps": len(mission.steps),
                "cleanup_steps": len(mission.cleanup),
                "mutations": sum(
                    int(step.mutation) for step in mission.steps + mission.cleanup
                ),
                "budget": {
                    "deadline_seconds": mission.budget.deadline_seconds,
                    "max_steps": mission.budget.max_steps,
                    "max_mutations": mission.budget.max_mutations,
                },
                "evidence_mode": mission.evidence_mode,
                "dispatch_allowed": True,
                "errors": [],
            },
        )

    def _validate(self, manifest: Any) -> ValidatedMission:
        root = _require_mapping("manifest", manifest)
        _reject_unknown_keys(
            "manifest",
            root,
            {"schema", "mission_id", "budget", "evidence", "steps", "cleanup"},
        )
        if root.get("schema") != MISSION_MANIFEST_SCHEMA:
            raise MissionValidationError(
                "manifest.schema",
                f"must equal {MISSION_MANIFEST_SCHEMA!r}",
                code="schema_mismatch",
            )
        mission_id = _require_id("manifest.mission_id", root.get("mission_id"))
        budget = self._validate_budget(root.get("budget"))
        evidence = root.get("evidence", {"mode": "structured"})
        evidence_mapping = _require_mapping("manifest.evidence", evidence)
        _reject_unknown_keys(
            "manifest.evidence",
            evidence_mapping,
            {"mode", "controlled_text", "visual_classes"},
        )
        evidence_mode = evidence_mapping.get("mode", "structured")
        if evidence_mode not in MISSION_EVIDENCE_MODES:
            raise MissionValidationError(
                "manifest.evidence.mode",
                f"must be one of {MISSION_EVIDENCE_MODES}",
            )
        controlled_text = evidence_mapping.get("controlled_text", [])
        controlled_items = _require_list(
            "manifest.evidence.controlled_text", controlled_text
        )
        if len(controlled_items) != len(set(item for item in controlled_items if isinstance(item, str))):
            raise MissionValidationError(
                "manifest.evidence.controlled_text", "must contain unique strings"
            )
        for index, item in enumerate(controlled_items):
            if not isinstance(item, str) or not _CONTROLLED_TEXT_RE.fullmatch(item):
                raise MissionValidationError(
                    f"manifest.evidence.controlled_text[{index}]",
                    "must be a controlled uppercase fixture token",
                )
        visual_classes = evidence_mapping.get("visual_classes", [])
        visual_items = _require_list(
            "manifest.evidence.visual_classes", visual_classes
        )
        if visual_items and evidence_mode != "redacted_visual":
            raise MissionValidationError(
                "manifest.evidence.visual_classes",
                "visual classes require evidence mode 'redacted_visual'",
            )
        visual_ids: set[str] = set()
        for index, raw_visual in enumerate(visual_items):
            visual = _require_mapping(
                f"manifest.evidence.visual_classes[{index}]", raw_visual
            )
            _reject_unknown_keys(
                f"manifest.evidence.visual_classes[{index}]",
                visual,
                {"class_id", "kind", "max_bytes", "max_width", "max_height"},
            )
            class_id = _require_id(
                f"manifest.evidence.visual_classes[{index}].class_id",
                visual.get("class_id"),
            )
            if class_id in visual_ids:
                raise MissionValidationError(
                    f"manifest.evidence.visual_classes[{index}].class_id",
                    f"duplicate visual class {class_id!r}",
                )
            visual_ids.add(class_id)
            if visual.get("kind") not in {"crop", "screenshot"}:
                raise MissionValidationError(
                    f"manifest.evidence.visual_classes[{index}].kind",
                    "must be 'crop' or 'screenshot'",
                )
            for key, limit in (
                ("max_bytes", _MAX_VISUAL_BYTES),
                ("max_width", _MAX_VISUAL_DIMENSION),
                ("max_height", _MAX_VISUAL_DIMENSION),
            ):
                value = visual.get(key)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or value <= 0
                    or value > limit
                ):
                    raise MissionValidationError(
                        f"manifest.evidence.visual_classes[{index}].{key}",
                        f"must be an integer from 1 through {limit}",
                    )

        task_items = _require_list("manifest.steps", root.get("steps"))
        cleanup_items = _require_list("manifest.cleanup", root.get("cleanup"))
        if not task_items:
            raise MissionValidationError("manifest.steps", "must not be empty")
        if len(task_items) > _MAX_TASK_STEPS:
            raise MissionValidationError(
                "manifest.steps", f"must contain at most {_MAX_TASK_STEPS} steps"
            )
        if len(cleanup_items) > _MAX_CLEANUP_STEPS:
            raise MissionValidationError(
                "manifest.cleanup",
                f"must contain at most {_MAX_CLEANUP_STEPS} steps",
            )

        known_steps: Dict[str, Dict[str, str]] = {}
        task_ids: set[str] = set()
        steps = self._validate_steps(
            task_items,
            phase="task",
            known_steps=known_steps,
            task_ids=task_ids,
        )
        cleanup = self._validate_steps(
            cleanup_items,
            phase="cleanup",
            known_steps=known_steps,
            task_ids=task_ids,
        )
        normalized = copy.deepcopy(dict(root))
        normalized.setdefault("evidence", {"mode": "structured"})
        digest = _sha256_json(normalized)
        return ValidatedMission(
            mission_id=mission_id,
            digest=digest,
            manifest=normalized,
            budget=budget,
            evidence_mode=str(evidence_mode),
            steps=tuple(steps),
            cleanup=tuple(cleanup),
        )

    def _validate_budget(self, value: Any) -> MissionBudget:
        budget = _require_mapping("manifest.budget", value)
        _reject_unknown_keys(
            "manifest.budget",
            budget,
            {"deadline_seconds", "max_steps", "max_mutations"},
        )
        missing = [
            key
            for key in ("deadline_seconds", "max_steps", "max_mutations")
            if key not in budget
        ]
        if missing:
            raise MissionValidationError(
                "manifest.budget", f"missing required fields {missing}"
            )
        seconds = budget["deadline_seconds"]
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            raise MissionValidationError(
                "manifest.budget.deadline_seconds", "must be a finite number"
            )
        deadline_seconds = float(seconds)
        if (
            not math.isfinite(deadline_seconds)
            or deadline_seconds <= 0
            or deadline_seconds > _MAX_DEADLINE_SECONDS
        ):
            raise MissionValidationError(
                "manifest.budget.deadline_seconds",
                f"must be > 0 and <= {_MAX_DEADLINE_SECONDS}",
            )
        max_steps = _require_nonnegative_int(
            "manifest.budget.max_steps", budget["max_steps"]
        )
        max_mutations = _require_nonnegative_int(
            "manifest.budget.max_mutations", budget["max_mutations"]
        )
        if max_steps > _MAX_TASK_STEPS + _MAX_CLEANUP_STEPS:
            raise MissionValidationError(
                "manifest.budget.max_steps",
                f"must be <= {_MAX_TASK_STEPS + _MAX_CLEANUP_STEPS}",
            )
        if max_mutations > _MAX_TASK_STEPS + _MAX_CLEANUP_STEPS:
            raise MissionValidationError(
                "manifest.budget.max_mutations",
                f"must be <= {_MAX_TASK_STEPS + _MAX_CLEANUP_STEPS}",
            )
        return MissionBudget(deadline_seconds, max_steps, max_mutations)

    def _validate_steps(
        self,
        values: Sequence[Any],
        *,
        phase: str,
        known_steps: Dict[str, Dict[str, str]],
        task_ids: set[str],
    ) -> list[MissionStep]:
        validated: list[MissionStep] = []
        for index, value in enumerate(values):
            base = f"manifest.{phase if phase == 'cleanup' else 'steps'}[{index}]"
            step = _require_mapping(base, value)
            _reject_unknown_keys(
                base,
                step,
                {"step_id", "platform", "request", "expect", "exports", "reconciles"},
            )
            step_id = _require_id(f"{base}.step_id", step.get("step_id"))
            if step_id in known_steps:
                raise MissionValidationError(
                    f"{base}.step_id", f"duplicate step id {step_id!r}"
                )
            platform = step.get("platform")
            if platform not in MISSION_PLATFORMS:
                raise MissionValidationError(
                    f"{base}.platform", f"must be one of {MISSION_PLATFORMS}"
                )
            request = self._validate_request(
                f"{base}.request", step.get("request"), str(platform), known_steps
            )
            expect = self._validate_expect(
                f"{base}.expect", step.get("expect"), known_steps
            )
            exports = self._validate_exports(f"{base}.exports", step.get("exports"))
            self._validate_step_proof_requirements(
                base,
                request=request,
                expect=expect,
                exports=exports,
            )
            reconciles = self._validate_reconciles(
                f"{base}.reconciles",
                step.get("reconciles"),
                task_ids,
                phase=phase,
            )
            known_steps[step_id] = {
                spec.name: spec.value_type for spec in exports
            }
            if phase == "task":
                task_ids.add(step_id)
            validated.append(
                MissionStep(
                    step_id=step_id,
                    platform=str(platform),
                    request=request,
                    expect=expect,
                    exports=exports,
                    reconciles=reconciles,
                    mutation=_request_is_mutation(
                        str(request["command"]),
                        request,
                    ),
                    phase=phase,
                )
            )
        return validated

    @staticmethod
    def _validate_step_proof_requirements(
        path: str,
        *,
        request: Mapping[str, Any],
        expect: Mapping[str, Any] | None,
        exports: Sequence[MissionExportSpec],
    ) -> None:
        command = str(request.get("command") or "")
        if command == "type" and request.get("submit") is not None:
            if expect is None:
                raise MissionValidationError(
                    f"{path}.expect",
                    "submitted type requires a mission response postcondition",
                    code="postcondition_required",
                )
        request_expect = request.get("expect")
        if (
            command == "wait_for"
            and isinstance(request_expect, Mapping)
            and "export_completed" in request_expect
            and not exports
        ):
            raise MissionValidationError(
                f"{path}.exports",
                "export_completed wait requires a typed export declaration",
                code="typed_export_required",
            )


    def _validate_request(
        self,
        path: str,
        value: Any,
        platform: str,
        known_steps: Mapping[str, Mapping[str, str]],
    ) -> Dict[str, Any]:
        request = _require_mapping(path, value)
        command = request.get("command")
        if not isinstance(command, str) or not command:
            raise MissionValidationError(f"{path}.command", "must be a non-empty string")
        if command in MISSION_COMMANDS or command in {"close", "hello"}:
            raise MissionValidationError(
                f"{path}.command",
                f"command {command!r} cannot be nested inside a mission",
                code="recursive_or_lifecycle_command",
            )
        reserved = sorted(
            key
            for key in request
            if key in {"id", "client_protocol", "deadline_mono", "transport"}
        )
        if reserved:
            raise MissionValidationError(
                path,
                f"request correlation/provenance fields are runner-owned: {reserved}",
                code="runner_owned_field",
            )
        if platform == "federation":
            if command not in self._federation_commands:
                raise MissionValidationError(
                    f"{path}.command",
                    f"{command!r} is not a router-owned federation command",
                    code="wrong_platform",
                )
        else:
            if command not in self._child_commands:
                raise MissionValidationError(
                    f"{path}.command",
                    f"{command!r} is not negotiated by both child sessions",
                    code="unsupported_command",
                )
            if command in self._federation_commands:
                raise MissionValidationError(
                    f"{path}.command",
                    f"router-owned command {command!r} requires platform 'federation'",
                    code="wrong_platform",
                )
            requested_platform = request.get("platform")
            if requested_platform is not None and requested_platform != platform:
                raise MissionValidationError(
                    f"{path}.platform",
                    "request platform must match the enclosing mission step",
                    code="wrong_platform",
                )
        _validate_json_value(path, request, known_steps=known_steps)
        return copy.deepcopy(dict(request))

    def _validate_expect(
        self,
        path: str,
        value: Any,
        known_steps: Mapping[str, Mapping[str, str]],
    ) -> Optional[Dict[str, Any]]:
        if value is None:
            return None
        expect = _require_mapping(path, value)
        _reject_unknown_keys(path, expect, {"all"})
        conditions = _require_list(f"{path}.all", expect.get("all"))
        if not conditions:
            raise MissionValidationError(f"{path}.all", "must not be empty")
        for index, item in enumerate(conditions):
            condition_path = f"{path}.all[{index}]"
            condition = _require_mapping(condition_path, item)
            _reject_unknown_keys(
                condition_path,
                condition,
                {"path", "equals", "equals_export", "exists"},
            )
            _validate_path(f"{condition_path}.path", condition.get("path"))
            comparators = [
                name
                for name in ("equals", "equals_export", "exists")
                if name in condition
            ]
            if len(comparators) != 1:
                raise MissionValidationError(
                    condition_path,
                    "requires exactly one of equals, equals_export, or exists",
                )
            if "equals_export" in condition:
                _validate_export_reference(
                    f"{condition_path}.equals_export",
                    condition["equals_export"],
                    known_steps,
                )
            elif "exists" in condition and not isinstance(condition["exists"], bool):
                raise MissionValidationError(
                    f"{condition_path}.exists", "must be a boolean"
                )
            elif "equals" in condition:
                _validate_json_value(
                    f"{condition_path}.equals",
                    condition["equals"],
                    known_steps={},
                    allow_export_reference=False,
                )
        return copy.deepcopy(dict(expect))

    def _validate_exports(
        self, path: str, value: Any
    ) -> Tuple[MissionExportSpec, ...]:
        if value is None:
            return ()
        exports = _require_mapping(path, value)
        specs: list[MissionExportSpec] = []
        for name, raw_spec in exports.items():
            export_name = _require_id(f"{path}.{name}", name)
            spec = _require_mapping(f"{path}.{name}", raw_spec)
            _reject_unknown_keys(f"{path}.{name}", spec, {"path", "type"})
            value_type = spec.get("type")
            if value_type not in _EXPORT_TYPES:
                raise MissionValidationError(
                    f"{path}.{name}.type", f"must be one of {sorted(_EXPORT_TYPES)}"
                )
            value_path = _validate_path(f"{path}.{name}.path", spec.get("path"))
            specs.append(MissionExportSpec(export_name, str(value_type), value_path))
        return tuple(specs)

    @staticmethod
    def _validate_reconciles(
        path: str,
        value: Any,
        task_ids: set[str],
        *,
        phase: str,
    ) -> Tuple[str, ...]:
        if value is None:
            return ()
        if phase != "task":
            raise MissionValidationError(path, "cleanup steps cannot reconcile task steps")
        items = _require_list(path, value)
        reconciles: list[str] = []
        for index, item in enumerate(items):
            step_id = _require_id(f"{path}[{index}]", item)
            if step_id not in task_ids:
                raise MissionValidationError(
                    f"{path}[{index}]", "must name an earlier task step"
                )
            if step_id in reconciles:
                raise MissionValidationError(
                    f"{path}[{index}]", f"duplicate reconciliation {step_id!r}"
                )
            reconciles.append(step_id)
        return tuple(reconciles)


class MissionRunner:
    """Execute and durably resume missions through a router-owned dispatcher."""

    def __init__(
        self,
        *,
        dispatch: Callable[[Request], Response],
        protocol: int,
        child_commands: Iterable[str],
        federation_commands: Iterable[str],
        clock: Callable[[], float] = time.monotonic,
        checkpoint_root: str | Path | None = None,
        authority_probe: Optional[Callable[[bool], Mapping[str, Any]]] = None,
        request_reconciler: Optional[
            Callable[[str, str], Mapping[str, Any]]
        ] = None,
        child_request_identity: Optional[
            Callable[[Request], Optional[Mapping[str, Any]]]
        ] = None,
        completion_dispatch: Optional[
            Callable[[Request, "MissionStepCompletion"], Response]
        ] = None,
    ) -> None:
        self._dispatch = dispatch
        # The router's step dispatcher: ``dispatch`` plus this runner's own
        # completion sink for the one step it serves. Durable runs dispatch
        # steps through it; a composite route commits its completion there.
        self._completion_dispatch = completion_dispatch
        self._protocol = int(protocol)
        self._clock = clock
        self._validator = MissionManifestValidator(
            child_commands=child_commands,
            federation_commands=federation_commands,
        )
        self._checkpoint_root = (
            Path(checkpoint_root).expanduser().resolve(strict=False)
            if checkpoint_root is not None
            else None
        )
        self._authority_probe = authority_probe
        self._request_reconciler = request_reconciler
        # What the router forwards to a child for one step request, as the
        # child journals it. Reconciliation binds journal evidence to it.
        self._child_request_identity = child_request_identity
        # A bounded display cache and its selector: what ``status`` shows.
        # Neither is admission input (D2): reads may select and evict here
        # without arming or clearing anything.
        self._runs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._latest_run_id: Optional[str] = None
        # The admission domain and its executor lease: the
        # checkpoint root shared by every participating process, or this
        # runner's own process-local context.
        self._domain: "CheckpointRootMissionDomain | ProcessLocalMissionDomain" = (
            CheckpointRootMissionDomain(self._checkpoint_root)
            if self._checkpoint_root is not None
            else ProcessLocalMissionDomain()
        )
        self._lock = threading.RLock()
        # Live views of executions that stopped without a durable
        # resolution: never evicted, superseded only by the run's next
        # live state.
        self._interrupted: Dict[str, Dict[str, Any]] = {}
        # The checkpoint whose commit failed, per run, until the run's
        # boundary reads it.
        self._persistence_failures: Dict[str, Dict[str, Any]] = {}
        # The step each execution dispatched whose receipt is not yet
        # acknowledged as committed (or, process-local, recorded).
        self._dispatching: Dict[str, Dict[str, Any]] = {}
        # Process-local admission facts: the unresolved runs of a runner
        # without a root, kept apart from the evictable display cache.
        self._unresolved_local: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    @property
    def durable(self) -> bool:
        return self._checkpoint_root is not None

    def validate(self, manifest: Any) -> MissionValidation:
        return self._validator.validate(manifest)

    def run(
        self,
        manifest: Any,
        *,
        transport: str = Transport.IN_PROCESS.value,
    ) -> Dict[str, Any]:
        mission = self._validated_mission(manifest)
        if self._checkpoint_root is not None and self._authority_probe is None:
            raise MissionResumeError(
                "authority_probe_unavailable",
                "durable mission_run requires a runtime authority probe",
            )
        # The mission context is owned before admission is decided, and
        # both precede the run's effect-capable preflight; the lease holds
        # until this run returns or unwinds.
        release = self._acquire_domain(recovery=False)
        try:
            self._admit_new_mission()
            return self._run_admitted(mission, transport=transport)
        finally:
            release()

    def _run_admitted(
        self,
        mission: ValidatedMission,
        *,
        transport: str,
    ) -> Dict[str, Any]:
        run_id = f"mission-run:{uuid.uuid4().hex}"
        started = self._clock()
        state = self._new_state(mission, run_id, started)
        journal: MissionCheckpointJournal | None = None
        runtime: Dict[str, Any] = {
            "protocol": self._protocol,
            "durable_authority": False,
        }
        if self._checkpoint_root is not None:
            runtime = self._snapshot_authority(fresh=True)
            if runtime.get("ok") is not True:
                raise MissionResumeError(
                    "runtime_preflight_failed",
                    "durable mission runtime preflight failed before dispatch",
                    runtime=runtime,
                )
        live = state
        try:
            if self._checkpoint_root is not None:
                journal = MissionCheckpointJournal(
                    self._checkpoint_root,
                    run_id=run_id,
                    mission_id=mission.mission_id,
                    manifest_sha256=mission.digest,
                    create=True,
                )
                state["runtime"] = copy.deepcopy(runtime)
                self._persist(
                    state,
                    journal,
                    runtime=runtime,
                    reason="run_started",
                )
            self._remember_run(run_id, state)
            live = self._continue(
                mission,
                state,
                journal=journal,
                runtime=runtime,
                transport=transport,
            )
            result = self._seal_completed_proof(mission, live, journal, runtime)
        except BaseException as exc:
            error = self._interrupted_by(run_id, live, exc)
            if error is exc:
                raise
            raise error from exc
        self._settle_local(run_id, result)
        return result

    def resume(
        self,
        manifest: Any,
        *,
        run_id: str,
        transport: str = Transport.IN_PROCESS.value,
    ) -> Dict[str, Any]:
        if self._checkpoint_root is None:
            raise MissionResumeError(
                "durability_unavailable",
                "mission_resume requires a configured durable checkpoint root",
            )
        if self._authority_probe is None:
            raise MissionResumeError(
                "authority_probe_unavailable",
                "mission_resume requires a fresh runtime authority probe",
            )
        mission = self._validated_mission(manifest)
        # Recovery is authorized work, under exclusive ownership (D2): no
        # durable reopening, effect-capable preflight or settlement happens
        # while another executor - this run's own, or any other - owns the
        # mission context.
        release = self._acquire_domain(recovery=True)
        try:
            return self._resume_owned(mission, run_id=run_id, transport=transport)
        finally:
            release()

    def _resume_owned(
        self,
        mission: ValidatedMission,
        *,
        run_id: str,
        transport: str,
    ) -> Dict[str, Any]:
        assert self._checkpoint_root is not None
        try:
            loaded = MissionCheckpointJournal.load(self._checkpoint_root, run_id)
        except MissionCheckpointError as exc:
            raise MissionResumeError(
                exc.code,
                str(exc),
                checkpoint=exc.to_dict(),
            ) from exc
        if loaded.mission_id != mission.mission_id:
            raise MissionResumeError(
                "mission_id_drift",
                "resume manifest mission_id differs from the checkpoint",
                expected=loaded.mission_id,
                actual=mission.mission_id,
            )
        if loaded.manifest_sha256 != mission.digest:
            raise MissionResumeError(
                "manifest_digest_drift",
                "resume manifest bytes differ from the checkpointed contract",
                expected_sha256=loaded.manifest_sha256,
                actual_sha256=mission.digest,
            )

        state = copy.deepcopy(loaded.state)
        terminal = str(state.get("mission_outcome") or "")
        status = str(state.get("status") or "")
        if status == "completed" and "proof_bundle" not in state:
            journal = MissionCheckpointJournal(self._checkpoint_root, run_id=run_id)
            try:
                return self._seal_completed_proof(
                    mission,
                    state,
                    journal,
                    loaded.runtime,
                )
            except BaseException as exc:
                error = self._interrupted_by(run_id, state, exc)
                if error is exc:
                    raise
                raise error from exc
        if terminal in {"unknown", "ambiguous"}:
            raise MissionResumeError(
                "terminal_uncertainty",
                f"mission outcome {terminal!r} is terminal and cannot be resumed",
                run_id=run_id,
            )
        if status == "completed":
            raise MissionResumeError(
                "mission_completed",
                "a completed mission cannot be resumed",
                run_id=run_id,
                mission_outcome=terminal,
            )

        current_runtime = self._snapshot_authority(fresh=True)
        preflight = _compare_resume_authority(loaded.runtime, current_runtime)
        if not preflight["ok"]:
            raise MissionResumeError(
                "resume_preflight_failed",
                "fresh runtime, child, attachment, or resource authority drifted",
                preflight=preflight,
            )
        journal = MissionCheckpointJournal(
            self._checkpoint_root,
            run_id=run_id,
        )
        state["runtime"] = copy.deepcopy(current_runtime)
        state["recovery_outcome"] = (
            "verified" if preflight["recovery"] else "not_required"
        )
        state["resume_count"] = int(state.get("resume_count", 0)) + 1
        state["resume_preflight"] = preflight
        state["status"] = "running"
        state["mission_outcome"] = "running"

        exported = _restore_exports(state)
        inflight = loaded.inflight
        state["stopped_at"] = None
        recovered: Optional[_RecoveredStep] = None
        live = state
        # Until the resume commits or dispatches anything, a refusal leaves
        # the run exactly as it was; after that, a stop is an interruption.
        begun = False
        try:
            if inflight is not None:
                # Source precedence: an in-flight step that carries a
                # completion record is settled by that record alone -
                # restored when it binds, terminally unknown when it does
                # not - and its child journals are not consulted. Without
                # one, the child-journal binding decides, unchanged.
                settled = (
                    self._recover_completed_inflight(
                        mission,
                        state,
                        inflight,
                        loaded=loaded,
                        exported=exported,
                    )
                    if carries_completion(inflight)
                    else self._reconcile_inflight(
                        mission,
                        state,
                        inflight,
                        exported=exported,
                    )
                )
                if isinstance(settled, _RecoveredStep):
                    recovered = settled
                else:
                    synthetic = settled
                    phase = str(inflight.get("phase"))
                    index = int(inflight.get("index", -1))
                    step = self._step_at(mission, phase, index)
                    self._record_step(state, step, synthetic)
                    self._advance_after_receipt(
                        mission,
                        state,
                        step,
                        synthetic,
                        reconciled_inflight="composite_completion" not in synthetic,
                    )
                    runtime = self._snapshot_authority(fresh=True)
                    state["runtime"] = copy.deepcopy(runtime)
                    begun = True
                    self._persist(
                        state,
                        journal,
                        runtime=runtime,
                        reason="inflight_reconciled",
                        step_receipt=synthetic,
                    )
                    if synthetic["outcome"] in {"unknown", "ambiguous"}:
                        self._finish_terminal_uncertainty(state)
                        self._persist(
                            state,
                            journal,
                            runtime=runtime,
                            reason="terminal_uncertainty",
                        )
                        self._remember_run(run_id, state)
                        return self._seal_completed_proof(
                            mission, state, journal, runtime
                        )

            if recovered is None:
                self._validate_resume_pointer(mission, state, exported)
            begun = True
            self._remember_run(run_id, state)
            live = self._continue(
                mission,
                state,
                journal=journal,
                runtime=current_runtime,
                transport=transport,
                recovered=recovered,
            )
            return self._seal_completed_proof(
                mission, live, journal, current_runtime
            )
        except BaseException as exc:
            if not begun:
                raise
            error = self._interrupted_by(run_id, live, exc)
            if error is exc:
                raise
            raise error from exc

    def status(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        """A run's receipt for display: the named run, or this runner's
        latest execution. Reads are policy-neutral (D2): nothing here is
        admission input, and a durable cache-miss load is retained for
        display without becoming the latest execution. A run whose execution
        stopped without a durable resolution reads as ``interrupted``, with
        what this process knew when it stopped."""
        with self._lock:
            selected = run_id or self._latest_run_id
            if selected is None:
                return {
                    "schema": MISSION_RECEIPT_SCHEMA,
                    "status": "idle",
                    "run_id": None,
                    "durable": self.durable,
                    "resume_supported": self.durable,
                    "retained_runs": len(self._runs),
                }
            interrupted = self._interrupted.get(selected)
            if interrupted is not None:
                result = copy.deepcopy(interrupted)
                result["retained_runs"] = len(self._runs)
                return result
            state = self._runs.get(selected)
        if state is None and self._checkpoint_root is not None:
            try:
                loaded = MissionCheckpointJournal.load(
                    self._checkpoint_root,
                    selected,
                )
            except MissionCheckpointError as exc:
                return {
                    "schema": MISSION_RECEIPT_SCHEMA,
                    "status": (
                        "not_found"
                        if exc.code == "missing_checkpoint_file"
                        else "checkpoint_refused"
                    ),
                    "run_id": selected,
                    "durable": True,
                    "resume_supported": True,
                    "checkpoint_error": exc.to_dict(),
                    "retained_runs": len(self._runs),
                }
            state = copy.deepcopy(loaded.state)
            state["checkpoint"] = {
                "sequence": loaded.sequence,
                "checkpoint": str(loaded.checkpoint_path),
                "checkpoint_sha256": loaded.checkpoint_sha256,
                "latest": str(loaded.run_path / "latest.json"),
                "step_receipt_count": len(loaded.step_receipts),
                "checkpoint_count": loaded.checkpoint_count,
            }
            self._remember_run(selected, state, select=False)
        if state is None:
            return {
                "schema": MISSION_RECEIPT_SCHEMA,
                "status": "not_found",
                "run_id": selected,
                "durable": self.durable,
                "resume_supported": self.durable,
                "retained_runs": len(self._runs),
            }
        result = copy.deepcopy(state)
        result["retained_runs"] = len(self._runs)
        return result

    def _validated_mission(self, manifest: Any) -> ValidatedMission:
        if isinstance(manifest, ValidatedMission):
            return manifest
        validation = self.validate(manifest)
        if not validation.valid or validation.mission is None:
            error = validation.report["errors"][0]
            raise MissionValidationError(
                error["path"],
                error["message"],
                code=error["code"],
            )
        return validation.mission

    def _new_state(
        self,
        mission: ValidatedMission,
        run_id: str,
        started: float,
    ) -> Dict[str, Any]:
        deadline = started + mission.budget.deadline_seconds
        durable = self._checkpoint_root is not None
        return {
            "schema": MISSION_RECEIPT_SCHEMA,
            "run_id": run_id,
            "mission_id": mission.mission_id,
            "manifest_sha256": mission.digest,
            "status": "running",
            "phase": "task",
            "task_outcome": "pending",
            "recovery_outcome": "not_required",
            "cleanup_outcome": "pending",
            "evidence_outcome": "pending",
            "privacy_outcome": "pending",
            "mission_outcome": "running",
            "started_mono": started,
            "deadline_mono": deadline,
            "task_steps": [],
            "cleanup_steps": [],
            "task_attempts": [],
            "cleanup_attempts": [],
            "exports": {},
            "cleanup_liabilities": [],
            "budget": {
                "deadline_seconds": mission.budget.deadline_seconds,
                "max_steps": mission.budget.max_steps,
                "max_mutations": mission.budget.max_mutations,
                "steps_dispatched": 0,
                "mutations_dispatched": 0,
            },
            "next_task_index": 0,
            "next_cleanup_index": 0,
            "stopped_at": None,
            "next_step": mission.steps[0].step_id if mission.steps else None,
            "resume_supported": durable,
            "durable": durable,
            "execution_persisted": durable,
            "evidence": {"mode": mission.evidence_mode, "persisted": False},
            "resume_count": 0,
        }

    def _continue(
        self,
        mission: ValidatedMission,
        state: Dict[str, Any],
        *,
        journal: MissionCheckpointJournal | None,
        runtime: Mapping[str, Any],
        transport: str,
        recovered: Optional[_RecoveredStep] = None,
    ) -> Dict[str, Any]:
        run_id = str(state["run_id"])
        exported = _restore_exports(state)
        unresolved_applied = _restore_unresolved_applied(state)
        current_runtime = copy.deepcopy(dict(runtime))
        if recovered is not None:
            pointer = (
                "next_task_index" if recovered.phase == "task" else "next_cleanup_index"
            )
            if (
                state.get("phase") != recovered.phase
                or int(state.get(pointer, -1)) != recovered.index
            ):
                raise MissionResumeError(
                    "inflight_pointer_drift",
                    "the completed in-flight step is not the checkpoint's next step",
                    phase=recovered.phase,
                    index=recovered.index,
                )

        if state.get("phase") == "task":
            index = int(state.get("next_task_index", 0))
            while index < len(mission.steps):
                step = mission.steps[index]
                if recovered is not None and (recovered.phase, recovered.index) == (
                    "task",
                    index,
                ):
                    # The committed completion IS this step's receipt: the
                    # ordinary loop consumes it once, and nothing dispatches.
                    receipt = recovered.receipt
                    self._apply_step_outputs(
                        state, step, receipt, recovered.exports, exported
                    )
                    recovered = None
                else:
                    receipt = self._execute_step(
                        mission,
                        run_id,
                        step,
                        index=index,
                        deadline=float(state["deadline_mono"]),
                        exported=exported,
                        state=state,
                        transport=transport,
                        before_dispatch=(
                            (
                                lambda inflight: self._persist(
                                    state,
                                    journal,
                                    runtime=current_runtime,
                                    reason="before_dispatch",
                                    inflight=inflight,
                                )
                            )
                            if journal is not None
                            else None
                        ),
                        after_completion=(
                            (
                                lambda inflight: self._persist(
                                    state,
                                    journal,
                                    runtime=current_runtime,
                                    reason="dispatch_completed",
                                    inflight=inflight,
                                )
                            )
                            if journal is not None
                            else None
                        ),
                    )
                outcome = str(receipt["outcome"])
                if outcome == "applied":
                    unresolved_applied.add(step.step_id)
                elif outcome == "verified":
                    for reconciled in step.reconciles:
                        if reconciled in unresolved_applied:
                            unresolved_applied.remove(reconciled)
                            receipt.setdefault("reconciled_steps", []).append(reconciled)
                self._record_step(state, step, receipt)
                if journal is None:
                    self._settle_dispatch(run_id)
                self._sync_exports(state, exported)
                self._advance_after_receipt(mission, state, step, receipt)
                if journal is not None:
                    current_runtime = self._snapshot_authority(fresh=True)
                    state["runtime"] = copy.deepcopy(current_runtime)
                    self._persist(
                        state,
                        journal,
                        runtime=current_runtime,
                        reason="step_finished",
                        step_receipt=receipt,
                    )
                    self._settle_dispatch(run_id)
                    if current_runtime.get("ok") is not True:
                        self._finish_terminal_uncertainty(state)
                        state["runtime_authority_error"] = copy.deepcopy(
                            current_runtime.get("errors") or []
                        )
                        self._persist(
                            state,
                            journal,
                            runtime=current_runtime,
                            reason="runtime_authority_lost",
                        )
                        self._remember_run(run_id, state)
                        return copy.deepcopy(state)
                self._remember_run(run_id, state)

                if outcome == "not_applied":
                    state["task_outcome"] = "not_applied"
                    state["status"] = "paused"
                    state["mission_outcome"] = "not_applied"
                    state["stopped_at"] = step.step_id
                    state["next_step"] = step.step_id
                    self._complete_timing(state)
                    if journal is not None:
                        self._persist(
                            state,
                            journal,
                            runtime=current_runtime,
                            reason="retryable_pause",
                        )
                    self._remember_run(run_id, state)
                    return copy.deepcopy(state)
                if outcome not in {"verified", "applied"}:
                    state["task_outcome"] = outcome
                    state["stopped_at"] = step.step_id
                    state["phase"] = "cleanup"
                    state["next_step"] = (
                        mission.cleanup[int(state["next_cleanup_index"])].step_id
                        if int(state["next_cleanup_index"]) < len(mission.cleanup)
                        else None
                    )
                    break
                index = int(state["next_task_index"])

            if int(state.get("next_task_index", 0)) >= len(mission.steps):
                if unresolved_applied:
                    state["task_outcome"] = "applied"
                    state["unreconciled_applied_steps"] = sorted(unresolved_applied)
                else:
                    state["task_outcome"] = "verified"
                    state.pop("unreconciled_applied_steps", None)
                state["phase"] = "cleanup"
                state["next_step"] = (
                    mission.cleanup[int(state["next_cleanup_index"])].step_id
                    if int(state["next_cleanup_index"]) < len(mission.cleanup)
                    else None
                )

        cleanup_terminal: Optional[str] = None
        cleanup_index = int(state.get("next_cleanup_index", 0))
        while cleanup_index < len(mission.cleanup):
            step = mission.cleanup[cleanup_index]
            if recovered is not None and (recovered.phase, recovered.index) == (
                "cleanup",
                cleanup_index,
            ):
                receipt = recovered.receipt
                self._apply_step_outputs(
                    state, step, receipt, recovered.exports, exported
                )
                recovered = None
            else:
                receipt = self._execute_step(
                    mission,
                    run_id,
                    step,
                    index=cleanup_index,
                    deadline=float(state["deadline_mono"]),
                    exported=exported,
                    state=state,
                    transport=transport,
                    before_dispatch=(
                        (
                            lambda inflight: self._persist(
                                state,
                                journal,
                                runtime=current_runtime,
                                reason="before_cleanup_dispatch",
                                inflight=inflight,
                            )
                        )
                        if journal is not None
                        else None
                    ),
                    after_completion=(
                        (
                            lambda inflight: self._persist(
                                state,
                                journal,
                                runtime=current_runtime,
                                reason="cleanup_dispatch_completed",
                                inflight=inflight,
                            )
                        )
                        if journal is not None
                        else None
                    ),
                )
            self._record_step(state, step, receipt)
            if journal is None:
                self._settle_dispatch(run_id)
            outcome = str(receipt["outcome"])
            self._sync_exports(state, exported)
            self._advance_after_receipt(mission, state, step, receipt)
            if journal is not None:
                current_runtime = self._snapshot_authority(fresh=True)
                state["runtime"] = copy.deepcopy(current_runtime)
                self._persist(
                    state,
                    journal,
                    runtime=current_runtime,
                    reason="cleanup_step_finished",
                    step_receipt=receipt,
                )
                self._settle_dispatch(run_id)
                if current_runtime.get("ok") is not True:
                    self._finish_terminal_uncertainty(state)
                    state["runtime_authority_error"] = copy.deepcopy(
                        current_runtime.get("errors") or []
                    )
                    self._persist(
                        state,
                        journal,
                        runtime=current_runtime,
                        reason="cleanup_runtime_authority_lost",
                    )
                    self._remember_run(run_id, state)
                    return copy.deepcopy(state)
            self._remember_run(run_id, state)
            if outcome == "not_applied":
                state["cleanup_outcome"] = "not_applied"
                state["status"] = "paused"
                state["mission_outcome"] = "not_applied"
                state["stopped_at"] = step.step_id
                state["next_step"] = step.step_id
                self._complete_timing(state)
                if journal is not None:
                    self._persist(
                        state,
                        journal,
                        runtime=current_runtime,
                        reason="cleanup_retryable_pause",
                    )
                self._remember_run(run_id, state)
                return copy.deepcopy(state)
            if outcome != "verified" and cleanup_terminal is None:
                cleanup_terminal = outcome
            if outcome in {"unknown", "ambiguous", "budget_exhausted"}:
                break
            cleanup_index = int(state["next_cleanup_index"])

        outstanding = [
            item
            for item in state["cleanup_liabilities"]
            if item["status"] == "outstanding"
        ]
        if cleanup_terminal is not None:
            state["cleanup_outcome"] = cleanup_terminal
        elif outstanding:
            state["cleanup_outcome"] = "failed"
        elif mission.cleanup or state["cleanup_liabilities"]:
            state["cleanup_outcome"] = "verified"
        else:
            state["cleanup_outcome"] = "not_required"
        state["evidence_outcome"] = "verified"
        state["privacy_outcome"] = "verified"
        state["mission_outcome"] = _derive_mission_outcome(state)
        state["status"] = "completed"
        state["phase"] = "completed"
        state["next_step"] = None
        self._sync_exports(state, exported)
        self._complete_timing(state)
        if journal is not None:
            self._persist(
                state,
                journal,
                runtime=current_runtime,
                reason="run_completed",
            )
        self._remember_run(run_id, state)
        return copy.deepcopy(state)

    def _execute_step(
        self,
        mission: ValidatedMission,
        run_id: str,
        step: MissionStep,
        *,
        index: int,
        deadline: float,
        exported: Dict[Tuple[str, str], _ExportedValue],
        state: Dict[str, Any],
        transport: str,
        before_dispatch: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]] = None,
        after_completion: Optional[
            Callable[[Mapping[str, Any]], Mapping[str, Any]]
        ] = None,
    ) -> Dict[str, Any]:
        request_id = _request_id(run_id, step.step_id)
        now = self._clock()
        budget = state["budget"]
        boundary = None
        if now >= deadline:
            boundary = "deadline"
        elif budget["steps_dispatched"] >= mission.budget.max_steps:
            boundary = "max_steps"
        elif (
            step.mutation
            and budget["mutations_dispatched"] >= mission.budget.max_mutations
        ):
            boundary = "max_mutations"
        if boundary is not None:
            return {
                "schema": MISSION_STEP_SCHEMA,
                "phase": step.phase,
                "index": index,
                "step_id": step.step_id,
                "platform": step.platform,
                "command": step.request["command"],
                "request_id": request_id,
                "request_sha256": _sha256_json(step.request),
                "mutation": step.mutation,
                "dispatched": False,
                "outcome": "budget_exhausted",
                "budget_boundary": boundary,
                "exports": {},
            }

        try:
            request_payload = _interpolate(step.request, exported)
        except MissionValidationError as exc:
            return {
                "schema": MISSION_STEP_SCHEMA,
                "phase": step.phase,
                "index": index,
                "step_id": step.step_id,
                "platform": step.platform,
                "command": step.request["command"],
                "request_id": request_id,
                "request_sha256": _sha256_json(step.request),
                "mutation": step.mutation,
                "dispatched": False,
                "outcome": "refused",
                "error": {
                    "type": "MissionInterpolationError",
                    "message": str(exc),
                },
                "exports": {},
            }

        command = str(request_payload.pop("command"))
        if step.platform != "federation":
            request_payload["platform"] = step.platform
        request_sha256 = _sha256_json({"command": command, **request_payload})
        child_request = Request(
            command=command,
            args=request_payload,
            id=request_id,
            deadline_mono=deadline,
            transport=transport,
        )
        budget["steps_dispatched"] += 1
        if step.mutation:
            budget["mutations_dispatched"] += 1
        inflight = {
            "schema": MISSION_STEP_SCHEMA,
            "phase": step.phase,
            "index": index,
            "step_id": step.step_id,
            "platform": step.platform,
            "command": command,
            "request_id": request_id,
            "request_sha256": request_sha256,
            "mutation": step.mutation,
            "dispatch_state": "prepared",
        }
        prepared = before_dispatch(inflight) if before_dispatch is not None else None
        # From here the step may reach its child; its receipt settles this.
        self._note_dispatch(run_id, inflight)
        dispatched_at = self._clock()

        def finalize(
            response: Response,
            completed_at: float,
        ) -> Tuple[Dict[str, Any], Dict[str, _ExportedValue]]:
            return _finalize_step_receipt(
                step,
                index=index,
                command=command,
                request_id=request_id,
                request_sha256=request_sha256,
                request_payload=request_payload,
                response=response,
                deadline=deadline,
                dispatched_at=dispatched_at,
                completed_at=completed_at,
                exported=exported,
            )

        # A durable step dispatched through the router's step dispatcher
        # carries this step's own completion sink, as an argument of this
        # one call (see ``MissionStepCompletion``).
        completion_dispatch = self._completion_dispatch
        completion = (
            MissionStepCompletion(
                finalize=finalize,
                commit=after_completion,
                inflight=inflight,
                prepared=prepared,
                clock=self._clock,
            )
            if after_completion is not None
            and isinstance(prepared, Mapping)
            and completion_dispatch is not None
            else None
        )
        try:
            if completion is not None and completion_dispatch is not None:
                response = completion_dispatch(child_request, completion)
            else:
                response = self._dispatch(child_request)
        except Exception as exc:
            response = Response(
                ok=False,
                protocol=self._protocol,
                request_id=request_id,
                error=ErrorPayload(
                    type=type(exc).__name__,
                    message=str(exc),
                    details={"outcome": "unknown"},
                ),
                transport=transport,
            )
        if completion is not None and completion.failure is not None:
            # The route ran and its completion could not be committed: stop
            # with the step in flight, as a lost response would leave it.
            # Possible effects stay possible; nothing reads this as an outage.
            raise _completion_failure(completion.failure)
        if completion is not None and completion.finalized is not None:
            receipt, exported_values = completion.finalized
        else:
            receipt, exported_values = finalize(response, self._clock())
        self._apply_step_outputs(state, step, receipt, exported_values, exported)
        return receipt

    @staticmethod
    def _apply_step_outputs(
        state: Dict[str, Any],
        step: MissionStep,
        receipt: Mapping[str, Any],
        exported_values: Mapping[str, _ExportedValue],
        exported: Dict[Tuple[str, str], _ExportedValue],
    ) -> None:
        """Take one finalized receipt's typed exports and cleanup liabilities
        into the run - once, whether the receipt came from a dispatch or from
        its committed completion on resume."""
        for name, exported_value in exported_values.items():
            exported[(step.step_id, name)] = exported_value
        _update_liabilities(state["cleanup_liabilities"], step, receipt)

    def _record_step(
        self,
        state: Dict[str, Any],
        step: MissionStep,
        receipt: Dict[str, Any],
    ) -> None:
        attempts_key = "task_attempts" if step.phase == "task" else "cleanup_attempts"
        steps_key = "task_steps" if step.phase == "task" else "cleanup_steps"
        state[attempts_key].append(copy.deepcopy(receipt))
        logical = state[steps_key]
        index = int(receipt["index"])
        if index < len(logical):
            logical[index] = copy.deepcopy(receipt)
        elif index == len(logical):
            logical.append(copy.deepcopy(receipt))
        else:
            raise MissionResumeError(
                "step_order_drift",
                "mission step receipt skipped a logical index",
                phase=step.phase,
                index=index,
            )

    @staticmethod
    def _advance_after_receipt(
        mission: ValidatedMission,
        state: Dict[str, Any],
        step: MissionStep,
        receipt: Dict[str, Any],
        *,
        reconciled_inflight: bool = False,
    ) -> None:
        outcome = str(receipt.get("outcome"))
        if step.phase == "task":
            index = int(receipt["index"])
            if outcome in {"verified", "applied"}:
                state["next_task_index"] = index + 1
            else:
                state["next_task_index"] = index
            next_index = int(state["next_task_index"])
            state["next_step"] = (
                mission.steps[next_index].step_id
                if next_index < len(mission.steps)
                else (
                    mission.cleanup[int(state.get("next_cleanup_index", 0))].step_id
                    if int(state.get("next_cleanup_index", 0)) < len(mission.cleanup)
                    else None
                )
            )
        else:
            index = int(receipt["index"])
            if outcome == "not_applied":
                state["next_cleanup_index"] = index
            else:
                state["next_cleanup_index"] = index + 1
            next_index = int(state["next_cleanup_index"])
            state["next_step"] = (
                mission.cleanup[next_index].step_id
                if next_index < len(mission.cleanup)
                else None
            )
        if reconciled_inflight:
            receipt.setdefault("reconciled_from_child_journal", True)

    def _inflight_identity(
        self,
        mission: ValidatedMission,
        state: Mapping[str, Any],
        inflight: Mapping[str, Any],
        *,
        exported: Mapping[Tuple[str, str], _ExportedValue],
    ) -> Tuple[MissionStep, Request, str, str]:
        """The in-flight record's step, recomputed request, id and runner-form
        digest - refusing a record whose step, id or digest drifted."""
        phase = str(inflight.get("phase"))
        index = int(inflight.get("index", -1))
        step = self._step_at(mission, phase, index)
        step_request = _resolved_step_request(str(state["run_id"]), step, exported)
        expected_request_id = str(step_request.id)
        expected_digest = _step_request_digest(step_request)
        if inflight.get("step_id") != step.step_id:
            raise MissionResumeError(
                "inflight_step_drift",
                "checkpointed in-flight step does not match the manifest pointer",
            )
        if inflight.get("request_id") != expected_request_id:
            raise MissionResumeError(
                "request_identity_drift",
                "stable in-flight request ID changed",
                expected=expected_request_id,
                actual=inflight.get("request_id"),
            )
        if inflight.get("request_sha256") != expected_digest:
            raise MissionResumeError(
                "request_identity_drift",
                "in-flight request digest changed",
                expected_sha256=expected_digest,
                actual_sha256=inflight.get("request_sha256"),
            )
        return step, step_request, expected_request_id, expected_digest

    def _recover_completed_inflight(
        self,
        mission: ValidatedMission,
        state: Mapping[str, Any],
        inflight: Mapping[str, Any],
        *,
        loaded: LoadedMissionCheckpoint,
        exported: Mapping[Tuple[str, str], _ExportedValue],
    ) -> "_RecoveredStep | Dict[str, Any]":
        """Settle an in-flight step from its committed completion record.

        The record is the runner's own: published on the step's dispatch call
        after its composite route composed the whole response, and committed
        directly after the step's prepared checkpoint. When it binds - well
        formed, about this step's exact request, following its own prepared
        checkpoint, its receipt the one this step's rules finalize - its
        receipt is restored for the ordinary loop to consume, with nothing
        dispatched. Otherwise the step is ``unknown`` (terminal): a record
        that does not bind proves nothing, and the child journals are not a
        fallback for it."""
        step, step_request, expected_id, expected_digest = self._inflight_identity(
            mission,
            state,
            inflight,
            exported=exported,
        )
        phase = str(inflight.get("phase"))
        index = int(inflight.get("index", -1))
        checkpoint = {"sequence": loaded.sequence, "sha256": loaded.checkpoint_sha256}
        reason = composite_completion_error(inflight) or _completion_binding_error(
            step,
            step_request,
            inflight,
            loaded=loaded,
            expected_request_id=expected_id,
            expected_digest=expected_digest,
        )
        if reason is None:
            record = inflight["completion"]
            receipt = copy.deepcopy(dict(record["receipt"]))
            receipt["composite_completion"] = {
                # The record's own version: a `/1` record an earlier build
                # committed is restored as it was written, rows unchanged.
                "schema": record["schema"],
                "route": record["route"],
                "source": "recovery",
                "published": True,
                "credited": True,
                "checkpoint": checkpoint,
                "completion_sha256": completion_sha256(record),
                "children": copy.deepcopy(record["children"]),
            }
            exports = {
                name: _ExportedValue(
                    value_type=str(value["type"]),
                    value=copy.deepcopy(value["value"]),
                    step_id=step.step_id,
                )
                for name, value in receipt["exports"].items()
            }
            return _RecoveredStep(
                phase=phase,
                index=index,
                receipt=receipt,
                exports=exports,
            )
        return {
            "schema": MISSION_STEP_SCHEMA,
            "phase": phase,
            "index": index,
            "step_id": step.step_id,
            "platform": step.platform,
            "command": step_request.command,
            "request_id": expected_id,
            "request_sha256": expected_digest,
            "mutation": step.mutation,
            "dispatched": True,
            "outcome": "unknown",
            "ok": False,
            "expectation": {
                "provided": step.expect is not None,
                "met": False,
                "reason": "response lost; its completion record did not bind to the step",
            },
            "exports": {},
            "composite_completion": {
                "schema": MISSION_COMPOSITE_COMPLETION_SCHEMA,
                "source": "recovery",
                "published": True,
                "credited": False,
                "reason": reason,
                "checkpoint": checkpoint,
            },
        }

    def _reconcile_inflight(
        self,
        mission: ValidatedMission,
        state: Mapping[str, Any],
        inflight: Mapping[str, Any],
        *,
        exported: Mapping[Tuple[str, str], _ExportedValue],
    ) -> Dict[str, Any]:
        phase = str(inflight.get("phase"))
        index = int(inflight.get("index", -1))
        step, step_request, expected_request_id, expected_digest = (
            self._inflight_identity(mission, state, inflight, exported=exported)
        )
        reconciliation: Mapping[str, Any]
        identity: Dict[str, Any]
        if step.platform == "federation" or self._request_reconciler is None:
            reconciliation = {
                "status": "unavailable",
                "found": False,
                "certainty": "unknown",
            }
            identity = {"status": "unavailable"}
        else:
            try:
                reconciliation = self._request_reconciler(
                    step.platform,
                    expected_request_id,
                )
            except Exception as exc:
                reconciliation = {
                    "status": "error",
                    "found": False,
                    "certainty": "unknown",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            identity = self._expected_child_request(step_request)
        # The step id is correlation that any caller can write, and the child
        # journals whatever arrives under it. Its answer is evidence about
        # THIS step only when it is bound to the exact request the step
        # forwards; unbound evidence leaves the step uncertain.
        binding = _bind_child_journal(
            reconciliation,
            request_id=expected_request_id,
            identity=identity,
        )
        certainty = str(reconciliation.get("certainty") or "unknown")
        outcome = (
            certainty
            if binding["bound"] and certainty in {"applied", "not_applied"}
            else "unknown"
        )
        return {
            "schema": MISSION_STEP_SCHEMA,
            "phase": phase,
            "index": index,
            "step_id": step.step_id,
            "platform": step.platform,
            "command": inflight.get("command"),
            "request_id": expected_request_id,
            "request_sha256": expected_digest,
            "mutation": step.mutation,
            "dispatched": True,
            "outcome": outcome,
            "ok": outcome != "unknown",
            "expectation": {
                "provided": step.expect is not None,
                "met": False,
                "reason": "response lost; child command journal reconciled dispatch only",
            },
            "exports": {},
            "child_journal_reconciliation": copy.deepcopy(dict(reconciliation)),
            "child_request_identity": binding,
            "reconciled_from_child_journal": True,
        }

    def _expected_child_request(self, request: Request) -> Dict[str, Any]:
        """The identity of the child request ``request`` forwards, from the
        router that forwards it: ``{"status": "ok", "platform", "command",
        "request_sha256"}`` when that request is a function of the step's
        own request, otherwise a status saying why there is none."""
        if self._child_request_identity is None:
            return {"status": "unavailable"}
        try:
            identity = self._child_request_identity(request)
        except Exception as exc:
            return {"status": "error", "error": type(exc).__name__}
        if identity is None:
            return {"status": "not_determined"}
        if not isinstance(identity, Mapping):
            return {"status": "invalid"}
        return {**copy.deepcopy(dict(identity)), "status": "ok"}

    #: Blockers a fresh target/authority revalidation can discharge. Every
    #: other blocker states something the runner cannot learn by looking
    #: again, so it holds instead of redispatching.
    _REVALIDATION_BLOCKERS = frozenset({"revalidate_target_after_auxiliary_activity"})

    def _consume_retry_safety(
        self,
        state: Mapping[str, Any],
        prior: Mapping[str, Any],
        step: MissionStep,
    ) -> None:
        """Decide a retry from the step's own execution evidence.

        `outcome: not_applied` says the requested mutation did not land; it
        does not say a blind redispatch is safe. The step's execution
        evidence is the authority (`retry_execution_evidence`): the durable
        receipt's own `execution` object and - for a step recovered from its
        child's journal after a lost response, which writes none of its own -
        every object the attempts of that journal recorded, when the recovery
        bound the journal to the exact child request the step forwards.
        Each object is read by the same rule, so a recovered step is
        retried exactly when a live receipt stating the same facts would be:
        a blocker that a fresh resolution can discharge is discharged
        here, once, before any redispatch, and anything else - unknown
        invocation, unresolved effects, invalid authority, bound evidence
        that cannot be read - holds. A recovered step whose retained journal
        answer cannot show what that journal recorded - a recovery persisted
        earlier, unbound, or an error row whose own `execution` an
        earlier reconciliation never carried - holds too: an older
        projection's omission is never read as a clean record. Rows the
        runner settled from an answer it received with no execution evidence
        at all (historical checkpoints) keep the label-only behaviour.
        """
        evidence = retry_execution_evidence(prior)
        if evidence is None:
            raise MissionResumeError(
                "unresolved_execution_evidence",
                "the child-journal evidence this step was recovered from cannot "
                "be read, so it cannot permit a redispatch",
                step_id=step.step_id,
                outcome=prior.get("outcome"),
                blockers=[],
            )
        discharge: Optional[list[str]] = None
        for execution in evidence:
            primary = execution.get("primary")
            invoked = primary.get("dispatched") if isinstance(primary, Mapping) else None
            blockers = [str(item) for item in (execution.get("retry_blocked_by") or [])]
            undischargeable = sorted(set(blockers) - self._REVALIDATION_BLOCKERS)
            if (
                invoked is None
                or execution.get("unresolved_effects") is True
                or undischargeable
            ):
                raise MissionResumeError(
                    "unresolved_execution_evidence",
                    "the step's execution evidence forbids a redispatch",
                    step_id=step.step_id,
                    outcome=prior.get("outcome"),
                    blockers=undischargeable or blockers,
                )
            if execution.get("retry_safe") is False:
                if set(blockers) != self._REVALIDATION_BLOCKERS:
                    # Not safe, and the reason is not the one revalidation
                    # discharges (or is not stated at all). Hold: an execution
                    # object that says unsafe never falls through to its label.
                    raise MissionResumeError(
                        "unresolved_execution_evidence",
                        "the step's execution evidence forbids a redispatch",
                        step_id=step.step_id,
                        outcome=prior.get("outcome"),
                        blockers=blockers,
                    )
                if discharge is None:
                    discharge = blockers
        if discharge is None:
            return
        # Revalidation-only: satisfy the condition rather than ban the
        # retry. A fresh runtime/native identity snapshot AND a fresh
        # read of the step's own platform, because the blocker is about
        # the TARGET the previous attempt resolved, not the runtime.
        runtime = self._snapshot_authority(fresh=True)
        if not (isinstance(runtime, Mapping) and runtime.get("ok") is True):
            raise MissionResumeError(
                "target_revalidation_failed",
                "fresh runtime authority did not re-establish before a retry",
                step_id=step.step_id,
                revalidation={"runtime": copy.deepcopy(dict(runtime or {}))},
            )
        observation = self._revalidate_target(step)
        if not observation.get("ok"):
            raise MissionResumeError(
                "target_revalidation_failed",
                "the target could not be re-resolved before a retry",
                step_id=step.step_id,
                revalidation=observation,
            )
        if isinstance(state, dict):
            state["runtime"] = copy.deepcopy(runtime)
            state["resume_revalidation"] = {
                "step_id": step.step_id,
                "discharged": sorted(discharge),
                "performed": True,
                "observation": observation,
            }

    def _revalidate_target(self, step: MissionStep) -> Dict[str, Any]:
        """Re-read the step's platform so a retry addresses what is there now."""
        request = Request(
            command="observe",
            args=(
                {} if step.platform == "federation" else {"platform": step.platform}
            ),
            id=f"{step.step_id}:revalidate",
        )
        try:
            response = self._dispatch(request)
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return {
            "ok": bool(response.ok),
            "revision": (response.result or {}).get("revision")
            if response.ok and isinstance(response.result, Mapping)
            else None,
        }

    def _validate_resume_pointer(
        self,
        mission: ValidatedMission,
        state: Mapping[str, Any],
        exported: Mapping[Tuple[str, str], _ExportedValue],
    ) -> None:
        phase = str(state.get("phase") or "")
        if phase == "task":
            index = int(state.get("next_task_index", 0))
            steps = mission.steps
            logical = state.get("task_steps") or []
        elif phase == "cleanup":
            index = int(state.get("next_cleanup_index", 0))
            steps = mission.cleanup
            logical = state.get("cleanup_steps") or []
        else:
            raise MissionResumeError(
                "invalid_resume_phase",
                f"checkpoint phase {phase!r} is not resumable",
            )
        if index >= len(steps):
            return
        step = steps[index]
        expected_id, expected_digest = _resolved_step_identity(
            mission,
            str(state["run_id"]),
            step,
            exported,
        )
        if index < len(logical):
            prior = logical[index]
            prior_outcome = prior.get("outcome")
            if prior_outcome != "not_applied":
                raise MissionResumeError(
                    "resume_pointer_drift",
                    "next step already has a non-retryable receipt",
                    step_id=step.step_id,
                    outcome=prior_outcome,
                )
            self._consume_retry_safety(state, prior, step)
            if prior.get("request_id") != expected_id:
                raise MissionResumeError(
                    "request_identity_drift",
                    "retry request ID differs from the persisted step",
                )
            if prior.get("request_sha256") != expected_digest:
                raise MissionResumeError(
                    "request_identity_drift",
                    "retry request digest differs from the persisted step",
                )

    @staticmethod
    def _step_at(
        mission: ValidatedMission,
        phase: str,
        index: int,
    ) -> MissionStep:
        steps = mission.steps if phase == "task" else (
            mission.cleanup if phase == "cleanup" else ()
        )
        if index < 0 or index >= len(steps):
            raise MissionResumeError(
                "step_pointer_drift",
                "checkpointed step index is outside the manifest",
                phase=phase,
                index=index,
            )
        return steps[index]

    def _snapshot_authority(self, *, fresh: bool) -> Dict[str, Any]:
        if self._authority_probe is None:
            return {
                "ok": False,
                "protocol": self._protocol,
                "errors": ["runtime authority probe is unavailable"],
            }
        try:
            value = self._authority_probe(fresh)
        except Exception as exc:
            return {
                "ok": False,
                "protocol": self._protocol,
                "errors": [f"{type(exc).__name__}: {exc}"],
            }
        if not isinstance(value, Mapping):
            return {
                "ok": False,
                "protocol": self._protocol,
                "errors": ["runtime authority probe returned a non-object"],
            }
        return copy.deepcopy(dict(value))

    def _persist(
        self,
        state: Dict[str, Any],
        journal: MissionCheckpointJournal,
        *,
        runtime: Mapping[str, Any],
        reason: str,
        inflight: Optional[Mapping[str, Any]] = None,
        step_receipt: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        try:
            checkpoint = journal.append(
                state=_project_state_for_checkpoint(state),
                runtime=runtime,
                reason=reason,
                inflight=inflight,
                step_receipt=(
                    _project_step_receipt(step_receipt)
                    if step_receipt is not None
                    else None
                ),
            )
        except BaseException as exc:
            # The first commit that failed is what the run's boundary
            # reports; nothing is written about it (the store is failing).
            with self._lock:
                self._persistence_failures.setdefault(
                    str(state.get("run_id")),
                    {"reason": reason, "error_type": type(exc).__name__},
                )
            raise
        state["checkpoint"] = checkpoint
        return checkpoint

    def _seal_completed_proof(
        self,
        mission: ValidatedMission,
        state: Dict[str, Any],
        journal: MissionCheckpointJournal | None,
        runtime: Mapping[str, Any],
    ) -> Dict[str, Any]:
        if journal is None or state.get("status") != "completed":
            return copy.deepcopy(state)
        if isinstance(state.get("proof_bundle"), Mapping):
            return copy.deepcopy(state)
        assert self._checkpoint_root is not None
        from .mission_evidence import (
            MissionEvidenceError,
            create_mission_proof_bundle,
        )

        try:
            validation = create_mission_proof_bundle(
                self._checkpoint_root,
                run_id=str(state["run_id"]),
                manifest=mission.manifest,
            )
        except MissionEvidenceError as exc:
            state["evidence_outcome"] = "failed"
            state["privacy_outcome"] = (
                "failed" if exc.code.startswith("privacy") else state["privacy_outcome"]
            )
            state["mission_outcome"] = _derive_mission_outcome(state)
            state["proof_error"] = {
                "code": exc.code,
                "details_sha256": _sha256_json(exc.to_dict()),
            }
            self._persist(
                state,
                journal,
                runtime=runtime,
                reason="proof_bundle_failed",
            )
            self._remember_run(str(state["run_id"]), state)
            return copy.deepcopy(state)

        gate = validation.gate_report
        components = gate.get("component_outcomes")
        if isinstance(components, Mapping):
            state["task_outcome"] = str(
                components.get("task", state["task_outcome"])
            )
            state["recovery_outcome"] = str(
                components.get("recovery", state["recovery_outcome"])
            )
            state["cleanup_outcome"] = str(
                components.get("cleanup", state["cleanup_outcome"])
            )
            state["evidence_outcome"] = str(
                components.get("evidence", "failed")
            )
            state["privacy_outcome"] = str(
                components.get("privacy", "failed")
            )
        state["mission_outcome"] = str(gate.get("mission_outcome") or "failed")
        state["evidence"] = {
            "mode": mission.evidence_mode,
            "persisted": True,
            "bundle_sha256": validation.bundle_sha256,
        }
        state["proof_bundle"] = {
            "schema": gate.get("schema"),
            "directory": "proof-bundle",
            "bundle_sha256": validation.bundle_sha256,
            "html_sha256": validation.html_sha256,
            "covered_checkpoint": copy.deepcopy(gate.get("covered_checkpoint")),
            "passed": validation.passed,
        }
        state.pop("proof_error", None)
        self._persist(
            state,
            journal,
            runtime=runtime,
            reason="proof_bundle_sealed",
        )
        self._remember_run(str(state["run_id"]), state)
        return copy.deepcopy(state)

    @staticmethod
    def _sync_exports(
        state: Dict[str, Any],
        exported: Mapping[Tuple[str, str], _ExportedValue],
    ) -> None:
        state["exports"] = {
            f"{step_id}.{name}": {
                "type": value.value_type,
                "value": copy.deepcopy(value.value),
            }
            for (step_id, name), value in exported.items()
        }

    def _complete_timing(self, state: Dict[str, Any]) -> None:
        now = self._clock()
        state["completed_mono"] = now
        state["elapsed_seconds"] = max(
            0.0,
            now - float(state.get("started_mono", now)),
        )

    def _finish_terminal_uncertainty(self, state: Dict[str, Any]) -> None:
        phase = str(state.get("phase"))
        if phase == "task":
            state["task_outcome"] = "unknown"
        else:
            state["cleanup_outcome"] = "unknown"
        if state.get("cleanup_outcome") == "pending":
            state["cleanup_outcome"] = (
                "unknown"
                if any(
                    item.get("status") == "outstanding"
                    for item in state.get("cleanup_liabilities") or []
                )
                else "not_required"
            )
        state["evidence_outcome"] = "verified"
        state["privacy_outcome"] = "verified"
        state["mission_outcome"] = "unknown"
        state["status"] = "completed"
        state["phase"] = "completed"
        state["next_step"] = None
        self._complete_timing(state)

    def _remember_run(
        self,
        run_id: str,
        state: Dict[str, Any],
        *,
        select: bool = True,
    ) -> None:
        """Retain ``state`` for display. An execution's own state (``select``)
        becomes the latest and supersedes an earlier interruption of the
        same run; a status read's durable load (``select=False``) does
        neither."""
        with self._lock:
            self._runs[run_id] = copy.deepcopy(state)
            self._runs.move_to_end(run_id)
            if select:
                self._latest_run_id = run_id
                self._interrupted.pop(run_id, None)
            while len(self._runs) > _MAX_RETAINED_RUNS:
                oldest = next(iter(self._runs))
                if oldest == self._latest_run_id:
                    self._runs.move_to_end(oldest)
                    oldest = next(iter(self._runs))
                self._runs.pop(oldest)

    def _acquire_domain(self, *, recovery: bool) -> Callable[[], None]:
        """Own this runner's mission context, or refuse before anything
        else happens. A recovery refuses as a resume refusal."""
        try:
            return self._domain.acquire()
        except MissionAdmissionError as exc:
            if recovery:
                raise MissionResumeError(exc.code, str(exc), **exc.details) from exc
            raise

    def _admit_new_mission(self) -> Dict[str, Any]:
        """Decide a new mission's admission from the context's own lifecycle
        facts (D2), under the lease the caller holds.

        A checkpoint root's facts are reconstructed from its validated
        durable evidence every time: what a process remembers, displays or
        was asked about takes no part. A process-local context's facts are
        this runner's record of unresolved runs, which the display cache's
        selection and eviction never touch."""
        if self._checkpoint_root is not None:
            runs = scan_checkpoint_root(self._checkpoint_root)
        else:
            with self._lock:
                runs = [
                    DomainRun(
                        run_id=run_id,
                        lifecycle=str(entry["lifecycle"]),
                        status=entry.get("status"),
                        mission_outcome=entry.get("mission_outcome"),
                    )
                    for run_id, entry in self._unresolved_local.items()
                ]
        report = admission_report(
            domain=self._domain.describe(),
            runs=runs,
            durable=self.durable,
        )
        if report["new_mission_allowed"]:
            return report
        first = report["blocking_runs"][0]
        raise MissionAdmissionError(
            "unresolved_mission_uncertainty",
            (
                f"a run in this mission context is unresolved "
                f"({first['lifecycle']}); no new mission starts until it is "
                "resolved by recovery or released by a decision-owner "
                "disposition"
            ),
            run_id=first.get("run_id"),
            admission=report,
        )

    def _interrupted_by(
        self,
        run_id: str,
        live: Mapping[str, Any],
        exc: BaseException,
    ) -> BaseException:
        """Record an execution that stopped without a durable resolution,
        and return the error to raise in its place.

        Nothing is committed here: the store may be what failed. The run's
        durable footprint - a prepared or completed in-flight head, or a
        running one - is what holds its mission context, so the hold stands
        whether or not anything more could be written. This process keeps a
        live view instead, outside the evictable display cache: the run
        reads ``interrupted`` with ``mission_outcome: unknown`` (its outcome
        is not established), keeping every receipt this process knew,
        including one whose commit failed, and saying which commit failed,
        which step was dispatched without an acknowledged receipt, and which
        checkpoint was the last acknowledged. A raw store error becomes a
        typed ``checkpoint_publication_failed``; a composite completion
        keeps ``completion_publication_failed``."""
        durable = self._checkpoint_root is not None
        with self._lock:
            failure = self._persistence_failures.pop(run_id, None)
            dispatched = self._dispatching.pop(run_id, None)
        view = copy.deepcopy(dict(live))
        acknowledged = view.get("checkpoint")
        code = getattr(exc, "code", None)
        if failure is not None:
            cause = "checkpoint_publication_failed"
        elif isinstance(exc, Exception):
            cause = "execution_error"
        else:
            cause = "execution_aborted"
        view["interruption"] = {
            "cause": cause,
            "checkpoint_reason": failure["reason"] if failure is not None else None,
            "error_type": type(exc).__name__,
            "error_code": code if isinstance(code, str) else None,
            "execution_status": view.get("status"),
            "execution_outcome": view.get("mission_outcome"),
            "dispatch_without_acknowledged_receipt": dispatched,
            "acknowledged_checkpoint": (
                {
                    "sequence": acknowledged.get("sequence"),
                    "checkpoint_sha256": acknowledged.get("checkpoint_sha256"),
                }
                if durable and isinstance(acknowledged, Mapping)
                else None
            ),
            "continuation": "stopped",
            "recovery": "mission_resume" if durable else "none",
        }
        view["status"] = "interrupted"
        view["mission_outcome"] = "unknown"
        with self._lock:
            self._interrupted[run_id] = view
            self._latest_run_id = run_id
            if not durable:
                self._unresolved_local[run_id] = {
                    "lifecycle": LIFECYCLE_INTERRUPTED,
                    "status": "interrupted",
                    "mission_outcome": "unknown",
                }
        if (
            failure is not None
            and isinstance(exc, Exception)
            and not isinstance(exc, MissionCheckpointError)
        ):
            return MissionCheckpointError(
                "checkpoint_publication_failed",
                (
                    "a mission checkpoint commit failed; the run stops, and "
                    "recovery reads its durable head"
                ),
                checkpoint_reason=failure["reason"],
                error_type=type(exc).__name__,
                run_id=run_id,
            )
        if isinstance(exc, (MissionCheckpointError, MissionResumeError)):
            exc.details.setdefault("run_id", run_id)
            if failure is not None:
                exc.details.setdefault("checkpoint_reason", failure["reason"])
        return exc

    def _settle_local(self, run_id: str, result: Mapping[str, Any]) -> None:
        """Process-local admission facts after a run returns: it holds this
        runner's context while its lifecycle is unresolved. A durable run's
        facts are its checkpoint chain, read afresh at every admission."""
        if self._checkpoint_root is not None:
            return
        lifecycle = mission_lifecycle(result)
        with self._lock:
            if lifecycle in BLOCKING_LIFECYCLES:
                self._unresolved_local[run_id] = {
                    "lifecycle": lifecycle,
                    "status": result.get("status"),
                    "mission_outcome": result.get("mission_outcome"),
                }
            else:
                self._unresolved_local.pop(run_id, None)

    def _note_dispatch(self, run_id: str, inflight: Mapping[str, Any]) -> None:
        with self._lock:
            self._dispatching[run_id] = {
                key: copy.deepcopy(inflight.get(key))
                for key in ("phase", "index", "step_id", "command", "request_id")
            }

    def _settle_dispatch(self, run_id: str) -> None:
        with self._lock:
            self._dispatching.pop(run_id, None)


_AUTHORITY_KEYS = frozenset(
    {
        "status",
        "ok",
        "verified",
        "satisfied",
        "attached",
        "active_platform",
        "platform",
        "federated_session",
        "platform_transport",
        "companion_transport",
        "route",
        "method",
        "outcome",
        "lifecycle",
        "created_by_activation",
        "owned",
        "closed",
        "empty",
        "forced",
        "restored",
        "current_matches_delivery",
        "raw_content_persisted",
        "task_complete",
        "injected",
        "window_id",
        "hwnd",
        "handle",
        "pid",
        "launch_pid",
        "agent_pid",
        "window_pid",
        "atspi_pid",
        "launch_id",
        "activation_id",
        "delivery_id",
        "created_hwnds",
        "bound_hwnds",
        "artifact_id",
        "correlation_id",
        "generation",
        "session_generation",
        "watcher_generation",
        "revision",
        "scene_revision",
        "current_revision",
        "snapshot_current",
        "scene_stale",
        "sha256",
        "expected_sha256",
        "manifest_sha256",
        "install_receipt_sha256",
        "size",
        "bytes",
        "length",
        "mtime_ns",
        "destination_mtime_ns",
        "expected_bytes",
        "source_path",
        "destination_path",
        "wsl_path",
        "windows_path",
        "source_path_sha256",
        "destination_path_sha256",
        "wsl_path_sha256",
        "windows_path_sha256",
        "app_root_sha256",
        "format",
        "device",
        "inode",
        "file_id",
        "volume_serial",
        "attach",
        "content",
        "previous",
        "current",
        "source_identity",
        "destination_identity",
        "expected_destination_identity",
        "runtime_provenance",
        "module_sha256",
        "topology",
        "event_stream",
        "window",
        "windows",
        "counts",
        "postconditions",
        "cleanup",
        "cleanup_receipt",
        "application",
        "activation",
        "launch",
        "foreground",
        "foreground_before",
        "foreground_after",
        "foreground_restored",
        "rollback_authority_retained",
        "remaining_process_ids",
        "run_owned",
        "removed",
        "binding_valid",
        "qualified",
        "expected_hwnd",
        "expected_window_id",
        "expected_launch_id",
        "expected_activation_id",
        "stale_callback_count",
        "late_callback_count",
        "overflow_count",
        "drop_count",
        "event_drop_count",
    }
)

_PRIVATE_PATH_AUTHORITY_KEYS = frozenset(
    {"app_root", "source_path", "destination_path", "wsl_path", "windows_path"}
)


def _project_authority(command: str, result: Mapping[str, Any]) -> Dict[str, Any]:
    """Retain structured identity/postcondition facts, never heavy UI payloads."""

    projected: Dict[str, Any] = {"command": command}
    for key, value in result.items():
        if key not in _AUTHORITY_KEYS:
            continue
        if key in _PRIVATE_PATH_AUTHORITY_KEYS and isinstance(value, str):
            projected[f"{key}_sha256"] = hashlib.sha256(value.encode("utf-8")).hexdigest()
            continue
        selected = _project_authority_value(value)
        if selected is not None:
            projected[key] = selected
    return projected


def _project_authority_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return copy.deepcopy(value)
    if isinstance(value, Mapping):
        result: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or key not in _AUTHORITY_KEYS:
                continue
            if key in _PRIVATE_PATH_AUTHORITY_KEYS and isinstance(item, str):
                result[f"{key}_sha256"] = hashlib.sha256(item.encode("utf-8")).hexdigest()
                continue
            selected = _project_authority_value(item)
            if selected is not None:
                result[key] = selected
        return result
    if isinstance(value, (list, tuple)):
        projected = [
            selected
            for item in value
            if (selected := _project_authority_value(item)) is not None
        ]
        return projected
    return None


_PROJECTED_RECEIPT_FIELDS = frozenset(
    {
        "schema",
        "phase",
        "index",
        "step_id",
        "platform",
        "command",
        "request_id",
        "request_sha256",
        "mutation",
        "dispatched",
        "outcome",
        "ok",
        "response_protocol",
        "response_transport",
        "expectation",
        "elapsed_seconds",
        "exports",
        "authority",
        "error",
        "export_error",
        "budget_boundary",
        "reconciled_steps",
        "child_journal_reconciliation",
        # What that journal evidence was bound to, and whether it bound:
        # ids, a digest and a reason code, nothing observed.
        "child_request_identity",
        "reconciled_from_child_journal",
        # Retry safety is decided from this object on resume, so it must
        # survive projection: it is four measured facts and their blockers,
        # no observation and nothing identifying.
        "execution",
        # A composite step's completion binding: the completion record's
        # checkpoint and digest and the child requests the route sent, as
        # digests and enums - nothing observed.
        "composite_completion",
    }
)


def _project_step_receipt(receipt: Mapping[str, Any]) -> Dict[str, Any]:
    """The persisted form of one step receipt. Projecting a projected receipt
    changes nothing, so a receipt restored from its completion record loses
    nothing more when the step loop persists it."""
    projected = {
        key: copy.deepcopy(value)
        for key, value in receipt.items()
        if key in _PROJECTED_RECEIPT_FIELDS and key != "error"
    }
    error = receipt.get("error")
    if isinstance(error, Mapping):
        persisted_error: Dict[str, Any] = {
            "type": str(error.get("type") or "Unknown"),
        }
        message = error.get("message")
        message_sha256 = error.get("message_sha256")
        if isinstance(message, str) and message:
            persisted_error["message_sha256"] = hashlib.sha256(
                message.encode("utf-8")
            ).hexdigest()
        elif isinstance(message_sha256, str) and _SHA256_RE.fullmatch(message_sha256):
            persisted_error["message_sha256"] = message_sha256
        details = error.get("details")
        if isinstance(details, Mapping):
            persisted_error["details"] = _project_authority(
                "error",
                details,
            )
        projected["error"] = persisted_error
    return projected


def _project_state_for_checkpoint(state: Mapping[str, Any]) -> Dict[str, Any]:
    projected = copy.deepcopy(dict(state))
    for key in (
        "task_steps",
        "cleanup_steps",
        "task_attempts",
        "cleanup_attempts",
    ):
        values = projected.get(key)
        if isinstance(values, list):
            projected[key] = [
                _project_step_receipt(value)
                for value in values
                if isinstance(value, Mapping)
            ]
    checkpoint = projected.get("checkpoint")
    if isinstance(checkpoint, Mapping):
        projected["checkpoint"] = {
            key: copy.deepcopy(checkpoint[key])
            for key in (
                "schema",
                "sequence",
                "checkpoint_sha256",
                "step_receipt_count",
                "checkpoint_count",
            )
            if key in checkpoint
        }
    return projected

_PUBLIC_LOGICAL_STEP_FIELDS = frozenset(
    {
        "schema",
        "phase",
        "index",
        "step_id",
        "platform",
        "command",
        "request_id",
        "request_sha256",
        "mutation",
        "dispatched",
        "outcome",
        "expectation",
        "exports",
        "error",
        "export_error",
        "budget_boundary",
        "reconciled_steps",
        "child_journal_reconciliation",
        "child_request_identity",
        "reconciled_from_child_journal",
        # The agent-visible receipt says WHY a paused step may or may not be
        # retried, in the same four measured facts resume decides from.
        "execution",
        # Whether a composite step's receipt was committed as a completion
        # record, or restored from one, and the child requests it binds.
        "composite_completion",
    }
)

_PUBLIC_ATTEMPT_FIELDS = frozenset(
    {
        "schema",
        "phase",
        "index",
        "step_id",
        "platform",
        "command",
        "request_id",
        "request_sha256",
        "mutation",
        "dispatched",
        "outcome",
        "error",
        "export_error",
        "budget_boundary",
        "reconciled_from_child_journal",
    }
)

def _project_public_mission_runtime(value: Mapping[str, Any]) -> Dict[str, Any]:
    """Retain terminal authority identity without replaying full inventories."""

    projected = {
        key: copy.deepcopy(value[key])
        for key in (
            "active_platform",
            "ok",
            "protocol",
            "errors",
            "recoveries",
            "resources",
        )
        if key in value
    }
    source = value.get("source")
    if isinstance(source, Mapping):
        projected["source"] = {
            key: copy.deepcopy(source[key])
            for key in (
                "display_server",
                "pin_manifest_hash",
                "protocol_version",
                "tool_commit",
                "tool_dirty",
            )
            if key in source
        }
    children = value.get("children")
    if isinstance(children, Mapping):
        projected_children: Dict[str, Any] = {}
        for platform, raw_child in children.items():
            if not isinstance(platform, str) or not isinstance(raw_child, Mapping):
                continue
            projected_children[platform] = {
                key: copy.deepcopy(raw_child[key])
                for key in (
                    "attachment",
                    "protocol",
                    "session_generation",
                    "transport",
                    "watcher_active",
                    "watcher_generation",
                    "watcher_state",
                )
                if key in raw_child
            }
        projected["children"] = projected_children
    return projected


def project_public_mission_receipt(state: Mapping[str, Any]) -> Dict[str, Any]:
    """Project one immediate terminal response without weakening durable truth.

    The runner and ``mission_status`` retain complete child results, authority,
    timings, and every attempt.  Immediate ``mission_run``/``mission_resume``
    responses keep all top-level outcomes, budgets, exports, liabilities,
    checkpoint/proof bindings, logical step certainty, and attempt identities
    while removing the repeated heavy child payloads.
    """

    projected = _project_state_for_checkpoint(state)
    for key, allowed in (
        ("task_steps", _PUBLIC_LOGICAL_STEP_FIELDS),
        ("cleanup_steps", _PUBLIC_LOGICAL_STEP_FIELDS),
        ("task_attempts", _PUBLIC_ATTEMPT_FIELDS),
        ("cleanup_attempts", _PUBLIC_ATTEMPT_FIELDS),
    ):
        values = projected.get(key)
        if isinstance(values, list):
            projected[key] = [
                {
                    field: value
                    for field, value in receipt.items()
                    if field in allowed
                }
                for receipt in values
                if isinstance(receipt, Mapping)
            ]
    runtime = projected.get("runtime")
    if isinstance(runtime, Mapping):
        projected["runtime"] = _project_public_mission_runtime(runtime)
    return projected


def _restore_exports(
    state: Mapping[str, Any],
) -> Dict[Tuple[str, str], _ExportedValue]:
    restored: Dict[Tuple[str, str], _ExportedValue] = {}
    raw = state.get("exports")
    if not isinstance(raw, Mapping):
        return restored
    for combined, value in raw.items():
        if (
            not isinstance(combined, str)
            or "." not in combined
            or not isinstance(value, Mapping)
        ):
            raise MissionResumeError(
                "export_checkpoint_drift",
                "checkpointed typed export has an invalid shape",
            )
        step_id, name = combined.rsplit(".", 1)
        value_type = value.get("type")
        exported_value = value.get("value")
        if not isinstance(value_type, str) or not _value_matches_type(
            exported_value,
            value_type,
        ):
            raise MissionResumeError(
                "export_checkpoint_drift",
                "checkpointed typed export no longer matches its type",
                export=combined,
            )
        restored[(step_id, name)] = _ExportedValue(
            value_type=value_type,
            value=copy.deepcopy(exported_value),
            step_id=step_id,
        )
    return restored


def _restore_unresolved_applied(state: Mapping[str, Any]) -> set[str]:
    unresolved: set[str] = set()
    receipts = state.get("task_steps")
    if not isinstance(receipts, list):
        return unresolved
    for receipt in receipts:
        if not isinstance(receipt, Mapping):
            continue
        if receipt.get("outcome") == "applied" and isinstance(
            receipt.get("step_id"),
            str,
        ):
            unresolved.add(str(receipt["step_id"]))
        reconciled = receipt.get("reconciled_steps")
        if isinstance(reconciled, list):
            unresolved.difference_update(
                item for item in reconciled if isinstance(item, str)
            )
    return unresolved


def _resolved_step_request(
    run_id: str,
    step: MissionStep,
    exported: Mapping[Tuple[str, str], _ExportedValue],
) -> Request:
    """The request a step hands the router: its interpolated request with
    the step's platform, under its stable id (``_execute_step`` dispatches
    the same, with a deadline and a transport)."""
    request_payload = _interpolate(step.request, exported)
    command = str(request_payload.pop("command"))
    if step.platform != "federation":
        request_payload["platform"] = step.platform
    return Request(
        command=command,
        args=request_payload,
        id=_request_id(run_id, step.step_id),
    )


def _resolved_step_identity(
    mission: ValidatedMission,
    run_id: str,
    step: MissionStep,
    exported: Mapping[Tuple[str, str], _ExportedValue],
) -> Tuple[str, str]:
    del mission
    request = _resolved_step_request(run_id, step, exported)
    return str(request.id), _step_request_digest(request)


def _step_request_digest(request: Request) -> str:
    """The runner-form ``request_sha256`` a step receipt carries."""
    return _sha256_json({"command": request.command, **request.args})


def _bind_child_journal(
    reconciliation: Mapping[str, Any],
    *,
    request_id: str,
    identity: Mapping[str, Any],
) -> Dict[str, Any]:
    """Whether a child journal's answer is evidence about one step.

    The journal aggregates every attempt recorded under the id and refuses
    no duplicates, and the id is a key any caller can write. So the answer
    binds only when it names the step's id, holds at least one attempt, and
    every attempt names the command and carries the RunJournal digest of
    the exact child request the step forwards (``identity``). No identity,
    no attempt, or a different id, command or digest on any attempt binds
    nothing: the evidence is about some request, not this one.
    """
    digest = identity.get("request_sha256")
    command = identity.get("command")
    binding: Dict[str, Any] = {
        "platform": identity.get("platform"),
        "command": command,
        "request_sha256": digest,
        "bound": False,
        "reason": None,
    }
    attempts = reconciliation.get("attempts")
    if not (
        identity.get("status") == "ok"
        and isinstance(command, str)
        and command
        and isinstance(digest, str)
        and _SHA256_RE.fullmatch(digest) is not None
    ):
        binding["reason"] = "child_request_identity_unavailable"
        binding["identity_status"] = identity.get("status")
        if identity.get("error") is not None:
            binding["identity_error"] = identity.get("error")
    elif (
        reconciliation.get("found") is not True
        or not isinstance(attempts, list)
        or not attempts
        or not all(isinstance(attempt, Mapping) for attempt in attempts)
    ):
        binding["reason"] = "journal_evidence_absent"
    elif reconciliation.get("request_id") != request_id:
        binding["reason"] = "journal_request_id_mismatch"
    elif reconciliation.get("command") != command or any(
        attempt.get("command") != command for attempt in attempts
    ):
        binding["reason"] = "journal_command_mismatch"
    elif reconciliation.get("request_sha256") != digest or any(
        attempt.get("request_sha256") != digest for attempt in attempts
    ):
        binding["reason"] = "journal_request_digest_mismatch"
    else:
        binding["bound"] = True
    return binding


def _finalize_step_receipt(
    step: MissionStep,
    *,
    index: int,
    command: str,
    request_id: str,
    request_sha256: str,
    request_payload: Mapping[str, Any],
    response: Response,
    deadline: float,
    dispatched_at: float,
    completed_at: float,
    exported: Mapping[Tuple[str, str], _ExportedValue],
) -> Tuple[Dict[str, Any], Dict[str, _ExportedValue]]:
    """One dispatched step's receipt and typed exports, by the runner's rules:
    expectation, classification, the shared deadline judged at
    ``completed_at``, execution evidence and export extraction. The exports
    are returned, not applied; the caller takes them into the run once."""
    result = copy.deepcopy(response.result or {}) if response.ok else {}
    expectation = _evaluate_expect(step.expect, result, exported)
    outcome = _classify_response(
        response,
        command=command,
        request=request_payload,
        mutation=step.mutation,
        expectation=expectation,
    )
    if completed_at > deadline and outcome in {"verified", "applied"}:
        dispatch_outcome = outcome
        outcome = "budget_exhausted"
        expectation = {
            "provided": step.expect is not None,
            "met": False,
            "reason": "shared deadline elapsed during dispatch",
            "dispatch_outcome": dispatch_outcome,
        }

    receipt: Dict[str, Any] = {
        "schema": MISSION_STEP_SCHEMA,
        "phase": step.phase,
        "index": index,
        "step_id": step.step_id,
        "platform": step.platform,
        "command": command,
        "request_id": request_id,
        "request_sha256": request_sha256,
        "mutation": step.mutation,
        "dispatched": True,
        "outcome": outcome,
        "ok": response.ok,
        "response_protocol": response.protocol,
        "response_transport": response.transport,
        "expectation": expectation,
        "elapsed_seconds": max(0.0, completed_at - dispatched_at),
        "exports": {},
    }
    # The durable receipt carries the step's own execution evidence, not
    # only its label: resume asks THIS object whether a redispatch is
    # safe, and a label alone cannot answer that.
    measured = evidence_on(response.result if response.ok else None)
    if response.error is not None and isinstance(response.error.details, dict):
        measured = measured.merged(evidence_on(response.error.details))
    if not measured.is_empty():
        receipt["execution"] = measured.to_dict()
    if response.ok:
        receipt["result"] = result
        receipt["authority"] = _project_authority(command, result)
    else:
        error = response.error or ErrorPayload(
            type="Unknown",
            message="unknown error",
        )
        receipt["error"] = error.to_dict()

    exported_values: Dict[str, _ExportedValue] = {}
    if outcome == "verified":
        try:
            exported_values = _extract_exports(step, result)
        except MissionValidationError as exc:
            receipt["outcome"] = "failed"
            receipt["export_error"] = exc.to_dict()
        else:
            for name, exported_value in exported_values.items():
                receipt["exports"][name] = {
                    "type": exported_value.value_type,
                    "value": copy.deepcopy(exported_value.value),
                }
    return receipt, exported_values


def _completion_failure(exc: BaseException) -> MissionCheckpointError:
    """The error a failed completion commit stops the run with."""
    if isinstance(exc, MissionCheckpointError):
        return exc
    failure = MissionCheckpointError(
        "completion_publication_failed",
        "the step's completion record could not be committed; the run stops "
        "with the step in flight",
        error_type=type(exc).__name__,
    )
    failure.__cause__ = exc
    return failure


def _completion_children(
    command: str,
    sends: Sequence[CompositeChildSend],
) -> Tuple[list[Dict[str, Any]], Optional[str]]:
    """A completion's child rows (``vtcu.cross_os_mission_composite_completion/2``)
    and, when the sends cannot support recovery, the reason no record is
    committed.

    Each row is one send, in order: the frame's identity as its child
    journals it (``command_request_digest``), whether it requests a mutation,
    what became of it, and whether the route left its effect unresolved -
    the child did not answer, or its own answer published execution evidence
    it could not resolve. A frame no one can state has no digest and no
    classification (``mutation`` is ``None``): it is not known to be a read.

    The reason is a diagnostic: the first of a frame no one can state (or
    whose digest cannot be computed), and a child that may have requested a
    mutation whose effect the route never resolved, in send order. Safety
    never rests on it: every row keeps its own effect whichever reason came
    first, and a sends list the runner cannot read keeps no rows and
    says so (``child_observation_invalid``)."""
    rows: list[Dict[str, Any]] = []
    declined: Optional[str] = None
    for ordinal, send in enumerate(sends, start=1):
        if (
            not isinstance(send, CompositeChildSend)
            or send.platform not in {"wslg", "windows"}
            or send.command != command
            or send.disposition not in COMPOSITE_CHILD_DISPOSITIONS
            or (send.frame_args is not None and not isinstance(send.frame_args, Mapping))
            or not isinstance(send.effect_unresolved, bool)
        ):
            return [], "child_observation_invalid"
        digest: Optional[str] = None
        mutation: Optional[bool]
        if send.disposition == "adapter_refused":
            # Refused before any frame: nothing reached the child.
            if send.frame_args is not None or send.effect_unresolved:
                return [], "child_observation_invalid"
            mutation = False
        elif send.frame_args is None:
            declined = declined or "child_identity_unavailable"
            mutation = None
        else:
            try:
                digest = command_request_digest(send.command, send.frame_args)
            except (TypeError, ValueError):
                declined = declined or "child_identity_unavailable"
            mutation = _request_is_mutation(send.command, send.frame_args)
        effect_unresolved = send.disposition in {"answered_error", "raised"} or (
            send.disposition == "answered" and send.effect_unresolved
        )
        if mutation and effect_unresolved:
            declined = declined or "mutating_child_unresolved"
        rows.append(
            {
                "ordinal": ordinal,
                "platform": send.platform,
                "command": send.command,
                "request_sha256": digest,
                "mutation": mutation,
                "disposition": send.disposition,
                "effect_unresolved": effect_unresolved,
            }
        )
    return rows, declined


def _routes_to_composite(route: str, request: Request) -> bool:
    """Whether the router serves ``request`` by the composite ``route``
    (as ``FederatedDesktopClient._process`` routes it)."""
    if route == "workspace_find":
        return request.command == "find" and request.args.get("scope") == "workspace"
    if route == "navigation_brief":
        return request.command == "brief" and "navigation" in request.args
    return False


#: A completion record's receipt is a dispatched step's projected receipt
#: before the step loop touches it: no budget boundary (it was dispatched), no
#: reconciliation or child-journal fields (another source), no binding (that
#: names the record).
_COMPLETION_RECEIPT_FIELDS = _PROJECTED_RECEIPT_FIELDS - {
    "budget_boundary",
    "reconciled_steps",
    "child_journal_reconciliation",
    "child_request_identity",
    "reconciled_from_child_journal",
    "composite_completion",
}
_COMPLETION_RECEIPT_REQUIRED_FIELDS = frozenset(
    {
        "schema",
        "phase",
        "index",
        "step_id",
        "platform",
        "command",
        "request_id",
        "request_sha256",
        "mutation",
        "dispatched",
        "outcome",
        "ok",
        "response_protocol",
        "response_transport",
        "expectation",
        "elapsed_seconds",
        "exports",
    }
)


def _completion_binding_error(
    step: MissionStep,
    step_request: Request,
    inflight: Mapping[str, Any],
    *,
    loaded: LoadedMissionCheckpoint,
    expected_request_id: str,
    expected_digest: str,
) -> Optional[str]:
    """``None`` when a well-formed completion record binds to the in-flight
    step: it completes the step's own route, it was committed directly after
    the step's own prepared checkpoint (the authoritative chain says so), and
    its receipt is the one this step's rules finalize. Otherwise the reason
    it does not."""
    record = inflight["completion"]
    phase = inflight.get("phase")
    if inflight.get("command") != step_request.command:
        return "completion_command_mismatch"
    if not _routes_to_composite(str(record["route"]), step_request):
        return "completion_route_mismatch"
    expected_reason = (
        "dispatch_completed" if phase == "task" else "cleanup_dispatch_completed"
    )
    if loaded.reason != expected_reason:
        return "completion_checkpoint_reason_mismatch"
    prepared = record["prepared_checkpoint"]
    if loaded.previous != {
        "file": f"checkpoint-{int(prepared['sequence']):08d}.json",
        "sha256": prepared["sha256"],
    }:
        return "completion_prepared_checkpoint_mismatch"
    expected_prepared = {
        key: value
        for key, value in inflight.items()
        if key not in {"dispatch_state", "completion"}
    }
    expected_prepared["dispatch_state"] = "prepared"
    if loaded.previous_inflight != expected_prepared:
        return "completion_prepared_record_mismatch"
    return _completion_receipt_error(
        step,
        step_request,
        record["receipt"],
        phase=phase,
        index=inflight.get("index"),
        expected_request_id=expected_request_id,
        expected_digest=expected_digest,
    )


def _completion_receipt_error(
    step: MissionStep,
    step_request: Request,
    receipt: Mapping[str, Any],
    *,
    phase: Any,
    index: Any,
    expected_request_id: str,
    expected_digest: str,
) -> Optional[str]:
    """Whether a completion record's receipt is this step's finalized
    receipt: its identity, a known outcome its expectation and typed exports
    agree with, and evidence in the shapes the runner writes."""
    fields = set(receipt)
    if not (
        fields <= _COMPLETION_RECEIPT_FIELDS
        and _COMPLETION_RECEIPT_REQUIRED_FIELDS <= fields
    ):
        return "completion_receipt_malformed"
    if (
        receipt.get("schema") != MISSION_STEP_SCHEMA
        or receipt.get("phase") != phase
        or isinstance(receipt.get("index"), bool)
        or receipt.get("index") != index
        or receipt.get("step_id") != step.step_id
        or receipt.get("platform") != step.platform
        or receipt.get("command") != step_request.command
        or receipt.get("request_id") != expected_request_id
        or receipt.get("request_sha256") != expected_digest
        or receipt.get("mutation") is not step.mutation
        or receipt.get("dispatched") is not True
    ):
        return "completion_receipt_identity_mismatch"
    outcome = receipt.get("outcome")
    if outcome not in _ALLOWED_OUTCOMES:
        return "completion_receipt_outcome_invalid"
    ok = receipt.get("ok")
    elapsed = receipt.get("elapsed_seconds")
    if (
        not isinstance(ok, bool)
        or ("error" in receipt) is ok
        or ("authority" in receipt and not ok)
        or isinstance(elapsed, bool)
        or not isinstance(elapsed, (int, float))
        or not math.isfinite(float(elapsed))
        or elapsed < 0
    ):
        return "completion_receipt_malformed"
    expectation = receipt.get("expectation")
    if (
        not isinstance(expectation, Mapping)
        or expectation.get("provided") is not (step.expect is not None)
        or (
            outcome == "verified"
            and expectation.get("provided") is True
            and expectation.get("met") is not True
        )
    ):
        return "completion_expectation_invalid"
    exports = receipt.get("exports")
    if not isinstance(exports, Mapping):
        return "completion_exports_invalid"
    if outcome == "verified":
        declared = {spec.name: spec.value_type for spec in step.exports}
        if set(exports) != set(declared):
            return "completion_exports_invalid"
        for name, value in exports.items():
            if (
                not isinstance(value, Mapping)
                or set(value) != {"type", "value"}
                or value.get("type") != declared[name]
                or not _value_matches_type(value.get("value"), declared[name])
            ):
                return "completion_exports_invalid"
    elif exports:
        return "completion_exports_invalid"
    if "export_error" in receipt and (
        outcome != "failed" or not isinstance(receipt["export_error"], Mapping)
    ):
        return "completion_receipt_malformed"
    if "execution" in receipt and not isinstance(receipt["execution"], Mapping):
        return "completion_execution_invalid"
    return None


def _compare_resume_authority(
    expected: Mapping[str, Any],
    current: Mapping[str, Any],
) -> Dict[str, Any]:
    errors: list[str] = []
    recovery: list[Dict[str, Any]] = []
    if current.get("ok") is not True:
        errors.append("fresh runtime authority probe did not pass")
    for key in ("source", "protocol"):
        if expected.get(key) != current.get(key):
            errors.append(f"{key} authority changed")

    expected_children = expected.get("children")
    current_children = current.get("children")
    if not isinstance(expected_children, Mapping) or not isinstance(
        current_children,
        Mapping,
    ):
        errors.append("child authority inventory is missing")
    else:
        if set(expected_children) != set(current_children):
            errors.append("child platform set changed")
        for platform in sorted(set(expected_children) & set(current_children)):
            before = expected_children[platform]
            after = current_children[platform]
            if not isinstance(before, Mapping) or not isinstance(after, Mapping):
                errors.append(f"{platform} child authority is invalid")
                continue
            for key in ("protocol", "runtime_provenance"):
                if before.get(key) != after.get(key):
                    errors.append(f"{platform} {key} changed")
            before_session = before.get("session_generation")
            after_session = after.get("session_generation")
            if before_session != after_session:
                recovery.append(
                    {
                        "platform": platform,
                        "type": "child_session_replaced",
                        "before": before_session,
                        "after": after_session,
                    }
                )
            before_watcher_active = before.get("watcher_active")
            after_watcher_active = after.get("watcher_active")
            if before_watcher_active is True and after_watcher_active is not True:
                errors.append(f"{platform} watcher is no longer active")
            elif before_watcher_active != after_watcher_active:
                recovery.append(
                    {
                        "platform": platform,
                        "type": "watcher_health_changed",
                        "before": before_watcher_active,
                        "after": after_watcher_active,
                    }
                )
            before_watcher = before.get("watcher_generation")
            after_watcher = after.get("watcher_generation")
            if before_watcher != after_watcher:
                recovery.append(
                    {
                        "platform": platform,
                        "type": "watcher_generation_changed",
                        "before": before_watcher,
                        "after": after_watcher,
                    }
                )
            before_attachment = before.get("attachment")
            after_attachment = after.get("attachment")
            if before_attachment != after_attachment and not _lifecycle_rebind_allowed(
                before_attachment,
                after_attachment,
                after.get("windows"),
            ):
                errors.append(f"{platform} active attachment identity changed")
            elif before_attachment != after_attachment:
                recovery.append(
                    {
                        "platform": platform,
                        "type": "lifecycle_window_rebound",
                        "before": before_attachment,
                        "after": after_attachment,
                    }
                )

    if expected.get("active_platform") != current.get("active_platform"):
        errors.append("active platform changed")
    if expected.get("resources") != current.get("resources"):
        errors.append("artifact, transfer, clipboard, launch, or activation authority changed")
    probe_recoveries = current.get("recoveries")
    if isinstance(probe_recoveries, list):
        for item in probe_recoveries:
            if isinstance(item, Mapping):
                recovery.append(copy.deepcopy(dict(item)))
    return {
        "ok": not errors,
        "errors": errors,
        "recovery": recovery,
        "expected_sha256": _sha256_json(expected),
        "current_sha256": _sha256_json(current),
    }


def _lifecycle_rebind_allowed(
    before: Any,
    after: Any,
    windows: Any,
) -> bool:
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        return False
    relation_keys = ("launch_id", "activation_id")
    for key in relation_keys:
        identity = before.get(key)
        if identity and identity == after.get(key):
            if isinstance(windows, list):
                return any(
                    isinstance(item, Mapping)
                    and item.get(key) == identity
                    and (
                        item.get("owned") is True
                        if key == "launch_id"
                        else item.get("created_by_activation") is True
                    )
                    for item in windows
                )
    return False

def _require_mapping(path: str, value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MissionValidationError(path, "must be an object")
    if not all(isinstance(key, str) for key in value):
        raise MissionValidationError(path, "object keys must be strings")
    return value


def _require_list(path: str, value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise MissionValidationError(path, "must be an array")
    return value


def _require_id(path: str, value: Any) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise MissionValidationError(
            path,
            "must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,127}",
        )
    return value


def _require_nonnegative_int(path: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MissionValidationError(path, "must be a non-negative integer")
    return value


def _reject_unknown_keys(
    path: str, value: Mapping[str, Any], allowed: set[str]
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise MissionValidationError(path, f"unknown fields {unknown}")


def _validate_path(path: str, value: Any) -> Tuple[str | int, ...]:
    items = _require_list(path, value)
    if not items or len(items) > _MAX_PATH_DEPTH:
        raise MissionValidationError(
            path, f"must contain 1-{_MAX_PATH_DEPTH} string/integer segments"
        )
    normalized: list[str | int] = []
    for index, item in enumerate(items):
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise MissionValidationError(
                f"{path}[{index}]", "must be a string or non-negative integer"
            )
        if isinstance(item, int) and item < 0:
            raise MissionValidationError(f"{path}[{index}]", "must be non-negative")
        if isinstance(item, str) and not item:
            raise MissionValidationError(f"{path}[{index}]", "must not be empty")
        normalized.append(item)
    return tuple(normalized)


def _validate_json_value(
    path: str,
    value: Any,
    *,
    known_steps: Mapping[str, Mapping[str, str]],
    depth: int = 0,
    allow_export_reference: bool = True,
) -> None:
    if depth > _MAX_VALUE_DEPTH:
        raise MissionValidationError(path, f"exceeds maximum depth {_MAX_VALUE_DEPTH}")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise MissionValidationError(path, "numbers must be finite")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(
                f"{path}[{index}]",
                item,
                known_steps=known_steps,
                depth=depth + 1,
                allow_export_reference=allow_export_reference,
            )
        return
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise MissionValidationError(path, "object keys must be strings")
        if "$export" in value:
            if not allow_export_reference or set(value) != {"$export"}:
                raise MissionValidationError(
                    path, "$export must be the only field in a reference object"
                )
            _validate_export_reference(f"{path}.$export", value["$export"], known_steps)
            return
        for key, item in value.items():
            _validate_json_value(
                f"{path}.{key}",
                item,
                known_steps=known_steps,
                depth=depth + 1,
                allow_export_reference=allow_export_reference,
            )
        return
    raise MissionValidationError(path, f"must be JSON-compatible, got {type(value).__name__}")


def _validate_export_reference(
    path: str,
    value: Any,
    known_steps: Mapping[str, Mapping[str, str]],
) -> Tuple[str, str, str]:
    reference = _require_mapping(path, value)
    _reject_unknown_keys(path, reference, {"step_id", "name", "type"})
    step_id = _require_id(f"{path}.step_id", reference.get("step_id"))
    name = _require_id(f"{path}.name", reference.get("name"))
    value_type = reference.get("type")
    if value_type not in _EXPORT_TYPES:
        raise MissionValidationError(
            f"{path}.type", f"must be one of {sorted(_EXPORT_TYPES)}"
        )
    declared = known_steps.get(step_id, {}).get(name)
    if declared is None:
        raise MissionValidationError(
            path, "must reference an export declared by an earlier step"
        )
    if declared != value_type:
        raise MissionValidationError(
            f"{path}.type",
            f"must equal earlier export type {declared!r}",
            code="export_type_mismatch",
        )
    return step_id, name, str(value_type)


def _sha256_json(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _request_id(run_id: str, step_id: str) -> str:
    digest = hashlib.sha256(f"{run_id}\0{step_id}".encode("utf-8")).hexdigest()
    return f"mission-request:{digest}"


def _interpolate(
    value: Any, exported: Mapping[Tuple[str, str], _ExportedValue]
) -> Any:
    if isinstance(value, list):
        return [_interpolate(item, exported) for item in value]
    if isinstance(value, Mapping):
        if set(value) == {"$export"}:
            reference = _require_mapping("$export", value["$export"])
            step_id = str(reference.get("step_id") or "")
            name = str(reference.get("name") or "")
            value_type = str(reference.get("type") or "")
            selected = exported.get((step_id, name))
            if selected is None:
                raise MissionValidationError(
                    "$export",
                    f"{step_id}.{name} is unavailable because its step did not verify",
                    code="unverified_export",
                )
            if selected.value_type != value_type:
                raise MissionValidationError(
                    "$export",
                    f"runtime export type {selected.value_type!r} does not match {value_type!r}",
                    code="export_type_mismatch",
                )
            return copy.deepcopy(selected.value)
        return {key: _interpolate(item, exported) for key, item in value.items()}
    return copy.deepcopy(value)


def _read_path(value: Any, path: Sequence[str | int]) -> Tuple[bool, Any]:
    current = value
    for segment in path:
        if isinstance(segment, int):
            if not isinstance(current, list) or segment >= len(current):
                return False, None
            current = current[segment]
        else:
            if not isinstance(current, Mapping) or segment not in current:
                return False, None
            current = current[segment]
    return True, current


def _evaluate_expect(
    expect: Optional[Mapping[str, Any]],
    result: Mapping[str, Any],
    exported: Mapping[Tuple[str, str], _ExportedValue],
) -> Dict[str, Any]:
    if expect is None:
        return {"provided": False, "met": None, "checks": []}
    checks: list[Dict[str, Any]] = []
    all_met = True
    for condition in expect.get("all", []):
        path = tuple(condition["path"])
        exists, actual = _read_path(result, path)
        if "exists" in condition:
            expected = bool(condition["exists"])
            met = exists is expected
            comparator = "exists"
        elif "equals_export" in condition:
            reference = condition["equals_export"]
            selected = exported.get((reference["step_id"], reference["name"]))
            expected = None if selected is None else selected.value
            met = selected is not None and exists and actual == expected
            comparator = "equals_export"
        else:
            expected = condition.get("equals")
            met = exists and actual == expected
            comparator = "equals"
        all_met = all_met and met
        checks.append(
            {
                "path": list(path),
                "comparator": comparator,
                "exists": exists,
                "met": met,
                "expected": copy.deepcopy(expected),
                "actual": copy.deepcopy(actual) if exists else None,
            }
        )
    return {"provided": True, "met": all_met, "checks": checks}


def _classify_response(
    response: Response,
    *,
    command: str,
    request: Mapping[str, Any],
    mutation: bool,
    expectation: Mapping[str, Any],
) -> str:
    if not response.ok:
        error = response.error or ErrorPayload(type="Unknown", message="unknown error")
        details = error.details or {}
        explicit = details.get("outcome")
        if explicit in _ALLOWED_OUTCOMES:
            return str(explicit)
        status = details.get("status")
        if status in _ALLOWED_OUTCOMES:
            return str(status)
        lowered = error.type.replace("_", "").lower()
        if any(marker in lowered for marker in _TRANSPORT_ERROR_MARKERS):
            return "unknown"
        if error.type in _REFUSAL_ERROR_TYPES or status in {
            "risk_policy_blocked",
            "resource_policy_blocked",
            "not_owned",
        }:
            return "refused"
        return "unknown" if mutation else "failed"

    result = response.result or {}
    explicit = result.get("outcome")
    if explicit in _TERMINAL_OUTCOMES:
        return str(explicit)
    status = result.get("status")
    if status in _TERMINAL_OUTCOMES:
        return str(status)
    if status in {
        "risk_policy_blocked",
        "resource_policy_blocked",
        "not_owned",
    }:
        return "refused"
    if status in {
        "action_failed",
        "error",
        "expectation_failed",
        "failed",
        "partial",
    }:
        return "failed"
    if status in {"no_match", "scope_not_found", "anchor_not_found"}:
        return "unsupported"
    resolution = result.get("resolution")
    if isinstance(resolution, Mapping):
        resolution_status = resolution.get("status")
        if resolution_status == "ambiguous":
            return "ambiguous"
        if resolution_status in {
            "no_match",
            "scope_not_found",
            "anchor_not_found",
        }:
            return "unsupported"
    if expectation.get("provided") is True:
        return "verified" if expectation.get("met") is True else "failed"
    if explicit in {"applied", "verified"}:
        if explicit == "applied" and _native_verification(command, request, result):
            return "verified"
        return str(explicit)
    if status in {"applied", "verified"}:
        return str(status)
    if _native_verification(command, request, result):
        return "verified"
    if command in {
        "activate",
        "attach",
        "attach_correlated",
        "close_activation",
        "close_launch",
        "launch",
        "restore_clipboard",
    }:
        return "failed"
    if not _request_is_mutation(command, request):
        return "verified"
    if command in _INTRINSICALLY_VERIFIED_COMMANDS:
        return "verified"
    return "unknown" if mutation else "failed"


def _native_verification(
    command: str, request: Mapping[str, Any], result: Mapping[str, Any]
) -> bool:
    if result.get("verified") is True or result.get("satisfied") is True:
        return True
    expectations = result.get("expectations")
    if isinstance(expectations, Mapping) and expectations.get("expectations_met") is True:
        return True
    if command in {"attach", "attach_correlated"} and result.get("attached") is True:
        return True
    if command == "launch":
        return (
            result.get("status") == "launched"
            and isinstance(result.get("launch_id"), str)
            and bool(result.get("launch_id"))
        )
    if command == "activate":
        return (
            result.get("activated") is True
            and isinstance(result.get("activation_id"), str)
            and bool(result.get("activation_id"))
            and result.get("lifecycle")
            in {
                "brokered_new_process",
                "reused_existing_instance",
            }
        )
    if command == "type":
        enter = result.get("enter")
        if not isinstance(enter, Mapping) or enter.get("verified") is not True:
            return False
        return not request.get("submit")
    if command == "fill_form":
        total = result.get("fields_total")
        return isinstance(total, int) and total >= 0 and result.get("fields_filled") == total and not request.get("submit")
    if command == "close_launch":
        return (
            result.get("status") == "closed"
            and result.get("forced") is False
            and not result.get("remaining_process_ids")
        )
    if command == "close_activation":
        return result.get("status") == "closed" and not result.get("remaining_hwnds")
    if command == "restore_clipboard":
        return result.get("restored") is True
    return False


def _extract_exports(
    step: MissionStep, result: Mapping[str, Any]
) -> Dict[str, _ExportedValue]:
    values: Dict[str, _ExportedValue] = {}
    for spec in step.exports:
        exists, value = _read_path(result, spec.path)
        if not exists:
            raise MissionValidationError(
                f"step {step.step_id} export {spec.name}",
                f"result path {list(spec.path)!r} does not exist",
                code="export_path_missing",
            )
        if not _value_matches_type(value, spec.value_type):
            raise MissionValidationError(
                f"step {step.step_id} export {spec.name}",
                f"value does not match declared type {spec.value_type!r}",
                code="export_type_mismatch",
            )
        values[spec.name] = _ExportedValue(spec.value_type, copy.deepcopy(value), step.step_id)
    return values


def _value_matches_type(value: Any, value_type: str) -> bool:
    if value_type == "string":
        return isinstance(value, str)
    if value_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if value_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
    if value_type == "boolean":
        return isinstance(value, bool)
    if value_type == "object":
        return isinstance(value, Mapping)
    if value_type == "array":
        return isinstance(value, list)
    if value_type in {
        "activation_id",
        "artifact_id",
        "delivery_id",
        "launch_id",
        "path",
    }:
        return isinstance(value, str) and bool(value)
    if value_type == "sha256":
        return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None
    if value_type in {"windows_hwnd", "wslg_window_id", "scene_revision"}:
        return isinstance(value, (str, int)) and not isinstance(value, bool) and str(value) != ""
    if value_type == "attach":
        if not isinstance(value, Mapping) or value.get("platform") not in {"wslg", "windows"}:
            return False
        return (
            ("window_id" in value or "title" in value or "atspi_root" in value)
            if value.get("platform") == "wslg"
            else "hwnd" in value
        )
    return False


def _update_liabilities(
    liabilities: list[Dict[str, Any]], step: MissionStep, receipt: Mapping[str, Any]
) -> None:
    if receipt.get("outcome") not in {"verified", "applied"}:
        return
    command = step.request["command"]
    result = receipt.get("result")
    if not isinstance(result, Mapping):
        return

    created: Optional[Tuple[str, str, str]] = None
    if command == "launch" and result.get("launch_id"):
        created = ("owned_launch", str(result["launch_id"]), "close_launch")
    elif (
        command == "activate"
        and result.get("activation_id")
        and result.get("lifecycle") == "brokered_new_process"
    ):
        created = (
            "brokered_activation",
            str(result["activation_id"]),
            "close_activation",
        )
    elif command == "deliver_clipboard" and result.get("delivery_id"):
        created = (
            "clipboard_delivery",
            str(result["delivery_id"]),
            "restore_clipboard",
        )
    if created is not None:
        liability_type, identity, cleanup_command = created
        liabilities.append(
            {
                "liability_id": f"{liability_type}:{identity}",
                "type": liability_type,
                "identity": identity,
                "created_step_id": step.step_id,
                "cleanup_command": cleanup_command,
                "status": "outstanding",
            }
        )

    resolved_identity: Optional[str] = None
    resolved_type: Optional[str] = None
    if command == "close_launch" and result.get("status") == "closed":
        resolved_type = "owned_launch"
        resolved_identity = str(result.get("launch_id") or "")
    elif command == "close_activation" and result.get("status") == "closed":
        resolved_type = "brokered_activation"
        resolved_identity = str(result.get("activation_id") or "")
    elif command == "restore_clipboard" and result.get("restored") is True:
        resolved_type = "clipboard_delivery"
        resolved_identity = str(result.get("delivery_id") or "")
    if resolved_type is None:
        return
    for liability in liabilities:
        if (
            liability["status"] == "outstanding"
            and liability["type"] == resolved_type
            and (not resolved_identity or liability["identity"] == resolved_identity)
        ):
            liability["status"] = "resolved"
            liability["resolved_step_id"] = step.step_id


def _derive_mission_outcome(state: Mapping[str, Any]) -> str:
    task = str(state.get("task_outcome"))
    cleanup = str(state.get("cleanup_outcome"))
    candidates = [task]
    if cleanup not in {"verified", "not_required"}:
        candidates.append(cleanup)
    if state.get("evidence_outcome") != "verified":
        candidates.append("failed")
    if state.get("privacy_outcome") != "verified":
        candidates.append("failed")
    severity = {
        "verified": 0,
        "applied": 1,
        "failed": 2,
        "not_applied": 3,
        "unsupported": 4,
        "refused": 5,
        "budget_exhausted": 6,
        "ambiguous": 7,
        "unknown": 8,
    }
    return max(candidates, key=lambda outcome: severity.get(outcome, 2))


__all__ = [
    "MISSION_COMMANDS",
    "MISSION_EVIDENCE_MODES",
    "MISSION_MANIFEST_JSON_SCHEMA",
    "MISSION_MANIFEST_SCHEMA",
    "MISSION_PLATFORMS",
    "MISSION_RECEIPT_SCHEMA",
    "MISSION_STEP_SCHEMA",
    "CompositeChildSend",
    "MissionManifestValidator",
    "MissionRunner",
    "MissionStepCompletion",
    "MissionValidation",
    "MissionValidationError",
    "MissionResumeError",
    "project_public_mission_receipt",
]
