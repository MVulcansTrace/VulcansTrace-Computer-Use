"""Session-owned MCP references to immutable native semantic authority.

Only the MCP wire representation changes. Expanding a reference never replaces
native authority revalidation, and diagnostic journals never restore references.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from uuid import uuid4

from .sdk.navigation_contract import (
    NavigationContractError,
    SEMANTIC_HANDLE_SCHEMA,
    SEMANTIC_QUERY_FIELDS,
    canonical_json_bytes,
    validate_semantic_handle,
)

TARGET_REFERENCE_PROJECTION_SCHEMA = "vtcu.mcp_target_reference/1"
CODE_INVALID = "target_reference_invalid"
CODE_FOREIGN_SESSION = "target_reference_foreign_session"
CODE_UNKNOWN = "target_reference_unknown"
CODE_EXPIRED = "target_reference_expired"
CODE_CAPACITY_EXCEEDED = "target_reference_capacity_exceeded"
CODE_JOURNAL_ERROR = "target_reference_journal_error"
_REFERENCE_RE = re.compile(r"target:([0-9a-f]{32}):([1-9a-f][0-9a-f]{0,15})")
_MAX_SEQUENCE = (1 << 64) - 1


def looks_like_target_reference(value: object) -> bool:
    """Report whether a value has the opaque MCP handle shape.

    Callers that accept retained target-map ids use this to tell an agent it
    pasted a ``find`` handle into the wrong slot, instead of sending it back
    to ``find`` for another handle that would fail the same way.
    """
    return (
        isinstance(value, str)
        and len(value) <= 56
        and _REFERENCE_RE.fullmatch(value) is not None
    )


_SCENE_NODE_PREFIXES = ("tree:", "ocr:", "vision:", "native:", "x11:")


def read_misplaced_handle(
    command: str, arguments: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Read a ``handle`` that can mean only one thing, and say how it was read.

    Models put scene node ids in ``handle`` dressed as references
    (``"target:tree:source-note-txt:2"``) and sent an empty ``"target:"``
    beside a working ``query``; each was refused and cost a call that
    changed nothing. On ``type`` and ``act`` only:

    * a handle that is a scene node id, bare or behind ``target:``, with no
      ``target`` or ``query`` beside it, is read as that ``target`` - which
      then resolves against the current scene exactly as a ``target`` call
      does, so a stale or foreign id is still refused there;
    * an empty handle (``""`` or ``"target:"``) beside a ``query`` is
      dropped, and the query addresses the control.

    Every other handle is left for :meth:`McpTargetReferences.expand_request`
    to resolve or refuse. Returns the arguments to dispatch and the note the
    reply carries as ``request_read_as`` (``None`` when nothing was read).
    """
    if command == "type":
        slot = arguments
    elif command == "act" and isinstance(arguments.get("action"), dict):
        slot = arguments["action"]
    else:
        return arguments, None
    handle = slot.get("handle")
    if not isinstance(handle, str) or looks_like_target_reference(handle):
        return arguments, None
    bare = handle[len("target:"):] if handle.startswith("target:") else handle
    rest = {key: value for key, value in slot.items() if key != "handle"}
    if bare.startswith(_SCENE_NODE_PREFIXES) and "target" not in slot and "query" not in slot:
        read = {**rest, "target": bare}
        note = {
            "handle": handle,
            "read_as": {"target": bare},
            "reason": "a scene node id is a target, not a find handle",
        }
    elif bare == "" and isinstance(slot.get("query"), dict) and "target" not in slot:
        read = rest
        note = {
            "handle": handle,
            "read_as": {"query": slot["query"]},
            "reason": "an empty handle names nothing; the query beside it addresses the control",
        }
    else:
        return arguments, None
    if command == "type":
        return read, note
    return {**arguments, "action": read}, note


def read_query_beside_type(
    command: str, arguments: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Read query fields written beside a ``click_target`` type as its query.

    ``{"type": "click_target", "name": "Open", "role": "button"}`` was refused
    with the exact call it meant shown back, and the model sent that call
    next: 10 times in 30 DeepSeek save-copy runs, a call each. The read is
    that call, so the fields resolve as a query against the current scene
    and an ambiguous or absent control is still refused there. Returns the
    arguments to dispatch and the ``request_read_as`` note, or ``None``.
    """
    action = arguments.get("action")
    if command != "act" or not isinstance(action, dict):
        return arguments, None
    if action.get("type") != "click_target" or "target" in action or "query" in action:
        return arguments, None
    query = {key: action[key] for key in SEMANTIC_QUERY_FIELDS if key in action}
    if not query:
        return arguments, None
    rest = {key: value for key, value in action.items() if key not in query}
    note = {
        "read_as": {"query": query},
        "reason": "query fields beside the type address the control as its query",
    }
    return {**arguments, "action": {**rest, "query": query}}, note


class TargetReferenceError(ValueError):
    """A reference refusal containing no caller-controlled payload values."""

    def __init__(self, code: str, path: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.path = path
        self.message = message

    def to_dict(self) -> dict[str, str]:
        """Return the public refusal without any native authority object."""
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclass(frozen=True, slots=True)
class _RetainedEntry:
    reference: str
    authority_id: str
    snapshot: bytes


class McpTargetReferences:
    """Bounded FIFO authority store with per-MCP-session opaque references."""

    def __init__(
        self,
        *,
        journal_directory: Path | None = None,
        max_entries: int = 256,
        max_bytes: int = 2_097_152,
    ) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        self._max_entries = max_entries
        self._max_bytes = max_bytes
        self._session_nonce = uuid4().hex
        self._sequence = 0
        self._entries: dict[int, _RetainedEntry] = {}
        self._by_authority: dict[str, int] = {}
        self._bytes = 0
        self._closed = False
        self.journal_path: Path | None = None
        self._journal: BinaryIO | None = None
        if journal_directory is not None:
            directory = Path(journal_directory)
            directory.mkdir(parents=True, exist_ok=True)
            self.journal_path = directory / f"mcp_target_refs_{self._session_nonce}.jsonl"
            # Never append to a previous session's journal or follow its symlink.
            self._journal = self.journal_path.open("xb")

    def close(self) -> None:
        """Invalidate references and close owned diagnostic evidence."""
        self._closed = True
        self._entries.clear()
        self._by_authority.clear()
        self._bytes = 0
        if self._journal is not None:
            journal, self._journal = self._journal, None
            journal.close()

    def _resolve(self, reference: Any, path: str, *, exports: bool) -> Any:
        # These expressions are resolved and validated by the mission runner,
        # never by this store. Text resembling an expression is not an export.
        if exports and isinstance(reference, dict) and set(reference) == {"$export"}:
            return reference
        if self._closed:
            raise TargetReferenceError(CODE_EXPIRED, path, "MCP target references expired on close")
        match = _REFERENCE_RE.fullmatch(reference) if isinstance(reference, str) and len(reference) <= 56 else None
        if match is None:
            # A scene node id is the other thing a caller holds, and it goes
            # in a different field. Saying only "expected an opaque
            # reference" left a fresh agent to guess which
            # (handle
            # 'tree:search').
            if isinstance(reference, str) and reference.startswith(
                ("tree:", "ocr:", "vision:", "native:", "x11:")
            ):
                raise TargetReferenceError(
                    CODE_INVALID,
                    path,
                    f"{reference!r} is a scene node id, not an issued MCP "
                    f"reference: pass a node id as 'target', or send the "
                    f"'handle' a find result returned",
                )
            raise TargetReferenceError(CODE_INVALID, path, "expected a returned opaque MCP reference string")
        nonce, sequence = match.groups()
        if nonce != self._session_nonce:
            raise TargetReferenceError(CODE_FOREIGN_SESSION, path, "reference belongs to another MCP session")
        number = int(sequence, 16)
        if number > self._sequence:
            raise TargetReferenceError(CODE_UNKNOWN, path, "reference was not issued by this MCP session")
        entry = self._entries.get(number)
        if entry is None:
            raise TargetReferenceError(CODE_EXPIRED, path, "reference expired from the bounded MCP store")
        return json.loads(entry.snapshot)

    def expand_request(self, command: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Expand only documented handle slots, without changing literal data."""
        return self._expand_command(command, arguments, path="", exports=False)

    def _expand_action(self, action: Any, path: str, *, exports: bool) -> Any:
        if not isinstance(action, dict) or "handle" not in action:
            return action
        handle = self._resolve(action["handle"], path + ".handle", exports=exports)
        return action if handle is action["handle"] else {**action, "handle": handle}

    def _expand_plan(self, plan: Any, path: str, *, exports: bool) -> Any:
        if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list):
            return plan
        steps = None
        for index, step in enumerate(plan["steps"]):
            if not isinstance(step, dict):
                continue
            step_path = f"{path}.steps[{index}]"
            action = self._expand_action(step.get("action"), step_path + ".action", exports=exports)
            recovery = step.get("on_error")
            updated_recovery = recovery
            if isinstance(recovery, dict):
                recovery_action = self._expand_action(
                    recovery.get("action"),
                    step_path + ".on_error.action",
                    exports=exports,
                )
                if recovery_action is not recovery.get("action"):
                    updated_recovery = {**recovery, "action": recovery_action}
            if action is not step.get("action") or updated_recovery is not recovery:
                updated = dict(step)
                if action is not step.get("action"):
                    updated["action"] = action
                if updated_recovery is not recovery:
                    updated["on_error"] = updated_recovery
                if steps is None:
                    steps = list(plan["steps"])
                steps[index] = updated
        return plan if steps is None else {**plan, "steps": steps}

    def _expand_command(
        self,
        command: str,
        arguments: dict[str, Any],
        *,
        path: str,
        exports: bool,
    ) -> dict[str, Any]:
        prefix = path + "." if path else ""
        if command in {"type", "find", "scroll_into_view"} and "handle" in arguments:
            handle = self._resolve(arguments["handle"], prefix + "handle", exports=exports)
            return arguments if handle is arguments["handle"] else {**arguments, "handle": handle}
        if command == "act":
            action = self._expand_action(arguments.get("action"), prefix + "action", exports=exports)
            return arguments if action is arguments.get("action") else {**arguments, "action": action}
        if command == "perform":
            plan = self._expand_plan(arguments.get("plan"), prefix + "plan", exports=exports)
            return arguments if plan is arguments.get("plan") else {**arguments, "plan": plan}
        if command not in {"mission_validate", "mission_run", "mission_resume"}:
            return arguments
        manifest = arguments.get("manifest")
        if not isinstance(manifest, dict):
            return arguments
        updated_manifest = None
        for phase in ("steps", "cleanup"):
            rows = manifest.get(phase)
            if not isinstance(rows, list):
                continue
            updated_rows = None
            for index, row in enumerate(rows):
                request = row.get("request") if isinstance(row, dict) else None
                if not isinstance(request, dict):
                    continue
                nested_command = request.get("command")
                # Recursive missions are forbidden by the existing validator.
                if nested_command not in {"type", "find", "scroll_into_view", "act", "perform"}:
                    continue
                expanded = self._expand_command(
                    nested_command,
                    request,
                    path=f"{prefix}manifest.{phase}[{index}].request",
                    exports=True,
                )
                if expanded is not request:
                    if updated_rows is None:
                        updated_rows = list(rows)
                    updated_rows[index] = {**row, "request": expanded}
            if updated_rows is not None:
                if updated_manifest is None:
                    updated_manifest = dict(manifest)
                updated_manifest[phase] = updated_rows
        return arguments if updated_manifest is None else {**arguments, "manifest": updated_manifest}

    def _collect(self, value: Any, handles: dict[str, bytes]) -> None:
        if isinstance(value, dict):
            if value.get("schema") == SEMANTIC_HANDLE_SCHEMA:
                try:
                    handle = validate_semantic_handle(value)
                except NavigationContractError as exc:
                    raise TargetReferenceError(
                        CODE_INVALID, "result", "server returned invalid semantic authority"
                    ) from exc
                handles[handle["handle_id"]] = canonical_json_bytes(handle)
            else:
                for child in value.values():
                    self._collect(child, handles)
        elif isinstance(value, list):
            for child in value:
                self._collect(child, handles)
        elif isinstance(value, str) and len(value) <= 56:
            match = _REFERENCE_RE.fullmatch(value)
            if match is not None and match[1] == self._session_nonce:
                entry = self._entries.get(int(match[2], 16))
                if entry is not None:
                    # A projected continuation can already contain a token.
                    # Keep it live while publishing other authority in the batch.
                    handles[entry.authority_id] = entry.snapshot

    @staticmethod
    def _project(value: Any, references: dict[str, str]) -> Any:
        if isinstance(value, dict):
            if value.get("schema") == SEMANTIC_HANDLE_SCHEMA:
                return references[value["handle_id"]]
            updated = None
            for key, child in value.items():
                projected = McpTargetReferences._project(child, references)
                if projected is not child:
                    if updated is None:
                        updated = dict(value)
                    updated[key] = projected
            handle = value.get("handle")
            if "rank" in value and isinstance(handle, dict) and handle.get("schema") == SEMANTIC_HANDLE_SCHEMA:
                if updated is None:
                    updated = dict(value)
                updated["observed"] = {key: handle["observed"][key] for key in ("name", "role", "automation_id")}
            return value if updated is None else updated
        if isinstance(value, list):
            updated_list = None
            for index, child in enumerate(value):
                projected = McpTargetReferences._project(child, references)
                if projected is not child:
                    if updated_list is None:
                        updated_list = list(value)
                    updated_list[index] = projected
            return value if updated_list is None else updated_list
        return value

    def project_result(self, result: dict[str, Any]) -> dict[str, Any]:
        """Publish an atomic batch of stable references and compact descriptors."""
        if self._closed:
            raise TargetReferenceError(CODE_EXPIRED, "result", "MCP target references expired on close")
        handles: dict[str, bytes] = {}
        self._collect(result, handles)
        if not handles:
            return result
        if len(handles) > self._max_entries or sum(map(len, handles.values())) > self._max_bytes:
            raise TargetReferenceError(CODE_CAPACITY_EXCEEDED, "result", "result exceeds target reference capacity")
        new = {key: snapshot for key, snapshot in handles.items() if key not in self._by_authority}
        if self._sequence + len(new) > _MAX_SEQUENCE:
            raise TargetReferenceError(CODE_CAPACITY_EXCEEDED, "result", "target reference sequence exhausted")
        retained_bytes = self._bytes + sum(map(len, new.values()))
        evicted: list[int] = []
        for sequence, entry in self._entries.items():
            if len(self._entries) - len(evicted) + len(new) <= self._max_entries and retained_bytes <= self._max_bytes:
                break
            if entry.authority_id not in handles:
                evicted.append(sequence)
                retained_bytes -= len(entry.snapshot)
        staged = {
            self._sequence + offset: _RetainedEntry(
                f"target:{self._session_nonce}:{self._sequence + offset:x}",
                authority_id,
                snapshot,
            )
            for offset, (authority_id, snapshot) in enumerate(new.items(), 1)
        }
        references = {
            authority_id: self._entries[self._by_authority[authority_id]].reference
            for authority_id in handles
            if authority_id in self._by_authority
        }
        references.update((entry.authority_id, entry.reference) for entry in staged.values())
        # Build the complete view before committing, so no partial result can
        # evict a token or expose an unjournaled replacement.
        projected = self._project(result, references)
        if not isinstance(projected, dict):
            raise TargetReferenceError(CODE_INVALID, "result", "a tool result must be an object envelope")
        if projected is result:
            return result
        projected["target_reference_projection"] = {
            "schema": TARGET_REFERENCE_PROJECTION_SCHEMA,
            "source_authority": SEMANTIC_HANDLE_SCHEMA,
            "session_bound": True,
        }
        if staged and self._journal is not None:
            records = b"".join(
                b'{"reference":' + json.dumps(entry.reference).encode("ascii") + b',"handle":' + entry.snapshot + b"}\n"
                for entry in staged.values()
            )
            try:
                if self._journal.write(records) != len(records):
                    raise OSError("incomplete authority journal write")
                self._journal.flush()
                os.fsync(self._journal.fileno())
            except OSError as exc:
                # A partial append can name unexposed tokens. Retire this entire
                # scope rather than ever reusing those names for other authority.
                try:
                    self.close()
                except OSError:
                    pass
                raise TargetReferenceError(CODE_JOURNAL_ERROR, "result", "authority journal could not commit") from exc
        for sequence in evicted:
            entry = self._entries.pop(sequence)
            del self._by_authority[entry.authority_id]
        self._entries.update(staged)
        self._by_authority.update((entry.authority_id, sequence) for sequence, entry in staged.items())
        self._sequence += len(staged)
        self._bytes = retained_bytes
        return projected
