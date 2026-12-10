"""Typed command registry and dispatch adapters for desktop sessions.

This module owns session command identity, mutation classification, negotiated
availability, window-inventory guards, and the normalization/handler adapter
for each core command.  It deliberately depends only on standard
library types and the existing navigation contract; concrete session classes
supply the methods invoked by the adapters.
"""

from __future__ import annotations

import contextlib
import copy
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, Literal, Mapping, Sequence, Tuple

from .platform.contracts import AccessibilityInventoryError

from .script.schema import ScriptError, resolve_action_type
from .sdk.navigation_contract import (
    NavigationContractError,
    QUERY_FIELD_SUGGESTIONS,
    SEMANTIC_QUERY_FIELDS,
    validate_navigation_request,
)

MutationClass = Literal["read", "mutate", "launch", "activate", "close", "recover"]
AclClass = Literal["public", "transport", "qualification"]
MutationClassifier = Callable[[Mapping[str, Any]], MutationClass]
DispatchAdapter = Callable[[Any, Dict[str, Any]], Dict[str, Any]]
AvailabilityPredicate = Callable[[Any], bool]
InventoryGuardPredicate = Callable[[Mapping[str, Any]], bool]


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """One session-owned command and its complete dispatch policy."""

    name: str
    version: int
    acl: AclClass
    classify: MutationClassifier
    dispatch: DispatchAdapter
    advertised: AvailabilityPredicate
    guards_window_inventory: InventoryGuardPredicate


def command_names(specs: Sequence[CommandSpec]) -> Tuple[str, ...]:
    """Project command names from an ordered registry."""

    return tuple(spec.name for spec in specs)


def command_spec_map(specs: Sequence[CommandSpec]) -> Mapping[str, CommandSpec]:
    """Build the unique name lookup for an ordered registry."""

    registry = {spec.name: spec for spec in specs}
    if len(registry) != len(specs):
        raise ValueError("session command registry contains duplicate names")
    return registry


def advertised_command_names(specs: Sequence[CommandSpec], session: Any) -> Tuple[str, ...]:
    """Return command names whose negotiation predicate currently passes."""

    return tuple(spec.name for spec in specs if spec.advertised(session))


def dispatch_registered_command(
    session: Any,
    registry: Mapping[str, CommandSpec],
    command: Any,
    request: Dict[str, Any],
    expected_names: Sequence[str],
) -> Dict[str, Any]:
    """Select and invoke one registered adapter or preserve the typed refusal."""

    spec = registry.get(command) if isinstance(command, str) else None
    if spec is None:
        raise ScriptError(f"unknown command {command!r}; expected one of {', '.join(expected_names)}")
    return spec.dispatch(session, request)


def classify_read(_request: Mapping[str, Any]) -> MutationClass:
    return "read"


def classify_mutate(_request: Mapping[str, Any]) -> MutationClass:
    return "mutate"


def classify_launch(_request: Mapping[str, Any]) -> MutationClass:
    return "launch"


def classify_activate(_request: Mapping[str, Any]) -> MutationClass:
    return "activate"


def classify_close(_request: Mapping[str, Any]) -> MutationClass:
    return "close"


def classify_recover(_request: Mapping[str, Any]) -> MutationClass:
    return "recover"


def always_advertised(_session: Any) -> bool:
    return True


def never_advertised(_session: Any) -> bool:
    return False


def never_guards_window_inventory(_request: Mapping[str, Any]) -> bool:
    return False


def always_guards_window_inventory(_request: Mapping[str, Any]) -> bool:
    return True


def _qualification_fault_advertised(_session: Any) -> bool:
    return os.environ.get("VTCU_QUALIFICATION_WATCHER_FAULT") == "1"


def _find_classification(request: Mapping[str, Any]) -> MutationClass:
    realization = request.get("realization")
    if isinstance(realization, dict) and realization.get("enabled") is True:
        return "mutate"
    return "read"


def _find_guards_window_inventory(request: Mapping[str, Any]) -> bool:
    realization = request.get("realization")
    return bool(isinstance(realization, dict) and realization.get("enabled") is True)


def _attach_classification(request: Mapping[str, Any]) -> MutationClass:
    return "launch" if request.get("exe") else "mutate"


def _dict_payload(value: Any) -> Dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _required_dict_payload(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ScriptError(f"{label} must be an object")
    return dict(value)


def _dispatch_hello(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session._hello(request)


def _dispatch_observe(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.observe(
        label=str(request.get("label") or "observe"),
        verbosity=request.get("verbosity"),
        since_revision=request.get("since_revision"),
        resync=bool(request.get("resync", True)),
        visuals=request.get("visuals"),
        skip_ocr=bool(request.get("skip_ocr", False)),
    )


def _flattened_action(request: Mapping[str, Any]) -> tuple[str, str] | None:
    """Name the action type a caller put beside `action` instead of inside it.

    `act` takes an envelope: `{"action": {"type": ..., ...}}`. A caller that
    flattens it to `{"type": "press_key", "key": "ctrl+h"}` used to reach
    `_validate_action` with an empty dict and be told "Action is missing a
    string 'type'" - about a request that plainly contains one. A live agent
    read that literally, kept its `type`, and retried the same wrong shape
    three times. The mirror
    case - `type` nested one level too deep - has been named since
    `_misplaced_action_type`; this is the same courtesy for the envelope.
    """
    written = request.get("type")
    if not isinstance(written, str):
        return None
    resolved = resolve_action_type(written)
    return None if resolved is None else (written, resolved)


def _selection_capable(session: Any) -> bool:
    """Does this session implement the target-selection transaction?

    Looked up on the class, never through instance attribute fallbacks, so a
    stand-in session that answers every attribute is not mistaken for one.
    """
    return callable(getattr(type(session), "_attachment_transaction", None))


def _attachment_transaction(session: Any) -> Any:
    if _selection_capable(session):
        return type(session)._attachment_transaction(session)
    return contextlib.nullcontext({})


def _is_target_selection(action: Any) -> bool:
    from .session_exact_binding import SessionExactBindingMixin

    return SessionExactBindingMixin._is_target_selection(action)


def _dispatch_act(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    action = _dict_payload(request.get("action"))
    if not action:
        flattened = _flattened_action(request)
        if flattened is not None:
            written, resolved = flattened
            correction = (
                f"'{written}'" if written == resolved
                else f"'{written}' (use '{resolved}')"
            )
            raise ScriptError(
                f"Action is missing: {correction} is beside 'action', not "
                "inside it. Wrap the action: "
                f'{{"action": {{"type": "{resolved}", ...}}}}.'
            )
    window_before = getattr(session.backend, "_window_id", None)
    result = session.act(
        action,
        settle=request.get("settle"),
        observe=bool(request.get("observe", True)),
        verbosity=request.get("verbosity"),
        expect=request.get("expect"),
        retry=request.get("retry"),
    )
    if _selection_capable(session) and _is_target_selection(action) and isinstance(result, dict):
        # The method owns the selection transaction (it applies to direct
        # callers too); this only reports what it decided.
        result["selection"] = {
            "committed": bool(type(session)._selection_succeeded(result)),
            "exact_binding": session.exact_binding_state(),
        }
    if isinstance(result, dict):
        _note_reply_routes(session, result, window_before, request.get("mode"))
    return result


def _type_replacement(value: Any) -> Any:
    """Keep the splice spec intact through dispatch.

    ``bool()`` here once turned ``{"match": ...}`` into "overwrite the whole
    input", and the mapping-only exception left strings coerced the same way:
    a fresh agent sent the match form serialized as a JSON string and its
    document collapsed to the one replacement line.
    Dispatch no longer interprets the value at all; the executor's
    ``_resolve_replacement`` accepts exactly true, false and the object form
    and refuses anything else before writing. Only an omitted field defaults.
    """
    return True if value is None else value


def _dispatch_type(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    window_before = getattr(session.backend, "_window_id", None)
    result = session.type(
        query=request.get("query"),
        target=request.get("target"),
        handle=request.get("handle"),
        text=str(request.get("text", "")),
        submit=request.get("submit"),
        # Omitted stays None: only an explicit true asks for real focus (and
        # with it the focus path); see DesktopSession.type.
        real_focus=None if request.get("real_focus") is None else bool(request["real_focus"]),
        replace=_type_replacement(request.get("replace")),
        verify=request.get("verify", "auto"),
        expect=request.get("expect"),
        settle=request.get("settle"),
        observe=bool(request.get("observe", True)),
        verbosity=request.get("verbosity"),
        timeout=float(request.get("timeout", 3.0)),
        approval_token=request.get("approval_token"),
    )
    if isinstance(result, dict):
        _note_reply_routes(session, result, window_before, request.get("mode"))
    return result


def _note_reply_routes(
    session: Any, result: Dict[str, Any], window_before: Any, mode: Any
) -> None:
    """The post-action ``next`` notes, in precedence order: a closed bound
    window first, then the two dialog offers, each added only when no
    ``next`` is set.

    A dialog window the observation followed is offered its paired attach
    before a focused modal is offered its frame alone: the binding already
    holds that window natively, and Mousepad's modal Save As was otherwise
    offered its frame as "outside this binding", an attach that would have
    dropped the native half.
    """
    session.note_bound_window_closed(result)
    session.note_followed_dialog_window(result, window_before, mode)
    session.note_active_external_modal(result)


def _dispatch_fill_form(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.fill_form(
        _dict_payload(request.get("fields")),
        submit=request.get("submit"),
        expect=request.get("expect"),
        settle=request.get("settle"),
        verbosity=request.get("verbosity"),
    )


def _dispatch_perform(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.perform(
        _dict_payload(request.get("plan")),
        budget=request.get("budget"),
        verbosity=request.get("verbosity"),
    )


def _dispatch_find(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    find_request = {
        key: request[key]
        for key in (
            "query",
            "handle",
            "scope",
            "fresh",
            "return_handle",
            "read_text",
            "realization",
            "budget",
        )
        if key in request
    }
    try:
        validated_find = validate_navigation_request("find", find_request)
    except NavigationContractError as exc:
        source_query = request.get("query")
        if not isinstance(source_query, dict):
            source_query = request.get("goal")
        if not isinstance(source_query, dict):
            source_query = request
        corrected_query = {
            key: value
            for key, value in source_query.items()
            if key in SEMANTIC_QUERY_FIELDS
        }
        # A key with a known replacement is repaired, not discarded: a
        # caller that queried the 'label' it read off a target row gets a
        # next it can replay, not a narrower search it did not ask for.
        for key, value in source_query.items():
            replacement = QUERY_FIELD_SUGGESTIONS.get(key)
            if replacement and replacement not in corrected_query:
                corrected_query[replacement] = value
        result: Dict[str, Any] = {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": exc.to_dict(),
        }
        if corrected_query:
            scope = request.get("scope")
            result["next"] = {
                "command": "find",
                "arguments": {
                    "query": corrected_query,
                    "scope": (
                        scope if scope in {"current_window", "active_platform", "workspace"} else "current_window"
                    ),
                    "fresh": bool(request.get("fresh", False)),
                    "return_handle": True,
                },
                "reason": (
                    "replay this query: semantic target fields belong under "
                    "find.query, an unreadable key with a known replacement "
                    "is swapped, and route-only keys are dropped"
                ),
            }
        return result
    query = validated_find.get("query")
    handle = validated_find.get("handle")
    result = session.find(
        dict(query) if isinstance(query, dict) else None,
        handle=dict(handle) if isinstance(handle, dict) else None,
        scope=str(validated_find.get("scope") or "current_window"),
        fresh=bool(validated_find.get("fresh", False)),
        return_handle=bool(validated_find.get("return_handle", True)),
        read_text=bool(validated_find.get("read_text", False)),
        realization=validated_find.get("realization"),
        budget=validated_find.get("budget"),
    )
    return result


def _dispatch_navigation_route(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    route_request = {
        key: request[key] for key in ("goal", "scope", "source_brief_revision", "budget") if key in request
    }
    unknown = sorted(
        set(request)
        - {
            "command",
            "id",
            "client_protocol",
            "transport",
            "goal",
            "scope",
            "source_brief_revision",
            "budget",
        }
    )
    if unknown:
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": "invalid_request",
            "refusal": {
                "code": "invalid_request",
                "path": "request",
                "message": f"unknown navigation_route fields: {unknown}",
            },
        }
    try:
        validated_route = validate_navigation_request("navigation_route", route_request)
    except NavigationContractError as exc:
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": exc.to_dict(),
        }
    return session.navigation_route(
        goal=_required_dict_payload(validated_route.get("goal"), "navigation_route goal"),
        scope=str(validated_route["scope"]),
        source_brief_revision=validated_route.get("source_brief_revision"),
        budget=_required_dict_payload(validated_route.get("budget"), "navigation_route budget"),
    )


def _dispatch_launch(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.launch(
        exe=str(request.get("exe") or ""),
        arguments=request.get("arguments"),
        wait=float(request.get("wait", 0.0)),
        approval_token=request.get("approval_token"),
    )


def _dispatch_close_launch(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.close_launch(
        timeout=float(request.get("timeout", 5.0)),
        force=bool(request.get("force", False)),
    )


def _dispatch_applications(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.applications(limit=int(request.get("limit", 400)), query=request.get("query"))


def _dispatch_activate(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.activate(
        request.get("target"),
        wait=float(request.get("wait", 5.0)),
        approval_token=request.get("approval_token"),
    )


def _dispatch_close_activation(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.close_activation(
        activation_id=str(request.get("activation_id") or ""),
        timeout=float(request.get("timeout", 5.0)),
    )


#: Fields of the request envelope rather than of any command's request.
_REQUEST_ENVELOPE_FIELDS = frozenset({"command", "id", "client_protocol", "transport"})

#: Selector fields ``attach`` reads directly off the request. A ``windows``
#: row's ``attach`` object carries exactly these, which is why the contract
#: says to pass it unchanged as the request's selector rather than under a key.
_ATTACH_SELECTOR_FIELDS = (
    "active",
    "atspi_path",
    "atspi_root",
    "automation_id",
    "exe",
    "pid",
    "title",
    "title_re",
    "window_id",
)


def _wrapped_attach_shape(
    request: Mapping[str, Any],
) -> Tuple[str, Dict[str, Any]] | None:
    """Return a nested attach object the caller wrapped instead of inlining.

    ``windows`` hands back a row whose ``attach`` value *is* the request
    body.  Wrapping it under a key is the natural misreading, and it
    produces a request with no selector at all -- indistinguishable, to
    the attach path, from having supplied no target.  Naming the wrapper
    turns a true-but-useless "no target" into the one-line repair.
    """
    if any(field in request for field in _ATTACH_SELECTOR_FIELDS):
        return None
    for key, value in request.items():
        if not isinstance(value, Mapping):
            continue
        inlined = {
            field: value[field]
            for field in _ATTACH_SELECTOR_FIELDS
            if field in value
        }
        if inlined:
            if "platform" in value:
                inlined["platform"] = value["platform"]
            return key, inlined
    return None


def _dispatch_attach(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """The public attach: one attach, or a launch and the pairing it asked for.

    ``pair: true`` beside ``exe`` binds, in the same call, the paired attach
    the launch's reply offers (:func:`_pair_the_launch`); anywhere else it
    is refused before anything runs.
    """
    pair = request.get("pair")
    if pair is not None and pair is not False:
        refused = _pair_request_refusal(request)
        if refused is not None:
            return refused
    result = _attach_once(session, request)
    if pair is True and result.get("attached") is True:
        return _pair_the_launch(session, request, result)
    return result


def _pair_request_refusal(request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Refuse a ``pair`` that cannot be honored, before anything runs."""
    if request.get("pair") is not True:
        problem = "pair is true or false"
    elif not request.get("exe"):
        problem = (
            "pair pairs the window a launch ('exe') opens with the frame the tool "
            "lists for it. A window that already exists is paired by passing its "
            "windows row's attach object, which carries the pairing when the tool "
            "can name one frame"
        )
    elif request.get("observe") is False:
        problem = (
            "pair reads the launched window's frames from the attach's own "
            "observation, so it cannot go with observe: false"
        )
    else:
        return None
    return {
        "status": "refused",
        "attached": False,
        "outcome": "not_applied",
        "error": "invalid_request",
        "refusal": {"code": "invalid_request", "path": "request.pair", "message": problem},
    }


#: Fields of a launch request the paired attach it asked for carries too.
_PAIRING_PASSED_FIELDS = ("mode", "platform", "verbosity")


def _pair_the_launch(
    session: Any, request: Mapping[str, Any], launched: Dict[str, Any]
) -> Dict[str, Any]:
    """Bind the pairing a launch's reply offers, in the same call.

    A launch binds the native window alone. Where that binding refuses
    accessibility targets (WSLg's X server attributes no window to a
    process), its reply offers the paired attach of the one frame its
    observation lists for the window, and in all 5 DeepSeek runs that
    relaunched Mousepad that attach was the next call. ``pair: true`` asks
    for it up front: the tool sends exactly the attach it would have
    offered, so the pairing stays the caller's choice from the tool's own
    published addresses, never a proven identity, and it is made only where
    the tool names one frame. Otherwise the launch's reply stands, with
    ``pairing`` saying why.
    """
    offered = launched.get("next")
    selector = (
        offered.get("attach")
        if isinstance(offered, Mapping) and offered.get("command") == "attach"
        else None
    )
    window_id = (launched.get("window") or {}).get("window_id")
    if not (
        isinstance(selector, Mapping)
        and window_id is not None
        and str(selector.get("window_id")) == str(window_id)
        and selector.get("atspi_path") is not None
    ):
        targets_refused = any(
            isinstance(row, Mapping) and row.get("code") == "window_ownership_ambiguous"
            for row in launched.get("limitations") or ()
        )
        launched["pairing"] = {
            "paired": False,
            "reason": (
                "the launch's observation lists no one frame for this window, so "
                "none was chosen; next names the route"
                if targets_refused
                else "not needed: this binding reaches the window's controls itself"
            ),
        }
        return launched
    paired = _attach_once(session, {
        **dict(selector),
        **{key: request[key] for key in _PAIRING_PASSED_FIELDS if key in request},
    })
    if paired.get("attached") is not True:
        refusal = paired.get("refusal") if isinstance(paired.get("refusal"), Mapping) else {}
        launched["pairing"] = {
            "paired": False,
            "reason": (
                "the paired attach was refused, so the launch's binding stands: "
                f"{refusal.get('code') or paired.get('error')}"
            ),
        }
        return launched
    paired["launched_pid"] = launched.get("launched_pid")
    paired["pairing"] = {"paired": True}
    return paired


def _attach_once(session: Any, request: Mapping[str, Any]) -> Dict[str, Any]:
    """One attach: selection AND its automatic observation, one unit.

    The exact native binding (and epoch, execution surface, watcher) that
    ``attach`` installs is provisional until this function's success
    boundary. An observation the binding refuses, any exception and any
    cancellation roll the whole selection back to the previous binding.
    """
    from .session_exact_binding import ExactBindingRefused

    with _attachment_transaction(session) as txn:
        result = session.attach(
            exe=request.get("exe"),
            arguments=request.get("arguments"),
            pid=request.get("pid"),
            window_id=request.get("window_id"),
            active=bool(request.get("active", False)),
            title=request.get("title"),
            title_re=request.get("title_re"),
            automation_id=request.get("automation_id"),
            atspi_root=request.get("atspi_root"),
            atspi_path=request.get("atspi_path"),
            launch_wait=float(request.get("launch_wait", 3.0)),
            approval_token=request.get("approval_token"),
        )
        if not result.get("attached"):
            wrapped = _wrapped_attach_shape(request)
            if wrapped is not None:
                key, inlined = wrapped
                # The caller's own request with the wrapped object's fields
                # at the top level: everything it sent - its own explicit
                # mode included, never a default - except the wrapper. A
                # `next.arguments` like every other `next`, so the
                # continuation predicate reads the whole request.
                corrected = {
                    field: value
                    for field, value in request.items()
                    if field != key and field not in _REQUEST_ENVELOPE_FIELDS
                }
                corrected.update(inlined)
                result["next"] = {
                    "command": "attach",
                    "arguments": corrected,
                    "reason": (
                        f"Attach fields are flat: the {key!r} object was read as "
                        "an unknown field, so no target was supplied. These "
                        "arguments are this same request with that object's "
                        "fields at the top level."
                    ),
                }
            return result
        if request.get("observe", True):
            try:
                result["observation"] = session.observe(
                    label="attach", verbosity=request.get("verbosity")
                )
            except ExactBindingRefused as refused:
                # The attach did not reach its success boundary: leaving the
                # transaction uncommitted restores the previous binding.
                failure = session._exact_binding_envelope(refused)
                from .platform.dispatch_scope import current_scope

                scope = current_scope()
                activated = scope is not None and scope.evidence().dispatched is not False
                # A launch-attach started a process before its observation
                # was refused. The refusal used to rebuild the reply without
                # it - `launched_pid: null` while the editor it started kept
                # running, unowned, past the end of the run.
                launched_pid = result.get("launched_pid")
                failure.update(
                    attached=False,
                    error="attach_observation_refused",
                    window_id=request.get("window_id"),
                    launched_pid=launched_pid,
                    binding_preserved=True,
                    # The binding was not applied, but selecting the window
                    # may have activated it natively: not a clean NO.
                    outcome="unknown" if activated or launched_pid is not None else "not_applied",
                )
                if refused.code == "exact_binding_stale":
                    # Report the attempted ID, not the binding restored below.
                    # Neither suspension nor a handoff is an attach to replay.
                    recovery = failure["next"]["reason"]
                    failure["next"]["command"] = None
                else:
                    recovery = "Observe, then retry the attach"
                failure["refusal"] = {
                    **refused.refusal,
                    "message": (
                        "the requested window was selected"
                        + (" (its native activation was sent)" if activated else "")
                        + ", but its attachment observation was refused ("
                        f"{refused.code}), so the attach did not complete: "
                        "the previous binding, execution surface and event "
                        "stream are restored and the new window holds no "
                        "authority. "
                        + (
                            f"The process this attach launched (pid {launched_pid}) "
                            "is still running and is not attached. "
                            if launched_pid is not None else ""
                        )
                        + recovery
                    ),
                }
                refused_attach = failure
            else:
                txn["committed"] = True
                refused_attach = None
        else:
            txn["committed"] = True
            refused_attach = None
    if refused_attach is not None:
        # Read after the rollback: the binding the session holds now.
        restored = session.exact_binding_state()
        refused_attach["refusal"]["exact_binding"] = restored or {}
        if restored is not None:
            refused_attach["exact_binding"] = restored
        return refused_attach
    _remember_attach(session, request)
    notice = session.attach_target_route_notice(mode=request.get("mode"))
    if notice is not None:
        # The binding is committed, so the gap is this reply's own fact:
        # say at attach that targets will be refused, with the paired
        # attach as the concrete next. A paired-frame attach has no gap,
        # so its frame_pair_unproven limitation never collides here.
        existing = result.get("limitations")
        merged = list(notice["limitations"])
        if isinstance(existing, list):
            merged.extend(row for row in existing if row not in merged)
        result["limitations"] = merged
        result["next"] = notice["next"]
    pointer = session.attach_pointer_notice()
    if pointer is not None:
        # Said on the first attach it applies to: what the pointer cannot
        # do here, beside whatever the binding's own limitations say.
        existing = result.get("limitations")
        result["limitations"] = [*(existing if isinstance(existing, list) else []), pointer]
    if result.get("next") is None:
        save = session.attach_save_route()
        if save is not None:
            # A save chooser names its file and presses Save in one `type`.
            result["next"] = save
    return result


# The fields of an attach request kept for a later ``next``, as the caller
# sent them - mode and platform included. Its own name: sharing
# ``_ATTACH_SELECTOR_FIELDS`` replaced that list, so ``_wrapped_attach_shape``
# read ``mode`` as a selector and never named a wrapped object.
_REMEMBERED_ATTACH_FIELDS = (
    "window_id", "pid", "title", "title_re", "automation_id",
    "atspi_root", "atspi_path", "platform", "mode",
)


def _remember_attach(session: Any, request: Dict[str, Any]) -> None:
    """Keep the last eight committed attach requests, as the caller sent them.

    When an action closes the window the current binding names (a Save
    dialog bound as a frame), the reply offers the latest one before it that
    names another window as its ``next``: the caller's own earlier request,
    which attach re-checks in full. A dialog is often attached twice, by its
    window and then paired with its frame, so the window before it can be
    more than one request back. Nothing here binds anything.
    """
    selector = {
        key: copy.deepcopy(request[key])
        for key in _REMEMBERED_ATTACH_FIELDS
        if request.get(key) is not None
    }
    history = list(getattr(session, "_attach_history", ()) or ())
    history.append(selector)
    session._attach_history = history[-8:]


def _dispatch_windows(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    current = session._current_window()
    attached = bool(current.get("window_id") or current.get("handle") or current.get("title"))
    desktop = bool(request.get("desktop", False)) or not attached
    list_windows = getattr(
        session.backend,
        "list_desktop_windows" if desktop else "list_windows",
        None,
    )
    inventory_failure: list = []

    def read(lister: Any) -> Any:
        # The registry read can fail while the X server answers,
        # or succeed while listing applications whose windows it did not
        # read. The rows that were read are kept, and the
        # failure is kept beside them: the reply below is then a partial
        # inventory that says so, never a short ordinary one.
        try:
            return lister()
        except AccessibilityInventoryError as exc:
            inventory_failure.append(exc)
            return list(exc.windows)

    windows = read(list_windows) if list_windows else []
    fell_back = False
    if not desktop and not any(window.get("window_id") for window in windows):
        # A native-only attachment (a portal Save dialog has no X11 window)
        # otherwise answers with itself alone, while `next` tells the agent to
        # attach to a listed window_id the inventory does not contain. This is
        # the documented cold-start escape hatch and the agent surface has no
        # desktop flag to reach past it, so widen instead of stranding.
        desktop_windows = getattr(session.backend, "list_desktop_windows", None)
        if desktop_windows is not None:
            windows = read(desktop_windows)
            desktop = True
            fell_back = True
    if not desktop:
        session._reconcile_windows(windows)
    dialogs = session._dialog_index()
    for window in windows:
        if window.get("window_type") in (None, "normal"):
            window.pop("window_type", None)
        facts = dialogs.get(str(window.get("window_id")))
        if facts:
            window["dialog"] = {
                "purpose": facts.get("purpose"),
                "purpose_evidence": facts.get("purpose_evidence"),
                "message": facts.get("message"),
                "buttons": facts.get("buttons"),
            }
        window.setdefault("attach", {"window_id": window.get("window_id")})
    launch_status = getattr(session.backend, "owned_launch_status", lambda: None)()
    result = {
        "windows": windows,
        "count": len(windows),
        "scope": "desktop" if desktop else "application",
        "attached": attached,
        "launch": launch_status,
        "modal_stack": session.modal_stack(),
        # Name the selector the rows actually carry. On native Wayland every
        # row's `window_id` is None and its authority is the `attach` object
        # (title/pid/atspi_root/atspi_path), so advising "attach with its
        # native window_id" named a field that was not there: an
        # improvised `exe` alongside the attach fields was refused
        # invalid_request. The attach
        # object is Rule 1 of the contract and is correct on every platform;
        # it is the selector, not the whole request - attach also needs the
        # caller's own explicit mode, which nothing here can choose.
        "next": (
            "Choose a focused or titled window and pass its windows[].attach "
            "object unchanged as the attach selector, beside your own "
            "explicit mode."
            if desktop
            else (
                "Pass a listed windows[].attach object unchanged, beside your "
                "own explicit mode, to switch windows."
            )
        ),
    }
    if fell_back:
        result["scope_widened"] = (
            "the current attachment exposes no native window id, so this is "
            "the desktop inventory rather than the attached application's"
        )
    if inventory_failure:
        # "partial" is a failed reply on every surface (`ok: false`, MCP
        # `isError`), and unlike a coded refusal it does not forbid the
        # retry that is the right next step. One envelope for both causes;
        # `inventory.accessibility` says which.
        failure = inventory_failure[-1]
        incomplete = bool(failure.unread_applications)
        result.update({
            "status": "partial",
            "error": "accessibility_inventory_failed",
            "inventory_complete": False,
            "inventory": failure.inventory(),
            "retry_allowed": True,
            "message": (
                "The accessibility registry lists applications whose windows "
                "were not read (inventory.unread_applications), so this is "
                "not the whole desktop: a window only one of them shows "
                "(native Wayland) is missing, not absent. The listed rows "
                "were read and their attach objects are valid."
                if incomplete
                else
                "The accessibility registry could not be read, so this is "
                "not the whole desktop: a window only accessibility names "
                "(native Wayland) is missing, not absent. The listed rows "
                "come from the X server and their attach objects are valid."
            ),
            "next": {
                "command": "windows",
                "reason": (
                    (
                        "Repeat once those applications answer. "
                        if incomplete
                        else "Repeat once the registry settles. "
                    )
                    + "A listed windows[].attach object may be passed "
                    "unchanged, beside your own explicit mode; a window "
                    "that is not listed has not been ruled out."
                ),
            },
        })
    return result


def _dispatch_status(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return session.status()


def _dispatch_recall(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return session.recall()


def _dispatch_recover(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.recover(
        dismiss=bool(request.get("dismiss", True)),
        close=bool(request.get("close", False)),
        max_dismiss=int(request.get("max_dismiss", 3)),
        window_id=request.get("window_id"),
        verbosity=request.get("verbosity"),
    )


def _dispatch_scroll_into_view(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.scroll_into_view(
        query=request.get("query"),
        target=request.get("target"),
        handle=request.get("handle"),
        verbosity=request.get("verbosity"),
    )


def _dispatch_wait_for(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.wait_for(
        _dict_payload(request.get("expect")),
        timeout=float(request.get("timeout", 10.0)),
        poll=float(request.get("poll", 0.5)),
        verbosity=request.get("verbosity"),
    )


def _dispatch_wait_delta(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.wait_delta(
        since_revision=request.get("since_revision"),
        timeout=float(request.get("timeout", 10.0)),
        quiescence=float(request.get("quiescence", 0.12)),
        event_types=request.get("event_types"),
        expect=request.get("expect"),
        resync=bool(request.get("resync", True)),
        verbosity=request.get("verbosity"),
    )


def _dispatch_events(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.events(
        since_revision=request.get("since_revision"),
        limit=int(request.get("limit", 500)),
    )


def _dispatch_watch_status(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return session.watch_status()


def _dispatch_brief(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    if "navigation" in request:
        return session.navigation_brief(request)
    return session.brief(acts=int(request.get("acts", 5)))


def _dispatch_goal(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """Declare, read, or clear the session's task goal.

    Declaring arms the task ledger, which then rides on every subsequent
    response. Reading and clearing never change the desktop, so this is a
    read: it must stay callable when an input path is refusing.
    """
    ledger = session.ledger
    if request.get("clear") is True:
        ledger.clear()
        return {"status": "ok", "goal": None, "declared": False}
    raw = request.get("goal")
    if raw is None:
        # The whole-ledger read: the riding ledger sends only new
        # ``established``/``unverified`` entries once they have been seen,
        # and every delta names this route for the whole list. It must
        # really return everything, so the agent surface never compacts it.
        return {
            "status": "ok",
            "goal": ledger.goal,
            "declared": ledger.armed,
            **({"ledger": ledger.snapshot()} if ledger.armed else {}),
        }
    if not isinstance(raw, str) or not raw.strip():
        raise ScriptError(
            "goal requires non-empty text describing what this session is "
            "trying to accomplish, or {\"clear\": true} to drop it"
        )
    ledger.declare(raw, revision=int(getattr(session, "_scene_revision", 0)))
    return {"status": "ok", "goal": ledger.goal, "declared": True}


def _dispatch_close(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return {"closing": True, "status": session.status()}


def _dispatch_latest_state(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return session.latest_state()


def _dispatch_get_node(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.get_node(str(request.get("node_id") or ""))


def _dispatch_by_role(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.by_role(str(request.get("role") or ""))


def _dispatch_by_label(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.by_label(str(request.get("prefix") or ""))


def _dispatch_children_of(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.children_of(str(request.get("node_id") or ""))


def _dispatch_ancestor_path(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.ancestor_path(
        str(request.get("node_id") or ""),
        max_depth=int(request.get("max_depth", 4)),
    )


def _dispatch_changed_since(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session.changed_since(int(request.get("since_revision", 0)))


def _dispatch_history(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    return session._handle_history(request)


def _dispatch_qualification_stop_watcher(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    return session._inject_qualification_watcher_fault()


def _dispatch_qualification_read_text(session: Any, _request: Dict[str, Any]) -> Dict[str, Any]:
    if os.environ.get("VTCU_QUALIFICATION_NATIVE_READBACK") != "1":
        raise ScriptError("native qualification readback is disabled")
    reader = getattr(session.backend, "qualification_read_text", None)
    if not callable(reader):
        raise ScriptError("backend has no native qualification readback")
    result = reader()
    if not isinstance(result, dict):
        raise ScriptError("native qualification readback returned no receipt")
    return result


def _public_spec(
    name: str,
    classify: MutationClassifier,
    dispatch: DispatchAdapter,
    *,
    guards_window_inventory: InventoryGuardPredicate = never_guards_window_inventory,
) -> CommandSpec:
    return CommandSpec(
        name=name,
        version=1,
        acl="public",
        classify=classify,
        dispatch=dispatch,
        advertised=always_advertised,
        guards_window_inventory=guards_window_inventory,
    )


CORE_COMMAND_SPECS = (
    _public_spec("observe", classify_read, _dispatch_observe),
    _public_spec(
        "act",
        classify_mutate,
        _dispatch_act,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec(
        "type",
        classify_mutate,
        _dispatch_type,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec(
        "fill_form",
        classify_mutate,
        _dispatch_fill_form,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec(
        "perform",
        classify_mutate,
        _dispatch_perform,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec(
        "find",
        _find_classification,
        _dispatch_find,
        guards_window_inventory=_find_guards_window_inventory,
    ),
    _public_spec("navigation_route", classify_read, _dispatch_navigation_route),
    _public_spec("launch", classify_launch, _dispatch_launch),
    _public_spec("close_launch", classify_close, _dispatch_close_launch),
    _public_spec("applications", classify_read, _dispatch_applications),
    _public_spec("activate", classify_activate, _dispatch_activate),
    _public_spec("close_activation", classify_close, _dispatch_close_activation),
    _public_spec(
        "attach",
        _attach_classification,
        _dispatch_attach,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec("windows", classify_read, _dispatch_windows),
    _public_spec("status", classify_read, _dispatch_status),
    _public_spec("recall", classify_read, _dispatch_recall),
    _public_spec(
        "recover",
        classify_recover,
        _dispatch_recover,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec(
        "scroll_into_view",
        classify_mutate,
        _dispatch_scroll_into_view,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec("wait_for", classify_read, _dispatch_wait_for),
    _public_spec("wait_delta", classify_read, _dispatch_wait_delta),
    _public_spec("events", classify_read, _dispatch_events),
    _public_spec("watch_status", classify_read, _dispatch_watch_status),
    _public_spec("brief", classify_read, _dispatch_brief),
    _public_spec("goal", classify_read, _dispatch_goal),
    _public_spec(
        "close",
        classify_close,
        _dispatch_close,
        guards_window_inventory=always_guards_window_inventory,
    ),
    _public_spec("latest_state", classify_read, _dispatch_latest_state),
    _public_spec("get_node", classify_read, _dispatch_get_node),
    _public_spec("by_role", classify_read, _dispatch_by_role),
    _public_spec("by_label", classify_read, _dispatch_by_label),
    _public_spec("children_of", classify_read, _dispatch_children_of),
    _public_spec("ancestor_path", classify_read, _dispatch_ancestor_path),
    _public_spec("changed_since", classify_read, _dispatch_changed_since),
    _public_spec("history", classify_read, _dispatch_history),
)

PUBLIC_SESSION_COMMAND_SPECS = CORE_COMMAND_SPECS
NONPUBLIC_SESSION_COMMAND_SPECS = (
    CommandSpec(
        name="hello",
        version=1,
        acl="transport",
        classify=classify_read,
        dispatch=_dispatch_hello,
        advertised=never_advertised,
        guards_window_inventory=never_guards_window_inventory,
    ),
    CommandSpec(
        name="_qualification_stop_watcher",
        version=1,
        acl="qualification",
        classify=classify_mutate,
        dispatch=_dispatch_qualification_stop_watcher,
        advertised=_qualification_fault_advertised,
        guards_window_inventory=never_guards_window_inventory,
    ),
    CommandSpec(
        name="_qualification_read_text",
        version=1,
        acl="qualification",
        classify=classify_read,
        dispatch=_dispatch_qualification_read_text,
        advertised=never_advertised,
        guards_window_inventory=never_guards_window_inventory,
    ),
)
SESSION_COMMAND_SPECS = PUBLIC_SESSION_COMMAND_SPECS + NONPUBLIC_SESSION_COMMAND_SPECS
CORE_COMMANDS = command_names(CORE_COMMAND_SPECS)
