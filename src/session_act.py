"""Act/type/recover commands and selector memory for the desktop session.

Methods here are mixed into ``DesktopSession`` (see ``src/session.py``);
all shared state lives on the session instance."""

from __future__ import annotations
import copy
import os
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from . import selector_memory
from .scene import (
    ITEM_ROLES,
    _bbox,
    _expect_match,
    _is_scroller,
    _scroll_overflow,
    _shared_scroll_geometry,
    _shown,
    check_expectations,
    list_left_open,
    named_node_at,
    node_capabilities,
    open_list_owner,
    option_chosen_by_select_only,
    option_of_open_list,
    resolve_query,
    summarize_effects,
    with_window_closed,
)
from .script.schema import (
    DIRECT_SEMANTIC_TEXT_ROUTE,
    PRESS_KEY_MAX_REPEAT,
    SELECTOR_FIELDS,
    ScriptError,
    classify_action_tier,
    pixel_route_for_action,
    retained_target_pixel_route,
    validate_script,
)
from .session_common import (
    _CURRENT_WINDOW_UNAVAILABLE,
    _OWNERSHIP_TARGET_REFUSED,
    _ownership_unproven,
    _current_window_ownership_gap,
    _expectation_effect_cap,
    _is_close_action,
    _is_transient_dispatch_error,
    _mark_close_not_replayable,
    _ownership_target_refusal_next,
    _project_event_wait,
    _project_response_events,
    _proposal_public,
    _raised_stage_evidence,
    CLOSE_SINGLE_SHOT_REASON,
    close_single_shot,
    note_uncertain_close,
    uncertain_close_block,
)
from .session_exact_binding import pending_close_recipient, pending_close_refusal
from .sdk.navigation_contract import NavigationContractError, validate_semantic_query
from .sdk.navigation_target import SemanticHandleRefusal
from .timing import begin_process_timing, finish_process_timing
from .backends.visual_policy import (
    ATTACHED_VISUAL_INPUT_CODE,
    AttachedVisualInputRefused,
    require_unbound_visual_input,
)
from .platform.contracts import (
    AccessibilityInventoryError,
    AuthorityRefusedError,
    BUTTON_NOT_PRESSABLE,
    MENU_ITEM_KEYBOARD_ONLY,
    ROW_NOT_SELECTED,
)
from .platform.authority import AUTHORITY_ARGUMENT_MISMATCH
from .safety.approvals import classify_with_operator_approval, risk_blocked
from .safety.rules import risk_target
from .platform.dispatch_scope import (
    ExecutionEvidence,
    auxiliary_scope,
    current_scope,
    in_dispatch_scope,
    primary_scope,
    mark,
    record_effect,
    publish_execution,
    publishes_dispatch_verdict,
)



def _action_pixel_route(action: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """Name the pixel-derived route an action would actually dispatch.

    Delegates the effective-route decision to
    :func:`src.script.schema.pixel_route_for_action` (read-only actions,
    explicit coords/region, and semantic-address precedence are decided
    there), then names the request field for the refusal receipt. No scene
    or backend read happens here.
    """
    route = pixel_route_for_action(dict(action))
    if route is None:
        return None
    if route in {"visual_drag", "hover", "template"}:
        path = "request.action.visual"
    elif action.get("text") is not None:
        path = "request.action.text"
    else:
        path = "request.action.ocr_text"
    return route, path


def _node_pixel_route(node: Mapping[str, Any]) -> Optional[str]:
    """Name why a resolved scene node has only a pixel-derived address.

    A node fused with a live accessibility control keeps that semantic
    authority and is never classified here, even when OCR or vision also
    contributed text or a proposal. Only nodes with no tree source are
    pixel-only: a template match, a vision proposal region, or OCR text.
    """
    if not isinstance(node, Mapping) or not node:
        return None
    sources = {str(source) for source in (node.get("sources") or [])}
    if "tree" in sources:
        return None
    if node.get("visual"):
        # A template is re-matched live, so it is the effective route even
        # when a fusion proposal also rides the node.
        return "scene_vision_template"
    if isinstance(node.get("proposal"), Mapping):
        return "scene_vision_proposal"
    if "ocr" in sources:
        return "scene_ocr_target"
    if "vision" in sources:
        return "scene_vision_template"
    return None


def _retained_target_pixel_route(target: Mapping[str, Any]) -> Optional[str]:
    """Classify a candidates.json/retained target record by its own kind."""
    return retained_target_pixel_route(dict(target))


def _attached_visual_refusal(
    exc: AttachedVisualInputRefused,
    *,
    route: str,
    path: str,
) -> Dict[str, Any]:
    """Publish a typed attached-visual refusal with non-replayable certainty."""
    code = str(getattr(exc, "code", "") or ATTACHED_VISUAL_INPUT_CODE)
    message = str(exc)
    return {
        "status": "refused",
        "outcome": "not_applied",
        "retry_allowed": False,
        "error": code,
        "message": message,
        "refusal": {
            "code": code,
            "path": path,
            "message": message,
            "route": route,
        },
    }


def _require_unbound_visual_for_action(
    backend: Any,
    action: Mapping[str, Any],
) -> Optional[Dict[str, Any]]:
    """Admission for an action that declares a pixel-derived selector."""
    route = _action_pixel_route(action)
    if route is None:
        return None
    route_name, path = route
    try:
        require_unbound_visual_input(backend)
    except AttachedVisualInputRefused as exc:
        return _attached_visual_refusal(exc, route=route_name, path=path)
    return None


def _require_unbound_visual_route(
    backend: Any,
    route: str,
    *,
    path: str = "request.action.target",
) -> Optional[Dict[str, Any]]:
    """Admission for one known pixel route, returned as a refusal or None."""
    try:
        require_unbound_visual_input(backend)
    except AttachedVisualInputRefused as exc:
        return _attached_visual_refusal(exc, route=route, path=path)
    return None


def _require_unbound_visual_for_node(
    backend: Any,
    node: Mapping[str, Any],
    *,
    path: str = "request.action.target",
) -> Optional[Dict[str, Any]]:
    """Admission for an action whose resolved scene node is pixel-only."""
    route = _node_pixel_route(node)
    if route is None:
        return None
    return _require_unbound_visual_route(backend, route, path=path)


def _validate_submit_shape(submit: Any, label: str) -> None:
    """Refuse a submit this call cannot honour, before anything dispatches.

    ``submit`` is ``{"button": ...}`` or ``{"key": ...}``. The guard used
    to key on ``isinstance(submit, dict)``, so a truthy non-dict --
    ``submit: true`` is the natural guess, and a Windows drive sent
    exactly that -- skipped the submit path *and* the shape check: no
    key was pressed, no error was raised, and the response reported
    ``submit: null`` with ``submitted: false`` for a submit the caller
    had asked for. Silently answering a different question than the one
    asked is the failure mode this whole contract exists to prevent, so
    an unusable shape is named instead of dropped.
    """
    from .script.schema import ScriptError

    if submit is None:
        return
    if not isinstance(submit, dict):
        raise ScriptError(
            f"{label} submit must be an object: "
            '{"button": {"name": ..., "role": ...}} or {"key": "Return"}; '
            f"received {type(submit).__name__} {submit!r}"
        )
    if submit and not ("button" in submit or "key" in submit):
        raise ScriptError(f"{label} submit requires 'button' or 'key'")


def _staged_outcome(staged: Mapping[str, Any]) -> Dict[str, Any]:
    """The requested mutation's effect for ONE stage of a compound call,
    for that stage's own entry: its stated verdict (a ``type`` stage states
    it on ``enter``), or - for a failed stage that stated none - what its
    measured execution says: nothing left is ``not_applied``, anything else
    ``unknown``. A ``fill_form`` field whose write was lost used to keep only
    its error, and the call read as ``applied`` over an unknown field.
    Empty for a successful stage that states nothing."""
    outcome = staged.get("outcome")
    enter = staged.get("enter")
    if not outcome and isinstance(enter, Mapping):
        outcome = enter.get("outcome")
    if outcome:
        return {"outcome": outcome}
    if staged.get("status") == "ok":
        return {}
    evidence = ExecutionEvidence.from_dict(staged.get("execution"))
    if evidence is None:
        # The established reading of an absent ``dispatched``: a known NO.
        return {"outcome": "not_applied" if staged.get("dispatched", False) is False else "unknown"}
    left_nothing = evidence.dispatched is False and not evidence.unresolved_effects
    return {"outcome": "not_applied" if left_nothing else "unknown"}


def _staged_refusal_detail(staged: Mapping[str, Any]) -> Dict[str, Any]:
    """What a REFUSED stage of a compound call said - its outcome, refusal
    (code, receipt) and the guidance it carried - for its own entry, so the
    compound keeps it; and a stage stopped by a refusal only after it had
    dispatched keeps that ``later_refusal``. Empty for a stage that did not
    refuse."""
    detail: Dict[str, Any] = {}
    if staged.get("status") == "refused":
        detail = {key: copy.deepcopy(staged[key]) for key in ("outcome", "refusal", "next") if key in staged}
    if isinstance(staged.get("later_refusal"), Mapping):
        detail["later_refusal"] = copy.deepcopy(staged["later_refusal"])
    return detail


def _refused_after_applied_stage(stage: str, staged: Mapping[str, Any]) -> Dict[str, Any]:
    """Top-level facts of a compound call (``type`` with submit, ``fill_form``)
    whose later ``stage`` refused before it dispatched after an earlier stage
    had applied: a partial application, published as ``error`` and never as a
    refusal of the whole call, which would say nothing ran (the agent
    projection rejects that label beside an invoked mutation). The refusal
    stays on its stage; replaying the call is never allowed - it would redo
    the applied prefix - and the guidance the refusal carried is carried up."""
    facts: Dict[str, Any] = {"error": f"{stage}_refused", "retry_allowed": False}
    guidance = staged.get("next")
    if isinstance(guidance, dict):
        facts["next"] = copy.deepcopy(guidance)
    return facts


def _failed_after_applied_stage(stage: str, staged: Mapping[str, Any]) -> Dict[str, Any]:
    """Top-level facts of a compound call whose later ``stage`` FAILED after
    an earlier stage had applied. The stage's real code and message become
    the call's ``error``: without this the reply said only "command failed
    with status 'error'" and buried the reason inside the stage block, where
    an agent cannot act on it. A ``next`` the stage carried is carried up."""
    code = staged.get("error")
    message = code if isinstance(code, str) and code else "the stage failed"
    refusal = staged.get("refusal")
    if not isinstance(refusal, Mapping):
        refusal = staged.get("later_refusal")
    if isinstance(refusal, Mapping) and isinstance(refusal.get("message"), str) and refusal["message"]:
        message = f"({code}) {refusal['message']}" if isinstance(code, str) and code else refusal["message"]
    facts: Dict[str, Any] = {"error": f"{stage} failed: {message}", "retry_allowed": False}
    guidance = staged.get("next")
    if isinstance(guidance, dict):
        facts["next"] = copy.deepcopy(guidance)
    return facts


def _submit_button_next(button: Any) -> Optional[Dict[str, Any]]:
    """The next step for a ``type`` whose submit button did not click: the
    text is entered, so clicking the button itself is the remaining move."""
    if isinstance(button, dict):
        semantic = {
            key: copy.deepcopy(value)
            for key, value in button.items()
            if key in ("query", "name", "role", "automation_id") and value is not None
        }
        if semantic and "query" not in semantic:
            semantic = {"query": semantic}
        action = {"type": "click_target", **semantic}
    elif isinstance(button, str) and button:
        action = {"type": "click_target", "target": button}
    else:
        return None
    return {
        "command": "act",
        "arguments": {"action": action},
        "reason": (
            "the text is entered; the submit click did not run - click the "
            "submit button itself, then observe"
        ),
    }


def _grant_bound_submit_button(session: Any) -> Optional[Mapping[str, Any]]:
    """The submit button as the call's grant admitted it, when the issuer
    bound it to one scene node at admission; else ``None``."""
    from .platform import authority as _authority

    operation = getattr(session, "_current_operation_authority", None)
    grant = getattr(getattr(operation, "decision", None), "grant", None)
    bound = getattr(grant, "effect_relevant_arguments", None)
    submit = bound.get("submit") if isinstance(bound, Mapping) else None
    button = submit.get("button") if isinstance(submit, Mapping) else None
    if isinstance(button, Mapping) and button.get(_authority.REFERENCE_BINDING_KEY):
        return button
    return None


def _first_stage_refusal(staged: Mapping[str, Any]) -> Dict[str, Any]:
    """Top-level facts of a compound call whose FIRST stage refused before
    anything of the call ran: the call as a whole is that refusal - its code,
    receipt, what it forbids and the guidance it carried."""
    facts: Dict[str, Any] = {"outcome": "not_applied"}
    for key in ("error", "retry_allowed", "refusal", "next"):
        if key in staged:
            facts[key] = copy.deepcopy(staged[key])
    return facts


def _editable_candidates(scene: Any, limit: int = 3) -> List[Dict[str, Any]]:
    """Scene nodes that can take text, for a refused ``type``; bounded. A
    control shown nowhere takes none."""
    nodes = (scene or {}).get("nodes") if isinstance(scene, dict) else None
    rows: List[Dict[str, Any]] = []
    for node_id, node in (nodes or {}).items():
        if (
            not isinstance(node, dict)
            or "enter_text" not in node_capabilities(node)
            or not _shown(node)
        ):
            continue
        rows.append({"id": node_id, "name": node.get("name"), "role": node.get("role")})
        if len(rows) >= limit:
            break
    return rows


# A dedicated text control is always a safer write target than a container
# that merely hosts one. `combo box` advertises `enter_text` in the scene, but
# whether its edit child is addressable is a native question the scene cannot
# answer - on Win32 it frequently is not.
_DEDICATED_TEXT_ROLES = frozenset(
    {"edit", "editcontrol", "text box", "textbox", "password edit", "document"}
)


def _writable_disambiguation(
    scene: Any, resolution: Mapping[str, Any], limit: int = 3
) -> List[Dict[str, Any]]:
    """The disambiguation rows `type` can actually write to, best first.

    An ambiguous `type` publishes one `suggested_query` per tied match, ranked
    by the resolver's general ordering - which knows nothing about text entry.
    On a Win32 file dialog the top tie is the *combo box* while the writable
    `edit` sits inside it, so the tool's own first suggestion is the one its
    write path then refuses ("native combo does not identify the exact edit
    child"). Proposing a next step our own gate rejects is a contract
    self-violation, so this names the writable subset with dedicated text
    controls first.
    Ordering elsewhere is untouched: this is an additional
    field, never a re-rank of `resolution.matches`.
    """
    nodes = (scene or {}).get("nodes") if isinstance(scene, dict) else None
    rows: List[Dict[str, Any]] = []
    for position, entry in enumerate(resolution.get("matches") or []):
        if not isinstance(entry, Mapping):
            continue
        node = (nodes or {}).get(entry.get("id"))
        if (
            not isinstance(node, dict)
            or "enter_text" not in node_capabilities(node)
            or not _shown(node)
        ):
            continue
        role = str(node.get("role") or "").strip().casefold()
        row = {"id": entry.get("id"), "name": node.get("name"), "role": node.get("role")}
        if entry.get("suggested_query") is not None:
            row["suggested_query"] = entry["suggested_query"]
        rows.append((0 if role in _DEDICATED_TEXT_ROLES else 1, position, row))
    rows.sort(key=lambda item: (item[0], item[1]))
    return [row for _, _, row in rows[:limit]]


# Input reaches a control where it is drawn: a click of any kind, a focus,
# text. A control shown nowhere takes none of it.
_INPUT_ACTIONS = frozenset({
    "click", "double_click", "right_click", "open_context_menu", "click_target",
    "click_tab", "focus", "enter_text", "set_text",
})


def _shown_nowhere_refusal(
    scene: Any, node_id: str, *, text: bool = False
) -> Optional[Dict[str, Any]]:
    """The refusal of input aimed at a control shown nowhere, made before
    anything is sent; ``None`` for a control shown somewhere or absent.

    Shown nowhere (``hidden``, from ``src.scene``) is the provider's own
    verdict: a state set holding neither SHOWING nor VISIBLE and a box with
    no area, so no scroll can reveal it and no click can land on it.
    KCalc's (Qt 6.10.2) history edit is one: a ``type`` sent to it asked
    AT-SPI to scroll it into view, then for focus; Qt answered the grab
    True, the edit never read back focused, and the unresolved grab ended
    the run. ``text`` adds the controls on screen that take text.
    """
    nodes = (scene or {}).get("nodes") if isinstance(scene, dict) else None
    node = (nodes or {}).get(node_id)
    if not isinstance(node, dict) or _shown(node):
        return None
    name = str(node.get("name") or "").strip()
    role = str(node.get("role") or "").strip() or "control"
    label = f"{role} '{name}'" if name else role
    refusal: Dict[str, Any] = {
        "status": "error",
        "outcome": "not_applied",
        "reason": "target_hidden",
        "error": (
            f"{node_id} ({label}) is shown nowhere: its application lists it as "
            "neither showing nor visible and gives it no size, so nothing was sent to it"
        ),
        "target": node_id,
        "observed": {"name": node.get("name"), "role": node.get("role")},
    }
    if text:
        candidates = _editable_candidates(scene)
        refusal["editable_candidates"] = candidates
        if candidates:
            refusal["error"] += "; editable_candidates lists the controls on screen that take text"
    return refusal


def _observed_dialogs(observation: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The dialogs an observation lists, whatever surface produced them."""
    return [
        dialog
        for dialog in observation.get("dialogs") or []
        if isinstance(dialog, Mapping)
    ]


def _observation_read_the_window(observation: Mapping[str, Any]) -> bool:
    """Whether an observation read its window again: a walk that returned
    nodes and no tree error. Only such a read shows a dialog is gone; a
    failed walk lists no dialog because it read nothing."""
    errors = observation.get("errors") if isinstance(observation.get("errors"), Mapping) else {}
    summary = observation.get("scene_summary") if isinstance(observation.get("scene_summary"), Mapping) else {}
    try:
        nodes = int(summary.get("nodes") or 0)
    except (TypeError, ValueError):
        nodes = 0
    return observation.get("status") == "ok" and not errors.get("ui_tree") and nodes > 0


def _refused_as_unmapped(observation: Any) -> bool:
    """Whether an observation was refused because the bound window's surface
    is not on the screen."""
    return (
        isinstance(observation, Mapping)
        and observation.get("error") == "exact_binding_surface_unmapped"
    )


def _recover_next(entries: Sequence[Mapping[str, Any]], *, close: bool) -> Optional[Dict[str, Any]]:
    """The call that takes a recovery one step on, for the first window it
    left open and could still dismiss.

    A window the session had already seen is not unexpected, so ``recover``
    leaves it: naming it is how it is dismissed. A named window that is still
    there after Escape did not take the key - an Avalonia message window does
    not - and ``close: true`` asks the window itself to close. A window left
    for a reason of its own (an ``error``, an unresolved step) gets no call.
    """
    for entry in entries:
        if (
            entry.get("dismissed")
            or entry.get("gone")
            or entry.get("window_id") is None
            or "error" in entry
            or entry.get("outcome") == "unknown"
        ):
            continue
        if entry.get("reason") == "observed":
            return {
                "command": "recover",
                "arguments": {"window_id": entry["window_id"]},
                "reason": (
                    "the session had already seen this window, so recover left "
                    "it; naming it dismisses it"
                ),
            }
        if entry.get("method") and entry.get("method") != "close_window" and not close:
            return {
                "command": "recover",
                "arguments": {"window_id": entry["window_id"], "close": True},
                "reason": (
                    "Escape did not close this window; close: true asks the "
                    "window itself to close"
                ),
            }
    return None


def _dialog_identity(dialog: Mapping[str, Any]) -> tuple:
    """One key for a dialog across the inventory, the scene, and AT-SPI.

    A scene dialog is its node; a native dialog is its exact AT-SPI
    selector; an inventory dialog is its window id. The title is only the
    last resort, so two same-titled dialogs never collapse into one.
    """
    if dialog.get("node_id"):
        return ("node", str(dialog["node_id"]))
    attach = dialog.get("attach")
    if isinstance(attach, Mapping):
        return (
            "native",
            attach.get("pid"),
            attach.get("atspi_root"),
            tuple(attach.get("atspi_path") or ()),
        )
    if dialog.get("window_id") is not None:
        return ("window", str(dialog["window_id"]))
    return ("title", str(dialog.get("title") or ""))


_AUTO_TRANSITION_WAKER = object()
# The only buttons recover presses on a native dialog: dismissals that
# change nothing. Discard/No/Save are decisions and stay the agent's.
_NATIVE_DISMISS_BUTTONS = ("Cancel", "Close")

#: ``recover(close=True)`` asked to remove a window. A dialog with no native
#: window (an AT-SPI-only row, or a dialog of a bound accessibility frame) has
#: only its own ``Cancel``/``Close`` button as a dismissal route, and pressing
#: it is a different, destructive-looking prompt input the caller did not ask
#: for. Nothing is sent; the caller chooses the non-close dismissal explicitly.
_NO_NATIVE_CLOSE = (
    "this dialog has no native window to close (only an accessibility frame), "
    "so close=True sends nothing: pressing its Cancel/Close button instead "
    "would be a prompt input the request did not ask for. Dismiss it as a "
    "dialog explicitly (recover with close=false) or act on its own buttons."
)


def _dialog_dismissal_button(
    scene: Optional[Mapping[str, Any]], dialog_node_id: Any
) -> Dict[str, Any]:
    """The ONE non-destructive dismiss button of a scene dialog, or why not.

    The scope is the outermost dialog descriptor that contains the dialog
    (a file chooser's widget sits inside the chooser dialog that owns the
    buttons), and never anything outside it: the host window's own controls
    are not the dialog's. Inside that scope the button is the single
    showing, enabled ``button`` named exactly ``Cancel`` - else, with no
    Cancel at all, exactly ``Close``. Two candidates are an ambiguity, not a
    choice. Returns ``{"scope", "button", "label"}`` with ``button`` ``None``
    when none qualifies (``ambiguous`` then carries a candidate count).

    Pure and scene-only: the issuer binds what it returns at admission and
    ``recover`` presents what it returns at dispatch, so both name the same
    node or the worker refuses.
    """
    nodes = (scene or {}).get("nodes") if isinstance(scene, Mapping) else None
    found: Dict[str, Any] = {"scope": None, "button": None, "label": None}
    if not isinstance(nodes, Mapping) or dialog_node_id is None:
        return found
    seen = set()
    current: Any = str(dialog_node_id)
    while current is not None and current in nodes and current not in seen:
        seen.add(current)
        member = nodes.get(current) or {}
        if isinstance(member.get("dialog"), dict):
            found["scope"] = current
        current = member.get("parent_id")
    scope = found["scope"]
    if scope is None:
        return found

    def inside(node_id: Any) -> bool:
        walked = set()
        while node_id is not None and node_id in nodes and node_id not in walked:
            if node_id == scope:
                return True
            walked.add(node_id)
            node_id = (nodes.get(node_id) or {}).get("parent_id")
        return False

    for label in _NATIVE_DISMISS_BUTTONS:
        matches = []
        for node_id, node in nodes.items():
            if not isinstance(node, Mapping) or str(node.get("role") or "") != "button":
                continue
            if str(node.get("name") or "") != label:
                continue
            states = set(node.get("states") or [])
            if "showing" not in states or not ({"enabled", "sensitive"} & states):
                continue
            if inside(node_id):
                matches.append(node_id)
        if len(matches) == 1:
            found["button"], found["label"] = matches[0], label
            return found
        if matches:
            found["label"], found["ambiguous"] = label, len(matches)
            return found
    return found


def _saved_file_read_route(shortcuts: Mapping[str, str], application: str = "") -> str:
    """What the reply of an action that closed a save dialog says to do
    before reading the saved file.

    Opening a file the editor already has open only switches to its tab, so
    a read of that tab shows the buffer, not the file. It names the way back
    through the Open dialog: told only to open the file again, models tried
    the header bar's recent-files popover instead. The keys are the ones the
    application publishes for its Close and Open menu items (FeatherPad
    closes a document with Ctrl+Shift+Q, and Ctrl+W does nothing there), and
    GNOME Text Editor's, which publishes none, otherwise. A published key is
    named with the menu item it comes from, and ``application`` when known:
    told only "(Ctrl+Shift+Q)", 2 of 5 runs reasoned that it might quit
    FeatherPad and never closed the document.
    """
    close, reopen = shortcuts.get("close"), shortcuts.get("open")
    owner = f"{application}'s own" if application else "this application's own"
    close_key = f"{close}, the shortcut {owner} Close menu item lists" if close else "Ctrl+W"
    reopen_key = (
        f"{reopen}, the shortcut {'its' if close else owner} Open menu item lists"
        if reopen else "Ctrl+O"
    )
    return (
        "to read the saved file as it is on disk, close its document after "
        f"attaching ({close_key}), then open it again with {reopen_key}: in the Open "
        "dialog, click the file's row, then the dialog's Open button. Opening "
        "a file the editor already has open only switches to its tab, which "
        "shows the open buffer, not what was saved"
    )


def _collapse_next(combo: Mapping[str, Any], reason: str) -> Dict[str, Any]:
    """The call that closes the list of ``combo``, for the reason given."""
    name = str(combo.get("name") or "").strip()
    address: Dict[str, Any] = (
        {"query": {"name": name, "role": "combo box"}} if name
        else {"target": combo.get("node_id")}
    )
    return {
        "command": "act",
        "arguments": {"action": {"type": "collapse", **address}},
        "reason": reason,
    }


def _close_the_list_next(combo: Mapping[str, Any]) -> Dict[str, Any]:
    """The call that closes a list an action chose from and left showing."""
    name = str(combo.get("name") or "").strip()
    return _collapse_next(combo, (
        f"the option was chosen and the list of {name or 'its combo box'} is still open, "
        "in front of the window for every search and click; this closes it - add mode"
    ))


def _open_list_handle_next(
    refusal: Mapping[str, Any],
    action: Optional[Mapping[str, Any]],
    scene: Optional[Dict[str, Any]],
    previous_targets: Optional[Mapping[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """The call past an open dropdown list a handle's action was refused for.

    While a popup is open, an action by handle on a control outside it is
    refused as ``target_blocked``, a fresh handle's too, since the popup may
    take a pointer's click, and the refusal named nothing to do: on
    VulcansTrace Linux Edition, a ``select_option`` by handle on the combo box
    whose list the run had just opened. Where the one thing in the way is the
    list of the one combo box whose list is open, an ``act`` on that combo
    box is named again by the handle's query, which reaches the combo box
    with its list open; anything else, the combo box's ``collapse``, after
    which the handle's action is admitted. ``None`` otherwise: no call named
    here passes a dialog or a window in the way.
    """
    if refusal.get("code") != "target_blocked":
        return None
    blocker = refusal.get("blocker")
    if not isinstance(blocker, Mapping):
        return None
    in_the_way = [
        row for row in blocker.get("evidence") or []
        if isinstance(row, Mapping) and row.get("classification") != "non_blocking"
    ]
    if len(in_the_way) != 1 or in_the_way[0].get("source") != "retained_scene_popup":
        return None
    combo = open_list_owner(scene)
    if combo is None:
        return None
    name = combo["name"] or "its combo box"
    query = refusal.get("query")
    if action is not None and isinstance(query, dict) and query:
        resolution = resolve_query(scene, query, dict(previous_targets or {}))
        if resolution.get("status") == "resolved" and str(resolution.get("node_id")) == combo["node_id"]:
            again = {
                key: copy.deepcopy(value)
                for key, value in action.items()
                if key not in ("handle", "approval_token")
            }
            again["query"] = copy.deepcopy(query)
            return {
                "command": "act",
                "arguments": {"action": again},
                "reason": (
                    f"the list of {name} is open, and an action by handle on it is refused "
                    "while it is; the same action by its query reaches the combo box with its "
                    "list open - add mode"
                ),
            }
    return _collapse_next(combo, (
        f"the list of {name} is open in front of the window, and an action by handle is "
        "refused while it is; this closes it, and the same action sent again then reaches "
        "its control - add mode"
    ))


def _admitted_again_next(action: Mapping[str, Any]) -> Dict[str, Any]:
    """The same action again, after the worker refused it for presenting its
    control where it is now.

    An action sent with ``observe: false`` leaves the scene unread. The next
    action is admitted against that scene and reads the window again before
    it is sent, so a control the change moved, as text grows a composer and
    slides its Run button, is presented where it is now while its grant
    admitted it where it was, and the worker refuses it
    (``authority_argument_mismatch``). The window is read now: the same
    action, admitted again, presents its control where its grant admits it.
    """
    return {
        "command": "act",
        "arguments": {"action": copy.deepcopy(dict(action))},
        "reason": (
            "this call read the window again before sending the action, as the change "
            "before it was sent without reading it, and its control had moved since the "
            "action was admitted; the same action sent again is admitted where the control "
            "is now - add mode"
        ),
    }


#: What a click may carry and still be read as choosing an option: its
#: locator and nothing that asks for a particular kind of click.
_OPTION_CLICK_KEYS = frozenset({
    "type", "target", "query", "name", "role", "automation_id", "index", "approval_token",
})
#: What a ``select_option`` sent to an option may carry and still be read as
#: choosing it: the same locator, and the value it chooses.
_OPTION_SELECT_KEYS = _OPTION_CLICK_KEYS | {"value"}


def _selector_query(action: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The query an act names its control by: its ``query``, or the plain
    selector fields it carries; ``None`` where it names no control so."""
    query = action.get("query")
    if isinstance(query, dict):
        return query
    query = {
        key: action[key]
        for key in ("automation_id", "name", "role", "index")
        if action.get(key) is not None
    }
    return query if any(key in query for key in ("automation_id", "name", "role")) else None


def _select_by_click_next(
    action: Mapping[str, Any], node: Optional[Mapping[str, Any]]
) -> Optional[Dict[str, Any]]:
    """The click that selects an item ``select_row`` found no row for.

    VulcansTrace Linux Edition publishes each finding as one ``table cell``
    in no row, so the row walk finds none, and a click on the cell selects
    it. Named only for a data item addressed by itself, never for a row a
    ``where``, ``row_text`` or ``row_index`` picks: a click on whatever
    else a selector named might run it.
    """
    if action.get("where") or action.get("row_text") or action.get("row_index") is not None:
        return None
    if str((node or {}).get("role") or "").strip().casefold() not in ITEM_ROLES:
        return None
    target = action.get("target")
    query = _selector_query(action)
    if query is not None:
        address: Dict[str, Any] = {"query": copy.deepcopy(query)}
    elif isinstance(target, str):
        address = {"target": target}
    else:
        return None
    return {
        "command": "act",
        "arguments": {"action": {"type": "click_target", **address}},
        "reason": (
            "select_row found no row this item is in; a click on it selects it "
            "where a grid publishes each row as one cell - add mode"
        ),
    }


def _keyboard_route_next(
    name: Any, shortcuts: Mapping[str, str], application: str = "", what: str = "button",
    keys: Sequence[str] = (),
) -> Optional[Dict[str, Any]]:
    """The key that does what a refused GTK 3 control does, as ``next``.

    A GTK 3 push button is pressed only with its keyboard focus and Space, so
    one that is not showing or cannot take focus is refused
    (``button_not_pressable``): Mousepad's toolbar is hidden, yet its Save As
    button is listed and was clicked. A GTK 3 menu item is activated only from
    the keyboard (``menu_item_keyboard_only``). The shortcut its application
    publishes for the menu item of the same name does the same without the
    accessibility action, and is named with that menu item, as a key from a
    menu item is named everywhere.

    ``keys`` are the keys the refusal itself names for the refused item, in
    order: its own shortcut, or, when it publishes none, the menu path its
    letters reach it by (Alt+V, then t for Mousepad's Toolbar). The first is
    proposed and the reason names the rest. ``None`` when neither the refusal
    nor the published shortcuts name a key.
    """
    label = str(name or "").strip()
    owner = f"{application}'s own" if application else "this application's own"
    presses = [str(key) for key in keys if str(key)]
    if len(presses) > 1:
        rest = ", then ".join(f'"{key}"' for key in presses[1:])
        return {
            "command": "act",
            "arguments": {"action": {"type": "press_key", "key": presses[0]}},
            "reason": (
                f"opens the menu of {owner} {label} menu item: {presses[0]} begins the menu "
                f"path it lists; then press_key {rest} activates it - add mode"
            ),
        }
    key = presses[0] if presses else (shortcuts.get(label.casefold()) if label else None)
    if not key:
        return None
    return {
        "command": "act",
        "arguments": {"action": {"type": "press_key", "key": key}},
        "reason": (
            f"does what this {what} does: {key} is the shortcut {owner} {label} "
            "menu item lists - add mode"
        ),
    }


def _tab_route_next(
    node: Mapping[str, Any], scene: Any, shortcuts: Mapping[str, str], application: str = "",
) -> Optional[Dict[str, Any]]:
    """The key that selects a refused tab, as ``next``.

    A GTK 3 notebook tab advertises no accessibility action, so where the
    pointer does not reach the window its click is refused, and the
    application's own Previous Tab or Next Tab menu item moves the selection
    one tab per press (Mousepad lists Ctrl+Prior for Previous Tab). The tabs'
    order and the selected one are read from the scene the click resolved
    in. ``None`` when that scene names no single selected sibling, the tab is
    already selected, the application lists no key for that direction, or
    one press_key cannot press it often enough.
    """
    nodes = scene.get("nodes") if isinstance(scene, Mapping) else None
    parent = (nodes or {}).get(node.get("parent_id"))
    if not isinstance(parent, Mapping):
        return None
    tabs = [
        child for child in parent.get("children") or ()
        if isinstance(nodes.get(child), Mapping) and nodes[child].get("role") == "tab item"
    ]
    selected = [
        index for index, child in enumerate(tabs)
        if (nodes[child].get("state") or {}).get("selected") is True
    ]
    if node.get("id") not in tabs or len(selected) != 1:
        return None
    target, current = tabs.index(node["id"]), selected[0]
    steps = abs(target - current)
    item = "Previous Tab" if target < current else "Next Tab"
    key = shortcuts.get(item.casefold())
    if not steps or not key or steps > PRESS_KEY_MAX_REPEAT:
        return None
    owner = f"{application}'s own" if application else "this application's own"
    where = "before" if target < current else "after"
    return {
        "command": "act",
        "arguments": {"action": {
            "type": "press_key", "key": key, **({"repeat": steps} if steps > 1 else {}),
        }},
        "reason": (
            f"selects the tab '{node.get('name')}': it is {steps} tab{'s' if steps > 1 else ''} "
            f"{where} the selected tab '{nodes[tabs[current]].get('name')}', and {key} is the "
            f"shortcut {owner} {item} menu item lists - add mode"
        ),
    }


def _closed_a_save_chooser(effects: Mapping[str, Any]) -> bool:
    """Whether a window ``effects`` lists as closed was a save chooser: a
    file chooser with a Save button, the reading that lists its
    ``name_field``."""
    return any(
        isinstance(window, Mapping)
        and window.get("purpose") == "file_chooser"
        and any(str(label).strip().casefold() == "save" for label in window.get("buttons") or ())
        for window in effects.get("windows_closed") or ()
    )


def _attaches_the_same_window(entry: Mapping[str, Any], current: Mapping[str, Any]) -> bool:
    """Whether two remembered attach requests name the same window: the same
    native ``window_id``; between two requests with none, the same AT-SPI
    address, or the same request when either names no address."""
    if entry.get("window_id") is not None or current.get("window_id") is not None:
        return str(entry.get("window_id")) == str(current.get("window_id"))
    if entry.get("atspi_path") is not None and current.get("atspi_path") is not None:
        return (entry.get("atspi_root"), entry.get("atspi_path")) == (
            current.get("atspi_root"), current.get("atspi_path"))
    return {k: v for k, v in entry.items() if k != "mode"} == {
        k: v for k, v in current.items() if k != "mode"}


def _operation_restriction() -> Optional[Dict[str, Any]]:
    """The in-flight operation's restriction, or ``None``."""
    from .platform import authority as _authority

    return _authority.execution_restriction()


#: Click actions that go to a point when they carry one.
_POINT_CLICK_ACTIONS = frozenset({"click", "double_click", "right_click", "open_context_menu"})


def _click_point(action: Mapping[str, Any]) -> Optional[Tuple[int, int]]:
    """The point a click names with ``coords`` or with a bare ``region``."""
    coords = action.get("coords")
    region = action.get("region")
    try:
        if isinstance(coords, Mapping):
            return int(coords["x"]), int(coords["y"])
        if isinstance(coords, (list, tuple)) and len(coords) == 2:
            return int(coords[0]), int(coords[1])
        if coords is None and isinstance(region, Mapping) and not action.get("visual"):
            return (
                int(region["left"]) + int(region["width"]) // 2,
                int(region["top"]) + int(region["height"]) // 2,
            )
    except (KeyError, TypeError, ValueError):
        pass
    return None


def _direct_text_write(action: Mapping[str, Any]) -> bool:
    """An ``enter_text`` on ``type``'s direct semantic route: it writes the
    control where it is, so no implicit realization scroll precedes it."""
    return (
        action.get("type") == "enter_text"
        and action.get("text_route") == DIRECT_SEMANTIC_TEXT_ROUTE
    )


_EditHint = Tuple[str, str, Optional[List[Any]]]  # action id, role, native WINDOW target


def _verified_edit_hint(action_id: str, entry: Dict[str, Any], window_target: Optional[List[Any]]) -> Optional[_EditHint]:
    """Use the executor's same-object readback, never the event, as proof of the write."""
    detail = entry.get("detail")
    if not (
        entry.get("outcome") == "applied" and isinstance(detail, dict)
        and detail.get("route") == DIRECT_SEMANTIC_TEXT_ROUTE
        and detail.get("method") == "atspi_editable_text"
        and detail.get("verified") is True and detail.get("verification") == "control_value"
        and isinstance(detail.get("readback"), str)
    ):
        return None
    selector = detail.get("selector")
    if isinstance(selector, dict):
        role = selector.get("role")
        if isinstance(role, str) and role:
            return action_id, role, window_target
    return None


_OUTCOME_PROBE_WINDOW_MAX = 0.25
_OUTCOME_QUIESCENCE_MAX = 0.25
_SCROLL_CONTAINMENT_ERRORS = {
    "no_scroller": "not_scrollable",
    "oversized": "target_larger_than_viewport",
    "unavailable": "scroll_geometry_unavailable",
}

_COMPACT_EFFECT_COLLECTION_CAP = 4


def _project_compact_effects(effects: Mapping[str, Any]) -> Dict[str, Any]:
    """Keep causal totals and bounded window/popup evidence, not scene replay."""

    projected = {
        key: effects[key]
        for key in ("initial", "counts", "focus")
        if key in effects
    }
    for key in (
        "changed_regions",
        "windows_opened",
        "windows_closed",
        "popups_opened",
        "popups_closed",
    ):
        value = effects.get(key)
        if isinstance(value, list):
            projected[key] = value[:_COMPACT_EFFECT_COLLECTION_CAP]
    return projected


def _project_compact_action_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """Project one completed action after full internal recording."""

    projected = dict(result)
    effects = result.get("effects")
    if isinstance(effects, Mapping):
        projected["effects"] = _project_compact_effects(effects)
    if (
        result.get("status") == "ok"
        and result.get("outcome") in {"applied", "reconciled_applied", "verified"}
    ):
        projected.pop("topology", None)
    return projected


def merge_query_into_resolved(
    resolved: Dict[str, Any],
    query: Optional[Dict[str, Any]],
    node: Optional[Dict[str, Any]] = None,
) -> None:
    """Lift a popped query onto an action without inventing provider identity.

    ``act`` pops the ``query`` dict before ``resolve_query`` runs; without this
    merge the dispatch path's ``extract_selector`` sees an empty selector and
    the backend receives ``name=""``/``role=""``. The query fields are the
    fallback for dispatch paths whose target map has no selector. When the
    resolved scene node exposes stronger provider identity, use it instead: a
    WPF control can have an AutomationId but an empty accessible name, and
    passing the AutomationId back as ``name`` would make UIA require both
    properties to equal the same string.
    """
    if query:
        for key, value in query.items():
            if key in SELECTOR_FIELDS and value is not None:
                resolved[key] = value
    if not node:
        return

    automation_id = str(node.get("automation_id") or "")
    if "provider_name" in node:
        raw_provider_name = node.get("provider_name")
        provider_name = str(raw_provider_name) if raw_provider_name is not None else ""
        is_authoritative = True
    elif "tree" in (node.get("sources") or []):
        provider_name = ""
        is_authoritative = True
    else:
        provider_name = str(node.get("name") or "")
        is_authoritative = False

    role = str(node.get("role") or "")
    if automation_id:
        resolved["automation_id"] = automation_id
        if not provider_name:
            resolved.pop("name", None)
        else:
            resolved["name"] = provider_name
    elif is_authoritative:
        resolved["name"] = provider_name
    elif provider_name:
        resolved["name"] = provider_name
    if role:
        resolved["role"] = role


#: Actions that address one node, whose AT-SPI position goes with them into
#: the issuer's binding at admission and into the dispatched selector. The
#: worker proves a bound node at that position before any effect; a node
#: outside the scene's click targets, such as a grid's cell with no action of
#: its own, is bound from this projection alone, and without its position the
#: worker refuses it as unprovable. A double or right click is not here: it
#: clicks the point ``control_coords`` reads, and no worker proves a node for it.
_POSITIONED_ACTIONS = frozenset({
    "click", "click_target", "hover", "enter_text", "focus", "select_row", "select_cell",
})


def _bind_semantic_selector(
    action: Dict[str, Any],
    query: Mapping[str, Any],
    node: Mapping[str, Any],
) -> None:
    """Carry one revalidated semantic node into provider dispatch."""

    merge_query_into_resolved(action, query, node)
    if "uia_identity" in node:
        action["uia_identity"] = copy.deepcopy(node["uia_identity"])
    pinned_bbox = node.get("screen_bbox") or node.get("bbox")
    if isinstance(pinned_bbox, dict) and pinned_bbox.get("width"):
        # The bbox is a locator hint, not coordinate authorization. Linux
        # still validates the exact accessible name/role before dispatch.
        action["bbox"] = copy.deepcopy(pinned_bbox)
        pinned_role = str(node.get("role") or "").strip()
        if pinned_role and pinned_role != "unknown":
            action.setdefault("role", pinned_role)
    if action.get("type") in _POSITIONED_ACTIONS:
        root_index = node.get("atspi_root_index")
        index_path = node.get("atspi_index_path")
        if isinstance(root_index, int) and isinstance(index_path, list):
            action["atspi_root_index"] = root_index
            action["atspi_index_path"] = copy.deepcopy(index_path)
            if not node.get("provider_name") and node.get("role") == "edit":
                action["text_discriminator"] = str(node.get("text") or "")


def _blocker_recovery_expectation(
    revalidation: Mapping[str, Any],
    action: Mapping[str, Any],
) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Select one live blocker recovery contract matching the exact action."""

    blocker = revalidation.get("blocker")
    handle = revalidation.get("handle")
    observed = handle.get("observed") if isinstance(handle, Mapping) else None
    observed_name = (
        str(observed.get("name") or "").strip()
        if isinstance(observed, Mapping)
        else ""
    )
    action_type = str(action.get("type") or "").strip()
    if (
        not observed_name
        or not action_type
        or not isinstance(blocker, Mapping)
    ):
        return None, None
    matches: list[tuple[Dict[str, Any], str]] = []
    for raw in blocker.get("recovery") or []:
        if not isinstance(raw, Mapping):
            continue
        label = str(raw.get("label") or "").strip()
        request = raw.get("request")
        recovery_action = (
            request.get("action") if isinstance(request, Mapping) else None
        )
        recovery_expect = (
            request.get("expect") if isinstance(request, Mapping) else None
        )
        postcondition = raw.get("postcondition")
        if (
            not label
            or label.casefold() != observed_name.casefold()
            or not isinstance(recovery_action, Mapping)
            or str(recovery_action.get("type") or "").strip() != action_type
            or not isinstance(recovery_expect, Mapping)
            or not isinstance(postcondition, Mapping)
            or dict(recovery_expect) != dict(postcondition)
        ):
            continue
        matches.append((copy.deepcopy(dict(recovery_expect)), label))
    if len(matches) != 1:
        return None, None
    return matches[0]

class SessionActMixin:
    """Mixin for ``DesktopSession``; shared state lives on the session instance."""

    def _select_transition_waker(self) -> tuple[Optional[Any], str]:
        """Select one already-live transition hint source.

        The session-native watcher remains preferred because it also feeds the
        semantic journal. Avalonia normally has no such watcher; in that
        poll-only profile the Linux backend may expose its already-running,
        independently isolated scene-certificate authority. Selecting the
        authority never starts one and never treats event silence as cache or
        action-success proof.
        """
        if os.environ.get("VTCU_EVENT_WAKER", "1") == "0":
            return None, ""

        watcher = getattr(self, "_event_watcher", None)
        if (
            watcher is not None
            and getattr(watcher, "active", False)
            and callable(getattr(watcher, "wait_transition_signal", None))
        ):
            return watcher, "native_event_stream"

        get_backend_waker = getattr(
            getattr(self, "backend", None), "get_transition_waker", None
        )
        if not callable(get_backend_waker):
            return None, ""
        try:
            watcher = get_backend_waker()
        except Exception:
            return None, ""
        if (
            watcher is not None
            and getattr(watcher, "alive", False)
            and callable(getattr(watcher, "wait_transition_signal", None))
        ):
            return watcher, "scene_cache_authority"
        return None, ""

    @staticmethod
    def _arm_transition_waker(watcher: Optional[Any]) -> bool:
        """Clear pre-action evidence, failing closed when arming is unavailable."""
        if watcher is None:
            return False
        try:
            arm = getattr(watcher, "arm_transition_signal", None)
            if callable(arm):
                return arm() is not False
            clear = getattr(watcher, "clear_transition_signal", None)
            if callable(clear):
                clear()
                return True
        except Exception:
            return False
        return False

    def _selection_outcome_probe(
        self,
        action: Dict[str, Any],
        node: Optional[Dict[str, Any]],
    ) -> Optional[Callable[[], bool]]:
        """Build a narrow post-click selected-state timing hint.

        Navigation list items expose a deterministic semantic postcondition:
        an unselected item becomes selected after its click is accepted.  On
        Linux, ``probe_control_selected`` is an isolated, deadline-bounded
        provider read. Its result may shorten settling, but it never changes
        the action outcome and never replaces the mandatory post-mutation
        observation.
        """
        if os.environ.get("VTCU_OUTCOME_WAKER", "1") == "0":
            return None
        if not isinstance(node, dict) or action.get("type") != "click":
            return None
        if str(node.get("role") or "").strip().casefold() != "list item":
            return None
        if (node.get("state") or {}).get("selected") is not False:
            return None

        getter = getattr(
            getattr(self, "backend", None), "probe_control_selected", None
        )
        # Keep the new behavior on the isolated Linux semantic path. Other
        # backends may implement a similarly named method with weaker or
        # cached semantics.
        if not callable(getter) or not callable(
            getattr(getattr(self, "backend", None), "get_transition_waker", None)
        ):
            return None

        if "provider_name" in node:
            raw_name = node.get("provider_name")
            p_name = str(raw_name) if raw_name is not None else ""
        else:
            p_name = str(node.get("name") or "")
        selector: Dict[str, Any] = {
            "automation_id": str(node.get("automation_id") or ""),
            "name": p_name,
            "role": str(node.get("role") or ""),
        }
        root_index = node.get("atspi_root_index")
        index_path = node.get("atspi_index_path")
        if not isinstance(root_index, int) or not isinstance(index_path, list):
            return None
        selector["atspi_root_index"] = root_index
        selector["atspi_index_path"] = copy.deepcopy(index_path)

        def _probe() -> bool:
            try:
                selected = getter(**selector)
            except Exception:
                return False
            return selected is True

        return _probe

    def _settle_delay(
        self,
        settle: Optional[float],
        *,
        revision_before: Optional[int] = None,
        transition_waker: Any = _AUTO_TRANSITION_WAKER,
        transition_source: str = "",
        outcome_probe: Optional[Callable[[], bool]] = None,
        edit_hint: Optional[_EditHint] = None,
    ) -> Optional[Dict[str, Any]]:
        """Apply an event-driven transition waker or fixed settle delay post-action."""
        # VTCU_WAIT_TIMING — additive diagnostic for the settle/wait bucket.
        # Mirrors VTCU_AUTHORITY_TIMING pattern: zero cost when off. When on,
        # stamps ``waited_ms``, ``woken_by_event``, ``slept_floor_ms``, and
        # ``wait_path`` into whatever dict this function returns (and returns
        # a small dict instead of None on the no-op paths). Identical behavior
        # when off.
        wait_timing_on = os.environ.get("VTCU_WAIT_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        _t0 = time.monotonic() if wait_timing_on else 0.0

        def _stamp_wait(
            *,
            woken_by_event: bool,
            slept_floor_ms: float,
            wait_path: str,
        ) -> Optional[Dict[str, Any]]:
            if not wait_timing_on:
                return None
            return {
                "waited_ms": round((time.monotonic() - _t0) * 1000.0, 1),
                "woken_by_event": bool(woken_by_event),
                "slept_floor_ms": round(max(0.0, slept_floor_ms), 1),
                "wait_path": wait_path,
            }

        def _stamp_journal_wait(
            result: Dict[str, Any], transition_woken: bool, *, wait_path: str
        ) -> Dict[str, Any]:
            if not wait_timing_on:
                return result
            if not isinstance(result, dict):
                return result
            journal_woken = bool(result.get("events"))
            result["waited_ms"] = round((time.monotonic() - _t0) * 1000.0, 1)
            result["woken_by_event"] = bool(transition_woken or journal_woken)
            result["slept_floor_ms"] = 0.0
            if wait_path == "journal":
                result["wait_path"] = (
                    "journal_event" if journal_woken else "journal_timeout"
                )
            else:
                result["wait_path"] = wait_path
            return result

        delay = self.settle if settle is None else max(0.0, float(settle))
        if not delay:
            return _stamp_wait(
                woken_by_event=False,
                slept_floor_ms=0.0,
                wait_path="none",
            )

        waker_enabled = os.environ.get("VTCU_EVENT_WAKER", "1") != "0"
        if transition_waker is _AUTO_TRANSITION_WAKER:
            transition_waker, transition_source = self._select_transition_waker()
        settle_deadline = time.monotonic() + delay
        if outcome_probe is not None and delay >= _OUTCOME_PROBE_WINDOW_MAX:
            probe_deadline = min(
                settle_deadline,
                time.monotonic() + _OUTCOME_PROBE_WINDOW_MAX,
            )
            outcome_observed = False
            while True:
                try:
                    outcome_observed = bool(outcome_probe())
                except Exception:
                    outcome_observed = False
                if outcome_observed:
                    break
                probe_remaining = probe_deadline - time.monotonic()
                if probe_remaining <= 0:
                    break
                time.sleep(min(0.025, probe_remaining))
            if outcome_observed:
                remaining = max(0.0, settle_deadline - time.monotonic())
                wait_quiescence = getattr(
                    transition_waker, "wait_transition_quiescence", None
                )
                slept_floor = 0.0
                wait_path = "semantic_selection_quiescence"
                if remaining > 0 and callable(wait_quiescence):
                    quiet_started = time.monotonic()
                    try:
                        quiet_budget = min(_OUTCOME_QUIESCENCE_MAX, remaining)
                        quiesced = bool(
                            wait_quiescence(
                                timeout=quiet_budget,
                                quiescence=min(0.15, quiet_budget),
                            )
                        )
                    except Exception:
                        quiesced = False
                    if not quiesced:
                        # The selected-state read remains useful as a timing
                        # hint. Preserve a 150 ms total suffix when the
                        # optional authority dies, refuses, or errors.
                        quiet_elapsed = max(
                            0.0, time.monotonic() - quiet_started
                        )
                        remaining = max(
                            0.0, settle_deadline - time.monotonic()
                        )
                        slept_floor = min(
                            max(0.0, 0.15 - quiet_elapsed),
                            remaining,
                        )
                        if slept_floor:
                            time.sleep(slept_floor)
                        wait_path = "semantic_selection_floor"
                elif remaining > 0:
                    slept_floor = min(0.15, remaining)
                    if slept_floor:
                        time.sleep(slept_floor)
                    wait_path = "semantic_selection_floor"
                return _stamp_wait(
                    woken_by_event=False,
                    slept_floor_ms=slept_floor * 1000.0,
                    wait_path=wait_path,
                )
        if transition_waker is not None and waker_enabled:
            wait_failed = False
            signal_budget = (
                delay
                if outcome_probe is None
                else max(0.0, settle_deadline - time.monotonic())
            )
            if (edit_hint is not None and revision_before is not None
                    and transition_source == "native_event_stream" and signal_budget >= 0.15):
                action_id, role, window_target = edit_hint
                try:
                    journal = self.event_journal
                    quiet = journal.wait_for_edit_quiet(
                        revision_before, action_id=action_id, role=role, window_target=window_target,
                        deadline=settle_deadline, quiescence=0.15,
                    )
                    if (quiet and self.event_journal is journal and self._event_watcher is transition_waker
                            and getattr(transition_waker, "alive", False)):
                        return _stamp_wait(
                            woken_by_event=True, slept_floor_ms=0.0, wait_path="verified_edit_quiet",
                        )
                except Exception:
                    # Optional timing evidence cannot invalidate an already verified write.
                    pass
                signal_budget = max(0.0, settle_deadline - time.monotonic())
                if not signal_budget:
                    return _stamp_wait(
                        woken_by_event=False, slept_floor_ms=0.0, wait_path="edit_hint_deadline",
                    )
            if signal_budget:
                try:
                    woken = bool(
                        transition_waker.wait_transition_signal(
                            timeout=signal_budget
                        )
                    )
                except Exception:
                    woken = False
                    wait_failed = True
            else:
                woken = False
            if woken:
                remaining = max(0.0, settle_deadline - time.monotonic())
                event_journal = getattr(self, "event_journal", None)
                if (
                    remaining > 0
                    and event_journal is not None
                    and event_journal.health().get("active")
                ):
                    rev = (
                        revision_before
                        if revision_before is not None
                        else getattr(self, "_scene_revision", 0)
                    )
                    return _stamp_journal_wait(
                        event_journal.wait(
                            rev,
                            timeout=remaining,
                            quiescence=min(0.15, remaining),
                        ),
                        transition_woken=True,
                        wait_path="transition_then_journal",
                    )
                if transition_source == "scene_cache_authority" and remaining > 0:
                    wait_quiescence = getattr(
                        transition_waker, "wait_transition_quiescence", None
                    )
                    if callable(wait_quiescence):
                        try:
                            quiesced = bool(
                                wait_quiescence(
                                    timeout=remaining,
                                    quiescence=min(0.15, remaining),
                                )
                            )
                        except Exception:
                            remaining = max(
                                0.0, settle_deadline - time.monotonic()
                            )
                            if remaining:
                                time.sleep(remaining)
                            return _stamp_wait(
                                woken_by_event=True,
                                slept_floor_ms=remaining * 1000.0,
                                wait_path="authority_quiescence_error_fallback",
                            )
                        return _stamp_wait(
                            woken_by_event=True,
                            slept_floor_ms=0.0,
                            wait_path=(
                                "authority_transition_quiescence"
                                if quiesced
                                else "authority_transition_deadline"
                            ),
                        )
                return _stamp_wait(
                    woken_by_event=True,
                    slept_floor_ms=0.0,
                    wait_path=(
                        "authority_transition_signal"
                        if transition_source == "scene_cache_authority"
                        else "transition_signal"
                    ),
                )

            # A timeout already consumed the requested settle bound. If a
            # broken third-party primitive returns or raises early, sleep only
            # the remainder; never double the caller's ceiling.
            remaining = max(0.0, settle_deadline - time.monotonic())
            if remaining:
                time.sleep(remaining)
            prefix = (
                "authority_transition"
                if transition_source == "scene_cache_authority"
                else "transition"
            )
            return _stamp_wait(
                woken_by_event=False,
                slept_floor_ms=remaining * 1000.0,
                wait_path=(
                    f"{prefix}_error_fallback"
                    if wait_failed
                    else f"{prefix}_timeout"
                ),
            )

        event_journal = getattr(self, "event_journal", None)
        remaining = (
            delay
            if outcome_probe is None
            else max(0.0, settle_deadline - time.monotonic())
        )
        if event_journal is not None and event_journal.health().get("active"):
            rev = (
                revision_before
                if revision_before is not None
                else getattr(self, "_scene_revision", 0)
            )
            return _stamp_journal_wait(
                event_journal.wait(
                    rev,
                    timeout=remaining,
                    quiescence=min(0.15, remaining),
                ),
                transition_woken=False,
                wait_path="journal",
            )
        else:
            if remaining:
                time.sleep(remaining)
            return _stamp_wait(
                woken_by_event=False,
                slept_floor_ms=remaining * 1000.0,
                wait_path="fixed_sleep",
            )

    # ── Receipt-scoped popup selection (click+coords+popup_capture_id) ──

    @staticmethod
    def _popup_native_id(value: Any) -> Any:
        """Normalize an X11 window id for binding comparisons."""
        try:
            text = str(value).strip()
        except (TypeError, ValueError):
            return None
        try:
            return int(text, 16) if text.startswith("0x") else int(text)
        except ValueError:
            return None

    _POPUP_MUTATIONS = frozenset({
        "click", "double_click", "right_click", "toggle", "activate",
        "click_target", "enter_text", "select_row", "select_cell", "focus",
    })

    def _unreadable_popup_target(self, resolved: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Refuse a mutation aimed at a label-less item inside an owned popup.

        ``find`` answers such a match with ``owned_popup_read_only`` ("no
        mutation authorization") and ``popup_content_unreadable``; ``act``
        then dispatched a click on it anyway. An index into blank-labelled
        menu items names a node, never its purpose: a fresh agent clicked
        ``{"role": "menu item", "index": 2}`` in Text Editor's main menu -
        Save - and overwrote the file its task protected
        (reproduced model-free in three calls). The
        refusal fires before any dispatch, so it is ``not_applied`` with
        ``retry_allowed: False``, and it names the routes that carry
        intent: an item addressed by its label, or the window's native
        catalog. Labelled popup items stay addressable - the qualified
        chooser route clicks ``Open New Document`` inside a popover.
        """
        if resolved.get("type") not in self._POPUP_MUTATIONS:
            return None
        target_id = str(resolved.get("target") or "")
        nodes = (self.scene or {}).get("nodes") or {}
        node = nodes.get(target_id)
        if not isinstance(node, dict) or str(node.get("name") or "").strip():
            return None
        popup_id = None
        current, seen = node.get("parent_id"), {target_id}
        while current and current in nodes and current not in seen:
            seen.add(current)
            if isinstance(nodes[current].get("popup"), dict):
                popup_id = str(current)
                break
            current = nodes[current].get("parent_id")
        if popup_id is None:
            return None
        return {
            "status": "refused",
            "outcome": "not_applied",
            "retry_allowed": False,
            "error": "popup_item_unreadable",
            "target": target_id,
            "refusal": {
                "code": "popup_item_unreadable",
                "path": "request.action.query",
                "popup": popup_id,
                # The catalog arm is not universal: it needs the window root
                # to publish an a11y_address to the compositor. GTK roots do;
                # Qt announces none, so compositor_actions there refuses
                # a11y_binding_unavailable by design. Same precondition, same
                # voice as the repaired find clause (rank 2), rather than a
                # third unconditioned copy of a GTK-only route.
                "message": (
                    f"{resolved.get('type')} refused: {target_id} is a "
                    f"{node.get('role') or 'control'} with no label inside "
                    f"popup {popup_id}; find reported this popup's items "
                    "read-only (owned_popup_read_only), and an index names a "
                    "node, not its purpose. Address a popup item by its "
                    "label; or, if this window's compositor_windows row "
                    "carries an a11y_address, read its native catalog with "
                    "compositor_actions and invoke the exact action"
                ),
                "route": (
                    "act on a labelled item by name; or, when the window "
                    "root publishes an a11y_address, compositor_actions then "
                    "compositor_invoke on it"
                ),
            },
            "trace": str(self.trace_path),
        }

    def _gate_popup_selection(
        self, action: Any, *, retry: Any
    ) -> Any:
        """Validate one popup_capture_id act request against the retained
        authority.

        Returns ``(None, None)`` when the action carries no popup token
        (ordinary path), ``(refusal_receipt, None)`` for a refused request,
        or ``(None, record)`` with the retained selection record that
        authorizes exactly one journaled native dispatch.

        The token is single-use and session-issued: the first request that
        presents a live capture_id consumes it — even when the request is
        otherwise refused — and any later request with the same id is an
        unknown-token refusal. Refusals before input are always
        ``not_applied`` with ``retry_allowed: False``.
        """
        if not isinstance(action, dict) or "popup_capture_id" not in action:
            return None, None
        token = action.get("popup_capture_id")

        def _refuse(code: str, message: str, **extra: Any):
            refusal: Dict[str, Any] = {
                "status": "refused",
                "outcome": "not_applied",
                "retry_allowed": False,
                "error": code,
                "refusal": {
                    "code": code,
                    "path": "request.action.popup_capture_id",
                    "message": message,
                },
                "trace": str(self.trace_path),
            }
            refusal["refusal"].update(extra)
            return refusal, None

        if not isinstance(token, str) or not token:
            return _refuse(
                "invalid_popup_capture_id",
                "popup_capture_id must be the opaque capture_id string "
                "issued by the latest observation's popup_capture receipt",
            )
        record = getattr(self, "_popup_selection", None)
        if not record or record.get("capture_id") != token:
            return _refuse(
                "unknown_popup_capture_id",
                "popup_capture_id is unknown, expired, or already "
                "consumed; re-observe to obtain a fresh popup capture "
                "receipt",
            )

        # Single use: consume the retained authority now, even if the
        # request is refused below. The authority object stays alive only
        # until this attempt's journaled dispatch (or its refusal).
        self._popup_selection = None

        def _dispose_and_refuse(
            code: str, message: str, **extra: Any
        ) -> Dict[str, Any]:
            authority = record.get("authority")
            close = getattr(authority, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
            return _refuse(code, message, **extra)

        if self.closed:
            return _dispose_and_refuse(
                "session_closed",
                "session is closed; popup selection authority revoked",
            )
        if action.get("type") != "click":
            return _dispose_and_refuse(
                "unsupported_popup_action",
                "popup_capture_id authorizes only a single left click "
                f"action, not {action.get('type')!r}",
            )
        conflicting = sorted(
            key
            for key in (
                "handle",
                "name",
                "role",
                "automation_id",
                "target",
                "query",
                "visual",
                "text",
                "ocr_text",
                "region",
            )
            if action.get(key) is not None
        )
        if conflicting:
            return _dispose_and_refuse(
                "conflicting_locators",
                "popup_capture_id is exclusive with every other locator",
                conflicting_fields=conflicting,
            )
        if action.get("relative") is not None:
            return _dispose_and_refuse(
                "conflicting_coordinate_mode",
                "popup_capture_id coords are popup-local pixels; "
                "relative/screen coordinate modes do not apply",
            )
        caller_frame = sorted(
            key
            for key in ("display_generation", "topology_fingerprint")
            if action.get(key) is not None
        )
        if caller_frame:
            return _dispose_and_refuse(
                "caller_frame_data_refused",
                "popup selection authority is bound to the retained "
                "capture receipt; caller frame data cannot accompany it",
                conflicting_fields=caller_frame,
            )
        button = action.get("button")
        click_count = action.get("click_count")
        if button not in (None, "left") or isinstance(click_count, bool) or click_count not in (None, 1):
            return _dispose_and_refuse(
                "unsupported_popup_click_variant",
                "popup_capture_id authorizes exactly one left single "
                "click",
            )
        if retry is not None:
            if not isinstance(retry, dict):
                return _dispose_and_refuse(
                    "unsupported_popup_click_variant",
                    "popup selection click is single-attempt; retry is "
                    "not supported",
                )
            max_retries = retry.get("max", 2)
            if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries != 0:
                return _dispose_and_refuse(
                    "popup_retry_refused",
                    "popup selection click is single-attempt; the token "
                    "is consumed and never replayed",
                )
        extra_fields = sorted(
            set(action) - {"type", "popup_capture_id", "coords", "button", "click_count", "approval_token"}
        )
        if extra_fields:
            return _dispose_and_refuse(
                "unsupported_popup_fields",
                "popup selection cannot carry alternate locators or caller-supplied authority",
                conflicting_fields=extra_fields,
            )
        coords = action.get("coords")
        if isinstance(coords, dict):
            if set(coords) != {"x", "y"}:
                return _dispose_and_refuse(
                    "popup_coords_required", "popup-local coords must contain exactly x and y"
                )
            point = (coords.get("x"), coords.get("y"))
        elif isinstance(coords, (list, tuple)) and len(coords) == 2:
            point = (coords[0], coords[1])
        else:
            return _dispose_and_refuse(
                "popup_coords_required",
                "popup_capture_id requires integer popup-local coords "
                "as {x, y} or [x, y]",
            )
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in point
        ):
            return _dispose_and_refuse(
                "popup_coords_not_integer",
                "popup-local coords must be integers",
            )
        x, y = point
        frame_size = record.get("frame_size") or [0, 0]
        width, height = int(frame_size[0]), int(frame_size[1])
        if not (0 <= x < width and 0 <= y < height):
            return _dispose_and_refuse(
                "popup_coords_out_of_bounds",
                f"popup-local coords ({x}, {y}) fall outside the captured "
                f"popup frame {width}x{height}",
            )
        backend = getattr(self, "backend", None)
        if backend is None:
            return _dispose_and_refuse(
                "popup_binding_stale",
                "no attached backend; popup selection authority revoked",
            )
        current_parent = self._popup_native_id(
            record.get("parent_window_id")
        )
        attached_parent = self._popup_native_id(
            getattr(backend, "window_id", None)
        )
        if (
            current_parent is None
            or attached_parent is None
            or current_parent != attached_parent
        ):
            return _dispose_and_refuse(
                "popup_binding_stale",
                "popup capture was taken against a different attached "
                "window; re-observe",
            )
        current_generation = int(
            getattr(backend, "window_generation", 0) or 0
        )
        if int(record.get("binding_generation") or 0) != current_generation:
            return _dispose_and_refuse(
                "popup_binding_stale",
                "parent binding generation changed since the popup "
                "capture; re-observe",
            )
        return None, record

    def _pre_dispatch_handle_receipt(
        self, revalidation: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Retain mutation provenance, never a pre-action target capability."""
        receipt = dict(revalidation)
        renewed = receipt.pop("handle", None)
        receipt["phase"] = "pre_dispatch"
        authority = renewed.get("authority") if isinstance(renewed, dict) else None
        if (
            isinstance(authority, dict)
            and authority.get("scene_revision") != self._semantic_scene_revision()
        ):
            receipt["invalidated_by"] = "scene_revision_drift"
        return receipt

    def _mutation_ownership_refusal(
        self,
        path: str,
        action: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Refuse a query-resolved mutation the bound window cannot own.

        The same determination ``find {scope: current_window}`` refuses on:
        with a native binding whose accessibility application shows several
        independent frames, the retained scene and the backend's selector
        lookup both walk every frame, so a query would attribute a sibling's
        control to the bound window. Decided before resolution, input,
        binding change or recovery; ownership stays unproven on that binding.

        When the retained attach observation names one frame for the bound
        window (``_listed_frame_pair_suggestion``), ``next`` names the
        concrete paired attach the agent may take - a suggestion built from
        the tool's own published addresses, never a proof of the pairing.
        """
        ownership = _current_window_ownership_gap(self.backend)
        if ownership is None:
            return None
        result: Dict[str, Any] = {
            "status": "refused",
            "outcome": "not_applied",
            "retry_allowed": False,
            "error": "unsupported_scope",
            "refusal": {
                "code": "unsupported_scope",
                "path": path,
                "message": _OWNERSHIP_TARGET_REFUSED,
            },
            "limitations": [
                {
                    "code": "window_ownership_ambiguous",
                    "reason": str(ownership.get("reason") or "ownership_unknown"),
                    "message": (
                        f"{_ownership_unproven(ownership)}; "
                        f"{_CURRENT_WINDOW_UNAVAILABLE}."
                    ),
                }
            ],
            "trace": str(self.trace_path),
            "next": _ownership_target_refusal_next(self.backend, self.scene),
        }
        if action is not None:
            result["action"] = action
        return result

    @staticmethod
    def _coords_only_click(action: Mapping[str, Any]) -> bool:
        """A click addressed by nothing but ``coords``: screen-absolute."""
        return bool(
            action.get("type") == "click"
            and action.get("coords") is not None
            and action.get("popup_capture_id") is None
            and not any(
                action.get(k)
                for k in ("name", "role", "automation_id", "target",
                          "query", "visual", "text", "ocr_text")
            )
        )

    def _risk_target(
        self, action: Mapping[str, Any]
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """The label, the kind and the role of the control ``action`` goes
        to, as far as the retained scene can tell, for the risk check. Reads
        only.

        A node id names its node. A click on a point goes to whatever is
        there, so the smallest named node under the point is read. A query
        or a plain selector is resolved the way dispatch resolves a query,
        so a query that avoids a control's name still answers with it.
        The label is ``None`` when the scene cannot say: no observation yet,
        an unnamed control or a canvas under the point, an ambiguous query.
        The kind and the role are ``None`` when the scene does not hold the
        control.
        """
        nodes = (self.scene or {}).get("nodes") or {}
        unread = (None, None, None)

        def read(node_id: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
            node = nodes.get(node_id)
            if not isinstance(node, dict):
                return unread
            label, kind, role = risk_target(node, nodes)
            return label or None, kind, role or None

        target = action.get("target")
        if isinstance(target, str):
            name, kind, role = read(target)
            if name is None:
                remembered = self._previous_targets.get(target) or {}
                selector = remembered.get("selector") or {}
                name = str(remembered.get("label") or selector.get("name") or "") or None
            return name, kind, role
        if self.scene is None or action.get("popup_capture_id") is not None:
            return unread
        if action.get("type") in _POINT_CLICK_ACTIONS:
            point = _click_point(action)
            if point is not None:
                relative = action.get("relative", not self._coords_only_click(action))
                under = read(named_node_at(self.scene, *point, screen=not relative))
                if under[0] is not None:
                    return under
        query = _selector_query(action)
        if query is None:
            return unread
        resolution = resolve_query(self.scene, query, self._previous_targets)
        if resolution.get("status") == "resolved":
            return read(resolution["node_id"])
        return unread

    def _option_choice_as_select_option(
        self, command: Any, request: Dict[str, Any]
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """A click on an option of an open dropdown, or a ``select_option``
        sent to the option rather than to its combo box, as the
        ``select_option`` on the combo box that chooses it: the request to
        admit and dispatch instead, and what the reply says of it. Decided
        before admission, from the retained scene; reads only.

        An option that publishes nothing but ``select`` is chosen by it with
        its list left in front of the window, where a pointer click closes
        it. Closing it is an action on the combo box, which the click's grant
        does not admit, so every recorded run spent a call on the
        ``collapse`` the reply named: 15 calls in 14 runs of the re-run on
        VulcansTrace Linux Edition. ``select_option`` on the combo box
        chooses the option and closes the list with the combo box's own
        collapse, under one grant admitted for exactly that.

        A ``select_option`` sent to the option itself was dispatched on the
        option as on a combo box: its expansion click landed on the option
        and chose it, the option held no options of its own, and the reply
        said ``outcome: unknown`` with ``terminal: true``, which a round's stop
        gate took as the end of the run. It is carried out on the option's
        combo box, with the option's name as the value where it names none
        and only where the value it names is that name.

        A request by handle or with more than a locator, on an option named
        twice in its list, or on one of a combo box its name does not find
        stays the request it was.
        """
        action = request.get("action") if command == "act" else None
        if not isinstance(action, dict) or self.scene is None:
            return None
        kind = action.get("type")
        if kind in ("click", "click_target"):
            keys = _OPTION_CLICK_KEYS
        elif kind == "select_option":
            keys = _OPTION_SELECT_KEYS
        else:
            return None
        if set(action) - keys:
            return None
        target = action.get("target")
        node_id: Optional[str] = None
        if isinstance(target, str):
            node_id = target
        else:
            query = _selector_query(action)
            if query is None:
                return None
            resolution = resolve_query(self.scene, query, self._previous_targets)
            if resolution.get("status") == "resolved":
                node_id = str(resolution.get("node_id"))
        if kind == "select_option":
            chosen = option_of_open_list(self.scene, node_id)
            value = action.get("value")
            if chosen is None or (value is not None and str(value).strip() != chosen["value"]):
                return None
            reason = (
                "select_option chooses an option on its combo box; sent to the option, "
                "it is carried out on the combo box whose list holds it"
            )
        else:
            chosen = option_chosen_by_select_only(self.scene, node_id)
            if chosen is None:
                return None
            reason = (
                "this option offers only select, which leaves its list open; "
                "select_option on its combo box chooses it and closes the list"
            )
        combo_query = {"name": chosen["combo_name"], "role": "combo box"}
        found = resolve_query(self.scene, combo_query, self._previous_targets)
        if found.get("status") != "resolved" or found.get("node_id") != chosen["combo_id"]:
            return None
        select = {"type": "select_option", "query": combo_query, "value": chosen["value"]}
        if action.get("approval_token") is not None:
            select["approval_token"] = action["approval_token"]
        return {**request, "action": select}, {
            "action": "select_option",
            "combo_box": chosen["combo_name"],
            "value": chosen["value"],
            "reason": reason,
        }

    def _risk_refusal(
        self,
        action: Dict[str, Any],
        target: Tuple[Optional[str], Optional[str], Optional[str]],
    ) -> Tuple[Any, Optional[Dict[str, Any]]]:
        """The risk verdict on ``action`` as it resolves to ``target``, a
        control's label, kind and role, and the reply to return when it is
        refused. An operator's approval or a token is used up by a verdict
        that lets the action through."""
        classifier = getattr(self, "_risk_classifier", None)
        if classifier is None:
            from .safety import ActionRiskClassifier
            classifier = ActionRiskClassifier()
            self._risk_classifier = classifier
        verdict, approval_request = classify_with_operator_approval(
            classifier,
            getattr(self, "_approval_store", None),
            action,
            target_name=target[0],
            target_kind=target[1],
            target_role=target[2],
            approval_token=action.get("approval_token"),
        )
        if verdict.allowed:
            return verdict, None
        return verdict, risk_blocked({
            "action": {
                key: value for key, value in action.items() if key != "approval_token"
            },
            "status": "risk_policy_blocked",
            "error": f"Risk policy blocked: {verdict.reason}",
            "verdict": verdict.to_dict(),
            "trace": str(self.trace_path),
        }, approval_request)

    @staticmethod
    def _act_scene_path(action: Any) -> Optional[str]:
        """The request path of an act that addresses the accessibility scene.

        A query, a selector and a node-id ``target`` all name a control in
        the retained scene (a node id is a locator into it, not authority of
        its own). ``None`` only for forms that never do: a popup capture
        (its own receipt-scoped authority) and selector-free coordinate or
        keyboard input.
        """
        if not isinstance(action, dict) or action.get("popup_capture_id") is not None:
            return None
        if action.get("target"):
            return "request.action.target"
        if action.get("query") is not None:
            return "request.action.query"
        for key in ("name", "role", "automation_id"):
            if action.get(key):
                return f"request.action.{key}"
        return None

    @in_dispatch_scope
    @publishes_dispatch_verdict
    def act(
        self,
        action: Dict[str, Any],
        *,
        settle: Optional[float] = None,
        observe: bool = True,
        verbosity: Optional[str] = None,
        expect: Optional[Dict[str, Any]] = None,
        retry: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute one validated action; see :meth:`_act_entry`.

        A persistent target selection (``switch_window``, window-form
        ``activate``) is a new-binding operation whichever entry point calls
        it - the JSON dispatcher or this method directly: it binds the
        concrete native window it resolved, provisionally, and commits only
        when this act (with its automatic observation) succeeds; otherwise
        the previous binding, epoch, surface and watcher are restored.

        Any other act that leaves the execution surface on a window without
        the exact binding's authority (a refused temporary visit) returns it
        to the live bound window on every exit, a paired binding with its
        frame. Without a binding, a dismissal visit (``dismiss_dialog``/
        ``dismiss`` naming a window) ends on the surface it started from:
        the visited window never becomes the attachment.
        """
        if (refused := pending_close_refusal(self, "act", action)) is not None:
            return refused
        options = dict(settle=settle, observe=observe, verbosity=verbosity,
                       expect=expect, retry=retry)
        selecting = getattr(self, "_is_target_selection", None)
        if not (callable(selecting) and selecting(action)):
            visiting = getattr(self, "_is_dismissal_visit", None)
            visit = (
                self._unbound_visit_snapshot()
                if callable(visiting) and visiting(action)
                else None
            )
            try:
                return self._act_entry(action, **options)
            finally:
                restore = getattr(self, "_restore_exact_surface", None)
                if callable(restore):
                    restore(only_unauthorized=True)
                if visit is not None:
                    named = action.get("window_id")
                    self._end_unbound_visit(visit, None if named is None else (named,))
                # The restore above, or a visit that named the bound window,
                # selected it again and cleared a paired binding's frame.
                self._keep_paired_frame()
        with self._attachment_transaction() as txn:
            result = self._act_entry(action, **options)
            txn["committed"] = self._selection_succeeded(result)
        return result

    def _act_entry(
        self,
        action: Dict[str, Any],
        *,
        settle: Optional[float] = None,
        observe: bool = True,
        verbosity: Optional[str] = None,
        expect: Optional[Dict[str, Any]] = None,
        retry: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute one validated action, with optional verify-recover-retry.

        Without ``retry`` this is a single attempt; see :meth:`_act_once`
        for the effects/expectations contract. With ``retry``
        ({max: 0-5 (default 2), recover: bool (default true), close: bool
        (default false)}) a failed attempt — error status, or an unmet
        ``expect`` verdict — may trigger ``self.recover()`` (dismiss
        unexpected dialogs, re-sync, re-observe; ``close`` selects
        close_window over Escape, which some dialogs ignore) and a fresh
        attempt. Every attempt re-runs query resolution against the
        post-recover scene. An attempt succeeds when its status is ok and,
        with ``expect`` given, its verdict is True; an inconclusive verdict
        (observe disabled) counts as unmet, so expectation retries need
        ``observe`` true. Replay is allowed only when the failed receipt proves
        ``outcome: not_applied``; applied, unknown, or certainty-free receipts
        stop, and so does a result that itself says ``retry_allowed: false``
        (no recover, no second dispatch). The last attempt's result is returned with
        ``attempts`` (per-attempt status, verdict, and a compact recover
        projection) and ``retries`` attached.
        """
        popup_refusal, popup_selection = self._gate_popup_selection(
            action, retry=retry
        )
        if popup_refusal is not None:
            # A structured refusal receipt (token consumed when it existed).
            return popup_refusal
        if popup_selection is not None:
            try:
                result = self._act_once(
                    action,
                    settle=settle,
                    observe=observe,
                    verbosity=verbosity,
                    expect=expect,
                    popup_selection=popup_selection,
                )
                if result.get("outcome") == "unknown":
                    self._reconcile_unknown_outcome(result, verbosity=verbosity)
                result["retry_allowed"] = False
                return result
            finally:
                # Own the authority across every exit, including policy
                # refusals and validation failures before executor dispatch.
                popup_selection["authority"].close()
        if isinstance(action, dict) and action.get("handle") is None:
            ownership_path = self._act_scene_path(action)
            if ownership_path is not None:
                refused = self._mutation_ownership_refusal(
                    ownership_path,
                    {k: v for k, v in action.items() if k != "approval_token"},
                )
                if refused is not None:
                    # Before retry, so no recover() touches the desktop on
                    # behalf of a lookup that may not be attributed.
                    self._record_act(refused)
                    return refused
        # An implicit dismissal (close_window/unnamed dismiss) of a native
        # surface that this session affirmatively saw vanish has nothing
        # authorized left to address: refuse before retry/refresh so not even
        # a dead window number becomes a terminal request. Explicit visits
        # carry their own authority and never reach this helper.
        missing_target = getattr(self, "_missing_dismissal_target", None)
        missing = missing_target(action) if callable(missing_target) else None
        if missing is not None:
            self._record_act(missing)
            return missing
        handle_revalidation: Optional[Dict[str, Any]] = None
        source_expectation: Optional[Dict[str, Any]] = None
        source_recovery_label: Optional[str] = None
        bound_handle = action.get("handle") if isinstance(action, dict) else None
        if bound_handle is not None:
            if not isinstance(bound_handle, dict):
                raise ScriptError("Session 'act' action.handle must be an object")
            conflicting = sorted(
                key
                for key in (
                    "coords",
                    "name",
                    "role",
                    "automation_id",
                    "target",
                    "query",
                    "visual",
                    "text",
                    "ocr_text",
                )
                if action.get(key) is not None
            )
            if conflicting:
                return {
                    "status": "refused",
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.action.handle",
                        "message": (
                            "handle-bound act cannot carry alternate target locators"
                        ),
                        "conflicting_fields": conflicting,
                    },
                }
            if isinstance(retry, dict) and int(retry.get("max", 2)) > 0:
                return {
                    "status": "refused",
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.retry.max",
                        "message": (
                            "handle-bound act requires explicit relocation instead of replay"
                        ),
                    },
                }
            try:
                handle_revalidation = self._revalidate_semantic_handle(
                    bound_handle
                )
            except SemanticHandleRefusal as exc:
                return self._semantic_handle_refusal(exc, next_step=_open_list_handle_next(
                    exc.to_dict(), action, self.scene, self._previous_targets))
            action = copy.deepcopy(action)
            action.pop("handle", None)
            action["target"] = handle_revalidation["node_id"]
            action["query"] = copy.deepcopy(bound_handle["query"])
            node = ((self.scene or {}).get("nodes") or {}).get(
                str(handle_revalidation["node_id"])
            ) or {}
            _bind_semantic_selector(action, bound_handle["query"], node)
            (
                source_expectation,
                source_recovery_label,
            ) = _blocker_recovery_expectation(
                handle_revalidation,
                action,
            )
        # The action as the caller addressed it, which a refusal may name
        # again; a handle's is named by its own refusals, never by the node
        # it was bound to here.
        readmit_as = (
            {key: value for key, value in action.items() if key != "approval_token"}
            if bound_handle is None and isinstance(action, dict)
            else None
        )
        effective_expect = source_expectation or expect
        if retry is None:
            result = self._act_once(
                action,
                settle=settle,
                observe=observe,
                verbosity=verbosity,
                expect=effective_expect,
                readmit_as=readmit_as,
            )
            if result.get("outcome") == "unknown" and not _is_close_action(action):
                self._reconcile_unknown_outcome(result, verbosity=verbosity)
            # Absorb AT-SPI worker-death failures only
            # when the receipt proves the action did not apply. Three error
            # strings can identify the transient class:
            #
            #   1. `wait condition failed` — retryable only for legacy paths
            #      that explicitly report not_applied. The executor normally
            #      reports this shape as applied, which is never replayed.
            #   2. `a11y worker error during 'backend_call'` — the
            #      Linux AT-SPI worker died mid-dispatch (e.g. surface
            #      form: `RuntimeError: Control not found and no
            #      visual selector: …`). Blocks
            #      `pin_message_round_trip::setup[2]`.
            #   3. The `[native event watcher is dead...]` annotation
            #      appended in `_act_once` when the watcher
            #      reports `active=False`.
            #
            # The second and third categories are scene-corruption,
            # not race-on-same-node; for those we also `observe()`
            # between attempts to re-attach the worker (subprocess
            # restart in `session.py:_ensure_event_stream`). For the
            # pure `wait condition failed` race, re-running on the
            # same scene is the right thing — the late control will
            # eventually be picked up.
            #
            # Backoff is exponential (500ms, 1500ms, 3000ms) — three
            # attempts is enough to span Avalonia's nav-time flake
            # window for `edit_rule_policy_modal::setup[0]` (NavRail
            # -> Threat intelligence status) without burning the
            # launch budget. The `observe()` mid-loop is gated by the
            # watcher state and the failure class so it does not
            # double-capture on a clean race.
            #
            # Disable with `VTCU_FLAKE_RETRY=0` to surface raw flake
            # counts (used by the N=5 measurement in
            # diagnostic mode).
            _err = result.get("error") or ""
            _retryable = (
                handle_revalidation is None
                and not _is_close_action(action)
                and result.get("outcome") == "not_applied"
                and result.get("retry_allowed") is not False
                and not (
                    isinstance(result.get("refusal"), Mapping)
                    and result["refusal"].get("code")
                    == ATTACHED_VISUAL_INPUT_CODE
                )
                and _is_transient_dispatch_error(_err)
            )
            if _retryable and os.environ.get("VTCU_FLAKE_RETRY") != "0":
                flake_attempts: List[Dict[str, Any]] = []
                for backoff_ms in (500, 1500, 3000):
                    time.sleep(backoff_ms / 1000.0)
                    # Re-attach AT-SPI worker + refresh scene between
                    # retries. It originally kept the pure
                    # `wait condition failed` race on the fast path
                    # (no observe) on the assumption it was an Avalonia
                    # control-appear race. Live evidence (Pin message
                    # round-trip) showed the same scenario
                    # surfaces as `wait condition failed` AND as a11y
                    # worker death between runs — the underlying cause
                    # is the worker restarting on the wait_query poll,
                    # so we always reobserve to give the next attempt
                    # a fresh scene. `observe()` is outside both
                    # journal scopes (`action_id`/`revision_before` are
                    # minted INSIDE `_act_once` per call) so no cross-
                    # attempt contamination.
                    try:
                        self.observe(
                            label="flake_retry_reobserve",
                            verbosity=verbosity,
                        )
                    except Exception as exc:
                        result["flake_retry"] = {
                            "absorbed": False,
                            "attempts": flake_attempts,
                            "stopped": "fresh_observation_failed",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                        break
                    rerun = self._act_once(
                        action,
                        settle=settle,
                        observe=observe,
                        verbosity=verbosity,
                        expect=expect,
                        readmit_as=readmit_as,
                    )
                    flake_attempts.append(
                        {
                            "backoff_ms": backoff_ms,
                            "status": rerun.get("status"),
                            "error": rerun.get("error"),
                        }
                    )
                    if rerun.get("outcome") == "unknown":
                        self._reconcile_unknown_outcome(
                            rerun, verbosity=verbosity
                        )
                        result = rerun
                        result["flake_retry"] = {
                            "absorbed": False,
                            "attempts": flake_attempts,
                            "stopped": "unknown_outcome",
                        }
                        break
                    if self._act_succeeded(rerun, expect):
                        result = rerun
                        result["flake_retry"] = {
                            "absorbed": True,
                            "attempts": flake_attempts,
                        }
                        break
                    # If a different error surfaces, stop retrying —
                    # the flake class changed (e.g. the wait passed
                    # but the click target vanished). The widened
                    # retryable set still counts as "same flake class"
                    # for this purpose.
                    _rerun_err = rerun.get("error") or ""
                    _still_retryable = (
                        not _is_close_action(action)
                        and rerun.get("outcome") == "not_applied"
                        and rerun.get("retry_allowed") is not False
                        and not (
                            isinstance(rerun.get("refusal"), Mapping)
                            and rerun["refusal"].get("code")
                            == ATTACHED_VISUAL_INPUT_CODE
                        )
                        and _is_transient_dispatch_error(_rerun_err)
                    )
                    if not _still_retryable:
                        result = rerun
                        result["flake_retry"] = {
                            "absorbed": False,
                            "attempts": flake_attempts,
                        }
                        break
                else:
                    # Loop exhausted without success — record the
                    # bookkeeping but keep the original error visible.
                    result.setdefault("flake_retry", {})["attempts"] = (
                        flake_attempts
                    )
            if handle_revalidation is not None:
                result["handle_revalidation"] = self._pre_dispatch_handle_receipt(
                    handle_revalidation
                )
                if source_expectation is not None:
                    result["expectation_authority"] = {
                        "source": "handle_revalidation.blocker.recovery",
                        "recovery_label": source_recovery_label,
                        "requested_expectation_superseded": (
                            expect != source_expectation
                        ),
                    }
            self._record_act(result)
            return (
                _project_compact_action_result(result)
                if self._resolve_verbosity(verbosity) == "compact"
                else result
            )
        if not isinstance(retry, dict):
            raise ScriptError("Session 'act' retry must be an object")
        max_retries = min(max(0, int(retry.get("max", 2))), 5)
        do_recover = bool(retry.get("recover", True))
        close = bool(retry.get("close", False))

        attempts: List[Dict[str, Any]] = []
        result: Dict[str, Any] = {}
        for attempt in range(max_retries + 1):
            result = self._act_once(
                action,
                settle=settle,
                observe=observe,
                verbosity=verbosity,
                expect=expect,
                readmit_as=readmit_as,
            )
            entry: Dict[str, Any] = {
                "attempt": attempt + 1,
                "status": result.get("status"),
                "expectations_met": (result.get("expectations") or {}).get(
                    "expectations_met"
                ),
            }
            attempts.append(entry)
            close_request = _is_close_action(action)
            if result.get("outcome") == "unknown":
                entry["replay_suppressed"] = True
                if close_request:
                    entry["replay_suppressed_reason"] = CLOSE_SINGLE_SHOT_REASON
                else:
                    self._reconcile_unknown_outcome(result, verbosity=verbosity)
                break
            if self._act_succeeded(result, expect):
                break
            if close_request:
                # Even a proven pre-send refusal is not replayed here: this is
                # the one action whose second request could reach a re-used
                # native number, and no recover() runs on its behalf.
                entry["replay_suppressed"] = True
                entry["replay_suppressed_reason"] = CLOSE_SINGLE_SHOT_REASON
                break
            if result.get("outcome") != "not_applied":
                # A failed postcondition can follow a dispatch that definitely
                # applied. Recovery may inspect state, but replaying the same
                # mutation would be a duplicate. Missing certainty also fails
                # closed here.
                entry["replay_suppressed"] = True
                entry["replay_suppressed_reason"] = (
                    "mutation was applied or dispatch certainty is missing"
                )
                break
            if result.get("retry_allowed") is False:
                # The attempt's own result says replaying it cannot work (a
                # route this attachment cannot have, or a covered-helper
                # refusal that lasts until the worker is replaced). Neither a
                # recover() on its behalf nor a second dispatch is made.
                entry["replay_suppressed"] = True
                entry["replay_suppressed_reason"] = "the result forbids replay (retry_allowed: false)"
                break
            if attempt < max_retries and do_recover:
                close_block = uncertain_close_block()
                if close_block is not None:
                    # No implicit Escape (or close, when retry.close asked
                    # for one) runs on behalf of an operation whose own close
                    # may already have reached its window: either would act
                    # on the successor this request never selected.
                    entry["replay_suppressed"] = True
                    entry["replay_suppressed_reason"] = (
                        "this operation's close outcome is unresolved; no "
                        "recovery dismissal (Escape or close) runs on its behalf"
                    )
                    break
                # Recovery run on THIS request's behalf is auxiliary: its
                # Escape really touches the desktop, and that evidence must
                # survive, but it is not the mutation the caller asked for
                # and must never turn the primary refusal into a possible
                # write. Ownership comes from this call site, not from what
                # recovery finds.
                with auxiliary_scope():
                    recovery = self.recover(close=close, verbosity=verbosity)
                entry["recover"] = {
                    "recovered": recovery.get("recovered"),
                    "dismissed": recovery.get("dismissed"),
                    "remaining": recovery.get("remaining"),
                }
                if recovery.get("outcome") == "unknown":
                    # The recovery itself left the desktop unresolved (an
                    # uncertain dismissal, a close that may have reached its
                    # dialog). A replay of the primary would act over it.
                    entry["replay_suppressed"] = True
                    entry["replay_suppressed_reason"] = (
                        "recovery left the operation unresolved; a replay "
                        "would act over a desktop it may have changed"
                    )
                    break
        result["attempts"] = attempts
        if handle_revalidation is not None:
            result["handle_revalidation"] = self._pre_dispatch_handle_receipt(
                handle_revalidation
            )
        result["retries"] = len(attempts) - 1
        self._record_act(result)
        return (
            _project_compact_action_result(result)
            if self._resolve_verbosity(verbosity) == "compact"
            else result
        )

    def _reconcile_unknown_outcome(
        self,
        result: Dict[str, Any],
        *,
        verbosity: Optional[str],
    ) -> None:
        """Observe after an uncertain dispatch, without replaying the action."""
        try:
            observation = self.observe(
                label="unknown_action_reconcile",
                verbosity=verbosity,
            )
            result["reconciliation"] = {
                "observed": True,
                "status": observation.get("status", "ok"),
                "revision": observation.get("revision"),
            }
        except Exception as exc:
            result["reconciliation"] = {
                "observed": False,
                "error": str(exc),
            }


    @staticmethod
    def _act_succeeded(
        result: Dict[str, Any], expect: Optional[Dict[str, Any]]
    ) -> bool:
        """An attempt succeeded: ok status and, with expect, a met verdict."""
        if result.get("status") != "ok":
            return False
        if expect is not None:
            return (result.get("expectations") or {}).get(
                "expectations_met"
            ) is True
        return result.get("outcome") in {"applied", "reconciled_applied"}

    def _act_once(
        self,
        action: Dict[str, Any],
        *,
        settle: Optional[float] = None,
        observe: bool = True,
        verbosity: Optional[str] = None,
        expect: Optional[Dict[str, Any]] = None,
        popup_selection: Optional[Dict[str, Any]] = None,
        terminal_edit: bool = False,
        readmit_as: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute one attempt with a fresh window inventory throughout.

        Multi-step callers invoke this method directly instead of re-entering
        :meth:`DesktopSession.process`. Keep the mutation scope at this common
        boundary so a dialog or window opened by the action is visible to
        every post-action observation.
        """
        # Plans and text rituals enter individual attempts directly; a plan
        # clause is never a separate prompt selection.
        if (refused := pending_close_refusal(self, "act", action)) is not None:
            return refused
        # One attempt's execution evidence is the slice of the request scope
        # recorded from here on. Retries share the scope (so the request-level
        # answer stays honest across attempts) while each attempt still
        # reports only what it did - monotone within the attempt, never
        # leaking backwards into an earlier one.
        scope = current_scope()
        baseline = len(scope) if scope is not None else 0
        self._begin_window_inventory_mutation()
        try:
            result = self._act_once_in_inventory_scope(
                action,
                settle=settle,
                observe=observe,
                verbosity=verbosity,
                expect=expect,
                popup_selection=popup_selection,
                terminal_edit=terminal_edit,
                readmit_as=readmit_as,
            )
            if scope is not None and isinstance(result, dict):
                # The attempt's own outcome IS the requested mutation's
                # effect, and it is recorded as such rather than left for a
                # consumer to infer from a status label. The effect summary
                # and the invocation fact are independent: an invoked
                # primitive with a known zero effect is YES + not_applied, and
                # a refusal that never reached a primitive is NO +
                # not_applied. Both must stay representable.
                outcome = result.get("outcome")
                if outcome in {"applied", "not_applied", "unknown"}:
                    scope.record_effect(str(outcome))
                # Published unconditionally, including all-NO: the contract
                # distinguishes a known NO from an UNKNOWN, and only an
                # explicit value can carry that difference.
                publish_execution(
                    result, scope.evidence(since=baseline), force=True
                )
            return result
        finally:
            self._end_window_inventory_mutation()

    def _act_once_in_inventory_scope(
        self,
        action: Dict[str, Any],
        *,
        settle: Optional[float] = None,
        observe: bool = True,
        verbosity: Optional[str] = None,
        expect: Optional[Dict[str, Any]] = None,
        popup_selection: Optional[Dict[str, Any]] = None,
        terminal_edit: bool = False,
        readmit_as: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute a single attempt; :meth:`act` wraps this with retry.

        When ``observe`` is true and a pre-action scene exists, the result
        carries an ``effects`` block (see :func:`src.scene.summarize_effects`)
        distilling what the action changed: focus, windows, controls, text,
        state flags, and screen regions. When ``expect`` is given, those
        effects are checked against it and the result carries an
        ``expectations`` verdict (see :func:`src.scene.check_expectations`);
        the check uses a scene-sized projection rather than the displayed
        buckets so controls and unnamed OCR/text nodes are not ranked out.
        """
        # Admission bound this request's control in the scene held now; a
        # scene read again below, before dispatch, may place it elsewhere.
        scene_admitted_against = self.scene
        if not isinstance(action, dict):
            raise ScriptError("Session 'act' requires an action object")
        response_verbosity = self._resolve_verbosity(verbosity)
        public_action = {
            key: value for key, value in action.items() if key != "approval_token"
        }
        if popup_selection is None:
            ownership_path = self._act_scene_path(action)
            if ownership_path is not None:
                refused = self._mutation_ownership_refusal(
                    ownership_path, public_action
                )
                if refused is not None:
                    return refused

        sensors = getattr(self, "_environmental_sensors", None)
        if sensors is not None:
            gate = sensors.check_execution_gate()
            if not gate.get("allow", False):
                return {
                    "action": public_action,
                    "status": "resource_policy_blocked",
                    "error": f"Resource policy blocked: {gate.get('reason')}",
                    "resource_gate": gate,
                    "trace": str(self.trace_path),
                }

        risk_action = action
        risk_target_read = self._risk_target(action)
        risk_revision = self._scene_revision
        verdict, risk_refusal = self._risk_refusal(risk_action, risk_target_read)
        if risk_refusal is not None:
            return risk_refusal

        def risk_refusal_on_a_fresher_scene() -> Optional[Dict[str, Any]]:
            # The check above read the retained scene. A scene observed
            # since may resolve the same request to another control, and
            # that control is the one the action would reach. An action an
            # operator approved is the action as sent, wherever it resolves.
            nonlocal risk_target_read, risk_revision
            if verdict.requires_approval or self._scene_revision == risk_revision:
                return None
            risk_revision = self._scene_revision
            fresh = self._risk_target(risk_action)
            if fresh[0] is None or fresh == risk_target_read:
                return None
            risk_target_read = fresh
            return self._risk_refusal(risk_action, fresh)[1]

        # The grant has now been consumed. Never pass or echo it through the
        # executor, trace details, retry receipts, or MCP response.
        action = public_action
        # Pixel-provenance admission:
        # an action that names a visual template or OCR lookup is refused on
        # an attached surface here, before the scene refresh below, before any
        # capture or match, and before the executor can focus, move or click.
        # Unbound best-effort and every semantic/raw-coordinate route return
        # normally from the shared policy.
        pixel_refusal = _require_unbound_visual_for_action(self.backend, action)
        if pixel_refusal is not None:
            return {
                **pixel_refusal,
                "action": action,
                "trace": str(self.trace_path),
            }
        target_reference = action.get("target")
        if isinstance(target_reference, str):
            retained_target = (
                getattr(self, "_previous_targets", {}) or {}
            ).get(target_reference)
            if retained_target is None:
                # An explicit targets/targets_file map may name a record the
                # latest observation did not retain. Reading it is pure; the
                # executor's resolver owns the precedence.
                resolve_target = getattr(
                    getattr(self, "executor", None), "_resolve_target", None
                )
                if callable(resolve_target):
                    try:
                        retained_target = resolve_target(
                            target_reference, dict(action)
                        )
                    except Exception:
                        retained_target = None
            if isinstance(retained_target, dict):
                retained_route = _retained_target_pixel_route(retained_target)
                if retained_route is not None:
                    retained_refusal = _require_unbound_visual_route(
                        self.backend, retained_route
                    )
                    if retained_refusal is not None:
                        return {
                            **retained_refusal,
                            "action": action,
                            "trace": str(self.trace_path),
                        }
        # observe=False postpones capture, but it must not allow the next
        # action (including grid/row actions without a semantic ``query``)
        # to execute against the pre-mutation candidates file.
        if self.scene is not None and self._mutation_scene_dirty:
            self._refresh_scene_if_stale()
            risk_refusal = risk_refusal_on_a_fresher_scene()
            if risk_refusal is not None:
                return risk_refusal

        if action.get("type") == "scroll_into_view" and (
            action.get("query") is not None or action.get("target") is not None
        ):
            scrolled = self.scroll_into_view(
                query=action.get("query"),
                target=action.get("target"),
                verbosity=verbosity,
            )
            status = scrolled.get("status")
            return {
                "action": dict(action),
                "status": "ok" if status in {"ok", "noop"} else "error",
                "outcome": (
                    "applied"
                    if status in {"ok", "noop"}
                    else scrolled.get("outcome", "unknown")
                ),
                "scroll": scrolled,
                "trace": str(self.trace_path),
                "input_state": self._refresh_input_state(),
            }

        # Coords-only clicks still need the common executor path so action
        # journaling, tier provenance, causal revisions, and mutation state
        # are identical to every other dispatch. They remain screen-absolute
        # for backward compatibility with the session protocol.
        # Popup-capture clicks carry their own receipt-scoped dispatch
        # (popup-local pixels through the native authority); they are not
        # parent-relative/screen-absolute coords clicks and skip that path's
        # topology stamping and result stamping entirely.
        popup_capture_click = action.get("popup_capture_id") is not None
        coords_only = self._coords_only_click(action)
        if coords_only:
            # Stale-topology refusal. Carrying a display_generation that
            # predates the guard's current generation means the coordinate
            # was computed against a layout the user no longer has. The
            # refusal runs before any backend dispatch so the click never
            # lands at the wrong pixel.
            self._update_topology_guard(force=True)
            refusal = self._refuse_stale_coordinate_action(action)
            if refusal is not None:
                return refusal
        resolved = dict(action)
        if coords_only:
            resolved.setdefault("relative", False)
        if isinstance(resolved.get("target"), dict):
            raise ScriptError(
                "action 'target' must be a node-id string; use the 'query' "
                "field for dict-based targeting like {\"name\": ..., \"role\": ...}"
            )
        resolution = None
        scrolled = 0
        query = resolved.pop("query", None)
        # A pixel-only node reached through a direct target id: the proposal
        # stamps are validated first (they are a pre-effect refusal too), so
        # the attached refusal is held until after that check. It is computed
        # now to keep realization scroll out of an operation that will refuse.
        deferred_pixel_refusal: Optional[Dict[str, Any]] = None

        if query is not None and not resolved.get("target"):
            if self.scene is None:
                raise ScriptError(
                    "query requires an observation first — call observe() "
                    "before issuing a query-based action"
                )
            self._refresh_scene_if_stale()
            resolution = resolve_query(self.scene, query, self._previous_targets)
            if resolution.get("status") != "resolved":
                return {
                    "action": action,
                    "status": "error",
                    "outcome": "not_applied",
                    "error": resolution.get("error") or resolution.get("status"),
                    "resolution": resolution,
                    "trace": str(self.trace_path),
                }
            resolved["target"] = resolution["node_id"]
            risk_refusal = risk_refusal_on_a_fresher_scene()
            if risk_refusal is not None:
                return risk_refusal
            query_node = ((self.scene or {}).get("nodes") or {}).get(
                str(resolved["target"])
            ) or {}
            # Input reaches no control shown nowhere, and no scroll can
            # reveal one: refused before the realization scroll below.
            if action.get("type") in _INPUT_ACTIONS:
                hidden = _shown_nowhere_refusal(
                    self.scene,
                    str(resolved["target"]),
                    text=action.get("type") in {"enter_text", "set_text"},
                )
                if hidden is not None:
                    return {
                        **hidden,
                        "action": action,
                        "resolution": resolution,
                        "trace": str(self.trace_path),
                    }
            query_pixel_refusal = _require_unbound_visual_for_node(
                self.backend,
                query_node,
                path="request.action.query",
            )
            if query_pixel_refusal is not None:
                # No realization scroll, focus or capture precedes this.
                return {
                    **query_pixel_refusal,
                    "action": action,
                    "resolution": resolution,
                    "trace": str(self.trace_path),
                }
            if not _direct_text_write(resolved):
                resolution, scrolled = self._scroll_into_view(query, resolution)
                if resolution.get("status") != "resolved":
                    return {
                        "action": action,
                        "status": "error",
                        "outcome": "not_applied",
                        "error": resolution.get("error") or resolution.get("status"),
                        "resolution": resolution,
                        "trace": str(self.trace_path),
                    }
            resolved["target"] = resolution["node_id"]
            node = ((self.scene or {}).get("nodes") or {}).get(
                str(resolved["target"])
            ) or {}
            _bind_semantic_selector(resolved, query, node)
        elif resolved.get("target") and self.scene is not None:
            target_id = str(resolved["target"])
            node = ((self.scene or {}).get("nodes") or {}).get(target_id) or {}
            deferred_pixel_refusal = _require_unbound_visual_for_node(
                self.backend, node, path="request.action.target"
            )
            if (
                deferred_pixel_refusal is not None
                and _node_pixel_route(node) != "scene_vision_proposal"
            ):
                return {
                    **deferred_pixel_refusal,
                    "action": action,
                    "trace": str(self.trace_path),
                }
            if query is not None:
                # A query pinned alongside a node id is the identity
                # contract: node ids recycle across tree rebuilds, so a
                # stale id can silently point at an unrelated control (or
                # at nothing in the current scene). When the current node
                # no longer matches the query, re-resolve semantically
                # instead of clicking blind.
                q_name = str(query.get("name") or "").strip().casefold()
                q_role = str(query.get("role") or "").strip().casefold()
                n_name = str(node.get("name") or "").strip().casefold()
                n_role = str(node.get("role") or "").strip().casefold()
                if (not node) or (q_name and q_name != n_name) or (
                    q_role and q_role != n_role
                ):
                    # Re-resolving by query is a query lookup like any other.
                    refused = self._mutation_ownership_refusal(
                        "request.action.query", action
                    )
                    if refused is not None:
                        return refused
                    self._refresh_scene_if_stale()
                    reresolved = resolve_query(
                        self.scene, query, self._previous_targets
                    )
                    if reresolved.get("status") != "resolved":
                        return {
                            "action": action,
                            "status": "error",
                            "outcome": "not_applied",
                            "error": (
                                "pinned node id no longer matches its query "
                                "and semantic re-resolution failed: "
                                + str(
                                    reresolved.get("error")
                                    or reresolved.get("status")
                                )
                            ),
                            "resolution": reresolved,
                            "trace": str(self.trace_path),
                        }
                    resolved["target"] = reresolved["node_id"]
                    target_id = str(resolved["target"])
                    node = ((self.scene or {}).get("nodes") or {}).get(
                        target_id
                    ) or {}
                if node:
                    _bind_semantic_selector(resolved, query, node)
            # Input reaches no control shown nowhere, and no scroll can
            # reveal one: refused before the realization scroll below.
            if action.get("type") in _INPUT_ACTIONS:
                hidden = _shown_nowhere_refusal(
                    self.scene,
                    target_id,
                    text=action.get("type") in {"enter_text", "set_text"},
                )
                if hidden is not None:
                    return {**hidden, "action": action, "trace": str(self.trace_path)}
            if (
                deferred_pixel_refusal is None
                and (node.get("state") or {}).get("offscreen")
                and node.get("scroll_parent")
                and not _direct_text_write(resolved)
            ):
                scroll_query = self._query_for_target_node(target_id, node)
                direct_resolution = {"status": "resolved", "node_id": target_id}
                direct_resolution, scrolled = self._scroll_into_view(
                    scroll_query, direct_resolution
                )
                if direct_resolution.get("status") != "resolved":
                    return {
                        "action": action,
                        "status": "error",
                        "outcome": "not_applied",
                        "error": direct_resolution.get("error")
                        or direct_resolution.get("status"),
                        "resolution": direct_resolution,
                        "trace": str(self.trace_path),
                    }
                resolved["target"] = direct_resolution["node_id"]
            final_node = ((self.scene or {}).get("nodes") or {}).get(
                str(resolved["target"])
            ) or node
            final_refusal = _require_unbound_visual_for_node(
                self.backend, final_node, path="request.action.target"
            )
            if (
                final_refusal is not None
                and _node_pixel_route(final_node) != "scene_vision_proposal"
            ):
                return {
                    **final_refusal,
                    "action": action,
                    "trace": str(self.trace_path),
                }
            if final_refusal is not None:
                deferred_pixel_refusal = final_refusal
        unreadable = self._unreadable_popup_target(resolved)
        if unreadable is not None:
            return {"action": action, **unreadable}
        if (
            resolved.get("target")
            and not resolved.get("targets")
            and not resolved.get("targets_file")
        ):
            # Every current scene node is addressable, not just the subset
            # promoted to click candidates. Preserve the resolved semantic
            # authority through the executor's existing inline target map.
            # This was limited to enter_text/select_row/select_cell; a
            # query that resolved to a bbox-less table row was then refused
            # by double_click as "not in the retained target map" — the
            # tool naming an address in `resolution` and refusing it in the
            # same call. Candidates keep
            # their richer records (visual templates, proposal coordinates);
            # only a node the candidate map lacks is bound inline. Ids the
            # scene no longer holds still fall through to the retained file,
            # where "re-observe" is the honest advice.
            target_id = str(resolved["target"])
            node = ((self.scene or {}).get("nodes") or {}).get(target_id)
            if node and (
                resolved.get("type") in {"enter_text", "select_row", "select_cell"}
                or target_id not in (self._previous_targets or {})
            ):
                _bind_semantic_selector(resolved, query or {}, node)
                selector = {
                    key: copy.deepcopy(value)
                    for key, value in resolved.items()
                    if key in SELECTOR_FIELDS and key != "target"
                }
                if selector:
                    resolved["targets"] = {target_id: {"id": target_id, "selector": selector}}
        if (
            resolved.get("target")
            and not resolved.get("targets")
            and not resolved.get("targets_file")
        ):
            if self.latest_observation is None:
                raise ScriptError(
                    "click_target requires an observation first (call observe()) "
                    "or an explicit targets_file"
                )
            resolved["targets_file"] = str(self.latest_observation / "candidates.json")

        self._ensure_event_stream()
        before_scene = copy.deepcopy(self.scene)
        scene_sent_against = self.scene
        toplevels_before = self._attached_toplevel_inventory()
        # `dialog_opened` also counts a modal dialog another window opens (a
        # portal file chooser, Mousepad's Save As), and an unmet
        # `window_opened` names it: read which are open before dispatch.
        external_dialogs_before = (
            self._external_dialog_identities()
            if isinstance(expect, dict) and ("dialog_opened" in expect or "window_opened" in expect)
            else None
        )
        validated = validate_script({"actions": [resolved]})[0]
        target_id = validated.get("target")
        # Stale candidates refuse, never dispatch. A vision:
        # proposal target whose frame/generation stamps no longer match the
        # live display model or latest capture is refused before the
        # executor runs.
        refusal = self._refuse_stale_proposal_action(resolved, target_id=target_id)
        if refusal is not None:
            return refusal
        if deferred_pixel_refusal is not None:
            # The proposal stamps (if any) were validated above; what remains
            # is a pixel-only address on an attached surface, which no
            # authorized-recipient delivery can carry.
            return {
                **deferred_pixel_refusal,
                "action": action,
                "trace": str(self.trace_path),
            }
        acted_node = None
        if target_id:
            acted_node = (self.scene or {}).get("nodes", {}).get(target_id)
        self.executor.script["actions"] = [validated]
        self.logger.last_entry = {}
        action_id = f"action:{uuid.uuid4().hex[:12]}"
        transition_waker, transition_source = self._select_transition_waker()
        if not self._arm_transition_waker(transition_waker):
            transition_waker = None
            transition_source = ""
        revision_before = self.event_journal.begin_action(action_id)
        event_wait: Optional[Dict[str, Any]] = None
        result: Dict[str, Any] = {}
        # VTCU_ACT_PROFILE — additive per-action timing. The complete timing
        # object is returned in the action receipt; deterministic scenarios
        # persist that receipt in scenario.json. It is intentionally not
        # claimed as part of the observation's already-written state.json.
        act_profile_on = os.environ.get("VTCU_ACT_PROFILE", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        _t_dispatch_0 = time.monotonic() if act_profile_on else 0.0
        _proc_timing_token = begin_process_timing()
        _proc_timing_finished = False
        try:
            # Set immediately before dispatch: export_completed uses this
            # wall-clock boundary to reject files left over from an earlier
            # operation without missing exports that finish before wait_for.
            self._last_action_started_at = time.time()
            if getattr(self._platform.capabilities, "platform", "") == "win32":
                # Semantic UIA remains available under degraded coordinate
                # authority, but its outcome still names fresh provider state.
                self._update_topology_guard(force=True)
            self._coordinate_action_expectation = self._coordinate_expectation(
                validated,
                target_id=str(target_id) if target_id is not None else None,
            )
            try:
                # One-shot popup-selection handoff: only the single journaled
                # dispatch below can see and consume the native authority.
                self.executor._popup_selection_dispatch = popup_selection
                ok = self.executor._run_one(validated, self.action_count)
            finally:
                self.executor._popup_selection_dispatch = None
                self._coordinate_action_expectation = None
            _t_dispatch_1 = time.monotonic() if act_profile_on else 0.0
            self.action_count += 1
            if ok:
                # Native accessibility events are an optimization, not proof
                # that an input left the retained scene unchanged. This flag is
                # cleared only by a full observation or an event-backed patch.
                self._mutation_scene_dirty = True
                # What a wait with no events to wait on judges a change from.
                self._scene_before_last_action = before_scene

            if acted_node:
                self._record_selector_outcome(acted_node, str(target_id), ok)

            outcome_probe = (
                self._selection_outcome_probe(validated, acted_node)
                if ok
                else None
            )
            event_wait = self._settle_delay(
                settle,
                revision_before=revision_before,
                transition_waker=transition_waker,
                transition_source=transition_source,
                outcome_probe=outcome_probe,
                edit_hint=(_verified_edit_hint(action_id, self.logger.last_entry, self.executor._verified_edit_window_target)
                           if ok and terminal_edit else None),
            )
            _t_settle_1 = time.monotonic() if act_profile_on else 0.0
            recorded_action = dict(validated)
            if query is not None:
                # Execution uses the resolved exact node id, but the scoped
                # semantic query is the portable replay address. Keep both in
                # results/transitions so a verified route never degrades to an
                # unscoped OCR label after node ids churn.
                recorded_action["query"] = copy.deepcopy(query)
            result = {
                "action": recorded_action,
                "status": "ok" if ok else "error",
                "outcome": (
                    (self.logger.last_entry or {}).get("outcome")
                    or ("applied" if ok else "not_applied")
                ),
                "trace_entry": self.logger.last_entry,
                "trace": str(self.trace_path),
                "action_id": action_id,
                "revision_before": revision_before,
            }
            trace_entry = self.logger.last_entry or {}
            input_receipt = (
                (trace_entry.get("detail") or {}).get("input")
                or trace_entry.get("input")
            )
            if isinstance(input_receipt, dict):
                result["input"] = input_receipt
                coordinate_receipt = input_receipt.get("coordinate_receipt")
                if isinstance(coordinate_receipt, dict):
                    result["coordinate_receipt"] = coordinate_receipt
                detail_text = str(input_receipt.get("detail") or "")
                for refusal_code in (
                    "stale_topology",
                    "stale_window_output",
                    "coordinate_authority_unresolved",
                ):
                    if detail_text.startswith(f"{refusal_code}:"):
                        result["error_code"] = refusal_code
                        break
            if act_profile_on:
                result["timing"] = {
                    "dispatch_ms": round(
                        (_t_dispatch_1 - _t_dispatch_0) * 1000.0, 1
                    ),
                    "settle_ms": round(
                        (_t_settle_1 - _t_dispatch_1) * 1000.0, 1
                    ),
                    "obs_result_wait_ms": 0.0,
                    "effects_ms": 0.0,
                    "observe_requested": bool(observe),
                }
            if getattr(self._platform.capabilities, "platform", "") == "win32":
                result["topology"] = self._topology_guard.status()
            action_proc_timing = finish_process_timing(_proc_timing_token)
            _proc_timing_finished = True
            if _proc_timing_token is not None:
                result.setdefault("timing", {})["proc"] = action_proc_timing
            # Selector-tier provenance: the same
            # classification the journal entry carries, enriched with the
            # resolved scene node's visual source when one was involved.
            result["resolution_tier"] = classify_action_tier(
                recorded_action,
                (self.logger.last_entry or {}).get("detail") or {},
                node=acted_node,
            )
            if coords_only:
                raw_coords = validated["coords"]
                if isinstance(raw_coords, dict):
                    normalized_coords = [
                        int(raw_coords["x"]), int(raw_coords["y"])
                    ]
                else:
                    normalized_coords = [
                        int(raw_coords[0]), int(raw_coords[1])
                    ]
                result["method"] = "coords_click"
                result["coords"] = normalized_coords
            if popup_capture_click:
                # Truthful top-level popup dispatch evidence: what the
                # native authority did against the exact popup drawable.
                _popup_detail = (self.logger.last_entry or {}).get("detail") or {}
                _popup_receipt = _popup_detail.get("popup_dispatch")
                if isinstance(_popup_receipt, dict):
                    result["popup_dispatch"] = _popup_receipt
                    result.setdefault("method", _popup_detail.get("method") or "popup_capture")
                    result["coords"] = _popup_detail.get("coords")
            # Surface the actionable error message at the top level so direct
            # in-process callers (and the response envelope) don't have to dig
            # into trace_entry.error to see why an action failed.
            if not ok:
                _trace_err = (self.logger.last_entry or {}).get("error")
                if _trace_err:
                    result["error"] = _trace_err
                # If the native event watcher died during dispatch, surface
                # that state so the caller gets a concrete diagnostic instead
                # of the bare status-'error' fallback.
                _watcher = self._event_watcher
                if _watcher is not None and not getattr(_watcher, "active", False):
                    _w_err = getattr(_watcher, "error", None) or self._last_watcher_error
                    _w_detail = f": {_w_err}" if _w_err else ""
                    result["error"] = (
                        (result.get("error") or "")
                        + f" [native event watcher is dead{_w_detail}; "
                        "target may be defunct — re-observe or re-attach]"
                    ).strip()
            # A route that cannot exist on this attachment is a refusal, not
            # a retryable error: replaying the same call can never work, so
            # the result must carry that certainty and the route that does.
            # `not_applied` with `retry_allowed: true` is what agents retried
            # for three consecutive rounds.
            _route_refusal = trace_entry.get("refusal")
            if isinstance(_route_refusal, dict) and _route_refusal.get("route"):
                result["status"] = "refused"
                result["outcome"] = "not_applied"
                result["retry_allowed"] = False
                result["error"] = _route_refusal.get("code")
                result["refusal"] = {
                    "code": _route_refusal.get("code"),
                    "path": "request.action.type",
                    "message": _route_refusal.get("message"),
                    "route": _route_refusal.get("route"),
                }
                _code = _route_refusal.get("code")
                if _code in (BUTTON_NOT_PRESSABLE, MENU_ITEM_KEYBOARD_ONLY):
                    _path = validated.get("path")
                    _key_next = _keyboard_route_next(
                        (acted_node or {}).get("name") or validated.get("name")
                        or (_path[-1] if isinstance(_path, list) and _path else None),
                        self._application_shortcuts(),
                        self._shortcut_owner_name(),
                        what="menu item" if _code == MENU_ITEM_KEYBOARD_ONLY else "button",
                        keys=_route_refusal.get("keys") or (),
                    )
                    if _key_next is not None:
                        result["next"] = _key_next
                elif _code == ROW_NOT_SELECTED:
                    _click_next = _select_by_click_next(action, acted_node)
                    if _click_next is not None:
                        result["next"] = _click_next
                elif (acted_node or {}).get("role") == "tab item" and _code == "route_unavailable":
                    _tab_next = _tab_route_next(
                        acted_node,
                        self.scene,
                        self._application_shortcuts(),
                        self._shortcut_owner_name(),
                    )
                    if _tab_next is not None:
                        result["next"] = _tab_next
            elif isinstance(_route_refusal, dict) and result.get("outcome") == "not_applied":
                # A covered-helper refusal that outlasts its operation (the
                # worker's helper channel was never established, or broke):
                # the same call - and every covered helper that worker would
                # run, for any grant or session sharing it - meets it again
                # until the worker is replaced. Published only over a
                # requested mutation that never ran (``not_applied``), so it
                # never wears a pre-dispatch label over a primary that did.
                _lasting = self._lasting_refusal_guidance(_route_refusal.get("receipt"))
                if _lasting is not None:
                    result["status"] = "refused"
                    result["retry_allowed"] = False
                    result["error"] = _route_refusal.get("code")
                    result["refusal"] = {
                        "code": _route_refusal.get("code"),
                        "path": "request.action.type",
                        "message": _route_refusal.get("message"),
                        "receipt": copy.deepcopy(_route_refusal.get("receipt")),
                    }
                    result["next"] = {"command": None, "reason": _lasting}
                elif (
                    readmit_as is not None
                    and scene_admitted_against is not None
                    and scene_sent_against is not scene_admitted_against
                    and _route_refusal.get("code") == AUTHORITY_ARGUMENT_MISMATCH
                ):
                    # Refused for presenting its control as the scene read
                    # before dispatch shows it, not as admission bound it:
                    # admitted again, the same action presents what its grant
                    # admits.
                    result["next"] = _admitted_again_next(readmit_as)

            # Promote per-row detail from select_row/select_cell so a caller can
            # read what was selected without parsing the trace file.
            if ok and validated.get("type") in ("select_row", "select_cell"):
                _detail = (self.logger.last_entry or {}).get("detail") or {}
                for _key in (
                    "row_index",
                    "row_text",
                    "row_bbox",
                    "column_index",
                    "column_header",
                    "cell_text",
                    "method",
                    "matched_values",
                    "match_count",
                    "selected",
                    "row_identity_verified",
                    "cell_identity_verified",
                    "verified",
                    "verification",
                ):
                    if _key in _detail:
                        result[_key] = _detail[_key]
            if acted_node and isinstance(acted_node.get("proposal"), dict):
                # The result names the proposal's
                # frame, provider, confidence, and generation; the click's
                # coordinate transform + generation ride the existing
                # InputResult.coordinate_receipt channel, so there is no
                # receipt fork.
                result["proposal"] = _proposal_public(acted_node["proposal"])
            if acted_node and (acted_node.get("state") or {}).get("occluded"):
                occluder = acted_node.get("occluded_by") or {}
                result["warning"] = (
                    f"target is occluded by window "
                    f"'{occluder.get('title') or 'unknown'}'; it may not be "
                    "clickable until that window closes"
                )
            if scrolled:
                result["scrolled"] = scrolled
            if resolution is not None:
                match = (resolution.get("matches") or [{}])[0]
                result["resolution"] = {
                    "query": resolution.get("query"),
                    "matched": resolution.get("node_id"),
                    "path": match.get("path"),
                    "alternatives": resolution.get("alternatives", 0),
                }
            if (
                ok
                and getattr(self, "_attach_txn", None) is not None
                and self._is_target_selection(validated)
            ):
                # The selection switched the execution surface; bind the
                # concrete window it resolved, provisionally - the enclosing
                # transaction commits only if this act (with its
                # observation) succeeds.
                self._bind_selected_surface()
            close_request = _is_close_action(validated)
            if close_request and not ok:
                _mark_close_not_replayable(result, validated)
                if result.get("outcome") == "unknown":
                    # Guard post-action observation's surface synchronization,
                    # too. A separate observation is not a new closure grant.
                    note_uncertain_close(f"act: {validated.get('type')}")
            closed_bound = None
            if observe:
                observe_args: Dict[str, Any] = {
                    "label": f"act_{validated.get('type', 'unknown')}",
                    "verbosity": verbosity,
                }
                # Wheel scrolling can change which virtualized controls are
                # realized without emitting an AT-SPI structural event. A
                # revision-only read would then report "unchanged" while
                # retaining the pre-scroll scene. Always take a fresh scene
                # after a raw scroll so newly visible output is observable.
                if (
                    self.event_journal.health()["active"]
                    and validated.get("type") != "scroll"
                ):
                    observe_args["since_revision"] = revision_before
                    observe_args["resync"] = True
                _t_obs_0 = time.monotonic() if act_profile_on else 0.0
                # Keep observation serialized with the mutation. A timed
                # executor still waits on shutdown and discards completed
                # evidence, forcing an unnecessary verification read.
                # After a dispatch an exact-binding refusal is an observation
                # failure beside the applied action, never a rewrite of it.
                result["observation"] = self._observe_after_dispatch(**observe_args)
                closed_bound = self._bound_window_gone(result["observation"])
                _t_obs_1 = time.monotonic() if act_profile_on else 0.0
                _t_effects_0 = _t_obs_1
                if before_scene is not None and self.scene is not None:
                    result["effects"] = summarize_effects(
                        before_scene, self.scene
                    )
                    if closed_bound is not None:
                        result["effects"] = with_window_closed(
                            result["effects"], before_scene, closed_bound)
                _t_effects_1 = time.monotonic() if act_profile_on else 0.0
                if act_profile_on:
                    result["timing"]["obs_result_wait_ms"] = round(
                        (_t_obs_1 - _t_obs_0) * 1000.0, 1
                    )
                    result["timing"]["effects_ms"] = round(
                        (_t_effects_1 - _t_effects_0) * 1000.0, 1
                    )
            if ok and observe and "next" not in result:
                # An option that publishes only a select action is chosen
                # with its list left showing: 26 of 30 recorded runs then
                # pressed a key to close it, and where it stayed open later
                # searches answered inconclusive and clicks target_blocked.
                _left_open = list_left_open(
                    before_scene, self.scene,
                    str(target_id) if target_id else None, validated.get("type"))
                if _left_open is not None:
                    result["next"] = _close_the_list_next(_left_open)
            if expect is not None:
                effects = result.get("effects")
                if effects is not None:
                    effects = summarize_effects(
                        before_scene,
                        self.scene,
                        cap=_expectation_effect_cap(before_scene, self.scene),
                    )
                    if closed_bound is not None:
                        effects = with_window_closed(effects, before_scene, closed_bound)
                result["expectations"] = check_expectations(
                    effects,
                    self._expand_expect_target(expect, target_id),
                    before_scene=before_scene,
                    after_scene=self.scene,
                    external_dialogs_opened=(
                        self._external_dialogs_opened_since(external_dialogs_before)
                        if external_dialogs_before is not None
                        else None
                    ),
                )
                if not close_request:
                    self._promote_proven_unknown_outcome(
                        result,
                        expect=expect,
                        before_scene=before_scene,
                        after_scene=self.scene,
                        target_id=target_id,
                    )
            # Inventory or postconditions cannot attribute removal to a close.
            if not close_request:
                self._reconcile_lost_ack_against_toplevels(
                    result,
                    toplevels_before=toplevels_before,
                    revision_before=revision_before,
                    expect=expect,
                )
        finally:
            if not _proc_timing_finished:
                finish_process_timing(_proc_timing_token)
            revision_after = self.event_journal.end_action(action_id)
        causal = self.event_journal.read(revision_before, limit=100)
        result["revision_after"] = revision_after
        causal_events = [
            event
            for event in causal.get("events") or []
            if event.get("action_id") == action_id
        ]
        projected_events, events_truncated = _project_response_events(
            causal_events,
            response_verbosity,
        )
        result["causal_events"] = projected_events
        result["causal_event_count"] = len(causal_events)
        result["causal_events_truncated"] = events_truncated
        result["event_wait"] = _project_event_wait(
            event_wait,
            response_verbosity,
        )
        result["input_state"] = self._refresh_input_state()
        # Flag the action's coordinate receipt stale when the topology
        # bumped during the act. Semantic actions are unaffected; the helper
        # is a no-op for actions that carry no ``coords`` field.
        self._check_mid_act_topology_change(result)
        return result


    def _promote_proven_unknown_outcome(
        self,
        result: Dict[str, Any],
        *,
        expect: Dict[str, Any],
        before_scene: Optional[Dict[str, Any]],
        after_scene: Optional[Dict[str, Any]],
        target_id: Optional[str],
    ) -> bool:
        """Accept an uncertain one-shot dispatch only when observation proves it.

        Worker death after dispatch makes replay unsafe. If a fresh
        observation shows an explicit postcondition changed from false to
        true, the action is reconciled as applied; otherwise its unknown/error
        status is preserved.
        """
        if (
            result.get("outcome") != "unknown"
            or before_scene is None
            or after_scene is None
            or (result.get("expectations") or {}).get(
                "expectations_met"
            ) is not True
        ):
            return False
        expanded_expect = self._expand_expect_target(expect, target_id)
        before_effects = summarize_effects(
            before_scene,
            before_scene,
            cap=_expectation_effect_cap(before_scene, before_scene),
        )
        before_verdict = check_expectations(
            before_effects,
            expanded_expect,
            before_scene=before_scene,
            after_scene=before_scene,
        )
        if before_verdict.get("expectations_met") is True:
            result["reconciliation"] = {
                "observed": True,
                "proved": False,
                "reason": "explicit postcondition was already true before dispatch",
            }
            return False

        dispatch_error = result.pop("error", None)
        result["status"] = "ok"
        result["dispatch_outcome"] = "unknown"
        result["outcome"] = "reconciled_applied"
        if dispatch_error:
            result["dispatch_error"] = dispatch_error
        result["reconciliation"] = {
            "observed": True,
            "proved": True,
            "proof": "explicit postcondition changed from unmet to met",
            "expectations_met": True,
            "before_expectations_met": before_verdict.get(
                "expectations_met"
            ),
        }
        return True

    def _attached_toplevel_inventory(self) -> Optional[List[Dict[str, Any]]]:
        """Every AT-SPI toplevel the attached process registers right now.

        ``None`` when the backend has no registry read (X11-only, Windows),
        or when the read listed the attached process without reading its
        toplevels, so a later reconciliation cannot mistake "not read" for
        "nothing there". One toplevel is identified by (pid, root, path),
        never by title: a chooser and its shell share a title.
        """
        backend = self._platform.backend
        pid = getattr(backend, "_atspi_pid", None) or getattr(backend, "_pid", None)
        lister = getattr(backend, "_available_atspi_apps", None)
        if pid is None or not callable(lister):
            return None
        try:
            apps = lister()
        except Exception:
            # The read did not happen. Saying so is the whole point of the
            # Optional return: an empty list here would read as "the process
            # registers no toplevel", which is a claim this call cannot make.
            return None
        attached = [app for app in apps if app.get("pid") == pid]
        if AccessibilityInventoryError.for_unread(attached) is not None:
            # Listed, not read: the rows it would give are not this
            # process's toplevels, and a toplevel "absent before, listed
            # after" would be proved by a read that never looked.
            return None
        rows: List[Dict[str, Any]] = []
        for app in attached:
            for tl in app.get("top_levels") or []:
                rows.append({
                    "pid": pid,
                    "atspi_root": tl.get("atspi_root"),
                    "atspi_path": list(tl.get("atspi_path") or []),
                    "title": str(tl.get("title") or ""),
                    "role": str(tl.get("role") or ""),
                    "modal": bool(tl.get("modal", False)),
                })
        return rows

    def _reconcile_lost_ack_against_toplevels(
        self,
        result: Dict[str, Any],
        *,
        toplevels_before: Optional[List[Dict[str, Any]]],
        revision_before: int,
        expect: Optional[Dict[str, Any]],
    ) -> bool:
        """Resolve a lost dispatch acknowledgement from the toplevel inventory.

        A menu item whose handler runs a modal dialog in a nested event loop
        never answers its DoAction until the dialog closes, so the reply
        times out and the dispatch reads ``unknown`` while the dialog is
        listed one call later (FeatherPad Save As).

        The evidence is the inventory diff: a toplevel of the *attached*
        process, absent immediately before this dispatch and listed
        immediately after it, is the postcondition the click was for. The
        journal's ``window:create`` corroborates it and is reported, but it
        is not required - measured model-free on FeatherPad's unsaved-changes
        alert, which registers as a toplevel and emits no create event, so
        requiring both left a listed dialog unreconciled and latched the
        terminal stop before ``recover`` could reach it.

        A read that did not happen is still not evidence: ``None`` from the
        inventory declines, and an unchanged inventory declines.
        """
        if result.get("outcome") != "unknown" or toplevels_before is None:
            return False
        toplevels_after = self._attached_toplevel_inventory()
        if toplevels_after is None:
            # The dispatch that lost its acknowledgement is the same one that
            # wedged the AT-SPI worker, so the first read after it can fail
            # for the very reason reconciliation exists. The worker restarts
            # on the next stream check, and the evidence is still standing:
            # re-establish it and read once more. A second failure is an
            # honest unknown - measured model-free on a GTK3 chooser
            # enumerating 153 files.
            try:
                self._ensure_event_stream()
            except Exception:
                return False
            toplevels_after = self._attached_toplevel_inventory()
            if toplevels_after is None:
                return False
        seen = {
            (row["atspi_root"], tuple(row["atspi_path"])) for row in toplevels_before
        }
        opened = [
            row for row in toplevels_after
            if (row["atspi_root"], tuple(row["atspi_path"])) not in seen
        ]
        if not opened:
            return False
        journal = self.event_journal.read(revision_before, limit=2048)
        created = [
            event for event in journal.get("events") or []
            if str(event.get("type") or "").startswith("window:create")
        ]
        dispatch_error = result.pop("error", None)
        result["status"] = "ok"
        result["dispatch_outcome"] = "unknown"
        result["outcome"] = "reconciled_applied"
        if dispatch_error:
            result["dispatch_error"] = dispatch_error
        result["reconciliation"] = {
            "observed": True,
            "proved": True,
            "verified_by": "toplevel_inventory",
            "proof": (
                "a toplevel of the attached process absent before dispatch is "
                "listed after it"
                + (" and the journal carried window:create" if created else
                   "; the journal carried no window:create, which this "
                   "toolkit does not emit for an in-process alert")
            ),
            "windows_opened": opened,
            "window_create_events": len(created),
        }
        expectations = result.get("expectations")
        if isinstance(expectations, dict) and expect and "window_opened" in expect:
            wanted = expect.get("window_opened")
            met = any(
                wanted is True or _expect_match(wanted, row.get("title"))
                for row in opened
            )
            rows = expectations.get("results") or []
            for row in rows:
                if str(row.get("expectation", "")).startswith("window_opened:"):
                    row["met"] = met
                    row["actual"] = [entry.get("title") for entry in opened]
                    row["scope"] = "toplevel_inventory"
                    row.pop("reason", None)
            evaluable = [row["met"] for row in rows if row.get("met") is not None]
            expectations["expectations_met"] = (
                all(evaluable) if evaluable else None
            )
        return True


    def _query_for_target_node(
        self, target_id: str, node: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Build a re-resolvable address for a target that will move."""
        name = node.get("name") or node.get("text") or node.get("automation_id")
        if not name:
            return {"target": target_id}
        query: Dict[str, Any] = {"name": str(name)}
        if node.get("role"):
            query["role"] = str(node["role"])
        parent_id = node.get("parent_id")
        if parent_id:
            query["within"] = str(parent_id)
        return query


    @staticmethod
    def _expand_expect_target(
        expect: Optional[Dict[str, Any]], target_id: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        """Rewrite ``$target.`` state keys to the resolved node id.

        Persisted recipes (rollback steps) cannot know the replay-time node
        id, so they carry ``$target.<flag>`` placeholders. Keys are expanded
        only when a target resolved; anything left over reports unmet rather
        than passing silently.
        """
        if not expect or not target_id:
            return expect
        state = expect.get("state")
        if not isinstance(state, dict) or not any(
            str(key).startswith("$target.") for key in state
        ):
            return expect
        expanded = {
            (
                f"{target_id}.{str(key)[len('$target.'):]}"
                if str(key).startswith("$target.")
                else key
            ): value
            for key, value in state.items()
        }
        return {**expect, "state": expanded}

    def _input_grab_is_foreign(self) -> bool:
        """Report whether a focused external modal owns the pointer.

        Only an unambiguous modal counts: an ambiguous read is not grounds to
        change how the agent's work is dispatched.
        """
        if hasattr(self, "invalidate_external_modals_cache"):
            self.invalidate_external_modals_cache()
        modal = getattr(self, "_active_external_modal", lambda: None)()
        return (
            isinstance(modal, dict)
            and modal.get("status") != "ambiguous"
            and bool(modal.get("attach"))
        )


    @in_dispatch_scope
    @publishes_dispatch_verdict
    def type(
        self,
        query: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        text: str = "",
        *,
        handle: Optional[Dict[str, Any]] = None,
        submit: Optional[Dict[str, Any]] = None,
        real_focus: Optional[bool] = None,
        replace: Any = True,
        verify: Any = "auto",
        expect: Optional[Dict[str, Any]] = None,
        settle: Optional[float] = None,
        observe: bool = True,
        verbosity: Optional[str] = None,
        timeout: float = 3.0,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Type text into an input and optionally submit it, as one ritual.

        Resolve the exact input and enter text through verified ``enter_text``.
        A whole-value replacement (``replace`` true or the match form) that
        needs no keyboard focus - ``real_focus`` not set to true and no key
        submission - takes the direct semantic route, chosen before any
        effect: one EditableText write on the freshly resolved control and
        exact readback from that same control, with no window activation,
        reveal, realization scroll or focus before it. A control without
        EditableText refuses before anything is sent. Every other request
        keeps the focus path: native focus is checked first; coordinate focus
        fallback requires authoritative screen geometry; append, keyboard
        fallback, and key submission require fresh verified target focus.
        Button submission remains focus-independent. ``expect`` checks the
        submission transition.

        ``replace`` is ``True`` (overwrite the value), ``False`` (append), or
        ``{"match": "<exact existing text>"}`` to replace one unique
        occurrence and preserve every other byte by construction. The splice
        reads the live value, refuses an absent or ambiguous match before
        writing, and reports a ``replaced`` receipt. It requires the
        semantic EditableText path: raw keyboard injection cannot splice
        verifiably, so a spliced write refuses rather than falling back.

        ``submit`` is ``{"button": <query-or-target>}`` or ``{"key": "Return"}``;
        omit it to only enter text. The substeps run through
        :meth:`_act_once` so they do not each spam the history; one summary
        entry is recorded. Returns a composed result with ``status``,
        ``real_focus``, ``enter``, ``submit`` and ``expectations`` blocks;
        ``status`` is ``error`` if any substep failed.
        """
        if (refused := pending_close_refusal(self, "type")) is not None:
            return refused
        # The submit shape is validated before any dispatch. Validating it at
        # its use site (after the text write applied) let a malformed submit
        # raise ScriptError over an already-mutated desktop, so the journal
        # could not tell a never-dispatched validation error from a real
        # post-dispatch unknown.
        _validate_submit_shape(submit, "Session 'type'")
        # 1. Resolve the input target.
        if isinstance(target, dict):
            raise ScriptError(
                "Session 'type' target must be a node-id string "
                "(e.g. 'tree:agent-workspace-input'); use the 'query' field "
                "for dict-based targeting like {\"name\": ..., \"role\": ...}"
            )
        handle_revalidation: Optional[Dict[str, Any]] = None
        if handle is not None:
            if query is not None or target is not None:
                raise ScriptError(
                    "Session 'type' handle is mutually exclusive with query and target"
                )
            if not isinstance(handle, dict):
                raise ScriptError("Session 'type' handle must be an object")
            try:
                handle_revalidation = self._revalidate_semantic_handle(handle)
            except SemanticHandleRefusal as exc:
                return self._semantic_handle_refusal(exc, next_step=_open_list_handle_next(
                    exc.to_dict(), None, self.scene, self._previous_targets))
            query = copy.deepcopy(handle["query"])
            target = str(handle_revalidation["node_id"])

        def attach_handle_receipt(result: Dict[str, Any]) -> Dict[str, Any]:
            if handle_revalidation is not None:
                result["handle_revalidation"] = self._pre_dispatch_handle_receipt(
                    handle_revalidation
                )
            return result

        if query is not None:
            try:
                query = validate_semantic_query(query)
            except NavigationContractError as exc:
                self._record_event({"command": "type", "status": "error"})
                return attach_handle_receipt(
                    {
                        "status": "error",
                        "outcome": "not_applied",
                        "error": str(exc),
                        "trace": str(self.trace_path),
                    }
                )
        sensors = getattr(self, "_environmental_sensors", None)
        if sensors is not None:
            gate = sensors.check_execution_gate()
            if not gate.get("allow", False):
                self._record_event({"command": "type", "status": "resource_policy_blocked"})
                return attach_handle_receipt(
                    {
                        "status": "resource_policy_blocked",
                        "error": f"Resource policy blocked: {gate.get('reason')}",
                        "resource_gate": gate,
                        "trace": str(self.trace_path),
                    }
                )
        # Every scene address a type may use - the input by query or node id
        # (a handle's own revalidation already ran above), or a submit button
        # by query or node id - is refused before the text write.
        ownership_path: Optional[str] = None
        if target:
            ownership_path = "request.handle" if handle is not None else "request.target"
        elif query is not None:
            ownership_path = "request.query"
        elif isinstance(submit, dict) and submit.get("button") is not None:
            ownership_path = "request.submit.button"
        if ownership_path is not None:
            refused = self._mutation_ownership_refusal(ownership_path)
            if refused is not None:
                self._record_event({"command": "type", "status": "refused"})
                return attach_handle_receipt(refused)
        # The route is chosen HERE, before any effect, from what the request
        # needs: a whole-value replacement without key submission or an
        # explicit focus request needs no keyboard focus, so it takes the
        # direct semantic route (one object-addressed write and its
        # same-object readback). Nothing that route skips - realization
        # scroll, activation, reveal, focus - can then leave it behind an
        # uncertain preparation effect.
        direct_text = (
            real_focus is not True
            and (replace is True or isinstance(replace, dict))
            and not (isinstance(submit, dict) and submit.get("key") is not None)
            and getattr(self.backend, "direct_text_replacement", False) is True
            and not callable(getattr(self.backend, "enter_text", None))
        )
        node_id = target
        resolution = None
        if query is not None and not node_id:
            if self.scene is None:
                raise ScriptError(
                    "Session 'type' query requires an observation first "
                    "(call observe() before typing into a query-resolved input)"
                )
            self._update_topology_guard()
            self._refresh_scene_if_stale()
            resolution = resolve_query(self.scene, query, self._previous_targets)
            if resolution.get("status") != "resolved":
                self._record_event({"command": "type", "status": "error"})
                # act names why a query failed (line 1523); type carried only
                # the resolution block, so the MCP boundary printed "command
                # failed with status 'error'" and the reason - absent after
                # an Escape closed the search bar, or ambiguous - never reached
                # the agent.
                refusal: Dict[str, Any] = {
                    "status": "error",
                    "outcome": "not_applied",
                    "error": resolution.get("error") or resolution.get("status"),
                    "resolution": resolution,
                    "trace": str(self.trace_path),
                }
                # The resolver ranks ties for lookup, not for writing. Name the
                # subset this command can actually use, so the caller is never
                # steered into a node the write path refuses.
                writable = _writable_disambiguation(self.scene, resolution)
                if writable:
                    refusal["editable_candidates"] = writable
                return attach_handle_receipt(refusal)
            # A control shown nowhere takes no text, and no scroll can reveal
            # it: judged here, before the realization scroll below.
            hidden = _shown_nowhere_refusal(self.scene, str(resolution["node_id"]), text=True)
            if hidden is not None:
                self._record_event({"command": "type", "status": "error"})
                return attach_handle_receipt(
                    {**hidden, "resolution": resolution, "trace": str(self.trace_path)}
                )
            if not direct_text:
                # Realization may dispatch a scroll, even if its acknowledgement
                # is lost. Only the initial lookup refusal proves non-dispatch, so
                # this branch names the reason but never claims not_applied. The
                # direct route writes an offscreen control where it is.
                resolution, _ = self._scroll_into_view(query, resolution)
                if resolution.get("status") != "resolved":
                    self._record_event({"command": "type", "status": "error"})
                    return attach_handle_receipt(
                        {
                            "status": "error",
                            "error": resolution.get("error") or resolution.get("status"),
                            "resolution": resolution,
                            "trace": str(self.trace_path),
                        }
                    )
            node_id = resolution["node_id"]
        if not node_id:
            raise ScriptError("Session 'type' requires a query or a target")
        # Fresh-use pass 3: the composer's placeholder text node resolved,
        # the write dispatched, and the outcome was unknown. A target that
        # cannot take text is refused before any dispatch.
        target_node = ((self.scene or {}).get("nodes") or {}).get(node_id) if isinstance(self.scene, dict) else None
        # A control shown nowhere takes no text; a query's match was judged
        # before its realization scroll above.
        if resolution is None:
            hidden = _shown_nowhere_refusal(self.scene, str(node_id), text=True)
            if hidden is not None:
                self._record_event({"command": "type", "status": "error"})
                return attach_handle_receipt({**hidden, "trace": str(self.trace_path)})
        if isinstance(target_node, dict) and "enter_text" not in node_capabilities(target_node):
            self._record_event({"command": "type", "status": "error"})
            return attach_handle_receipt(
                {
                    "status": "error",
                    "outcome": "not_applied",
                    "reason": "target_not_editable",
                    "target": node_id,
                    "observed": {"name": target_node.get("name"), "role": target_node.get("role")},
                    "editable_candidates": _editable_candidates(self.scene),
                    "trace": str(self.trace_path),
                }
            )

        enter_action = {
            "type": "enter_text",
            "text_value": text,
            "replace": replace,
            "verify": verify,
            # A foreign modal holds the input grab, so the focus path's
            # xdotool coordinate fallback would click the modal rather than
            # the target and answer mutation_outcome "unknown" — uncertainty
            # where certainty was available before input (a fresh observe
            # had already named the modal). The semantic
            # EditableText write needs no keyboard focus, so keep it and drop
            # only the blind click.
            "semantic_focus_only": real_focus is False or self._input_grab_is_foreign(),
            "timeout": timeout,
            "approval_token": approval_token,
        }
        if direct_text:
            enter_action["text_route"] = DIRECT_SEMANTIC_TEXT_ROUTE
        if query is not None:
            # Keep the portable semantic address through dispatch so a scene
            # refresh can resolve it again instead of relying on a stale id.
            enter_action["query"] = copy.deepcopy(query)
        else:
            enter_action["target"] = node_id
        classifier = getattr(self, "_risk_classifier", None)
        if classifier is None:
            from .safety import ActionRiskClassifier
            classifier = ActionRiskClassifier()
            self._risk_classifier = classifier
        # A preflight: the entry below classifies the same action again and
        # is the one that uses a token or an operator's approval up.
        risk_name, risk_kind, risk_role = self._risk_target(enter_action)
        preflight, approval_request = classify_with_operator_approval(
            classifier,
            getattr(self, "_approval_store", None),
            enter_action,
            target_name=risk_name,
            target_kind=risk_kind,
            target_role=risk_role,
            approval_token=approval_token,
            consume=False,
        )
        if not preflight.allowed:
            self._record_event(
                {"command": "type", "target": node_id, "status": "risk_policy_blocked"}
            )
            return attach_handle_receipt(
                risk_blocked({
                    "status": "risk_policy_blocked",
                    "target": node_id,
                    "error": f"Risk policy blocked: {preflight.reason}",
                    "verdict": preflight.to_dict(),
                    "trace": str(self.trace_path),
                }, approval_request)
            )
        # 2. Enter the text through the verified enter_text action.
        focus_method = None
        focus_verified = False
        enter = self._act_once(
            enter_action,
            settle=settle,
            observe=False,
            verbosity=verbosity,
            terminal_edit=direct_text and submit is None and observe and settle is None,
        )
        enter_detail = (
            (enter.get("trace_entry") or {}).get("detail")
            or enter.get("detail")
            or {}
        )
        focus_method = enter_detail.get("focus_method") or enter.get("focus_method")
        focus_verified = bool(
            enter_detail.get("focus_verified") or enter.get("focus_verified")
        )
        if (
            enter.get("status") != "ok"
            and enter.get("outcome") == "not_applied"
            and enter.get("status") not in {
                "risk_policy_blocked",
                "resource_policy_blocked",
            }
            and not callable(getattr(self.backend, "enter_text", None))
            # A splice's correctness rests on reading the live value and
            # writing back exactly one edited copy. Keystroke injection
            # cannot do that: ctrl+a/Delete then typing the fragment would
            # destroy the bytes the caller asked to preserve. And a shape
            # the executor refused (a string, a number) must not be retried
            # as keystrokes at all: only true/false have a keyboard meaning.
            and isinstance(replace, bool)
            # A second write channel is never opened over an
            # unresolved effect of this operation (a grab that applied and
            # never read back, an uncertain reveal): the operation is
            # restricted, and keystrokes are not what it still allows.
            and _operation_restriction() is None
            # The direct route is one write: whether it was refused, declined
            # or never resolved its control, no keystroke route follows it.
            and not direct_text
        ):
            # The backend couldn't find the control by selector. Raw keyboard
            # fallback must NEVER dispatch on unverified focus: keystroke
            # injection into whatever control currently has focus would
            # misdirect input (e.g. typing into a tab bar or new tab).
            focus_check = self._verify_target_focus(node_id, query)
            target_focused = bool(focus_check is True)
            if target_focused:
                # The fallback's own slice. Its effect is derived from what
                # was MEASURED inside it, never from an intention flag set
                # before the first primitive: the old `keyboard_dispatched
                # = True` above the first `press_key` made any failure in
                # this block - including one raised before a single key
                # left the process - publish an UNKNOWN effect over a
                # target no keyboard had touched.
                kb_scope = current_scope()
                kb_baseline = len(kb_scope) if kb_scope is not None else 0

                def _kb_primary():
                    if kb_scope is None:
                        return None
                    return kb_scope.evidence(since=kb_baseline).primary

                try:
                    # Marked AFTER each primitive returns, never before it is
                    # attempted: a call that came back normally certainly
                    # injected, and a call that raised leaves the backend's
                    # own injection-boundary mark (the shipped `_xdotool`
                    # marks there) as the better witness. An intention flag
                    # set above the first `press_key` claimed both.
                    if replace:
                        self.backend.press_key(key="ctrl+a")
                        mark("type_keyboard_fallback:ctrl+a")
                        self.backend.press_key(key="Delete")
                        mark("type_keyboard_fallback:Delete")
                    else:
                        # An append: the keystrokes below land at the caret,
                        # so it is sent to the end of the value first. The
                        # readback asks for the text at the end either way.
                        from .platform import authority as _authority

                        with auxiliary_scope():
                            self.backend.press_key(key=_authority.APPEND_CARET_KEY)
                    kb_method = self.backend.type_text(text=text)
                    mark("type_keyboard_fallback:type_text")
                    # Raw keyboard injection only proves that bytes were sent. A
                    # fresh scene read must prove they landed in the intended
                    # control before this ritual may report success.
                    self.observe(label="type_keyboard_fallback_verify", verbosity=verbosity)
                    verify_node_id = node_id
                    verify_node = ((self.scene or {}).get("nodes") or {}).get(
                        verify_node_id
                    )
                    if not verify_node and isinstance(query, dict):
                        fresh_resolution = resolve_query(
                            self.scene, query, self._previous_targets
                        )
                        if fresh_resolution.get("status") == "resolved":
                            verify_node_id = fresh_resolution["node_id"]
                            verify_node = ((self.scene or {}).get("nodes") or {}).get(
                                verify_node_id
                            )
                    readback = ""
                    if isinstance(verify_node, dict):
                        for field in ("text", "text_value", "value", "name"):
                            candidate = verify_node.get(field)
                            if candidate is not None and str(candidate) != "":
                                readback = str(candidate)
                                break
                    verified = (
                        readback == text if replace else readback.endswith(text)
                    )
                    # THE final effect of the requested mutation. The selector
                    # leg above recorded `not_applied` for its own refusal,
                    # and leaving that as the last word described a document
                    # the keyboard had just rewritten. `applied` dominates
                    # `not_applied` and `unknown` dominates both, so the
                    # merge lands on what actually happened.
                    record_effect("applied" if verified else "unknown")
                    detail = {
                        "verified": verified,
                        "verification": "fresh_scene_readback",
                        "method": kb_method,
                        "readback": readback,
                    }
                    enter = {
                        "status": "ok" if verified else "unknown",
                        "outcome": "applied" if verified else "unknown",
                        "action": {"type": "enter_text", "target": verify_node_id},
                        "keyboard_fallback": True,
                        "method": kb_method,
                        "trace_entry": {"detail": detail},
                    }
                    if not verified:
                        enter["error"] = (
                            "keyboard fallback dispatched but fresh target readback "
                            "did not prove the requested text; do not replay without "
                            "another observation"
                        )
                except BaseException as exc:
                    # `BaseException`, because a cancellation arriving after
                    # a real keyboard write must not unwind past the point
                    # where that write is recorded: the stale `not_applied`
                    # of the selector refusal would otherwise stay the final
                    # word over a rewritten document.
                    kb_primary = _kb_primary()
                    if kb_primary is not False:
                        # A primitive DID run (or cannot be established),
                        # and verification did not complete: the target may
                        # have changed and must never be retried blindly -
                        # on the scope as well as in the receipt, because
                        # the retry derivation reads the scope.
                        record_effect("unknown")
                        enter = {
                            "status": "unknown",
                            "outcome": "unknown",
                            "action": {"type": "enter_text", "target": node_id},
                            "keyboard_fallback": True,
                            "error": (
                                "keyboard fallback dispatched but verification "
                                f"failed: {type(exc).__name__}: {exc}; do not replay "
                                "without another observation"
                            ),
                        }
                    else:
                        # MEASURED: the failure preceded the first keyboard
                        # primitive. An uninvoked mutation cannot have
                        # changed the target, so the selector leg's honest
                        # `not_applied` stands and no uncertainty is
                        # manufactured. The fallback's own failure is still
                        # reported.
                        enter = dict(enter)
                        enter["keyboard_fallback"] = False
                        enter["error"] = (
                            "keyboard fallback failed before any key was sent: "
                            f"{type(exc).__name__}: {exc}"
                        )
                    if not isinstance(exc, Exception):
                        raise
        if enter.get("status") != "ok":
            self._record_event(
                {"command": "type", "target": node_id, "status": "error"}
            )
            raw_error = enter.get("error") or "type enter_text failed"
            failure_result = {
                "status": enter.get("status", "error"),
                "target": node_id,
                "real_focus": focus_method,
                "enter": self._enter_projection(enter),
                "error": raw_error,
                "trace": str(self.trace_path),
            }
            # The enter_text act already promoted a route refusal (a focus
            # or coordinate route this attachment cannot have). Keep that
            # certainty on the type result: without it the surface read the
            # same refusal as a retryable focus error.
            _route_refusal = enter.get("refusal")
            if enter.get("status") == "refused" and isinstance(_route_refusal, dict):
                failure_result["outcome"] = "not_applied"
                failure_result["retry_allowed"] = False
                failure_result["refusal"] = {
                    **_route_refusal,
                    "path": "request.query",
                }
            error_str = str(raw_error).lower()
            is_focus_issue = "focus" in error_str or not focus_verified
            if is_focus_issue:
                if hasattr(self, "invalidate_external_modals_cache"):
                    self.invalidate_external_modals_cache()
                active_modal = getattr(self, "_active_external_modal", lambda: None)()
                if active_modal is not None and active_modal.get("status") == "unknown":
                    # The registry was not read: no modal is named or denied.
                    failure_result["active_modal"] = active_modal
                elif active_modal is not None:
                    failure_result["active_modal"] = active_modal
                    if active_modal.get("status") == "ambiguous":
                        failure_result["dialogs"] = list(active_modal.get("candidates") or [])
                    elif active_modal.get("attach"):
                        failure_result["dialogs"] = [active_modal]
                        failure_result["attach"] = active_modal["attach"]
                        failure_result["next"] = {
                            "command": "attach",
                            "arguments": active_modal["attach"],
                            "reason": (
                                f"Observed active external modal {active_modal.get('title')!r} (PID {active_modal.get('pid')}) "
                                "with unknown parent relationship while target lacked verified focus; attach to modal to interact with it."
                            ),
                        }
                    else:
                        failure_result["dialogs"] = [active_modal]
                    failure_result["external_focus_context"] = {
                        "active_modal": active_modal.get("title"),
                        "pid": active_modal.get("pid"),
                        "owner_relationship": active_modal.get("owner_relationship", "unknown"),
                    }
            if (enter.get("status") == "refused" and isinstance(enter.get("next"), dict)
                    and "next" not in failure_result):
                # A lasting refusal's guidance (what must change before this
                # call can work, e.g. a broken worker helper channel) travels
                # with the type result, not only with its enter_text act.
                failure_result["next"] = copy.deepcopy(enter["next"])
            return attach_handle_receipt(failure_result)

        # 4. Optionally submit and verify the submission transition.
        submit_block = None
        expectations = None
        status = "ok"
        staged_refusal: Optional[Dict[str, Any]] = None
        if isinstance(submit, dict) and submit:
            # A refused observation between the written text and the submit:
            # the write above is done and stays done; the observation is a
            # later, failed stage, and the submit never started.
            pre_submit_refused: Optional[Dict[str, Any]] = None
            if "button" in submit:
                button = submit["button"]
                # click_target (not click): it resolves the target id through
                # candidates.json with a bbox/coordinate fallback, whereas the
                # plain click action passes selector fields straight to the
                # backend and cannot resolve a bare target id.
                sub_action: Dict[str, Any] = {"type": "click_target"}
                if isinstance(button, dict):
                    # Resolve the submit query against the POST-entry UI.
                    # The enter step deliberately skips observation, so the
                    # retained scene still describes the pre-entry state —
                    # and entering text can rename the very button being
                    # submitted (this app's composer flips Chat↔Analyze on
                    # content). A stale resolution can silently click the
                    # wrong control (a substring sibling of the old name).
                    pre_submit = self._observe_after_dispatch(
                        label="type_pre_submit", verbosity=verbosity
                    )
                    if pre_submit.get("status") == "refused":
                        pre_submit_refused = pre_submit
                    elif self._submit_button_bound_to_node():
                        # The grant bound this button's node at admission, so
                        # the resolution's locators are the binding's own -
                        # unless the entry moved the button, when the click
                        # presents the locators the grant fixed.
                        moved = self._moved_submit_click()
                        if moved is not None:
                            sub_action = moved
                        else:
                            sub_action["query"] = button
                    elif self.scene is not None:
                        # An unbound button admits its own semantic fields
                        # only. Resolve it against this fresh scene here: a
                        # name no control carries must still fail exactly
                        # where the resolving click fails it, and a resolved
                        # button is dispatched by its own semantic fields -
                        # enriched locators would refuse at the worker as
                        # addressing the grant never fixed.
                        resolution = resolve_query(
                            self.scene, dict(button), self._previous_targets
                        )
                        if isinstance(resolution, Mapping) and resolution.get("status") == "resolved":
                            sub_action = {
                                "type": "click",
                                **{
                                    key: copy.deepcopy(value)
                                    for key, value in button.items()
                                    if key in SELECTOR_FIELDS and key not in ("target", "handle")
                                    and value is not None
                                },
                            }
                    if sub_action.get("type") == "click_target":
                        sub_action["query"] = button
                else:
                    sub_action["target"] = button
                kind = "button"
            else:
                # Pre-dispatch validation above guarantees "button" or "key".
                # Key submission injects a keystroke into whichever window/control
                # holds keyboard focus. It must NOT dispatch if the target control
                # does not hold verified keyboard focus.
                current_readback = enter_detail.get("readback")
                current_text = (
                    str(current_readback)
                    if current_readback is not None
                    else text
                )
                focus_check = self._verify_target_focus(
                    node_id, query, current_text=current_text
                )
                target_focused = bool(focus_check is True)
                if not target_focused:
                    self._record_event(
                        {
                            "command": "type",
                            "target": node_id,
                            "submitted": False,
                            "status": "error",
                            "error": "submit_key_refused_unfocused",
                        }
                    )
                    # The text write above already applied and verified, so
                    # the response must not claim `not_applied` for the whole
                    # call: that contradicts the derived postcondition and
                    # reads as a conflicting mutation outcome downstream.
                    # Only the refused key carries `not_applied`.
                    res = {
                        "status": "error",
                        "target": node_id,
                        "real_focus": focus_method,
                        "enter": self._enter_projection(enter),
                        "submit": {
                            "kind": "key",
                            "result": {
                                "status": "error",
                                "outcome": "not_applied",
                                "error": (
                                    "submit key refused: target control does not "
                                    "hold verified keyboard focus"
                                ),
                            },
                        },
                        "error": (
                            "submit key refused: target control does not "
                            "hold verified keyboard focus"
                        ),
                        "trace": str(self.trace_path),
                    }
                    if hasattr(self, "invalidate_external_modals_cache"):
                        self.invalidate_external_modals_cache()
                    active_modal = getattr(self, "_active_external_modal", lambda: None)()
                    if active_modal is not None and active_modal.get("status") == "unknown":
                        res["active_modal"] = active_modal
                    elif active_modal is not None:
                        res["active_modal"] = active_modal
                        if active_modal.get("status") == "ambiguous":
                            res["dialogs"] = list(active_modal.get("candidates") or [])
                        elif active_modal.get("attach"):
                            res["dialogs"] = [active_modal]
                            res["attach"] = active_modal["attach"]
                            res["next"] = {
                                "command": "attach",
                                "arguments": active_modal["attach"],
                                "reason": (
                                    f"Observed active external modal {active_modal.get('title')!r} (PID {active_modal.get('pid')}) "
                                    "with unknown parent relationship while target lacked verified focus; attach to modal to interact with it."
                                ),
                            }
                        else:
                            res["dialogs"] = [active_modal]
                        res["external_focus_context"] = {
                            "active_modal": active_modal.get("title"),
                            "pid": active_modal.get("pid"),
                            "owner_relationship": active_modal.get("owner_relationship", "unknown"),
                        }
                    return attach_handle_receipt(res)
                sub_action = {"type": "press_key", "key": submit["key"]}
                kind = "key"

            if pre_submit_refused is None:
                # A node-id or key submit re-resolves no query, but the entry
                # above dirtied the retained scene and `_act_once` refreshes
                # it before dispatching. Refreshed here instead, a binding
                # refusal is this same pre-submit stage failing - as for a
                # query submit - not an unwind past the written text.
                pre_submit_refused = self._pre_submit_scene_refresh()
            if pre_submit_refused is not None:
                observation, submit_block = self._pre_submit_refusal(
                    pre_submit_refused, kind
                )
                self._record_event({
                    "command": "type",
                    "target": node_id,
                    "submitted": False,
                    "status": "error",
                    "error": "pre_submit_observation_refused",
                })
                return attach_handle_receipt({
                    "status": "error",
                    "error": "pre_submit_observation_refused",
                    "target": node_id,
                    "real_focus": focus_method,
                    "enter": self._enter_projection(enter),
                    "submit": submit_block,
                    "observation": observation,
                    "trace": str(self.trace_path),
                })
            if submit.get("approval_token") is not None:
                sub_action["approval_token"] = submit["approval_token"]
            submit_action = sub_action
            sub = self._later_stage(
                "type submit",
                lambda: self._act_once(
                    submit_action,
                    settle=settle,
                    observe=observe,
                    verbosity=verbosity,
                    expect=expect,
                ),
            )
            expectations = sub.get("expectations")
            if sub.get("status") != "ok":
                status = sub.get("status") or "error"
            submit_block = {"kind": kind, "result": self._submit_stage_receipt(sub, verbosity)}
            if status == "refused":
                # The submit refused before it dispatched, but the text entry
                # before it is done: the call is a partial application, never
                # a refusal of the whole call (which says nothing ran). The
                # refusal stays on its stage, in `submit.result`.
                status = "error"
                staged_refusal = _refused_after_applied_stage("submit", sub)
            elif status == "error":
                # A failed submit after applied text is a partial application
                # too: the stage's real code and message must reach the reply
                # as the call's error (a bare status tells an agent nothing),
                # with the button click it names as the way forward.
                staged_refusal = _failed_after_applied_stage("submit", sub)
                if kind == "button" and "next" not in staged_refusal:
                    staged_refusal["next"] = _submit_button_next(submit.get("button"))

        observation = None
        if submit_block is None and observe:
            observation = self._observe_after_dispatch(
                label="type_complete",
                verbosity=verbosity,
            )

        self._record_event(
            {
                "command": "type",
                "target": node_id,
                "submitted": bool(submit_block),
                "status": status,
                "expectations_met": (expectations or {}).get("expectations_met"),
            }
        )
        result = {
            "status": status,
            "target": node_id,
            "real_focus": focus_method,
            "enter": self._enter_projection(enter),
            "submit": submit_block,
            "expectations": expectations,
            "observation": observation,
            "trace": str(self.trace_path),
        }
        if staged_refusal is not None:
            result.update(staged_refusal)
        return attach_handle_receipt(result)

    @in_dispatch_scope
    @publishes_dispatch_verdict
    def fill_form(
        self,
        fields: Dict[str, Any],
        *,
        submit: Optional[Dict[str, Any]] = None,
        expect: Optional[Dict[str, Any]] = None,
        settle: Optional[float] = None,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fill multiple form fields in one declarative transaction.

        Each key in ``fields`` is a field label or name query; each value is
        the content to enter.  String values go through the verified
        :meth:`type` ritual (exact target → verified entry → readback).
        Boolean values set and verify the requested checkbox/switch state.
        Numeric values are stringified.  After all fields are filled,
        ``submit`` (same shape as :meth:`type`'s) optionally clicks a
        button or presses a key.

        Returns a composed receipt with ``status`` (``ok`` only if every
        field verified), per-field ``field_results``, and optional
        ``submit`` / ``expectations`` blocks.

        Example::

            session.fill_form(
                fields={"Rule Name": "PROC-001", "Severity": "High"},
                submit={"button": {"name": "Save", "role": "button"}},
            )
        """
        if (refused := pending_close_refusal(self, "fill_form")) is not None:
            return refused
        from .script.schema import ScriptError
        if not isinstance(fields, dict) or not fields:
            raise ScriptError("fill_form requires a non-empty 'fields' object")
        # Validated before the field loop: raising after N verified writes made
        # a never-dispatched shape error indistinguishable from a real
        # post-dispatch unknown in the journal.
        _validate_submit_shape(submit, "fill_form")
        # A key submit presses its key into whatever holds focus, and the
        # fields' own focus path is what leaves focus on the form. Only then
        # do the fields keep it; otherwise each takes type's direct route.
        field_focus = True if isinstance(submit, dict) and submit.get("key") is not None else None

        field_results: List[Dict[str, Any]] = []
        all_ok = True
        stopped_status: Optional[str] = None
        stopped: Dict[str, Any] = {}

        input_role = (
            "EditControl"
            if self._platform.capabilities.platform == "win32"
            else "edit"
        )

        for field_label, value in fields.items():
            query = {"name": field_label}

            # Every field is one stage: one that raises - its query refresh
            # refused after an earlier field dirtied the scene, a sink refusal
            # - is still that field's result, beside the fields before it.
            if isinstance(value, bool):
                # Boolean → set an explicit idempotent state and verify it.
                toggle_action = {"type": "toggle", "query": query, "checked": value}
                res = self._later_stage(
                    f"fill_form field {field_label!r}",
                    lambda: self._act_once(
                        toggle_action,
                        settle=settle,
                        observe=False,
                        verbosity=verbosity,
                    ),
                )
                toggle_detail = (res.get("trace_entry") or {}).get("detail") or {}
                verified = toggle_detail.get("verified") is True
                field_ok = res.get("status") == "ok" and verified
                field_results.append({
                    "field": field_label,
                    "action": "toggle",
                    "status": res.get("status"),
                    "error": res.get("error"),
                    "verified": verified,
                    **_staged_outcome(res),
                    **_staged_refusal_detail(res),
                })
            else:
                # Exclude labels and containers without hiding duplicate inputs.
                query = {"name": field_label, "role": input_role}
                field_text = str(value)
                res = self._later_stage(
                    f"fill_form field {field_label!r}",
                    lambda: self.type(
                        query=query,
                        text=field_text,
                        real_focus=field_focus,
                        settle=settle,
                        observe=False,
                        verbosity=verbosity,
                    ),
                )
                verified = (res.get("enter") or {}).get("verified") is True
                error = res.get("error")
                if res.get("status") != "ok" and error is None and isinstance(res.get("resolution"), dict):
                    error = res.get("resolution")
                field_ok = res.get("status") == "ok" and verified
                field_results.append({
                    "field": field_label,
                    "action": "type",
                    "status": res.get("status"),
                    "error": error,
                    "verified": verified,
                    **_staged_outcome(res),
                    **_staged_refusal_detail(res),
                })

            if not field_ok:
                all_ok = False
                stopped_status = (
                    res.get("status")
                    if res.get("status") != "ok"
                    else "error"
                ) or "error"
                stopped = res
                break  # stop on first failure (transactional)

        # Optional submit
        submit_block = None
        expectations = None
        status = "ok" if all_ok else stopped_status or "error"
        staged_refusal: Optional[Dict[str, Any]] = None
        if status == "refused":
            if any(result.get("verified") is True for result in field_results):
                # A later field refused before it wrote, after earlier fields
                # were written and verified: a partial application, never a
                # refusal of the whole call. The refusal stays on its field.
                status = "error"
                staged_refusal = _refused_after_applied_stage("field", stopped)
            else:
                # The first field refused and nothing was written: the call as
                # a whole is that refusal, and says so where it is read.
                staged_refusal = _first_stage_refusal(stopped)
                refusal = staged_refusal.get("refusal")
                if isinstance(refusal, dict):
                    refusal.update(path="request.fields", field=field_results[-1]["field"])

        observation = None
        error = None
        if all_ok and isinstance(submit, dict) and submit:
            kind = "button" if "button" in submit else "key"
            pre_submit = self._observe_after_dispatch(
                label="fill_form_pre_submit", verbosity=verbosity
            )
            if pre_submit.get("status") == "refused":
                # Every field above stays written and verified; the
                # observation before submit is a later, failed stage and the
                # submit itself was never attempted.
                observation, submit_block = self._pre_submit_refusal(pre_submit, kind)
                status = "error"
                error = "pre_submit_observation_refused"
            else:
                if kind == "button":
                    sub_action: Dict[str, Any] = {"type": "click"}
                    button = submit["button"]
                    if isinstance(button, dict):
                        if self._submit_button_bound_to_node():
                            # The grant bound this button's node at admission:
                            # the resolution's locators are the binding's own,
                            # unless the fields moved the button.
                            moved = self._moved_submit_click()
                            if moved is not None:
                                sub_action = moved
                            else:
                                sub_action["query"] = button
                        elif self.scene is not None:
                            # An unbound button admits its own semantic fields
                            # only; a resolved button is dispatched by those,
                            # and an unresolvable one keeps the resolving
                            # click so its verdict is the honest failure.
                            resolution = resolve_query(
                                self.scene, dict(button), self._previous_targets
                            )
                            if isinstance(resolution, Mapping) and resolution.get("status") == "resolved":
                                sub_action = {
                                    "type": "click",
                                    **{
                                        key: copy.deepcopy(value)
                                        for key, value in button.items()
                                        if key in SELECTOR_FIELDS and key not in ("target", "handle")
                                        and value is not None
                                    },
                                }
                            else:
                                sub_action["query"] = button
                        else:
                            sub_action["query"] = button
                    else:
                        sub_action["target"] = button
                else:
                    # Pre-dispatch validation above guarantees "button" or "key".
                    sub_action = {"type": "press_key", "key": submit["key"]}
                if submit.get("approval_token") is not None:
                    sub_action["approval_token"] = submit["approval_token"]
                submit_action = sub_action
                sub = self._later_stage(
                    "fill_form submit",
                    lambda: self._act_once(
                        submit_action,
                        settle=settle,
                        observe=True,
                        verbosity=verbosity,
                        expect=expect if isinstance(expect, dict) else None,
                    ),
                )
                submit_block = {"kind": kind, "result": self._submit_stage_receipt(sub, verbosity)}
                if sub.get("status") != "ok":
                    status = sub.get("status") or "error"
                if status == "refused":
                    # Every field above is written; the submit refused before
                    # it dispatched. A partial application: the refusal stays
                    # on its stage, in `submit.result`.
                    status = "error"
                    staged_refusal = _refused_after_applied_stage("submit", sub)
                elif status == "error":
                    # A failed submit after verified fields is a partial
                    # application too: the stage's real code and message must
                    # reach the reply as the call's error.
                    staged_refusal = _failed_after_applied_stage("submit", sub)
                    if kind == "button" and "next" not in staged_refusal:
                        staged_refusal["next"] = _submit_button_next(submit.get("button"))
                expectations = sub.get("expectations")
                if (
                    status == "ok"
                    and isinstance(expect, dict)
                    and (expectations or {}).get("expectations_met") is not True
                ):
                    status = "error"

        self._record_event({
            "command": "fill_form",
            "fields": list(fields.keys()),
            "submitted": bool(submit_block) and error is None,
            "status": status,
        })

        receipt = {
            "status": status,
            "field_results": field_results,
            "fields_filled": sum(
                1 for result in field_results if result.get("verified") is True
            ),
            "fields_total": len(fields),
            "submit": submit_block,
            "expectations": expectations,
            "trace": str(self.trace_path),
        }
        if error is not None:
            receipt["error"] = error
            receipt["observation"] = observation
        if staged_refusal is not None:
            receipt.update(staged_refusal)
        return receipt

    def _submit_button_bound_to_node(self) -> bool:
        """Whether THIS call's admitted grant bound the submit button to one
        scene node at admission (an issuer reference binding), or left it a
        plain selector tuple. The plain tuple admits the button's own
        semantic fields only, so its dispatch must present exactly those
        and let the worker resolve the control - resolved locators the
        grant never fixed refuse there."""
        return _grant_bound_submit_button(self) is not None

    def _bound_submit_button(self) -> Optional[Mapping[str, Any]]:
        """The submit button as THIS call's grant admitted it, when the
        issuer bound it to one scene node; else ``None``."""
        return _grant_bound_submit_button(self)

    def _moved_submit_click(self) -> Optional[Dict[str, Any]]:
        """The click on a bound submit button that this call's own entry
        moved, or ``None`` when it did not move or is no longer that node.

        The grant bound the button before the text was entered, and entering
        text can move it: a composer grows with its text and the button
        beside it slides. It is then the same object at the same path with
        other bounds, and the grant admits only the bounds it fixed, so a
        click that presents the new ones is refused at the worker. This click
        presents the binding's own locators instead. The worker proves the
        object at its path as for any bound node, and after this call's own
        write it no longer reads a move as a stale binding."""
        from .platform import authority as _authority

        button = self._bound_submit_button()
        bound = _authority.bound_node_identity(button) if button is not None else None
        nodes = self.scene.get("nodes") if isinstance(self.scene, dict) else None
        if not bound or not bound.get("provable") or not isinstance(nodes, dict):
            return None
        admitted = _authority.object_identity(bound.get(_authority.ATSPI_OBJECT_KEY))
        node = next(
            (
                candidate for candidate in nodes.values()
                if isinstance(candidate, dict)
                and _authority.object_identity(candidate.get(_authority.ATSPI_OBJECT_KEY)) == admitted
            ),
            None,
        )
        if node is None:
            return None
        for key in ("atspi_root_index", "atspi_index_path", "name", "role"):
            if bound.get(key) is not None and node.get(key) != bound[key]:
                return None
        box = node.get("screen_bbox") or node.get("bbox")
        if not isinstance(box, dict) or bound.get("bbox") is None or (
            _authority.canonical_material("bbox", box)
            == _authority.canonical_material("bbox", bound["bbox"])
        ):
            return None
        presentable = _authority.INGRESS_FIELDS["click"]
        return {
            "type": "click",
            **{
                key: bound[key]
                for key in _authority.ELEMENT_SELECTOR_FIELDS
                if key in presentable and bound.get(key) is not None
            },
        }

    def _submit_stage_receipt(self, sub: Dict[str, Any], verbosity: Optional[str]) -> Dict[str, Any]:
        """A compound call's submit stage as ``act`` reports the same action.

        ``_act_once`` returns the whole scene delta, and ``act`` projects it
        compact at compact verbosity (``_act_entry``); run as a stage of
        ``type`` or ``fill_form`` it kept every removed control and text, a
        kilobyte per Save-dialog submit, where the counts and the closed
        windows are the facts."""
        if self._resolve_verbosity(verbosity) == "compact":
            return _project_compact_action_result(sub)
        return sub

    def _later_stage(
        self, what: str, stage: Callable[[], Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Run ONE later stage of a compound call - ``type``'s submit, a
        ``fill_form`` field or submit - so that a stage that RAISES is still
        reported as that stage, beside the stages that completed before it.

        Unwinding past the compound dropped every completed stage's receipt
        (the request envelope rebuilds a bare result), and once an earlier
        stage had applied it wore a pre-dispatch refusal label over an
        invoked mutation, which the agent projection rightly rejected. The
        raise becomes this stage's own result instead (:meth:`_raised_stage_result`).
        A non-``Exception`` (cancellation, interrupt) is not a stage result
        and unwinds unchanged; the request boundary records it.
        """
        from .platform import authority as _authority

        scope = current_scope()
        baseline = len(scope) if scope is not None else 0
        watermark = _authority.effect_watermark()
        try:
            return stage()
        except Exception as exc:
            return self._raised_stage_result(
                exc, what=what, scope=scope, baseline=baseline, watermark=watermark
            )

    def _raised_stage_result(
        self,
        exc: Exception,
        *,
        what: str,
        scope: Any,
        baseline: int,
        watermark: Tuple[int, int],
    ) -> Dict[str, Any]:
        """What a raised later stage did, from what THIS stage measured - its
        slice of the request's execution evidence, its authority effect rows -
        and from the exception's own outcome.

        * Nothing of the stage left: ``not_applied``, published exactly as the
          request envelope would publish it for a whole request - ``refused``
          with its ``refusal`` and guidance for an exact-binding refusal, an
          effect-sink refusal or a typed route refusal, ``error`` otherwise.
        * Anything dispatched or unresolved, or an exception that says
          ``unknown``/``applied``: ``unknown``, never retried, the operation
          latched mutation-terminal (I2: no later effect runs under this
          grant), and a refusal - if it was one - under ``later_refusal``,
          never as the pre-dispatch label.

        The result carries the stage's own ``execution`` slice."""
        from .platform.contracts import AuthorityRefusedError, RouteUnavailableError
        from .session_exact_binding import ExactBindingRefused, SessionExactBindingMixin

        uncertain, evidence = _raised_stage_evidence(
            exc, scope=scope, baseline=baseline, watermark=watermark, what=what
        )
        result: Dict[str, Any]
        if isinstance(exc, ExactBindingRefused):
            result = (
                SessionExactBindingMixin._exact_binding_post_dispatch_envelope(exc.refusal)
                if uncertain
                else SessionExactBindingMixin._exact_binding_envelope(exc)
            )
        elif isinstance(exc, AuthorityRefusedError):
            result = self._sink_refusal_envelope(exc, dispatched=True if uncertain else False)
        elif isinstance(exc, RouteUnavailableError) and not uncertain:
            result = {
                "status": "refused",
                "outcome": "not_applied",
                "error": exc.code,
                "refusal": {
                    "code": exc.code,
                    "message": str(exc),
                    **({"route": exc.route} if exc.route else {}),
                },
            }
        else:
            result = {
                "status": "error",
                "outcome": "unknown" if uncertain else "not_applied",
                "error": f"{type(exc).__name__}: {exc}",
            }
            if uncertain:
                result["retry_allowed"] = False
        result["raised"] = type(exc).__name__
        return publish_execution(result, evidence, force=True)

    def _pre_submit_scene_refresh(self) -> Optional[Dict[str, Any]]:
        """Refresh the scene an earlier stage dirtied, before a submit that
        re-resolves no query (a node-id button, a key).

        ``_act_once`` refreshes a dirty scene before it dispatches anyway; done
        here, under the protection a query submit's own observation has, an
        exact-binding refusal at that refresh is the pre-submit observation
        failing - the same stage, the same result - and not an unwind past the
        text already written. ``None`` when nothing needed refreshing or the
        refresh succeeded."""
        from .session_exact_binding import ExactBindingRefused

        if self.scene is None or not self._mutation_scene_dirty:
            return None
        try:
            self._refresh_scene_if_stale()
        except ExactBindingRefused as exc:
            return {
                "status": "refused",
                "outcome": "not_applied",
                "error": exc.code,
                "refusal": exc.refusal,
                "scope": "observation",
            }
        return None

    @staticmethod
    def _pre_submit_refusal(
        observation: Dict[str, Any], kind: str
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Stages after completed writes when the pre-submit observation is
        refused: that observation as a failed stage of its own, and the
        submit explicitly unattempted - never dropped, never read as if no
        write had happened. Retry safety stays with the execution evidence,
        which already records the applied writes."""
        code = observation.get("error")
        return (
            {**observation, "stage": "pre_submit_observation"},
            {
                "kind": kind,
                "attempted": False,
                "result": {
                    "status": "not_attempted",
                    "outcome": "not_applied",
                    "error": (
                        f"submit not attempted: the pre-submit observation was "
                        f"refused ({code}); the entries before it were already "
                        "written and remain so"
                    ),
                },
            },
        )


    @staticmethod
    def _enter_projection(enter: Dict[str, Any]) -> Dict[str, Any]:
        """Project the verified-text detail out of an enter_text act result."""
        detail = (enter.get("trace_entry") or {}).get("detail") or {}
        projection = {
            "status": enter.get("status"),
            "outcome": enter.get("outcome"),
            "error": enter.get("error"),
            "keyboard_fallback": enter.get("keyboard_fallback"),
            "verified": detail.get("verified"),
            "verification": detail.get("verification"),
            "method": detail.get("method"),
            # Which text route ran: ``direct_semantic`` (one EditableText
            # write, no preparation) or absent (the focus path).
            "route": detail.get("route"),
            "focus_method": detail.get("focus_method"),
            "focus_verified": detail.get("focus_verified"),
            "readback": detail.get("readback"),
            # What the splice actually preserved: an agent that asked to
            # edit one line should be able to see that the rest survived,
            # without reading the whole value back out.
            "replaced": detail.get("replaced"),
            "input": detail.get("input"),
        }
        return {key: value for key, value in projection.items() if value is not None}

    def _verify_target_focus(
        self,
        node_id: str,
        query: Optional[Dict[str, Any]] = None,
        current_text: Optional[str] = None,
    ) -> Optional[bool]:
        """Verify whether target node currently holds keyboard focus using backend control state."""
        node = ((self.scene or {}).get("nodes") or {}).get(str(node_id)) or {}
        if current_text is not None and node:
            node = dict(node)
            # Match the bounded Text snapshot used by Linux discovery.
            node["text"] = current_text[:500]
        selector: Dict[str, Any] = {"type": "focus"}
        _bind_semantic_selector(selector, query or {}, node)
        clean_sel = {
            k: v
            for k, v in selector.items()
            if k in SELECTOR_FIELDS and k != "target" and v is not None
        }
        clean_sel.pop("text", None)
        clean_sel.pop("coords", None)
        if not clean_sel:
            return None
        state = self.executor._control_state(self.backend, clean_sel)
        if state is None or "focused" not in state:
            return None
        return bool(state.get("focused") is True)


    def _full_containment_state(
        self, node_id: Any
    ) -> tuple[str, Optional[str], Optional[str], float, Optional[Dict[str, int]]]:
        """Prove containment in the capture and every enclosing scroller.

        Check all limits before choosing a wheel input. Original native bounds
        are preferred; a capture-clipped target cannot prove its own containment.
        Outer clipping is repaired first, with the pointer inside the exposed
        portion of that scroller rather than an off-window viewport center.
        """
        nodes = (self.scene or {}).get("nodes") or {}
        node = nodes.get(node_id) or {}
        capture = self._last_capture_authority or {}
        geometry = ((self.scene or {}).get("coordinate_window") or {}).get("geometry") or {}
        origin = capture.get("frame_origin")
        size = capture.get("frame_size")
        if not isinstance(origin, dict) or not isinstance(size, (list, tuple)) or len(size) != 2:
            origin = {"x": geometry.get("x"), "y": geometry.get("y")}
            size = [geometry.get("width"), geometry.get("height")]
        frame_bound = False
        if all(isinstance(value, int) and not isinstance(value, bool)
               for value in (origin.get("x"), origin.get("y"), *size)):
            window = {
                "screen_bbox": {"left": origin["x"], "top": origin["y"],
                                "width": size[0], "height": size[1]},
                "bbox": {"left": 0, "top": 0, "width": size[0], "height": size[1]},
            }
        else:
            # No capture and no native window geometry. On an exact AT-SPI
            # frame binding the bound frame's own extents are the outermost
            # viewport (see _bound_frame_viewport); anything else is unproven.
            frame = self._bound_frame_viewport(nodes, node_id)
            if frame is None:
                return "unavailable", None, None, 0.0, None
            origin = {"x": 0, "y": 0}
            window = {"screen_bbox": dict(frame), "bbox": dict(frame)}
            frame_bound = True
        try:
            bounds, window_bounds, absolute = _shared_scroll_geometry(node, window)
        except (TypeError, ValueError, OverflowError):
            return "unavailable", None, None, 0.0, None
        if not bounds or not window_bounds or min(bounds["width"], bounds["height"]) <= 0:
            return "unavailable", None, None, 0.0, None
        viewports = []
        seen = {node_id}
        ancestor = node.get("parent_id")
        while ancestor:
            if ancestor not in nodes or ancestor in seen:
                return "unavailable", None, None, 0.0, None
            seen.add(ancestor)
            parent = nodes[ancestor] or {}
            if _is_scroller(parent):
                try:
                    _, viewport, viewport_absolute = _shared_scroll_geometry(node, parent)
                except (TypeError, ValueError, OverflowError):
                    return "unavailable", ancestor, None, 0.0, None
                if (not viewport or viewport_absolute != absolute
                        or min(viewport["width"], viewport["height"]) <= 0):
                    return "unavailable", ancestor, None, 0.0, None
                viewports.append((ancestor, viewport))
            ancestor = parent.get("parent_id")
        scroller_count = len(viewports)
        if frame_bound and scroller_count:
            # Accessibility extents are the only geometry a frame binding has,
            # and a toolkit's extents for a control nested in a padded row can
            # sit a few pixels off what it paints (see _frame_scroll_unit).
            # Containment is therefore proved for the target's row.
            bounds = self._frame_scroll_unit(nodes, node_id, bounds, *viewports[0])
        viewports.append((None, window_bounds))
        offender = None
        for index, (scroller_id, viewport) in enumerate(viewports):
            if bounds["width"] > viewport["width"] or bounds["height"] > viewport["height"]:
                return "oversized", scroller_id, None, 0.0, None
            overflow = _scroll_overflow(bounds, viewport)
            if overflow is not None:
                if scroller_id is not None:
                    offender = (index, *overflow)
                elif offender is None:
                    if not scroller_count:
                        return "no_scroller", None, None, 0.0, None
                    offender = (0, *overflow)
        if offender is None:
            if not scroller_count and (node.get("state") or {}).get("offscreen"):
                return "no_scroller", None, None, 0.0, None
            return "contained", None, None, 0.0, None
        index, direction, delta = offender
        scroller_id, viewport = viewports[index]
        left, top, right, bottom = (viewport[key] for key in ("left", "top", "right", "bottom"))
        for _, clip in viewports[index + 1:]:
            left, top = max(left, clip["left"]), max(top, clip["top"])
            right, bottom = min(right, clip["right"]), min(bottom, clip["bottom"])
        if right <= left or bottom <= top:
            return "unavailable", scroller_id, None, 0.0, None
        coords = {"x": (left + right) // 2, "y": (top + bottom) // 2}
        if not absolute:
            coords["x"] += origin["x"]
            coords["y"] += origin["y"]
        return "offend", scroller_id, direction, delta, coords

    @staticmethod
    def _frame_scroll_unit(
        nodes: Mapping[str, Any], node_id: Any, bounds: Dict[str, int],
        scroller_id: Any, viewport: Dict[str, int],
    ) -> Dict[str, int]:
        """The box that must be contained for ``node_id`` on a frame binding.

        The target's own extents, widened to its row: the outermost ancestor
        below the innermost scroller whose extents contain the target's and
        still fit that scroller's viewport. GTK 4.22 reports a button inside
        a padded list row 2 px above where it paints (measured on the
        work-order fixture: the fixture's own widget geometry called the
        target clipped at the exact overhang its AT-SPI extents asked for),
        while the row's own extents are exact. Proving the row contained
        proves the control contained; proving only the control's reported
        extents would publish ``fully_visible`` over clipped pixels. A
        target with no such ancestor is its own unit. Never narrower than
        the target, so no containment the contract requires is dropped.
        """
        unit = bounds
        seen = {node_id}
        current = (nodes.get(node_id) or {}).get("parent_id")
        while current is not None and current != scroller_id and current in nodes and current not in seen:
            seen.add(current)
            member = nodes.get(current) or {}
            try:
                box = _bbox(member.get("screen_bbox") or member.get("bbox"))
            except (TypeError, ValueError, OverflowError):
                box = None
            if box is not None:
                if box["width"] > viewport["width"] or box["height"] > viewport["height"]:
                    break  # the scrolled content itself: nothing above is a row
                if (box["left"] <= unit["left"] and box["top"] <= unit["top"]
                        and box["right"] >= unit["right"] and box["bottom"] >= unit["bottom"]):
                    unit = box
            current = member.get("parent_id")
        return unit

    def _frame_binding(self) -> Optional[Tuple[int, List[int]]]:
        """``(atspi_root, atspi_path)`` of the exactly bound AT-SPI frame
        when the session's binding claims no native window; else ``None``."""
        try:
            window = self.backend.get_window_info() or {}
        except Exception:
            return None
        root, path = window.get("atspi_root"), window.get("atspi_path")
        if (window.get("window_id") is not None or isinstance(root, bool)
                or not isinstance(root, int) or not isinstance(path, (list, tuple)) or not path):
            return None
        return root, [int(part) for part in path]

    def _bound_frame_viewport(
        self, nodes: Mapping[str, Any], node_id: Any
    ) -> Optional[Dict[str, int]]:
        """The bound AT-SPI frame's own extents, as the outermost viewport.

        The approved containment contract needs the window and the target in
        one shared coordinate space. A frame binding has no capture and no
        native geometry, but its scene is a walk of one application rooted
        at the frame the session is bound to, so that frame's extents and its
        descendants' extents are one provider's answers in one space - the
        frame's own (window-local where the toolkit publishes no screen
        origin). No native window is consulted or claimed.

        The walk does not hydrate a frame's bounds, so they are read from
        the provider at the bound position, by the frame's own name and role
        (the read every bound-node check uses; the pinned frame identity
        refuses a replaced frame before it answers).

        ``None`` - containment stays unproven - unless exactly one scene node
        is the bound frame, the target descends from it, the frame's extents
        are positive, and every scroller between them has extents that
        overlap the frame (a scroller wholly outside its own window is
        contradictory geometry, not a viewport).
        """
        binding = self._frame_binding()
        if binding is None:
            return None
        root, path = binding
        frames = [
            key for key, candidate in nodes.items()
            if isinstance(candidate, Mapping)
            and candidate.get("atspi_root_index") == root
            and list(candidate.get("atspi_index_path") or []) == path
        ]
        if len(frames) != 1:
            return None
        frame_id = frames[0]
        frame_node = nodes.get(frame_id) or {}
        extents = frame_node.get("screen_bbox") or frame_node.get("bbox")
        if not extents:
            selector = {
                "atspi_root_index": root, "atspi_index_path": list(path),
                "name": str(frame_node.get("name") or ""),
                "role": str(frame_node.get("role") or ""),
            }
            if not selector["name"] or not selector["role"]:
                return None
            state = self.executor._control_state(self.backend, selector) or {}
            extents = state.get("bbox")
        try:
            box = _bbox(extents)
        except (TypeError, ValueError, OverflowError):
            return None
        if not box or min(box["width"], box["height"]) <= 0:
            return None
        seen = set()
        current = node_id
        while current != frame_id:
            if current is None or current in seen or current not in nodes:
                return None
            seen.add(current)
            member = nodes.get(current) or {}
            if current != node_id and _is_scroller(member):
                try:
                    viewport = _bbox(member.get("screen_bbox") or member.get("bbox"))
                except (TypeError, ValueError, OverflowError):
                    return None
                if not viewport or (
                    min(viewport["right"], box["right"]) <= max(viewport["left"], box["left"])
                    or min(viewport["bottom"], box["bottom"]) <= max(viewport["top"], box["top"])
                ):
                    return None
            current = member.get("parent_id")
        return box

    def _scroll_into_view(
        self,
        query: Dict[str, Any],
        resolution: Dict[str, Any],
        *,
        max_transitions: int = 6,
        require_full_containment: bool = False,
    ) -> tuple[Dict[str, Any], int]:
        """Scroll a resolved node into its scroller's viewport.

        Re-observes and re-resolves the query after each wheel scroll.
        Returns the (possibly updated) resolution and the iteration count;
        the resolution carries ``status: error`` + ``scroll_exhausted``
        when the node is still not in view after the scroll budget.

        Without ``require_full_containment`` (implicit act/type auto-scroll)
        the loop ends as soon as the scene stops marking the node
        ``offscreen`` — the ordinary half-area visibility threshold. With it
        (public ``scroll_into_view``) the loop ends only when the node's
        original bounds sit fully inside every known enclosing viewport, and
        it refuses with ``target_larger_than_viewport`` (no scroll can ever
        contain the node) or ``scroll_geometry_unavailable`` (no shared
        geometry to prove containment) instead of guessing.
        """
        # Ownership is declared here, by the caller's ROLE, never by what the
        # scroll turns out to do. `require_full_containment` is set only by
        # the public `scroll_into_view` command, where scrolling IS the
        # requested mutation; every other caller (act's implicit auto-scroll,
        # type's pre-write realization) is preparing the desktop for a
        # different requested mutation, so its wheel events are AUXILIARY.
        # That separation is what lets a pre-scroll succeed and the primary
        # target resolution then fail, with the primary leg still reporting a
        # legitimate known-NO `not_applied` beside surviving auxiliary
        # evidence.
        ownership = primary_scope if require_full_containment else auxiliary_scope
        with ownership():
            return self._scroll_into_view_owned(
                query,
                resolution,
                max_transitions=max_transitions,
                require_full_containment=require_full_containment,
            )

    def _scroll_into_view_owned(
        self,
        query: Dict[str, Any],
        resolution: Dict[str, Any],
        *,
        max_transitions: int = 6,
        require_full_containment: bool = False,
    ) -> tuple[Dict[str, Any], int]:
        """The scroll loop itself; ownership is bound by the caller above."""
        geometry = ((self.scene or {}).get("coordinate_window") or {}).get(
            "geometry"
        ) or {}
        wx = int(geometry.get("x") or 0)
        wy = int(geometry.get("y") or 0)
        scrolled = 0
        # An exact AT-SPI frame binding claims no native window, so the wheel
        # - a pointer route - cannot exist for it. The public command then
        # scrolls through the backend's object-addressed AT-SPI route,
        # presenting exactly the node this operation's grant bound at
        # admission (session_authority._bind_references_for_admission); the
        # worker proves that node's object instance before it scrolls.
        frame_selector: Optional[Dict[str, Any]] = None
        frame_miss: Optional[Tuple[str, str]] = None
        if require_full_containment and self._frame_binding() is not None:
            frame_selector = self._frame_scroll_selector(query, resolution.get("node_id"))
        if not require_full_containment:
            node = ((self.scene or {}).get("nodes") or {}).get(resolution.get("node_id")) or {}
            if not (node.get("state") or {}).get("offscreen") or not node.get("scroll_parent"):
                return resolution, scrolled
        for _ in range(max(0, min(6, int(max_transitions)))):
            nodes = (self.scene or {}).get("nodes") or {}
            node = nodes.get(resolution.get("node_id")) or {}
            if require_full_containment:
                state, _, direction, delta, coords = self._full_containment_state(resolution.get("node_id"))
                if state == "contained":
                    return resolution, scrolled
                if state != "offend":
                    return {
                        **resolution, "status": "error",
                        "error": _SCROLL_CONTAINMENT_ERRORS[state],
                    }, scrolled
            else:
                if not (node.get("state") or {}).get("offscreen") or not node.get("scroll_parent"):
                    return resolution, scrolled
                scroller = nodes.get(node.get("scroll_parent")) or {}
                bbox = node.get("bbox") or {}
                viewport = scroller.get("bbox") or {}
                if not viewport:
                    break
                if not bbox:
                    direction, delta = "down", 240.0
                else:
                    center_x = bbox["left"] + bbox["width"] / 2
                    center_y = bbox["top"] + bbox["height"] / 2
                    if center_y > viewport["bottom"]:
                        direction, delta = "down", center_y - viewport["bottom"]
                    elif center_y < viewport["top"]:
                        direction, delta = "up", viewport["top"] - center_y
                    elif center_x > viewport["right"]:
                        direction, delta = "right", center_x - viewport["right"]
                    else:
                        direction, delta = "left", viewport["left"] - center_x
                coords = {
                    "x": wx + viewport["left"] + viewport["width"] // 2,
                    "y": wy + viewport["top"] + viewport["height"] // 2,
                }
            amount = max(1, min(10, round(delta / 120)))
            from .platform import authority as _authority

            watermark = _authority.effect_watermark()
            try:
                if frame_selector is not None:
                    self.executor._backend.scroll_into_view(**frame_selector)
                else:
                    capture = self._last_capture_authority
                    self._coordinate_action_expectation = {
                        "source": "scroll_into_view",
                        "strict": bool(
                            isinstance(capture, dict)
                            and capture.get("topology_qualified")
                        ),
                        "qualifiable": True,
                        "capture": dict(capture or {}),
                    }
                    try:
                        self.executor._backend.scroll(
                            direction=direction, amount=amount, coords=coords
                        )
                    finally:
                        self._coordinate_action_expectation = None
            except Exception as exc:
                # A wheel step whose completion is uncertain
                # is terminal. Breaking out let a containment read resolve
                # the target and the caller click it over a scroll that may
                # still be landing; only a clean miss ends the loop quietly.
                _authority.stop_if_uncertain_since(watermark, exc, "scroll_into_view")
                if frame_selector is not None and not scrolled:
                    # A clean miss of the only route this binding has: say
                    # why, instead of an exhausted budget nothing spent.
                    frame_miss = (
                        str(getattr(exc, "code", "") or "")
                        if isinstance(exc, AuthorityRefusedError) else "",
                        str(exc),
                    )
                break
            scrolled += 1
            # The wheel above dispatched: a refused observation here ends the
            # loop as a failed stage beside the scrolls already made, so every
            # caller still reports how far it scrolled, never an unwind.
            observed = self._observe_after_dispatch(label="scroll_into_view")
            if observed.get("status") == "refused":
                return {
                    "status": "error",
                    "error": "post_scroll_observation_refused",
                    "observation": observed,
                }, scrolled
            target_id = query.get("target") if isinstance(query, dict) else None
            if target_id is not None:
                # Last-resort re-resolution for unlabeled nodes (no name/
                # text/automation_id to build a query from): look the id up
                # directly. Ids are re-minted by similarity on each observe,
                # so this can legitimately fail after a big move.
                if target_id in (self.scene.get("nodes") or {}):
                    resolution = {"status": "resolved", "node_id": str(target_id)}
                else:
                    return {
                        "status": "error",
                        "error": "node_vanished",
                        "node_id": str(target_id),
                    }, scrolled
            else:
                resolution = resolve_query(
                    self.scene, query, self._previous_targets
                )
                if resolution.get("status") != "resolved":
                    return resolution, scrolled
            if not require_full_containment:
                node = (self.scene.get("nodes") or {}).get(resolution["node_id"]) or {}
                if not (node.get("state") or {}).get("offscreen"):
                    return resolution, scrolled
        error = "scroll_exhausted"
        if require_full_containment:
            state = self._full_containment_state(resolution.get("node_id"))[0]
            if state == "contained":
                return resolution, scrolled
            error = _SCROLL_CONTAINMENT_ERRORS.get(state, error)
        resolution = {**resolution, "status": "error", "error": error}
        if frame_miss is not None and error == "scroll_exhausted":
            # Nothing was dispatched and no budget was spent: the frame
            # binding's one scroll route answered a clean no.
            resolution["error"] = frame_miss[0] or "not_scrollable"
            resolution["detail"] = frame_miss[1]
            resolution["outcome"] = "not_applied"
        return resolution, scrolled

    def _frame_scroll_selector(self, query: Any, node_id: Any) -> Dict[str, Any]:
        """The scroll target's selector, as the issuer bound it."""
        operation = {"query": dict(query)} if isinstance(query, Mapping) else {}
        return self._bound_node_selector("scroll_into_view", operation, node_id)

    def _bound_node_selector(
        self, method: str, operation: Mapping[str, Any], node_id: Any
    ) -> Dict[str, Any]:
        """The selector of ONE scene node, as the issuer binds a reference.

        Built by the same projection admission uses, so every field the
        grant fixes is presented and nothing else: the worker's bound-node
        check then proves the node's position and object instance before
        any effect (a selector assembled differently would be refused there,
        never widened)."""
        from .platform import authority as _authority
        from .session_authority import _node_selection_projections

        node = ((self.scene or {}).get("nodes") or {}).get(node_id) or {}
        presentable = _authority.INGRESS_FIELDS[method]
        selector: Dict[str, Any] = {}
        for projection in reversed(_node_selection_projections(self.scene or {}, str(node_id), node, operation)):
            for key, value in projection.items():
                if key in presentable and key in _authority.ELEMENT_SELECTOR_FIELDS and value is not None:
                    selector[key] = copy.deepcopy(value)
        return selector

    def _bound_frame_registered(self) -> Optional[bool]:
        """Whether the exactly bound AT-SPI frame is still registered.

        ``None`` when the registry could not be read or did not read the
        bound application (never taken for an absence). The frame is itself
        by its pinned D-Bus address; without a pin, by its exact position.
        """
        backend = self.backend
        return self._frame_registered(
            getattr(backend, "_atspi_pid", None),
            getattr(backend, "_atspi_root", None),
            getattr(backend, "_atspi_path", None),
            address=getattr(backend, "_atspi_frame_address", None),
        )

    def _frame_registered(
        self, pid: Any, root: Any, path: Any, *,
        address: Any = None, title: Optional[str] = None,
    ) -> Optional[bool]:
        """Whether application ``pid`` registers a top level at ``root``/``path``
        (by ``address`` when one is pinned), titled ``title`` when one is given.

        ``None`` when the registry could not be read or did not read that
        application; an application that left the registry has no frame.
        """
        lister = getattr(self.backend, "_available_atspi_apps", None)
        if not callable(lister) or pid is None or root is None or path is None:
            return None
        try:
            apps = lister()
        except Exception:
            return None
        attached = [app for app in apps if app.get("pid") == pid]
        if AccessibilityInventoryError.for_unread(attached) is not None:
            return None
        for app in attached:
            for top_level in app.get("top_levels") or []:
                if isinstance(address, Mapping) and address:
                    found = top_level.get("a11y_address") == dict(address)
                else:
                    found = (top_level.get("atspi_root") == root
                             and list(top_level.get("atspi_path") or []) == list(path))
                if found and (title is None or top_level.get("title") == title):
                    return True
        return False

    def _frame_dismissal_proof(
        self, entry: Dict[str, Any], observation: Mapping[str, Any], still: set
    ) -> Optional[str]:
        """How a frame-binding dismissal is proved, or ``None`` (not proved).

        ``"dialog_gone"``: the bound frame was read again - a walk that
        returned nodes and no tree error - and no longer shows the dialog.
        ``"bound_window_closed"``: the bound frame was the dialog and has
        left the accessibility registry. A walk that failed, or returned
        nothing while the frame is still registered (or the registry could
        not be read), proves neither: the press was sent, so the entry is
        ``unknown``, never dismissed.
        """
        if _dialog_identity(entry) in still:
            return None
        if _observation_read_the_window(observation):
            return "dialog_gone"
        registered = self._bound_frame_registered_after_close()
        if registered is False:
            return "bound_window_closed"
        entry["error"] = (
            "the dialog's button was pressed, but the bound window could not be read again "
            + ("and is still registered" if registered else "and the accessibility registry could not be read")
            + ", so the dismissal is unverified; observe before deciding"
        )
        entry["outcome"] = "unknown"
        return None

    def _bound_frame_registered_after_close(self) -> Optional[bool]:
        """``_bound_frame_registered``, waiting out the registry's lag.

        A toplevel leaves the accessibility registry a beat after the
        button that closed it is accepted, so a ``True`` is read again for
        up to 1.5 s. ``False`` is the only proof of absence; ``None`` (the
        registry could not be read) never is.
        """
        registered: Optional[bool] = None
        for _ in range(6):
            invalidate = getattr(self.backend, "invalidate_caches", None)
            if callable(invalidate):
                try:
                    invalidate()
                except Exception:
                    pass
            registered = self._bound_frame_registered()
            if registered is False:
                return False
            time.sleep(0.25)
        return registered

    def note_bound_window_closed(self, result: Dict[str, Any]) -> None:
        """Say so when an action closed the window this session is bound to.

        Clicking Save in a dialog bound as a frame closes the very window
        the session reads through. The reply's window block then still
        described the dialog, so a model read "unchanged", sent its next
        chord into a binding with no window behind it, and spent calls
        finding its editor again. A dialog that is a window of its own
        (GTK 3, Qt) bound by its window_id loses its window the same way:
        the binding goes stale and its observation is refused. For a frame
        binding only an action whose effects closed a window is checked, and
        absence is proved by the accessibility registry; for a native one,
        only a binding already stale is checked, and a fresh read of its
        window proves the absence. Other replies pay nothing, and nothing is
        inferred from the effects. ``next`` offers the latest attach this
        session held before the current one that names another window still
        standing (:meth:`_attach_still_standing`) - the caller's own earlier
        request, re-checked in full when sent; the tool binds nothing itself.
        When none stands and the closed window's application shows no window
        any more, ``next`` says it quit and how to launch it again: Mousepad
        quits when its last tab closes.
        """
        effects = result.get("effects")
        submit = result.get("submit")
        if not isinstance(effects, Mapping) and isinstance(submit, Mapping):
            # ``type`` with ``submit`` carries the submitting action's own reply.
            submitted = submit.get("result")
            effects = submitted.get("effects") if isinstance(submitted, Mapping) else None
        saved = False
        if getattr(self.backend, "_window_id", None) is not None:
            native = self._closed_native_window()
            if native is None and _refused_as_unmapped(result.get("observation")):
                native = self._hidden_native_window()
            if native is None:
                return
            # A save dialog that is a window of its own (Qt's, GTK 3's) is
            # read from the scene of the observation before it closed.
            saved = self._scene_dialog_offers_save(native)
        else:
            if getattr(self.backend, "_atspi_root", None) is None:
                return
            if not isinstance(effects, Mapping) or not effects.get("windows_closed"):
                return
            if self._bound_frame_registered_after_close() is not False:
                return
        result["bound_window_closed"] = True
        history = list(getattr(self, "_attach_history", ()) or ())
        current = history[-1] if history else {}
        previous = next(
            (standing for standing in (
                self._attach_still_standing(dict(entry))
                for entry in reversed(history[:-1])
                if not _attaches_the_same_window(entry, current))
             if standing is not None),
            None,
        )
        if previous is not None:
            result["next"] = {
                "command": "attach",
                "attach": previous,
                "reason": (
                    "the attached window closed with this action; this is the "
                    "attach you held before it, with that window's current "
                    "title, and attaching re-checks it in full"
                ),
            }
        else:
            pid = (getattr(self.backend, "_native_window_pid", None)
                   or getattr(self.backend, "_atspi_pid", None))
            result["next"] = {
                "command": "windows",
                "reason": (
                    f"the attached window closed with this action, and its application "
                    f"(pid {pid}) shows no window any more: it has quit. To open a file "
                    "in it again, launch it with attach {exe, arguments: [the file's "
                    "path], pair: true} beside your mode; windows lists what is still "
                    "open"
                    if self._application_gone(pid) else
                    "the attached window closed with this action; only an "
                    "explicit attach binds another window"
                ),
            }
        if saved or (isinstance(effects, Mapping) and _closed_a_save_chooser(effects)):
            result["next"]["then"] = _saved_file_read_route(
                self._application_shortcuts(), self._shortcut_owner_name()
            )

    def _attach_still_standing(self, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """An earlier attach request as it can be sent now, or ``None`` when
        the window it names is gone.

        A request by window_id stands while that window is listed, and is
        offered with the window's title as it is now: a Save As renames the
        window it came from, and attach checks the title it is given. A
        request by frame stands until its application is read registering no
        such frame under that title: a Mousepad run closed the editor long
        after its Save dialog had closed, and the reply offered the dialog's
        attach. An unreadable registry proves nothing either way.
        """
        if entry.get("window_id") is not None:
            title = self._native_window_title(entry["window_id"])
            if title is None:
                return None
            return {**entry, "title": title} if "title" in entry else entry
        if entry.get("atspi_root") is not None and entry.get("atspi_path") is not None:
            registered = self._frame_registered(
                entry.get("pid"), entry["atspi_root"], entry["atspi_path"],
                title=entry.get("title"),
            )
            if registered is False:
                return None
        return entry

    def _application_gone(self, pid: Any) -> bool:
        """Whether application ``pid`` shows no window any more: the
        accessibility registry lists no application of that pid and the
        desktop list no window of it. Any read that fails proves nothing."""
        apps = getattr(self.backend, "_available_atspi_apps", None)
        windows = getattr(self.backend, "list_desktop_windows", None)
        if pid is None or not callable(apps) or not callable(windows):
            return False
        try:
            if any(app.get("pid") == pid for app in apps()):
                return False
            return not any(row.get("pid") == pid for row in windows())
        except Exception:
            return False

    def _closed_native_window(self) -> Optional[Any]:
        """The bound native window, when the exact binding went stale over it
        and it is gone; ``None`` otherwise.

        A stale binding is the session's own record that its window stopped
        answering; a fresh read that finds the window ``absent`` proves it
        closed. An ``inconclusive`` read proves nothing.
        """
        state = self.exact_binding_state() or {}
        native = state.get("native_id")
        if state.get("status") != "stale" or native is None:
            return None
        liveness = getattr(self.backend, "native_window_liveness", None)
        if not callable(liveness) or liveness(native) != "absent":
            return None
        return native

    def _hidden_native_window(self) -> Optional[Any]:
        """The bound native window, when its application took it off the
        screen without destroying it; ``None`` otherwise.

        GTK hides a file chooser that Cancel closed: the X window stays,
        unmapped, and the binding to it stays live. The backend proves the
        window withdrawn (unmapped, and held by no window manager as
        minimized); a frame of it that the accessibility registry still
        lists says it is not gone. Asked only after an observation was
        refused for an unmapped surface.
        """
        native = (self.exact_binding_state() or {}).get("native_id")
        withdrawn = getattr(self.backend, "native_window_withdrawn", None)
        if native is None or not callable(withdrawn) or withdrawn(native) is not True:
            return None
        if self._bound_frame_registered_after_close() is True:
            return None
        return native

    def _bound_window_gone(self, observation: Any) -> Optional[Any]:
        """The bound native window, when the observation after an action was
        refused because that window no longer exists, or is no longer on the
        screen, and a fresh read proves it gone; ``None`` otherwise."""
        if not isinstance(observation, Mapping):
            return None
        if observation.get("error") == "exact_binding_stale":
            return self._closed_native_window()
        if _refused_as_unmapped(observation):
            return self._hidden_native_window()
        return None

    def _scene_dialog_offers_save(self, window_id: Any) -> bool:
        """Whether the scene lists a dialog on native window ``window_id``
        with a Save button."""
        for node in ((self.scene or {}).get("nodes") or {}).values():
            if not isinstance(node, dict) or str(node.get("window_id")) != str(window_id):
                continue
            descriptor = node.get("dialog")
            if isinstance(descriptor, dict) and any(
                isinstance(button, dict)
                and str(button.get("label") or "").strip().casefold() == "save"
                for button in descriptor.get("buttons") or ()
            ):
                return True
        return False

    def note_active_external_modal(self, result: Dict[str, Any]) -> None:
        """Offer the attach of the focused modal dialog outside this binding.

        A portal file chooser is a window of another process. The reply of
        the Save As press listed it with its attach object, and 16 of 90
        DeepSeek save-copy runs still spent a call on windows, find or
        observe before attaching to it. Only a reply whose own observation
        names exactly one focused external modal with an attach object gets
        it, and only when the reply carries no other ``next``; attaching
        re-checks that window in full, and the tool binds nothing itself.
        """
        if result.get("next") is not None or result.get("status") == "refused":
            return
        observation = result.get("observation")
        modal = observation.get("active_modal") if isinstance(observation, Mapping) else None
        attach = modal.get("attach") if isinstance(modal, Mapping) else None
        if not isinstance(attach, Mapping):
            return
        owner = modal.get("app_name") or "another process"
        result["next"] = {
            "command": "attach",
            "arguments": {**copy.deepcopy(dict(attach)), "platform": self._navigation_brief_platform()},
            "reason": (
                f"{modal.get('title')!r} is the focused modal dialog now, a window "
                f"of {owner} outside this binding: its controls are reached by "
                "attaching to it"
            ),
        }

    def note_followed_dialog_window(
        self,
        result: Dict[str, Any],
        window_before: Any,
        mode: Optional[str] = None,
    ) -> None:
        """Offer the paired attach of a dialog window the action's observation
        followed.

        Observation follows a dialog that is a window of its own (GTK 3, Qt)
        and holds that window natively, without a frame, so its controls are
        refused as targets until a paired attach. FeatherPad's Save As reply
        listed its Save dialog with the one-call save and offered no attach:
        in all 5 DeepSeek runs the next call was a ``type`` into the dialog's
        ``name_field``, refused or unmatched, 1 to 3 calls before the paired
        attach the refusal suggested. Only a reply that moved the binding to
        another native window gets it, when targets there are refused, the
        observation lists one frame for that window, and the reply carries
        no other ``next``; the tool binds nothing itself.
        """
        if result.get("next") is not None or result.get("status") == "refused":
            return
        window_after = getattr(self.backend, "_window_id", None)
        if window_before is None or window_after is None or str(window_after) == str(window_before):
            return
        if _current_window_ownership_gap(self.backend) is None:
            return
        offer = _ownership_target_refusal_next(self.backend, self.scene, mode=mode)
        attach = offer.get("attach")
        if not isinstance(attach, Mapping):
            return
        title = attach.get("title") or "the dialog"
        offer["reason"] = (
            f"the observation followed {title!r}, a window of its own, and holds "
            "it without its frame: its controls are refused as targets on this "
            f"binding until this attach pairs them. {offer['reason']}"
        )
        result["next"] = offer

    def _native_window_title(self, window_id: Any) -> Optional[str]:
        """The listed title of native window ``window_id``, or ``None``.

        Read from the desktop list: a frame binding's own list holds only
        the bound application (the portal, for a Save dialog).
        """
        lister = getattr(self.backend, "list_desktop_windows", None)
        if not callable(lister):
            lister = getattr(self.backend, "list_windows", None)
        if not callable(lister):
            return None
        try:
            rows = lister()
        except Exception:
            return None
        titles = [
            row.get("title") for row in rows or ()
            if isinstance(row, Mapping) and str(row.get("window_id")) == str(window_id)
        ]
        if len(titles) != 1 or not isinstance(titles[0], str) or not titles[0]:
            return None
        return titles[0]

    def _dismiss_scene_dialog(
        self, entry: Dict[str, Any], dialog: Mapping[str, Any], pressed: Dict[str, str]
    ) -> None:
        """Dismiss a dialog of the exactly bound AT-SPI frame through its own button.

        A frame binding claims no native window, so the Escape a native
        binding sends has no route. The dialog is inside the bound frame (or
        is that frame), so its own non-destructive button - ``Cancel``, else
        ``Close``, and never a decision - is an effect on the recipient this
        operation was admitted for. The button is the node the issuer bound
        at admission (``_bind_recover_dismissals``): the worker proves its
        position and object instance and refuses anything else, so a dialog
        that appeared after the last observation is not pressed blind.
        ``pressed`` maps a dialog scope to the press already made for it: a
        chooser widget and the chooser dialog around it are one dismissal.
        """
        found = _dialog_dismissal_button(self.scene, dialog.get("node_id"))
        scope = found.get("scope")
        if scope is not None and scope in pressed:
            entry["method"] = pressed[scope]
            return
        button, label = found.get("button"), found.get("label")
        if not button:
            entry["error"] = (
                (f"this dialog shows {found['ambiguous']} {label} buttons, not exactly one"
                 if found.get("ambiguous") else
                 "this dialog shows no " + "/".join(_NATIVE_DISMISS_BUTTONS) + " button")
                + "; the bound AT-SPI frame has no keystroke route (keyboard input needs a "
                "native window), so act on the dialog's own buttons"
            )
            return
        selector = self._bound_node_selector("click", {"target": button}, button)
        refused: List[BaseException] = []

        def press() -> Any:
            try:
                return self.backend.click(**selector)
            except AuthorityRefusedError as exc:
                refused.append(exc)
                raise

        ok, method = self._recover_step(entry, f"dialog {label}", press)
        if ok:
            entry["method"] = f"native_click:{label}:{method}"
            if scope is not None:
                pressed[scope] = entry["method"]
        elif refused and entry.get("outcome") != "unknown":
            entry["error"] = (
                f"{entry.get('error')}; nothing was pressed - the dialog's {label} button must be "
                "in the observation this recover was admitted on: observe, then recover again"
            )

    def _recover_exact_bound(self) -> bool:
        state = getattr(self, "exact_binding_state", None)
        return bool(callable(state) and state() is not None)

    def _recover_attached(self) -> bool:
        """Whether the session holds an attachment recover must protect: a
        native execution surface, an exact AT-SPI frame, or an attached
        process (the same pid the toplevel fold reads). A session that never
        attached anything has none."""
        surface_of = getattr(self, "_execution_surface_id", None)
        if callable(surface_of) and surface_of() is not None:
            return True
        backend = self.backend
        if getattr(backend, "_atspi_pid", None) or getattr(backend, "_pid", None):
            return True
        return self._frame_binding() is not None

    def _recover_may_dismiss(
        self,
        window: Mapping[str, Any],
        *,
        scoped: bool,
        live_by_id: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> Optional[str]:
        """Why recover may not visit, dismiss or close ``window``, or ``None``.

        An explicitly named ``recover(window_id=...)`` target carries scoped
        authority for this operation. Anything else needs a link to the
        attachment: under an exact binding, fresh native lineage to the bound
        window; without one, an owner chain in this inventory to one of the
        attachment's own windows (:meth:`_owned_by_attachment`). Focus, the
        same process, a title, modality or a dialog role are not a link,
        and a windowless (AT-SPI-only) row has
        no native owner link at all. A session that never attached anything
        has no attachment to protect and dismisses as before.
        """
        exact = self._recover_exact_bound()
        if not exact and not self._recover_attached():
            return None
        bound = "the exactly bound window" if exact else "the attached window"
        if window.get("window_id") is None:
            return f"no native owner link to {bound}; attach it explicitly to dismiss it"
        if scoped:
            return None
        if exact:
            linked = bool(self._surface_authorized(window.get("window_id")))
        else:
            owned = getattr(self, "_owned_by_attachment", None)
            linked = bool(callable(owned) and owned(window, live_by_id or {}))
        if linked:
            return None
        return f"not owned by {bound}; recover(window_id=...) dismisses it explicitly"

    def _observe_after_dispatch(self, **kwargs: Any) -> Dict[str, Any]:
        """The observation that follows a dispatched operation.

        An exact-binding refusal here is an *observation* failure: the
        operation before it already ran, so it must not turn the whole
        response into a not-applied refusal. Returned in the observation's
        place, beside the operation's own result.
        """
        from .session_exact_binding import ExactBindingRefused

        try:
            return self.observe(**kwargs)
        except ExactBindingRefused as exc:
            return {
                "status": "refused",
                "outcome": "not_applied",
                "error": exc.code,
                "refusal": exc.refusal,
                "scope": "observation",
            }

    def _recover_observation(self, verbosity: Optional[str]) -> Dict[str, Any]:
        """recover's observation, or the exact-binding refusal in its place.

        A scoped ``recover(window_id=Y)`` may run while the binding is stale;
        its observation must then not read whatever survives as the bound
        window.
        """
        from .session_exact_binding import ExactBindingRefused

        try:
            return self.observe(label="recover", verbosity=verbosity)
        except ExactBindingRefused as exc:
            return {
                "status": "refused",
                "outcome": "not_applied",
                "error": exc.code,
                "refusal": exc.refusal,
            }

    def _recover_step(
        self, entry: Dict[str, Any], what: str, step: Callable[[], Any]
    ) -> Tuple[bool, Any]:
        """Run ONE effectful recovery step under the operation's I2 rule.

        ``recover`` is one operation under one grant, not
        a loop of independent ones. Once any of its steps is unresolved - it
        raised after dispatch, or returned beside a ``may_have_applied`` row -
        the operation is mutation-terminal (the guard latches it), and no
        later step runs under that grant, whichever dialog, window or anchor
        it would address. A step that failed cleanly (refused, declined,
        nothing dispatched) leaves the operation as it was, so the next
        dialog may still be dismissed. Every effectful recover step goes
        through here; reads (inventory, observation) do not need to.

        Returns ``(True, value)`` when the step ran and returned, else
        ``(False, None)`` with ``entry["error"]`` - and ``entry["outcome"]``
        ``unknown`` when this step left the operation unresolved, or
        ``entry["attempted"]`` ``False`` when the operation was already
        terminal and nothing was sent.
        """
        from .platform import authority as _authority

        restriction = _authority.execution_restriction()
        if restriction is not None:
            entry["error"] = str(_authority.restriction_refusal(restriction, what))
            entry["attempted"] = False
            return False, None
        close_block = uncertain_close_block()
        if close_block is not None:
            # This operation's own close request may have reached its window.
            # No later effect runs under it - not another dialog's dismissal,
            # not a re-anchor activation - whether or not a grant latched it.
            entry["error"] = close_block
            entry["attempted"] = False
            return False, None
        watermark = _authority.effect_watermark()
        try:
            value = step()
        except Exception as exc:
            try:
                _authority.stop_if_uncertain_since(watermark, exc, what)
            except Exception as uncertain:
                # `stop_if_uncertain_since` raises only for an uncertain step
                # - latched first - and re-raises the step's own exception
                # when that exception says `unknown`/`applied`: a
                # `WorkerError(outcome="unknown")` is a `PlatformError`, not
                # an `InputError`, and used to escape recover with every
                # earlier dismissal's entry.
                entry["error"] = str(uncertain)
                entry["outcome"] = "unknown"
                return False, None
            entry["error"] = str(exc)
            return False, None
        unresolved = _authority.unresolved_since(watermark)
        if unresolved:
            kinds = ", ".join(sorted({str(row.get("kind")) for row in unresolved}))
            _authority.restrict_execution(f"{what}: {kinds} returned unacknowledged")
            entry["outcome"] = "unknown"
        return True, value

    def _dismiss_native_dialog(
        self,
        entry: Dict[str, Any],
        attach: Mapping[str, Any],
        anchor: Mapping[str, Any],
    ) -> None:
        """Dismiss one native (AT-SPI-only) dialog through its own button.

        No keystroke or close_window reaches a native dialog here, so the
        mechanical equivalent of Escape is the dialog's non-destructive
        dismiss button, pressed as a native AT-SPI action by exact name:
        ``Cancel``, else ``Close``. Nothing else is ever pressed; a dialog
        without either stays remaining with the reason. The backend is
        switched to the dialog for the press and back to the session's
        window afterwards, whether or not the press succeeded - by an
        effectful re-anchor normally, and by restoring the binding alone
        (no activation) once the operation is mutation-terminal.
        """
        # A terminal operation does not even attach to the next
        # dialog - attaching can activate a window.
        restriction = _operation_restriction()
        if restriction is not None:
            from .platform import authority as _authority

            entry["error"] = str(_authority.restriction_refusal(restriction, "native dialog dismissal"))
            entry["attempted"] = False
            return
        # An exact AT-SPI frame binding is an identity, not a search: its
        # position can pass to a same-titled sibling once the frame closes.
        # Snapshot it before the dialog attach
        # and restore it afterwards, pin included, so a stale binding stays
        # stale instead of being re-found as the sibling.
        pinned: Optional[Dict[str, Any]] = None
        baseline: Optional[Dict[str, Any]] = None
        snapshot_binding = getattr(self.backend, "_snapshot_binding", None)
        if callable(snapshot_binding):
            snapshot = snapshot_binding()
            if isinstance(snapshot, dict):
                baseline = snapshot
                if anchor.get("window_id") is None and snapshot.get("_atspi_frame_address"):
                    pinned = snapshot
        selector = {
            key: attach[key]
            for key in ("title", "pid", "atspi_root", "atspi_path")
            if attach.get(key) is not None
        }
        # The protected region starts before find_window: the temporary
        # attach itself replaces the binding (and its pin) before it can
        # raise, including CancelledError/KeyboardInterrupt, which the
        # `except Exception` below deliberately does not catch. The finally
        # restores the pinned binding once on every exit, then lets any
        # interruption propagate.
        attached = False
        try:
            attached, _ = self._recover_step(
                entry, "native dialog attach", lambda: self.backend.find_window(**selector))
            if not attached:
                if entry.get("attempted") is not False:
                    entry["error"] = f"native dialog attach failed: {entry.get('error')}"
                return
            failures: List[BaseException] = []
            for label in _NATIVE_DISMISS_BUTTONS:
                # At operation scope: a dismissal click
                # that may have applied ends the cascade AND the operation -
                # clicking the next button, or the next dialog's, over it
                # could act on whatever the first one exposed.
                entry.pop("error", None)

                def press(label: str = label) -> Any:
                    try:
                        return self.backend.click(name=label, role="button")
                    except AuthorityRefusedError as exc:
                        failures.append(exc)
                        raise

                ok, method = self._recover_step(entry, f"native dialog {label}", press)
                if ok:
                    entry["method"] = f"native_click:{label}:{method}"
                    break
                if entry.get("outcome") == "unknown" or entry.get("attempted") is False:
                    break
            else:
                if failures:
                    # The button was never searched for: the effect authority
                    # refused the press. Saying the dialog "exposes no
                    # Cancel/Close button" would be a statement about a dialog
                    # nobody was allowed to touch (a portal chooser whose
                    # Cancel was showing and enabled).
                    entry["error"] = (
                        "this operation's authority is bound to the attached window and does "
                        "not extend to this dialog, so its "
                        + "/".join(_NATIVE_DISMISS_BUTTONS)
                        + f" was not pressed ({failures[0]}); attach the dialog explicitly, "
                        "then recover dismisses it"
                    )
                else:
                    entry["error"] = (
                        "native dialog exposes no "
                        + "/".join(_NATIVE_DISMISS_BUTTONS)
                        + " button; attach to it and use its buttons"
                    )
        finally:
            if pinned is not None:
                self._restore_pinned_binding(pinned)
            elif attached:
                if _operation_restriction() is not None and baseline is not None:
                    # The binding goes back; the window is not activated.
                    self._restore_pinned_binding(baseline)
                    entry["reanchor"] = "binding_restored_without_activation"
                else:
                    self._reanchor(anchor, entry)

    def _restore_pinned_binding(self, snapshot: Dict[str, Any]) -> None:
        """Put back the exact frame binding; never re-derive it by search.

        Resolver caches are dropped, not restored, so the next read proves
        the pin against the live registry (and refuses if it is gone).
        """
        self.backend._restore_binding(
            {
                **snapshot,
                "_app_accessible": None,
                "_app_accessibles": None,
                "_walk_cache": None,
                "_scene_tree_cache": {},
            }
        )

    def _held_binding(self) -> Optional[Dict[str, Any]]:
        """The backend's own binding record, when it can snapshot one."""
        snapshot = getattr(self.backend, "_snapshot_binding", None)
        held = snapshot() if callable(snapshot) else None
        return held if isinstance(held, dict) else None

    def _keep_paired_frame(self) -> None:
        """Put a paired binding's frame back once the backend is on its window again.

        Selecting a native window adopts it afresh, and adoption clears the
        frame pinned beside it. Every way back to the bound window - recover's
        activation before an in-window Escape, its re-anchors and the surface
        restored after a visit, an act's visit that names the window or the
        restore after it, synchronization returning from a closed dialog
        window - left a paired binding native-only, so the next find was
        refused (``window_ownership_ambiguous``) with nothing in any reply to
        say why. The record the paired attach took (``_paired_binding``)
        goes back as it was, never re-derived by search.
        """
        before = getattr(self, "_paired_binding", None)
        if not before:
            return
        now = self._held_binding()
        if (now is None or str(now.get("_window_id")) != str(before.get("_window_id"))
                or now.get("_atspi_root") is not None):
            return
        self._restore_pinned_binding(dict(before))

    def _reanchor(self, anchor: Mapping[str, Any], entry: Dict[str, Any]) -> None:
        """Return the backend to the session's window, as one effectful
        recovery step: it runs through :meth:`_recover_step`, so
        an activation that may have applied latches the operation and marks
        ``entry`` ``unknown`` before control returns to the dismissal loop -
        it is never reduced to an error string the loop reads past."""
        if anchor.get("window_id") is not None:
            def step() -> Any:
                return self.backend.switch_window(window_id=anchor["window_id"])
        elif isinstance(anchor.get("attach"), Mapping):
            selector = {
                key: value
                for key, value in anchor["attach"].items()
                if key in {"title", "pid", "atspi_root", "atspi_path"}
                and value is not None
            }

            def step() -> Any:
                return self.backend.find_window(**selector)
        else:
            entry["reanchor_error"] = "session window has neither a window id nor a native selector"
            return
        reanchored: Dict[str, Any] = {}
        ok, _ = self._recover_step(reanchored, "recover: re-anchor", step)
        if not ok:
            entry["reanchor_error"] = reanchored.get("error")
        if reanchored.get("outcome") == "unknown":
            entry["outcome"] = "unknown"


    @in_dispatch_scope
    @publishes_dispatch_verdict
    def recover(
        self,
        *,
        dismiss: bool = True,
        close: bool = False,
        max_dismiss: int = 3,
        window_id: Optional[Any] = None,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Re-sync, dismiss unexpected dialogs, re-observe (:meth:`_recover_impl`).

        Owns the scoped-visit cleanup itself, whatever the entry point (the
        JSON dispatcher or a direct call): on an exception, cancellation or
        interrupt a surface left without the exact binding's authority
        returns to the live bound window before the exception propagates.
        The dismissal itself (Escape, close, a native Cancel) is an effect
        of this operation's grant; nothing here confers authority on the
        window it names.
        """
        if (refused := pending_close_refusal(self, "recover", {
            "window_id": window_id, "dismiss": dismiss, "close": close,
        })) is not None:
            return refused
        # One operation: a close dismissal whose outcome is unresolved makes
        # everything that follows in THIS recover send nothing - later
        # dialogs' dismissals, the re-anchor, and the exact-surface cleanup
        # below (see ``uncertain_close_block``). A new `recover` is a new
        # operation with its own grant.
        with close_single_shot():
            try:
                return self._recover_impl(
                    dismiss=dismiss,
                    close=close,
                    max_dismiss=max_dismiss,
                    window_id=window_id,
                    verbosity=verbosity,
                )
            except BaseException:
                restore = getattr(self, "_restore_exact_surface", None)
                if callable(restore):
                    restore(only_unauthorized=True)
                self._keep_paired_frame()
                raise

    def _recover_impl(
        self,
        *,
        dismiss: bool = True,
        close: bool = False,
        max_dismiss: int = 3,
        window_id: Optional[Any] = None,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Mechanically re-sync, dismiss unexpected dialogs, and re-observe.

        A dialog is *unexpected* when it was not seen by any previous
        observation in this session and it is modal, owned by another window
        (``transient_for``), or newly focused. Detection is not authority:
        with an attachment, recover visits (activates), dismisses or closes
        only a window whose owner chain reaches the attachment
        (:meth:`_recover_may_dismiss`); every other detected window - a
        focused survivor or sibling, an unowned modal, an AT-SPI-only
        toplevel - is reported with the reason and left untouched. Passing
        ``window_id`` skips the heuristics and targets exactly that window,
        even a known one. With ``dismiss=False`` the command only detects and
        reports. The result never raises for partial recovery: ``recovered``
        is false while any detected dialog remains. After a ``close``
        dismissal the backend is switched back to the window the session
        started from, so its window handle never points at a destroyed
        dialog.

        The window inventory is not the only place a dialog lives. A GTK4
        alert is drawn inside its host window and a portal chooser is a
        native window with no inventory id, so neither is ever a window
        row; both are dialogs in the observation this command returns. An
        in-window alert is dismissed with Escape on its host (never
        ``close_window``, which would close the host). A native dialog has
        no keystroke or close route here, so it is dismissed through its
        own ``Cancel`` (else ``Close``) button as a native action, and
        reported remaining with its ``attach`` selector when it has
        neither. ``recovered`` answers to the final observation: it is
        never true while that observation lists a dialog (proven
        model-free).
        """
        # Direct-call parity with process()'s mutation invalidation
        # (pinned by test_recover_lists_windows_fresh_after_observe):
        # recover must not observe through a cached window inventory.
        self._windows_inventory_ts = 0.0
        known_before = {
            key
            for key, window in self.known_windows.items()
            if window.get("present", True)
        }
        anchor = self._current_window()
        anchor_key = str(
            anchor.get("window_id")
            or anchor.get("handle")
            or anchor.get("title")
            or "unknown"
        )
        # Synchronization follows an owner link only: never an unowned modal
        # recovery would acquire - and activate - because it holds focus in
        # the same process.
        self._sync_active_window()

        list_windows = getattr(self.backend, "list_windows", None)
        windows = list(list_windows() if list_windows else [])
        # On native Wayland the backend's lister returns the attached window
        # alone (backends/linux/windows.py:1450), so a sibling toplevel is
        # invisible to every heuristic below however plainly it advertises
        # itself. The AT-SPI inventory is the same evidence the lost-ack
        # reconciliation trusts: fold in this process's other toplevels,
        # carrying the `attach` a native dismissal needs. Measured
        # model-free on FeatherPad's unsaved-changes alert, which `windows`
        # lists as role dialog while `recover` reported recovered.
        # A toplevel whose title an inventory row already carries is that
        # row's own frame - on X11 every listed window is also an AT-SPI
        # toplevel - not another window: folding it in again made one dialog
        # two candidates, and the windowless copy (no native owner link)
        # stayed "remaining" after the real one was dismissed.
        listed = {str(row.get("title") or "") for row in windows}
        for row in self._attached_toplevel_inventory() or []:
            if str(row.get("title") or "") in listed:
                continue
            attach = {
                "title": row.get("title"),
                "pid": row.get("pid"),
                "atspi_root": row.get("atspi_root"),
                "atspi_path": list(row.get("atspi_path") or []),
            }
            windows.append({
                "window_id": None,
                "title": row.get("title"),
                "role": row.get("role"),
                "modal": bool(row.get("modal")),
                "focused": False,
                "transient_for": None,
                "attach": attach,
                "source": "attached_toplevel_inventory",
            })

        if window_id is not None:
            candidates = [
                window
                for window in windows
                if str(window.get("window_id")) == str(window_id)
            ]
            dialogs = [(window, "explicit") for window in candidates]
        else:
            scene_window_ids = {
                str(node.get("window_id"))
                for node in (self.scene or {}).get("nodes", {}).values()
                if node.get("window_id") is not None
            }
            dialogs = []
            for window in windows:
                key = str(
                    window.get("window_id")
                    or window.get("handle")
                    or window.get("title")
                    or "unknown"
                )
                if key in known_before or key == anchor_key:
                    continue
                in_scene = key in scene_window_ids
                reasons = []
                if window.get("modal"):
                    reasons.append("modal")
                if window.get("transient_for") is not None:
                    reasons.append("transient")
                if window.get("focused"):
                    reasons.append("focused")
                if window.get("override_redirect") and not in_scene:
                    reasons.append("override_redirect")
                if not in_scene and not (window.get("title") or "").strip():
                    reasons.append("orphan")
                if str(window.get("role") or "").lower() == "dialog":
                    # A toplevel that calls itself a dialog is unexpected on
                    # its own evidence. FeatherPad's unsaved-changes alert
                    # advertises no modal, transient_for or focused flag, so
                    # the three heuristics above all pass it over while
                    # `windows` lists it and the session had just named it
                    # (probe-4, model-free).
                    reasons.append("dialog_role")
                if reasons:
                    dialogs.append((window, "+".join(reasons)))

        closing_ids = {str(window.get("window_id")) for window, _ in dialogs}
        live_by_id = {
            str(window.get("window_id")): window
            for window in windows
            if window.get("window_id") is not None
        }
        anchor_id = anchor.get("window_id")
        reanchor_id = (
            anchor_id
            if anchor_id is not None and str(anchor_id) not in closing_ids
            and pending_close_recipient(self) is None
            else None
        )
        entries: List[Dict[str, Any]] = []
        cap = max(0, int(max_dismiss))
        attempts = 0
        # Without an exact binding the surface is the attachment: every
        # window this loop switches to is a visit that ends where it began.
        unbound_visit = getattr(self, "_unbound_visit_snapshot", None)
        visit = unbound_visit() if callable(unbound_visit) else None
        visited: set = set()
        for window, reason in dialogs:
            entry: Dict[str, Any] = {
                "window_id": window.get("window_id"),
                "title": window.get("title"),
                "reason": reason,
                "method": None,
                "dismissed": False,
            }
            refusal = (
                self._recover_may_dismiss(
                    window, scoped=window_id is not None, live_by_id=live_by_id
                )
                if dismiss and attempts < cap
                else None
            )
            if refusal is not None:
                # A window with no link to the attachment stays discoverable;
                # recover never visits (activates), dismisses or closes it -
                # whether it holds focus or shares the attached process.
                entry["error"] = refusal
                entries.append(entry)
                continue
            if dismiss and attempts < cap:
                attach = window.get("attach")
                native_row = (
                    window.get("window_id") is None and isinstance(attach, Mapping)
                )
                if native_row and close:
                    # close=True? Then this row is not dismissible here: it
                    # has no window to remove, and its only route is its own
                    # Cancel/Close button. Nothing is pressed (close=False
                    # keeps that ordinary dialog dismissal).
                    entry["reason"] = f"{reason}+native"
                    entry["attach"] = dict(attach)
                    entry["error"] = _NO_NATIVE_CLOSE
                    entry["attempted"] = False
                    entry["close_outcome"] = "not_applied"
                    entries.append(entry)
                    continue
                attempts += 1
                if native_row:
                    # Native Wayland rows carry no inventory id, so there is
                    # no window to switch to and no keystroke route. The
                    # dialog is dismissed through its own Cancel (else
                    # Close) as a native action, never a decision button.
                    entry["reason"] = f"{reason}+native"
                    entry["attach"] = dict(attach)
                    self._dismiss_native_dialog(entry, attach, anchor)
                    entries.append(entry)
                    continue
                # A scoped recover names its window explicitly; the dismissal
                # it sends is an effect the operation's grant lists (window
                # close or a global Escape - best-effort only, claiming no
                # recipient), never a permission this naming confers. Each
                # effectful step runs under the operation's I2 rule:
                # once one is unresolved, the rest - this
                # dialog's and every later dialog's - are not sent.
                visited.add(window.get("window_id"))
                switched, _ = self._recover_step(
                    entry, "recover: switch to the dialog",
                    lambda window=window: self.backend.switch_window(window_id=window.get("window_id")))
                if switched and close:
                    closed, _ = self._recover_step(
                        entry, "recover: close_window",
                        lambda: self.backend.close_window())
                    if entry.get("outcome") == "unknown":
                        # The close may have reached the dialog and its
                        # removal is unconfirmed: it is not a dismissal, and
                        # nothing further is sent under this operation.
                        entry["close_outcome"] = "unknown"
                        note_uncertain_close("recover: close_window")
                    elif closed:
                        entry["method"] = "close_window"
                    elif entry.get("attempted") is not False:
                        # Proven not sent: the desktop is untouched, so the
                        # next dialog (if any) may still be dismissed. (A step
                        # the terminal operation never ran is not this one's
                        # verdict to give; its ``error`` says nothing ran.)
                        entry["close_outcome"] = "not_applied"
                elif switched:
                    ok, method = self._recover_step(
                        entry, "recover: Escape", lambda: self.backend.press_key(key="Escape"))
                    if ok:
                        entry["method"] = method
                if (
                    entry["method"] == "close_window"
                    and "error" not in entry
                    and reanchor_id is not None
                ):
                    # The visited surface closed; re-anchor on the window
                    # the session started from so
                    # later commands (observe, brief) see a live window. It
                    # activates that window, so it is an effectful step too.
                    reanchored: Dict[str, Any] = {}
                    self._recover_step(
                        reanchored, "recover: re-anchor after close",
                        lambda: self.backend.switch_window(window_id=reanchor_id))
                    if reanchored.get("outcome") == "unknown":
                        entry["reanchor_error"] = reanchored.get("error")
                        entry["outcome"] = "unknown"
            entries.append(entry)
        # A scoped visit ends on the bound window; it never becomes the binding.
        restore_surface = getattr(self, "_restore_exact_surface", None)
        if callable(restore_surface):
            restore_surface()
        # Nor, without a binding, does any window this loop visited.
        end_visit = getattr(self, "_end_unbound_visit", None)
        if callable(end_visit):
            end_visit(visit, visited)
        # And a paired binding comes back paired.
        self._keep_paired_frame()

        if dismiss and entries:
            remaining_windows = list_windows() if list_windows else []
            self._reconcile_windows(remaining_windows)
            remaining_ids = {
                str(window.get("window_id")) for window in remaining_windows
            }
            for entry in entries:
                if (entry.get("method") and "error" not in entry
                        and entry.get("window_id") is not None):
                    entry["dismissed"] = (
                        str(entry["window_id"]) not in remaining_ids
                    )

        observation = self._recover_observation(verbosity)
        # A native row carries `window_id: None`, so the id-keyed check above
        # cannot speak for it: it would collide with the window the dialog
        # was dismissed from. Judge it on the identity it does have, and
        # only after the observation, because the toplevel leaves the
        # inventory a beat after its Cancel is accepted - measured
        # model-free, where the alert was gone on the next call while its
        # receipt still said dismissed false.
        if dismiss and any(
            entry.get("window_id") is None and isinstance(entry.get("attach"), Mapping)
            for entry in entries
        ):
            still_present = {
                (row.get("atspi_root"), tuple(row.get("atspi_path") or []))
                for row in self._attached_toplevel_inventory() or []
            }
            for entry in entries:
                attach = entry.get("attach")
                if (
                    "error" in entry
                    or entry.get("window_id") is not None
                    or not isinstance(attach, Mapping)
                    or not entry.get("method")
                ):
                    continue
                entry["dismissed"] = (
                    attach.get("atspi_root"),
                    tuple(attach.get("atspi_path") or []),
                ) not in still_present
        covered = {_dialog_identity(entry) for entry in entries}
        handled_windows = {
            str(entry["window_id"])
            for entry in entries
            if entry.get("window_id") is not None
        }
        attempted_in_window = False
        scene_presses: Dict[str, str] = {}
        frame_entries: List[Dict[str, Any]] = []
        bound_window_closed = False
        for dialog in _observed_dialogs(observation):
            window_key = dialog.get("window_id")
            if window_key is not None and str(window_key) in handled_windows:
                continue
            identity = _dialog_identity(dialog)
            if identity in covered:
                continue
            covered.add(identity)
            entry = {
                "window_id": window_key,
                "title": dialog.get("title"),
                "reason": None,
                "method": None,
                "dismissed": False,
            }
            attach = dialog.get("attach")
            if isinstance(attach, Mapping):
                entry["reason"] = "native_modal"
                entry["attach"] = dict(attach)
                refusal = (
                    self._recover_may_dismiss({"window_id": None}, scoped=False)
                    if dismiss and attempts < cap
                    else None
                )
                if refusal is not None:
                    # No native lineage links an AT-SPI-only frame to the
                    # attachment, so it does not inherit the attachment's
                    # authority for a press.
                    entry["error"] = refusal
                elif close and dismiss and attempts < cap:
                    # Same rule as the row loop: close=True names a window,
                    # and this dialog has none. Its Cancel/Close is a prompt
                    # input, not the requested close.
                    entry["error"] = _NO_NATIVE_CLOSE
                    entry["attempted"] = False
                    entry["close_outcome"] = "not_applied"
                elif dismiss and attempts < cap:
                    attempts += 1
                    attempted_in_window = True
                    self._dismiss_native_dialog(entry, attach, anchor)
            elif window_key is not None:
                # A real window the heuristics left alone (typically one an
                # earlier observation already knew); target it by window_id.
                entry["reason"] = "observed"
            else:
                entry["reason"] = "in_window"
                entry["node_id"] = dialog.get("node_id")
                entry["host_window_id"] = anchor_id
                if dismiss and attempts < cap and close:
                    # An in-window prompt is not a separate X11 recipient:
                    # neither Escape nor a button is a window-close request.
                    entry["error"] = _NO_NATIVE_CLOSE
                    entry["attempted"] = False
                    entry["close_outcome"] = "not_applied"
                elif dismiss and attempts < cap and self._frame_binding() is not None:
                    # No native window is bound, so there is no keystroke
                    # route - known before anything is sent, never found out
                    # by a refused Escape. The dialog is dismissed through
                    # its own issuer-bound Cancel/Close button instead.
                    attempts += 1
                    attempted_in_window = True
                    self._dismiss_scene_dialog(entry, dialog, scene_presses)
                    frame_entries.append(entry)
                elif dismiss and attempts < cap:
                    attempts += 1
                    attempted_in_window = True
                    switched = True
                    if reanchor_id is not None:
                        switched, _ = self._recover_step(
                            entry, "recover: switch to the host window",
                            lambda: self.backend.switch_window(window_id=reanchor_id))
                    if switched:
                        ok, method = self._recover_step(
                            entry, "recover: Escape", lambda: self.backend.press_key(key="Escape"))
                        if ok:
                            entry["method"] = method
            entries.append(entry)

        self._keep_paired_frame()

        if attempted_in_window:
            # The external-modal view is cached briefly; a dialog dismissed
            # a moment ago must not be re-listed from that cache.
            self._external_modals_cache = None
            observation = self._recover_observation(verbosity)
            still = {
                _dialog_identity(dialog)
                for dialog in _observed_dialogs(observation)
            }
            for entry in entries:
                if (
                    entry.get("reason") in {"in_window", "native_modal"}
                    and entry.get("method")
                    and "error" not in entry
                ):
                    if any(entry is pressed for pressed in frame_entries):
                        # A frame binding's dismissal can close the very
                        # window the session reads through, so "no longer
                        # listed" is proof only over a window that was read.
                        proof = self._frame_dismissal_proof(entry, observation, still)
                        entry["dismissed"] = proof is not None
                        bound_window_closed = bound_window_closed or proof == "bound_window_closed"
                    else:
                        entry["dismissed"] = _dialog_identity(entry) not in still
            # A dialog this call did not press, its max_dismiss spent, can
            # still be gone. The portal's Save dialog reads as two, its frame
            # and the file chooser widget inside it; the Cancel pressed for
            # the widget closed the frame, and the frame stayed "remaining",
            # recovered false, beside an observation showing the window
            # closed and no dialog. Gone needs proof, as a dismissal does:
            # the bound window left the registry with the press, or a read of
            # the window no longer shows the dialog. It is not a dismissal.
            window_read = _observation_read_the_window(observation)
            for entry in entries:
                if (
                    entry.get("reason") == "in_window"
                    and not entry.get("method")
                    and "error" not in entry
                    and not entry["dismissed"]
                    and (bound_window_closed or (window_read and _dialog_identity(entry) not in still))
                ):
                    entry["gone"] = True
            for dialog in _observed_dialogs(observation):
                identity = _dialog_identity(dialog)
                if identity in covered:
                    continue
                covered.add(identity)
                entries.append(
                    {
                        "window_id": dialog.get("window_id"),
                        "title": dialog.get("title"),
                        "reason": "observed_after_recovery",
                        "method": None,
                        "dismissed": False,
                        **(
                            {"attach": dict(dialog["attach"])}
                            if isinstance(dialog.get("attach"), Mapping)
                            else {"node_id": dialog.get("node_id")}
                        ),
                    }
                )

        remaining = [entry for entry in entries if not entry["dismissed"] and not entry.get("gone")]
        self._record_event(
            {
                "command": "recover",
                "recovered": not remaining,
                "dismissed": sum(1 for entry in entries if entry["dismissed"]),
                "remaining": len(remaining),
            }
        )
        result: Dict[str, Any] = {
            "recovered": not remaining,
            "dialogs": entries,
            "dismissed": sum(1 for entry in entries if entry["dismissed"]),
            "remaining": remaining,
            "observation": observation,
        }
        if bound_window_closed:
            # The dialog this session was attached to is the one it dismissed:
            # the binding names a window that no longer exists.
            result["bound_window_closed"] = True
            result["next"] = {
                "command": "windows",
                "reason": (
                    "the attached dialog closed with its dismissal; only an "
                    "explicit attach binds another window."
                ),
            }
        unresolved = _operation_restriction()
        close_block = uncertain_close_block()
        if (
            unresolved is not None
            or close_block is not None
            or any(entry.get("outcome") == "unknown" for entry in entries)
        ):
            # A dismissal this operation could not resolve makes
            # its verdict unknown - published here, so the durable row does
            # not fall back to reading an `ok` status as `applied` beside a
            # ledger whose dismissal row says may_have_applied. The
            # verdict reads the operation's latch itself, so an unresolved
            # re-anchor, exact-surface restoration or post-close activation -
            # steps no dialog entry owns - is not published as a clean result.
            # A close that may have reached its dialog is judged the same way
            # even where no grant latched it (a direct caller), because the
            # window it addressed is exactly what is no longer established.
            result["outcome"] = "unknown"
            if unresolved is not None:
                result["unresolved"] = str(unresolved.get("cause"))
            elif close_block is not None:
                result["unresolved"] = close_block
        elif dismiss and "next" not in result:
            onward = _recover_next(entries, close=close)
            if onward is not None:
                result["next"] = onward
        return result


    @in_dispatch_scope
    @publishes_dispatch_verdict
    def scroll_into_view(
        self,
        *,
        query: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        handle: Optional[Dict[str, Any]] = None,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Scroll without activating; success requires geometric containment.

        Resolve against the retained scene and perform at most six wheel,
        observe, and re-resolve transitions. ``ok`` and an already-contained
        ``noop`` require ``fully_visible: true`` in the capture and every known
        enclosing scroller. Ordinary half-area ``offscreen`` remains unchanged.

        Assessed errors carry ``fully_visible: false``: an oversized target
        yields ``target_larger_than_viewport``; unusable bounds yield
        ``scroll_geometry_unavailable``; clipping without a scroller yields
        ``not_scrollable``. Known limits are checked before sending input.
        Unresolved or vanished nodes retain their resolution error; exhausted
        scrolling or provider-hidden nodes yield ``scroll_exhausted``.

        Requires an observation and usable bounds. Geometric containment does
        not prove absence of occluding windows. Address and authority refusals
        retain their existing contract.
        """
        if (refused := pending_close_refusal(self, "scroll_into_view")) is not None:
            return refused
        handle_revalidation: Optional[Dict[str, Any]] = None
        if handle is not None:
            if query is not None or target is not None:
                raise ScriptError(
                    "scroll_into_view handle is mutually exclusive with query and target"
                )
            if not isinstance(handle, dict):
                raise ScriptError("scroll_into_view handle must be an object")
            try:
                handle_revalidation = self._revalidate_semantic_handle(handle)
            except SemanticHandleRefusal as exc:
                return self._semantic_handle_refusal(exc, next_step=_open_list_handle_next(
                    exc.to_dict(), None, self.scene, self._previous_targets))
            query = copy.deepcopy(handle["query"])
            target = str(handle_revalidation["node_id"])

        def attach_handle_receipt(result: Dict[str, Any]) -> Dict[str, Any]:
            if handle_revalidation is not None:
                result["handle_revalidation"] = self._pre_dispatch_handle_receipt(
                    handle_revalidation
                )
            return result
        if self.scene is None:
            raise ScriptError(
                "scroll_into_view requires an observation first "
                "(call observe() before scrolling a query-resolved target)"
            )
        if query is None and target is None:
            raise ScriptError(
                "scroll_into_view requires 'query' or 'target'"
            )

        # A node id, a handle's node and a query all address the scene; the
        # target-started loop below scrolls and re-resolves, so the boundary
        # is decided here, before either branch can touch the desktop.
        refused = self._mutation_ownership_refusal(
            "request.handle" if handle is not None
            else "request.target" if target is not None
            else "request.query"
        )
        if refused is not None:
            return attach_handle_receipt(
                {**refused, "scrolled": 0, "fully_visible": False}
            )
        if target is not None:
            node_id = str(target)
            nodes = (self.scene or {}).get("nodes") or {}
            if node_id not in nodes:
                # Decided from the retained scene before any input: provably
                # not_applied (a bare
                # lookup refusal read as unknown and latched the stop).
                return attach_handle_receipt(
                    {
                        "status": "error",
                        "error": "target_not_found",
                        "outcome": "not_applied",
                        "target": node_id,
                        "scrolled": 0,
                        "fully_visible": False,
                        "trace": str(self.trace_path),
                    }
                )
            resolution: Dict[str, Any] = {"status": "resolved", "node_id": node_id}
            if query is None:
                # Re-resolution must survive id churn across observations:
                # ids are re-minted by similarity on every observe, and a
                # scrolled node moves — so its id can change mid-loop.
                # Derive a semantic query from the node's identity (the
                # normal resolve_query path); the raw id lookup inside
                # _scroll_into_view remains as a last resort for unlabeled
                # nodes, which a name query cannot re-resolve.
                node = nodes.get(node_id) or {}
                name = (
                    node.get("name") or node.get("text")
                    or node.get("automation_id")
                )
                if name:
                    query = {"name": str(name)}
                    role = node.get("role")
                    if role:
                        query["role"] = str(role)
                else:
                    query = {"target": node_id}
        else:
            resolution = resolve_query(
                self.scene, query, self._previous_targets
            )
            if resolution.get("status") != "resolved":
                return attach_handle_receipt(
                    {
                        "status": "error",
                        "error": (
                            resolution.get("error") or resolution.get("status")
                        ),
                        "outcome": "not_applied",
                        "resolution": resolution,
                        "scrolled": 0,
                        "fully_visible": False,
                        "trace": str(self.trace_path),
                    }
                )

        node_id = resolution["node_id"]
        nodes = (self.scene or {}).get("nodes") or {}
        node = nodes.get(node_id) or {}
        offscreen = bool((node.get("state") or {}).get("offscreen"))
        state = self._full_containment_state(node_id)[0]
        error = _SCROLL_CONTAINMENT_ERRORS.get(state)
        if error or (state == "contained" and not offscreen):
            result = {
                "status": "error" if error else "noop",
                "target": node_id,
                "node_id": node_id,
                "scrolled": 0,
                "offscreen": offscreen,
                "fully_visible": error is None,
                "trace": str(self.trace_path),
            }
            if error:
                # Decided from geometry before any input was sent, so the
                # refusal is provably not_applied. Without it the boundary read
                # a bare error as an unknown mutation and latched the terminal
                # stop (a
                # scroll_geometry_unavailable ended the lane with 12 calls
                # left). scrolled == 0 alone cannot carry this: a scroll whose
                # acknowledgement was lost also reads 0.
                result["error"] = error
                result["outcome"] = "not_applied"
            self._record_event(
                {"command": "scroll_into_view", "target": node_id, "scrolled": 0,
                 "offscreen": offscreen, **({"error": error} if error else {})}
            )
            return attach_handle_receipt(result)
        # "contained" with the provider still reporting hidden falls through:
        # the loop proves there is nothing to scroll and the receipt below
        # refuses honestly instead of claiming visibility.
        resolution, scrolled = self._scroll_into_view(
            query, resolution, require_full_containment=True
        )
        # The scroll above already moved the view: a refused observation
        # here is a failed verification stage beside it, not an unwind that
        # drops the scroll count (the result names the refused stage).
        observation = (
            self._observe_after_dispatch(label="scroll_into_view", verbosity=verbosity)
            if verbosity != "off" else None
        )
        observation_refused = (
            isinstance(observation, dict) and observation.get("status") == "refused"
        )
        if (
            scrolled and observation is not None and not observation_refused
            and resolution.get("status") == "resolved"
            and isinstance(query, dict) and query.get("target") is None
        ):
            # The observation just taken re-mints node ids by similarity, and
            # after a real scroll an id can come to name another node: scrolling
            # the work-order queue back to its first row left the loop's id on
            # a label of the last one, and the receipt read that label's
            # missing bounds as `scroll_geometry_unavailable` over a target
            # that was fully in view. The target is the query's, in the scene
            # this receipt describes - re-resolved exactly as the loop does.
            resolution = resolve_query(self.scene, query, self._previous_targets)
        final_node_id = resolution.get("node_id", node_id)
        final_node = (
            (self.scene or {}).get("nodes") or {}
        ).get(final_node_id) or {}
        offscreen = bool((final_node.get("state") or {}).get("offscreen"))
        # A failed (re-)resolution — node vanished mid-scroll, query no
        # longer matches — is an error even when the node state lookup says
        # nothing about offscreen (a vanished node reads as not-offscreen).
        resolution_failed = resolution.get("status") != "resolved"
        state = self._full_containment_state(final_node_id)[0]
        fully_visible = (
            not resolution_failed
            and not offscreen
            and state == "contained"
            # Containment read off a scene the refused observation could not
            # refresh is not a fresh proof.
            and not observation_refused
        )
        status = "ok" if fully_visible else "error"
        result: Dict[str, Any] = {
            "status": status,
            "target": final_node_id,
            "node_id": final_node_id,
            "scrolled": scrolled,
            "offscreen": offscreen,
            "fully_visible": fully_visible,
            "resolution": resolution,
            "trace": str(self.trace_path),
        }
        if resolution_failed:
            result["error"] = resolution.get("error") or resolution.get("status")
            if not scrolled and resolution.get("outcome") == "not_applied":
                # The frame binding's scroll route answered a clean no before
                # anything was sent (the loop says so, never this receipt).
                result["outcome"] = "not_applied"
        elif observation_refused:
            result["error"] = "post_scroll_observation_refused"
        elif not fully_visible:
            result["error"] = _SCROLL_CONTAINMENT_ERRORS.get(state, "scroll_exhausted")
        if observation is not None:
            result["observation"] = observation
        self._record_event(
            {
                "command": "scroll_into_view",
                "target": node_id,
                "scrolled": scrolled,
                "offscreen": offscreen,
            }
        )
        return attach_handle_receipt(result)


    def _selector_store(self) -> Optional[Dict[str, Any]]:
        """Load (once per session) the selector memory for the current app."""
        if self.selector_memory is None:
            return None
        if self._selectors is not None:
            return self._selectors
        window = self._current_window()
        self._selector_title = str(window.get("title") or "unknown")
        self._selector_app_key = selector_memory.app_key(self._selector_title)
        self._selectors = selector_memory.load_store(
            self.selector_memory, self._selector_app_key
        )
        return self._selectors


    def _save_selectors(self) -> None:
        """Write the selector store; a failure is kept for the reply, never raised.

        Learned selectors only help later sessions. Failing to write them
        must not turn an action that already ran into an error, so the
        failure is held until the request's reply carries it as a warning.
        """
        if (
            self.selector_memory is not None
            and self._selectors is not None
            and self._selector_app_key
        ):
            try:
                selector_memory.save_store(
                    self.selector_memory, self._selector_app_key, self._selectors
                )
            except OSError as exc:
                self._selector_save_warning = (
                    f"learned selectors were not saved to {self.selector_memory}: {exc}"
                )


    def _record_selector_outcome(
        self, node: Dict[str, Any], target_id: str, ok: bool
    ) -> None:
        """Remember the node behind a target act (success or failure)."""
        store = self._selector_store()
        if store is None:
            return
        selector_memory.record_outcome(
            store,
            node,
            target_id,
            ok,
            self._selector_title or "",
            time.time(),
            scope=self._node_scope(node),
        )
        self._save_selectors()


    def _node_scope(self, node: Dict[str, Any]) -> Optional[str]:
        """Nearest ancestor landmark (automation id, else label) of a node.

        Scoped selector-memory keys keep duplicate controls — same role and
        name under different panels — from colliding on one entry.
        """
        nodes = (self.scene or {}).get("nodes") or {}
        first_label = None
        seen: set = set()
        parent = node.get("parent_id")
        while parent and parent not in seen:
            seen.add(parent)
            ancestor = nodes.get(parent)
            if ancestor is None:
                break
            auto = str(ancestor.get("automation_id") or "").strip()
            if auto:
                return auto
            if first_label is None:
                label = str(
                    ancestor.get("name") or ancestor.get("text") or ""
                ).strip()
                if label:
                    first_label = label
            parent = ancestor.get("parent_id")
        return first_label
