"""Shared private helpers for the desktop session modules.

Split out of ``session.py`` so the mixin modules can use them without
importing the session core (which would be circular).
"""

from __future__ import annotations
import contextlib
import contextvars
from collections import Counter
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple
from .script.jsonl import TraceLogger
from .script.schema import ScriptError, is_close_action


class ProtocolError(ScriptError):
    """Client/server protocol compatibility failure (e.g. hello handshake)."""


def _proposal_public(proposal: Dict[str, Any]) -> Dict[str, Any]:
    """Compact proposal provenance for responses and receipts.

    Names the frame, provider, confidence, and generation without
    dragging the full region/dedupe payload into every envelope.
    """
    return {
        key: proposal.get(key)
        for key in (
            "source",
            "provider_id",
            "label",
            "kind",
            "confidence",
            "frame_sha256",
            "display_generation",
        )
        if proposal.get(key) is not None
    }


# Cap used when projecting effects for expectation checks: wider than the
# 10-entry display cap so unnamed OCR/text nodes — the usual carriers of
# app output — are not ranked out of the buckets before check_expectations
# gets to match them.
_EXPECT_CHECK_CAP = 100


def _expectation_effect_cap(
    previous: Optional[Dict[str, Any]],
    current: Optional[Dict[str, Any]],
) -> int:
    """Size expectation buckets to the scene so matching is never rank-capped."""
    previous_nodes = (previous or {}).get("nodes") or {}
    current_nodes = (current or {}).get("nodes") or {}
    shared = set(previous_nodes) & set(current_nodes)
    state_fields = sum(
        len(
            set((previous_nodes[node_id].get("state") or {}))
            | set((current_nodes[node_id].get("state") or {}))
        )
        for node_id in shared
    )
    return max(
        _EXPECT_CHECK_CAP,
        len(previous_nodes),
        len(current_nodes),
        len(shared) * 3,  # name, text, and value can each change per node
        state_fields,
    )


# Upper bound on the in-session command history returned by brief(): enough
# to reconstruct a working session's recent past, small enough that a
# long-lived session cannot grow the ring without bound.
_HISTORY_CAP = 20

# How many replaced scenes a session keeps, one per event revision: a wait
# that names an earlier revision is judged against the scene that stood then.
# Each is a whole scene, so the bound is small.
_SCENES_KEPT = 8


_COMPACT_EVENT_CAP = 12

# Known-transient dispatch errors: timing races and native event-watcher deaths
# that ``act``'s flake-retry (session_act.py) absorbs. These are failures where
# action provably did NOT apply — structurally distinct from an
# ``outcome == "unknown"`` result (the action may have applied), which must
# never be retried (binding gate #2). Shared by ``act`` and ``perform``.
_TRANSIENT_DISPATCH_ERROR_MARKS = (
    "wait condition failed",
    "a11y worker error",
    "Control not found and no visual selector",
    "[native event watcher is dead",
)

_NON_TRANSIENT_DISPATCH_ERROR_MARKS = (
    "ActionRefusedError:",
)

_TRANSIENT_RETRY_BACKOFF_MS = (500, 1500, 3000)


def _current_window_ownership_gap(backend: Any) -> Optional[Dict[str, Any]]:
    """The one ownership determination every current-window reader uses.

    ``None`` when the bound window's accessibility frame is exactly known
    (or the backend has no application-wide walk to disambiguate);
    otherwise the backend's inexact answer. A probe that raises fails
    closed. ``find`` and every query-resolved mutation consult this, so a
    search and an input can never disagree about whose controls the
    retained scene holds.
    """
    ownership_fn = getattr(backend, "current_window_ownership", None)
    if not callable(ownership_fn):
        return None
    try:
        ownership = ownership_fn()
    except Exception:
        ownership = {"exact": False}
    if not isinstance(ownership, dict) or ownership.get("exact") is True:
        return None
    return ownership


# Agent-visible ownership wording, shared so every site says the same thing.
# The route is conditional on what the agent was actually shown: an attach
# observation lists a frame as a role 'window' node whose suggested_action
# carries atspi_root_index/atspi_index_path, and attach with those values
# binds that frame exactly. Only the listed frame is reachable, and it is not
# proven to be the natively bound window - with identical titles nothing tells
# them apart - so the sentence says both.
_OWNERSHIP_UNPROVEN = (
    "accessibility ownership of the bound native window cannot be proven: "
    "its application shows several independent frames and no identity "
    "signal says which is bound"
)
_CURRENT_WINDOW_UNAVAILABLE = (
    "current-window accessibility targeting is unavailable on this binding"
)
_PAIRED_FRAME_NOTICE = (
    "paired binding: accessibility targets go to the frame you chose (the "
    "listed address); key chords and native reads go to the native window. "
    "The pairing is your choice from the addresses the tool published - it "
    "is not proven to be this native window"
)
_PAIRED_SUGGESTION_REASON = (
    "suggestion, not proof: of the frames the attach observation lists, "
    "this one carries this window's title (or is the application's only "
    "one); attaching it beside this window_id holds both routes in one "
    "binding. The pairing is your choice, and it is not proven to be this "
    "native window"
)
# The refusal of a target on a binding that cannot own one. Three DeepSeek
# runs on Mousepad typed into a Save dialog's name field from such a binding
# and were told a code and a request path, nothing else.
_OWNERSHIP_TARGET_REFUSED = (
    "refused before any input: this binding cannot tell the bound window's "
    "controls from the rest of its application's (see limitations), so it "
    "takes no target, query or handle. Take the attach next names, then "
    "address the control from that attach's reply or a find made there: an "
    "id read on this binding may not name the same control on that one"
)
_NATIVE_ATTRIBUTION_UNAVAILABLE = (
    "accessibility ownership of the bound native window cannot be proven: "
    "this display's X server does not attribute windows to processes in "
    "this pid namespace (WSLg's shared XWayland), so no native window on it "
    "can be tied to an accessibility application - a title, _NET_WM_PID or "
    "size any client can write is not that identity"
)
_APPLICATION_UNRESPONSIVE = (
    "accessibility ownership of the bound native window cannot be proven: "
    "its accessibility application did not answer the registry read, so its "
    "frames were not read"
)
_BOUND_WINDOW_ABSENT = (
    "accessibility ownership of the bound native window cannot be proven: "
    "that window no longer exists, so every frame its application still "
    "shows belongs to another window - list windows and attach one explicitly"
)
_NATIVE_WINDOWS_UNREAD = (
    "accessibility ownership of the bound native window cannot be proven: "
    "its process's native windows could not be listed, so a dialog the "
    "attachment does not own cannot be ruled out of the application-wide scene"
)


def _unassociated_dialog_sentence(ownership: Dict[str, Any]) -> str:
    """Name the unowned dialogs that keep the bound window's scene inexact."""
    dialogs = [d for d in (ownership.get("dialogs") or []) if isinstance(d, dict)]
    named = ", ".join(
        f"{str(d.get('title') or '')!r} (window {d.get('window_id')})" for d in dialogs[:3]
    )
    return (
        "accessibility ownership of the bound native window cannot be proven: "
        f"its application also shows {named or 'a dialog'} with no owner link to "
        "the attached window (owner decision, 2026-11-23: focus, modality and the "
        "shared process do not associate it; attach it explicitly from its windows "
        "row to act on it), and the application-wide scene cannot tell its "
        "controls from the window's own"
    )


def _ownership_unproven(ownership: Dict[str, Any]) -> str:
    """The agent-visible ownership sentence for this gap's reason."""
    reason = str((ownership or {}).get("reason") or "")
    if reason == "native_attribution_unavailable":
        return _NATIVE_ATTRIBUTION_UNAVAILABLE
    if reason == "accessibility_application_unresponsive":
        return _APPLICATION_UNRESPONSIVE
    if reason == "bound_window_absent":
        return _BOUND_WINDOW_ABSENT
    if reason == "unassociated_dialog":
        return _unassociated_dialog_sentence(ownership)
    if reason == "native_windows_unread":
        return _NATIVE_WINDOWS_UNREAD
    return _OWNERSHIP_UNPROVEN


def _scene_pid(scene: Any) -> Optional[int]:
    """The process the scene's observed window belongs to, or ``None``."""
    window = scene.get("coordinate_window") if isinstance(scene, dict) else None
    pid = window.get("pid") if isinstance(window, dict) else None
    return int(pid) if isinstance(pid, int) and not isinstance(pid, bool) else None


def _published_shortcuts(scene: Any) -> Dict[str, str]:
    """``{menu item name, casefolded: keystroke}`` the scene's menu items publish.

    The walk reads a shortcut only where a toolkit publishes one (Qt and
    GTK 3 menu items; GTK 4 publishes none), so an empty answer means the
    application named no keys, not that it has none.
    """
    nodes = scene.get("nodes") if isinstance(scene, dict) else None
    published: Dict[str, str] = {}
    for node in (nodes or {}).values():
        if not isinstance(node, dict) or not node.get("shortcut"):
            continue
        name = str(node.get("name") or "").strip().casefold()
        if name:
            published.setdefault(name, str(node["shortcut"]))
    return published


def _pointer_only_controls(
    scene: Optional[Dict[str, Any]],
    limit: int = 6,
    *,
    shortcuts: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """The scene's showing controls a click reaches only by the pointer.

    A clickable role that advertises no AT-SPI action falls back to a
    coordinate click; rows and cells are selected instead, so they are not
    listed. Each as ``name (role)``, the first ``limit`` in scene order,
    with the shortcut its application publishes for a menu item of the
    same name when there is one (``name (role, Ctrl+S)``).
    """
    from .backends.roles import ACTIONABLE_ROLES, ROW_ADDRESSABLE_ROLES

    labels: List[str] = []
    for node in ((scene or {}).get("nodes") or {}).values():
        if not isinstance(node, dict) or node.get("kind") != "control":
            continue
        role, name = node.get("role"), node.get("name")
        if role not in ACTIONABLE_ROLES or role in ROW_ADDRESSABLE_ROLES:
            continue
        if not name or node.get("actions") != []:
            continue
        state = node.get("state")
        if isinstance(state, dict) and state.get("showing") is False:
            continue
        shortcut = (shortcuts or {}).get(str(name).strip().casefold())
        label = f"{name} ({role}, {shortcut})" if shortcut else f"{name} ({role})"
        if label not in labels:
            labels.append(label)
            if len(labels) == limit:
                break
    return labels


def _pointer_limitation(
    backend: Any,
    scene: Optional[Dict[str, Any]],
    *,
    lists_shortcuts: bool = False,
) -> Optional[Dict[str, Any]]:
    """What the pointer cannot do on this binding, as one ``limitations`` row.

    A binding with an X11 window on a display that does not deliver
    injected pointer input (WSLg's shared XWayland) refuses every click that
    falls back to the pointer - a click on a control with no AT-SPI action -
    so the row names the attached window's controls of that kind. A binding
    with no X11 window (a portal dialog bound by its frame) has no pointer
    or key injection route at all. ``None`` where neither applies.

    A control is named with the key a menu item of the same name in this
    same scene publishes: an editor's Save shortcut does not press its Save
    dialog's button. Where the scene or, by ``lists_shortcuts``, an earlier
    observation of the application found published shortcuts, the row says
    where the others are listed; otherwise the keys GNOME applications share
    stand in, as nothing else names any.
    """
    if getattr(backend, "_window_id", None):
        gap = getattr(backend, "_coordinate_pointer_gap", None)
        if not (callable(gap) and gap()):
            return None
        published = _published_shortcuts(scene)
        controls = _pointer_only_controls(scene, shortcuts=published)
        if controls:
            subject = (
                f"click and click_target on {', '.join(controls)} are refused on "
                "this display: they have no accessibility action, and pointer "
                "clicks do not land here. Press the application's shortcut for "
                "them instead"
            )
        else:
            subject = (
                "a click on a control with no accessibility action is refused on "
                "this display: pointer clicks do not land here. Press the "
                "application's shortcut for such a control instead"
            )
        keys = (
            "this application lists its shortcuts on its menu items, and a find "
            "for a menu item shows its shortcut"
            if published or lists_shortcuts
            else "in GNOME applications Ctrl+O opens a file and F10 the main menu"
        )
        return {
            "code": "pointer_input_not_delivered",
            "message": (
                f"{subject} ({keys}); other controls are clicked through "
                "accessibility as usual."
            ),
        }
    if getattr(backend, "_atspi_window_title", ""):
        # The route named is the one that works in a file dialog: an Open
        # dialog's fields take typed text but open nothing.
        return {
            "code": "no_pointer_route",
            "message": (
                "double-click, right-click, drag, hover and press_key are refused "
                "on this window: it is bound through accessibility only, with no "
                "X11 window to send pointer or key input to. In a file dialog, "
                "click the file's row, then the dialog's own Open or Save button - "
                "a Save dialog also takes the new name in its name_field, but text "
                "typed into an Open dialog's fields opens nothing."
            ),
        }
    return None


def _save_chooser_next(scene: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The one call that saves under a new name in the scene's save chooser.

    In 90 DeepSeek save-copy runs every one typed the name and clicked Save
    as two calls; ``type`` with ``submit`` naming the Save button does both.
    A proposal, not a request: the name and the mode are the caller's. Only
    a scene listing exactly one save chooser (``name_field``) with exactly
    one Save button gets one; choosing between two would be a guess.
    """
    from .scene import collect_dialogs

    choosers = [entry for entry in collect_dialogs(scene) if entry.get("name_field")]
    if len(choosers) != 1:
        return None
    saves = [
        button for button in choosers[0].get("buttons") or ()
        if isinstance(button, dict) and str(button.get("label") or "").strip().casefold() == "save"
    ]
    if len(saves) != 1:
        return None
    return {
        "command": "type",
        "arguments": {
            "target": choosers[0]["name_field"],
            # By its label, as the three live type-with-submit saves named it:
            # bound to its node at admission like any query, and a request
            # that says what it presses.
            "submit": {"button": {"name": saves[0]["label"], "role": "button"}},
        },
        "reason": (
            "saves under a new name in one call: add the name as text, and "
            "mode - it types into this dialog's name field and presses its "
            "Save button, which closes the dialog"
        ),
    }


def _listed_frame_pair_suggestion(backend: Any, scene: Any) -> Optional[Dict[str, Any]]:
    """The bound native window's own listed frame, as an attach suggestion.

    A refusal on a native binding may name the frame pairing as the
    agent's own next step only when what the tool published names ONE
    frame for the bound window. The candidates are the application's
    listed top levels carrying an address (``atspi_root_index`` and a
    one-step ``atspi_index_path``) that the observation does not tie to
    another native window. The one whose name is the bound window's title
    in that observation is named; with no such name, the application's
    only listed top level is. A dialog that is a window of its own (GTK 3,
    Qt) is listed beside its application's main frame: naming the main
    frame for the dialog's window, as the one role-``window`` frame listed,
    aimed every target at the editor while keys went to the dialog. Zero or
    several candidates name nothing: choosing would be a guess, and the
    tool never pairs by guess. The caller's wording must label the result a
    suggestion the agent may take, not a proof.
    """
    window_id = getattr(backend, "_window_id", None)
    if window_id is None:
        return None
    nodes = scene.get("nodes") if isinstance(scene, dict) else None
    if not isinstance(nodes, dict):
        return None
    listed: List[Tuple[str, int, int, Any]] = []
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        root = node.get("atspi_root_index")
        path = node.get("atspi_index_path")
        if not isinstance(root, int) or isinstance(root, bool):
            continue
        if (
            not isinstance(path, list)
            or len(path) != 1
            or not isinstance(path[0], int)
            or isinstance(path[0], bool)
        ):
            continue
        label = str(node.get("name") or node.get("provider_name") or "").strip()
        listed.append((label, root, path[0], node.get("window_id")))
    candidates = [
        frame for frame in listed if frame[3] is None or str(frame[3]) == str(window_id)
    ]
    observed = scene.get("coordinate_window")
    title = ""
    if isinstance(observed, dict) and str(observed.get("window_id")) == str(window_id):
        title = str(observed.get("title") or "").strip().casefold()
    named = [frame for frame in candidates if title and frame[0].casefold() == title]
    if len(named) == 1:
        label, root, index, _ = named[0]
    elif not named and len(listed) == 1 and candidates:
        label, root, index, _ = candidates[0]
    else:
        return None
    suggestion: Dict[str, Any] = {
        "window_id": window_id,
        "atspi_root": root,
        "atspi_path": [index],
    }
    if label:
        suggestion["title"] = label
    return suggestion


# The route past an unproven ownership gap, named without concrete values:
# used when no listed frame is the window's own, where filling one in would
# be a guess and the tool never pairs by guess.
_OWNERSHIP_ROUTE_FILL = (
    "attach {title: <the label of this window's listed frame>, atspi_root: "
    "<its atspi_root_index>, atspi_path: <its atspi_index_path>, mode: <your "
    "mode>} beside this window_id: one binding then holds both routes (key "
    "chords on the native window, accessibility targets on the listed "
    "frame) - a pairing you choose, not a proven identity; a frame not "
    "listed in the attach observation has no exact route"
)


def _ownership_target_refusal_next(
    backend: Any, scene: Any, *, mode: Optional[str] = None
) -> Dict[str, Any]:
    """The one ``next`` past an ownership-target refusal.

    When the tool's own observation names one frame for the bound window
    (``_listed_frame_pair_suggestion``), ``next`` names the concrete paired
    attach the agent may take - built from the published addresses, never
    bound by the tool. ``mode`` (the caller's own already-explicit choice,
    echoed back) is filled only when given. With no such frame the route is
    named without values: choosing one would be a guess.
    """
    suggestion = _listed_frame_pair_suggestion(backend, scene)
    if suggestion is None:
        return {"command": "attach", "reason": _OWNERSHIP_ROUTE_FILL}
    attach: Dict[str, Any] = dict(suggestion)
    if isinstance(mode, str) and mode:
        attach["mode"] = mode
    return {
        "command": "attach",
        "attach": attach,
        "reason": _PAIRED_SUGGESTION_REASON,
    }


def _is_transient_dispatch_error(error: str) -> bool:
    """True for known timing/worker-race dispatch errors (safe to retry).

    Such an error means the action did not dispatch/apply — never confuse it
    with ``outcome == "unknown"`` (may have applied), which is never retried.
    """
    if not error:
        return False
    if any(mark in error for mark in _NON_TRANSIENT_DISPATCH_ERROR_MARKS):
        return False
    return any(mark in error for mark in _TRANSIENT_DISPATCH_ERROR_MARKS)


# -- single-shot close -----------------------------------------------------
#
# A close request has exactly one recipient, and the window it addressed is
# precisely what it may have changed. So the engine never learns that a close
# happened from an inventory (a window another actor removed looks identical),
# never rewrites a failed close as applied from a postcondition or a toplevel
# diff, and never replays it: a duplicate close can reach a re-used native
# number. Only a new request - its own operation and grant - may act again.

CLOSE_SINGLE_SHOT_REASON = (
    "a close request is single-shot: it is never recovered by dismissing "
    "another window and never dispatched again automatically"
)

CLOSE_NOT_REPLAYED = (
    "the close addressed one window and nothing else may act on its behalf. "
    "While status lists that window under pending_closes, interaction with it "
    "is suspended: reattaching it by window id does not restore it, a new "
    "session is not a recovery, and no supported operation resumes it. List "
    "windows to see what remains; select a different intended window by its "
    "own id"
)


#: The session's private name for the script layer's close vocabulary, so a
#: session and a scripted action are classified by one rule.
_is_close_action = is_close_action


def _mark_close_not_replayable(result: Dict[str, Any], action: Any) -> bool:
    """Stamp a failed close as single-shot; returns whether ``action`` is one.

    ``outcome`` keeps the close's own certainty (a typed pre-send refusal is
    ``not_applied``; an ambiguous send or unconfirmed removal is ``unknown``).
    What the receipt refuses is the *replay*: neither certitude makes a second
    automatic request safe, because the first may have reached a window whose
    existence (and ownership) the next call would have to assume.
    """
    if not _is_close_action(action):
        return False
    result["retry_allowed"] = False
    result.setdefault("replay_suppressed_reason", CLOSE_SINGLE_SHOT_REASON)
    result.setdefault("next", {"command": "windows", "reason": CLOSE_NOT_REPLAYED})
    return True


#: Why this operation must send nothing further: a close request left its own
#: outcome unresolved, and the recipient it addressed may or may not exist.
#: Holds ``None`` outside an operation scope (a bare backend/session call made
#: by a diagnostic or a test records nothing rather than inventing a request)
#: and the recorded causes inside one.
_UNCERTAIN_CLOSE: "contextvars.ContextVar[Optional[List[str]]]" = contextvars.ContextVar(
    "vtcu_uncertain_close", default=None
)


def note_uncertain_close(what: str) -> None:
    """Record that this operation's close may have reached its recipient.

    A no-op outside an operation scope (:func:`close_single_shot`), so no
    record can leak into a later request or an unrelated call. Monotone for
    the operation and never cleared by a later read: only a new operation (a
    new request and its own grant) may act after it.
    """
    causes = _UNCERTAIN_CLOSE.get()
    if causes is not None and what and what not in causes:
        causes.append(what)


def uncertain_close_block() -> Optional[str]:
    """The sentence blocking every further automatic effect, or ``None``."""
    causes = _UNCERTAIN_CLOSE.get() or ()
    if not causes:
        return None
    return (
        f"{causes[0]}: the close request may have reached its recipient and its "
        "outcome cannot be established, so this operation sends nothing "
        "further - no retry, no Escape, no other window's dismissal, no "
        "prompt input. Observe, then decide explicitly."
    )


@contextlib.contextmanager
def close_single_shot() -> Iterator[None]:
    """Open the unresolved-close memory for one operation.

    Nested uses keep their own record: the inner scope starts empty and the
    outer one is restored unchanged on exit.
    """
    token = _UNCERTAIN_CLOSE.set([])
    try:
        yield
    finally:
        _UNCERTAIN_CLOSE.reset(token)


def _raised_stage_evidence(
    exc: BaseException,
    *,
    scope: Any,
    baseline: int,
    watermark: Tuple[int, int],
    what: str,
) -> Tuple[bool, Any]:
    """Whether a stage that RAISED may have left an effect, and its evidence.

    Decided from what the stage itself measured - the request scope's slice
    since ``baseline`` (joined with any snapshot the exception carries) and
    the operation's effect rows since ``watermark`` - and from the
    exception's own ``outcome``, never from its type. Uncertain means the
    operation is latched mutation-terminal before this returns (no
    later effect runs under the grant). Returns ``(uncertain,
    evidence)``; ``evidence`` is the stage's ``ExecutionEvidence``."""
    from .platform import authority
    from .platform.dispatch_scope import EMPTY_EVIDENCE, execution_evidence_of

    evidence = scope.evidence(since=baseline) if scope is not None else EMPTY_EVIDENCE
    carried = execution_evidence_of(exc)
    if carried is not None:
        evidence = evidence.merged(carried)
    uncertain = evidence.dispatched is not False or bool(evidence.unresolved_effects)
    try:
        # Latches and raises when this stage's own effect rows, or the
        # exception itself, say something applied or may have.
        authority.stop_if_uncertain_since(watermark, exc, what)
    except Exception:
        uncertain = True
    else:
        if uncertain:
            authority.restrict_execution(
                f"{what}: {type(exc).__name__} raised after it dispatched ({exc})"
            )
    return uncertain, evidence


def _project_response_events(
    events: Iterable[Dict[str, Any]],
    verbosity: str,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Bound native event detail in compact protocol responses.

    Full responses preserve journal records verbatim. Compact responses keep
    the causal address and event kind while dropping bulky AT-SPI paths,
    rectangles, and payloads already represented by the semantic delta.
    """
    materialized = list(events)
    if verbosity == "full":
        return materialized, False

    projected: List[Dict[str, Any]] = []
    for event in materialized[:_COMPACT_EVENT_CAP]:
        item = {
            key: event[key]
            for key in (
                "revision",
                "timestamp",
                "type",
                "source",
                "action_id",
                "structural",
            )
            if key in event
        }
        target = event.get("target")
        if isinstance(target, dict):
            compact_target: Dict[str, Any] = {}
            for key in ("automation_id", "name", "role"):
                value = target.get(key)
                if value in (None, ""):
                    continue
                if isinstance(value, str) and len(value) > 160:
                    value = value[:157] + "..."
                compact_target[key] = value
            if compact_target:
                item["target"] = compact_target
        projected.append(item)
    return projected, len(materialized) > _COMPACT_EVENT_CAP


def _project_event_wait(
    event_wait: Optional[Dict[str, Any]],
    verbosity: str,
) -> Optional[Dict[str, Any]]:
    """Summarise a native event burst instead of itemising it.

    Compact responses carried the full per-type histogram of a burst that
    can run to hundreds of events, beside journal bookkeeping revisions the
    agent surface cannot act on. The three largest types keep the shape of
    the burst; ``causal_events`` already carries the events themselves.
    """
    if event_wait is None or verbosity == "full":
        return event_wait

    events = list(event_wait.get("events") or [])
    result = {
        key: value
        for key, value in event_wait.items()
        if key not in ("events", "count", "oldest_revision", "snapshot_revision")
    }
    result["event_count"] = int(event_wait.get("count", len(events)))
    histogram = Counter(
        str(event.get("type") or "unknown") for event in events
    )
    if histogram:
        result["event_types_top"] = dict(histogram.most_common(3))
        if len(histogram) > 3:
            result["event_type_count"] = len(histogram)
    return result


class _SessionTraceLogger(TraceLogger):
    """Trace logger that also retains the most recent structured entry."""

    def __init__(self, output: str):
        super().__init__(output=output)
        self.last_entry: Dict[str, Any] = {}

    def log(
        self,
        action: str,
        status: str,
        elapsed_ms: float = 0.0,
        **fields: Any,
    ) -> None:
        super().log(action, status, elapsed_ms, **fields)
        self.last_entry = {
            "action": action,
            "status": status,
            "elapsed_ms": round(elapsed_ms, 1),
            **fields,
        }



def _slug(value: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "_" for ch in value)
    return "_".join(part for part in cleaned.split("_") if part)[:64] or "state"


def _empty_scene_delta() -> Dict[str, Any]:
    return {
        "initial": False,
        "added": [],
        "removed": [],
        "changed": {},
        "focus": {"before": [], "after": [], "changed": False},
        "summary": {"added": 0, "removed": 0, "changed": 0, "total": 0},
    }
