"""The exact-authority contract: who may produce which effect, when.

VT-CU authorizes each *effectful operation*, never an attachment or a
session. Attachment establishes an anchor and context; it pre-authorizes no
effect. This module holds the six artifacts the contract is made of and the
two enforcement layers that use them:

* :class:`OperationMode` - ``exact`` or ``best_effort``, mandatory on every
  effectful request. Omission is ``mode_required``; nothing defaults it.
* :class:`RouteQualification` - a deny-by-default registry, separate from
  driver availability. No route is qualified for ``exact`` today; the
  global X11 pointer/keyboard routes and every AUTH-2-dependent
  accessibility route are listed as *unqualified* with their dependency.
* :class:`EffectDescriptor` - one effect kind with its role (preparation,
  primary, cleanup) and acknowledgement rule.
* :class:`AuthorizationDecision` - ``granted(grant)`` or a typed
  ``denied(code)`` that carries no executable grant.
* :class:`OperationGrant` - the immutable, operation-scoped, versioned
  authority record. It crosses the client/worker boundary as a strictly
  validated wire record and is never reconstructed from session state.
* :class:`ExecutionReceipt` - per-effect outcomes (``not_applied``,
  ``may_have_applied``, ``applied``) merged monotonically, with the
  authorization decision kept apart from the execution outcome.

Layer 1 is :func:`admit`, run once per public operation before any
preparation capable of an observable effect. Layer 2 is
:func:`require_effect`, called by every effect-producing sink (xdotool
verbs, AT-SPI DoAction/EditableText/GrabFocus/selection/value writes,
clipboard writes and restores, window-management requests, modifier
releases, compositor and Windows primitives) with the effect it is about
to produce. A sink that finds no valid grant refuses; it never infers
authority from an attached session.

Nothing here is cryptographic: components on this path are locally
trusted, and the worker boundary needs structural validation and instance
binding because omission, stale messages and compatibility code are the
realistic failures.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import math
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from .contracts import AuthorityRefusedError, InputError

#: Wire/interpretation version of :class:`OperationGrant`. A record naming
#: another version is incompatible, never interpreted.
PROTOCOL_VERSION = "vtcu.operation_grant/1"
#: Version of the qualification registry the grant was admitted against.
QUALIFICATION_REGISTRY_VERSION = "vtcu.route_qualification/1"
#: The one lifetime contract in force: admission validity is a deadline and
#: the route's execution boundary re-validates instance, generation and
#: expiry at every sink. Queue delay never extends the deadline.
LIFETIME_CONTRACT_ID = "vtcu.lifetime.operation_deadline/1"
#: One operation, one grant; effects consumed only as enumerated, each
#: consumption recorded, no reuse for another operation.
CONSUMPTION_POLICY = "vtcu.consumption.single_operation/1"

MODE_FIELD = "mode"


class OperationMode:
    EXACT = "exact"
    BEST_EFFORT = "best_effort"
    ALL = (EXACT, BEST_EFFORT)


# -- denial codes ----------------------------------------------------------
MODE_REQUIRED = "mode_required"
MODE_INVALID = "mode_invalid"
ROUTE_UNQUALIFIED = "route_unqualified"
ROUTE_UNAVAILABLE = "route_unavailable"
ENVIRONMENT_UNQUALIFIED = "environment_unqualified"
OPERATION_UNKNOWN = "operation_unknown"
AUTHORITY_MISSING = "authority_missing"
AUTHORITY_MALFORMED = "authority_malformed"
AUTHORITY_INCOMPATIBLE = "authority_incompatible"
AUTHORITY_EXPIRED = "authority_expired"
AUTHORITY_STALE = "authority_stale"
AUTHORITY_DISPLACED = "authority_displaced"
AUTHORITY_WRONG_WORKER = "authority_wrong_worker"
AUTHORITY_CONSUMED = "authority_consumed"
#: The grant's request was cancelled after admission (a grant
#: expires on cancellation). Distinct from ``authority_expired`` so a caller
#: can tell an operator's cancellation from a lapsed deadline; equally
#: terminal, and never a statement about effects admitted before it.
AUTHORITY_REVOKED = "authority_revoked"
AUTHORITY_OPERATION_MISMATCH = "authority_operation_mismatch"
AUTHORITY_TARGET_MISMATCH = "authority_target_mismatch"
AUTHORITY_ARGUMENT_MISMATCH = "authority_argument_mismatch"
AUTHORITY_PLAN_VIOLATION = "authority_plan_violation"
AUTHORITY_EFFECT_UNLISTED = "authority_effect_unlisted"
AUTHORITY_SEQUENCE_VIOLATION = "authority_sequence_violation"
AUTHORITY_EFFECT_BUDGET_EXHAUSTED = "authority_effect_budget_exhausted"
CLEANUP_UNAUTHORIZED = "cleanup_unauthorized"
CLEANUP_OWNERSHIP_LOST = "cleanup_ownership_lost"
CLEANUP_OWNERSHIP_UNPROVEN = "cleanup_ownership_unproven"
#: Helper-domain sink refusals (``vtcu.helper_domain/1``,
#: :mod:`src.platform.helper_domain`): a covered helper - an xdotool effect
#: helper - runs only inside its operation's helper domain, and refuses
#: before it exists when that cannot be established. Never a fallback to an
#: uncontained run; equally terminal and not applied.
HELPER_DOMAIN_UNAVAILABLE = "helper_domain_unavailable"
HELPER_DOMAIN_CLOSED = "helper_domain_closed"
HELPER_MEMBERSHIP_UNPROVEN = "helper_membership_unproven"
HELPER_CONTRACT_REFUSED = "helper_contract_refused"
HELPER_DISPATCH_UNBOUND = "helper_dispatch_unbound"

# -- effect outcomes (monotonic) --------------------------------------------
NOT_APPLIED = "not_applied"
MAY_HAVE_APPLIED = "may_have_applied"
APPLIED = "applied"
_OUTCOME_RANK = {NOT_APPLIED: 0, MAY_HAVE_APPLIED: 1, APPLIED: 2}

# -- primary outcomes ---------------------------------------------------------
PRIMARY_REFUSED = "refused"
PRIMARY_PARTIAL = "partial"
PRIMARY_UNKNOWN_COMPLETION = "unknown_completion"

# -- effect roles -------------------------------------------------------------
PREPARATION = "preparation"
PRIMARY = "primary"
CLEANUP = "cleanup"
_ROLES = (PREPARATION, PRIMARY, CLEANUP)

# -- acknowledgement rules ---------------------------------------------------
#: The primitive was handed to the platform (a subprocess ran, a request
#: was written). It proves invocation, not delivery to any recipient.
ACK_DISPATCH_ONLY = "dispatch_only"
#: The provider answered the call (DoAction returned, setContents returned).
#: It proves the provider performed the named operation on the object it
#: resolved - not that the object corresponds to the authorized anchor.
ACK_PROVIDER_REPLY = "provider_reply"


def merge_outcome(existing: Optional[str], new: Optional[str]) -> str:
    """Monotonic per-effect merge: evidence only ever advances."""
    a = _OUTCOME_RANK.get(existing or NOT_APPLIED, 0)
    b = _OUTCOME_RANK.get(new or NOT_APPLIED, 0)
    return existing if a >= b and existing in _OUTCOME_RANK else (new if new in _OUTCOME_RANK else NOT_APPLIED)


# -- effect vocabulary -------------------------------------------------------
# Every sink names the kind it is about to produce. The vocabulary is closed:
# a kind not listed here is never permitted.
FOCUS_ACTIVATE = "focus.activate"
POINTER_MOTION = "pointer.motion"
POINTER_BUTTON = "pointer.button"
POINTER_WHEEL = "pointer.wheel"
KEYBOARD_KEY = "keyboard.key"
KEYBOARD_TEXT = "keyboard.text"
KEYBOARD_MODIFIER_RELEASE = "keyboard.modifier_release"
CLIPBOARD_WRITE = "clipboard.write"
CLIPBOARD_RESTORE = "clipboard.restore"
ATSPI_ACTION = "atspi.action"
ATSPI_TEXT = "atspi.text"
ATSPI_VALUE = "atspi.value"
ATSPI_SELECTION = "atspi.selection"
ATSPI_SCROLL = "atspi.scroll"
ATSPI_FOCUS = "atspi.focus"
WINDOW_CLOSE = "window.close"
WINDOW_RESIZE = "window.resize"
PROCESS_LAUNCH = "process.launch"
PROCESS_TERMINATE = "process.terminate"
COMPOSITOR_CLICK = "compositor.click"
COMPOSITOR_KEY = "compositor.key"
COMPOSITOR_ACTION = "compositor.action"
COMPOSITOR_FOCUS = "compositor.focus"
PORTAL_INPUT = "portal.input"
UIA_INVOKE = "uia.invoke"
UIA_VALUE = "uia.value"
UIA_SELECTION = "uia.selection"
UIA_FOCUS = "uia.focus"
UIA_SCROLL = "uia.scroll"
UIA_WINDOW = "uia.window"

EFFECT_KINDS = frozenset({
    FOCUS_ACTIVATE, POINTER_MOTION, POINTER_BUTTON, POINTER_WHEEL,
    KEYBOARD_KEY, KEYBOARD_TEXT, KEYBOARD_MODIFIER_RELEASE,
    CLIPBOARD_WRITE, CLIPBOARD_RESTORE,
    ATSPI_ACTION, ATSPI_TEXT, ATSPI_VALUE, ATSPI_SELECTION, ATSPI_SCROLL, ATSPI_FOCUS,
    WINDOW_CLOSE, WINDOW_RESIZE, PROCESS_LAUNCH, PROCESS_TERMINATE,
    COMPOSITOR_CLICK, COMPOSITOR_KEY, COMPOSITOR_ACTION, COMPOSITOR_FOCUS,
    PORTAL_INPUT,
    UIA_INVOKE, UIA_VALUE, UIA_SELECTION, UIA_FOCUS, UIA_SCROLL, UIA_WINDOW,
})

#: Kinds that reach the seat's global input: they address no window, the
#: server routes them wherever focus or the pointer is.
GLOBAL_INPUT_KINDS = frozenset({
    POINTER_MOTION, POINTER_BUTTON, POINTER_WHEEL,
    KEYBOARD_KEY, KEYBOARD_TEXT, KEYBOARD_MODIFIER_RELEASE,
})

#: Cleanup kinds and the resource family each one releases. A cleanup is
#: authorized only for a concrete resource this execution *acquired*
#: (``EffectPermit.acquired``) and still owns: the modifier key it pressed,
#: the button it holds, the clipboard value it wrote, the focus it moved.
#: Kind history is not ownership - an admitted ``a`` never owned Control.
CLEANUP_RESOURCES: Dict[str, str] = {
    KEYBOARD_MODIFIER_RELEASE: "keyboard.modifier",
    POINTER_BUTTON: "pointer.button",
    CLIPBOARD_RESTORE: "clipboard",
    FOCUS_ACTIVATE: "focus",
}


def resource_key(family: str, name: Any) -> str:
    """The ownership key of one concrete resource (``keyboard.modifier:Control_L``)."""
    return f"{family}:{name}"


@dataclass(frozen=True)
class EffectDescriptor:
    """One effect a grant may permit: its kind, role and acknowledgement rule."""

    kind: str
    role: str
    acknowledgement: str = ACK_DISPATCH_ONLY

    def to_wire(self) -> Dict[str, Any]:
        return {"kind": self.kind, "role": self.role, "acknowledgement": self.acknowledgement}

    @staticmethod
    def from_wire(record: Any) -> "EffectDescriptor":
        if not isinstance(record, dict) or set(record) != {"kind", "role", "acknowledgement"}:
            raise ValueError(f"effect descriptor keys {sorted(record) if isinstance(record, dict) else type(record).__name__}")
        kind, role, ack = record["kind"], record["role"], record["acknowledgement"]
        if not isinstance(kind, str) or kind not in EFFECT_KINDS:
            raise ValueError(f"unknown effect kind {kind!r}")
        if role not in _ROLES:
            raise ValueError(f"unknown effect role {role!r}")
        if ack not in (ACK_DISPATCH_ONLY, ACK_PROVIDER_REPLY):
            raise ValueError(f"unknown acknowledgement rule {ack!r}")
        return EffectDescriptor(kind, role, ack)


# -- route qualification registry -------------------------------------------

QUALIFIED = "qualified"
UNQUALIFIED = "unqualified"


@dataclass(frozen=True)
class RouteQualification:
    """One registry entry. ``exact_status`` says whether the route may execute
    in ``exact``; ``best_effort`` says whether it belongs to the separately
    admitted best-effort route class. History never promotes either."""

    route_id: str
    provider_id: str
    adapter_id: str
    identity_type: str
    exact_status: str
    dependency: str
    best_effort: bool
    environment_boundary: str
    acknowledgement: str
    evidence_ref: str
    version: int = 1

    @property
    def qualification_id(self) -> str:
        return f"{self.route_id}/{self.exact_status}"


def _q(route_id: str, provider: str, adapter: str, identity: str, dependency: str,
       best_effort: bool, boundary: str, ack: str, evidence: str) -> RouteQualification:
    return RouteQualification(
        route_id=route_id, provider_id=provider, adapter_id=adapter, identity_type=identity,
        exact_status=UNQUALIFIED, dependency=dependency, best_effort=best_effort,
        environment_boundary=boundary, acknowledgement=ack, evidence_ref=evidence,
    )


#: Deny-by-default. Every entry is ``unqualified`` for ``exact``; the ones
#: marked ``best_effort=True`` may be admitted as best-effort automation.
ROUTE_QUALIFICATIONS: Dict[str, RouteQualification] = {
    q.route_id: q for q in (
        _q("x11.global_pointer", "x11", "xdotool", "none (server routes by pointer position)",
           "AUTH-1/AUTH-3: no effect-free recipient proof exists for global pointer input",
           True, "X11 display (Xvfb, Xorg, XWayland, WSLg are distinct)", ACK_DISPATCH_ONLY,
           "state/exact-authority-cutover"),
        _q("x11.global_keyboard", "x11", "xdotool", "none (server routes by focus)",
           "AUTH-1: GrabKey has no effect-free conflict probe; modifier preparation is itself input",
           True, "X11 display", ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
        _q("x11.clipboard", "x11", "xclip", "selection owner (global)",
           "clipboard writes reach every client of the display", True, "X11 display",
           ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
        _q("x11.window_management", "x11", "xdotool", "native window id (WM request)",
           "activation is a WM request whose acceptance is unobserved", True, "X11 display",
           ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
        _q("atspi.action", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2: accessible-to-anchor correspondence unresolved", True,
           "AT-SPI bus of one session", ACK_PROVIDER_REPLY, "state/exact-authority-cutover"),
        _q("atspi.text", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2", True, "AT-SPI bus of one session", ACK_PROVIDER_REPLY,
           "state/exact-authority-cutover"),
        _q("atspi.value", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2", True, "AT-SPI bus of one session", ACK_PROVIDER_REPLY,
           "state/exact-authority-cutover"),
        _q("atspi.selection", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2", True, "AT-SPI bus of one session", ACK_PROVIDER_REPLY,
           "state/exact-authority-cutover"),
        _q("atspi.scroll", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2", True, "AT-SPI bus of one session", ACK_PROVIDER_REPLY,
           "state/exact-authority-cutover"),
        _q("atspi.focus", "at-spi2", "a11y_worker", "accessible object path",
           "AUTH-2", True, "AT-SPI bus of one session", ACK_PROVIDER_REPLY,
           "state/exact-authority-cutover"),
        _q("portal.remote_desktop", "xdg-desktop-portal", "portal_client", "portal session (global)",
           "portal input addresses no window", True, "one portal session", ACK_DISPATCH_ONLY,
           "state/exact-authority-cutover"),
        _q("compositor.native_action", "mutter-broker", "mutter_visual", "compositor window id + AT-SPI root",
           "no ADR-reviewed recipient contract; cell proofs are not qualification", True,
           "one private GNOME cell", ACK_PROVIDER_REPLY, "state/exact-authority-cutover"),
        _q("compositor.keyboard", "mutter-broker", "mutter_visual", "compositor window id",
           "no ADR-reviewed recipient contract", True, "one private GNOME cell",
           ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
        _q("uia.native", "uia", "win_backend", "runtime id + hwnd",
           "no ADR-reviewed recipient contract for UIA patterns", True, "one Windows desktop",
           ACK_PROVIDER_REPLY, "state/exact-authority-cutover"),
        _q("win.global_input", "win32", "pyautogui", "none (SendInput to the foreground)",
           "global input names no recipient", True, "one Windows desktop", ACK_DISPATCH_ONLY,
           "state/exact-authority-cutover"),
        _q("process.lifecycle", "os", "backend", "process id",
           "process signals are owned-process cleanup, not input", True, "this host",
           ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
        _q("backend.best_effort_cascade", "backend", "session", "intended target (non-authoritative)",
           "the legacy selector cascade chooses among the routes above at run time", True,
           "one attached session", ACK_DISPATCH_ONLY, "state/exact-authority-cutover"),
    )
}

#: The route class one public operation executes through. Best-effort admits
#: the backend's legacy cascade as a whole - the cascade picks among the
#: registry's best-effort routes at run time and every sink names the kind it
#: produces. Exact admission resolves the specific route the operation would
#: need and finds it unqualified.
BEST_EFFORT_ROUTE = "backend.best_effort_cascade"


def exact_route_for(operation: str, action_type: Optional[str], action: Optional[Mapping[str, Any]] = None) -> str:
    """The route an exact request would have to qualify. Pure.

    A click addressed by coordinates, a screen region, a visual template or
    OCR text has no accessible target at all: its only route is the global
    pointer, whatever its action type says.
    """
    kind = str(action_type or "")
    if isinstance(action, Mapping) and any(
        action.get(key) is not None for key in ("coords", "region", "visual", "ocr_text")
    ):
        return "x11.global_pointer"
    if operation in ("type", "fill_form"):
        return "atspi.text"
    if operation in ("attach", "activate", "launch"):
        return "x11.window_management"
    if operation in ("close_launch", "close_activation"):
        return "process.lifecycle"
    if operation == "recover":
        return "x11.global_keyboard"
    if operation in ("scroll_into_view", "find"):
        return "atspi.scroll"
    if operation.startswith("compositor_"):
        return "compositor.keyboard" if operation == "compositor_key" else "compositor.native_action"
    if kind in ("press_key", "type_text"):
        return "x11.global_keyboard"
    if kind in ("hover", "hover_text", "drag", "scroll", "click_text", "ocr_click"):
        return "x11.global_pointer"
    if kind in ("switch_window", "move_window", "activate", "dismiss_dialog", "dismiss", "wait_window", "maximize", "resize_window"):
        return "x11.window_management"
    if kind in ("enter_text", "set_text"):
        return "atspi.text"
    if kind in ("set_value",):
        return "atspi.value"
    if kind in ("select_option", "select_row", "select_cell", "toggle", "set_expanded"):
        return "atspi.selection"
    if kind == "scroll_into_view":
        return "atspi.scroll"
    if kind == "focus":
        return "atspi.focus"
    return "atspi.action"


# -- effect enumeration per operation (best-effort cascade) -----------------

def _effects(prep: Sequence[str], primary: Sequence[str], cleanup: Sequence[str]) -> Tuple[EffectDescriptor, ...]:
    out: List[EffectDescriptor] = []
    for kind in prep:
        out.append(EffectDescriptor(kind, PREPARATION, _ack_for(kind)))
    for kind in primary:
        out.append(EffectDescriptor(kind, PRIMARY, _ack_for(kind)))
    for kind in cleanup:
        out.append(EffectDescriptor(kind, CLEANUP, _ack_for(kind)))
    return tuple(out)


def _ack_for(kind: str) -> str:
    if kind.startswith(("atspi.", "uia.", "compositor.action", "compositor.focus")):
        return ACK_PROVIDER_REPLY
    return ACK_DISPATCH_ONLY


_POINTER_PREP = (FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE, ATSPI_SCROLL, UIA_SCROLL, POINTER_MOTION, POINTER_WHEEL)
_POINTER_CLEANUP = (KEYBOARD_MODIFIER_RELEASE, POINTER_BUTTON, FOCUS_ACTIVATE)
_SEMANTIC_PRIMARY = (ATSPI_ACTION, ATSPI_SELECTION, ATSPI_FOCUS, POINTER_MOTION, POINTER_BUTTON,
                     UIA_INVOKE, UIA_SELECTION, UIA_FOCUS, PORTAL_INPUT)
_KEYBOARD_PRIMARY = (KEYBOARD_KEY, KEYBOARD_TEXT, CLIPBOARD_WRITE, PORTAL_INPUT)
_KEYBOARD_CLEANUP = (KEYBOARD_MODIFIER_RELEASE, CLIPBOARD_RESTORE, FOCUS_ACTIVATE)

_ACT_EFFECTS: Dict[str, Tuple[EffectDescriptor, ...]] = {
    "click": _effects(_POINTER_PREP + (ATSPI_FOCUS,), _SEMANTIC_PRIMARY + (KEYBOARD_KEY,), _POINTER_CLEANUP),
    "double_click": _effects(_POINTER_PREP, (POINTER_MOTION, POINTER_BUTTON, UIA_INVOKE, PORTAL_INPUT), _POINTER_CLEANUP),
    "right_click": _effects(_POINTER_PREP, (POINTER_MOTION, POINTER_BUTTON, UIA_INVOKE, PORTAL_INPUT), _POINTER_CLEANUP),
    "click_text": _effects(_POINTER_PREP, (POINTER_MOTION, POINTER_BUTTON, PORTAL_INPUT), _POINTER_CLEANUP),
    "click_tab": _effects(_POINTER_PREP + (ATSPI_FOCUS,), _SEMANTIC_PRIMARY, _POINTER_CLEANUP),
    "click_target": _effects(_POINTER_PREP + (ATSPI_FOCUS,), _SEMANTIC_PRIMARY + (KEYBOARD_KEY,), _POINTER_CLEANUP),
    "hover": _effects((FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE), (POINTER_MOTION, PORTAL_INPUT), (KEYBOARD_MODIFIER_RELEASE,)),
    "hover_text": _effects((FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE), (POINTER_MOTION, PORTAL_INPUT), (KEYBOARD_MODIFIER_RELEASE,)),
    "scroll": _effects((FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE, POINTER_MOTION, ATSPI_ACTION, ATSPI_FOCUS, POINTER_BUTTON),
                       (POINTER_WHEEL, UIA_SCROLL, PORTAL_INPUT), (KEYBOARD_MODIFIER_RELEASE,)),
    "scroll_into_view": _effects((FOCUS_ACTIVATE, POINTER_MOTION), (ATSPI_SCROLL, POINTER_WHEEL, UIA_SCROLL), ()),
    "drag": _effects((FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE), (POINTER_MOTION, POINTER_BUTTON, PORTAL_INPUT), _POINTER_CLEANUP),
    "press_key": _effects((FOCUS_ACTIVATE,), (KEYBOARD_KEY, PORTAL_INPUT), (KEYBOARD_MODIFIER_RELEASE,)),
    "type_text": _effects((FOCUS_ACTIVATE,), _KEYBOARD_PRIMARY, _KEYBOARD_CLEANUP),
    "enter_text": _effects((FOCUS_ACTIVATE, ATSPI_FOCUS, ATSPI_SCROLL, POINTER_MOTION, POINTER_BUTTON, KEYBOARD_MODIFIER_RELEASE),
                           (ATSPI_TEXT, UIA_VALUE) + _KEYBOARD_PRIMARY, _KEYBOARD_CLEANUP),
    "set_text": _effects((FOCUS_ACTIVATE, ATSPI_FOCUS, POINTER_MOTION, POINTER_BUTTON),
                         (ATSPI_TEXT, UIA_VALUE) + _KEYBOARD_PRIMARY, _KEYBOARD_CLEANUP),
    "focus": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL), (ATSPI_FOCUS, UIA_FOCUS, POINTER_MOTION, POINTER_BUTTON), ()),
    "toggle": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL, ATSPI_FOCUS), _SEMANTIC_PRIMARY, ()),
    "set_expanded": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL), _SEMANTIC_PRIMARY, ()),
    "select_option": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL, ATSPI_FOCUS), _SEMANTIC_PRIMARY + (POINTER_WHEEL,), ()),
    "select_row": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL, ATSPI_FOCUS), _SEMANTIC_PRIMARY + (POINTER_WHEEL,), ()),
    "select_cell": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL, ATSPI_FOCUS), _SEMANTIC_PRIMARY + (POINTER_WHEEL,), ()),
    "set_value": _effects((FOCUS_ACTIVATE, ATSPI_FOCUS), (ATSPI_VALUE, UIA_VALUE, ATSPI_TEXT), ()),
    "activate": _effects((FOCUS_ACTIVATE, KEYBOARD_KEY), _SEMANTIC_PRIMARY + (UIA_WINDOW,), ()),
    "invoke_menu_item": _effects((FOCUS_ACTIVATE, ATSPI_FOCUS), _SEMANTIC_PRIMARY + (KEYBOARD_KEY,), ()),
    "switch_window": _effects((KEYBOARD_KEY,), (FOCUS_ACTIVATE, UIA_WINDOW), ()),
    "move_window": _effects((KEYBOARD_KEY,), (FOCUS_ACTIVATE, UIA_WINDOW), ()),
    "dismiss_dialog": _effects((FOCUS_ACTIVATE,), (KEYBOARD_KEY, WINDOW_CLOSE, ATSPI_ACTION, UIA_INVOKE, UIA_WINDOW), (FOCUS_ACTIVATE,)),
    "dismiss": _effects((FOCUS_ACTIVATE,), (KEYBOARD_KEY, WINDOW_CLOSE, ATSPI_ACTION, UIA_INVOKE, UIA_WINDOW), (FOCUS_ACTIVATE,)),
    "wait_window": _effects((), (), ()),
    "maximize": _effects((FOCUS_ACTIVATE,), (KEYBOARD_KEY, UIA_WINDOW), ()),
    "resize_window": _effects((), (WINDOW_RESIZE, UIA_WINDOW), ()),
    "close_window": _effects((), (WINDOW_CLOSE, UIA_WINDOW), ()),
    "resize": _effects((), (WINDOW_RESIZE, UIA_WINDOW), ()),
    "close_app": _effects((), (PROCESS_TERMINATE, WINDOW_CLOSE, UIA_WINDOW), ()),
    "launch": _effects((KEYBOARD_KEY,), (PROCESS_LAUNCH, FOCUS_ACTIVATE, UIA_WINDOW), ()),
    "relaunch_app": _effects((KEYBOARD_KEY,), (PROCESS_TERMINATE, PROCESS_LAUNCH, FOCUS_ACTIVATE, UIA_WINDOW), ()),
    "expand": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL), _SEMANTIC_PRIMARY, ()),
    "collapse": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL), _SEMANTIC_PRIMARY, ()),
    "select_combo": _effects((FOCUS_ACTIVATE, ATSPI_SCROLL, ATSPI_FOCUS), _SEMANTIC_PRIMARY + (POINTER_WHEEL,), ()),
    "open_context_menu": _effects(_POINTER_PREP, (POINTER_MOTION, POINTER_BUTTON, ATSPI_ACTION, UIA_INVOKE, KEYBOARD_KEY), _POINTER_CLEANUP),
    # find_window adopts AND activates the window it resolves (the backends'
    # find_window -> activate_window), exactly the selection switch_window
    # performs, so it declares the same effects instead of none.
    "find_window": _effects((KEYBOARD_KEY,), (FOCUS_ACTIVATE, UIA_WINDOW), ()),
    # Read-only act types: nothing to permit.
    "assert_text": (), "assert_not_text": (), "assert_screenshot_changed": (), "assert_visual": (),
    "screenshot": (), "wait": (), "list_windows": (), "diagnostics": (),
    "discover": (), "visual_probe": (),
}

_TYPE_EFFECTS = _effects(
    (FOCUS_ACTIVATE, ATSPI_FOCUS, ATSPI_SCROLL, POINTER_MOTION, POINTER_BUTTON, KEYBOARD_MODIFIER_RELEASE, POINTER_WHEEL),
    (ATSPI_TEXT, UIA_VALUE, ATSPI_ACTION, ATSPI_SELECTION, UIA_INVOKE) + _KEYBOARD_PRIMARY,
    _KEYBOARD_CLEANUP + (POINTER_BUTTON,),
)
_RECOVER_EFFECTS = _effects(
    (FOCUS_ACTIVATE,), (KEYBOARD_KEY, WINDOW_CLOSE, ATSPI_ACTION, ATSPI_FOCUS, POINTER_MOTION, POINTER_BUTTON, UIA_INVOKE, UIA_WINDOW),
    (FOCUS_ACTIVATE, KEYBOARD_MODIFIER_RELEASE),
)
_LIFECYCLE_EFFECTS: Dict[str, Tuple[EffectDescriptor, ...]] = {
    "attach": _effects((KEYBOARD_KEY,), (FOCUS_ACTIVATE, UIA_WINDOW, PROCESS_LAUNCH), ()),
    # An activation may put the foreground back where it found it - a
    # conditional cleanup, admitted only against the focus the activation
    # itself took (EffectPermit.acquired) and still holds.
    "activate": _effects((KEYBOARD_KEY,), (FOCUS_ACTIVATE, UIA_WINDOW, PROCESS_LAUNCH), (FOCUS_ACTIVATE,)),
    "launch": _effects((KEYBOARD_KEY,), (PROCESS_LAUNCH, FOCUS_ACTIVATE, UIA_WINDOW), ()),
    "close_launch": _effects((), (PROCESS_TERMINATE, WINDOW_CLOSE, UIA_WINDOW), ()),
    "close_activation": _effects((), (PROCESS_TERMINATE, WINDOW_CLOSE, UIA_WINDOW), ()),
    "scroll_into_view": _ACT_EFFECTS["scroll_into_view"],
    "find": _ACT_EFFECTS["scroll_into_view"],
    "compositor_click": _effects((), (COMPOSITOR_CLICK,), ()),
    "compositor_key": _effects((), (COMPOSITOR_KEY,), ()),
    "compositor_invoke": _effects((), (COMPOSITOR_ACTION,), ()),
    "compositor_focus": _effects((), (COMPOSITOR_FOCUS,), ()),
}

_ALL_ACT_EFFECTS = tuple(sorted({d for descs in _ACT_EFFECTS.values() for d in descs}, key=lambda d: (d.role, d.kind)))


def _dedupe(descs: Sequence[EffectDescriptor]) -> Tuple[EffectDescriptor, ...]:
    seen: Dict[Tuple[str, str], EffectDescriptor] = {}
    for d in descs:
        seen.setdefault((d.kind, d.role), d)
    return tuple(seen.values())


def _act_effects_for(action: Any) -> Tuple[EffectDescriptor, ...]:
    """Effects of one act action, with the schema's spelling aliases
    resolved so ``key``/``hotkey`` admit what ``press_key`` admits."""
    if not isinstance(action, Mapping):
        return ()
    kind = str(action.get("type") or "")
    if kind not in _ACT_EFFECTS:
        from ..script.schema import resolve_action_type

        resolved = resolve_action_type(kind) if kind else None
        kind = resolved or kind
    # An unknown action type is validated (and refused) downstream; its
    # grant lists nothing, so no sink can execute for it.
    return _ACT_EFFECTS.get(kind, ())


def enumerate_effects(operation: str, request: Mapping[str, Any]) -> Optional[Tuple[EffectDescriptor, ...]]:
    """The complete effect set one best-effort operation may produce. Pure.

    ``None`` means the operation is not an effectful public operation this
    contract admits (admission answers ``operation_unknown``).
    """
    if operation == "act":
        return _act_effects_for(request.get("action"))
    if operation == "type":
        return _TYPE_EFFECTS
    if operation == "fill_form":
        return _dedupe(_TYPE_EFFECTS + _ACT_EFFECTS["toggle"] + _ACT_EFFECTS["click"] + _ACT_EFFECTS["press_key"])
    if operation == "perform":
        plan = request.get("plan")
        steps = plan.get("steps") if isinstance(plan, Mapping) else plan
        collected: List[EffectDescriptor] = []
        if isinstance(steps, Sequence) and not isinstance(steps, str):
            for step in steps:
                if not isinstance(step, Mapping):
                    continue
                nested = step.get("action")
                collected.extend(_act_effects_for(nested if isinstance(nested, Mapping) else step))
            # A perform plan may auto-scroll and branch into type-like steps.
            collected.extend(_ACT_EFFECTS["scroll_into_view"])
            return _dedupe(collected)
        return _dedupe(_ALL_ACT_EFFECTS)
    if operation == "recover":
        return _RECOVER_EFFECTS
    return _LIFECYCLE_EFFECTS.get(operation)


# -- environment identity ---------------------------------------------------

def environment_identity() -> Dict[str, Any]:
    """Read-only identity of the execution environment this process sees."""
    session_type = os.environ.get("XDG_SESSION_TYPE", "")
    display = os.environ.get("DISPLAY", "")
    wayland = os.environ.get("WAYLAND_DISPLAY", "")
    if os.name == "nt":
        server = "win32"
    elif session_type == "wayland" or (wayland and not display):
        server = "wayland"
    elif display:
        server = "x11"
    else:
        server = "none"
    return {
        "platform": "windows" if os.name == "nt" else "linux",
        "display_server": server,
        "session_type": session_type,
        "display": display,
        "wayland_display": wayland,
    }


# -- material arguments: what a grant binds and what a sink presents --------

#: The argument names that identify a material mutation. A sink presents
#: the ones it is about to act on; the guard compares each against the
#: values the admitted request (or the current plan step) carries under
#: the same name. Names outside this set are recorded, never compared.
MATERIAL_KEYS = frozenset({
    "coords", "text", "key", "button", "clicks", "repeat", "name", "role", "automation_id",
    "action_name", "value", "direction", "amount", "exe", "arguments", "window_id",
    "width", "height", "keysym", "target", "checked", "path", "index",
    # positional-only or state-changing arguments of the worker's mutating
    # methods, bound like the keyword ones (a toggle's direction, an
    # expander's state, a row/cell address, a regex selector)
    "expanded", "name_re", "row_text", "row_index", "column", "column_index", "where",
    # the wire-presentable names that were unbound: a drag's corners, the
    # popup-dispatch pixels and its one-slot token, the arm's receipt and
    # frame hash, click addressing (region, bbox, at-spi path/root index,
    # visual match and its confidence/multiscale), the drag's pacing, and
    # the drag delta that survives origin resolution
    "x1", "y1", "x2", "y2", "x", "y", "token", "receipt", "frame_sha256",
    "region", "bbox", "atspi_index_path", "atspi_root_index", "visual",
    "confidence", "multiscale", "move_delay", "drag_delta",
    # a selection dimension the ingress classifies: fixable by a
    # grant, compared like every other selector field
    "text_discriminator",
})

#: The value-class subset: what a mutation WRITES or how it is repeated,
#: as opposed to which target it addresses. A tuple that fixes no value
#: for one of these, while another tuple of the request does, admits none.
_VALUE_MATERIAL_KEYS = frozenset({
    "text", "value", "key", "keysym", "checked", "expanded", "clicks", "repeat", "amount", "direction",
    "exe", "arguments", "width", "height", "path", "row_text", "row_index", "column",
    "column_index", "where",
})

#: Request fields that carry the same material as a sink's ``text``: the
#: schema spells the value to enter three ways.
_MATERIAL_ALIASES: Dict[str, Tuple[str, ...]] = {
    "text": ("text", "text_value", "value"),
    "coords": ("coords",),
    "key": ("key", "foreground_key", "button_key"),
}

#: Chords the best-effort text cascade sends on its own behalf (clear the
#: field, paste). They are admitted with every text-entering operation so
#: the guard can bind ``key`` strictly to the request otherwise.
_TEXT_MECHANISM_KEYS: Tuple[str, ...] = ("ctrl+a", "ctrl+v", "Delete", "BackSpace")
_TEXT_ENTERING_ACTIONS = frozenset({"type_text", "enter_text", "set_text", "set_value"})
#: The chord an append sends before its keystrokes, so that they land at the
#: end of the value and not wherever the caret was left. Admitted only with
#: a text entry that asks to append (``replace: false``).
APPEND_CARET_KEY = "ctrl+End"
#: Operations that select a window. On Windows the foreground lock is
#: released by one synthetic ``VK_NONAME`` key before SetForegroundWindow;
#: that keyboard effect is admitted as preparation, bound to that one key.
_WINDOW_SELECTING_ACTIONS = frozenset({"switch_window", "move_window", "activate", "launch", "relaunch_app",
                                       "find_window"})
_WINDOW_SELECTING_OPERATIONS = frozenset({"attach", "activate", "launch"})
FOREGROUND_LOCK_KEY = "VK_NONAME"
#: The key a GTK 3 push button is pressed with once it holds keyboard focus.
#: Its accessibility action runs the button's handler inside the
#: accessibility call, and a dialog the handler opens that way freezes the
#: application once it is dismissed. Admitted, bound to this one key, with
#: every request that presses a button: a click, a control's activation, a
#: submit button.
BUTTON_PRESS_KEY = "space"
_BUTTON_PRESSING_ACTIONS = frozenset({"click", "click_target", "activate"})
_BUTTON_NAMES = {"left": 1, "middle": 2, "right": 3, "1": 1, "2": 2, "3": 3}


def _freeze(value: Any) -> Any:
    """Deep-immutable view: dicts become read-only proxies, lists tuples."""
    if isinstance(value, MappingProxyType):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value: Any) -> Any:
    """Plain JSON-shaped copy of a frozen value (for the wire and receipts)."""
    if isinstance(value, Mapping):
        return {str(k): _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


def _json_shaped(value: Any, depth: int = 0) -> bool:
    """True when ``value`` is made only of JSON scalars, lists and string-keyed maps."""
    if depth > 12:
        return False
    if value is None or isinstance(value, (str, bool, int, float)):
        return not (isinstance(value, float) and not math.isfinite(value))
    if isinstance(value, (list, tuple)):
        return all(_json_shaped(v, depth + 1) for v in value)
    if isinstance(value, Mapping):
        return all(isinstance(k, str) and _json_shaped(v, depth + 1) for k, v in value.items())
    return False


#: The X11 keysym name of each printable character a keyboard types. A key
#: is one material whether a request spells it ``*`` or a sink ``asterisk``.
CHARACTER_KEYSYMS: Dict[str, str] = {
    " ": "space", "!": "exclam", '"': "quotedbl", "#": "numbersign", "$": "dollar",
    "%": "percent", "&": "ampersand", "'": "apostrophe", "(": "parenleft",
    ")": "parenright", "*": "asterisk", "+": "plus", ",": "comma", "-": "minus",
    ".": "period", "/": "slash", ":": "colon", ";": "semicolon", "<": "less",
    "=": "equal", ">": "greater", "?": "question", "@": "at", "[": "bracketleft",
    "\\": "backslash", "]": "bracketright", "^": "asciicircum", "_": "underscore",
    "`": "grave", "{": "braceleft", "|": "bar", "}": "braceright", "~": "asciitilde",
}


def chord_parts(key: str) -> List[str]:
    """The keys of a ``+``-joined chord, each printable character named as
    its keysym (``*`` as ``asterisk``). ``+`` joins a chord, so a ``+`` key
    is a lone ``+`` or the last of ``ctrl++``."""
    if key == "+":
        parts = ["+"]
    elif key.endswith("++"):
        parts = key[:-2].split("+") + ["+"]
    else:
        parts = key.split("+")
    return [CHARACTER_KEYSYMS.get(part, part) for part in parts]


def canonical_material(key: str, value: Any) -> Any:
    """One comparable form per material name, so ``(110, 110)`` and
    ``[110, 110]`` agree, ``left`` and ``1`` agree, and ``Ctrl+A`` and
    ``ctrl+a`` agree, as do ``*`` and ``asterisk``; text is compared
    byte-exact."""
    if key == "coords":
        if isinstance(value, Mapping):
            value = (value.get("x"), value.get("y"))
        if isinstance(value, (list, tuple)) and len(value) == 2:
            try:
                return (int(value[0]), int(value[1]))
            except (TypeError, ValueError):
                return ("?", repr(value))
        return ("?", repr(value))
    if key == "button":
        text = str(value).strip().casefold()
        return _BUTTON_NAMES.get(text, text)
    if key == "key":
        return "".join("+".join(chord_parts(str(value))).split()).casefold()
    if key in ("clicks", "repeat", "amount", "width", "height", "keysym", "index",
               "x1", "y1", "x2", "y2", "x", "y"):
        try:
            return int(value)
        except (TypeError, ValueError):
            return ("?", repr(value))
    if key in ("move_delay", "confidence"):
        try:
            return float(value)
        except (TypeError, ValueError):
            return ("?", repr(value))
    if key == "drag_delta":
        # A two-number delta; presented as a pair, compared as a pair.
        if isinstance(value, (list, tuple)) and len(value) == 2:
            try:
                return (int(value[0]), int(value[1]))
            except (TypeError, ValueError):
                pass
        return ("?", repr(value))
    if key == "role":
        # ONE role vocabulary on both sides of every comparison.
        # A sink reads the platform's raw role (AT-SPI ``push button``, ``page
        # tab``); a grant carries the normalized one the scene reports
        # (``button``, ``tab item``). Both map through the same normalizer, so
        # equivalent spellings agree and different roles still differ.
        from ..backends.roles import normalize_role_name
        return normalize_role_name(str(value))
    if key == "path" and isinstance(value, (list, tuple)):
        # A menu label path: the grant stores it frozen (a tuple), the wire
        # presents a list. One form - the ordered labels - on both sides
        # (a frozen admitted path had
        # compared ``str(tuple)`` against ``str(list)`` and refused every
        # legitimate ``invoke_menu_item``).
        return tuple(str(item) for item in value)
    if key in ("window_id", "name", "automation_id", "action_name", "direction", "exe", "target", "path",
               "token", "frame_sha256", "visual"):
        return str(value)
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), canonical_material("", v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(canonical_material("", v) for v in value)
    return value


#: Keys under which an admitted request carries a SEPARATE material
#: operation: a form's fields, a submit target, an on_error action. The
#: values inside are bound to their own tuple, never pooled with the
#: request's other values (field A's text is not admitted for field B).
_SUBOPERATION_KEYS = ("fields", "submit", "on_error", "dismissals")
#: Flags admission adds to a request that every tuple of it inherits.
_TUPLE_FLAGS = ("mechanism_keys", "foreground_key")


#: The only nested containers whose entries are themselves material tuples of
#: the SAME operation: a ``perform`` material's ordered step list. Every other
#: nested structure (``verify``, ``expect``, ``query``, ``meta``, an unknown
#: key, a list) is not the canonical operation and contributes no authority:
#: a key that merely happens to be named ``name`` or ``coords``
#: inside it is data, never material.
_MATERIAL_CONTAINERS = ("plan",)


def _collect_material_values(bound: Any, key: str, out: List[Any]) -> None:
    """Every value ONE admitted material tuple carries under ``key`` (or one
    of its schema aliases) at the tuple's OWN top level - the canonical
    effect-bearing fields of the operation. Nested structures are never
    scraped by key name; a reference's query contributes only
    through :func:`admitted_values`' explicit semantic-field rule, and
    sub-operations (:data:`_SUBOPERATION_KEYS`) are their own tuples. The one
    structural exception is :data:`_MATERIAL_CONTAINERS`, whose entries are
    themselves tuples of this operation (a plan's steps)."""
    names = _MATERIAL_ALIASES.get(key, (key,))
    if isinstance(bound, Mapping):
        for name, value in bound.items():
            if name in _SUBOPERATION_KEYS:
                continue
            if name in names and value is not None:
                out.append(canonical_material(key, value))
            elif name in _MATERIAL_CONTAINERS and isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, Mapping):
                        _collect_material_values(item, key, out)
    elif isinstance(bound, (list, tuple)):
        # A reference binding: a list of projections of ONE node, each a flat
        # selection mapping.
        for item in bound:
            if isinstance(item, Mapping):
                _collect_material_values(item, key, out)


def admitted_values(bound: Mapping[str, Any], key: str) -> Optional[List[Any]]:
    """The canonical values ``key`` may take under ONE admitted material
    tuple, or ``None`` when that tuple does not fix the dimension at all
    (a click on a named control fixes no coordinates: the cascade resolves
    them, and the guard records rather than compares them)."""
    found: List[Any] = []
    if key in ELEMENT_SELECTOR_FIELDS and isinstance(bound, Mapping) and _tuple_addresses_by_reference(bound):
        # A reference-addressed tuple's element is the ONE node the issuer
        # bound at admission: its locators are owned by ``reference_binding``
        # alone - never by a value the caller wrote beside the reference or
        # nested anywhere inside it. The caller's own query states only the
        # semantic identity it asked for (its top-level name/role/...), which
        # the binding's discriminators then pin to that one node.
        _collect_material_values(bound.get(REFERENCE_BINDING_KEY), key, found)
        if key in _QUERY_SEMANTIC_FIELDS:
            handle = bound.get("handle")
            for query in (bound.get("query"), handle.get("query") if isinstance(handle, Mapping) else None):
                if isinstance(query, Mapping) and query.get(key) is not None:
                    found.append(canonical_material(key, query[key]))
        return found or None
    _collect_material_values(bound, key, found)
    if key == "key":
        text_ops = bool(bound.get("mechanism_keys")) if isinstance(bound, Mapping) else False
        if text_ops:
            found.extend(canonical_material("key", k) for k in _TEXT_MECHANISM_KEYS)
            if bound.get("replace") is False:
                found.append(canonical_material("key", APPEND_CARET_KEY))
    return found or None


def admitted_operations(bound: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """The material tuples an admitted request authorizes, each the complete
    material of ONE operation on ONE target: the request's own target and
    values; one tuple per form field; the submit button (or key); an
    on_error action. A sink's presented material must match one tuple as a
    whole - a name from one tuple and a text from another is not admitted,
    so field A's text can never be written into field B."""
    if not isinstance(bound, Mapping):
        return [bound]
    flags = {name: bound[name] for name in _TUPLE_FLAGS if name in bound}
    tuples: List[Mapping[str, Any]] = []
    main = {name: value for name, value in bound.items() if name not in _SUBOPERATION_KEYS}
    if any(name not in _TUPLE_FLAGS for name in main):
        tuples.append(main)
    fields = bound.get("fields")
    if isinstance(fields, (list, tuple)):
        for field_material in fields:
            if isinstance(field_material, Mapping):
                tuples.append({**flags, **field_material})
    submit = bound.get("submit")
    if isinstance(submit, Mapping):
        button = submit.get("button")
        if isinstance(button, Mapping):
            tuples.append({**flags, **button, "button_key": BUTTON_PRESS_KEY})
        elif button is not None:
            tuples.append({**flags, "target": button, "button_key": BUTTON_PRESS_KEY})
        if submit.get("key") is not None:
            tuples.append({**flags, "key": submit["key"]})
    on_error = bound.get("on_error")
    if isinstance(on_error, Mapping) and isinstance(on_error.get("action"), Mapping):
        tuples.extend({**flags, **t} for t in admitted_operations(on_error["action"]))
    # A ``recover`` on an AT-SPI frame binding: one tuple per dialog-dismissal
    # button the ISSUER bound at admission (session_authority). Each is a
    # reference tuple, so its element is exactly that bound node; the main
    # tuple still owns the Escape key and nothing else.
    dismissals = bound.get("dismissals")
    if isinstance(dismissals, (list, tuple)):
        for dismissal in dismissals:
            if isinstance(dismissal, Mapping):
                tuples.append({**flags, **dismissal})
    return tuples or [main]


#: Click-family kinds whose ``coords`` name the pixels a positional click
#: (a popup dispatch's ``x``/``y``) presents alongside the ``coords`` entry.
_COORDS_CLICK_KINDS = frozenset({"click", "double_click", "right_click", "open_context_menu", "hover"})


def _parse_point(value: Any) -> Optional[Tuple[int, int]]:
    """``(x, y)`` from the shapes a request may spell coordinates in
    (``[x, y]``, ``(x, y)``, ``{"x": .., "y": ..}``, ``"x, y"``), or
    ``None`` when the value is absent or not int-coercible."""
    if isinstance(value, Mapping):
        value = (value.get("x"), value.get("y"))
    elif isinstance(value, str):
        parts = value.split(",")
        if len(parts) != 2:
            return None
        value = (parts[0], parts[1])
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        return None
    try:
        return int(value[0]), int(value[1])
    except (TypeError, ValueError):
        return None


def _normalize_drag_material(action: Mapping[str, Any], out: Dict[str, Any]) -> None:
    """Record a drag's corners and its origin-invariant delta when the
    request itself states them. A parse failure records nothing extra - the
    dimensions stay open and admission never raises here: corners the
    executor resolves through a window origin or a control bbox are then
    recorded, not compared, while the delta still binds the mutation."""
    start = _parse_point(action.get("coords"))
    if start is not None:
        out["x1"], out["y1"] = start
    end = _parse_point(action.get("to"))
    if end is not None:
        out["x2"], out["y2"] = end
    offset = action.get("offset")
    offset_point = _parse_point(offset) if isinstance(offset, Mapping) else None
    if offset_point is not None:
        out["drag_delta"] = list(offset_point)
    elif start is not None and end is not None:
        out["drag_delta"] = [end[0] - start[0], end[1] - start[1]]


def _action_material(action: Any) -> Dict[str, Any]:
    """Binding-grade record of one act action: every field verbatim
    (text included - a length is not an identity), plus the mechanism
    chords a text entry may legitimately send and the positional dimensions
    a drag or a coordinate click presents on the wire."""
    if not isinstance(action, Mapping):
        return {}
    out: Dict[str, Any] = {}
    for key, value in action.items():
        if _json_shaped(value):
            out[str(key)] = _thaw(value)
    kind = str(action.get("type") or "")
    if kind not in _ACT_EFFECTS:
        from ..script.schema import resolve_action_type

        kind = (resolve_action_type(kind) if kind else None) or kind
    if kind in _TEXT_ENTERING_ACTIONS:
        out["mechanism_keys"] = True
    if kind in ("expand", "collapse"):
        # The action type itself names the one state its set_expanded sink
        # may present; owned by the grant, never left for the dispatch to
        # choose (unspecified is not caller-authorized).
        out["expanded"] = kind == "expand"
    if kind == "press_key":
        # A key press admitted without ``repeat`` admits exactly one press:
        # the count is owned by the grant, never left for the sink to
        # choose, as the clicks of a coordinate click are.
        out.setdefault("repeat", 1)
    if kind in _WINDOW_SELECTING_ACTIONS:
        out["foreground_key"] = FOREGROUND_LOCK_KEY
    if kind in _BUTTON_PRESSING_ACTIONS and SELECTION_REPLACEMENT_KEY not in action:
        # A selection replacement presses no button: its grant lists one
        # SelectionItem Select and nothing else, and its material is read
        # back as the click it came from, which carries nothing more.
        out["button_key"] = BUTTON_PRESS_KEY
    if kind == "drag":
        _normalize_drag_material(action, out)
    elif kind in _COORDS_CLICK_KINDS:
        point = _parse_point(action.get("coords"))
        if point is not None:
            out["x"], out["y"] = point
    on_error = action.get("on_error")
    if isinstance(on_error, Mapping) and isinstance(on_error.get("action"), Mapping):
        out["on_error"] = {"action": _action_material(on_error["action"])}
    return out


def _tuple_mismatch(bound: Mapping[str, Any], presented: Mapping[str, Any],
                    derived: Optional[Mapping[str, List[Any]]] = None,
                    known: Optional[frozenset] = None) -> Optional[Dict[str, Any]]:
    """``None`` when every presented material name this ONE tuple fixes
    carries an admitted (or derived) value; otherwise the first mismatch.
    A name the request fixes SOMEWHERE (``known``) but this tuple does not
    is a mismatch too: the request knows that dimension and this tuple's
    silence means "no such value here" (the submit button takes no text)."""
    for key, value in presented.items():
        if key not in MATERIAL_KEYS:
            continue
        allowed = admitted_values(bound, key)
        if allowed is None:
            if known is not None and key in known:
                return {"argument": key, "presented": _thaw(value), "admitted": []}
            continue
        canonical = canonical_material(key, value)
        if canonical in allowed:
            continue
        if derived and canonical in derived.get(key, ()):
            continue
        return {"argument": key, "presented": _thaw(value), "admitted": [_thaw(v) for v in allowed]}
    return None


def _projection_fixed_names(projection: Any, names: Iterable[str]) -> set:
    """The admitted names of ``names`` that ONE reference-binding projection
    fixes. A binding is a list of alternative spellings of ONE node; each
    projection alone describes it."""
    fixed = set()
    if isinstance(projection, Mapping):
        for name in names:
            if projection.get(name) is not None:
                fixed.add(name)
    return fixed


def _reference_projections(bound: Mapping[str, Any]) -> list:
    """The spelling projections of a reference tuple's admission binding."""
    if not _tuple_addresses_by_reference(bound):
        return []
    binding = bound.get(REFERENCE_BINDING_KEY)
    if not isinstance(binding, (list, tuple)):
        return []
    return [p for p in binding if isinstance(p, Mapping)]


def _omission_mismatch(bound: Mapping[str, Any], presented: Mapping[str, Any],
                       derived: Optional[Mapping[Tuple[int, str], List[Any]]],
                       complete_for: frozenset) -> Optional[Dict[str, Any]]:
    """With ``complete_for`` set (worker ingress only): the first name the
    method can carry and THIS tuple fixes that the wire omits. Presented
    names were already verified by :func:`_tuple_mismatch`; omission is
    what is left - and omitting a fixed selector presents a different
    operation, never a narrower one.

    A reference tuple's binding carries ALTERNATIVE spellings of one node
    (the retained selector and the semantic lift), not one required
    superset: a dispatch whose wire presents ONE projection completely
    omits nothing. A reference with no binding, or no complete projection
    on the wire, requires every fixed name as before."""
    required = [
        name for name in complete_for
        if name in MATERIAL_KEYS and name not in presented
        and admitted_values(bound, name) is not None
    ]
    if not required:
        return None
    projections = _reference_projections(bound)
    if any(
        (fixed := _projection_fixed_names(p, complete_for)) and fixed <= presented.keys()
        for p in projections
    ):
        return None
    return {"argument": required[0], "presented": None,
            "admitted": [_thaw(v) for v in admitted_values(bound, required[0])],
            "omitted": True}


def material_matches(bound: Mapping[str, Any], presented: Mapping[str, Any],
                     derived: Optional[Mapping[Tuple[int, str], List[Any]]] = None, *,
                     complete_for: Optional[frozenset] = None,
                     ingress_method: Optional[str] = None,
                     sources_out: Optional[Dict[str, str]] = None,
                     location_observed: Optional[Callable[..., bool]] = None,
                     popup_worker_token: Optional[str] = None,
                     matched_out: Optional[Dict[str, Any]] = None,
                     ) -> Optional[Dict[str, Any]]:
    """``None`` when the presented material matches ONE admitted operation
    tuple as a whole (:func:`admitted_operations`): every name that tuple
    fixes carries that tuple's value. Values are never pooled across
    tuples - a form field's text is admitted for that field only, a
    submit button's name only for the submit. Otherwise the mismatch the
    closest tuple reports: the one that agrees with the most presented
    names, and among those the one that fixes the most. A submit button
    refused for its bounds is then reported for its bounds, not for a name
    that the text field's tuple does not carry.

    ``complete_for`` (worker ingress only) tightens "as a whole" further:
    every name in the set the matched tuple fixes must be PRESENTED too.
    A dispatch that drops a fixed selector from the wire would otherwise
    let the worker fall back to a cached or different target; an omitted
    fixed name is a mismatch, never a widening. Names the method's own
    signature cannot carry stay outside the set, so legitimate subset
    presentations still pass.

    ``ingress_method`` (worker ingress only) closes the world: every
    presented field must have an authority source under the matched tuple
    (:func:`ingress_field_sources`); a field the tuple leaves unspecified
    is not thereby the caller's to choose. The sources of the matching
    tuple are written to ``sources_out``, and the matched tuple itself to
    ``matched_out["tuple"]`` (the worker derives exact-node continuity from
    it: :func:`bound_node_identity`)."""
    best: Optional[Dict[str, Any]] = None
    best_rank: Tuple[int, int] = (-1, -1)
    candidates = admitted_operations(bound)
    # The VALUE dimensions the request fixes anywhere: a tuple silent on one
    # of them admits no value for it (the submit button takes no text).
    # Target dimensions (name, role, coords...) are the cascade's to
    # resolve, so a tuple silent on them still records rather than compares.
    known = frozenset(
        key for key in presented
        if key in _VALUE_MATERIAL_KEYS and any(admitted_values(c, key) is not None for c in candidates)
    )
    for index, candidate in enumerate(candidates):
        # Derived values belong to the tuple their admitted source came
        # from (`derive_material` records `tuples`); none travel across.
        own_derived = None
        if derived:
            own_derived = {key: values for (i, key), values in derived.items() if i == index}
        mismatch = _tuple_mismatch(candidate, presented, own_derived, known)
        if mismatch is None and complete_for is not None:
            mismatch = _omission_mismatch(candidate, presented, own_derived, complete_for)
        if mismatch is None and ingress_method is not None:
            sources, mismatch = ingress_field_sources(ingress_method, candidate, presented, location_observed,
                                                      popup_worker_token)
            if mismatch is None and sources_out is not None:
                sources_out.clear()
                sources_out.update(sources)
                for key, values in (own_derived or {}).items():
                    if key in presented and canonical_material(key, presented[key]) in values \
                            and canonical_material(key, presented[key]) not in (admitted_values(candidate, key) or ()):
                        sources_out[key] = SOURCE_TARGET_BOUND_OBSERVATION
        if mismatch is None:
            if matched_out is not None:
                matched_out["tuple"] = candidate
            return None
        fixed = [key for key in presented if key in MATERIAL_KEYS and admitted_values(candidate, key) is not None]
        agreeing = sum(
            1 for key in fixed
            if canonical_material(key, presented[key]) in (admitted_values(candidate, key) or ())
        )
        rank = (agreeing, len(fixed))
        if rank > best_rank:
            best, best_rank = mismatch, rank
    return best


def admitted_values_any(bound: Mapping[str, Any], key: str) -> Optional[List[Any]]:
    """The union of ``key``'s admitted values over every tuple of the
    request - for derivation sources, which may come from any tuple."""
    found: List[Any] = []
    for candidate in admitted_operations(bound):
        found.extend(admitted_values(candidate, key) or [])
    return found or None


# -- authority sources: who owns each effect-bearing request field -----------
#
# Invariant: no effect-bearing field receives authority merely
# because the caller supplied it. At the worker ingress EVERY field a
# mutating request presents is classified into exactly one source below;
# a field no source owns is refused. "The grant is silent on it" is never
# a source: silence is ``unspecified``, not ``caller-authorized``.

#: The grant fixes the value; the presented value must be the admitted one.
SOURCE_GRANT = "grant"
#: The worker resolves it from its own state under the grant (a popup
#: slot's live token; coordinates read from the bound accessible's bounds
#: at the sink). Never taken from the request.
SOURCE_WORKER_RESOLUTION = "worker_resolution"
#: A derivation preimage the worker itself read from the exact element and
#: recipient this dispatch addresses, with no content-capable dispatch since.
SOURCE_TARGET_BOUND_OBSERVATION = "target_bound_observation"
#: The method's own default: presenting it is the same call as omitting it.
SOURCE_PROTOCOL_CONSTANT = "protocol_constant"
#: Provably cannot widen the effect (it can only narrow or name nothing).
SOURCE_SEMANTICALLY_IRRELEVANT = "semantically_irrelevant"
#: (There is no "issuer reference resolution" source. A
#: reference-addressed grant carries the resolved node's selection fields in
#: its ``reference_binding``, fixed at admission; they are ``grant``.)
#: Everything else: refused before the method runs.
SOURCE_FORBIDDEN = "forbidden_caller_input"

AUTHORITY_SOURCES = (
    SOURCE_GRANT, SOURCE_WORKER_RESOLUTION, SOURCE_TARGET_BOUND_OBSERVATION,
    SOURCE_PROTOCOL_CONSTANT, SOURCE_SEMANTICALLY_IRRELEVANT,
    SOURCE_FORBIDDEN,
)

#: Field classes: what dimension of the effect a field decides.
FIELD_SELECT = "accessible_selection"   # which accessible (name, role, a path hint...)
FIELD_LOCATE = "screen_location"        # which pixel (coords, region, template...)
FIELD_VALUE = "payload"                 # what is written, state, direction, count
FIELD_PACE = "pacing"                   # timing of an admitted motion
FIELD_WORKER_TOKEN = "worker_token"     # a worker-minted slot handle
FIELD_NARROWING = "narrowing_flag"      # can only remove routes, never add one
FIELD_IGNORED = "ignored_by_method"     # the Linux method provably never reads it

_NO_DEFAULT = object()


def _selector_fields(*, text_alias: bool = False, pins: bool = True) -> Dict[str, Tuple[str, Any]]:
    fields: Dict[str, Tuple[str, Any]] = {
        "automation_id": (FIELD_SELECT, ""),
        "name": (FIELD_SELECT, None),
        "name_re": (FIELD_SELECT, ""),
        "role": (FIELD_SELECT, ""),
        "index": (FIELD_SELECT, 0),
        "text_discriminator": (FIELD_SELECT, None),
    }
    if text_alias:
        # click/hover read ``text`` as a name alias: it selects, it writes nothing.
        fields["text"] = (FIELD_SELECT, "")
    if pins:
        # Scene-bound tie-breakers: a bbox chooses among (or, alone, finds)
        # accessibles by geometry; a root/path is followed first. Both steer
        # WHICH accessible receives the effect, so they select.
        fields["bbox"] = (FIELD_SELECT, None)
        fields["atspi_root_index"] = (FIELD_SELECT, None)
        fields["atspi_index_path"] = (FIELD_SELECT, None)
    return fields


#: Windows/OCR selector fields the schema allows on any action. ``click``,
#: ``hover``, ``click_tab`` and ``invoke_menu_item`` take them into a
#: ``**kwargs`` they never read (``click`` reads only ``text_discriminator``
#: from it), so there they are inert; every ``**sel`` method forwards them to
#: ``_find_single``, where they raise before any effect, so there they are
#: left unclassified and refuse.
_IGNORED_BY_POINTER_METHODS: Dict[str, Tuple[str, Any]] = {
    key: (FIELD_IGNORED, None)
    for key in ("best_match", "class_name", "control_type", "depth", "title", "title_re",
                "uia_identity", "ocr_text")
}

_POINTER_LOCATION: Dict[str, Tuple[str, Any]] = {
    "coords": (FIELD_LOCATE, None),
    "region": (FIELD_LOCATE, None),
    "visual": (FIELD_LOCATE, ""),
    "confidence": (FIELD_LOCATE, 0.8),
    "multiscale": (FIELD_LOCATE, False),
}

#: The complete presentable surface of every mutating worker method. A
#: request field absent from its method's table is refused (closed world):
#: ``**kwargs``/``**sel`` in a backend signature is not an open door.
INGRESS_FIELDS: Dict[str, Dict[str, Tuple[str, Any]]] = {
    "click": {**_IGNORED_BY_POINTER_METHODS, **_selector_fields(text_alias=True), **_POINTER_LOCATION},
    "hover": {**_IGNORED_BY_POINTER_METHODS, **_selector_fields(text_alias=True), **_POINTER_LOCATION},
    "click_tab": {**_IGNORED_BY_POINTER_METHODS, "value": (FIELD_VALUE, ""), **_selector_fields(text_alias=True)},
    # ``direct`` can only remove routes: one EditableText write, no other tier.
    "set_text": {"text": (FIELD_VALUE, ""), "direct": (FIELD_NARROWING, False), **_selector_fields()},
    "focus": {**_selector_fields(text_alias=True), "semantic_only": (FIELD_NARROWING, False)},
    "activate": _selector_fields(text_alias=True),
    "scroll_into_view": _selector_fields(text_alias=True),
    "toggle": {"checked": (FIELD_VALUE, None), **_selector_fields(text_alias=True)},
    "set_expanded": {"expanded": (FIELD_VALUE, None), **_selector_fields(text_alias=True)},
    "set_value": {"value": (FIELD_VALUE, None), **_selector_fields(text_alias=True)},
    "select_combo": {"value": (FIELD_VALUE, ""), **_selector_fields(text_alias=True)},
    "select_option": {"value": (FIELD_VALUE, ""), **_selector_fields(text_alias=True)},
    "select_row": {
        "where": (FIELD_VALUE, None), "row_text": (FIELD_VALUE, ""), "row_index": (FIELD_VALUE, None),
        **_selector_fields(text_alias=True),
    },
    "select_cell": {
        "column": (FIELD_VALUE, None), "column_index": (FIELD_VALUE, None),
        "where": (FIELD_VALUE, None), "row_text": (FIELD_VALUE, ""), "row_index": (FIELD_VALUE, None),
        **_selector_fields(text_alias=True),
    },
    "invoke_menu_item": {**_IGNORED_BY_POINTER_METHODS, "path": (FIELD_VALUE, None)},
    "drag": {
        "x1": (FIELD_LOCATE, _NO_DEFAULT), "y1": (FIELD_LOCATE, _NO_DEFAULT),
        "x2": (FIELD_LOCATE, _NO_DEFAULT), "y2": (FIELD_LOCATE, _NO_DEFAULT),
        "move_delay": (FIELD_PACE, 0.0),
    },
    "popup_selection_arm": {"receipt": (FIELD_VALUE, _NO_DEFAULT), "frame_sha256": (FIELD_VALUE, _NO_DEFAULT)},
    "popup_selection_dispatch": {
        "x": (FIELD_LOCATE, _NO_DEFAULT), "y": (FIELD_LOCATE, _NO_DEFAULT),
        "token": (FIELD_WORKER_TOKEN, _NO_DEFAULT),
    },
    # Close only releases the slot its token names; it can create no effect.
    "popup_selection_close": {"token": (FIELD_NARROWING, _NO_DEFAULT)},
    # do_action's four wire fields, always presented ("" when unused).
    "do_action": {
        "automation_id": (FIELD_SELECT, ""), "name": (FIELD_SELECT, ""),
        "role": (FIELD_SELECT, ""), "action_name": (FIELD_VALUE, ""),
    },
}

#: Fields the ingress synthesizes itself from other presented fields (never
#: read from the wire): a drag's origin-invariant delta.
_INGRESS_SYNTHESIZED = frozenset({"drag_delta"})

#: Keys by which an admitted tuple names its target INDIRECTLY: the issuer
#: resolves them against its retained scene after admission.
_REFERENCE_KEYS = ("target", "handle", "query")

#: A popup slot token is worker state; only a grant that names a popup
#: capture authority may present one.
_POPUP_AUTHORITY_KEYS = ("popup_capture_id",)


def _bound_element_key(candidate: Mapping[str, Any]) -> Optional[str]:
    """The element a tuple admits: its own selection fields, or - for a
    reference-addressed tuple - the ONE node its ``reference_binding``
    names (every projection describes that node; the first is its key)."""
    if not _tuple_addresses_by_reference(candidate):
        return element_key(candidate)
    binding = candidate.get(REFERENCE_BINDING_KEY)
    if isinstance(binding, (list, tuple)):
        for projection in binding:
            if isinstance(projection, Mapping):
                key = element_key(projection)
                if key is not None:
                    return key
    return None


#: The fields of an admission-bound node that the worker re-proves at
#: dispatch: its position (root + path, a locator) and the
#: identity it must still carry there (semantic fields and screen bounds).
_BOUND_NODE_FIELDS = ("atspi_root_index", "atspi_index_path", "name", "role", "automation_id",
                      "text_discriminator", "bbox", "atspi_object")

#: The issuer-only binding field carrying the admitted node's
#: AT-SPI object instance (``{"bus_name", "object_path"}``, read by the walk
#: that produced the scene). Never a selector, never presented on the wire.
ATSPI_OBJECT_KEY = "atspi_object"


def object_identity(address: Any) -> Optional[str]:
    """The canonical instance identity of one AT-SPI object - its D-Bus
    ``bus_name`` plus ``object_path`` - or ``None`` when either half is
    missing or malformed. Position, name, role and bounds describe a slot;
    this names the object that occupies it."""
    if not isinstance(address, Mapping):
        return None
    bus_name, object_path = address.get("bus_name"), address.get("object_path")
    if not isinstance(bus_name, str) or not bus_name:
        return None
    if not isinstance(object_path, str) or not object_path.startswith("/"):
        return None
    return bus_name + "|" + object_path


def bound_node_identity(candidate: Any) -> Optional[Dict[str, Any]]:
    """The exact node a matched tuple's ``reference_binding`` fixed at
    admission, or ``None`` when the tuple is not admission-bound (a direct
    selector, or a reference with no binding - which admits no locator).

    Once a node is bound, BOUND EXECUTION may use exactly that node or
    refuse: the backend's discovery cascade (bbox hit-test, global
    name/role search, index choice among twins) is never an execution
    fallback for it. A binding with no AT-SPI position carries no identity
    the worker can re-prove, so it is returned marked ``provable: False`` and
    the dispatch refuses."""
    if not isinstance(candidate, Mapping) or not _tuple_addresses_by_reference(candidate):
        return None
    binding = candidate.get(REFERENCE_BINDING_KEY)
    if not isinstance(binding, (list, tuple)) or not binding:
        return None
    node: Dict[str, Any] = {}
    for projection in binding:
        if not isinstance(projection, Mapping):
            continue
        for key in _BOUND_NODE_FIELDS:
            value = projection.get(key)
            if value is not None and key not in node:
                node[key] = _thaw(value)
    # A binding is provable only with its position AND the
    # object instance the walk read there; a slot without its occupant's
    # identity cannot tell the admitted object from a replacement.
    node["provable"] = (node.get("atspi_root_index") is not None and node.get("atspi_index_path") is not None
                        and object_identity(node.get(ATSPI_OBJECT_KEY)) is not None)
    return node


#: The semantic identity a reference's query states (never a locator).
_QUERY_SEMANTIC_FIELDS = frozenset({"automation_id", "name", "name_re", "role"})
#: Locators that tell same-named elements apart. A reference tuple's binding
#: fixes them, and a dispatch whose method accepts one must present it: an
#: omitted discriminator would let a lookup settle on a same-named twin.
_REFERENCE_DISCRIMINATORS = ("bbox", "atspi_root_index", "atspi_index_path")

#: The issuer-internal field that carries a reference's admission-time
#: binding. Never caller input: the session strips it from every incoming
#: request before it binds (:func:`strip_reference_bindings`).
REFERENCE_BINDING_KEY = "reference_binding"


def strip_reference_bindings(value: Any) -> Any:
    """``value`` with every :data:`REFERENCE_BINDING_KEY` removed at any
    depth: a binding is written by the issuer at admission, never taken
    from the request."""
    if isinstance(value, Mapping):
        return {k: strip_reference_bindings(v) for k, v in value.items() if k != REFERENCE_BINDING_KEY}
    if isinstance(value, list):
        return [strip_reference_bindings(v) for v in value]
    return value


def _tuple_addresses_by_reference(candidate: Mapping[str, Any]) -> bool:
    return any(candidate.get(key) not in (None, "", {}) for key in _REFERENCE_KEYS)


def _is_protocol_default(value: Any, default: Any) -> bool:
    if default is _NO_DEFAULT:
        return False
    if value is None:
        return True  # absent, not presented (None is dropped at ingress anyway)
    if isinstance(value, bool) or isinstance(default, bool):
        return type(value) is type(default) and value == default
    return value == default


def _drag_corner_source(key: str, candidate: Mapping[str, Any], presented: Mapping[str, Any],
                        reference: bool,
                        location_observed: Optional[Callable[..., bool]]) -> Optional[str]:
    """The authority source of one drag corner, or ``None`` when no source
    owns it (see :func:`ingress_field_sources`)."""
    if admitted_values(candidate, key) is not None:
        return SOURCE_GRANT
    if key in ("x2", "y2"):
        # end = start + the grant's delta; the delta itself is compared.
        if admitted_values(candidate, "drag_delta") is None:
            return None
        start = [_drag_corner_source(k, candidate, presented, reference, location_observed) for k in ("x1", "y1")]
        return SOURCE_GRANT if all(s is not None for s in start) else None
    if location_observed is None:
        return None
    element = _bound_element_key(candidate)
    if element is None:
        return None
    required = None
    if reference:
        bound_node = bound_node_identity(candidate) or {}
        required = object_identity(bound_node.get(ATSPI_OBJECT_KEY))
        if required is None:
            return None
    if location_observed(element, presented.get("x1"), presented.get("y1"), required):
        return SOURCE_TARGET_BOUND_OBSERVATION
    return None


def ingress_field_sources(method: str, candidate: Mapping[str, Any], presented: Mapping[str, Any],
                          location_observed: Optional[Callable[..., bool]] = None,
                          popup_worker_token: Optional[str] = None,
                          ) -> Tuple[Dict[str, str], Optional[Dict[str, Any]]]:
    """Classify every field a mutating worker request presents against ONE
    admitted tuple. Returns ``(sources, mismatch)``: ``sources`` maps each
    presented field to its authority source; ``mismatch`` is the first field
    no source owns (``None`` when every field has an owner). Fixed fields
    are marked ``grant`` here; their VALUES are compared by
    :func:`material_matches`.

    A drag's corners are owned as a PAIR. The end is grant-derived when the
    grant fixes the drag's delta (the ingress compares the presented delta,
    so end = start + admitted delta). The start is grant-fixed, or it is a
    ``control_coords`` result THIS worker returned for the grant's own
    element on the bound recipient at this step (``location_observed``) -
    for a reference-addressed grant, the element its ``reference_binding``
    fixed at admission; never for a pixel no read produced."""
    spec = INGRESS_FIELDS.get(method)
    sources: Dict[str, str] = {}
    if spec is None:
        return sources, {"argument": "method", "presented": method, "admitted": [],
                         "detail": "method_unclassified"}
    reference = _tuple_addresses_by_reference(candidate)
    popup_named = any(candidate.get(key) not in (None, "") for key in _POPUP_AUTHORITY_KEYS)
    for key, value in presented.items():
        if key in _INGRESS_SYNTHESIZED:
            sources[key] = SOURCE_WORKER_RESOLUTION
            continue
        entry = spec.get(key)
        if entry is None:
            return sources, {"argument": key, "presented": _thaw(value), "admitted": [],
                             "detail": "field_unclassified"}
        field_class, default = entry
        if method == "drag" and key in ("x1", "y1", "x2", "y2"):
            source = _drag_corner_source(key, candidate, presented, reference, location_observed)
            if source is not None:
                sources[key] = source
                continue
            return sources, {"argument": key, "presented": _thaw(value), "admitted": [],
                             "field_class": field_class, "detail": "caller_added_unfixed"}
        if key in MATERIAL_KEYS and admitted_values(candidate, key) is not None:
            sources[key] = SOURCE_GRANT
            continue
        if field_class == FIELD_WORKER_TOKEN:
            # A worker slot token is presentable only by a grant that names a
            # popup capture AND pins this exact slot (the issuer resolved the
            # capture to its armed slot at admission); the slot itself then
            # enforces liveness and single use.
            if popup_named and isinstance(popup_worker_token, str) and popup_worker_token \
                    and value == popup_worker_token:
                sources[key] = SOURCE_WORKER_RESOLUTION
                continue
            return sources, {"argument": key, "presented": _thaw(value), "admitted": [],
                             "field_class": field_class, "detail": "popup_token_unbound"}
        elif field_class in (FIELD_NARROWING, FIELD_IGNORED):
            sources[key] = SOURCE_SEMANTICALLY_IRRELEVANT
            continue
        elif _is_protocol_default(value, default):
            sources[key] = SOURCE_PROTOCOL_CONSTANT
            continue
        return sources, {"argument": key, "presented": _thaw(value), "admitted": [],
                         "field_class": field_class, "detail": "caller_added_unfixed"}
    if reference:
        for key in _REFERENCE_DISCRIMINATORS:
            fixed = admitted_values(candidate, key)
            if key in spec and fixed is not None and key not in presented:
                # A binding's projections are alternative spellings of one
                # node: one complete projection pins it, whatever it omits
                # of the other spellings' discriminators.
                projections = _reference_projections(candidate)
                if any(
                    (pinned := [inner for inner in _REFERENCE_DISCRIMINATORS
                                if inner in spec and projection.get(inner) is not None])
                    and all(inner in presented for inner in pinned)
                    for projection in projections
                ):
                    continue
                return sources, {"argument": key, "presented": None, "admitted": [_thaw(v) for v in fixed],
                                 "omitted": True, "detail": "reference_discriminator_omitted"}
    return sources, None


# -- the grant ---------------------------------------------------------------

_GRANT_FIELDS = (
    "protocol_version", "grant_id", "request_id", "worker_instance_id", "issuer_instance_id",
    "mode", "route_id", "qualification_id", "qualification_version",
    "provider_id", "adapter_id", "provider_instance_generation",
    "environment_identity", "environment_qualification_id",
    "binding_generation", "target_generation",
    "target_identity", "anchor_context",
    "operation", "effect_relevant_arguments",
    "allowed_effects", "sequence_policy", "max_effects",
    "created_at", "expires_at", "lifetime_contract_id", "consumption_policy",
)

SEQUENCE_ENUMERATED = "enumerated"
SEQUENCE_ORDERED = "ordered"


@dataclass(frozen=True)
class OperationGrant:
    protocol_version: str
    grant_id: str
    request_id: str
    worker_instance_id: Optional[str]
    issuer_instance_id: str
    mode: str
    route_id: str
    qualification_id: str
    qualification_version: str
    provider_id: str
    adapter_id: str
    provider_instance_generation: Optional[int]
    environment_identity: Mapping[str, Any]
    environment_qualification_id: Optional[str]
    binding_generation: Optional[int]
    target_generation: Optional[int]
    target_identity: Mapping[str, Any]
    anchor_context: Mapping[str, Any]
    operation: str
    effect_relevant_arguments: Mapping[str, Any]
    allowed_effects: Tuple[EffectDescriptor, ...]
    sequence_policy: str
    max_effects: int
    created_at: float
    expires_at: float
    lifetime_contract_id: str
    consumption_policy: str

    def __post_init__(self) -> None:
        # Nested maps and lists are frozen once, here, so nothing that holds
        # a grant (a ledger, a context, a receipt) can edit its authority.
        for name in ("environment_identity", "target_identity", "anchor_context", "effect_relevant_arguments"):
            object.__setattr__(self, name, _freeze(getattr(self, name)))
        object.__setattr__(self, "allowed_effects", tuple(self.allowed_effects))

    @property
    def allowed_kinds(self) -> frozenset:
        return frozenset(d.kind for d in self.allowed_effects)

    @property
    def plan(self) -> Optional[Tuple[Mapping[str, Any], ...]]:
        """The ordered step materials of a ``perform`` grant; ``None`` for
        an operation that is one step."""
        steps = self.effect_relevant_arguments.get("plan")
        return tuple(steps) if isinstance(steps, tuple) else None

    def bound_material(self, plan_index: Optional[int]) -> Mapping[str, Any]:
        """What a sink's material is compared against: the whole admitted
        request, or the one plan step the executor is on. A planned grant
        with no active step has NO bound material - the whole-plan set is
        never the bound material of a dispatch (all steps pooled would be
        a widening the forward-only cursor exists to prevent)."""
        plan = self.plan
        if plan is None:
            return self.effect_relevant_arguments
        if plan_index is None or not (0 <= plan_index < len(plan)):
            raise AuthorityRefusedError(
                AUTHORITY_PLAN_VIOLATION,
                f"grant {self.grant_id} carries a plan of {len(plan)} steps and has no active step "
                f"(plan_index={plan_index!r}); the whole-plan material set is never the bound material "
                "of a dispatch - enter the step the dispatch executes",
                receipt={"grant_id": self.grant_id, "plan_index": plan_index},
            )
        return plan[plan_index]

    def permits(self, kind: str, role: Optional[str] = None) -> Optional[EffectDescriptor]:
        for d in self.allowed_effects:
            if d.kind == kind and (role is None or d.role == role):
                return d
        return None

    def to_wire(self) -> Dict[str, Any]:
        record = {name: getattr(self, name) for name in _GRANT_FIELDS}
        for name in ("environment_identity", "target_identity", "anchor_context", "effect_relevant_arguments"):
            record[name] = _thaw(getattr(self, name))
        record["allowed_effects"] = [d.to_wire() for d in self.allowed_effects]
        return record

    def summary(self) -> Dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "request_id": self.request_id,
            "mode": self.mode,
            "route_id": self.route_id,
            "qualification_id": self.qualification_id,
            "qualification_version": self.qualification_version,
            "worker_instance_id": self.worker_instance_id,
            "provider_instance_generation": self.provider_instance_generation,
            "binding_generation": self.binding_generation,
            "expires_at": self.expires_at,
        }


class GrantValidation(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def grant_from_wire(record: Any) -> OperationGrant:
    """Strict decode. Anything off-contract raises :class:`GrantValidation`
    with the denial code it maps to; nothing is defaulted or repaired."""
    if record is None:
        raise GrantValidation(AUTHORITY_MISSING, "no operation grant on the request")
    if not isinstance(record, dict):
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant is {type(record).__name__}, not an object")
    keys = set(record)
    expected = set(_GRANT_FIELDS)
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant keys: missing {missing}, unknown {extra}")
    if record["protocol_version"] != PROTOCOL_VERSION:
        raise GrantValidation(
            AUTHORITY_INCOMPATIBLE,
            f"grant protocol {record['protocol_version']!r} is not {PROTOCOL_VERSION!r}",
        )
    if record["qualification_version"] != QUALIFICATION_REGISTRY_VERSION:
        raise GrantValidation(
            AUTHORITY_INCOMPATIBLE,
            f"qualification registry {record['qualification_version']!r} is not {QUALIFICATION_REGISTRY_VERSION!r}",
        )
    if record["lifetime_contract_id"] != LIFETIME_CONTRACT_ID or record["consumption_policy"] != CONSUMPTION_POLICY:
        raise GrantValidation(AUTHORITY_INCOMPATIBLE, "unknown lifetime or consumption contract")

    def text(name: str, optional: bool = False) -> Optional[str]:
        value = record[name]
        if value is None and optional:
            return None
        if not isinstance(value, str) or not value:
            raise GrantValidation(AUTHORITY_MALFORMED, f"grant field {name!r} must be a non-empty string")
        return value

    def integer(name: str) -> Optional[int]:
        value = record[name]
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise GrantValidation(AUTHORITY_MALFORMED, f"grant field {name!r} must be an integer or null")
        return value

    def number(name: str) -> float:
        value = record[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise GrantValidation(AUTHORITY_MALFORMED, f"grant field {name!r} must be a finite number")
        return float(value)

    def mapping(name: str) -> Dict[str, Any]:
        value = record[name]
        if not isinstance(value, dict) or not _json_shaped(value):
            raise GrantValidation(
                AUTHORITY_MALFORMED,
                f"grant field {name!r} must be an object of JSON scalars, lists and string-keyed objects",
            )
        return dict(value)

    mode = text("mode")
    if mode not in OperationMode.ALL:
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant mode {mode!r} is not exact|best_effort")
    route_id = text("route_id")
    if route_id not in ROUTE_QUALIFICATIONS:
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant names unregistered route {route_id!r}")
    effects_raw = record["allowed_effects"]
    if not isinstance(effects_raw, list):
        raise GrantValidation(AUTHORITY_MALFORMED, "allowed_effects must be a list")
    try:
        effects = tuple(EffectDescriptor.from_wire(item) for item in effects_raw)
    except ValueError as exc:
        raise GrantValidation(AUTHORITY_MALFORMED, f"allowed_effects: {exc}") from exc
    sequence_policy = text("sequence_policy")
    if sequence_policy not in (SEQUENCE_ENUMERATED, SEQUENCE_ORDERED):
        raise GrantValidation(AUTHORITY_MALFORMED, f"unknown sequence policy {sequence_policy!r}")
    max_effects = integer("max_effects")
    if max_effects is None or max_effects < 0:
        raise GrantValidation(AUTHORITY_MALFORMED, "max_effects must be a non-negative integer")
    created_at, expires_at = number("created_at"), number("expires_at")
    if expires_at < created_at:
        raise GrantValidation(AUTHORITY_MALFORMED, "expires_at precedes created_at")
    grant = OperationGrant(
        protocol_version=PROTOCOL_VERSION,
        grant_id=text("grant_id"),
        request_id=text("request_id"),
        worker_instance_id=text("worker_instance_id", optional=True),
        issuer_instance_id=text("issuer_instance_id"),
        mode=mode,
        route_id=route_id,
        qualification_id=text("qualification_id"),
        qualification_version=QUALIFICATION_REGISTRY_VERSION,
        provider_id=text("provider_id"),
        adapter_id=text("adapter_id"),
        provider_instance_generation=integer("provider_instance_generation"),
        environment_identity=mapping("environment_identity"),
        environment_qualification_id=text("environment_qualification_id", optional=True),
        binding_generation=integer("binding_generation"),
        target_generation=integer("target_generation"),
        target_identity=mapping("target_identity"),
        anchor_context=mapping("anchor_context"),
        operation=text("operation"),
        effect_relevant_arguments=mapping("effect_relevant_arguments"),
        allowed_effects=effects,
        sequence_policy=sequence_policy,
        max_effects=max_effects,
        created_at=created_at,
        expires_at=expires_at,
        lifetime_contract_id=LIFETIME_CONTRACT_ID,
        consumption_policy=CONSUMPTION_POLICY,
    )
    check_coherence(grant)
    return grant


# -- selection replacement: the issuer-bound conditional Select ----------
#
# One typed clause of ``act.action``.
# A ``click`` whose target T is a SelectionItem may carry
#
#     "selection_replacement": {"container": <ref>, "initial_selection": [<ref>, ...]}
#
# to ask that the COMPLETE initial selection S0 of container C be replaced by
# exactly {T}: T initially unselected, every member of S0 expressly cleared,
# nothing else. A <ref> names one retained scene node, ``{"target": id}`` or
# ``{"query": {...}}``. The clause is a request for permission, never the
# permission: only the session issuer resolves C, T and S0 to exact Windows UIA
# identities and installs that binding in the grant's anchor context;
# admission then narrows the grant to the one Select the clause describes, and
# every Windows Select entry re-proves the binding against the live provider
# before it may enter (``UiaMixin._replace_selection``). The removals and the
# one permitted result follow from the clause itself: there is no separate
# clearing flag to set or to forget.

SELECTION_REPLACEMENT_KEY = "selection_replacement"
SELECTION_REPLACEMENT_SCHEMA = "vtcu.selection_replacement/1"
#: The one primitive a replacement may enter, and the one effect it is admitted as.
SELECTION_REPLACEMENT_METHOD = "uia.SelectionItemPattern.Select"
SELECTION_REPLACEMENT_EFFECTS: Tuple[EffectDescriptor, ...] = (
    EffectDescriptor(UIA_SELECTION, PRIMARY, ACK_PROVIDER_REPLY),
)
#: Most members one clause may name as its complete initial selection.
SELECTION_REPLACEMENT_MAX_MEMBERS = 32
_SELECTION_CLAUSE_FIELDS = frozenset({"container", "initial_selection"})
_SELECTION_REFERENCE_KEYS = ("target", "query")
#: What a clause-carrying click may hold beside the clause: its type, the ONE
#: reference naming T, the issuer's own reference binding and a risk-policy
#: approval token (which can only block). Any other field is a locator, a
#: mechanism, pacing or a recovery this selection-only clause does not authorize.
_SELECTION_ACTION_FIELDS = frozenset({
    "type", "target", "query", SELECTION_REPLACEMENT_KEY, REFERENCE_BINDING_KEY, "approval_token",
})
_SELECTION_BINDING_FIELDS = frozenset({"schema", "effect", "container", "target", "initial_selection"})
_SELECTION_PEER_FIELDS = frozenset({"reference", "node", "uia_identity", "name", "role"})
_SELECTION_IDENTITY_FIELDS = frozenset({"pid", "hwnd", "runtime_id"})


def _canonical_json(value: Any) -> str:
    return json.dumps(_thaw(value), sort_keys=True, separators=(",", ":"))


def _spells_selection_clause(key: Any) -> bool:
    """Whether ``key`` names the clause under any casing or separator. Such a
    key asks for this permission wherever it sits; it is never inert data."""
    return isinstance(key, str) and "".join(ch for ch in key.casefold() if ch.isalnum()) == "selectionreplacement"


def selection_clause_locations(value: Any, root: str = "request") -> List[str]:
    """Every path in ``value``, at any depth, at which a key spells the clause."""
    found: List[str] = []
    pending: List[Tuple[str, Any, frozenset[int]]] = [(root, value, frozenset())]
    while pending:
        path, item, ancestors = pending.pop()
        if not isinstance(item, (Mapping, list, tuple)) or id(item) in ancestors:
            continue
        lineage = ancestors | {id(item)}
        if isinstance(item, Mapping):
            for key, child in item.items():
                child_path = f"{path}.{key}"
                if _spells_selection_clause(key):
                    found.append(child_path)
                pending.append((child_path, child, lineage))
        else:
            for index, child in enumerate(item):
                pending.append((f"{path}[{index}]", child, lineage))
    return sorted(found)


def _selection_reference_problem(reference: Any) -> Optional[str]:
    if not isinstance(reference, Mapping) or len(reference) != 1:
        return 'a reference is exactly {"target": id} or {"query": {...}}'
    ((key, value),) = reference.items()
    if key == "target":
        return None if isinstance(value, str) and value.strip() else "a target reference names a retained node id"
    if key == "query":
        return None if isinstance(value, Mapping) and value and _json_shaped(value) else (
            "a query reference is a non-empty object")
    return f"{key!r} is not a reference this clause accepts (target or query)"


def selection_target_reference(action: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The ONE reference a clause-carrying click names its target T by, or ``None``."""
    named = [key for key in _SELECTION_REFERENCE_KEYS if action.get(key) not in (None, "", {})]
    if len(named) != 1:
        return None
    reference = {named[0]: _thaw(action[named[0]])}
    return None if _selection_reference_problem(reference) else reference


def selection_replacement_clause(operation: str, request: Mapping[str, Any]
                                 ) -> Tuple[Optional[Dict[str, Any]], Optional[Denial]]:
    """Interpret the selection-replacement clause of one public request (pure).

    ``(None, None)``: no key anywhere spells the clause - a legacy operation,
    untouched. ``(clause, None)``: one well-formed clause in its one admitted
    position, ``act.action`` of a literal ``click`` naming T by one reference,
    as a plain copy. ``(None, denial)`` for everything else: the clause under
    another spelling or in any other position (a nested field, a plan step, a
    form field, a submit, an ``on_error`` recovery, another operation or action
    type), beside another locator, mechanism or a retry policy, or malformed.
    Nothing that spells the clause is ignored, so a request that asks for this
    permission can never run as the legacy click it would otherwise be."""
    found = selection_clause_locations(request)
    if not found:
        return None, None

    def refused(reason: str, detail: str) -> Tuple[None, Denial]:
        return None, Denial(AUTHORITY_MALFORMED, f"selection_replacement:{reason}: {detail}; nothing was dispatched")

    action = request.get("action") if operation == "act" else None
    if found != [f"request.action.{SELECTION_REPLACEMENT_KEY}"] or not isinstance(action, Mapping):
        return refused("clause_misplaced", f"a selection replacement is admitted only as act.action."
                       f"{SELECTION_REPLACEMENT_KEY} of a click; found at {', '.join(found)}")
    if action.get("type") != "click":
        return refused("action_conflicts", "a selection replacement is carried only by a click of its target, "
                       f"not by {action.get('type')!r}")
    extra = sorted(str(key) for key in action if key not in _SELECTION_ACTION_FIELDS)
    if extra:
        return refused("action_conflicts", f"the click also carries {extra}; a selection replacement admits no "
                       "other locator, mechanism, pacing or recovery")
    target = selection_target_reference(action)
    if target is None:
        return refused("action_conflicts", "the click names its target T by exactly one reference: a retained "
                       "target id or a query")
    if request.get("retry") is not None:
        return refused("retry_conflicts", "a retry policy would replay the replacement; no automatic replay "
                       "is authorized")
    clause = action.get(SELECTION_REPLACEMENT_KEY)
    if not isinstance(clause, Mapping) or frozenset(clause) != _SELECTION_CLAUSE_FIELDS:
        return refused("clause_malformed", "the clause is exactly {container, initial_selection}")
    problem = _selection_reference_problem(clause["container"])
    if problem is not None:
        return refused("clause_malformed", f"container: {problem}")
    members = clause["initial_selection"]
    if not isinstance(members, (list, tuple)) or not 1 <= len(members) <= SELECTION_REPLACEMENT_MAX_MEMBERS:
        return refused("clause_malformed", "initial_selection lists the complete initial selection: 1 to "
                       f"{SELECTION_REPLACEMENT_MAX_MEMBERS} references")
    for index, member in enumerate(members):
        problem = _selection_reference_problem(member)
        if problem is not None:
            return refused("clause_malformed", f"initial_selection[{index}]: {problem}")
    named = [_canonical_json(target), _canonical_json(clause["container"])] + [_canonical_json(m) for m in members]
    if len(set(named)) != len(named):
        return refused("clause_malformed", "the target, the container and every initial member are distinct "
                       "references; one named twice is contradictory")
    return {"container": _thaw(clause["container"]), "initial_selection": [_thaw(m) for m in members]}, None


def selection_identity_key(identity: Any) -> Optional[Tuple[int, int, Tuple[int, ...]]]:
    """``(pid, hwnd, runtime_id)`` of one well-formed Windows UIA identity, or
    ``None``: exactly those three fields, a positive pid, a non-negative hwnd
    and a non-empty runtime id of ints - the shape a bound UIA peer must have."""
    if not isinstance(identity, Mapping) or frozenset(identity) != _SELECTION_IDENTITY_FIELDS:
        return None
    pid, hwnd, runtime_id = identity["pid"], identity["hwnd"], identity["runtime_id"]
    if type(pid) is not int or pid <= 0 or type(hwnd) is not int or hwnd < 0:
        return None
    if not isinstance(runtime_id, (list, tuple)) or not runtime_id or any(type(p) is not int for p in runtime_id):
        return None
    return pid, hwnd, tuple(runtime_id)


def selection_binding_problem(binding: Any, clause: Mapping[str, Any],
                              target_reference: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Why ``binding`` is not the issuer's complete binding of exactly this
    clause (``None`` when it is): every mandatory field present and typed, each
    peer bound for the very reference the clause names it by, every identity a
    well-formed Windows one, all distinct and all of one process. Compared as a
    whole: an omitted field is a mismatch, never an unconstrained one."""
    if not isinstance(binding, Mapping) or frozenset(binding) != _SELECTION_BINDING_FIELDS:
        return "the binding is not exactly {schema, effect, container, target, initial_selection}"
    if binding["schema"] != SELECTION_REPLACEMENT_SCHEMA:
        return f"binding schema {binding['schema']!r} is not {SELECTION_REPLACEMENT_SCHEMA!r}"
    if _thaw(binding["effect"]) != {"kind": UIA_SELECTION, "method": SELECTION_REPLACEMENT_METHOD}:
        return "the binding names an effect other than one SelectionItem Select"
    members = binding["initial_selection"]
    expected = clause.get("initial_selection") or []
    if not isinstance(members, (list, tuple)) or len(members) != len(expected):
        return "the binding does not bind every initial member the clause names"
    peers = [("container", binding["container"], clause.get("container")),
             ("target", binding["target"], target_reference)]
    peers += [(f"initial_selection[{index}]", member, expected[index]) for index, member in enumerate(members)]
    keys: List[Tuple[int, int, Tuple[int, ...]]] = []
    nodes: List[str] = []
    for role, peer, reference in peers:
        if not isinstance(peer, Mapping) or frozenset(peer) != _SELECTION_PEER_FIELDS:
            return f"{role} is not a complete peer binding"
        if reference is None or _canonical_json(peer["reference"]) != _canonical_json(reference):
            return f"{role} is bound for another reference than the clause names"
        key = selection_identity_key(peer["uia_identity"])
        if key is None:
            return f"{role} carries no well-formed Windows UIA identity"
        if not isinstance(peer["node"], str) or not peer["node"]:
            return f"{role} names no retained node"
        if not isinstance(peer["name"], str) or not isinstance(peer["role"], str):
            return f"{role} carries no semantic identity"
        keys.append(key)
        nodes.append(peer["node"])
    if len(set(keys)) != len(keys) or len(set(nodes)) != len(nodes):
        return "the container, the target and the initial members are not all distinct elements"
    if len({key[0] for key in keys}) != 1:
        return "the bound elements do not all belong to one process"
    return None


def _selection_admission_denial(clause: Optional[Mapping[str, Any]], binding: Any,
                                request: Mapping[str, Any]) -> Optional[Denial]:
    if clause is None:
        return Denial(AUTHORITY_MALFORMED, "selection_replacement:binding_without_clause: an issuer binding "
                      "is admitted only with the clause it binds; nothing was dispatched")
    if binding is None:
        return Denial(AUTHORITY_MISSING, "selection_replacement:issuer_binding_absent: only the session issuer, "
                      "resolving C, T and the complete initial selection against its retained scene, can "
                      "authorize a selection replacement; nothing was dispatched")
    action = request.get("action")
    problem = selection_binding_problem(binding, clause, selection_target_reference(action)
                                        if isinstance(action, Mapping) else None)
    if problem is not None:
        return Denial(AUTHORITY_MALFORMED, f"selection_replacement:binding_incoherent: {problem}; "
                      "nothing was dispatched")
    return None


def _selection_replacement_coherence(grant: OperationGrant) -> None:
    """Clause-aware coherence (raises :class:`GrantValidation`). A grant that
    carries the clause, or a binding for it, anywhere is a selection
    replacement: it must carry both - the clause only in its one admitted
    position, the issuer's binding of exactly that clause - and the one-Select
    footprint admission narrowed it to. Run at decode and at every sink, so a
    record edited, assembled or borrowed after admission executes nothing."""
    canonical_anchor = f"anchor.{SELECTION_REPLACEMENT_KEY}"
    in_material = selection_clause_locations(grant.effect_relevant_arguments, "material")
    in_anchor = selection_clause_locations(grant.anchor_context, "anchor")
    if not in_material and not in_anchor:
        return
    if (grant.operation != "act" or in_material != [f"material.{SELECTION_REPLACEMENT_KEY}"]
            or in_anchor not in ([], [canonical_anchor])):
        raise GrantValidation(AUTHORITY_MALFORMED, "a selection replacement grant covers exactly one act click "
                              "carrying the clause, and its issuer binding")
    binding = grant.anchor_context.get(SELECTION_REPLACEMENT_KEY)
    if binding is None:
        raise GrantValidation(AUTHORITY_MISSING, "the grant carries a selection replacement clause but no issuer "
                              "binding for it")
    material = _thaw(grant.effect_relevant_arguments)
    clause, denial = selection_replacement_clause("act", {"action": material})
    if clause is None:
        raise GrantValidation(AUTHORITY_MALFORMED, denial.message if denial is not None else "no clause")
    problem = selection_binding_problem(binding, clause, selection_target_reference(material))
    if problem is not None:
        raise GrantValidation(AUTHORITY_MALFORMED, f"selection replacement binding: {problem}")
    if (tuple(grant.allowed_effects) != SELECTION_REPLACEMENT_EFFECTS or grant.sequence_policy != SEQUENCE_ORDERED
            or grant.max_effects != 1):
        raise GrantValidation(AUTHORITY_INCOMPATIBLE, "a selection replacement grant lists exactly one ordered "
                              "primary uia.selection effect and nothing else")


def selection_replacement_in_force() -> bool:
    """Whether the operation in force asks for a selection replacement: its
    grant carries the clause, or a binding for it, anywhere - coherent or not.
    Under such a grant a Windows sink that can reach ``SelectionItem.Select``
    takes the replacement gate or refuses; it never runs its legacy cascade."""
    context = _CONTEXT.get()
    if context is None:
        return False
    grant = context.grant
    return bool(selection_clause_locations(grant.anchor_context, "anchor")
                or selection_clause_locations(grant.effect_relevant_arguments, "material"))


def selection_replacement_binding() -> Mapping[str, Any]:
    """The issuer binding of the selection replacement in force, read only
    after its grant proved coherent with it; otherwise the refusal."""
    context = _CONTEXT.get()
    if context is None:
        raise AuthorityRefusedError(
            AUTHORITY_MISSING, "no operation grant is in force, so no selection replacement is authorized",
            receipt={"effect": UIA_SELECTION, "selection_replacement": {"reason": "authority_missing"}},
        )
    try:
        check_coherence(context.grant)
    except GrantValidation as exc:
        raise _refuse(exc.code, f"grant {context.grant.grant_id} is incoherent: {exc.detail}", context.grant,
                      effect=UIA_SELECTION, selection_replacement={"reason": "binding_incoherent"}) from exc
    return context.grant.anchor_context[SELECTION_REPLACEMENT_KEY]


# -- protected-selection designation ---------------------
#
# A RESTRICTION, never a permission: within the one governed session whose issuer minted
# it, the one designated container's selection may be replaced only under
# matching issuer-bound selection-replacement permission. This build carries
# the restriction's representation, its validation and two consumers, both
# below: process delegation admission, which refuses a
# restricting session's every request to start a process and withholds
# process.launch from every grant its issuer issues; and selection mediation,
# which the issuer installs on every operation a
# restricting session admits, so that no Windows Select - nor any other effect
# that could reach the protected container, directly or through what the
# application does in response - enters without that permission or a
# supported proof that its complete effects are disjoint from the container.
# It permits nothing: every replacement still needs its own issuer-bound
# permission.

PROTECTED_SELECTION_SCHEMA = "vtcu.protected_selection_designation/1"
#: The three states :func:`protected_selection_state` distinguishes.
PROTECTED_SELECTION_UNGOVERNED = "ungoverned"
PROTECTED_SELECTION_DESIGNATED = "designated"
PROTECTED_SELECTION_INVALID = "invalid"


@dataclass(frozen=True)
class ProtectedSelectionResource:
    """The intended identity of the one container a governed session protects.

    Source locators of the ratified candidate only - never an installed native
    identity (pid, hwnd, runtime id), provider, anchor, lifetime or permission.
    Binding the actual container is a separate issuer act that needs
    independently supported identity and lifetime evidence; this build has
    none, so a designation makes nothing eligible to execute."""

    platform: str
    application: str
    control: str
    source_identifier: str
    resource_id: int


#: The one resource the finite protected scope
#: covers: Notepad++ 8.7.1's Preferences category list. A trusted initializer
#: may designate exactly this resource; the scope is never silently widened.
PROTECTED_SELECTION_CANDIDATE = ProtectedSelectionResource(
    platform="windows",
    application="Notepad++ 8.7.1",
    control="Preferences category list",
    source_identifier="IDC_LIST_DLGTITLE",
    resource_id=6002,
)


@dataclass(frozen=True)
class ProtectedSelectionDesignation:
    """One governed session's issuer-owned protected-selection designation.

    Minted only by :func:`establish_protected_selection`, which the session
    issuer calls at its trusted initialization, before any request - never
    built from request material. It names the issuer that minted it (the
    session it governs) and the intended resource. It names no target, initial
    selection, effect or budget, because it grants nothing: every replacement
    still needs its own issuer-bound permission."""

    schema: str
    designation_id: str
    issuer_instance_id: str
    resource: ProtectedSelectionResource


@dataclass(frozen=True)
class ProtectedSelectionState:
    """A session's protected-selection state (:func:`protected_selection_state`).

    ``ungoverned``: trusted initialization designated nothing; no restriction.
    ``designated``: ``designation`` is valid; the restriction holds.
    ``invalid``: the restriction holds, but its designation cannot be relied
    on (``denial`` says why). Missing, malformed, unsupported, foreign or stale
    state is never valid and never reads as ungoverned."""

    status: str
    designation: Optional[ProtectedSelectionDesignation] = None
    denial: Optional[Denial] = None

    @property
    def valid(self) -> bool:
        return self.status == PROTECTED_SELECTION_DESIGNATED

    @property
    def restricts(self) -> bool:
        """Whether the restriction holds: always, unless the session is ungoverned."""
        return self.status != PROTECTED_SELECTION_UNGOVERNED


def _is_protected_selection_candidate(resource: Any) -> bool:
    """``resource`` is exactly the finite scope's resource: its own type, and
    every field equal to the candidate's with the candidate's own type (so an
    equal-comparing float id or string subclass is no match)."""
    if type(resource) is not ProtectedSelectionResource:
        return False
    names = ("platform", "application", "control", "source_identifier", "resource_id")
    return all(type(getattr(resource, name)) is type(getattr(PROTECTED_SELECTION_CANDIDATE, name))
               and getattr(resource, name) == getattr(PROTECTED_SELECTION_CANDIDATE, name) for name in names)


def establish_protected_selection(resource: Any, *, issuer_instance_id: str) -> ProtectedSelectionDesignation:
    """Mint the designation of ``resource`` for the issuer ``issuer_instance_id``.

    Trusted initialization only; raises ``ValueError`` for anything but the
    typed resource of the finite scope. JSON-shaped request material, another
    resource or a designation minted by another issuer is refused, so a
    designation is never taken from input, widened or borrowed."""
    if type(resource) is not ProtectedSelectionResource:
        raise ValueError("protected_selection: a designation is minted only for a "
                         f"{ProtectedSelectionResource.__name__}, never from {type(resource).__name__} material")
    if not _is_protected_selection_candidate(resource):
        raise ValueError(f"protected_selection: {resource!r} is outside the finite protected scope, which covers only "
                         f"{PROTECTED_SELECTION_CANDIDATE!r}")
    if not isinstance(issuer_instance_id, str) or not issuer_instance_id:
        raise ValueError("protected_selection: a designation is minted only by an issuer with an instance identity")
    return ProtectedSelectionDesignation(
        PROTECTED_SELECTION_SCHEMA, uuid.uuid4().hex, issuer_instance_id, PROTECTED_SELECTION_CANDIDATE)


def protected_selection_state(governed: Any, designation: Any, *, issuer_instance_id: Optional[str],
                              closed: bool) -> ProtectedSelectionState:
    """Judge one session's protected-selection facts (pure).

    ``governed`` is what trusted initialization recorded (``False`` unless it
    established a designation) and ``designation`` the record it minted;
    ``issuer_instance_id`` is the session issuer's live identity and
    ``closed`` whether the session has ended. A designation is valid only
    while it is the well-formed, supported record THIS issuer minted, for a
    session still open. Anything else in a governed session is ``invalid``:
    the restriction stays, with the reason. Its lifetime is the session's:
    requests, reattachment and grants leave it as minted; closing the session
    makes it stale for good; it is never renewed, replaced or removed."""

    def invalid(code: str, reason: str, detail: str) -> ProtectedSelectionState:
        return ProtectedSelectionState(PROTECTED_SELECTION_INVALID,
                                       denial=Denial(code, f"protected_selection:{reason}: {detail}"))

    if governed is False and designation is None:
        return ProtectedSelectionState(PROTECTED_SELECTION_UNGOVERNED)
    if governed is not True:
        return invalid(AUTHORITY_MALFORMED, "governance_unverifiable", "the session's governance record is not "
                       "what trusted initialization writes, so it cannot be read as ungoverned")
    if designation is None:
        return invalid(AUTHORITY_MISSING, "designation_missing", "the session is governed but holds no designation")
    if type(designation) is not ProtectedSelectionDesignation:
        return invalid(AUTHORITY_MALFORMED, "designation_malformed",
                       f"{type(designation).__name__} is not a designation a session issuer minted")
    if designation.schema != PROTECTED_SELECTION_SCHEMA:
        return invalid(AUTHORITY_INCOMPATIBLE, "designation_incompatible",
                       f"designation schema {designation.schema!r} is not {PROTECTED_SELECTION_SCHEMA!r}")
    if not isinstance(designation.designation_id, str) or not designation.designation_id:
        return invalid(AUTHORITY_MALFORMED, "designation_malformed", "the designation carries no identity")
    if not _is_protected_selection_candidate(designation.resource):
        return invalid(AUTHORITY_INCOMPATIBLE, "resource_unsupported",
                       "the designated resource is outside the finite protected scope")
    if not issuer_instance_id or designation.issuer_instance_id != issuer_instance_id:
        return invalid(AUTHORITY_WRONG_WORKER, "issuer_mismatch", f"the designation was minted by issuer "
                       f"{designation.issuer_instance_id!r}, not this session's issuer {issuer_instance_id!r}")
    if closed:
        return invalid(AUTHORITY_STALE, "session_closed", "the governed session has closed; its designation "
                       "ended with it and is never renewed")
    return ProtectedSelectionState(PROTECTED_SELECTION_DESIGNATED, designation=designation)


# -- protected scope: process delegation admission ----------
#
# A process this session starts runs its own code with its own native access,
# and nothing it does afterwards returns through this session's issuer, whatever
# the request that started it carried. In a session the designation restricts
# (a valid designation, or a governed session whose designation cannot be
# relied on), process delegation may enter only when its effects are
# independently established as disjoint from the protected resource. This build
# has no source of such evidence: a program, its arguments, an activation
# target, the platform, a Job Object or a later attachment describe what is
# started, never what it can reach, and anything else a request carries is the
# caller's claim. So the issuer of such a session
#
# * refuses every request whose material asks it to start a process, before
#   anything is admitted (:func:`protected_delegation_denial`), and
# * withholds process.launch from every grant it issues
#   (PROTECTED_SCOPE_WITHHELD_EFFECTS), so a process-creation sink reached by
#   any other route refuses before its primitive.
#
# Admission of process delegation only - not containment: application-owned
# execution driven by admitted input (a Run dialog, a terminal), federation's
# separate issuers, configured child recovery and the selection sinks are not
# mediated here.

PROTECTED_DELEGATION_REFUSED = "protected_delegation_refused"
#: Effect kinds a restricting session's issuer never grants; an ungoverned
#: issuer withholds none.
PROTECTED_SCOPE_WITHHELD_EFFECTS: frozenset[str] = frozenset({PROCESS_LAUNCH})
NO_WITHHELD_EFFECTS: frozenset[str] = frozenset()
#: Operations whose every request starts a program (or hands a target to one),
#: by the request path naming what is started.
_DELEGATING_OPERATIONS = {"launch": "request.exe", "activate": "request.target"}


def _launches(effects: Optional[Sequence[EffectDescriptor]]) -> bool:
    return any(d.kind == PROCESS_LAUNCH for d in effects or ())


def process_delegation_path(operation: str, request: Mapping[str, Any]) -> Optional[str]:
    """Where ``request`` asks the session to start a process: the request path
    of the delegating material, or ``None`` (pure).

    Read from the effect family admission grants (:func:`enumerate_effects`),
    so no spelling admission classifies as a launch escapes it: ``launch`` and
    ``activate`` always delegate; so does an ``act`` whose action is a launch
    type (aliases resolved), a ``perform`` step or ``on_error`` recovery action
    that is one (recovery actions are dispatched although the plan's family
    omits them), and a plan whose steps cannot be read (its family is every act
    effect). ``attach`` lists process creation for its launch form, which only
    ``exe`` invokes: it delegates whenever ``exe`` is present with any non-null
    value, however that value would be read, and otherwise runs under a grant
    that withholds process.launch. Any other operation delegates when its
    family lists process creation."""
    if operation in _DELEGATING_OPERATIONS:
        return _DELEGATING_OPERATIONS[operation]
    if operation == "attach":
        return "request.exe" if request.get("exe") is not None else None
    if operation == "act":
        return "request.action" if _launches(_act_effects_for(request.get("action"))) else None
    if operation == "perform":
        plan = request.get("plan")
        steps = plan.get("steps") if isinstance(plan, Mapping) else plan
        if not isinstance(steps, Sequence) or isinstance(steps, str):
            return "request.plan"
        for index, step in enumerate(steps):
            if not isinstance(step, Mapping):
                continue
            nested = step.get("action")
            if _launches(_act_effects_for(nested if isinstance(nested, Mapping) else step)):
                return f"request.plan.steps[{index}]" + (".action" if isinstance(nested, Mapping) else "")
            on_error = step.get("on_error")
            if isinstance(on_error, Mapping) and _launches(_act_effects_for(on_error.get("action"))):
                return f"request.plan.steps[{index}].on_error.action"
        return None
    return "request" if _launches(enumerate_effects(operation, request)) else None


def protected_delegation_denial(state: ProtectedSelectionState, operation: str,
                                request: Mapping[str, Any]) -> Optional[Denial]:
    """The verdict on one request (pure): ``None`` unless ``state``
    restricts and ``request`` delegates process execution, which is then
    refused - under a valid designation because no evidence on this build can
    establish the delegated effects as disjoint from the protected resource,
    under state that cannot be relied on because it is never read as
    ungoverned. No mode, field, token or claim a request carries changes it."""
    if not state.restricts:
        return None
    path = process_delegation_path(operation, request)
    if path is None:
        return None
    if state.valid:
        reason = (f"protected_selection:process_delegation_unproven: {path} asks this governed session to start a "
                  "process. A started process runs its own code with its own access and nothing it does returns "
                  "through this session's issuer, and no evidence on this build establishes that its effects stay "
                  "outside the protected scope: a program, its arguments or target, the platform, a Job Object or "
                  "a later attachment are not such evidence")
    else:
        detail = state.denial.message if state.denial is not None else "its protection state is unverifiable"
        reason = (f"protected_selection:process_delegation_unverifiable: {path} asks this governed session to start "
                  f"a process, and its protection state cannot be relied on ({detail}); unreliable protection is "
                  "never read as ungoverned")
    return Denial(PROTECTED_DELEGATION_REFUSED, f"{reason}. No process was created and nothing was dispatched")


# -- protected scope: selection mediation -------------
#
# The escape: the same replacement of the same container, sent without its
# clause, ran as a legacy click whose cascade entered SelectionItem.Select under
# a fresh, broader grant. Whether a request carries the clause is the caller's
# choice, so it can never decide whether the protection applies. A session the
# designation restricts therefore installs its own protection state on every
# operation it admits (``ExecutionContext.protected_selection``: issuer state,
# never the grant, the wire or a receipt), and the Windows backend's one
# primitive guard (``backends/win/_helpers``) decides every input against it,
# whatever request, label or route reached it:
#
# * the one Select entered on neither proof below is the issuer-bound
#   replacement its grant carries, which the gate re-proves before entry:
#   the one entry the controlling policy authorizes separately;
# * every other effect a Windows primitive can produce runs whatever the
#   application does in response to it - a button's command, a checkbox's or a
#   combo's notification handler, a window's activation, sizing or close
#   handler - and that reaches as far as the application does, so where the
#   primitive lands decides nothing about what it causes. Such an effect
#   enters only where the operation's effect boundary - a supported
#   contract, never request material - establishes the complete effects of
#   exactly this primitive on exactly this recipient as disjoint from the
#   protected container. The boundary is adopted once per operation, for the
#   operation's binding of the container (``ExecutionContext.
#   protected_effect_boundary``, never renewed within the operation), and the
#   guard re-reads its answer and its lifetime at the primitive's own entry;
#   an unknown, incomplete, contradicted, expired or unsupported boundary
#   refuses before entry. A top-level window's focus or activation needs this
#   and nothing more: the window holds the container, so no structural
#   position could establish it outside;
# * an element effect - Select, Invoke/Toggle/ExpandCollapse, a value write, a
#   scroll, an element SetFocus - needs, besides, its recipient established
#   outside the protected container: a reviewed provider contract
#   must bind the designated container to its live identity and lifetime.
#   That structural exclusion places the element; it never decides what the
#   element's handlers do, so it is never the effect boundary's evidence.
#   The recipient authority is one element's, for the effects
#   its gate named, in the one operation and plan step that established it,
#   and only while the operation's one binding of the container
#   (``ExecutionContext.protected_binding``, never renewed within the
#   operation) still holds: the guard re-establishes all of it at every
#   entry, so it never carries over to an element the provider substitutes,
#   realizes or reveals later, nor past an activity that cost the binding;
# * input with no addressed recipient - a pointer at a screen point, a key or
#   text at whatever holds the keyboard focus - never enters: what it lands on
#   is decided when it lands, so it can never be established outside;
# * process creation is withheld from every grant a restricting session's
#   issuer issues, so the grant guard refuses it whatever a
#   sink presents.
#
# No installed provider or application has a container contract or an effect
# boundary on this build, so every effect but the issuer-bound replacement
# refuses before entry (fail closed): an unknown footprint may refuse an
# operation that was in fact unrelated, the availability cost
# accepted. Unreliable protection state refuses alike and is never read as
# ungoverned; the clause-bearing replacement it would otherwise admit is
# refused at admission. An ungoverned session is untouched. What an
# application does on its own, or what a separately admitted process does, is
# not confined here, and nothing claims containment.

PROTECTED_SELECTION_REFUSED = "protected_selection_refused"
#: Input with no addressed recipient: what it acts on is decided when it lands.
UNADDRESSED_INPUT_KINDS: frozenset[str] = frozenset({
    POINTER_BUTTON, POINTER_MOTION, POINTER_WHEEL, KEYBOARD_KEY, KEYBOARD_TEXT,
})
#: Effects a Windows sink produces on one addressed UIA element (or its HWND).
ELEMENT_EFFECT_KINDS: frozenset[str] = frozenset({UIA_SELECTION, UIA_INVOKE, UIA_VALUE, UIA_SCROLL, UIA_FOCUS})
#: Effects a restricting operation admits only where its effect boundary establishes them disjoint from the protected
#: container: every kind but input with no addressed recipient, which never enters, and the effects a
#: restricting session's issuer withholds from every grant (process creation).
EFFECT_BOUNDARY_KINDS: frozenset[str] = EFFECT_KINDS - UNADDRESSED_INPUT_KINDS - PROTECTED_SCOPE_WITHHELD_EFFECTS


def protected_replacement_denial(state: ProtectedSelectionState, operation: str,
                                 request: Mapping[str, Any]) -> Optional[Denial]:
    """The admission verdict (pure): ``None`` unless ``state``
    restricts, cannot be relied on, and ``request`` asks for a selection
    replacement (a key spelling the clause anywhere), which is then refused.
    Under a valid designation a clause is interpreted exactly as in an
    ungoverned session - the designation neither grants nor withdraws
    permission - but under unreliable protection no replacement is entered."""
    del operation
    if not state.restricts or state.valid:
        return None
    found = selection_clause_locations(request)
    if not found:
        return None
    detail = state.denial.message if state.denial is not None else "its protection state is unverifiable"
    return Denial(PROTECTED_SELECTION_REFUSED,
                  f"protected_selection:protection_unverifiable: {found[0]} asks this governed session for a "
                  f"selection replacement, and its protection state cannot be relied on ({detail}); unreliable "
                  "protection is never read as ungoverned. Nothing was dispatched")


def protected_scope_in_force() -> Optional[ProtectedSelectionState]:
    """The restricting protection state the issuer installed on the
    operation in force, or ``None``: no operation, or an
    ungoverned session's."""
    context = _CONTEXT.get()
    return None if context is None else context.protected_selection


def protected_effect_problem(state: ProtectedSelectionState, kind: str, *, replacement: bool, recipient: bool,
                             window: bool, disjoint: bool) -> Optional[Tuple[str, str]]:
    """Why an operation that ``state`` restricts may not produce ``kind`` now
    (pure): ``(reason, detail)``, or ``None`` when it may proceed to the
    ordinary effect guard. ``replacement``: its grant carries the issuer-bound
    selection replacement; ``recipient``: the sink presented element recipient
    authority the guard re-established at this entry, for this element,
    effect, operation and binding; ``window``: the sink acts on
    the attached top-level window itself; ``disjoint``: the guard
    re-established at this entry, from the operation's effect boundary, that
    this primitive's complete effects on its recipient are disjoint from the
    protected container. A recipient outside the container is never
    that: it places the element, not what its handlers do. Process creation,
    which the issuer withholds from every grant, is decided as in an
    ungoverned session."""
    if kind in UNADDRESSED_INPUT_KINDS:
        return ("recipient_unestablished",
                f"{kind} acts on whatever a screen point or the keyboard focus holds when it lands, so its "
                "recipient can never be established outside the protected container")
    if kind not in EFFECT_BOUNDARY_KINDS:
        return None
    if not state.valid:
        detail = state.denial.message if state.denial is not None else "its protection state is unverifiable"
        return ("protection_unverifiable",
                f"{kind} would be produced in this governed session, and its protection state cannot be relied "
                f"on ({detail}); unreliable protection is never read as ungoverned")
    if kind == UIA_SELECTION and replacement:
        return None
    if kind in ELEMENT_EFFECT_KINDS and not (recipient or (kind == UIA_FOCUS and window)):
        if kind == UIA_SELECTION:
            return ("selection_permission_required",
                    "a governed session enters SelectionItem.Select only as the issuer-bound selection replacement "
                    "its grant carries, or on an element established outside the protected container; this "
                    "operation carries neither")
        return ("recipient_unverified",
                f"{kind} acts on one element, and no recipient was established outside the protected container "
                "for it")
    if not disjoint:
        return ("effect_disjointness_unestablished",
                f"{kind} runs whatever the application does in response to it, and no effect boundary of this "
                "operation establishes its complete effects disjoint from the protected container; where it "
                "lands - outside the container, or the top-level window itself - is not that evidence")
    return None


def protected_selection_refusal(reason: str, detail: str, **facts: Any) -> AuthorityRefusedError:
    """The refusal a Windows sink of a restricting operation raises before its
    primitive: typed ``protected_selection_refused``, naming the
    reason and the sink's facts - never the designation or its resource."""
    context = _CONTEXT.get()
    receipt: Dict[str, Any] = {"protected_scope": {"reason": reason, **facts}}
    if context is not None:
        receipt["grant"] = context.grant.summary()
    return AuthorityRefusedError(
        PROTECTED_SELECTION_REFUSED,
        f"protected_selection:{reason}: {detail}. The primitive was not entered; a selection replacement in this "
        "session needs act.action.selection_replacement. Re-observe before acting.",
        receipt=receipt,
    )


def _reconstructed_request(grant: OperationGrant) -> Dict[str, Any]:
    """The request shape the grant's material describes, for re-deriving
    the effect family the operation may produce."""
    material = _thaw(grant.effect_relevant_arguments)
    if grant.operation == "act":
        return {"action": material}
    if grant.operation == "perform":
        plan = material.get("plan")
        if plan is None:
            # Admitted with no step list (the plan shape is validated after
            # admission): the whole act family, as admission enumerated it.
            return {}
        return {"plan": {"steps": [{"action": step} for step in plan]}}
    return material


def check_coherence(grant: OperationGrant) -> None:
    """The record's fields must agree with each other and with the registry
    this build carries: the route's qualification id, provider and adapter
    are the registry's, an ``exact`` grant names a route the registry
    qualifies for exact (none today - an unqualified exact record is refused
    whatever effects it lists), a best-effort grant names the best-effort
    route class, the effects it lists are the ones its operation and
    material can produce, and its lifetime is finite and bounded. Raises
    :class:`GrantValidation`. Run at decode and again at every sink, so an
    in-process record edited after admission is refused the same way."""
    entry = ROUTE_QUALIFICATIONS.get(grant.route_id)
    if entry is None:
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant names unregistered route {grant.route_id!r}")
    if grant.qualification_id != entry.qualification_id:
        raise GrantValidation(
            AUTHORITY_INCOMPATIBLE,
            f"grant qualification {grant.qualification_id!r} is not the registry's "
            f"{entry.qualification_id!r} for route {grant.route_id!r}",
        )
    if grant.provider_id != entry.provider_id or grant.adapter_id != entry.adapter_id:
        raise GrantValidation(
            AUTHORITY_INCOMPATIBLE,
            f"grant provider/adapter {grant.provider_id!r}/{grant.adapter_id!r} are not the registry's "
            f"{entry.provider_id!r}/{entry.adapter_id!r} for route {grant.route_id!r}",
        )
    if grant.environment_qualification_id is not None:
        raise GrantValidation(
            AUTHORITY_INCOMPATIBLE,
            f"grant names environment qualification {grant.environment_qualification_id!r}; none exists",
        )
    if grant.mode == OperationMode.EXACT:
        if entry.exact_status != QUALIFIED:
            raise GrantValidation(
                ROUTE_UNQUALIFIED,
                f"grant claims exact execution through {grant.route_id!r}, which the registry lists as "
                f"{entry.exact_status} ({entry.dependency}); an unqualified exact record executes nothing",
            )
    elif grant.mode == OperationMode.BEST_EFFORT:
        if grant.route_id != BEST_EFFORT_ROUTE or not entry.best_effort:
            raise GrantValidation(
                AUTHORITY_INCOMPATIBLE,
                f"a best-effort grant executes through {BEST_EFFORT_ROUTE!r}, not {grant.route_id!r}",
            )
    else:
        raise GrantValidation(AUTHORITY_MALFORMED, f"grant mode {grant.mode!r} is not exact|best_effort")
    live = environment_identity()
    for key in live:
        if key not in grant.environment_identity or not isinstance(grant.environment_identity[key], str):
            raise GrantValidation(AUTHORITY_MALFORMED, f"grant environment identity lacks a string {key!r}")
    if not math.isfinite(grant.created_at) or not math.isfinite(grant.expires_at):
        raise GrantValidation(AUTHORITY_MALFORMED, "grant lifetime must be finite")
    if grant.expires_at < grant.created_at:
        raise GrantValidation(AUTHORITY_MALFORMED, "expires_at precedes created_at")
    if grant.expires_at - grant.created_at > max(_DEADLINES.values()):
        raise GrantValidation(AUTHORITY_MALFORMED, "grant lifetime exceeds the longest admitted deadline")
    if grant.max_effects > BEST_EFFORT_MAX_EFFECTS:
        raise GrantValidation(AUTHORITY_MALFORMED, f"max_effects {grant.max_effects} exceeds the contract's budget")
    family = enumerate_effects(grant.operation, _reconstructed_request(grant))
    if family is None:
        raise GrantValidation(OPERATION_UNKNOWN, f"grant covers {grant.operation!r}, not an admitted operation")
    allowed = {(d.kind, d.role, d.acknowledgement) for d in family}
    for descriptor in grant.allowed_effects:
        if (descriptor.kind, descriptor.role, descriptor.acknowledgement) not in allowed:
            raise GrantValidation(
                AUTHORITY_INCOMPATIBLE,
                f"grant lists {descriptor.kind}/{descriptor.role}, which {grant.operation!r} with the "
                "admitted material cannot produce",
            )
    if grant.operation == "perform" and "plan" in grant.effect_relevant_arguments:
        plan = grant.effect_relevant_arguments.get("plan")
        if not isinstance(plan, tuple) or not all(isinstance(step, Mapping) for step in plan):
            raise GrantValidation(AUTHORITY_MALFORMED, "a perform grant must carry its ordered plan")
    _selection_replacement_coherence(grant)


# -- admission ---------------------------------------------------------------

@dataclass(frozen=True)
class Denial:
    code: str
    message: str
    route_id: Optional[str] = None
    qualification: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.route_id is not None:
            out["route_id"] = self.route_id
        if self.qualification is not None:
            out["qualification"] = self.qualification
        return out


@dataclass(frozen=True)
class AuthorizationDecision:
    requested_mode: Optional[str]
    grant: Optional[OperationGrant] = None
    denial: Optional[Denial] = None

    @property
    def granted(self) -> bool:
        return self.grant is not None

    @property
    def decision(self) -> str:
        return "granted" if self.grant is not None else "denied"


#: Deadline of one operation's grant, by operation. Queue delay never
#: extends it; a sink that runs past it refuses.
_DEADLINES = {"perform": 1800.0, "fill_form": 900.0, "type": 300.0}
DEFAULT_DEADLINE = 300.0
BEST_EFFORT_MAX_EFFECTS = 512

#: Public commands whose omission of ``mode`` previously implied unbound
#: input or an unadmitted preparation effect. ``find`` only when it asks for
#: realization (it scrolls). ``close`` is session teardown and reaches no
#: input sink.
EFFECTFUL_OPERATIONS = frozenset({
    "act", "type", "fill_form", "perform", "recover", "scroll_into_view",
    "attach", "activate", "launch", "close_launch", "close_activation",
    "compositor_click", "compositor_key", "compositor_invoke", "compositor_focus",
})


def requires_mode(operation: str, request: Mapping[str, Any]) -> bool:
    if operation in EFFECTFUL_OPERATIONS:
        return True
    if operation == "find":
        realization = request.get("realization")
        return isinstance(realization, Mapping) and realization.get("enabled") is True
    return False


def parse_mode(request: Mapping[str, Any]) -> Tuple[Optional[str], Optional[Denial]]:
    """Read the explicit mode. Absent -> ``mode_required``; anything but
    the two literals -> ``mode_invalid``. Nothing is defaulted."""
    if MODE_FIELD not in request or request.get(MODE_FIELD) is None:
        return None, Denial(
            MODE_REQUIRED,
            "this effectful operation names no mode. Every effectful request "
            "must state mode: \"exact\" (only an individually qualified route "
            "executes) or mode: \"best_effort\" (positively selected automation "
            "that claims no exact recipient). Omission is refused and never "
            "read as best-effort; nothing was dispatched",
        )
    raw = request.get(MODE_FIELD)
    if not isinstance(raw, str) or raw not in OperationMode.ALL:
        return None, Denial(
            MODE_INVALID,
            f"mode {raw!r} is not one of exact|best_effort; nothing was dispatched",
        )
    return raw, None


@dataclass(frozen=True)
class AdmissionContext:
    """Read-only facts admission binds into a grant. Built by the caller
    from its own current state; admission performs no discovery."""

    issuer_instance_id: str
    worker_instance_id: Optional[str]
    provider_instance_generation: Optional[int]
    binding_generation: Optional[int]
    target_generation: Optional[int]
    target_identity: Mapping[str, Any]
    anchor_context: Mapping[str, Any]
    environment: Mapping[str, Any]


def effect_relevant_arguments(operation: str, request: Mapping[str, Any]) -> Dict[str, Any]:
    """The material the grant binds: the arguments whose values decide
    what the mutation is. Text is recorded verbatim (a length is not an
    identity), coordinates, keys, buttons, counts and selectors verbatim,
    a ``perform`` plan as its ordered step materials. Every sink presents
    the material it is about to act on and the guard compares it here
    (:func:`material_matches`), at the receiving boundary."""
    out: Dict[str, Any] = {}
    if operation == "act":
        return _action_material(request.get("action"))
    if operation in ("type", "fill_form"):
        for key in ("query", "target", "handle", "submit", "replace", "verify", "real_focus", "fields", "text",
                    "reference_binding"):
            if key in request and _json_shaped(request[key]):
                out[key] = _thaw(request[key])
        out["mechanism_keys"] = True
        return out
    if operation == "perform":
        plan = request.get("plan")
        steps = plan.get("steps") if isinstance(plan, Mapping) else plan
        materials: List[Dict[str, Any]] = []
        if isinstance(steps, Sequence) and not isinstance(steps, str):
            for step in steps:
                if not isinstance(step, Mapping):
                    materials.append({})
                    continue
                nested = step.get("action")
                material = _action_material(nested if isinstance(nested, Mapping) else step)
                on_error = step.get("on_error")
                if isinstance(on_error, Mapping) and isinstance(on_error.get("action"), Mapping):
                    material["on_error"] = {"action": _action_material(on_error["action"])}
                materials.append(material)
        if isinstance(steps, Sequence) and not isinstance(steps, str):
            out["plan"] = materials
            out["step_count"] = len(materials)
        return out
    if operation == "recover":
        for key in ("dismiss", "close", "max_dismiss", "window_id"):
            if key in request and _json_shaped(request[key]):
                out[key] = _thaw(request[key])
        out["key"] = "Escape"
        # Issuer-bound dismissal buttons only: an entry without the
        # ``reference_binding`` the issuer writes (every caller-written one
        # is stripped before binding) is not material and is dropped, so a
        # request can never name its own dismissal target.
        dismissals = [
            _thaw(item) for item in (request.get("dismissals") or ())
            if isinstance(item, Mapping) and item.get(REFERENCE_BINDING_KEY) and _json_shaped(item)
        ] if isinstance(request.get("dismissals"), (list, tuple)) else []
        if dismissals:
            out["dismissals"] = dismissals
        return out
    for key, value in request.items():
        if key in ("command", MODE_FIELD, "id"):
            continue
        if _json_shaped(value):
            out[str(key)] = _thaw(value)
    if operation in _WINDOW_SELECTING_OPERATIONS:
        out["foreground_key"] = FOREGROUND_LOCK_KEY
    realization = request.get("realization")
    if operation == "find" and isinstance(realization, Mapping) \
            and "navigation_safe_expand" in (realization.get("mechanisms") or ()):
        # The request itself names expansion as a realization mechanism; the
        # one state it may set is "expanded". Owned by the grant, never left
        # for the dispatch to choose (unspecified is not free).
        out["expanded"] = True
    return out


def admit(operation: str, request: Mapping[str, Any], context: AdmissionContext,
          *, now: Optional[float] = None,
          withheld_effects: frozenset[str] = NO_WITHHELD_EFFECTS) -> AuthorizationDecision:
    """Layer 1. Resolve mode, route and qualification; issue a grant or a
    typed denial. Performs no effect and no discovery. ``withheld_effects``
    are kinds the issuer never grants in its current state (a restricting
    session withholds :data:`PROTECTED_SCOPE_WITHHELD_EFFECTS`): the grant
    issued lists none of them, so every sink of one refuses."""
    mode, denial = parse_mode(request)
    if denial is not None:
        return AuthorizationDecision(requested_mode=None, denial=denial)
    effects = enumerate_effects(operation, request)
    if effects is None:
        return AuthorizationDecision(
            requested_mode=mode,
            denial=Denial(OPERATION_UNKNOWN, f"{operation!r} is not an admitted effectful operation"),
        )
    action = request.get("action") if isinstance(request.get("action"), Mapping) else None
    action_type = action.get("type") if action else None
    if mode == OperationMode.EXACT:
        route_id = exact_route_for(operation, action_type, action)
        qualification = ROUTE_QUALIFICATIONS.get(route_id)
        if qualification is None or qualification.exact_status != QUALIFIED:
            detail = qualification.dependency if qualification else "no registry entry"
            return AuthorizationDecision(
                requested_mode=mode,
                denial=Denial(
                    ROUTE_UNQUALIFIED,
                    f"exact execution of {operation!r} would run through route "
                    f"{route_id!r}, which is not qualified for exact mode "
                    f"({detail}). Nothing was dispatched, no preparation ran, "
                    "and this operation does not become best-effort: a caller "
                    "that accepts best-effort automation must start a new "
                    "operation with mode: \"best_effort\"",
                    route_id=route_id,
                    qualification={
                        "id": qualification.qualification_id if qualification else None,
                        "version": QUALIFICATION_REGISTRY_VERSION,
                        "status": qualification.exact_status if qualification else UNQUALIFIED,
                        "dependency": detail,
                    },
                ),
            )
        # No route is qualified today; the branch below is the shape a
        # reviewed registry change would enable, kept explicit rather than
        # reachable.
        return AuthorizationDecision(
            requested_mode=mode,
            denial=Denial(ROUTE_UNQUALIFIED, "no exact route is qualified", route_id=route_id),
        )
    qualification = ROUTE_QUALIFICATIONS[BEST_EFFORT_ROUTE]
    if not qualification.best_effort:
        return AuthorizationDecision(
            requested_mode=mode,
            denial=Denial(ROUTE_UNAVAILABLE, "no best-effort route is admitted", route_id=BEST_EFFORT_ROUTE),
        )
    # A request that spells the clause anywhere is
    # interpreted here, on every admission path. Its grant is issued only with
    # the session issuer's binding of exactly that clause, and only for the one
    # Select the clause describes.
    clause, clause_denial = selection_replacement_clause(operation, request)
    if clause_denial is not None:
        return AuthorizationDecision(requested_mode=mode, denial=clause_denial)
    binding = context.anchor_context.get(SELECTION_REPLACEMENT_KEY)
    sequence_policy, max_effects = SEQUENCE_ENUMERATED, BEST_EFFORT_MAX_EFFECTS
    if clause is not None or binding is not None:
        selection_denial = _selection_admission_denial(clause, binding, request)
        if selection_denial is not None:
            return AuthorizationDecision(requested_mode=mode, denial=selection_denial)
        effects = SELECTION_REPLACEMENT_EFFECTS
        sequence_policy, max_effects = SEQUENCE_ORDERED, 1
    if withheld_effects:
        effects = tuple(d for d in effects if d.kind not in withheld_effects)
    created = time.time() if now is None else float(now)
    deadline = _DEADLINES.get(operation, DEFAULT_DEADLINE)
    grant = OperationGrant(
        protocol_version=PROTOCOL_VERSION,
        grant_id=uuid.uuid4().hex,
        request_id=str(request.get("id") or uuid.uuid4().hex),
        worker_instance_id=context.worker_instance_id,
        issuer_instance_id=context.issuer_instance_id,
        mode=OperationMode.BEST_EFFORT,
        route_id=BEST_EFFORT_ROUTE,
        qualification_id=qualification.qualification_id,
        qualification_version=QUALIFICATION_REGISTRY_VERSION,
        provider_id=qualification.provider_id,
        adapter_id=qualification.adapter_id,
        provider_instance_generation=context.provider_instance_generation,
        environment_identity=dict(context.environment),
        environment_qualification_id=None,
        binding_generation=context.binding_generation,
        target_generation=context.target_generation,
        target_identity={"intended": dict(context.target_identity), "authoritative": None},
        anchor_context=dict(context.anchor_context),
        operation=operation,
        effect_relevant_arguments=effect_relevant_arguments(operation, request),
        allowed_effects=tuple(effects),
        sequence_policy=sequence_policy,
        max_effects=max_effects,
        created_at=created,
        expires_at=created + deadline,
        lifetime_contract_id=LIFETIME_CONTRACT_ID,
        consumption_policy=CONSUMPTION_POLICY,
    )
    if clause is not None:
        try:
            check_coherence(grant)
        except GrantValidation as exc:
            return AuthorizationDecision(requested_mode=mode, denial=Denial(
                exc.code, f"selection_replacement:binding_incoherent: {exc.detail}; nothing was dispatched"))
    return AuthorizationDecision(requested_mode=mode, grant=grant)


# -- execution ledger and the sink guard --------------------------------------

@dataclass
class EffectRecord:
    sequence: int
    kind: str
    role: str
    acknowledgement: str
    outcome: str = NOT_APPLIED
    origin: str = ""
    detail: str = ""
    cause: Optional[str] = None
    #: Wall-clock moment the guard admitted the effect. Both processes of
    #: one operation run on one host, so a merged receipt orders rows by it.
    at: float = field(default_factory=time.time)
    material: Optional[Dict[str, Any]] = None
    resource: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {
            "sequence": self.sequence, "kind": self.kind, "role": self.role,
            "acknowledgement": self.acknowledgement, "outcome": self.outcome, "origin": self.origin,
            "at": self.at,
        }
        if self.detail:
            out["detail"] = self.detail
        if self.cause:
            out["cause"] = self.cause
        if self.material:
            out["material"] = _thaw(self.material)
        if self.resource:
            out["resource"] = self.resource
        return out

    def advance(self, outcome: str, cause: Optional[str] = None) -> None:
        self.outcome = merge_outcome(self.outcome, outcome)
        if cause and self.outcome != APPLIED:
            self.cause = cause


class EffectPermit:
    """Handed to a sink after the guard admitted one effect.

    The sink reports ``applied()`` once the descriptor's acknowledgement
    rule is met, ``declined()`` when the provider answered that it did not
    perform the operation, or ``uncertain()`` when it cannot tell. A permit
    left open when its execution closes is finalized ``may_have_applied``:
    the sink was past the guard, so the effect may have left.

    A sink that acquires state - presses a modifier, holds a button, writes
    the clipboard, moves focus - says so with ``acquired()``; that record,
    and nothing else, is what a later cleanup may release.
    """

    def __init__(self, execution: "GrantExecution", record: EffectRecord) -> None:
        self._execution = execution
        self.record = record
        self.open = True
        self.declined_by_provider = False

    def applied(self, detail: str = "") -> None:
        self.record.advance(APPLIED)
        if detail:
            self.record.detail = detail
        self.open = False

    def uncertain(self, cause: str, *, latch: bool = True) -> None:
        """The effect may have applied and nothing resolved it.
        This ALSO latches the owning execution mutation-terminal, here and
        now - before control returns to any caller that could produce a
        further effect. No sink, helper or caller has to remember to latch
        an uncertainty it observed; there is no ``may_have_applied`` row
        without the operation restriction beside it.

        ``latch=False`` has exactly one caller: the Windows UIA leg recorder
        (``backends/win/_helpers._dispatch_leg``), which PRE-classifies an
        uninterpreted provider-reply leg before its primitive runs and relies
        on later state readback it never records. Latching there would end
        every multi-step Windows operation at its first leg; repairing it
        needs per-call-site acknowledgement, a Windows redesign.
        It is a named residual (Windows UIA not requalified), not
        a general exemption."""
        self.record.advance(MAY_HAVE_APPLIED, cause)
        self.open = False
        if latch:
            _latch(self._execution,
                   f"{self.record.kind} ({self.record.detail or 'sink'}) may have applied: {cause}")

    def declined(self, detail: str = "provider_declined") -> None:
        """The provider answered the call and said it did not perform the
        operation (DoAction returned False, set_text_contents returned
        False). The reply is the acknowledgement rule's evidence, so the
        record stays ``not_applied`` and names the reply."""
        if self.record.outcome == NOT_APPLIED:
            self.record.cause = detail
        self.declined_by_provider = True
        self.open = False

    def acquired(self, family: str, name: Any, state: Any = None, *, preimage: Any = None) -> str:
        """Record that this effect acquired one concrete resource this
        execution now owns (``keyboard.modifier``/``Control_L``,
        ``pointer.button``/``1``, ``clipboard``/``clipboard`` with the value
        written, ``focus``/``<window id>``). Returns the resource key.

        ``preimage`` is the text the acquisition displaced (the clipboard
        text read before the write). It is bound here, as a digest, and it is
        the only payload a later cleanup of this resource may write back
        (:func:`require_effect` ``restore_payload``); anything but text binds
        nothing, so no restore payload is admitted."""
        key = resource_key(family, name)
        row = {
            "family": family, "name": str(name), "state": _thaw(state),
            "sequence": self.record.sequence, "released": False,
        }
        binding = _payload_binding(preimage)
        if binding is not None:
            row["preimage"] = binding
        self._execution.owned[key] = row
        self.record.resource = key
        return key

    def released(self) -> None:
        """The cleanup this permit was issued for has been consumed: the
        resource it named is no longer owned and cannot be released twice."""
        key = self.record.resource
        if key and key in self._execution.owned:
            self._execution.owned[key]["released"] = True

    @contextlib.contextmanager
    def guarding(self) -> Iterator["EffectPermit"]:
        """Wrap the primitive call. A ``dispatch_only`` effect is applied
        when the call returns (invocation is its evidence); a
        ``provider_reply`` effect is applied only when the sink interprets
        the reply and says ``applied()``/``declined()`` itself - a return
        the sink did not interpret leaves the effect ``may_have_applied``.
        An exception after the guard admitted it is ``may_have_applied``.

        This is :func:`invocation` for one permit: the boundary is crossed
        on entry, and any exit the sink did not resolve is unresolved."""
        with invocation(self):
            yield self
        if self.open:
            if self.record.acknowledgement == ACK_PROVIDER_REPLY:
                self.uncertain("provider_reply_not_interpreted")
            else:
                self.applied()

    def withheld(self, cause: str) -> None:
        """The sink decided, after the permit, not to send (an argument it
        refused). Nothing left; the record stays not_applied."""
        if self.record.outcome == NOT_APPLIED:
            self.record.cause = cause
        self.open = False


#: Total sha256 hex digests an execution may hold across all plan steps;
#: a read that would exceed the cap adds nothing (stop, never evict).
_OBSERVATION_CAP = 4096


@dataclass
class GrantExecution:
    """Mutable per-grant execution state, held by the ledger of the process
    that executes. Records every permitted effect in sequence, the concrete
    resources the effects acquired, the material values derived from the
    admitted ones, and how far along the admitted plan the operation is."""

    grant: OperationGrant
    origin: str
    effects: List[EffectRecord] = field(default_factory=list)
    permits: List[EffectPermit] = field(default_factory=list)
    closed: bool = False
    dispatch_ids: List[str] = field(default_factory=list)
    #: resource key -> {family, name, state, sequence, released}
    owned: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: [{key, value, basis, source, at}] - values admitted through a
    #: verified relation to the request's own material.
    derived: List[Dict[str, Any]] = field(default_factory=list)
    #: Highest plan step entered so far (``perform``); steps never rewind.
    plan_cursor: Optional[int] = None
    #: Target-bound read provenance: ``(step, recipient digest, element
    #: key) -> {"digests", "generation"}``. Only the element's OWN content
    #: (its value/text), read by the worker from the exact element and the
    #: exact recipient this grant bound; digests only, never the text. The
    #: latest read of an element replaces the earlier one, and each record
    #: carries the content generation it was read at.
    observations: Dict[Tuple[Optional[int], str, str], Dict[str, Any]] = field(default_factory=dict)
    #: Bumped by every accepted content-capable dispatch. An observation is
    #: evidence of the buffer only until something could have changed it.
    content_generation: int = 0
    #: Once an effect of this operation
    #: applied or may have applied and nothing resolved it, the operation is
    #: RESTRICTED for the rest of its life: ``{"cause": str, "allow": None |
    #: {"kind", "channel", "object"}}``. ``allow`` ``None`` is mutation-
    #: terminal (no effect but the release of a resource this execution owns);
    #: otherwise the one named channel on the one named object may still run.
    #: Set by :func:`restrict_execution`; it only ever narrows and is never
    #: cleared. :func:`require_effect` enforces it in whichever process runs
    #: the sink, and it crosses the worker boundary with the effect rows.
    restriction: Optional[Dict[str, Any]] = None
    #: The continuation capabilities THIS execution
    #: actually minted, ``capability_id -> the allowance exactly as minted``.
    #: This is the provenance a restricted operation's capability is checked
    #: against: an allowance naming a capability nobody minted here - one
    #: carried in by a worker restriction merge, or assembled field by field
    #: by a caller - admits nothing, however well its other bindings match.
    #: Per-execution, so it dies with the operation and can never witness a
    #: capability minted under another grant.
    minted_capabilities: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: Selection-exclusivity scopes, ``scope_id -> scope``.
    #: A scope is the authority for replacing a container's selection with one
    #: target: the container the worker derived from the admitted target, the
    #: target object, and the SNAPSHOT of object identities selected in that
    #: container before the scope's first selection-set write. A deselection is
    #: admitted only for a snapshot member (never the target, never twice).
    #: Worker-owned ledger state: caller metadata never creates or widens one,
    #: and it is never refreshed - a second scope for the same container and
    #: plan step after one of its writes applied is refused.
    selection_scopes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: The grant's revocation by cancellation, set once by
    #: :meth:`GrantLedger.revoke` under :data:`_RESTRICTION_LOCK` and never
    #: cleared: ``{"cause", "reason", "at", "effects_at_revocation"}``, the last
    #: being how many effect rows this execution had admitted at that moment.
    #: :func:`require_effect` admits nothing once it is set - cleanup included,
    #: since cleanup is an effect - while every permit admitted before it keeps
    #: settling its own outcome.
    revoked: Optional[Dict[str, Any]] = None

    def observe(self, step_key: Optional[int], recipient: str, element: str, strings: Iterable[str],
                obj: Optional[str] = None) -> None:
        """Record, as the CURRENT content of ``element`` on ``recipient``
        at ``step_key``, the digests of ``strings`` this execution's own
        read of that element returned. Replaces any earlier record for the
        same key; at the cap no new key is added."""
        key = (step_key, recipient, element)
        if key not in self.observations and len(self.observations) >= _OBSERVATION_CAP:
            return
        digests = {hashlib.sha256(item.encode("utf-8")).hexdigest() for item in strings if item}
        self.observations[key] = {"digests": digests, "generation": self.content_generation, "object": obj}

    def has_observation(self, step_key: Optional[int], recipient: str, element: str, digest: str) -> bool:
        """Whether this execution's own latest read of ``element`` on
        ``recipient`` at ``step_key`` returned content with this digest,
        with no content-capable dispatch accepted since."""
        record = self.observations.get((step_key, recipient, element))
        if record is None or record["generation"] != self.content_generation:
            return False
        return digest in record["digests"]

    def observed_object(self, step_key: Optional[int], recipient: str, element: str) -> Optional[str]:
        """The object instance the current observation of ``element`` was
        read from, or ``None``."""
        record = self.observations.get((step_key, recipient, element))
        return record.get("object") if isinstance(record, dict) else None

    def observe_location(self, step_key: Optional[int], recipient: str, element: str, x: Any, y: Any,
                         obj: Optional[str] = None) -> None:
        """Record the screen point this execution's own ``control_coords``
        read resolved for ``element`` on ``recipient`` at ``step_key``."""
        key = (step_key, recipient, "location:" + element)
        if key not in self.observations and len(self.observations) >= _OBSERVATION_CAP:
            return
        self.observations[key] = {"point": (int(x), int(y)), "generation": self.content_generation, "object": obj}

    def has_location(self, step_key: Optional[int], recipient: str, element: Optional[str], x: Any, y: Any,
                     obj: Optional[str] = None) -> bool:
        """Whether this execution's own current ``control_coords`` read of
        ``element`` (of ANY element when ``None``) on ``recipient`` at
        ``step_key`` resolved exactly ``(x, y)``."""
        try:
            point = (int(x), int(y))
        except (TypeError, ValueError):
            return False
        for (step, rec, name), record in self.observations.items():
            if step != step_key or rec != recipient or not name.startswith("location:"):
                continue
            if element is not None and name != "location:" + element:
                continue
            if obj is not None and record.get("object") != obj:
                # A reference-bound drag starts only from a point
                # read off the admitted object instance itself.
                continue
            if record.get("generation") == self.content_generation and record.get("point") == point:
                return True
        return False

    def content_dispatched(self) -> None:
        """A content-capable dispatch was accepted: every earlier read is
        now history, not the current buffer."""
        self.content_generation += 1

    def owned_resources(self, family: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """Resources this execution acquired and has not released."""
        return {
            key: dict(row) for key, row in self.owned.items()
            if not row.get("released") and (family is None or row.get("family") == family)
        }

    def close(self, cause: str = "execution_closed_without_acknowledgement") -> None:
        for permit in self.permits:
            if permit.open:
                permit.uncertain(cause)
        self.closed = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "grant_id": self.grant.grant_id,
            "origin": self.origin,
            "effects": [e.to_dict() for e in self.effects],
            "owned": {key: dict(row) for key, row in self.owned.items()},
            "derived": [dict(row) for row in self.derived],
            "plan_cursor": self.plan_cursor,
            "closed": self.closed,
            "selection_scopes": {sid: _thaw(dict(scope)) for sid, scope in self.selection_scopes.items()},
            "revoked": dict(self.revoked) if self.revoked is not None else None,
        }


class GrantLedger:
    """One per executing process instance. A grant is registered once; a
    dispatch id is consumed once; both survive only as long as the process
    (a restarted worker has a new instance id, so an old grant never matches
    it and its consumption state is never needed)."""

    def __init__(self, instance_id: Optional[str] = None) -> None:
        self.instance_id = instance_id or uuid.uuid4().hex
        self._lock = threading.RLock()
        self._executions: Dict[str, GrantExecution] = {}
        self._dispatched: Dict[str, str] = {}
        self._retired: Dict[str, str] = {}
        self._revoked: Dict[str, Dict[str, Any]] = {}

    def execution_for(self, grant_id: str) -> Optional[GrantExecution]:
        with self._lock:
            return self._executions.get(grant_id)

    def open(self, grant: OperationGrant, *, origin: str) -> GrantExecution:
        with self._lock:
            if grant.grant_id in self._revoked:
                raise AuthorityRefusedError(
                    AUTHORITY_REVOKED,
                    f"grant {grant.grant_id} was revoked by its request's cancellation "
                    f"({_revocation_reason(self._revoked[grant.grant_id])}); no execution opens under it and a "
                    "new operation needs fresh admission",
                    receipt={"grant_id": grant.grant_id, "revoked": dict(self._revoked[grant.grant_id])},
                )
            if grant.grant_id in self._retired:
                raise AuthorityRefusedError(
                    AUTHORITY_CONSUMED,
                    f"grant {grant.grant_id} was already consumed by an operation that "
                    f"ended ({self._retired[grant.grant_id]}); a new operation needs fresh admission",
                    receipt={"grant_id": grant.grant_id},
                )
            execution = self._executions.get(grant.grant_id)
            if execution is None:
                execution = GrantExecution(grant=grant, origin=origin)
                self._executions[grant.grant_id] = execution
            return execution

    def consume_dispatch(self, grant: OperationGrant, dispatch_id: str) -> None:
        """Record one worker dispatch before it runs; a duplicate refuses."""
        with self._lock:
            owner = self._dispatched.get(dispatch_id)
            if owner is not None:
                raise AuthorityRefusedError(
                    AUTHORITY_CONSUMED,
                    f"dispatch {dispatch_id} of grant {grant.grant_id} was already presented "
                    "to this worker; a replay is refused and the earlier dispatch's completion "
                    "is what the caller must reconcile",
                    receipt={"grant_id": grant.grant_id, "dispatch_id": dispatch_id},
                )
            self._dispatched[dispatch_id] = grant.grant_id
            execution = self.open(grant, origin="worker")
            execution.dispatch_ids.append(dispatch_id)

    def retire(self, grant_id: str, cause: str = "operation_ended") -> Optional[GrantExecution]:
        with self._lock:
            execution = self._executions.pop(grant_id, None)
            self._retired[grant_id] = cause
            if execution is not None:
                execution.close("operation_ended_without_acknowledgement")
            return execution

    def revoke(self, grant_id: str, facts: Mapping[str, Any]) -> Dict[str, Any]:
        """End ``grant_id``'s authority in this process because its request
        was cancelled: from here on no effect is admitted under
        it - not in the execution already open, not in one a later dispatch
        would open (:meth:`open` refuses ``authority_revoked``).

        This is the linearization point between the cancellation and every
        effect sink of this process: it runs under :data:`_RESTRICTION_LOCK`,
        the lock :func:`require_effect` decides and records an admission
        under, so each admission is ordered either before it - an entered
        effect whose permit keeps settling its own outcome - or after it and
        refused, with no record, permit or invocation. Nothing admitted
        earlier is touched. Idempotent; a grant this ledger never saw is
        revoked all the same. Returns the facts the caller reports:
        ``effects_at_revocation`` is the number of effect rows this process
        had admitted under the grant (``None`` when it holds no execution)."""
        with self._lock:
            with _RESTRICTION_LOCK:
                recorded = self._revoked.setdefault(grant_id, dict(facts))
                execution = self._executions.get(grant_id)
                if execution is None:
                    return {"grant_id": grant_id, "revoked": True, "effects_at_revocation": None}
                if execution.revoked is None:
                    execution.revoked = {**recorded, "effects_at_revocation": len(execution.effects)}
                return {"grant_id": grant_id, "revoked": True,
                        "effects_at_revocation": execution.revoked["effects_at_revocation"]}


@dataclass
class ExecutionContext:
    """What a sink validates against: the grant, the ledger of this
    process, and live suppliers for the generations the grant bound."""

    grant: OperationGrant
    ledger: GrantLedger
    origin: str
    provider_generation: Callable[[], Optional[int]]
    binding_generation: Callable[[], Optional[int]]
    environment: Callable[[], Mapping[str, Any]]
    execution: Optional[GrantExecution] = None
    #: Effect records a worker returned for this operation (merged into
    #: the receipt, monotonically), and the cause of a lost worker reply.
    remote_effects: List[Dict[str, Any]] = field(default_factory=list)
    remote_lost: Optional[str] = None
    #: Live identity of the provider instance the grant bound (the AT-SPI
    #: worker's instance id); ``None`` when no provider is bound.
    provider_instance: Callable[[], Optional[str]] = lambda: None
    #: The plan step the executor is on (``perform``); ``None`` outside one.
    plan_index: Optional[int] = None
    #: Derivation rows a worker adopted for THIS dispatch only, after
    #: strict re-verification at ingress (worker origin). The context dies
    #: with the request, so a forged or refused dispatch adopts nothing
    #: that outlives it; the issuer records its own rows on the execution.
    dispatch_derived: List[Dict[str, Any]] = field(default_factory=list)
    #: Whether the issuer's retirement reached the worker (set by the issuer).
    remote_retirement: Optional[str] = None
    #: How the issuer revokes this grant where it can execute outside this
    #: process (the AT-SPI worker's ledger), set at admission for a grant
    #: that names a worker; ``None`` when nothing else holds it. Called by
    #: :meth:`Revocation.revoke` with the revocation facts, after this
    #: process's own linearization point; returns the remote outcome
    #: (``{"outcome": "confirmed" | "not_bound" | "worker_gone" |
    #: "worker_terminated" | "unreachable", ...}``). Issuer state: never part of
    #: the grant, the wire or a receipt.
    remote_revoker: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]] = None
    #: The exact node an admission-bound reference names (worker origin,
    #: set by the ingress from the matched tuple: :func:`bound_node_identity`).
    #: While set, the backend's lookup is BOUND EXECUTION: that node or refuse.
    bound_node: Optional[Dict[str, Any]] = None
    #: The issuer's protected-selection state while its session's designation
    #: restricts, installed at admission and read by the
    #: Windows primitive guard; ``None`` for an ungoverned session. Issuer
    #: state: never part of the grant, the wire or a receipt.
    protected_selection: Optional[ProtectedSelectionState] = None
    #: The provider binding of the protected container every recipient
    #: authority of this restricting operation rests on:
    #: adopted by the operation's first recipient gate and never renewed
    #: within it, so a binding the operation's own activity cost ends its
    #: recipient authority instead of being silently re-established. ``None``
    #: until then, and always in an ungoverned operation. Like
    #: ``protected_selection``: never part of the grant, the wire or a receipt.
    protected_binding: Optional[Any] = None
    #: The effect boundary of this restricting operation: the
    #: supported contract that establishes, per primitive, recipient and
    #: effect, whether that primitive's complete effects are disjoint from the
    #: protected container ``protected_binding`` binds. Adopted, for that
    #: binding, by the operation's first gate that authorizes an effect, and
    #: never renewed within the operation; the guard re-reads its answer and its
    #: lifetime at every entry. ``None`` until then, and always in an ungoverned
    #: operation. Like ``protected_selection``: never part of the grant, the
    #: wire or a receipt.
    protected_effect_boundary: Optional[Any] = None
    #: The operation-owned helper domain this operation's covered helpers run
    #: in (``vtcu.helper_domain/1``): the issuer's
    #: :class:`~src.platform.helper_domain.HelperDomainLifecycle`, opened at
    #: admission, or - worker origin - the binding to it the worker's ingress
    #: installs for one dispatch. ``None``: no domain, so a covered helper
    #: refuses ``helper_domain_unavailable`` and never runs uncontained.
    #: Issuer/worker state: never part of the grant or the wire.
    helper_domain: Optional[Any] = None
    #: The supervisor's closure certificate for that domain, set when the
    #: issuer retired the operation (supervisor lifecycle authority, never this
    #: grant's); the receipt carries it as ``helper_domain``.
    helper_domain_certificate: Optional[Dict[str, Any]] = None


def bound_material_now(context: "ExecutionContext") -> Mapping[str, Any]:
    return context.grant.bound_material(context.plan_index)


def _derivation_rows(context: "ExecutionContext") -> List[Dict[str, Any]]:
    """The derivation rows in force for ``context``. A worker adopts rows
    per dispatch into its request-local context (a refused dispatch adopts
    nothing and a adopted row dies with the request); the issuer records
    the rows it derived on the execution itself."""
    if context.origin == "worker":
        return context.dispatch_derived
    execution = context.execution
    return execution.derived if execution is not None else []


def derived_map(context: "ExecutionContext", presented: Mapping[str, Any], *,
                at_sink: bool = False) -> Dict[Tuple[int, str], List[Any]]:
    """Derived values per (tuple index, material name) for the CURRENT plan
    step only: a derivation made under step 0 belongs to step 0's tuples
    and never to a same-indexed tuple of a later step. ``at_sink``: the
    effect is about to act on the object this request's latest lookup
    resolved, and a preimage-based row counts only for that same object."""
    out: Dict[Tuple[int, str], List[Any]] = {}
    acting_on = resolved_object_now() if at_sink else None
    for row in _derivation_rows(context):
        if at_sink and "object" in row and (acting_on is None or row["object"] != acting_on):
            continue
        key = row.get("key")
        if key not in presented or key not in MATERIAL_KEYS:
            continue
        if row.get("plan_index") != context.plan_index:
            continue
        for index in row.get("tuples", ()):
            out.setdefault((int(index), str(key)), []).append(canonical_material(str(key), row["value"]))
    return out


def _canonical_text_source(key: str, source: Any) -> Optional[str]:
    """The canonical form of a derivation source when it is a non-empty
    string (after canonicalization); ``None`` otherwise - including when
    the admitted request fixes ``""``: an empty source admits everything
    and derives nothing."""
    if not isinstance(source, str):
        return None
    canonical = canonical_material(key, source)
    return canonical if isinstance(canonical, str) and canonical != "" else None


def derive_material(key: str, value: Any, *, basis: str, source: Any,
                    before: Optional[str] = None, match: Optional[str] = None) -> Dict[str, Any]:
    """Admit ``value`` for material ``key`` through an exact relation to an
    admitted value: ``basis`` is ``exact`` (``value == source``), ``append``
    (``value == before + source``) or ``splice`` (``value ==
    before.replace(match, source, 1)`` with ``match`` occurring exactly once
    in ``before``). ``source`` must itself be admitted; no derived value is
    ever a source, so derivations cannot chain. The relation is verified
    here and again by any worker that receives the derivation; nothing is
    trusted from the caller's say-so - including which tuple the source
    belongs to, which is recomputed from the admitted request (``tuples``),
    so the derived value is admitted for those tuples only."""
    context = _CONTEXT.get()
    if context is None or context.execution is None:
        raise AuthorityRefusedError(AUTHORITY_MISSING, f"no operation grant is in force, so {key!r} cannot be derived")
    bound = bound_material_now(context)
    if admitted_values_any(bound, key) is None:
        # The request fixes no value for this key; nothing to derive from.
        return {"key": key, "value": value, "basis": basis, "source": source,
                "before": before, "match": match, "at": time.time(), "unbound": True}
    canonical_source = _canonical_text_source(key, source)
    if canonical_source is None:
        raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                      f"derivation of {key!r} starts from an empty source; an admitted empty value "
                      "admits nothing through any relation",
                      context.grant, argument=key, detail="derivation_source_empty")
    tuples = [
        index for index, candidate in enumerate(admitted_operations(bound))
        if canonical_source in (admitted_values(candidate, key) or ())
    ]
    if not tuples:
        raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                      f"derivation of {key!r} starts from a value the admitted request does not carry; "
                      "no derived value is ever a source, so derivations cannot chain",
                      context.grant, argument=key, detail="derivation_source_unadmitted")
    if basis == "exact":
        holds = value == source
    elif basis == "append":
        holds = isinstance(before, str) and before != "" and value == before + source
    elif basis == "splice":
        holds = (isinstance(before, str) and before != ""
                 and isinstance(match, str) and match != ""
                 and before.count(match) == 1
                 and value == before.replace(match, source, 1))
    else:
        holds = False
    if not holds:
        raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                      f"derived {key!r} does not stand in the {basis!r} relation to its admitted source",
                      context.grant, argument=key, basis=basis, detail="derivation_relation_invalid")
    row = {"key": key, "value": value, "basis": basis, "source": source, "before": before, "match": match,
           "at": time.time(), "tuples": tuples, "plan_index": context.plan_index}
    context.execution.derived.append(row)
    return row


#: The accessible-selection fields that together name ONE element on a
#: recipient; a read of an element and a write to it must present the same
#: key for the read's content to be the write's preimage.
ELEMENT_SELECTOR_FIELDS: Tuple[str, ...] = (
    "automation_id", "name", "name_re", "role", "index", "text_discriminator",
    "bbox", "atspi_root_index", "atspi_index_path",
)
_ELEMENT_DEFAULTS = {"automation_id": "", "name": None, "name_re": "", "role": "", "index": 0,
                     "text_discriminator": None, "bbox": None, "atspi_root_index": None,
                     "atspi_index_path": None}


def element_key(selector: Mapping[str, Any]) -> Optional[str]:
    """Digest of the element a request addresses, from its selection
    fields (defaults dropped, so an omitted and a default field agree);
    ``None`` when the request names no element at all."""
    parts = []
    for key in ELEMENT_SELECTOR_FIELDS:
        value = selector.get(key)
        if value is None or _is_protocol_default(value, _ELEMENT_DEFAULTS[key]):
            continue
        parts.append((key, canonical_material(key, value)))
    if not parts:
        return None
    return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()


def accept_derivations(rows: Any, *, recipient: Optional[str] = None, element: Optional[str] = None) -> None:
    """Re-verify, strictly, the derivation rows a peer process sent with
    its dispatch - against the admitted request (recomputed here, never
    taken from the row) and against what this worker's OWN latest read of
    THIS dispatch's element on THIS dispatch's recipient returned at this
    step, with no content-capable dispatch since (``recipient`` and
    ``element`` are computed by the ingress from the verified request; a
    dispatch that names no element admits no preimage). The FIRST invalid
    row refuses the whole dispatch; nothing is adopted from a refused
    dispatch, and an adopted row lives for this dispatch only, so a forged
    row can never poison a later one. ``unbound`` rows confer nothing and
    are never legitimate on the wire."""
    if not isinstance(rows, list):
        return
    context = _CONTEXT.get()
    if context is None or context.execution is None:
        raise AuthorityRefusedError(AUTHORITY_MISSING, "no operation execution is in force, so no derivation can be adopted")
    bound = bound_material_now(context)
    for row in rows:
        if not isinstance(row, Mapping):
            raise AuthorityRefusedError(AUTHORITY_MALFORMED, "derived material row is not an object")
        if row.get("unbound"):
            raise AuthorityRefusedError(AUTHORITY_MALFORMED,
                                        "derived material row claims 'unbound'; an unbound row confers "
                                        "nothing and is never legitimate on the wire")
        key = row.get("key")
        if not isinstance(key, str) or not key or key not in MATERIAL_KEYS:
            raise AuthorityRefusedError(AUTHORITY_MALFORMED,
                                        f"derived material row names {key!r}, which is no bound material name")
        basis = row.get("basis")
        grant = context.grant
        if basis not in ("exact", "append", "splice"):
            raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                          f"derived {key!r} names basis {basis!r}; only 'exact', 'append' and 'splice' "
                          "are admitted relations",
                          grant, argument=key, basis=basis, detail="derivation_relation_invalid")
        source = row.get("source")
        canonical_source = _canonical_text_source(key, source)
        if canonical_source is None:
            raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                          f"derivation of {key!r} starts from an empty source; an admitted empty value "
                          "admits nothing through any relation",
                          grant, argument=key, detail="derivation_source_empty")
        value = row.get("value")
        if basis == "exact":
            if value != source:
                raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                              f"derived {key!r} does not equal its admitted source under the 'exact' relation",
                              grant, argument=key, basis=basis, detail="derivation_relation_invalid")
        else:
            before = row.get("before")
            digest = hashlib.sha256(before.encode("utf-8")).hexdigest() \
                if isinstance(before, str) and before != "" else None
            if (digest is None or recipient is None or element is None
                    or not context.execution.has_observation(context.plan_index, recipient, element, digest)
                    or context.execution.observed_object(context.plan_index, recipient, element) is None):
                raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                              f"derived {key!r} names a {basis!r} preimage this worker did not read as the "
                              f"current content of THIS dispatch's element on THIS recipient under grant "
                              f"{grant.grant_id} at this step (or a content-capable dispatch has run since); "
                              "a string observed elsewhere - another window, another element, an earlier "
                              "buffer - is not this target's preimage, and provenance is worker-owned, "
                              "not caller-described",
                              grant, argument=key, basis=basis, detail="derivation_before_unobserved")
            if basis == "append":
                holds = value == before + source
            else:
                match = row.get("match")
                holds = (isinstance(match, str) and match != ""
                         and before.count(match) == 1
                         and value == before.replace(match, source, 1))
            if not holds:
                raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                              f"derived {key!r} does not stand in the {basis!r} relation to its preimage and "
                              "admitted source",
                              grant, argument=key, basis=basis, detail="derivation_relation_invalid")
        tuples = [
            index for index, candidate in enumerate(admitted_operations(bound))
            if canonical_source in (admitted_values(candidate, key) or ())
        ]
        if not tuples:
            raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                          f"derivation of {key!r} starts from a value the admitted request does not carry; "
                          "no derived value is ever a source, so derivations cannot chain",
                          grant, argument=key, detail="derivation_source_unadmitted")
        row_out = {"key": key, "value": value, "basis": basis, "source": source,
                   "tuples": tuples, "plan_index": context.plan_index}
        if basis != "exact":
            # A preimage-based value is admitted only for the
            # object instance its preimage was read from; a sink acting on
            # any other object (a twin, a replacement) does not see it.
            row_out["object"] = context.execution.observed_object(context.plan_index, recipient, element)
        context.dispatch_derived.append(row_out)


@contextlib.contextmanager
def plan_step(index: int) -> Iterator[None]:
    """Enter step ``index`` of the admitted plan. Steps may repeat (a retry
    of the same step) but never rewind: the operation consumes its plan
    forward, and a sink inside compares its material to this step only."""
    context = _CONTEXT.get()
    if context is None:
        yield
        return
    if context.execution is None:
        # Defensive: every worker execution exists after consume_dispatch,
        # so a planned grant without one must never silently yield the
        # whole-plan material.
        if context.grant.plan is not None:
            raise _refuse(AUTHORITY_PLAN_VIOLATION,
                          f"grant {context.grant.grant_id} carries a plan of {len(context.grant.plan)} steps "
                          "but no execution is in force; a planned grant is consumed step by step or not at all",
                          context.grant)
        yield
        return
    plan = context.grant.plan
    if plan is None:
        raise _refuse(AUTHORITY_PLAN_VIOLATION, f"grant {context.grant.grant_id} carries no plan to step through", context.grant)
    if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(plan):
        raise _refuse(AUTHORITY_PLAN_VIOLATION, f"plan step {index} is outside the admitted plan of {len(plan)} steps", context.grant)
    cursor = context.execution.plan_cursor
    if cursor is not None and index < cursor:
        raise _refuse(AUTHORITY_PLAN_VIOLATION,
                      f"plan step {index} was already passed (the operation is at step {cursor}); "
                      "the admitted plan is consumed forward only", context.grant)
    context.execution.plan_cursor = index
    previous = context.plan_index
    context.plan_index = index
    try:
        yield
    finally:
        context.plan_index = previous


def owned_resources(family: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Resources the in-flight operation owns (read-only view for sinks
    that decide what they may release)."""
    context = _CONTEXT.get()
    if context is None or context.execution is None:
        return {}
    return context.execution.owned_resources(family)


_CONTEXT: contextvars.ContextVar[Optional[ExecutionContext]] = contextvars.ContextVar(
    "vtcu_operation_authority", default=None
)

#: The object instances one worker request's lookups actually
#: resolved, in order (:func:`object_identity` strings, ``None`` for an
#: object whose address was unreadable). Request-local: ``None`` outside a
#: :func:`resolution_scope`. Provenance is bound to these instances, not to
#: the selector a request presented: a read that reached a twin records the
#: twin, and the twin's content can only ever seed a write to the twin.
_RESOLUTIONS: contextvars.ContextVar[Optional[List[Optional[str]]]] = contextvars.ContextVar(
    "vtcu_resolutions", default=None
)


@contextlib.contextmanager
def resolution_scope() -> Iterator[List[Optional[str]]]:
    """Record, for this request only, which objects its lookups resolved."""
    record: List[Optional[str]] = []
    token = _RESOLUTIONS.set(record)
    try:
        yield record
    finally:
        _RESOLUTIONS.reset(token)


def note_resolution(address: Any) -> None:
    """A backend lookup resolved the object at ``address`` (its D-Bus
    address mapping)."""
    record = _RESOLUTIONS.get()
    if record is not None:
        record.append(object_identity(address))


def single_resolved_object(record: Sequence[Optional[str]]) -> Optional[str]:
    """The ONE object a request resolved, or ``None`` when it resolved
    nothing, an object with no readable identity, or more than one object."""
    objects = set(record)
    if len(objects) != 1:
        return None
    (only,) = objects
    return only


def resolved_object_now() -> Optional[str]:
    """The object the current request's LATEST lookup resolved (the
    recipient a sink is about to act on), or ``None``."""
    record = _RESOLUTIONS.get()
    return record[-1] if record else None


def current_context() -> Optional[ExecutionContext]:
    return _CONTEXT.get()


def effect_watermark() -> Tuple[int, int]:
    """An opaque baseline for :func:`effects_since` /
    :func:`stop_if_uncertain_since`: the current execution's own effect count
    and the count of the worker rows this process has merged for the same
    operation (``remote_effects``). A session-side fallback site guards a
    worker sink, so both ledgers are read. ``(0, 0)`` when no
    execution is open (no grant in force - no sink can have produced an
    effect)."""
    context = _CONTEXT.get()
    if context is None:
        return (0, 0)
    execution = context.execution
    return (len(execution.effects) if execution is not None else 0, len(context.remote_effects))


def effects_since(watermark: Tuple[int, int]) -> List[Dict[str, Any]]:
    """This operation's effect rows recorded after ``watermark`` - its own
    execution's, then the worker rows merged since - in the receipt's row
    shape (``kind``/``role``/``outcome``...)."""
    context = _CONTEXT.get()
    if context is None:
        return []
    local, remote = watermark
    execution = context.execution
    rows = [record.to_dict() for record in execution.effects[local:]] if execution is not None else []
    rows.extend(dict(row) for row in context.remote_effects[remote:] if isinstance(row, Mapping))
    return rows


def unresolved_since(watermark: Tuple[int, int]) -> List[Dict[str, Any]]:
    """Rows since ``watermark`` whose completion is unknown
    (``may_have_applied``). A step that RETURNED normally is resolved by an
    ``applied`` row; one of these is not, whatever the step's return value."""
    return [row for row in effects_since(watermark) if row.get("outcome") == MAY_HAVE_APPLIED]


def stop_if_uncertain_since(watermark: Tuple[int, int], exc: Optional[BaseException], what: str,
                            *, latch: bool = True) -> None:
    """Decide whether a failed route
    may hand over to another mutation channel.

    A caller that falls through to another route (focus -> coordinate
    click, reveal -> focus -> write) must not decide that from the
    exception's type, nor from a helper's ``False``: a provider call that
    was admitted and applied or may have applied has left a row in the
    ledger, and a second channel over it could compound, duplicate or
    retarget the effect - even when only its verification failed (a grab
    answered True whose focus readback then raised). The ledger decides:
    any effect recorded since ``watermark`` that ``applied`` or
    ``may_have_applied`` - or an exception that itself says
    ``unknown``/``applied`` - is terminal ``unknown`` here. ``exc`` is
    ``None`` when the route returned a miss instead of raising. A
    pre-dispatch failure or an answered decline records no such row and
    returns, so the fallback stays eligible.

    "terminal" is the OPERATION's state, not this call's. With
    ``latch`` (the default) the decision also makes the execution
    mutation-terminal (:func:`restrict_execution`), so a caller that catches
    this error and moves on - to another dialog, another leg, a re-anchor -
    produces no further effect under the same grant. ``latch=False`` is for
    the one caller that may still RESOLVE the uncertainty by a read and
    latches itself when it cannot (the GrabFocus readback)."""
    if exc is not None and getattr(exc, "outcome", None) in ("unknown", "applied"):
        if latch:
            restrict_execution(f"{what}: {type(exc).__name__} left the operation "
                               f"{getattr(exc, 'outcome', None)} ({exc})")
        raise exc
    effected = [row for row in effects_since(watermark)
                if row.get("outcome") in (APPLIED, MAY_HAVE_APPLIED)]
    if effected:
        kinds = ", ".join(sorted({f"{row.get('kind')} ({row.get('outcome')})" for row in effected}))
        cause = f" ({type(exc).__name__}: {exc})" if exc is not None else " (its result was not verified)"
        if latch:
            restrict_execution(f"{what}: {kinds} unresolved{cause}")
        raise InputError(
            f"{what}: {kinds} was dispatched and the operation's completion is unknown{cause}; "
            "no other route was tried, because a second channel could repeat or redirect the "
            "effect. Re-observe before acting.",
            outcome="unknown",
        ) from exc


#: The one channel an operation restricted by an UNVERIFIED focus
#: may still use - a direct ``EditableText.set_text_contents`` on the object
#: that focus addressed. It needs no keyboard focus, writes exactly the
#: admitted text to exactly the admitted object, and its reply is read back.
#: The legacy ``Text.setContents`` route, pointer and keyboard channels are
#: not it.
CHANNEL_DIRECT_EDITABLE_TEXT = "atspi.editable_text.direct"


def narrowed_restriction(current: Optional[Mapping[str, Any]],
                         new: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Combine two restrictions of one operation. Only ever narrows: two
    different allowances (or any allowance with a terminal one) leave
    nothing allowed; the first cause is kept and later ones are appended."""
    if not isinstance(new, Mapping):
        return dict(current) if isinstance(current, Mapping) else None
    new_allow = new.get("allow")
    new_allow = dict(new_allow) if isinstance(new_allow, Mapping) else None
    cause = str(new.get("cause") or "unresolved effect")
    if not isinstance(current, Mapping):
        return {"cause": cause, "allow": new_allow}
    allow = current.get("allow") if current.get("allow") == new_allow else None
    causes = str(current.get("cause") or "")
    if cause not in causes:
        causes = f"{causes}; {cause}" if causes else cause
    return {"cause": causes, "allow": dict(allow) if isinstance(allow, Mapping) else None}


#: One lock over every operation restriction - the latch, the
#: allowance check and the one-shot consumption of a continuation. A
#: check made outside it (a caller's pre-flight ``stop_if_restricted``, the
#: client's pre-send check) is advisory; the decision that admits an effect
#: is taken in :func:`require_effect` under this lock, so a request queued
#: behind the consumer re-reads the consumed state and cannot be a second.
_RESTRICTION_LOCK = threading.RLock()


def _latch(execution: Optional["GrantExecution"], cause: str,
           allow: Optional[Mapping[str, Any]] = None) -> None:
    """Narrow ``execution``'s restriction (atomically). The one mutator of
    ``GrantExecution.restriction``."""
    if execution is None:
        return
    with _RESTRICTION_LOCK:
        execution.restriction = narrowed_restriction(execution.restriction, {"cause": cause, "allow": allow})


def restrict_execution(cause: str, allow: Optional[Mapping[str, Any]] = None) -> None:
    """Restrict the current operation for the rest of its life.

    ``allow`` ``None`` makes it mutation-terminal; a mapping is a one-shot
    continuation capability built by :func:`continuation_capability`
    - anything else admits nothing. Nothing to restrict when no
    execution is open (nothing can run there either)."""
    context = _CONTEXT.get()
    _latch(context.execution if context is not None else None, cause, allow)


@contextlib.contextmanager
def invocation(*permits: "EffectPermit") -> Iterator[None]:
    """The effect boundary of one primitive, as a lifecycle.

    Before this block the permits are *not invoked*: a sink that stops there
    says ``withheld()`` and the effect is cleanly ``not_applied``. Entering
    the block *crosses* the boundary - the OS, the provider, the subprocess
    may act from here on. Inside it the sink establishes a definitive result
    (``applied()``/``declined()``/``uncertain()``). Whatever makes control
    LEAVE the block by an exception - a timeout, an undecodable reply, a
    parse or validation failure, anything - is not a clean miss, whatever
    its type: every permit still open is finalized ``may_have_applied`` (which
    latches the operation), and a permit the sink already resolved
    ``applied`` is applied-but-unverified, so the operation is latched too.
    Both happen here, before the exception reaches any caller. A permit the
    provider cleanly declined (or the sink withheld) stays ``not_applied``.
    """
    try:
        yield
    except BaseException as exc:
        for permit in permits:
            if permit.open:
                permit.uncertain(f"{type(exc).__name__} after invocation")
            elif permit.record.outcome == APPLIED:
                _latch(permit._execution, f"{permit.record.kind} ({permit.record.detail or 'sink'}) applied, "
                       f"then {type(exc).__name__} before it was verified")
        raise


def continuation_capability(kind: str, channel: str, obj: Optional[str], cause: str) -> None:
    """Restrict the current operation to ONE consumable
    continuation - ``channel`` producing ``kind`` on ``obj`` - bound to the
    grant, the plan step and the admitted material in force now, and to the
    effect row that made it necessary. :func:`require_effect` consumes it
    atomically the first time it admits it; from then on the operation is
    mutation-terminal, whatever the write's outcome (applied, declined,
    raised), whichever dispatch id, plan step or payload asks next.

    The originating-row binding is enforced rather than
    documented. The capability is registered in this execution's own
    :attr:`GrantExecution.minted_capabilities`, and
    :func:`_continuation_refusal` admits only a registered capability,
    unchanged field for field, over an effect row that exists. With no
    recorded effect there is no row for a continuation to originate from, so
    nothing consumable is minted and the operation is mutation-terminal
    instead: a capability is never wider than the evidence for it."""
    context = _CONTEXT.get()
    execution = context.execution if context is not None else None
    if execution is None:
        return
    allow = None
    if obj is not None and execution.effects:
        allow = {
            "kind": kind, "channel": channel, "object": obj,
            "grant_id": context.grant.grant_id,
            "plan_index": context.plan_index,
            "material_sha256": _material_digest(bound_material_now(context)),
            "origin_sequence": len(execution.effects),
            "capability_id": uuid.uuid4().hex,
        }
        execution.minted_capabilities[allow["capability_id"]] = dict(allow)
    _latch(execution, cause, allow)


def _material_digest(material: Mapping[str, Any]) -> str:
    blob = json.dumps(_thaw(dict(material)), sort_keys=True, default=repr, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


#: The allowance fields whose recorded value must survive unchanged from the
#: mint to the consumption - everything a capability binds. Compared as a
#: whole, so copying a capability onto another restriction, or editing one
#: field of it, is a provenance failure rather than a matching binding.
_CAPABILITY_BINDING_FIELDS: Tuple[str, ...] = (
    "kind", "channel", "object", "grant_id", "plan_index",
    "material_sha256", "origin_sequence", "capability_id",
)


def _origin_row_exists(execution: "GrantExecution", origin: int) -> bool:
    """Whether an effect row numbered ``origin`` is recorded in this
    execution. ``origin_sequence`` counts this execution's own rows, so the
    row a capability originates from is always one of them."""
    return any(row.sequence == origin for row in execution.effects)


def _provenance_refusal(execution: "GrantExecution", allow: Mapping[str, Any]) -> Optional[str]:
    """Why this allowance's claimed provenance does not hold (``None`` when
    it does). The originating-row binding, enforced.

    Three things have to hold, and none of them follows from the capability's
    bindings matching: this execution minted the capability; the allowance
    still is what was minted, field for field; and the effect row it names as
    its origin exists. An allowance assembled to match every binding - or one
    carried in by a worker restriction merge - therefore admits nothing."""
    capability_id = allow.get("capability_id")
    minted = (execution.minted_capabilities.get(capability_id)
              if isinstance(capability_id, str) else None)
    if minted is None:
        return "a capability this operation never minted"
    if any(minted.get(field) != allow.get(field) for field in _CAPABILITY_BINDING_FIELDS):
        return "a capability altered since it was minted"
    origin = minted.get("origin_sequence")
    if not isinstance(origin, int) or isinstance(origin, bool):
        return "a capability with no originating effect row"
    if not _origin_row_exists(execution, origin):
        return "a capability whose originating effect row does not exist"
    return None


def _continuation_refusal(context: "ExecutionContext", execution: "GrantExecution", kind: str,
                          channel: Optional[str], material: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Why the restricted execution's capability does NOT admit this effect
    (``None`` when it does). Called under :data:`_RESTRICTION_LOCK`.

    The bindings below are necessary but not sufficient:
    :func:`_provenance_refusal` is also required, without which an allowance carrying a
    well-shaped but never-minted ``capability_id`` and an ``origin_sequence``
    naming no row satisfied every check."""
    allow = execution.restriction.get("allow") if execution.restriction else None
    if not isinstance(allow, Mapping):
        return "the operation is mutation-terminal"
    checks = (
        (kind == allow.get("kind"), "another effect kind"),
        (channel is not None and channel == allow.get("channel"), "another channel"),
        (allow.get("object") is not None and resolved_object_now() == allow.get("object"), "another object"),
        (allow.get("grant_id") == context.grant.grant_id, "another grant"),
        (isinstance(allow.get("capability_id"), str), "no consumable capability"),
        (allow.get("plan_index") == context.plan_index, "another plan step"),
        (bool(material) and "text" in material, "no presented material"),
        (allow.get("material_sha256") == _material_digest(bound_material_now(context)), "other admitted material"),
    )
    for ok, why in checks:
        if not ok:
            return why
    return _provenance_refusal(execution, allow)


def merge_restriction(payload: Any) -> None:
    """Join a restriction the worker reported for this operation into the
    ambient execution (the client's reply merge). A malformed payload is not
    ignored: it is read as the strictest restriction, never as none."""
    if payload is None:
        return
    if not isinstance(payload, Mapping) or not (payload.get("allow") is None
                                                or isinstance(payload.get("allow"), Mapping)):
        payload = {"cause": f"unreadable worker restriction {payload!r}", "allow": None}
    restrict_execution(str(payload.get("cause") or "worker restriction"), payload.get("allow"))


def execution_restriction() -> Optional[Dict[str, Any]]:
    """The current operation's restriction (a copy), or ``None``."""
    context = _CONTEXT.get()
    execution = context.execution if context is not None else None
    with _RESTRICTION_LOCK:
        restriction = execution.restriction if execution is not None else None
        return dict(restriction) if restriction is not None else None


def mutation_terminal() -> bool:
    """Whether the current operation may produce no further effect at all."""
    restriction = execution_restriction()
    return restriction is not None and restriction.get("allow") is None


def restriction_refusal(restriction: Mapping[str, Any], what: str) -> InputError:
    """The error a restricted operation raises instead of producing ``what``:
    typed ``unknown``, because an earlier effect of this operation is
    unresolved - not ``not_applied`` - so no layer reads it as a clean miss
    and no fallback site treats it as permission for its next route."""
    allow = restriction.get("allow")
    remaining = ("only a direct EditableText write to the object the unresolved focus addressed may "
                 "still run" if isinstance(allow, Mapping) else "it is mutation-terminal")
    return InputError(
        f"{what} was not produced: this operation already has an unresolved effect "
        f"({restriction.get('cause')}), so {remaining}. Nothing further was sent; re-observe "
        "before acting.",
        outcome="unknown",
    )


def stop_if_restricted(what: str) -> None:
    """Refuse ``what`` under any restriction of the current operation (a
    step that is not the allowed channel itself - a fallback write route, a
    later dismissal)."""
    restriction = execution_restriction()
    if restriction is not None:
        raise restriction_refusal(restriction, what)


def current_grant() -> Optional[OperationGrant]:
    context = _CONTEXT.get()
    return context.grant if context is not None else None


def _revocation_reason(facts: Any) -> str:
    """The words a refusal names a revocation by: the canceller's reason,
    else its cause."""
    if not isinstance(facts, Mapping):
        return "cancelled"
    reason = facts.get("reason")
    return reason if isinstance(reason, str) and reason else str(facts.get("cause") or "cancelled")


def revocation_refusal(grant: OperationGrant, facts: Mapping[str, Any], what: str,
                       **receipt: Any) -> AuthorityRefusedError:
    """The refusal of ``what`` under a grant its request's cancellation
    revoked: typed ``authority_revoked``, before anything was sent. It speaks
    for the refused remainder only - effects admitted before the revocation
    keep their own recorded outcomes."""
    return _refuse(
        AUTHORITY_REVOKED,
        f"{what} was not produced: grant {grant.grant_id} was revoked because its request was cancelled "
        f"({_revocation_reason(facts)}). Effects this operation entered before the cancellation keep their "
        "recorded outcomes; nothing further runs under this grant - cleanup included - and a new operation "
        "needs fresh admission. Re-observe before acting.",
        grant, revoked=dict(facts), **receipt,
    )


#: The one revocation cause this build produces: the request was cancelled.
REVOCATION_CANCELLED = "cancelled"

#: The out-of-band channel an issuer revokes a grant over in a worker process
#: whose request pipe is busy with the very dispatch being revoked: a pipe
#: pair the worker's own thread serves, separate from its serial request loop.
#: The worker names the protocol in its init reply only when that thread runs.
REVOCATION_CHANNEL_PROTOCOL = "vtcu.grant_revocation/1"
#: Environment variable carrying the channel's two inherited descriptors
#: (``"<read>,<write>"``, from the worker's side) to the worker at spawn.
REVOCATION_CHANNEL_ENV = "VTCU_GRANT_REVOCATION_FDS"


class Revocation:
    """One request's accepted cancellation, as the exact-authority contract
    sees it (a grant expires on cancellation).

    The transport that accepts cancellation for a request in flight (the
    daemon's ``__cancel``) owns one per request and installs it around the
    request's synchronous dispatch (:func:`revocation_scope`). :func:`executing`
    binds the execution of every operation an issuer admits there, together
    with the context's ``remote_revoker`` for a grant that can execute in
    another process (the AT-SPI worker), for exactly the operation's lifetime.

    :meth:`revoke` is called from the cancellation's own thread, never from the
    dispatch it revokes. For each bound execution it first revokes this
    process's ledger (:meth:`GrantLedger.revoke` - the linearization point
    against every sink here), then the remote holder, and only then returns:
    a caller told the cancellation was accepted knows that no sink of the
    request admits a further effect, or - for a remote holder that could not
    confirm - exactly which outcome replaced that confirmation. An operation
    bound after the revocation is revoked as it is bound, before its grant
    can be carried to any other process. Revocation never touches an effect
    already admitted: that permit settles applied, declined or
    may_have_applied exactly as it would have, and cancellation implies
    neither rollback nor non-execution."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        #: Serializes revocations, so a second canceller waits for the first
        #: one's remote confirmation and reports the same outcome.
        self._propagating = threading.Lock()
        self._facts: Optional[Dict[str, Any]] = None
        self._bindings: List[Tuple["GrantLedger", str, Optional[Callable[[Mapping[str, Any]], Any]]]] = []
        self._outcome: Optional[Dict[str, Any]] = None

    @property
    def revoked(self) -> Optional[Dict[str, Any]]:
        """The revocation facts once :meth:`revoke` was called, else ``None``."""
        with self._lock:
            return dict(self._facts) if self._facts is not None else None

    def bind(self, ledger: "GrantLedger", grant_id: str,
             remote: Optional[Callable[[Mapping[str, Any]], Any]] = None) -> Optional[Tuple[Any, ...]]:
        """Bind an execution just opened in ``ledger``. Already revoked: the
        grant is revoked in ``ledger`` now and nothing is bound - nothing has
        carried it to another process yet, and the issuer's own pre-send
        check keeps it that way."""
        with self._lock:
            if self._facts is None:
                binding = (ledger, grant_id, remote)
                self._bindings.append(binding)
                return binding
            facts = dict(self._facts)
        ledger.revoke(grant_id, facts)
        return None

    def unbind(self, binding: Optional[Tuple[Any, ...]]) -> None:
        """The bound operation ended: a later cancellation no longer reaches
        it (its grant is being retired, and retirement is consumption)."""
        if binding is None:
            return
        with self._lock:
            self._bindings = [row for row in self._bindings if row is not binding]

    def revoke(self, reason: str = "") -> Dict[str, Any]:
        """Revoke every operation bound now and every one bound later.
        Returns ``{"revoked": True, "cause", "reason", "at", "grants": [...]}``
        with, per bound grant, ``effects_admitted`` (rows this process had
        admitted at its linearization point) and ``worker`` (the remote
        holder's outcome; ``not_bound`` when nothing else holds it). Idempotent:
        a second call reports the first one's outcome."""
        with self._propagating:
            if self._outcome is None:
                with self._lock:
                    self._facts = {"cause": REVOCATION_CANCELLED, "reason": str(reason or ""), "at": time.time()}
                    facts = dict(self._facts)
                    bindings = list(self._bindings)
                grants: List[Dict[str, Any]] = []
                for ledger, grant_id, remote in bindings:
                    local = ledger.revoke(grant_id, facts)
                    row: Dict[str, Any] = {"grant_id": grant_id,
                                           "effects_admitted": local.get("effects_at_revocation")}
                    if remote is None:
                        row["worker"] = {"outcome": "not_bound"}
                    else:
                        try:
                            answer = remote(dict(facts))
                        except Exception:
                            answer = None
                        # An answer that names no outcome cannot vouch for the
                        # remote holder: never read as a confirmation.
                        row["worker"] = (dict(answer) if isinstance(answer, Mapping)
                                         and isinstance(answer.get("outcome"), str)
                                         else {"outcome": "unreachable"})
                    grants.append(row)
                self._outcome = {"revoked": True, **facts, "grants": grants}
            outcome = self._outcome
            return {**outcome, "grants": [{**row, "worker": dict(row["worker"])} for row in outcome["grants"]]}


_REVOCATION: contextvars.ContextVar[Optional[Revocation]] = contextvars.ContextVar(
    "vtcu_request_revocation", default=None
)


@contextlib.contextmanager
def revocation_scope(revocation: Revocation) -> Iterator[Revocation]:
    """Install ``revocation`` as the ambient revocation of one request's
    dispatch (the daemon, around its synchronous ``process``)."""
    token = _REVOCATION.set(revocation)
    try:
        yield revocation
    finally:
        _REVOCATION.reset(token)


def current_revocation() -> Optional[Revocation]:
    return _REVOCATION.get()


@contextlib.contextmanager
def executing(context: ExecutionContext) -> Iterator[ExecutionContext]:
    """Install one operation's authority for the code inside. On exit the
    execution is closed: open permits become ``may_have_applied``.

    Under a request's ambient :class:`Revocation` the execution is bound to
    it for exactly this lifetime, so a cancellation accepted while the
    operation runs revokes it here and - through ``context.remote_revoker`` -
    wherever else it can execute; one accepted before it opened revokes it
    as it opens."""
    context.execution = context.ledger.open(context.grant, origin=context.origin)
    revocation = _REVOCATION.get()
    binding = (revocation.bind(context.ledger, context.grant.grant_id, context.remote_revoker)
               if revocation is not None else None)
    token = _CONTEXT.set(context)
    try:
        yield context
    finally:
        _CONTEXT.reset(token)
        if revocation is not None:
            revocation.unbind(binding)
        context.execution.close()


@contextlib.contextmanager
def unauthorized() -> Iterator[None]:
    """Explicitly install *no* authority (read-only work inside a granted
    operation must not inherit the grant)."""
    token = _CONTEXT.set(None)
    try:
        yield
    finally:
        _CONTEXT.reset(token)


#: The recipient fields a worker dispatch names (and the session records in
#: ``target_identity.intended`` at admission). ``atspi_address`` - the
#: bound frame's D-Bus bus name and object path - is the frame's IDENTITY;
#: ``atspi_root``/``atspi_path`` are only its POSITION, which a same-titled
#: sibling inherits when the frame closes.
RECIPIENT_FIELDS: Tuple[str, ...] = (
    "window_id", "pid", "atspi_root", "atspi_path", "atspi_title", "atspi_address",
)
#: Two complete recipient schemes. X11: the window's XID plus its process.
#: Native (no XID): the process, the frame position the worker walks AND
#: the frame identity that position must still carry. A position with no
#: identity cannot establish recipient continuity, so it is incomplete.
RECIPIENT_SCHEME_X11 = "x11_window"
RECIPIENT_SCHEME_NATIVE = "atspi_frame"


_MALFORMED = object()


def _recipient_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _canonical_recipient_field(key: str, value: Any) -> Any:
    """One comparable form per recipient field, or the sentinel
    ``(_MALFORMED, repr)`` - which equals nothing a real field produces."""
    if key in ("window_id", "atspi_title"):
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else (_MALFORMED, repr(value))
    if key in ("pid", "atspi_root"):
        number = _recipient_int(value)
        return number if number is not None and number >= 0 else (_MALFORMED, repr(value))
    if key == "atspi_path":
        if isinstance(value, (list, tuple)):
            items = [_recipient_int(v) for v in value]
            if all(i is not None and i >= 0 for i in items):
                return tuple(items)
        return (_MALFORMED, repr(value))
    if key == "atspi_address":
        if isinstance(value, Mapping):
            bus, path = value.get("bus_name"), value.get("object_path")
            if isinstance(bus, str) and bus and isinstance(path, str) and path:
                return (bus, path)
        return (_MALFORMED, repr(value))
    return (_MALFORMED, repr(value))


def _recipient_present(value: Any) -> bool:
    # An empty AT-SPI path is a real position (the root itself), not absence.
    return value is not None and value != "" and value != {}


def recipient_identity(intended: Any) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """``(identity, None)`` - the canonical, COMPLETE recipient the grant
    binds (``scheme`` plus every field of it) - or ``(None, violation)``.
    Missing, empty, malformed or incomplete identities are violations: a
    recipient-bound mutation never runs against "whatever is attached"."""
    if not isinstance(intended, Mapping) or not intended:
        return None, {"detail": "recipient_unbound", "intended": _thaw(intended) if intended is not None else None}
    unknown = sorted(str(k) for k in intended if k not in RECIPIENT_FIELDS)
    if unknown:
        return None, {"detail": "recipient_malformed", "unknown_fields": unknown}
    fields: Dict[str, Any] = {}
    for key in RECIPIENT_FIELDS:
        value = intended.get(key)
        if not _recipient_present(value):
            continue
        canonical = _canonical_recipient_field(key, value)
        if isinstance(canonical, tuple) and canonical and canonical[0] is _MALFORMED:
            return None, {"detail": "recipient_malformed", "field": key, "intended": _thaw(value)}
        fields[key] = canonical
    if "pid" not in fields:
        return None, {"detail": "recipient_incomplete", "missing": ["pid"]}
    positional = "atspi_root" in fields or "atspi_path" in fields
    if positional:
        missing = [k for k in ("atspi_root", "atspi_path", "atspi_address") if k not in fields]
        if missing:
            return None, {"detail": "recipient_incomplete", "missing": missing,
                          "reason": "a frame position without the frame's identity cannot establish continuity"}
        return {"scheme": RECIPIENT_SCHEME_NATIVE, **fields}, None
    if "atspi_address" in fields:
        return None, {"detail": "recipient_incomplete", "missing": ["atspi_root", "atspi_path"],
                      "reason": "a frame identity with no position names nothing the worker can walk"}
    if "window_id" in fields:
        return {"scheme": RECIPIENT_SCHEME_X11, **fields}, None
    return None, {"detail": "recipient_incomplete", "missing": ["window_id"],
                  "reason": "a process alone does not name one window"}


def recipient_digest(identity: Mapping[str, Any]) -> str:
    """Stable digest of a canonical recipient identity (observation keys)."""
    return hashlib.sha256(repr(sorted((str(k), v) for k, v in identity.items())).encode("utf-8")).hexdigest()


def recipient_violation(grant: OperationGrant, params: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """``None`` when ``params`` names EXACTLY the complete recipient the
    grant bound; otherwise the violation. Every bound field must be
    presented and canonically equal (omission never widens), and every
    recipient field the grant did not bind must be absent (a caller-added
    discriminator - a path on an X11 grant, an address nobody bound - would
    change how the worker resolves the recipient). Recipient binding is
    never optional for a mutating dispatch: an unbound, malformed or
    incomplete identity refuses."""
    identity, violation = recipient_identity(grant.target_identity.get("intended"))
    if violation is not None:
        return violation
    assert identity is not None
    for key in RECIPIENT_FIELDS:
        presented = params.get(key)
        if key not in identity:
            if _recipient_present(presented):
                return {"detail": "recipient_field_added", "argument": key, "presented": _thaw(presented),
                        "intended": None}
            continue
        if not _recipient_present(presented):
            return {"detail": "recipient_field_omitted", "argument": key, "presented": None,
                    "intended": _thaw(identity[key]), "omitted": True}
        if _canonical_recipient_field(key, presented) != identity[key]:
            return {"detail": "recipient_field_mismatch", "argument": key, "presented": _thaw(presented),
                    "intended": _thaw(identity[key])}
    return None


def _refuse(code: str, message: str, grant: Optional[OperationGrant] = None, **facts: Any) -> AuthorityRefusedError:
    receipt: Dict[str, Any] = dict(facts)
    if grant is not None:
        receipt["grant"] = grant.summary()
    return AuthorityRefusedError(code, message, receipt=receipt)


def validate_grant(
    grant: OperationGrant,
    *,
    instance_id: Optional[str],
    instance_role: str,
    provider_generation: Optional[int],
    binding_generation: Optional[int],
    environment: Optional[Mapping[str, Any]],
    now: Optional[float] = None,
    provider_instance: Optional[str] = None,
    provider_bound: bool = False,
) -> None:
    """Coherence, structural and lifetime validation shared by every
    enforcement point. Raises :class:`AuthorityRefusedError` with the
    matching denial code. ``provider_bound`` says the caller knows the
    live provider instance (``provider_instance``), so a grant bound to a
    worker that is gone or replaced is stale even when the live generation
    counter is unavailable."""
    try:
        check_coherence(grant)
    except GrantValidation as exc:
        raise _refuse(exc.code, f"grant {grant.grant_id} is incoherent: {exc.detail}", grant) from exc
    moment = time.time() if now is None else float(now)
    if moment > grant.expires_at:
        raise _refuse(AUTHORITY_EXPIRED, f"grant {grant.grant_id} expired {moment - grant.expires_at:.1f}s ago; "
                      "queue delay never extends a deadline", grant)
    if instance_role == "worker":
        if grant.worker_instance_id is None or grant.worker_instance_id != instance_id:
            raise _refuse(AUTHORITY_WRONG_WORKER,
                          f"grant {grant.grant_id} binds worker {grant.worker_instance_id!r}, this worker is "
                          f"{instance_id!r}; a restarted worker executes no earlier grant", grant)
    elif grant.issuer_instance_id != instance_id:
        raise _refuse(AUTHORITY_WRONG_WORKER,
                      f"grant {grant.grant_id} was issued by {grant.issuer_instance_id!r}, not this session "
                      f"{instance_id!r}", grant)
    if grant.provider_instance_generation is not None and provider_generation is not None \
            and grant.provider_instance_generation != provider_generation:
        raise _refuse(AUTHORITY_STALE,
                      f"grant {grant.grant_id} bound provider generation {grant.provider_instance_generation}, "
                      f"the provider is now generation {provider_generation}; the whole operation's "
                      "authority ended with that provider instance, its remaining effects included", grant)
    if provider_bound and grant.worker_instance_id is not None and grant.worker_instance_id != provider_instance:
        raise _refuse(AUTHORITY_STALE,
                      f"grant {grant.grant_id} bound provider instance {grant.worker_instance_id!r}; the live "
                      f"provider is {provider_instance!r} (restarted, replaced or gone), so no remaining "
                      "effect of this operation runs - parent-side ones included", grant)
    if grant.binding_generation is not None and binding_generation is not None \
            and grant.binding_generation != binding_generation:
        raise _refuse(AUTHORITY_DISPLACED,
                      f"grant {grant.grant_id} bound attachment generation {grant.binding_generation}, "
                      f"the attachment is now generation {binding_generation}", grant)
    if environment is not None:
        live = dict(environment)
        bound = dict(grant.environment_identity)
        for key in ("platform", "display_server", "display"):
            if bound.get(key) != live.get(key):
                raise _refuse(ENVIRONMENT_UNQUALIFIED,
                              f"grant {grant.grant_id} bound environment {bound}, the sink sees {live}", grant)


def _cleanup_check(context: ExecutionContext, execution: GrantExecution, kind: str,
                   cleanup_of: Optional[str], current_state: Any, detail: str,
                   restore_payload: Any) -> str:
    """Ownership proof for a cleanup effect: the execution must own the
    named concrete resource, must not have released it, and - when the
    sink can read the resource's present state - that state must still be
    the one this execution left. A cleanup that writes content back
    (``restore_payload``, anything but :data:`_NO_PAYLOAD`) is admitted only
    for exactly the preimage its acquisition bound: cleanup authority
    releases what this execution took, it never writes something else in
    its place. Returns the resource key."""
    grant = context.grant
    family = CLEANUP_RESOURCES.get(kind)
    if family is None:
        raise _refuse(CLEANUP_UNAUTHORIZED, f"{kind} is not a cleanup kind this contract knows", grant, effect=kind)
    if not cleanup_of:
        raise _refuse(CLEANUP_UNAUTHORIZED,
                      f"{kind} cleanup names no concrete resource; a release must say which "
                      f"{family} it releases, and only one this execution acquired",
                      grant, effect=kind, owned=sorted(execution.owned_resources(family)))
    key = cleanup_of if ":" in cleanup_of else resource_key(family, cleanup_of)
    row = execution.owned.get(key)
    if row is None or row.get("family") != family:
        raise _refuse(CLEANUP_UNAUTHORIZED,
                      f"{kind} cleanup of {key} is withheld: this execution never acquired it, so VT-CU "
                      "does not own the state it would release; the state is reported instead",
                      grant, effect=kind, resource=key, owned=sorted(execution.owned_resources(family)))
    if row.get("released"):
        raise _refuse(CLEANUP_UNAUTHORIZED,
                      f"{kind} cleanup of {key} was already consumed by this execution", grant,
                      effect=kind, resource=key)
    if family in _STATE_READ_REQUIRED and current_state is _UNREAD:
        raise _refuse(CLEANUP_OWNERSHIP_UNPROVEN,
                      f"{kind} cleanup of {key} is withheld: the sink presented no reading of the "
                      f"{family}'s present state, and ownership of a resource other actors can "
                      "rewrite is proven by its state, never assumed",
                      grant, effect=kind, resource=key, hazard="ownership_unproven")
    if is_ownership_unknown(current_state):
        raise _refuse(CLEANUP_OWNERSHIP_UNPROVEN,
                      f"{kind} cleanup of {key} is withheld: the {family}'s present state could not "
                      f"be read ({current_state.get('reason') or 'unreadable'}); inability to prove "
                      "ownership is not proof of ownership, so nothing is written",
                      grant, effect=kind, resource=key, hazard="ownership_unproven",
                      acquired_state=_state_digest(row.get("state")), current_state=dict(current_state))
    if current_state is not _UNREAD and not _state_still_ours(row.get("state"), current_state):
        raise _refuse(CLEANUP_OWNERSHIP_LOST,
                      f"{kind} cleanup of {key} is withheld: another actor changed the resource after "
                      f"this execution acquired it ({detail or 'cleanup'}); restoring would overwrite "
                      "their state, so the hazard is reported instead",
                      grant, effect=kind, resource=key, hazard="resource_changed_by_another_actor",
                      acquired_state=_state_digest(row.get("state")), current_state=_state_digest(current_state))
    if restore_payload is not _NO_PAYLOAD:
        bound = row.get("preimage")
        if bound is None:
            raise _refuse(CLEANUP_UNAUTHORIZED,
                          f"{kind} cleanup of {key} is withheld: its acquisition bound no preimage, so "
                          "this execution has no content it may write back; releasing a resource is "
                          "not authority to write it",
                          grant, effect=kind, resource=key, detail="restore_payload_unbound",
                          presented=_state_digest(restore_payload))
        if _payload_binding(restore_payload) != bound:
            raise _refuse(CLEANUP_UNAUTHORIZED,
                          f"{kind} cleanup of {key} is withheld: it presents a payload other than the "
                          "preimage its acquisition displaced; a restore writes back exactly that "
                          "preimage or nothing",
                          grant, effect=kind, resource=key, detail="restore_payload_mismatch",
                          acquired_preimage={"type": bound["type"], "length": bound["length"]},
                          presented=_state_digest(restore_payload))
    return key


_UNREAD = object()
#: ``restore_payload`` not presented: the cleanup writes no content back.
_NO_PAYLOAD = object()

#: Resource families whose state other actors rewrite at will: a cleanup
#: there is admitted only against a reading of the present state.
_STATE_READ_REQUIRED = frozenset({"clipboard"})


def ownership_unknown(reason: str) -> Dict[str, Any]:
    """The state a sink presents when it could NOT read the resource: the
    guard withholds the cleanup (``cleanup_ownership_unproven``)."""
    return {"ownership": "unknown", "reason": str(reason)}


def resource_unowned() -> Dict[str, Any]:
    """The state a sink presents when it positively established that the
    resource has no owner at all (an X selection with no owner window):
    nothing of anyone's would be overwritten, so the cleanup may run."""
    return {"ownership": "none"}


def is_ownership_unknown(state: Any) -> bool:
    return isinstance(state, Mapping) and state.get("ownership") == "unknown"


def _state_still_ours(acquired: Any, current: Any) -> bool:
    """A resource is still ours when it holds exactly what we left in it,
    or when the sink positively established that nobody owns it (an
    ``xclip -loops 1`` owner exits after serving one paste and the
    selection is then unowned). ``None``/empty readings are NOT proof: a
    sink that could not read says so with :func:`ownership_unknown`."""
    if isinstance(current, Mapping) and current.get("ownership") == "none":
        return True
    if current is None:
        return False
    return _thaw(acquired) == _thaw(current)


def _state_digest(state: Any) -> Dict[str, Any]:
    if isinstance(state, str):
        return {"type": "text", "length": len(state)}
    if isinstance(state, Mapping):
        # Non-text / foreign content: name what it is, never its bytes.
        return {"type": "non_text", **{k: _thaw(v) for k, v in state.items() if k in ("format", "formats", "ownership")}}
    return {"type": type(state).__name__}


def _payload_binding(value: Any) -> Optional[Dict[str, Any]]:
    """What a restore payload is compared against: the length and SHA-256
    of a text value, never its bytes (a preimage is another actor's content;
    it is held no longer than the operation and never enters a receipt).
    ``None`` for anything but text: no non-text preimage is restorable."""
    if not isinstance(value, str):
        return None
    return {"type": "text", "length": len(value),
            "sha256": hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()}


#: The two selection-set writes a selection scope admits.
SELECTION_WRITE_SELECT = "select"
SELECTION_WRITE_DESELECT = "deselect"


def open_selection_scope(*, container: Optional[str], target: Optional[str],
                         members: Sequence[Optional[str]], basis: str) -> str:
    """Open the authority under which ONE container's
    selection is replaced by ONE target, and return its id.

    ``container`` and ``target`` are :func:`object_identity` strings the sink
    read from the selection container it derived from the ADMITTED target
    (``basis`` names that relation) and from the target itself. ``members``
    is the snapshot: the identity of every object selected in that container,
    read BEFORE the scope's first selection-set write (``None`` for a
    selected object whose identity was unreadable - it can never be
    deselected). The snapshot is frozen here: nothing a later readback
    reports selected joins it.

    Refused (before any write) with no grant in force, and when a scope for
    the same container at the same plan step already recorded a write that
    applied or may have applied - re-snapshotting after our own mutation
    would widen the set of objects this operation may deselect."""
    context = _CONTEXT.get()
    if context is None or context.execution is None or context.execution.closed:
        raise AuthorityRefusedError(
            AUTHORITY_MISSING, "no operation grant is in force, so no selection scope was opened",
            receipt={"effect": ATSPI_SELECTION, "detail": "selection scope"},
        )
    execution = context.execution
    with _RESTRICTION_LOCK:
        if container is not None:
            for sid, scope in execution.selection_scopes.items():
                if scope["container"] != container or scope["plan_index"] != context.plan_index:
                    continue
                written = [row for row in execution.effects
                           if row.sequence in scope["writes"] and row.outcome in (APPLIED, MAY_HAVE_APPLIED)]
                if written:
                    raise _refuse(AUTHORITY_SEQUENCE_VIOLATION,
                                  f"selection scope {sid} of container {container!r} already wrote the "
                                  "selection at this step; its pre-write snapshot is not re-taken after "
                                  "a mutation", context.grant, effect=ATSPI_SELECTION)
        sid = f"selection-scope-{len(execution.selection_scopes) + 1}"
        execution.selection_scopes[sid] = {
            "scope": sid,
            "plan_index": context.plan_index,
            "container": container if isinstance(container, str) and container else None,
            "target": target if isinstance(target, str) and target else None,
            "basis": str(basis),
            "members": tuple(m for m in members if isinstance(m, str) and m),
            "unprovable_members": sum(1 for m in members if not (isinstance(m, str) and m)),
            "deselected": [],
            "select_written": False,
            "writes": [],
        }
        return sid


def _selection_write_refusal(context: "ExecutionContext", scope: Optional[Mapping[str, Any]],
                             selection: Mapping[str, Any]) -> Optional[str]:
    """Why a scoped selection-set write is NOT admitted (``None`` when it is)."""
    if scope is None:
        return "it names no selection scope this execution opened"
    if scope["plan_index"] != context.plan_index:
        return f"its scope belongs to plan step {scope['plan_index']}, not {context.plan_index}"
    write, obj = selection.get("write"), selection.get("object")
    if write == SELECTION_WRITE_SELECT:
        if scope["select_written"]:
            return "the scope's one target write was already made"
        if scope["target"] is not None and obj != scope["target"]:
            return f"it selects {obj!r}, not the scope's target {scope['target']!r}"
        return None
    if write == SELECTION_WRITE_DESELECT:
        if scope["container"] is None or scope["target"] is None:
            return "the scope has no provable container or target binding"
        if not isinstance(obj, str) or not obj:
            return "the object to deselect has no provable identity"
        if obj == scope["target"]:
            return "the object to deselect is the scope's own target"
        if obj not in scope["members"]:
            return f"{obj!r} was not selected in the bound container before the scope's first write"
        if obj in scope["deselected"]:
            return f"{obj!r} was already deselected under this scope"
        if scope["select_written"]:
            return "the scope's target write was already made; deselections precede it"
        return None
    return f"{write!r} is not a selection write"


def require_effect(
    kind: str,
    *,
    role: Optional[str] = None,
    detail: str = "",
    operation: Optional[str] = None,
    record: bool = True,
    material: Optional[Mapping[str, Any]] = None,
    cleanup_of: Optional[str] = None,
    current_state: Any = _UNREAD,
    channel: Optional[str] = None,
    selection: Optional[Mapping[str, Any]] = None,
    restore_payload: Any = _NO_PAYLOAD,
) -> Optional[EffectPermit]:
    """Layer 2: the effect-sink guard. Called by a sink right before it
    produces ``kind``. Returns a permit or raises before any effect.

    ``selection`` (``ATSPI_SELECTION`` only) names the selection
    scope a selection-set write belongs to (:func:`open_selection_scope`),
    the write (``select``/``deselect``) and the object identity the sink
    re-proved for it. A deselection is admitted only under a scope, only for
    a snapshot member, once, and before the scope's target write; the scope
    facts are recorded in the effect row's material.

    ``role`` narrows the descriptor the sink claims (a button release as
    ``cleanup`` must be owned); ``None`` accepts whichever role lists the
    kind, cleanup excluded unless the ownership rule below holds.

    ``material`` is what the sink is about to act on (``coords``, ``text``,
    ``key``, ``button``, a target selector...); every name the admitted
    request fixes must carry an admitted value (:func:`material_matches`)
    or the sink refuses ``authority_argument_mismatch`` before the effect.

    ``cleanup_of`` names the concrete resource a cleanup releases; it must
    be one this execution acquired and still owns. ``current_state`` is the
    resource's present state when the sink can read it - a value another
    actor wrote since withholds the cleanup. ``restore_payload`` (cleanup
    effects only) is the content a cleanup is about to write back (the
    clipboard text a restore writes): it is admitted only when it is exactly
    the preimage the acquisition bound (:meth:`EffectPermit.acquired`
    ``preimage``), and otherwise refuses ``cleanup_unauthorized`` before the
    effect.

    ``channel`` names the route a sink is (``CHANNEL_DIRECT_EDITABLE_TEXT``);
    it matters only under an operation restriction, which admits
    nothing but the channel it names, on the object it names - and the
    release of a resource this execution already owns (a held button or key,
    a clipboard it wrote), so a latch never strands a resource.

    A grant its request's cancellation revoked (:meth:`GrantLedger.revoke`)
    admits nothing at all - cleanup included, because cleanup is
    an effect and the grant has expired - and refuses ``authority_revoked``.
    The decision is re-taken inside the critical section that records the
    admission, so it is ordered against the revocation: an effect admitted
    before it keeps its permit and settles its own outcome; one after it is
    refused with no record and no permit.
    """
    if not isinstance(kind, str) or kind not in EFFECT_KINDS:
        raise AuthorityRefusedError(AUTHORITY_EFFECT_UNLISTED, f"{kind!r} is not an effect kind this contract knows")
    context = _CONTEXT.get()
    if context is None:
        raise AuthorityRefusedError(
            AUTHORITY_MISSING,
            f"no operation grant is in force, so the {kind} effect ({detail or 'unnamed'}) was not "
            "produced. Effects execute only inside an admitted operation; an attached session "
            "confers no authority",
            receipt={"effect": kind, "detail": detail},
        )
    grant = context.grant
    validate_grant(
        grant,
        instance_id=context.ledger.instance_id,
        instance_role=context.origin,
        provider_generation=context.provider_generation(),
        binding_generation=context.binding_generation(),
        environment=context.environment(),
        provider_instance=context.provider_instance(),
        provider_bound=context.origin != "worker" and grant.worker_instance_id is not None,
    )
    if operation is not None and grant.operation != operation:
        raise _refuse(AUTHORITY_OPERATION_MISMATCH,
                      f"grant {grant.grant_id} covers {grant.operation!r}, the sink is executing {operation!r}", grant)
    if grant.mode == OperationMode.EXACT:
        # Coherence above already refused an exact grant for an unqualified
        # route (none is qualified). A sink still never trusts that: global
        # input is refused under exact whatever the grant lists.
        if kind in GLOBAL_INPUT_KINDS:
            raise _refuse(ROUTE_UNQUALIFIED,
                          f"{kind} is global input; no exact route may produce it", grant, effect=kind)
    execution = context.execution
    if execution is None or execution.closed:
        raise _refuse(AUTHORITY_CONSUMED, f"grant {grant.grant_id} has no open execution", grant)
    if execution.revoked is not None:
        raise revocation_refusal(grant, execution.revoked, f"the {kind} effect ({detail or 'the sink'})", effect=kind)
    descriptor = grant.permits(kind, role)
    if descriptor is None and role is None:
        # Sinks that do not declare a role may use preparation or primary
        # listings; a kind listed only as cleanup needs the ownership proof.
        descriptor = grant.permits(kind, PREPARATION) or grant.permits(kind, PRIMARY)
    if descriptor is None:
        raise _refuse(AUTHORITY_EFFECT_UNLISTED,
                      f"grant {grant.grant_id} for {grant.operation!r} lists no {kind} effect"
                      + (f" in role {role}" if role else "") + f"; {detail or 'the sink'} was not run",
                      grant, effect=kind, allowed=sorted(grant.allowed_kinds))
    resource: Optional[str] = None
    if descriptor.role == CLEANUP:
        resource = _cleanup_check(context, execution, kind, cleanup_of, current_state, detail,
                                  restore_payload)
    if descriptor.role != CLEANUP:
        # The restriction decision and the continuation's one-shot
        # consumption are ONE critical section. A capability admitted here is
        # consumed before the lock is released - before the effect is even
        # recorded - so a second request (a fresh dispatch id, a later plan
        # step, a caller that caught this write's error, a request that was
        # queued behind it) finds the operation mutation-terminal. A dry
        # check (``record=False``) consumes nothing.
        with _RESTRICTION_LOCK:
            if execution.revoked is not None:
                raise revocation_refusal(grant, execution.revoked, f"the {kind} effect ({detail or 'the sink'})",
                                         effect=kind)
            if execution.restriction is not None:
                why = _continuation_refusal(context, execution, kind, channel, material)
                if why is not None:
                    raise restriction_refusal(execution.restriction, f"{kind} ({detail or 'the sink'}; {why})")
                if record:
                    allow = execution.restriction["allow"]
                    execution.restriction = {
                        "cause": f"{execution.restriction.get('cause')}; continuation "
                                 f"{allow['capability_id']} consumed by {detail or kind}",
                        "allow": None,
                    }
    if material:
        mismatch = material_matches(bound_material_now(context), material,
                                    derived_map(context, material, at_sink=True))
        if mismatch is not None:
            raise _refuse(AUTHORITY_ARGUMENT_MISMATCH,
                          f"{kind} ({detail or 'the sink'}) presents {mismatch['argument']}="
                          f"{mismatch['presented']!r}, which the admitted operation does not carry "
                          "for this target; the effect was not produced", grant, effect=kind,
                          mismatch=mismatch, plan_index=context.plan_index)
    if len(execution.effects) >= grant.max_effects:
        raise _refuse(AUTHORITY_EFFECT_BUDGET_EXHAUSTED,
                      f"grant {grant.grant_id} permits at most {grant.max_effects} effects", grant)
    if grant.sequence_policy == SEQUENCE_ORDERED:
        position = len(execution.effects)
        expected = grant.allowed_effects[position] if position < len(grant.allowed_effects) else None
        if expected is None or expected.kind != kind:
            raise _refuse(AUTHORITY_SEQUENCE_VIOLATION,
                          f"position {position} of grant {grant.grant_id} expects "
                          f"{expected.kind if expected else 'nothing further'}, not {kind}", grant)
    scope_facts: Optional[Dict[str, Any]] = None
    with _RESTRICTION_LOCK:
        # The linearization point against a cancellation's revocation
        # (:meth:`GrantLedger.revoke` takes this same lock): the decision to
        # admit and the record of the admission are one critical section, so
        # an effect is either admitted, recorded and handed its permit before
        # the revocation, or refused after it with nothing recorded.
        if execution.revoked is not None:
            raise revocation_refusal(grant, execution.revoked, f"the {kind} effect ({detail or 'the sink'})",
                                     effect=kind)
        if selection is not None:
            if kind != ATSPI_SELECTION or not isinstance(selection, Mapping):
                raise _refuse(AUTHORITY_MALFORMED, f"a selection scope applies to {ATSPI_SELECTION} only, "
                              f"not {kind}", grant, effect=kind)
            scope = execution.selection_scopes.get(str(selection.get("scope")))
            why = _selection_write_refusal(context, scope, selection)
            if why is not None:
                raise _refuse(AUTHORITY_TARGET_MISMATCH,
                              f"{kind} ({detail or 'the sink'}) was not produced: {why}", grant,
                              effect=kind, selection=_thaw(dict(selection)))
            assert scope is not None
            scope_facts = {
                "selection_scope": scope["scope"],
                "selection_write": selection.get("write"),
                "selection_object": selection.get("object"),
                "selection_container": scope["container"],
                "selection_target": scope["target"],
                "prestate_member": selection.get("object") in scope["members"],
            }
        if not record:
            return None
        recorded = {k: _thaw(v) for k, v in material.items()} if material else {}
        if scope_facts:
            recorded.update(scope_facts)
        entry = EffectRecord(
            sequence=len(execution.effects) + 1,
            kind=kind,
            role=descriptor.role,
            acknowledgement=descriptor.acknowledgement,
            origin=context.origin,
            detail=detail,
            material=recorded or None,
            resource=resource,
        )
        execution.effects.append(entry)
        if scope_facts:
            scope["writes"].append(entry.sequence)
            if selection.get("write") == SELECTION_WRITE_DESELECT:
                scope["deselected"].append(selection.get("object"))
            else:
                scope["select_written"] = True
        permit = EffectPermit(execution, entry)
        execution.permits.append(permit)
        return permit


def check_effect(kind: str, *, role: Optional[str] = None, detail: str = "",
                 material: Optional[Mapping[str, Any]] = None) -> None:
    """Validate that ``kind`` (with ``material``) would be admitted now,
    recording nothing. For a sink that must refuse before a sequence of
    attempts it will record one by one."""
    require_effect(kind, role=role, detail=detail, record=False, material=material)


@contextlib.contextmanager
def effect(kind: str, *, role: Optional[str] = None, detail: str = "",
           material: Optional[Mapping[str, Any]] = None, cleanup_of: Optional[str] = None,
           current_state: Any = _UNREAD) -> Iterator[EffectPermit]:
    """``with effect(...) as permit:`` - admitted before the body, then
    :meth:`EffectPermit.guarding` semantics: a dispatch-only effect is
    ``applied`` when the body returns, a provider-reply effect only when
    the body said so, ``may_have_applied`` when it raises (the primitive
    was past the guard, so it may have left)."""
    permit = require_effect(kind, role=role, detail=detail, material=material,
                            cleanup_of=cleanup_of, current_state=current_state)
    assert permit is not None
    with permit.guarding():
        yield permit


# -- receipts ----------------------------------------------------------------

def _primary_outcome(effects: Sequence[Mapping[str, Any]], denied: bool, remote_lost: bool) -> str:
    primaries = [e for e in effects if e.get("role") == PRIMARY]
    if denied and not effects:
        return PRIMARY_REFUSED
    if not primaries:
        if any(e.get("outcome") == MAY_HAVE_APPLIED for e in effects) or remote_lost:
            return PRIMARY_UNKNOWN_COMPLETION
        return PRIMARY_REFUSED if denied else NOT_APPLIED
    outcomes = {e.get("outcome") for e in primaries}
    if outcomes == {APPLIED}:
        return PRIMARY_PARTIAL if denied else APPLIED
    if MAY_HAVE_APPLIED in outcomes or remote_lost:
        return PRIMARY_UNKNOWN_COMPLETION
    if APPLIED in outcomes:
        return PRIMARY_PARTIAL
    return PRIMARY_REFUSED if denied else NOT_APPLIED


def merge_effect_lists(local: Sequence[Mapping[str, Any]], remote: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Join a worker's effect records onto the parent's, monotonically, and
    re-sequence in chronological order: rows carry the moment their guard
    admitted them (one host clock), so a worker leg that ran between two
    parent legs is listed between them. Rows without a moment keep arrival
    order after the timed ones. Records never disappear."""
    merged: List[Dict[str, Any]] = [dict(e) for e in local]
    for item in remote:
        row = dict(item)
        row["origin"] = row.get("origin") or "worker"
        merged.append(row)
    timed = all(isinstance(row.get("at"), (int, float)) for row in merged)
    if timed:
        merged.sort(key=lambda row: float(row["at"]))
    for index, row in enumerate(merged, start=1):
        row["sequence"] = index
    return merged


#: ``requested_mutation_applied`` argument meaning "the caller published no
#: completion verdict" - distinct from an explicit ``None`` (unknown).
UNSPECIFIED = object()


def monotonic_outcome(outcome: Any, effects: Sequence[Mapping[str, Any]] = ()) -> Any:
    """The public outcome is never weaker than the effect evidence.

    ``not_applied`` means nothing left. Once any effect of the operation is
    ``applied`` or ``may_have_applied`` - a preparatory expansion, an opened
    menu, a Selection write whose reply was lost - a later refusal cannot say
    so: the operation is ``unknown`` (partial or uncertain), whatever the
    helper that failed last believed. ``applied`` and ``unknown`` pass
    unchanged; a declined effect (the provider answered no) is not evidence
    of an effect."""
    if outcome != NOT_APPLIED:
        return outcome
    for row in effects or ():
        if isinstance(row, Mapping) and row.get("outcome") in (APPLIED, MAY_HAVE_APPLIED):
            return "unknown"
    return outcome


#: ``completion_source`` when an operation's ``not_applied`` verdict was
#: contradicted by its own applied/uncertain effects.
VERDICT_SUPERSEDED_BY_EFFECTS = "operation_verdict:superseded_by_effects"


def build_receipt(
    *,
    decision: AuthorizationDecision,
    execution: Optional[GrantExecution],
    remote_effects: Sequence[Mapping[str, Any]] = (),
    remote_lost: bool = False,
    remote_lost_cause: Optional[str] = None,
    requested_mutation_applied: Any = UNSPECIFIED,
    intended_target: Optional[Mapping[str, Any]] = None,
    environment: Optional[Mapping[str, Any]] = None,
    provider: Optional[Mapping[str, Any]] = None,
    interrupted: Optional[str] = None,
    remote_retirement: Optional[str] = None,
    helper_domain: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """The :class:`ExecutionReceipt`, as the public response carries it.

    ``requested_mutation_applied`` is the caller's verdict on the *whole*
    requested mutation: ``True``/``False`` when it verified one, ``None``
    when it explicitly does not know, :data:`UNSPECIFIED` when it published
    none. Effect evidence alone never promotes it to ``True``: an applied
    prefix is not completion of the operation.

    ``helper_domain`` is the closure certificate of the operation's helper
    domain (``vtcu.helper_domain/1``) when it has one to report: a statement
    about the covered helper processes' lifetime, never about effects.
    """
    grant = decision.grant
    effects = merge_effect_lists(
        [e.to_dict() for e in execution.effects] if execution is not None else [],
        remote_effects,
    )
    if remote_lost:
        effects.append({
            "sequence": len(effects) + 1,
            "kind": "worker.dispatch",
            "role": PRIMARY,
            "acknowledgement": ACK_PROVIDER_REPLY,
            "outcome": MAY_HAVE_APPLIED,
            "origin": "worker",
            "cause": remote_lost_cause or "lost_acknowledgement",
        })
    denied = decision.denial is not None
    primary = _primary_outcome(effects, denied, remote_lost)
    applied_prefix = [e for e in effects if e.get("outcome") in (APPLIED, MAY_HAVE_APPLIED)]
    uncertain = [e for e in effects if e.get("outcome") == MAY_HAVE_APPLIED]
    explicit_unknown = requested_mutation_applied is None
    if explicit_unknown and primary == APPLIED:
        # Every admitted primary effect acknowledged, yet the operation
        # itself reports it cannot tell whether the requested mutation
        # happened: the prefix is evidence about effects, not completion.
        primary = PRIMARY_UNKNOWN_COMPLETION
    uncertainty: Optional[Dict[str, Any]] = None
    if uncertain or remote_lost or interrupted or explicit_unknown:
        uncertainty = {
            "cause": (uncertain[0].get("cause") if uncertain else None) or remote_lost_cause
            or interrupted or ("operation_reported_unknown" if explicit_unknown else "unacknowledged_effect"),
            "effects": [e["sequence"] for e in uncertain],
        }
    mutated_kinds = {e.get("kind") for e in applied_prefix}
    retry_safe = not applied_prefix and not remote_lost and interrupted is None and not explicit_unknown
    if requested_mutation_applied is UNSPECIFIED:
        completion_source = "effects_only"
        if primary in (APPLIED, PRIMARY_UNKNOWN_COMPLETION, PRIMARY_PARTIAL) or interrupted:
            # Effects ran; whether they amount to the requested mutation
            # is the operation's verdict to give, and it gave none.
            requested_mutation_applied = None
        elif applied_prefix:
            # Only AUXILIARY rows applied (preparation, a focus
            # click). Ownership is not effect state - the transaction is not
            # a clean "not applied", exactly as for an explicit verdict below.
            requested_mutation_applied = None
            completion_source = VERDICT_SUPERSEDED_BY_EFFECTS
            if uncertainty is None:
                uncertainty = {"cause": "refused_after_effect", "effects": [e["sequence"] for e in applied_prefix]}
        else:
            requested_mutation_applied = False
    elif explicit_unknown:
        completion_source = "operation_verdict:unknown"
    else:
        completion_source = "operation_verdict"
        requested_mutation_applied = bool(requested_mutation_applied)
        if requested_mutation_applied and primary in (NOT_APPLIED, PRIMARY_REFUSED) and not applied_prefix:
            # A completion claim with no admitted effect behind it is not
            # evidence the contract accepts.
            requested_mutation_applied = None
            completion_source = "operation_verdict:unsupported_by_effects"
        if requested_mutation_applied is False and applied_prefix:
            # "not applied" beside effects that applied or may have
            # applied is a contradiction; the effects win and completion of
            # the requested mutation is unknown.
            requested_mutation_applied = None
            completion_source = VERDICT_SUPERSEDED_BY_EFFECTS
            if uncertainty is None:
                uncertainty = {"cause": "refused_after_effect", "effects": [e["sequence"] for e in applied_prefix]}
    qualification = None
    if grant is not None:
        entry = ROUTE_QUALIFICATIONS.get(grant.route_id)
        qualification = {
            "id": grant.qualification_id,
            "version": grant.qualification_version,
            "status": entry.exact_status if entry else UNQUALIFIED,
            "best_effort": bool(entry and entry.best_effort),
        }
    elif decision.denial is not None and decision.denial.qualification:
        qualification = dict(decision.denial.qualification)
    receipt: Dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": grant.request_id if grant else None,
        "grant_id": grant.grant_id if grant else None,
        "requested_mode": decision.requested_mode,
        "decision": decision.decision,
        "denial": decision.denial.to_dict() if decision.denial else None,
        "route_id": grant.route_id if grant else (decision.denial.route_id if decision.denial else None),
        "qualification": qualification,
        "target": {
            "intended": _thaw(grant.target_identity.get("intended") or {}) if grant else dict(intended_target or {}),
            "authoritative": None,
        },
        "environment": _thaw(grant.environment_identity) if grant else dict(environment or {}),
        "provider": dict(provider or {}),
        "effects": effects,
        "primary_outcome": primary,
        "applied_prefix": [e["sequence"] for e in applied_prefix],
        "uncertainty": uncertainty,
        "retry_safe": retry_safe,
        "requested_mutation_applied": requested_mutation_applied,
        "completion_source": completion_source,
        "exact_recipient_claimed": False,
        "mutated_effect_kinds": sorted(k for k in mutated_kinds if isinstance(k, str)),
        "owned_resources": {
            key: {"family": row.get("family"), "name": row.get("name"), "released": bool(row.get("released"))}
            for key, row in (execution.owned.items() if execution is not None else [])
        },
        "derived_material": [
            {"key": row.get("key"), "basis": row.get("basis"), "at": row.get("at")}
            for row in (execution.derived if execution is not None else [])
        ],
        "plan_cursor": execution.plan_cursor if execution is not None else None,
    }
    if interrupted:
        receipt["interrupted"] = interrupted
    if remote_retirement is not None:
        receipt["remote_retirement"] = remote_retirement
    if execution is not None and execution.revoked is not None:
        # The grant ended by cancellation: what was admitted before it is in
        # ``effects`` with its own outcome; this names the end of authority,
        # never a verdict on those effects.
        receipt["revoked"] = dict(execution.revoked)
    if helper_domain is not None:
        receipt["helper_domain"] = _thaw(dict(helper_domain))
    return receipt


def merge_receipts(existing: Optional[Mapping[str, Any]], update: Mapping[str, Any]) -> Dict[str, Any]:
    """Monotonic merge of two receipts for the same operation: per-effect
    outcomes only advance, an applied prefix never shrinks, uncertainty
    once recorded is never cleared, and a later denial describes the
    remaining work, not the history."""
    if not existing:
        return dict(update)
    merged = dict(existing)
    by_seq: Dict[int, Dict[str, Any]] = {int(e["sequence"]): dict(e) for e in existing.get("effects", [])}
    for row in update.get("effects", []):
        seq = int(row.get("sequence", 0))
        if seq in by_seq and by_seq[seq].get("kind") == row.get("kind"):
            by_seq[seq]["outcome"] = merge_outcome(by_seq[seq].get("outcome"), row.get("outcome"))
            if row.get("cause") and by_seq[seq]["outcome"] != APPLIED:
                by_seq[seq]["cause"] = row["cause"]
        else:
            seq = max(by_seq, default=0) + 1
            row = dict(row, sequence=seq)
            by_seq[seq] = row
    effects = [by_seq[k] for k in sorted(by_seq)]
    merged["effects"] = effects
    prefix = [e["sequence"] for e in effects if e.get("outcome") in (APPLIED, MAY_HAVE_APPLIED)]
    merged["applied_prefix"] = prefix
    merged["retry_safe"] = bool(existing.get("retry_safe", True)) and bool(update.get("retry_safe", True)) and not prefix
    for key in ("decision", "denial", "completion_source", "owned_resources", "derived_material", "plan_cursor",
                "interrupted", "remote_retirement", "revoked", "helper_domain"):
        if key in update:
            merged[key] = update[key]
    old_primary, new_primary = existing.get("primary_outcome"), update.get("primary_outcome")
    if new_primary is not None:
        if old_primary == PRIMARY_UNKNOWN_COMPLETION:
            merged["primary_outcome"] = old_primary
        elif old_primary in (APPLIED, PRIMARY_PARTIAL) and new_primary in (NOT_APPLIED, PRIMARY_REFUSED):
            # Effects already applied cannot be un-applied by a later
            # refusal of the remainder: that is partial, not refused.
            merged["primary_outcome"] = PRIMARY_PARTIAL
        else:
            merged["primary_outcome"] = new_primary
    old_u, new_u = existing.get("uncertainty"), update.get("uncertainty")
    if old_u and new_u:
        merged["uncertainty"] = {
            "cause": old_u.get("cause") or new_u.get("cause"),
            "effects": sorted(set(old_u.get("effects") or []) | set(new_u.get("effects") or [])),
        }
    elif old_u or new_u:
        merged["uncertainty"] = dict(old_u or new_u)
    else:
        merged["uncertainty"] = None
    if existing.get("requested_mutation_applied") is None or update.get("requested_mutation_applied") is None:
        merged["requested_mutation_applied"] = None
    elif update.get("requested_mutation_applied") is True or existing.get("requested_mutation_applied") is True:
        merged["requested_mutation_applied"] = True
    else:
        merged["requested_mutation_applied"] = False
    return merged


__all__ = [
    "open_selection_scope", "SELECTION_WRITE_SELECT", "SELECTION_WRITE_DESELECT",
    "SELECTION_REPLACEMENT_KEY", "SELECTION_REPLACEMENT_SCHEMA", "SELECTION_REPLACEMENT_METHOD",
    "SELECTION_REPLACEMENT_EFFECTS", "SELECTION_REPLACEMENT_MAX_MEMBERS", "selection_replacement_clause",
    "selection_target_reference", "selection_identity_key", "selection_binding_problem",
    "selection_clause_locations", "selection_replacement_in_force", "selection_replacement_binding",
    "PROTOCOL_VERSION", "QUALIFICATION_REGISTRY_VERSION", "MODE_FIELD",
    "OperationMode", "RouteQualification", "ROUTE_QUALIFICATIONS", "BEST_EFFORT_ROUTE",
    "EffectDescriptor", "OperationGrant", "AuthorizationDecision", "Denial", "AdmissionContext",
    "admit", "parse_mode", "requires_mode", "exact_route_for", "enumerate_effects",
    "grant_from_wire", "GrantValidation", "validate_grant", "check_coherence",
    "GrantLedger", "GrantExecution", "ExecutionContext", "EffectPermit",
    "executing", "unauthorized", "current_context", "current_grant", "require_effect", "check_effect", "effect",
    "Revocation", "revocation_scope", "current_revocation", "revocation_refusal", "AUTHORITY_REVOKED",
    "REVOCATION_CANCELLED", "REVOCATION_CHANNEL_PROTOCOL", "REVOCATION_CHANNEL_ENV",
    "plan_step", "derive_material", "accept_derivations", "owned_resources", "resource_key",
    "material_matches", "admitted_values", "canonical_material", "MATERIAL_KEYS", "CLEANUP_RESOURCES",
    "recipient_violation", "recipient_identity", "REFERENCE_BINDING_KEY", "strip_reference_bindings", "recipient_digest", "RECIPIENT_FIELDS",
    "element_key", "bound_node_identity", "ingress_field_sources", "INGRESS_FIELDS", "AUTHORITY_SOURCES",
    "build_receipt", "merge_receipts", "merge_outcome", "environment_identity", "UNSPECIFIED",
    "NOT_APPLIED", "MAY_HAVE_APPLIED", "APPLIED", "PREPARATION", "PRIMARY", "CLEANUP",
    "EFFECT_KINDS", "GLOBAL_INPUT_KINDS", "EFFECTFUL_OPERATIONS",
]
