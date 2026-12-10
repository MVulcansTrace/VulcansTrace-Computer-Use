"""
Shared helpers for the Windows backend split modules.

Parallel to ``src/backends/linux/_helpers.py``. Hosts the
helpers that every split module needs but that don't belong on
a particular mixin:

  - ``_import_uia`` — lazy ``uiautomation`` import. The
    ``uiautomation`` package only installs on Windows; the
    helper raises a clear ``RuntimeError`` on any other
    platform instead of crashing with ``ImportError``.
  - ``_native_owner_window`` — Win32 owner HWND for a window
    handle (``GetWindow(hwnd, GW_OWNER)``).
  - ``_native_foreground_window`` — Win32 active foreground
    HWND (``GetForegroundWindow()``).
  - ``_native_activate_window`` — best-effort native top-level activation
    used after UIA attachment.
  - ``_native_process_name`` — image basename for a PID (never the path).
  - ``_native_window_class`` / ``_exact_window_class`` / ``_window_kind`` — Win32
    class name and the inventory kind derived from it (``application``,
    ``desktop_shell``, ``wslg_mirror``).
  - ``_refuse_wslg_mirror`` — the admission every window selection passes
    before it adopts a window: a WSLg RAIL mirror is refused there.

Re-exported from ``src/backends/win/__init__.py`` so existing
callers that do ``from src.backends.win import _import_uia``
(or that monkey-patch via ``monkeypatch.setattr(win_pkg,
"_import_uia", ...)``) keep working after the split.
"""
from __future__ import annotations

import contextlib
import ctypes
import os
from dataclasses import dataclass
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple

from ...platform import authority
from ...platform.contracts import AuthorityRefusedError
from .. import MirrorWindowRefused


def _import_uia():
    """Lazy import of ``uiautomation``. Raises on non-Windows hosts.

    Returns the ``uiautomation`` module on success. Raises
    ``RuntimeError`` with a clear install hint if the package
    is missing or if the host is not Windows.
    """
    try:
        import uiautomation as uia  # type: ignore
        return uia
    except ImportError as exc:
        raise RuntimeError(
            "uiautomation is required on Windows: pip install uiautomation"
        ) from exc


def _native_owner_window(window_id: Any) -> Optional[int]:
    """Return the Win32 owner HWND for ``window_id``, if one exists.

    Uses ``ctypes`` + ``user32.GetWindow(hwnd, GW_OWNER)``.
    Returns ``None`` on non-Windows hosts, on bad handles, or
    when the window has no owner (top-level windows return 0
    here; we treat 0 the same as ``None``).
    """
    if window_id in (None, "", 0):
        return None
    try:
        if os.name != "nt":
            return None
        get_window = ctypes.windll.user32.GetWindow
        get_window.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        get_window.restype = ctypes.c_void_p
        owner = get_window(ctypes.c_void_p(int(window_id)), 4)  # GW_OWNER
        return int(owner) if owner else None
    except Exception:
        return None


def _native_foreground_window() -> Optional[int]:
    """Return the active Win32 foreground HWND, if available.

    Uses ``ctypes`` + ``user32.GetForegroundWindow()``. Returns
    ``None`` on non-Windows hosts or on ``ctypes`` failure.
    """
    try:
        if os.name != "nt":
            return None
        get_foreground = ctypes.windll.user32.GetForegroundWindow
        get_foreground.restype = ctypes.c_void_p
        window_id = get_foreground()
        return int(window_id) if window_id else None
    except Exception:
        return None


def _native_process_name(pid: Any) -> Optional[str]:
    """Return the executable basename for ``pid`` (e.g. ``Code.exe``).

    Uses ``QueryFullProcessImageNameW`` under
    ``PROCESS_QUERY_LIMITED_INFORMATION`` and keeps only the basename so
    inventories never retain a filesystem path. ``None`` off Windows, for
    protected processes, or on any failure.
    """
    try:
        if os.name != "nt" or not pid or int(pid) <= 0:
            return None
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, ctypes.c_uint(int(pid)))
        if not handle:
            return None
        try:
            capacity = ctypes.c_uint(32768)
            buffer = ctypes.create_unicode_buffer(capacity.value)
            if not kernel32.QueryFullProcessImageNameW(
                ctypes.c_void_p(handle), 0, buffer, ctypes.byref(capacity)
            ):
                return None
            image = buffer.value or ""
            return image.rsplit("\\", 1)[-1] or None
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        return None


def _native_window_class(window_id: Any) -> Optional[str]:
    """Return the Win32 class name for ``window_id`` via ``GetClassNameW``."""
    if window_id in (None, "", 0):
        return None
    try:
        if os.name != "nt":
            return None
        get_class = ctypes.windll.user32.GetClassNameW
        get_class.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
        get_class.restype = ctypes.c_int
        buffer = ctypes.create_unicode_buffer(256)
        if not get_class(ctypes.c_void_p(int(window_id)), buffer, 256):
            return None
        return buffer.value or None
    except Exception:
        return None


_DESKTOP_SHELL_CLASSES = frozenset(
    {"Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"}
)
_WSLG_MIRROR_CLASS = "RAIL_WINDOW"


def _window_kind(window_class: Optional[str]) -> str:
    """Classify a top-level window from its exact Win32 class name.

    ``desktop_shell`` is Explorer's desktop/taskbar surface; ``wslg_mirror``
    is the RemoteApp (RAIL) host that WSLg uses to present a Linux window on
    the Windows desktop — its content lives on the WSLg lane, not in UIA.
    Everything else is ``application``.
    """
    if window_class in _DESKTOP_SHELL_CLASSES:
        return "desktop_shell"
    if window_class == _WSLG_MIRROR_CLASS:
        return "wslg_mirror"
    return "application"


def _exact_window_class(control: Any) -> Optional[str]:
    """The Win32 class of a top-level control's window.

    ``GetClassNameW`` on its handle is the authority. The control's UIA ``ClassName`` stands in only where no
    native read answers (off Windows, or a handle the read does not resolve): a UIA provider may publish any name
    there, so it never overrides the class the window manager reports.
    """
    native = _native_window_class(getattr(control, "NativeWindowHandle", None))
    if native is not None:
        return native
    try:
        return str(getattr(control, "ClassName", "") or "") or None
    except Exception:
        return None


def _refuse_wslg_mirror(control: Any) -> None:
    """Refuse to select ``control`` when its window is a WSLg RAIL mirror.

    Called where a selection has resolved to one window and before anything decides, adopts, marks or activates
    it. The class is read from the window now, never from an inventory row or a title: a mirror is refused
    whether or not this session ever listed it, and a window that is not one is never refused for resembling it.
    """
    window_class = _exact_window_class(control)
    if _window_kind(window_class) == "wslg_mirror":
        raise MirrorWindowRefused(
            window_id=getattr(control, "NativeWindowHandle", None),
            title=str(getattr(control, "Name", "") or ""),
            window_class=str(window_class),
        )


#: Effect kind per Windows primitive: an EXACT method -> kind table. The
#: dispatch leg is recorded right before the primitive runs, so it is where
#: the grant guard sits: a primitive whose kind the ambient grant does not
#: list never runs. There is deliberately no prefix cascade and no fallback
#: kind: the old ``win32.`` -> ``uia.window`` catch-all classified the
#: global keyboard primitive ``win32.SendInput`` as a window effect, which
#: let it past an exact grant's non-global kinds. A method name
#: not listed here is refused (``authority_effect_unlisted``) before the
#: primitive can run - guessing a kind is exactly the hole this table closes.
_WIN_EFFECT_KINDS: Dict[str, str] = {
    # -- native keyboard: global seat input --------------------------------
    "win32.SendInput.keyboard": authority.KEYBOARD_KEY,
    # ``win32.SendInput`` (bare) is only used by the keyboard batches in
    # src/backends/win/keyboard.py (press_key and the key-up cleanup). A
    # mouse SendInput batch MUST use ``win32.SendInput.mouse`` so the two
    # recipients of the same API never share one classification.
    "win32.SendInput": authority.KEYBOARD_KEY,
    "win32.SendInput.mouse": authority.POINTER_BUTTON,
    "win32.keybd_event": authority.KEYBOARD_KEY,
    "pyautogui.typewrite": authority.KEYBOARD_TEXT,
    "pyautogui.write": authority.KEYBOARD_TEXT,
    "pyautogui.press": authority.KEYBOARD_KEY,
    "pyautogui.hotkey": authority.KEYBOARD_KEY,
    "pyautogui.keyDown": authority.KEYBOARD_KEY,
    "pyautogui.keyUp": authority.KEYBOARD_MODIFIER_RELEASE,
    "uia.SendKeys": authority.KEYBOARD_KEY,
    # -- pointer: global seat input -----------------------------------------
    "pyautogui.click": authority.POINTER_BUTTON,
    "pyautogui.dragTo": authority.POINTER_BUTTON,
    "pyautogui.mouseDown": authority.POINTER_BUTTON,
    "pyautogui.mouseUp": authority.POINTER_BUTTON,
    "pyautogui.moveTo": authority.POINTER_MOTION,
    "pyautogui.scroll": authority.POINTER_WHEEL,
    "pyautogui.hscroll": authority.POINTER_WHEEL,
    "win32.mouse_event": authority.POINTER_BUTTON,
    # -- focus / window management -------------------------------------------
    "uia.SetFocus": authority.UIA_FOCUS,
    "uia.TopLevel.SetActive": authority.FOCUS_ACTIVATE,
    # ActivateApplication brings the application's window to the foreground
    # (and may cold-start it); the lifecycle grants admit focus.activate.
    "uia.IApplicationActivationManager.ActivateApplication": authority.FOCUS_ACTIVATE,
    "win32.SetForegroundWindow": authority.FOCUS_ACTIVATE,
    "win32.SetFocus": authority.FOCUS_ACTIVATE,
    "win32.activate_window": authority.FOCUS_ACTIVATE,
    "uia.SetWindowState": authority.UIA_WINDOW,
    "uia.TransformPattern.Resize": authority.UIA_WINDOW,
    "win32.ShowWindow": authority.UIA_WINDOW,
    "win32.PostMessageW": authority.UIA_WINDOW,
    # -- UIA provider calls (their reply is the acknowledgement) -------------
    "uia.InvokePattern.Invoke": authority.UIA_INVOKE,
    "uia.TogglePattern.Toggle": authority.UIA_INVOKE,
    "uia.ExpandCollapsePattern.Expand": authority.UIA_INVOKE,
    "uia.ExpandCollapsePattern.Collapse": authority.UIA_INVOKE,
    "uia.ValuePattern.SetValue": authority.UIA_VALUE,
    "uia.RangeValuePattern.SetValue": authority.UIA_VALUE,
    "win32.WM_SETTEXT": authority.UIA_VALUE,
    # A combo edit's value write is two messages, one leg each: EM_SETSEL
    # selects the whole field for the EM_REPLACESEL that replaces it. The
    # selection is admitted as the value effect it prepares (same kind, same
    # text material), so no authority that refuses the write admits it.
    "win32.EM_SETSEL": authority.UIA_VALUE,
    "win32.EM_REPLACESEL": authority.UIA_VALUE,
    "uia.SelectionItemPattern.Select": authority.UIA_SELECTION,
    "uia.ScrollItemPattern.ScrollIntoView": authority.UIA_SCROLL,
    "uia.VirtualizedItemPattern.Realize": authority.UIA_SCROLL,
    "uia.ScrollPattern.Scroll": authority.UIA_SCROLL,
    "uia.ScrollPattern.SetScrollPercent": authority.UIA_SCROLL,
    # -- process lifecycle ----------------------------------------------------
    "win32.CreateProcessW": authority.PROCESS_LAUNCH,
    "win32.ShellExecuteExW": authority.PROCESS_LAUNCH,
    "win32.Popen": authority.PROCESS_LAUNCH,
    "win32.taskkill": authority.PROCESS_TERMINATE,
    "win32.TerminateProcess": authority.PROCESS_TERMINATE,
    "win32.TerminateJobObject": authority.PROCESS_TERMINATE,
    # -- clipboard transport ---------------------------------------------------
    "win32.clip.exe": authority.CLIPBOARD_WRITE,
    "win32.powershell.clipboard.clear": authority.CLIPBOARD_RESTORE,
}


def _effect_kind_for(method: str) -> str:
    """The one effect kind ``method`` produces, or a refusal.

    Exact-name lookup on purpose: the primitive's recipient decides the
    kind, and only the primitive's own call site knows it. A name not in
    the table is refused before any effect instead of inheriting one.
    """
    try:
        return _WIN_EFFECT_KINDS[method]
    except KeyError:
        raise AuthorityRefusedError(
            authority.AUTHORITY_EFFECT_UNLISTED,
            f"{method!r} is not a classified Windows primitive; every sink "
            "must name its effect kind exactly, so it was not run",
            receipt={"method": method},
        ) from None


# -- protected scope: the Windows primitive guard -----
#
# Every Windows primitive is admitted through :func:`_dispatch_leg` or
# :func:`_admit_leg`, so a session's protection is decided here, where no
# request shape, label or route can avoid it. In an operation its issuer
# restricts (``authority.protected_scope_in_force``) a primitive enters only
# when its leg presents the :class:`ProtectedRecipient` its sink's gate issued
# for what it acts on (:meth:`UiaMixin._protected_recipient`) - an element, or
# the attached top-level window itself (``window=True``) - or, the one Select,
# under the issuer-bound replacement its grant carries; input with no
# addressed recipient never enters (:func:`authority.protected_effect_problem`).
# A leg that presents none of these is refused here, so a sink that skipped its
# gate executes nothing. An ungoverned operation is decided exactly as before.
#
# Presenting a recipient is not the authority; what it binds is.
# A leg names the element it acts on (``target``), and the guard re-establishes
# at this entry that the authority is this operation's and plan step's, that
# its gate named this effect, that it was established for exactly this
# element, and - read again now - that the operation's binding of the
# protected container still places the element outside it and still holds.
# An authority issued before an Expand, a scroll or a realization therefore
# authorizes nothing on an element the provider hands back afterwards, and
# nothing at all once the binding it rests on is gone.
#
# That structural exclusion places the element; it never decides what
# the application does in response to the primitive - a button's command, a
# window's activation handler - and neither does naming the top-level window.
# So the authority also binds the operation's effect boundary, and the guard
# asks that boundary again at this entry whether the complete effects of
# exactly this primitive (its method and effect kind) on exactly this
# recipient are disjoint from the protected container, and whether it still
# holds: anything but an affirmative answer within its lifetime refuses before
# the leg, mark or effect row exists.


@dataclass(frozen=True, eq=False)
class ProtectedRecipient:
    """Recipient authority a sink's gate issues, bound
    to everything that justified it: ``recipient``, the exact
    live element the gate established outside the protected container - or,
    with ``window``, the attached top-level window the sink acts on itself -
    may receive ``effects`` in the one operation (``context``) and plan step
    (``plan_index``) that established it, while ``binding`` - that operation's
    provider binding of the container - holds, and only where
    ``effect_boundary`` - that operation's effect boundary, adopted for that
    binding - establishes each primitive's complete effects disjoint from the
    container. Minted only by :meth:`UiaMixin._protected_recipient`; never
    request material. The guard re-establishes every part at each entry
    (:func:`_recipient_problem`), so it confers nothing on another element,
    window, effect, primitive, operation or lifetime."""

    route: str
    recipient: Any
    effects: frozenset[str]
    binding: Any
    context: Any
    plan_index: Optional[int]
    effect_boundary: Any = None
    window: bool = False


def _is_protected_refusal(exc: BaseException) -> bool:
    """Whether ``exc`` is a protected-scope refusal, which a
    sink's own error wrapper passes through typed rather than recasting."""
    return isinstance(exc, AuthorityRefusedError) and exc.code == authority.PROTECTED_SELECTION_REFUSED


def _recipient_lapse(binding: Any, control: Any) -> Optional[str]:
    """Read the protected container's ``binding`` for ``control`` now: the
    lapse that keeps it from being a recipient outside the container -
    ``recipient_within_scope`` unless the binding answers that ``control`` and
    its subtree lie outside, ``container_binding_lost`` unless the binding
    then still holds (read last, so it held through the reads) - or ``None``.
    A raise is no answer, so it lapses."""
    try:
        outside = binding.excludes(control) is True
    except Exception:
        outside = False
    if not outside:
        return "recipient_within_scope"
    return _binding_lapse(binding)


def _binding_lapse(binding: Any) -> Optional[str]:
    """``container_binding_lost`` unless the protected container's ``binding``
    answers now that it holds; a raise is no answer."""
    try:
        holds = binding.holds() is True
    except Exception:
        holds = False
    return None if holds else "container_binding_lost"


def _effect_lapse(boundary: Any, method: str, kind: str, target: Any) -> Optional[str]:
    """Read the operation's effect ``boundary`` for ``method`` (of effect
    ``kind``) on ``target`` now: the lapse that keeps it from
    entering - ``effect_disjointness_unestablished`` unless the boundary
    answers that this primitive's complete effects on ``target`` are disjoint
    from the protected container, ``effect_boundary_lapsed`` unless the
    boundary then still holds (read last, so it held through the read) - or
    ``None``. A raise, or any answer but ``True``, is no answer."""
    try:
        disjoint = boundary.disjoint(method, kind, target) is True
    except Exception:
        disjoint = False
    if not disjoint:
        return "effect_disjointness_unestablished"
    try:
        holds = boundary.holds() is True
    except Exception:
        holds = False
    return None if holds else "effect_boundary_lapsed"


def _recipient_problem(token: ProtectedRecipient, method: str, kind: str, target: Any,
                       window: bool) -> Optional[Tuple[str, str]]:
    """Why ``token`` does not authorize ``method`` (of effect ``kind``) on
    ``target`` - the attached top-level window itself when ``window`` - at this
    entry: ``(reason, detail)``, or ``None`` when it does."""
    context = authority.current_context()
    if (context is None or token.context is not context or token.plan_index != context.plan_index
            or token.binding is None or token.binding is not context.protected_binding
            or token.effect_boundary is not context.protected_effect_boundary):
        return ("recipient_authority_foreign",
                f"{kind} presents recipient authority {token.route} established in another operation, plan step, "
                "binding of the protected container or effect boundary; it authorizes nothing here")
    if kind not in token.effects:
        return ("recipient_effect_unpermitted",
                f"{kind} is not an effect {token.route} established its recipient for")
    if target is None or target is not token.recipient or token.window != window:
        return ("recipient_substituted",
                f"{kind} acts on another element or window than the one {token.route} established its authority "
                "for; another recipient needs authority of its own")
    if window:
        if kind in authority.ELEMENT_EFFECT_KINDS and kind != authority.UIA_FOCUS:
            return ("recipient_unverified",
                    f"{kind} acts on one element, and authority for the attached top-level window establishes no "
                    "element outside the protected container")
        lapse = _binding_lapse(token.binding)
    else:
        lapse = _recipient_lapse(token.binding, target)
    if lapse == "recipient_within_scope":
        return (lapse, f"at {kind}'s entry the protected container's binding no longer establishes {token.route}'s "
                       "recipient outside the container")
    if lapse == "container_binding_lost":
        return (lapse, f"at {kind}'s entry the binding of the protected container {token.route}'s recipient "
                       "authority rests on no longer holds; it is never renewed within an operation")
    lapse = _effect_lapse(token.effect_boundary, method, kind, target)
    if lapse == "effect_disjointness_unestablished":
        return (lapse, f"at {method}'s entry the operation's effect boundary does not establish the complete effects "
                       f"of {kind} on {token.route}'s recipient disjoint from the protected container; what the "
                       "application does in response to it is not established by where it lands")
    if lapse == "effect_boundary_lapsed":
        return (lapse, f"at {method}'s entry the effect boundary {token.route}'s authority rests on no longer holds; "
                       "it is never renewed within an operation")
    return None


def _protected_scope_check(method: str, kind: str, *, recipient: Optional[ProtectedRecipient] = None,
                           window: bool = False, target: Any = None) -> None:
    """Refuse ``method`` (of effect ``kind``, on ``target``) before anything
    is recorded for it when the restricting operation in force may not
    produce it now."""
    state = authority.protected_scope_in_force()
    if state is None:
        return
    established = recipient if isinstance(recipient, ProtectedRecipient) else None
    problem = None
    if established is not None and state.valid and kind in authority.EFFECT_BOUNDARY_KINDS:
        problem = _recipient_problem(established, method, kind, target, window)
    if problem is None:
        # Reached with a presented authority only once the guard re-established
        # all of it above - its recipient (an element's, or the window's) and
        # its effect boundary's answer for exactly this primitive.
        problem = authority.protected_effect_problem(
            state, kind, replacement=authority.selection_replacement_in_force(),
            recipient=established is not None and not established.window, window=window,
            disjoint=established is not None)
    if problem is not None:
        reason, detail = problem
        raise authority.protected_selection_refusal(reason, detail, effect=kind, method=method,
                                                    route=established.route if established is not None else None)


def _recheck_recipient(method: str, recipient: Optional[ProtectedRecipient], target: Any) -> None:
    """Re-establish, at its own entry, the recipient authority of a leg that
    :func:`_admit_leg` admitted before another primitive of the same sink ran:
    that primitive may have cost what admitted it."""
    _protected_scope_check(method, _effect_kind_for(method), recipient=recipient, target=target)


def _refuse_unaddressed(method: str) -> None:
    """For a primitive with no addressed recipient (a screen point, the
    keyboard focus): refuse it in a restricting operation before its sink
    marks, prepares or reads anything for it."""
    if authority.protected_scope_in_force() is not None:
        _protected_scope_check(method, _effect_kind_for(method))


def _refuse_ungated(method: str) -> None:
    """For a primitive whose sink has no protected-scope gate - a
    window's state, the attached application's process, the windows of an
    owned launch: in a restricting operation it can present no
    effect boundary, so it can never establish its effects disjoint from the
    protected container. Refuse it before its sink marks, prepares or changes
    anything for it."""
    if authority.protected_scope_in_force() is not None:
        _protected_scope_check(method, _effect_kind_for(method))


#: "No reading presented" for :func:`_guarded_leg`'s ``current_state``: the
#: guard then decides a cleanup on ownership alone, as ``require_effect``
#: does when the argument is omitted.
_NO_READING = object()


def _dispatch_leg(
    dispatched: Optional[bool],
    method: str,
    detail: Optional[str] = None,
    *,
    ownership: Optional[str] = None,
    material: Optional[Mapping[str, Any]] = None,
    provider_ack: Optional[bool] = None,
    recipient: Optional[ProtectedRecipient] = None,
    window: bool = False,
    target: Any = None,
) -> Optional[authority.EffectPermit]:
    """Append one dispatch leg to the ambient request scope, if any.

    Backends call this where a dispatch fact is established - right before
    the primitive - so it is also the effect-sink guard: a ``YES`` leg is
    admitted against the ambient operation grant first
    (:func:`src.platform.authority.require_effect`) and refuses before the
    primitive when no grant lists its effect kind. The scope is
    append-only, so a later leg can never erase an earlier YES. Outside a
    mutating request (bare backend calls, diagnostics, tests) it records
    nothing rather than inventing a request - but the guard still applies:
    an attached session confers no authority.

    ``material`` presents what the primitive is about to act on (``text``,
    ``key``, ``coords``...); every name the admitted request fixes must
    carry an admitted (or derived) value or the guard refuses first.

    The acknowledgement rule decides when the record advances: a
    dispatch-only kind applies on return from this leg (the primitive
    follows immediately inside the same call site and invocation is its
    evidence); a provider-reply kind (``uia.*``) is advanced only by the
    caller's interpreted reply - pass ``provider_ack=True`` when the
    provider performed it, ``provider_ack=False`` when it answered that it
    did not, and nothing otherwise stays ``may_have_applied``. Call sites
    that run the primitive inside their own scope should prefer
    :func:`_guarded_leg`, which keeps the apply-after-primitive ordering.

    ``ownership`` is declared by the call site: PRIMARY for the requested
    mutation's own primitive, AUXILIARY for preparation, recovery and
    support activity performed on its behalf. Omitted, the leg inherits the
    ambient ownership, which is what a helper that does not know why it was
    called should do.

    Returns the permit a ``YES`` leg was admitted under (``None`` otherwise)
    so the call site can record on it a resource the primitive acquires
    (:meth:`EffectPermit.acquired` - the focus an activation takes), which
    is what authorizes that resource's cleanup later in the operation.

    ``recipient`` is the gate's :class:`ProtectedRecipient` for what the
    primitive acts on, ``target`` that element (or window) itself, and
    ``window`` says it acts on the attached top-level window itself; they
    matter only in an operation a protected scope restricts,
    where a leg refuses here unless its authority is established afresh for
    exactly ``target`` at this entry and the operation's effect
    boundary establishes this primitive's complete effects on it disjoint from
    the protected container.
    """
    from ...platform.dispatch_scope import (
        DispatchLeg,
        current_ownership,
        current_scope,
    )

    kind: Optional[str] = None
    permit = None
    if dispatched is True:
        # The guard runs BEFORE the primitive; a refusal here (an unknown
        # method name included) leaves the primitive uninvoked and records
        # no leg and no effect.
        kind = _effect_kind_for(method)
        _protected_scope_check(method, kind, recipient=recipient, window=window, target=target)
        permit = authority.require_effect(
            kind, detail=f"{method}:{detail or ''}", material=material
        )
    scope = current_scope()
    if scope is not None:
        scope.record(
            DispatchLeg(
                method=method,
                dispatched=dispatched,
                detail=detail,
                ownership=ownership or current_ownership(),
            )
        )
    if permit is None:
        return None
    if permit.record.acknowledgement == authority.ACK_PROVIDER_REPLY:
        # The return of a provider call is not evidence; only the
        # provider's interpreted reply is.
        if provider_ack is True:
            permit.applied()
        elif provider_ack is False:
            permit.declined()
        else:
            # A PRE-classification recorded before the
            # primitive runs, resolved (if at all) by later state readback
            # this ledger never sees. It does not latch the operation - the
            # one named opt-out of the permit-level latch; see
            # ``EffectPermit.uncertain``.
            permit.uncertain("provider_reply_not_interpreted", latch=False)
    elif dispatched is True:
        permit.applied()
    return permit


def _admit_leg(
    method: str,
    detail: Optional[str] = None,
    *,
    material: Optional[Mapping[str, Any]] = None,
    role: Optional[str] = None,
    cleanup_of: Optional[str] = None,
    current_state: Any = _NO_READING,
    recipient: Optional[ProtectedRecipient] = None,
    target: Any = None,
) -> authority.EffectPermit:
    """The admission half of :func:`_guarded_leg`: admit the leg, but do not
    cross the effect boundary yet - and so record no dispatch fact.

    For a call site that must admit every leg of a short sequence before
    the first primitive runs, so a refusal of any leg precedes every
    effect. The returned permit is *not invoked*: the caller either runs
    the primitive inside :func:`_crossing` or, having decided not to send,
    says ``permit.withheld(cause)`` - a permit left open is finalized
    ``may_have_applied`` when its execution closes. Admission is not
    dispatch: a leg admitted here and then withheld was never
    invoked, and the request scope must keep reading it that way.
    ``recipient`` and ``target`` are as for :func:`_dispatch_leg`; a leg
    crossed only after another primitive of its sink ran is re-established
    at its own entry (:func:`_recheck_recipient`).
    """
    kind = _effect_kind_for(method)
    _protected_scope_check(method, kind, recipient=recipient, target=target)
    cleanup: Dict[str, Any] = {}
    if cleanup_of is not None:
        cleanup["cleanup_of"] = cleanup_of
    if current_state is not _NO_READING:
        cleanup["current_state"] = current_state
    permit = authority.require_effect(
        kind, role=role, detail=f"{method}:{detail or ''}", material=material, **cleanup
    )
    assert permit is not None
    return permit


@contextlib.contextmanager
def _crossing(
    permit: authority.EffectPermit,
    method: str,
    detail: Optional[str] = None,
    *,
    ownership: Optional[str] = None,
) -> Iterator[authority.EffectPermit]:
    """Cross the effect boundary of a leg :func:`_admit_leg` admitted: enter
    the permit's invocation (``permit.guarding()``) and record the leg's
    dispatch fact there - at invocation, the one place the request scope may
    say it crossed (``src.platform.dispatch_scope``). The primitive runs in
    the ``with`` body; the acknowledgement is settled on the way out exactly
    as ``guarding()`` settles it.
    """
    from ...platform.dispatch_scope import (
        DispatchLeg,
        current_ownership,
        current_scope,
    )

    with permit.guarding():
        scope = current_scope()
        if scope is not None:
            scope.record(
                DispatchLeg(
                    method=method,
                    dispatched=True,
                    detail=detail,
                    ownership=ownership or current_ownership(),
                )
            )
        yield permit


@contextlib.contextmanager
def _guarded_leg(
    method: str,
    detail: Optional[str] = None,
    *,
    ownership: Optional[str] = None,
    material: Optional[Mapping[str, Any]] = None,
    role: Optional[str] = None,
    cleanup_of: Optional[str] = None,
    current_state: Any = _NO_READING,
    recipient: Optional[ProtectedRecipient] = None,
    target: Any = None,
) -> Iterator[authority.EffectPermit]:
    """Guarded dispatch leg for call sites that run the primitive inside
    the ``with`` block: admitted before the body, the leg recorded as it
    crosses into the body, and the acknowledgement settled on the way out -
    a dispatch-only kind applies when the body returns, a provider-reply
    kind stays open for the caller to interpret (``permit.applied()`` /
    ``permit.declined()``; a body return without one is
    ``may_have_applied``), and a raise after admission is
    ``may_have_applied`` because the primitive was already past the guard.

    ``role``, ``cleanup_of`` and ``current_state`` are the cleanup
    arguments of :func:`src.platform.authority.require_effect`, for a sink
    that releases a resource this operation acquired (a focus restoration):
    the guard admits it only against the recorded acquisition and, when a
    reading is presented, only while the resource still holds what this
    operation left in it. ``recipient`` and ``target`` are as for
    :func:`_dispatch_leg`.
    """
    permit = _admit_leg(
        method, detail, material=material, role=role,
        cleanup_of=cleanup_of, current_state=current_state, recipient=recipient, target=target,
    )
    with _crossing(permit, method, detail, ownership=ownership):
        yield permit


def _native_activate_window(window_id: Any, *, recipient: Optional[ProtectedRecipient] = None,
                            target: Any = None) -> bool:
    """Request foreground ownership for an exact HWND.

    UIA ``SetFocus`` is weaker than Win32 foreground ownership: it may focus a
    descendant while leaving another top-level window active.  This helper is
    deliberately only a dispatch primitive.  Callers must prove the result
    with a subsequent ``_native_foreground_window`` read.

    ``recipient`` and ``target`` are the calling sink's top-level window
    authority and window: the activation is that window's, so in a
    restricting operation each of its primitives enters only where that
    authority still stands at its own entry. A protected-scope refusal is
    never swallowed into ``False``: it crosses typed, with nothing marked for
    the primitive it refused.
    """
    if window_id in (None, "", 0):
        return False
    try:
        if os.name != "nt":
            return False
        # Entering this helper is NOT dispatch, and neither is resolving the
        # ctypes prototypes below: a bad HWND, a missing user32 export or a
        # raise during setup must leave the request at a known NO. The mark
        # is made at the first primitive that actually reaches the
        # compositor - once its guard admitted it, never ahead of the guard -
        # and it is never conditioned on the answer the caller must re-prove.
        #
        # Ownership is INHERITED, never baked in here: when `attach` or
        # `switch_window` is the request, this foreground acquisition IS the
        # requested mutation and is PRIMARY; when an outer mutation uses it
        # to prepare a target, that caller declares AUXILIARY with
        # `auxiliary_scope`. A helper cannot know which, so it must not
        # decide.
        from ...platform.dispatch_scope import YES, mark

        user32 = ctypes.windll.user32
        hwnd = ctypes.c_void_p(int(window_id))
        is_iconic = user32.IsIconic
        is_iconic.argtypes = [ctypes.c_void_p]
        is_iconic.restype = ctypes.c_bool
        if is_iconic(hwnd):
            show_window = user32.ShowWindow
            show_window.argtypes = [ctypes.c_void_p, ctypes.c_int]
            show_window.restype = ctypes.c_bool
            _dispatch_leg(YES, "win32.ShowWindow", detail="SW_RESTORE", recipient=recipient, window=True,
                          target=target)
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            show_window(hwnd, 9)  # SW_RESTORE
        bring_to_top = user32.BringWindowToTop
        bring_to_top.argtypes = [ctypes.c_void_p]
        bring_to_top.restype = ctypes.c_bool
        _dispatch_leg(
            YES,
            "win32.activate_window",
            detail="BringWindowToTop/SetForegroundWindow",
            recipient=recipient,
            window=True,
            target=target,
        )
        # Admitted: dispatched from here, never ahead of the guard.
        mark()
        bring_to_top(hwnd)
        set_foreground = user32.SetForegroundWindow
        set_foreground.argtypes = [ctypes.c_void_p]
        set_foreground.restype = ctypes.c_bool
        return bool(set_foreground(hwnd))
    except Exception as exc:
        if _is_protected_refusal(exc):
            raise
        return False


__all__ = [
    "_import_uia",
    "_native_owner_window",
    "_native_foreground_window",
]
