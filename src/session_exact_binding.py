"""Exact native (X11) authorization binding, separate from the visited surface.

An explicit ``attach`` by native ``window_id`` names one window, A. That
choice is an *authorization* anchor and it is held here, apart from the
backend's ``_window_id``, which is the *execution surface* navigation may
move (to a proven owned dialog, back to A, or to an observed window). The
two used to be one mutable value, so whatever the session followed after A
closed - a same-title sibling, a focused survivor, an unowned modal -
silently became A.

Rules this module enforces (the Gate-1 contract):

* Only a deliberate, successful public target selection replaces the anchor
  - ``attach`` (by ``window_id``, or by title/pid/active once it resolves to
  one concrete XID) and ``act`` ``switch_window`` / window-form ``activate``
  - and only at its public success boundary: :meth:`_attachment_transaction`
  rolls every provisional change back otherwise. Synchronization, recovery,
  capture fallback and discovery never replace it.
* Every guarded command first probes the anchor's own XID, not the surface:
  ``live`` proceeds, ``absent`` makes the binding stale for good,
  ``inconclusive`` refuses without transferring anything.
* A surface other than A is usable under A's authority only with fresh
  ``WM_TRANSIENT_FOR`` lineage to A. Same process, title, focus or a
  dialog role are not lineage.

Enforcement is parent-side at command entry and inside ``observe`` after
synchronization. The binding is *context*, not authority: under the
exact-authority contract (:mod:`src.platform.authority`) every effectful
operation is admitted on its own, with an explicit mode, and its effect
sinks validate the operation grant - an attached window never licenses an
effect by itself, and no native dispatch point reads the anchor as
permission.

Without a binding (every Windows attachment, an AT-SPI frame, a surface a
visit or synchronization installed) the backend's surface is the attachment
itself, and it is never handed to an unrelated window either:
synchronization leaves a vanished surface only along a link it carried
(``DesktopSession._sync_active_window``), and a dismissal visit ends on the
surface it started from (:meth:`SessionExactBindingMixin._end_unbound_visit`).
"""

from __future__ import annotations

import contextlib
import copy
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional

#: Commands that never read or act on the bound window: discovery,
#: lifecycle, the binding operation itself, and session metadata.
_EXACT_BINDING_EXEMPT = frozenset(
    {
        "hello",
        "windows",
        "attach",
        "status",
        "goal",
        "history",
        "close",
        "launch",
        "close_launch",
        "applications",
        "close_activation",
        "watch_status",
    }
)

_STALE_X11_RECOVERY = (
    "If the intended window is listed with the same ID again, leave the application open. "
    "Start a new VT-CU session on the same desktop, run 'windows' there, and attach the "
    "intended row with an explicit mode. If it has a different ID, use 'windows' and "
    "attach that row in this session."
)


class ExactBindingRefused(RuntimeError):
    """An exact-A operation refused before dispatch: A is stale, A's
    liveness is inconclusive, or the surface is not proven A's."""

    outcome = "not_applied"

    def __init__(self, refusal: Dict[str, Any], *, stale_recovery: str = _STALE_X11_RECOVERY) -> None:
        super().__init__(str(refusal.get("message") or refusal.get("code")))
        self.refusal = refusal
        self.code = str(refusal.get("code") or "exact_binding_refused")
        self.stale_recovery = stale_recovery


def _native_int(value: Any) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def pending_close_records(session: Any) -> Iterable[Any]:
    backend = getattr(session, "backend", None)
    pending = getattr(backend, "_pending_native_closes", None)
    if not isinstance(pending, dict) or not pending:
        return ()
    return backend.pending_close_records()


def _numeric_attach_close_records(session: Any) -> Iterable[Any]:
    backend = session.backend
    reader = getattr(type(backend), "_numeric_attach_close_records", None)
    return reader(backend) if reader is not None else pending_close_records(session)


def _close_state_unavailable(xid: int) -> str:
    return (f"Close custody for window {xid} could not be verified. Do not reattach "
            "or restart the controller to resume interaction with it.")


def _x11_recovery(session: Any, xid: int, ordinary: str) -> str:
    try:
        records = _numeric_attach_close_records(session)
        if any(xid in (r.recipient, r.origin) for r in records):
            return (f"Interaction with window {xid} remains suspended after an unresolved close. "
                    "Reattaching it or restarting the controller does not resume it. "
                    "Use 'windows' to select a different intended window by its own ID.")
    except Exception:
        return _close_state_unavailable(xid)
    return ordinary


def _refused_numeric_attach(session: Any, xid: int, code: str, message: str) -> Dict[str, Any]:
    result = {
        "status": "refused", "error": code, "window_id": xid, "attached": False, "binding_preserved": True,
        "outcome": "not_applied", "retry_allowed": False,
        "refusal": {"code": code, "window_id": xid, "retryable": False, "message": message},
        "next": {"command": None, "reason": message},
    }
    binding = session.exact_binding_state()
    if binding is not None:
        result["exact_binding"] = binding
    return result


def _fenced_record(session: Any, records: Iterable[Any], surface: Any = None) -> Any:
    """The unresolved native close that fences this selection, not a grant.

    An unbound surface can move during capture or a visit: while a close is
    pending it cannot establish a new selection. A different *committed*
    native attachment has its own context; returning to the origin restores
    its fence even if another window was explicitly selected in between.
    """
    binding = getattr(session, "_exact_native_binding", None)
    anchor = binding.get("native_id") if binding else None
    current = _native_int(session._execution_surface_id() if surface is None else surface)
    for record in records:
        ids = (record.origin, record.recipient)
        if anchor is None or anchor in ids or current in ids:
            return record
    return None


def pending_close_recipient(session: Any, surface: Any = None) -> Optional[int]:
    records = pending_close_records(session)
    record = _fenced_record(session, records, surface) if records else None
    return record.recipient if record is not None else None


def pending_close_refusal(session: Any, command: str,
                          selector: Optional[Mapping[str, Any]] = None) -> Optional[Dict[str, Any]]:
    # The independent, numeric attach may select another context, but a
    # failed custody read is not a license to activate it or advise restart.
    xid = _native_int(selector.get("window_id")) if command == "attach" and isinstance(selector, Mapping) else None
    if xid is not None and xid > 0:
        try:
            pending = _numeric_attach_close_records(session)
        except Exception:
            return _refused_numeric_attach(session, xid, "pending_close_state_unavailable",
                                          _close_state_unavailable(xid))
    else:
        pending = pending_close_records(session)
    if not pending:
        return None
    selector = selector if isinstance(selector, Mapping) else {}
    if command != "attach":
        xid = _native_int(selector.get("window_id"))
    grant = getattr(getattr(session, "_current_operation_authority", None), "grant", None)
    separate = grant is None or grant.operation == command
    addressed = xid is not None and xid > 0 and not selector.get("active")
    selecting = command in ("attach", "activate") or (
        command == "act" and (SessionExactBindingMixin._is_target_selection(selector)
                              or selector.get("type") == "find_window")
    )
    record = _fenced_record(session, pending)
    if selecting:
        # A named switch may commit through the existing public transaction;
        # `active`, first match, PID and predicates cannot substitute for it.
        if separate and addressed and selector.get("type") != "find_window" and not selector.get("exe") and not any(
            selector.get(k) is not None for k in ("target", "handle", "query", "atspi_root", "atspi_path")
        ):
            return None
    elif record is None:
        return None
    elif command == "recover" and selector.get("dismiss") is False:
        return None
    elif separate and addressed and selector.get("close") is True:
        # A separate window-addressed close is not an Escape, button press,
        # or visit chosen by a recovery branch. It still needs its own grant.
        if command == "recover" or (
            command == "act" and selector.get("type") in ("dismiss", "dismiss_dialog")
            and selector.keys() <= {"type", "window_id", "close"}
        ):
            return None
    if record is None:
        record = next(iter(pending))
    recipient = record.recipient
    return {
        "status": "refused", "error": "pending_close_recipient", "outcome": "not_applied",
        "retry_allowed": False,
        "refusal": {
            "code": "pending_close_recipient", "window_id": recipient, "retryable": False,
            "pending_close_id": record.record_id,
            "message": (f"Interaction with window {recipient} is suspended after an unresolved close. "
                        "Reattaching it by ID does not restore interaction, and a new session is not "
                        "a recovery. No supported operation resumes it; it stays suspended unless the "
                        "tool itself witnesses that window's destruction."),
        },
        "next": {"command": "windows", "reason": "To select a different intended window, use its own "
                 "native ID. Listing or reattaching the suspended document does not resume it."},
    }


class SessionExactBindingMixin:
    """Hold, probe and enforce the exact native authorization anchor."""

    backend: Any
    _exact_native_binding: Optional[Dict[str, Any]] = None
    _attachment_epoch: int = 0
    _navigation_observation: Optional[Dict[str, Any]] = None
    _attach_txn: Optional[Dict[str, Any]] = None
    #: The backend's own record of a paired binding as its attach formed it:
    #: the bound window with the accessibility frame the agent pinned beside
    #: it. Selecting the window again clears the frame, so every return to
    #: the window puts this record back (``_keep_paired_frame``).
    _paired_binding: Optional[Dict[str, Any]] = None

    # -- state -------------------------------------------------------------

    def exact_binding_state(self) -> Optional[Dict[str, Any]]:
        binding = getattr(self, "_exact_native_binding", None)
        return dict(binding) if binding else None

    def _establish_exact_binding(
        self, native_id: Any, *, resolved: Any = None, launched_pid: Any = None,
    ) -> None:
        """Called only by a deliberate public target selection, inside its
        :meth:`_attachment_transaction` (provisional until committed).

        ``native_id`` is the XID the selection resolved and ``resolved`` the
        surface it installed; the binding forms only when they are the same
        window. ``None`` (a selection that resolved no native XID - an
        AT-SPI-only row, a backend without X11 liveness) still replaces the
        prior anchor, with none. ``launched_pid`` is the process this
        selection launched, when it launched one
        (:meth:`_rewatch_launched_window`).
        """
        epoch = int(getattr(self, "_attachment_epoch", 0)) + 1
        self._attachment_epoch = epoch
        # Every selection starts unpaired; a paired attach records the frame
        # it pinned once its binding has formed.
        self._paired_binding = None
        xid = _native_int(native_id)
        probe = getattr(self.backend, "native_window_liveness", None)
        if xid is None or xid != _native_int(resolved) or not callable(probe):
            self._exact_native_binding = None
            self.backend._exact_native_anchor = None
            return
        # The destruction watch is requested before the binding is
        # published, so no interruption can leave a published binding the
        # backend was never asked to watch (its liveness would then be a
        # bare existence probe, which a reused XID answers ``live``). From
        # that request on the bound XID's destruction is latched, so a
        # later window the server hands the same number never inherits the
        # binding; a watch that cannot be held leaves the
        # binding's liveness inconclusive rather than assumed.
        watch = getattr(self.backend, "watch_native_anchor", None)
        relaunched = (
            self._rewatch_launched_window(xid, launched_pid)
            if launched_pid is not None else None
        )
        if callable(watch):
            watch(xid)
        self._exact_native_binding = {
            "native_id": xid,
            "attachment_epoch": epoch,
            "status": "stale" if relaunched is False else "live",
        }
        self.backend._exact_native_anchor = xid

    def _rewatch_launched_window(self, xid: int, launched_pid: Any) -> Optional[bool]:
        """Watch afresh a launched window that holds a destroyed window's number.

        X11 hands a destroyed window's number to a later window. Mousepad
        quits when its last tab closes; started again by ``attach {exe}``, it
        showed its new window under the old window's number, which this
        session had witnessed destroyed, so the new window was refused as
        stale and the reply advised a new session, which a model cannot open
        mid-task. A window owned by the process this very attach launched is
        the window the caller asked for, so only for it, and only when the
        destruction of the number's earlier window was witnessed, is the
        number watched again (``rewatch_native_anchor``); its owner is then
        read again under the new watch. ``True`` when that holds; ``False``
        when the number was watched again but its window is not the launched
        process's (the binding then forms stale); ``None`` when nothing was
        watched again, and the latch decides as before.
        """
        backend = self.backend
        history = getattr(backend, "_native_attach_history", None)
        rewatch = getattr(backend, "rewatch_native_anchor", None)
        owner_of = getattr(backend, "_window_pid", None)
        owns = getattr(backend, "_pid_owns_window", None)
        if not all(callable(fn) for fn in (history, rewatch, owner_of, owns)):
            return None
        try:
            if history(xid) != "destroyed" or not rewatch(xid):
                return None
        except Exception:
            return None
        try:
            owner = owner_of(xid)
            return owner is not None and bool(owns(owner, int(str(launched_pid))))
        except Exception:
            return False

    def _probe_exact_binding(self) -> Optional[str]:
        """Probe A's own XID; ``None`` when the session holds no binding.

        ``absent`` is sticky: a destroyed binding never revives, whatever
        later answers for the same number.
        """
        binding = getattr(self, "_exact_native_binding", None)
        if not binding:
            return None
        if binding.get("status") == "stale":
            return "stale"
        try:
            status = str(self.backend.native_window_liveness(binding["native_id"]))
        except Exception:
            status = "inconclusive"
        if status == "absent":
            binding["status"] = "stale"
            return "stale"
        binding["status"] = "live" if status == "live" else "inconclusive"
        return binding["status"]

    # -- surface authorization ---------------------------------------------

    def _execution_surface_id(self) -> Any:
        """The backend's execution surface: ``_window_id`` (or ``window_id``)
        on Linux, the HWND of the adopted window (``_window_identity``) on
        Windows. Each outlives the window it names, so a surface whose window
        is gone is still known - a destroyed window's info read fails."""
        backend = self.backend
        surface = getattr(backend, "_window_id", None)
        if surface is None:
            surface = getattr(backend, "window_id", None)
        if surface is None:
            identity = getattr(backend, "_window_identity", None)
            if isinstance(identity, tuple) and identity:
                surface = identity[0]
        return surface

    def _surface_authorized(self, surface: Any) -> bool:
        """A itself, or a surface with fresh native lineage to A."""
        binding = getattr(self, "_exact_native_binding", None)
        if not binding:
            return True
        anchor = binding["native_id"]
        xid = _native_int(surface)
        if xid is None:
            return False
        if xid == anchor:
            return True
        lineage = getattr(self.backend, "native_transient_lineage", None)
        if not callable(lineage):
            return False
        try:
            return bool(lineage(xid, anchor))
        except Exception:
            return False

    def _inventory_lineage(
        self, window: Mapping[str, Any], live_by_id: Mapping[str, Mapping[str, Any]]
    ) -> bool:
        """Inventory-scoped lineage for synchronization: the row's own
        ``transient_for`` chain, as the fresh listing reports it, reaches A."""
        binding = getattr(self, "_exact_native_binding", None)
        if not binding:
            return True
        anchor = binding["native_id"]
        current: Optional[Mapping[str, Any]] = window
        seen = set()
        for _ in range(6):
            if current is None:
                return False
            xid = _native_int(current.get("window_id"))
            if xid is None or xid in seen:
                return False
            if xid == anchor:
                return True
            seen.add(xid)
            owner = current.get("transient_for")
            if owner is None:
                return False
            if _native_int(owner) == anchor:
                return True
            current = live_by_id.get(str(_native_int(owner)))
        return False

    def _attachment_surfaces(self) -> List[str]:
        """The attachment's own windows, current first: the execution
        surface and each surface synchronization followed it from (the way
        back to the window that was attached)."""
        followed_from = getattr(self, "_followed_from", None) or {}
        surface = self._execution_surface_id()
        node = str(surface) if surface is not None else None
        chain: List[str] = []
        while node is not None and node not in chain and len(chain) < 8:
            chain.append(node)
            node = followed_from.get(node)
        return chain

    def _owned_by_attachment(
        self, window: Mapping[str, Any], live_by_id: Mapping[str, Mapping[str, Any]]
    ) -> bool:
        """True when ``window``'s owner chain - ``transient_for`` links read
        from the same inventory - reaches one of the attachment's own
        windows (:meth:`_attachment_surfaces`). Focus, the same process, a
        title, modality or a dialog role are not a link."""
        anchors = set(self._attachment_surfaces())
        current: Optional[Mapping[str, Any]] = window
        seen: set = set()
        for _ in range(6):
            if current is None:
                return False
            owner = current.get("transient_for") or current.get("owner_window")
            if owner is None or str(owner) in seen:
                return False
            if str(owner) in anchors:
                return True
            seen.add(str(owner))
            current = live_by_id.get(str(owner))
        return False

    # -- refusals ----------------------------------------------------------

    def _numeric_attach_refusal(self, window_id: Any) -> Optional[Dict[str, Any]]:
        sample = getattr(type(self.backend), "_native_attach_history", None)
        if sample is None:
            return None  # not a Linux native backend
        xid = _native_int(window_id)
        if xid is None or not 0 < xid <= 0xFFFFFFFF or str(xid) != str(window_id):
            return None  # not the decimal selector matched by Linux switch_window
        try:
            state = sample(self.backend, xid)
        except Exception:
            state = "unknown"
        if state in ("new", "continuous"):
            return None  # not a grant: all ordinary selection checks still apply
        if state == "destroyed":
            code = "exact_binding_stale"
            reason = f"This controller witnessed the destruction of window {xid}. "
            advice = _STALE_X11_RECOVERY
        elif state == "revoked":
            code = "exact_binding_stale"
            reason = f"This controller revoked window ID {xid}; its destruction is not verified. "
            advice = "Use 'windows' to select a different intended window by its own ID."
        else:
            code = "exact_binding_inconclusive"
            reason = f"The continuity of window {xid} could not be verified. "
            advice = "Use 'windows' to select a different intended window by its own ID."
        return _refused_numeric_attach(self, xid, code, reason + _x11_recovery(self, xid, advice))

    def _exact_binding_error(self, code: str) -> ExactBindingRefused:
        binding = self.exact_binding_state() or {}
        surface = self._execution_surface_id()
        stale_recovery = _STALE_X11_RECOVERY
        if code == "exact_binding_stale":
            # Snapshot advice for the attempted ID. An attach may roll back
            # to a different binding before its caller sees this refusal.
            xid = binding["native_id"]
            stale_recovery = _x11_recovery(self, xid, _STALE_X11_RECOVERY)
        messages = {
            "exact_binding_stale": (
                f"the exactly bound window {binding.get('native_id')} no longer "
                "exists, and its authority passes to no other window - not a "
                "same-title sibling, the focused survivor or a dialog. Nothing "
                "was dispatched. " + stale_recovery
            ),
            "exact_binding_inconclusive": (
                f"whether the exactly bound window {binding.get('native_id')} "
                "still exists could not be determined, so no exact operation "
                "runs and no other window inherits its authority. Nothing was "
                "dispatched; retry, or attach a window explicitly"
            ),
            "exact_binding_surface_unmapped": (
                f"the exactly bound window {binding.get('native_id')} exists "
                f"but its surface {surface} is not mapped, so no pixels or "
                "accessibility frame on screen can be attributed to it - what "
                "shows there belongs to some other window. Nothing was read "
                "or dispatched. Restore the window, or attach another "
                "explicitly"
            ),
            "execution_surface_unauthorized": (
                f"the current surface {surface} has no proven owner link to the "
                f"exactly bound window {binding.get('native_id')}, so it does "
                "not carry that window's authority. Nothing was dispatched. "
                "'observe' returns to the bound window; to act on this surface, "
                "attach it explicitly"
            ),
        }
        refusal = {
            "code": code,
            "message": messages[code],
            "exact_binding": binding,
            "retryable": code != "exact_binding_stale",
        }
        if surface is not None and _native_int(surface) != binding.get("native_id"):
            refusal["navigation_surface"] = {"window_id": surface, "authorized": False}
        observed = getattr(self, "_navigation_observation", None)
        if not observed and code != "execution_surface_unauthorized":
            observed = self._focused_navigation_context()
        if observed:
            refusal["navigation_observation"] = dict(observed)
        return ExactBindingRefused(refusal, stale_recovery=stale_recovery)

    def _focused_navigation_context(self) -> Optional[Dict[str, Any]]:
        """What focus shows now, reported as navigation and never as A."""
        binding = getattr(self, "_exact_native_binding", None) or {}
        list_windows = getattr(self.backend, "list_windows", None)
        if not callable(list_windows):
            return None
        try:
            rows = list(list_windows() or [])
        except Exception:
            return None
        focused = next((row for row in rows if row.get("focused")), None)
        if focused is None or _native_int(focused.get("window_id")) == binding.get("native_id"):
            return None
        return {
            "window_id": focused.get("window_id"),
            "title": focused.get("title"),
            "authorized": False,
        }

    def _exact_binding_refusal(
        self, command: Any, request: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Command-entry gate; ``None`` lets the command run."""
        if not getattr(self, "_exact_native_binding", None):
            return None
        if command in _EXACT_BINDING_EXEMPT:
            return None
        if command == "recover" and request.get("window_id") is not None:
            # Scoped authority for the named window only; recover never
            # turns it into the binding and refuses exact-A reads itself.
            return None
        if command == "act" and self._is_target_selection(request.get("action")):
            # A deliberate selection is a new-binding operation, like
            # attach: it runs from a stale or unauthorized state and commits
            # only at its own success boundary.
            return None
        status = self._probe_exact_binding()
        code: Optional[str] = None
        if status == "stale":
            code = "exact_binding_stale"
        elif status != "live":
            code = "exact_binding_inconclusive"
        elif command != "observe" and not self._surface_authorized(
            self._execution_surface_id()
        ):
            # observe resynchronizes first and checks the surface itself.
            code = "execution_surface_unauthorized"
        if code is None:
            return None
        return self._exact_binding_envelope(self._exact_binding_error(code))

    @staticmethod
    def _exact_binding_envelope(error: ExactBindingRefused) -> Dict[str, Any]:
        """The public refusal shape, for entry and in-operation refusals alike."""
        refusal = error.refusal
        code = error.code
        if code == "exact_binding_stale":
            xid = refusal["exact_binding"]["native_id"]
            command, reason = "windows", f"Stale window ID: {xid}. {error.stale_recovery}"
        elif code == "execution_surface_unauthorized":
            command, reason = "observe", "observe returns the session to the bound window."
        else:
            command, reason = "windows", "Only an explicit attach binds a new window."
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": code,
            "refusal": refusal,
            "next": {"command": command, "reason": reason},
        }

    @staticmethod
    def _exact_binding_post_dispatch_envelope(refusal: Dict[str, Any]) -> Dict[str, Any]:
        """A refusal met AFTER this request already dispatched native input.

        Not the safe not-applied shape: something may have changed, so the
        outcome is ``unknown``, a replay is not declared safe, and the
        message does not claim nothing was sent. The refusal rides under
        ``later_refusal``, never ``refusal``: a top-level ``refusal`` is the
        claim that the requested mutation was turned away before reaching a
        primitive, which a post-dispatch result must not make (the agent
        projection rejects it: unknown completion is never
        disguised as a pre-dispatch refusal). A later refusal describes the
        remainder, not the dispatched prefix.
        """
        code = str(refusal.get("code"))
        message = (
            f"the exact binding refused ({code}) after this request had already "
            "dispatched native input, so its effect is unknown - it is not "
            "a not-applied refusal. Observe before deciding whether to retry"
        )
        return {
            "status": "error",
            "outcome": "unknown",
            "error": code,
            "retry_allowed": False,
            "later_refusal": {**refusal, "message": message, "after_dispatch": True},
        }

    def _require_exact_surface(self) -> None:
        """In-operation gate (observe after synchronization); raises."""
        if not getattr(self, "_exact_native_binding", None):
            return
        status = self._probe_exact_binding()
        if status == "stale":
            raise self._exact_binding_error("exact_binding_stale")
        if status != "live":
            raise self._exact_binding_error("exact_binding_inconclusive")
        if not self._surface_authorized(self._execution_surface_id()):
            raise self._exact_binding_error("execution_surface_unauthorized")
        viewable = getattr(self.backend, "_window_override_state", None)
        if callable(viewable):
            try:
                mapped = bool(viewable(self._execution_surface_id()).get("viewable"))
            except Exception:
                mapped = False
            if not mapped:
                raise self._exact_binding_error("exact_binding_surface_unmapped")

    def _restore_exact_surface(self, *, only_unauthorized: bool = False) -> None:
        """Put the execution surface back on a live A after a visit.

        ``only_unauthorized``: leave a surface that carries A's authority
        (A, or an owned dialog synchronization legitimately followed) and
        restore only one that does not - the residue of a scoped or refused
        temporary visit. Never raises; a stale A has nothing to return to.
        """
        binding = getattr(self, "_exact_native_binding", None)
        if not binding or binding.get("status") == "stale":
            return
        surface = self._execution_surface_id()
        if _native_int(surface) == binding["native_id"]:
            return
        if only_unauthorized and surface is not None and self._surface_authorized(surface):
            return
        switch = getattr(self.backend, "switch_window", None)
        if not callable(switch):
            return
        from .platform import authority as _authority

        # Restoration activates a window - an effectful step of the
        # operation it runs in, under the same terminal rule as every other.
        # A restricted operation does not activate at all; an activation that
        # applied-then-raised or may have applied latches the operation here
        # (the sink latches a may_have_applied row itself), so "never raises"
        # never hands a clean return to a caller that would mutate next.
        if _authority.execution_restriction() is not None:
            return
        # A close whose outcome is unresolved blocks this activation whether
        # or not a grant latched it (a direct caller): the window this
        # operation addressed may or may not exist, so no automatic step may
        # take the foreground on its behalf.
        from .session_common import uncertain_close_block

        if uncertain_close_block() is not None or pending_close_recipient(self) is not None:
            return
        watermark = _authority.effect_watermark()
        try:
            switch(window_id=binding["native_id"])
        except Exception as exc:
            try:
                _authority.stop_if_uncertain_since(watermark, exc, "exact-surface restoration")
            except Exception:
                # Latched; the operation's verdict and every later effect read
                # it. Any exception: an uncertain step re-raises its own
                # exception, which need not be an `InputError` (a worker's
                # `unknown` is a `PlatformError`), and "never raises" holds.
                pass
        else:
            if _authority.unresolved_since(watermark):
                _authority.restrict_execution("exact-surface restoration returned unacknowledged")

    # -- dismissal visits without a binding ---------------------------------

    @staticmethod
    def _is_dismissal_visit(action: Any) -> bool:
        """``dismiss_dialog``/``dismiss`` naming a window: a visit to that
        window, never a selection of it (:meth:`_is_target_selection`)."""
        if not isinstance(action, Mapping):
            return False
        kind = str(action.get("type") or "")
        named = any(action.get(key) is not None for key in ("window_id", "title", "title_re"))
        return kind in ("dismiss_dialog", "dismiss") and named

    def _missing_dismissal_target(self, action: Any) -> Optional[Dict[str, Any]]:
        """An implicit dismissal needs the selected surface, not a successor.

        A missing non-exact selection stays recorded for observation and
        explicit reattachment. Do not pass its dead ID to a close, send
        Escape to whatever now has focus, or let ``close_app`` reach a
        successor process surface. This is session admission on positive
        absence, not a lifetime check at the backend close sink.
        """
        if not isinstance(action, Mapping) or action.get("type") not in (
            "close_window", "close_app", "dismiss_dialog", "dismiss",
        ):
            return None
        if self._is_dismissal_visit(action) or self.exact_binding_state() is not None:
            return None
        surface = self._execution_surface_id()
        probe = getattr(self.backend, "native_window_liveness", None)
        if surface is None or not callable(probe):
            return None
        try:
            absent = probe(surface) == "absent"
        except Exception:
            absent = False
        if not absent:
            return None
        return {
            "status": "refused", "outcome": "not_applied", "retry_allowed": False,
            "error": "bound_window_absent",
            "refusal": {
                "code": "bound_window_absent", "window_id": surface,
                "message": "The selected window no longer exists. List windows and attach the intended window.",
            },
            "next": {"command": "windows"},
        }

    def _unbound_visit_snapshot(self) -> Optional[Dict[str, Any]]:
        """Before a dismissal visit with no exact binding: where it must end.

        Under an exact binding :meth:`_restore_exact_surface` returns a visit
        to A. Without one the backend's surface is the attachment itself, so
        a visit that ended on the visited window made that window the
        attachment and the next effect reached it. ``None`` under a binding.
        """
        if getattr(self, "_exact_native_binding", None):
            return None
        return {"surface": self._execution_surface_id(), "backend": self._backend_binding_state()}

    def _end_unbound_visit(
        self, visit: Optional[Dict[str, Any]], visited: Optional[Iterable[Any]] = None
    ) -> None:
        """End a visit (no exact binding) on the surface it started from.

        Restores the backend's binding record when the surface is no longer
        the one the visit started on and - when ``visited`` names the windows
        the visit switched to - is one of them, so a surface synchronization
        has since moved along a link (back to a closed dialog's owner) is
        kept. State only: nothing is activated, so this never dispatches and
        never raises.
        """
        if visit is None or getattr(self, "_exact_native_binding", None):
            return
        surface = self._execution_surface_id()
        if str(surface) == str(visit["surface"]):
            return
        if visited is not None and str(surface) not in {str(item) for item in visited}:
            return
        self._restore_backend_binding(visit["backend"])

    # -- target selection / attachment transaction --------------------------

    @staticmethod
    def _is_target_selection(action: Any) -> bool:
        """A public act whose purpose is persistent window selection.

        ``switch_window`` (alias ``move_window``) and the window form of
        ``activate``. ``dismiss_dialog``/``dismiss`` with a window are a
        dismissal visit, not a selection, and ``wait_window`` only waits.
        """
        if not isinstance(action, Mapping):
            return False
        kind = str(action.get("type") or "")
        named = any(action.get(key) is not None for key in ("window_id", "title", "title_re"))
        if kind in ("switch_window", "move_window"):
            return True
        return kind == "activate" and named

    def _backend_binding_state(self) -> Dict[str, Any]:
        """The backend's own record of its execution binding (what a target
        selection, or a visit, can provisionally replace)."""
        backend = self.backend
        snapshot_fn = getattr(backend, "_snapshot_binding", None)
        if callable(snapshot_fn):
            return snapshot_fn()
        return {
            key: getattr(backend, key, None)
            for key in ("_window_id", "window_id", "_pid", "_atspi_pid",
                        "_atspi_window_title", "_atspi_root", "_atspi_path")
            if hasattr(backend, key)
        }

    def _restore_backend_binding(self, state: Dict[str, Any]) -> None:
        """Put back a :meth:`_backend_binding_state` record; never raises."""
        backend = self.backend
        try:
            restore_fn = getattr(backend, "_restore_binding", None)
            if callable(restore_fn):
                restore_fn(dict(state))
            else:
                for key, value in state.items():
                    setattr(backend, key, value)
        except Exception:
            pass

    def _bind_selected_surface(self, *, launched_pid: Any = None) -> None:
        """Bind whatever concrete native window a selection resolved to.

        Only inside an attachment transaction: the binding is provisional
        until the transaction commits at the public success boundary.
        ``launched_pid`` names the process the selection launched, if any.
        """
        surface = self._execution_surface_id()
        self._establish_exact_binding(surface, resolved=surface, launched_pid=launched_pid)

    @contextlib.contextmanager
    def _attachment_transaction(self) -> Iterator[Dict[str, Any]]:
        """One public target-selection operation, all or nothing.

        Snapshots everything a selection can provisionally change - the exact
        binding, the attachment epoch, the backend's anchor and execution
        binding, the event watcher - and restores all of it unless every
        level reaches its success boundary. Levels nest: the public method
        (``attach``, a selecting ``act``), the command adapter that adds the
        automatic observation, and ``process`` that finalizes and journals
        the response. Each level sets ``txn["committed"] = True`` at its own
        success boundary; a level that exits without doing so - or by any
        exception, ``CancelledError`` and ``KeyboardInterrupt`` included -
        vetoes the whole selection and rolls it back at once, so the failure
        it reports is read over the restored state. Only the outermost level
        commits, and only when nothing vetoed.
        """
        outer = getattr(self, "_attach_txn", None)
        if outer is not None:
            level: Dict[str, Any] = {"committed": False, "nested": True}
            try:
                yield level
            except BaseException:
                self._veto_attachment(outer)
                raise
            if not level["committed"]:
                self._veto_attachment(outer)
            return
        txn: Dict[str, Any] = {
            "committed": False,
            "vetoed": False,
            "snapshot": self._attachment_snapshot(),
        }
        self._attach_txn = txn
        try:
            yield txn
        except BaseException:
            self._attach_txn = None
            self._rollback_attachment(txn["snapshot"])
            raise
        self._attach_txn = None
        if txn["vetoed"] or not txn["committed"]:
            self._rollback_attachment(txn["snapshot"])

    def _veto_attachment(self, txn: Dict[str, Any]) -> None:
        """An inner level failed: the selection is void, restored now."""
        txn["vetoed"] = True
        self._rollback_attachment(txn["snapshot"])

    @staticmethod
    def _selection_succeeded(result: Any) -> bool:
        """A selecting act's own success boundary: ok, and its automatic
        observation (when it ran) was not refused."""
        if not isinstance(result, Mapping) or result.get("status") != "ok":
            return False
        observation = result.get("observation")
        return not (isinstance(observation, Mapping) and observation.get("status") == "refused")

    def _attachment_snapshot(self) -> Dict[str, Any]:
        backend = self.backend
        watcher = getattr(self, "_event_watcher", None)
        return {
            "binding": copy.deepcopy(getattr(self, "_exact_native_binding", None)),
            "epoch": int(getattr(self, "_attachment_epoch", 0)),
            "paired": getattr(self, "_paired_binding", None),
            "anchor": getattr(backend, "_exact_native_anchor", None),
            "backend": self._backend_binding_state(),
            "watcher": watcher,
            "watcher_active": bool(watcher is not None and getattr(watcher, "active", False)),
        }

    def _rollback_attachment(self, snapshot: Dict[str, Any]) -> None:
        """Restore a pre-selection snapshot; never raises; idempotent (the
        watcher it re-establishes becomes the snapshot's, so a second
        rollback of the same transaction retires nothing)."""
        self._exact_native_binding = copy.deepcopy(snapshot["binding"])
        self._attachment_epoch = snapshot["epoch"]
        self._paired_binding = snapshot["paired"]
        backend = self.backend
        try:
            backend._exact_native_anchor = snapshot["anchor"]
        except Exception:
            pass
        # A provisional watcher (B's) is retired explicitly: ensuring alone
        # would return early because *a* watcher is active.
        if getattr(self, "_event_watcher", None) is not snapshot["watcher"]:
            try:
                self._retire_event_stream()
            except Exception:
                pass
        self._restore_backend_binding(snapshot["backend"])
        current = getattr(self, "_event_watcher", None)
        if snapshot["watcher_active"] and (
            current is None or not getattr(current, "active", False)
        ):
            try:
                self._ensure_event_stream()
            except Exception:
                pass
        snapshot["watcher"] = getattr(self, "_event_watcher", None)
