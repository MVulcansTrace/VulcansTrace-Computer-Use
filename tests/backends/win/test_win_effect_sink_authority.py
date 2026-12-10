"""The Windows effect sinks that ran outside the shared guard.

Four Windows sites producing a real effect with no
operation grant in force, or before the guard could refuse:

- ``activation._foreground_receipt`` restored the foreground with a bare
  ``SetForegroundWindow``. It is now an owned ``focus.activate`` cleanup:
  admitted only when this operation's activation took the focus (the
  activation permit acquired ``focus:<before>`` with the foreground it
  settled on) and nobody has moved it since; otherwise withheld and
  reported. The acquisition is proven only for state the activation caused,
  and every retry dispatch is admitted afresh.
- ``owned_process._guard_foreground`` restored it from a thread that outlives
  the ``launch`` operation. No grant can be in force there (a grant is
  consumed when its operation ends), so the thread now observes and reports
  theft and restores nothing.
- the ``VK_NONAME`` foreground-eligibility leg presented no material, so the
  grant's ``foreground_key`` binding was never checked at the sink.

The EM_SETSEL site lives in ``test_native_text.py`` beside the combo
harness. Every test here drives the shipped sink with a fake ``user32`` and
asserts on the primitive calls it made - never on a guard having been
reached.
"""
from __future__ import annotations

import ctypes
import threading
import types
from collections.abc import Callable

import pytest

from src.backends.win import _helpers as win_helpers
from src.backends.win import activation as act_mod
from src.backends.win import owned_process
from src.backends.win.owned_process import WindowsOwnedProcessTree
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError
from src.platform.dispatch_scope import YES
from tests.authority_helpers import best_effort_operation

ACTIVATION_PRIMITIVE = "uia.IApplicationActivationManager.ActivateApplication"


# ── activation: foreground restoration is an owned focus cleanup ────────────


class FakeUser32:
    """The two user32 entry points ``_foreground_receipt`` reaches."""

    def __init__(self, foreground: int) -> None:
        self.foreground = foreground
        self.set_foreground_calls: list[int] = []

    def SetForegroundWindow(self, hwnd: ctypes.c_void_p) -> int:
        target = int(hwnd.value or 0)
        self.set_foreground_calls.append(target)
        self.foreground = target
        return 1


@pytest.fixture
def user32(monkeypatch: pytest.MonkeyPatch) -> FakeUser32:
    fake = FakeUser32(foreground=200)
    monkeypatch.setattr(act_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr(act_mod, "_user32", fake, raising=False)
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: fake.foreground)
    monkeypatch.setattr(act_mod.time, "sleep", lambda _seconds: None)
    return fake


def _activation_took_focus(before: int, settled: int) -> authority.EffectPermit:
    """What ``activate()`` records once its primitive dispatched and the
    foreground it settled on belongs to the activated process."""
    permit = win_helpers._dispatch_leg(YES, ACTIVATION_PRIMITIVE, detail="aumid activation")
    assert permit is not None
    permit.acquired("focus", before, state={"foreground": settled})
    return permit


def test_activation_restoration_refuses_without_a_grant(user32: FakeUser32) -> None:
    """The bare loop sent SetForegroundWindow four times with no
    operation in force. Nothing is sent now, and the receipt says why."""
    receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == []
    assert receipt["restoration_attempts"] == 0
    assert receipt["restoration_successes"] == 0
    assert receipt["final"] == 200
    assert receipt["restored"] is False
    assert receipt["restoration_withheld"]["code"] == authority.AUTHORITY_MISSING


def test_activation_restoration_is_an_owned_focus_cleanup(user32: FakeUser32) -> None:
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100]
    assert receipt["restoration_attempts"] == 1
    assert receipt["restoration_successes"] == 1
    assert receipt["final"] == 100
    assert receipt["restored"] is True
    assert "restoration_withheld" not in receipt
    cleanup = [e for e in context.execution.effects if e.role == authority.CLEANUP]
    assert [(e.kind, e.resource, e.outcome, e.detail) for e in cleanup] == [
        (
            authority.FOCUS_ACTIVATE,
            "focus:100",
            authority.APPLIED,
            "win32.SetForegroundWindow:activation foreground restoration",
        )
    ]
    assert context.execution.owned["focus:100"]["released"] is True


def test_activation_restoration_retries_only_until_the_foreground_is_back(
    user32: FakeUser32,
) -> None:
    """Windows may refuse the first request (foreground lock); each retry is
    its own admission of the same cleanup - one ledger row per dispatch - and
    the retries stop once the reading agrees."""
    refusals = {"left": 2}

    def set_foreground(hwnd: ctypes.c_void_p) -> int:
        user32.set_foreground_calls.append(int(hwnd.value or 0))
        if refusals["left"]:
            refusals["left"] -= 1
            return 0
        user32.foreground = int(hwnd.value or 0)
        return 1

    user32.SetForegroundWindow = set_foreground  # type: ignore[method-assign]
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100, 100, 100]
    assert receipt["restoration_attempts"] == 3
    assert receipt["restoration_successes"] == 1
    assert receipt["restored"] is True
    cleanup = [e for e in context.execution.effects if e.role == authority.CLEANUP]
    assert [(e.resource, e.outcome) for e in cleanup] == [
        ("focus:100", authority.APPLIED)
    ] * 3
    assert context.execution.owned["focus:100"]["released"] is True


def test_activation_restoration_withheld_when_the_activation_never_took_the_focus(
    user32: FakeUser32,
) -> None:
    """The grant lists the cleanup, the primitive dispatched, but nothing
    proved the focus moved because of it: ownership is never assumed."""
    with best_effort_operation("activate") as context:
        win_helpers._dispatch_leg(YES, ACTIVATION_PRIMITIVE, detail="aumid activation")
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == []
    assert receipt["restored"] is False
    assert receipt["restoration_attempts"] == 0
    assert receipt["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED
    assert all(e.role != authority.CLEANUP for e in context.execution.effects)


def test_activation_restoration_withheld_when_another_actor_moved_the_focus(
    user32: FakeUser32,
) -> None:
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        user32.foreground = 300  # a third window came to the front meanwhile
        receipt = act_mod._foreground_receipt(100, [200, 300])

    assert user32.set_foreground_calls == []
    assert receipt["final"] == 300
    assert receipt["restored"] is False
    assert receipt["restoration_withheld"]["code"] == authority.CLEANUP_OWNERSHIP_LOST
    assert context.execution.owned["focus:100"]["released"] is False


def test_activation_restoration_withheld_under_a_grant_that_lists_no_focus_cleanup(
    user32: FakeUser32,
) -> None:
    """A resource acquired under an operation whose grant enumerates no
    focus cleanup cannot be restored by it: the listing is checked, not
    just the ownership."""
    with best_effort_operation("close_launch") as context:
        permit = win_helpers._dispatch_leg(YES, "win32.PostMessageW", detail="WM_CLOSE")
        assert permit is not None
        permit.acquired("focus", 100, state={"foreground": 200})
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == []
    assert receipt["restoration_withheld"]["code"] == authority.AUTHORITY_EFFECT_UNLISTED
    assert all(e.role != authority.CLEANUP for e in context.execution.effects)


def test_activation_restoration_is_not_attempted_when_the_foreground_never_moved(
    user32: FakeUser32,
) -> None:
    user32.foreground = 100
    receipt = act_mod._foreground_receipt(100, [])

    assert user32.set_foreground_calls == []
    assert receipt["restored"] is True
    assert receipt["restoration_attempts"] == 0
    assert "restoration_withheld" not in receipt


def test_activation_restoration_is_consumed_once(user32: FakeUser32) -> None:
    """The failure path and the success path can never both restore under
    one acquisition: the second attempt finds the cleanup consumed."""
    with best_effort_operation("activate"):
        _activation_took_focus(100, 200)
        first = act_mod._foreground_receipt(100, [200])
        user32.foreground = 200
        second = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100]
    assert first["restored"] is True
    assert second["restored"] is False
    assert second["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED


def _windows_refuses_the_first(
    user32: FakeUser32, count: int, *, meanwhile: Callable[[], None] | None = None
) -> None:
    """Windows keeps the foreground lock closed for the first ``count``
    requests: the call returns 0 and moves nothing. ``meanwhile`` runs as each
    refused call returns, standing for whatever the rest of the desktop does
    in that moment. Later requests succeed."""

    def set_foreground(hwnd: ctypes.c_void_p) -> int:
        user32.set_foreground_calls.append(int(hwnd.value or 0))
        if len(user32.set_foreground_calls) <= count:
            if meanwhile is not None:
                meanwhile()
            return 0
        user32.foreground = int(hwnd.value or 0)
        return 1

    user32.SetForegroundWindow = set_foreground  # type: ignore[method-assign]


def test_activation_restoration_retry_is_withheld_when_another_actor_took_the_foreground(
    user32: FakeUser32,
) -> None:
    """Every dispatch is its own admission, decided on a
    fresh reading. The foreground lock refuses the first request and a third
    window comes to the front before the retry: the retry is withheld, so
    nothing is ever sent over the third actor's window."""
    _windows_refuses_the_first(
        user32, 4, meanwhile=lambda: setattr(user32, "foreground", 300)
    )
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100]
    assert user32.foreground == 300
    assert receipt["restoration_attempts"] == 1
    assert receipt["restoration_successes"] == 0
    assert receipt["final"] == 300
    assert receipt["restored"] is False
    assert receipt["restoration_withheld"]["code"] == authority.CLEANUP_OWNERSHIP_LOST
    cleanup = [e for e in context.execution.effects if e.role == authority.CLEANUP]
    assert [(e.resource, e.outcome) for e in cleanup] == [("focus:100", authority.APPLIED)]
    assert context.execution.owned["focus:100"]["released"] is False


def test_activation_restoration_retry_is_withheld_once_the_grant_has_lapsed(
    user32: FakeUser32, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Authority is decided per dispatch, not once per loop. The grant's
    lifetime ends between the first request and the retry (queue delay never
    extends a deadline): the retry is refused before it is sent."""
    real_time = authority.time
    lapsed = {"now": False}
    clock = types.SimpleNamespace(
        **{k: v for k, v in vars(real_time).items() if not k.startswith("__")}
    )
    clock.time = lambda: real_time.time() + (10_000.0 if lapsed["now"] else 0.0)
    monkeypatch.setattr(authority, "time", clock)
    _windows_refuses_the_first(user32, 4, meanwhile=lambda: lapsed.update(now=True))
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        receipt = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100]
    assert receipt["restoration_attempts"] == 1
    assert receipt["restored"] is False
    assert receipt["restoration_withheld"]["code"] == authority.AUTHORITY_EXPIRED
    cleanup = [e for e in context.execution.effects if e.role == authority.CLEANUP]
    assert [(e.resource, e.outcome) for e in cleanup] == [("focus:100", authority.APPLIED)]


def test_activation_restoration_gives_up_after_four_refused_requests(
    user32: FakeUser32,
) -> None:
    """The retries are bounded, each dispatch is one admitted effect, and the
    cleanup is consumed once the attempts are spent: a later receipt under the
    same operation sends nothing more."""
    _windows_refuses_the_first(user32, 99)
    with best_effort_operation("activate") as context:
        _activation_took_focus(100, 200)
        first = act_mod._foreground_receipt(100, [200])
        second = act_mod._foreground_receipt(100, [200])

    assert user32.set_foreground_calls == [100, 100, 100, 100]
    assert first["restoration_attempts"] == 4
    assert first["restoration_successes"] == 0
    assert first["restored"] is False
    assert "restoration_withheld" not in first
    cleanup = [e for e in context.execution.effects if e.role == authority.CLEANUP]
    assert [(e.resource, e.outcome) for e in cleanup] == [
        ("focus:100", authority.APPLIED)
    ] * 4
    assert second["restoration_attempts"] == 0
    assert second["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED


# ── owned process: the focus guard observes and reports, never restores ─────


class GuardUser32:
    """What ``_guard_foreground`` reads, plus the primitive it must not call."""

    def __init__(self, *, foreground: int, owner_pid: int) -> None:
        self.foreground = foreground
        self.owner_pid = owner_pid
        self.set_foreground_calls: list[int] = []

    def GetForegroundWindow(self) -> int:
        return self.foreground

    def GetWindowThreadProcessId(self, _hwnd: ctypes.c_void_p, pid_ref: object) -> int:
        pid_ref._obj.value = self.owner_pid  # type: ignore[attr-defined]
        return 1

    def IsWindow(self, _hwnd: ctypes.c_void_p) -> int:
        return 1

    def SetForegroundWindow(self, hwnd: ctypes.c_void_p) -> int:
        self.set_foreground_calls.append(int(hwnd.value or 0))
        return 1


def _guarded_tree(
    monkeypatch: pytest.MonkeyPatch, user32: GuardUser32, *, stop_after: int
) -> WindowsOwnedProcessTree:
    tree = object.__new__(WindowsOwnedProcessTree)
    tree._user32 = user32
    tree._closed = False
    tree.foreground_before = 500
    tree._focus_guard_stop = threading.Event()
    finished = threading.Thread(target=lambda: None)
    finished.start()
    finished.join()
    tree._focus_guard_thread = finished
    tree._activation_allowed = False
    tree._foreground_theft_observed = False
    tree._foreground_theft_hwnd = 0
    polls = {"n": 0}

    def process_ids() -> list[int]:
        polls["n"] += 1
        if polls["n"] >= stop_after:
            tree._focus_guard_stop.set()
        return [7100]

    tree.process_ids = process_ids  # type: ignore[method-assign]
    monkeypatch.setattr(owned_process, "_WAIT_TIMEOUT_SECONDS", 0.0)
    return tree


def test_focus_guard_reports_theft_by_the_owned_tree_and_restores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The thread called SetForegroundWindow(restore) with no grant
    in force - after the launch operation had ended. It now records the
    theft for the receipt and sends nothing."""
    user32 = GuardUser32(foreground=800, owner_pid=7100)
    tree = _guarded_tree(monkeypatch, user32, stop_after=3)

    tree._guard_foreground()

    assert user32.set_foreground_calls == []
    assert tree._foreground_theft_observed is True
    assert tree._foreground_theft_hwnd == 800
    assert tree._focus_guard_receipt() == {
        "active": False,
        "activation_allowed": False,
        "foreground_theft_observed": True,
        "foreground_theft_hwnd": 800,
        "restoration": "withheld",
        "restoration_withheld_reason": "no_operation_grant",
    }


def test_focus_guard_ignores_a_foreign_foreground(monkeypatch: pytest.MonkeyPatch) -> None:
    user32 = GuardUser32(foreground=800, owner_pid=4242)
    tree = _guarded_tree(monkeypatch, user32, stop_after=3)

    tree._guard_foreground()

    assert user32.set_foreground_calls == []
    assert tree._foreground_theft_observed is False
    assert tree._foreground_theft_hwnd == 0


def test_focus_guard_sends_nothing_even_inside_a_launch_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even while the launch grant is still open the observer restores
    nothing: there is no path from the thread to the primitive at all."""
    user32 = GuardUser32(foreground=800, owner_pid=7100)
    tree = _guarded_tree(monkeypatch, user32, stop_after=3)

    with best_effort_operation("launch", request={"exe": "C:/apps/tool.exe"}) as context:
        tree._guard_foreground()

    assert user32.set_foreground_calls == []
    assert tree._foreground_theft_observed is True
    assert context.execution.effects == []


# ── owned process: the VK_NONAME leg is bound to the grant's key ────────────


class KeyUser32:
    def __init__(self) -> None:
        self.keybd_events: list[tuple[int, int, int, int]] = []

    def keybd_event(self, vk: int, scan: int, flags: int, extra: int) -> None:
        self.keybd_events.append((vk, scan, flags, extra))


def test_vk_noname_leg_presents_the_grants_foreground_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """The leg carried no material, so the ``foreground_key`` the
    launch grant binds was never compared at the sink."""
    user32 = KeyUser32()
    with best_effort_operation("launch", request={"exe": "C:/apps/tool.exe"}) as context:
        owned_process._revoke_foreground_eligibility(user32)

    assert user32.keybd_events == [
        (owned_process._VK_NONAME, 0, 0, 0),
        (owned_process._VK_NONAME, 0, owned_process._KEYEVENTF_KEYUP, 0),
    ]
    (effect,) = context.execution.effects
    assert effect.kind == authority.KEYBOARD_KEY
    assert effect.role == authority.PREPARATION
    assert effect.material == {"key": authority.FOREGROUND_LOCK_KEY}
    assert effect.outcome == authority.APPLIED


def test_vk_noname_leg_refuses_without_a_grant() -> None:
    user32 = KeyUser32()
    with pytest.raises(AuthorityRefusedError) as info:
        owned_process._revoke_foreground_eligibility(user32)
    assert info.value.code == authority.AUTHORITY_MISSING
    assert user32.keybd_events == []


def test_vk_noname_leg_refuses_under_a_grant_that_binds_no_key() -> None:
    """``close_launch`` lists no keyboard effect at all; the sink refuses
    before the first keybd_event."""
    user32 = KeyUser32()
    with best_effort_operation("close_launch") as context:
        with pytest.raises(AuthorityRefusedError) as info:
            owned_process._revoke_foreground_eligibility(user32)
    assert info.value.code == authority.AUTHORITY_EFFECT_UNLISTED
    assert user32.keybd_events == []
    assert context.execution.effects == []


def test_vk_noname_leg_refuses_a_key_the_grant_did_not_bind() -> None:
    """The material comparison is real: the same leg presenting another
    key under the same launch grant is an argument mismatch."""
    with best_effort_operation("launch", request={"exe": "C:/apps/tool.exe"}) as context:
        with pytest.raises(AuthorityRefusedError) as info:
            win_helpers._dispatch_leg(
                YES,
                "win32.keybd_event",
                detail="VK_NONAME foreground-eligibility revocation",
                material={"key": "F5"},
            )
    assert info.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert context.execution.effects == []
