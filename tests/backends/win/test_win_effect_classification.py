"""Exact classification and unavoidable guarding of the Windows/SDK sinks.

The method->kind table is
exact, native keyboard is global input (refused under exact), provider-reply
kinds are never auto-applied, and the clipboard/launch sinks refuse before
any subprocess without an admitted operation.
"""

from __future__ import annotations

import dataclasses
import io
import subprocess
import sys
import types

import pytest

from src.discover import win as discover_win
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError
from src.sdk import transactional_transfer as ttx
from src.sdk.transactional_transfer import ClipboardSnapshot, SystemClipboardBridge
from src.session_authority import admit_standalone
from tests.authority_helpers import best_effort_operation

from src.backends.win import WinBackend
from src.backends.win import _helpers as win_helpers


# ── 1. exact method → kind table ─────────────────────────────────────────────


def test_effect_kind_table_is_exact():
    """Native keyboard primitives classify as keyboard (global input), and
    an unknown method name refuses instead of inheriting a kind."""
    assert win_helpers._effect_kind_for("win32.SendInput.keyboard") == "keyboard.key"
    assert win_helpers._effect_kind_for("win32.keybd_event") == "keyboard.key"
    assert win_helpers._effect_kind_for("win32.WM_SETTEXT") == "uia.value"
    assert win_helpers._effect_kind_for("uia.SetFocus") == "uia.focus"
    assert win_helpers._effect_kind_for("pyautogui.typewrite") == "keyboard.text"
    assert win_helpers._effect_kind_for("pyautogui.click") == "pointer.button"
    assert win_helpers._effect_kind_for("win32.SendInput.mouse") == "pointer.button"
    with pytest.raises(AuthorityRefusedError) as info:
        win_helpers._effect_kind_for("win32.SendInput.both")
    assert info.value.code == authority.AUTHORITY_EFFECT_UNLISTED
    with pytest.raises(AuthorityRefusedError) as info:
        win_helpers._effect_kind_for("win32.SomethingNew")
    assert info.value.code == authority.AUTHORITY_EFFECT_UNLISTED


# ── 2. exact mode refuses the global keyboard route ──────────────────────────


def test_sendinput_keyboard_refuses_under_exact_mode():
    """A grant relabelled exact (no qualified route) refuses the global
    keyboard primitive before any effect is recorded."""
    operation = admit_standalone("launch", {"mode": "best_effort"}, authority.GrantLedger())
    assert operation.context is not None
    operation.context.grant = dataclasses.replace(operation.context.grant, mode="exact")
    with authority.executing(operation.context):
        with pytest.raises(AuthorityRefusedError) as info:
            win_helpers._dispatch_leg(True, "win32.SendInput.keyboard")
    assert info.value.code in ("route_unqualified", "authority_route_mismatch")
    # The refusal happened before the sink: no effect row, nothing applied.
    assert operation.context.execution.effects == []


def test_dispatch_leg_records_keyboard_key_under_best_effort():
    with best_effort_operation("act", action_type="press_key") as context:
        win_helpers._dispatch_leg(True, "win32.SendInput.keyboard",
                                  detail="press_key", material={"key": "ctrl+a"})
    effects = context.execution.effects
    assert [e.kind for e in effects] == ["keyboard.key"]
    assert effects[0].outcome == "applied"
    assert effects[0].material == {"key": "ctrl+a"}


# ── 3. provider-reply kinds are never auto-applied on return ─────────────────


def test_provider_reply_kind_is_only_acknowledged_by_the_reply():
    with best_effort_operation("act", action_type="toggle") as context:
        win_helpers._dispatch_leg(True, "uia.TogglePattern.Toggle")
    (effect,) = context.execution.effects
    # No interpreted reply: the return of the call is not evidence.
    assert effect.kind == "uia.invoke"
    assert effect.outcome == authority.MAY_HAVE_APPLIED
    assert effect.cause == "provider_reply_not_interpreted"

    with best_effort_operation("act", action_type="toggle") as context:
        win_helpers._dispatch_leg(True, "uia.TogglePattern.Toggle", provider_ack=False)
    (effect,) = context.execution.effects
    assert effect.outcome == authority.NOT_APPLIED
    assert effect.cause == "provider_declined"

    with best_effort_operation("act", action_type="toggle") as context:
        win_helpers._dispatch_leg(True, "uia.TogglePattern.Toggle", provider_ack=True)
    (effect,) = context.execution.effects
    assert effect.outcome == authority.APPLIED


def test_guarded_leg_applies_dispatch_only_after_the_primitive():
    """The guard runs before the body and the record advances only once the
    body returned; a refusal inside leaves the effect may_have_applied."""
    with best_effort_operation("act", action_type="press_key") as context:
        with win_helpers._guarded_leg("win32.SendInput.keyboard", detail="press_key") as permit:
            assert context.execution.effects[-1].outcome == authority.NOT_APPLIED
            permit.applied()
    (effect,) = context.execution.effects
    assert effect.outcome == authority.APPLIED

    with best_effort_operation("act", action_type="press_key") as context:
        with pytest.raises(RuntimeError, match="primitive failed"):
            with win_helpers._guarded_leg("win32.SendInput.keyboard"):
                raise RuntimeError("primitive failed")
    (effect,) = context.execution.effects
    assert effect.outcome == authority.MAY_HAVE_APPLIED


# ── 4. SDK clipboard bridge refuses without an admitted operation ────────────


@pytest.fixture
def _no_subprocess(monkeypatch):
    """Record every subprocess attempt instead of running one."""
    attempts: list = []

    class _FakeProc:
        def __init__(self):
            self.stdin = io.StringIO()

    monkeypatch.setattr(ttx.shutil, "which", lambda name: f"/fake/{name}")
    monkeypatch.setattr(ttx.subprocess, "run",
                        lambda *a, **k: attempts.append(("run", a))
                        or types.SimpleNamespace(returncode=0, stdout=b""))
    monkeypatch.setattr(ttx.subprocess, "Popen",
                        lambda *a, **k: attempts.append(("popen", a)) or _FakeProc())
    return attempts


def test_bridge_write_refuses_without_grant_and_spawns_nothing(_no_subprocess):
    bridge = SystemClipboardBridge()
    with pytest.raises(AuthorityRefusedError) as info:
        bridge.write("wslg", "secret token")
    assert info.value.code == authority.AUTHORITY_MISSING
    assert _no_subprocess == []
    with pytest.raises(AuthorityRefusedError):
        bridge.clear("wslg")
    assert _no_subprocess == []


def test_bridge_write_records_value_and_ownership(_no_subprocess):
    with best_effort_operation("act", action_type="enter_text") as context:
        SystemClipboardBridge().write("wslg", "operation text")
    (effect,) = (e for e in context.execution.effects if e.kind == authority.CLIPBOARD_WRITE)
    assert effect.outcome == authority.APPLIED
    assert effect.material == {"text": "operation text"}
    owned = context.execution.owned_resources("clipboard")
    assert set(owned) == {"clipboard:clipboard"}
    assert owned["clipboard:clipboard"]["state"] == "operation text"


def test_bridge_clear_is_owned_cleanup_only(_no_subprocess):
    bridge = SystemClipboardBridge()
    # Without ownership this execution has nothing it may release, and the
    # clearing subprocess never runs.
    with best_effort_operation("act", action_type="enter_text"):
        with pytest.raises(AuthorityRefusedError) as info:
            bridge.clear("wslg")
        assert info.value.code == authority.CLEANUP_UNAUTHORIZED
    assert _no_subprocess == []
    # With ownership (and the clipboard still holding what we wrote) the
    # clear runs and the resource is released.
    with best_effort_operation("act", action_type="enter_text") as context:
        bridge.write("wslg", "held value")
        monkey_read = ClipboardSnapshot(format="text/plain", text="held value")
        bridge.read = lambda platform: monkey_read
        bridge.clear("wslg")
    row = context.execution.owned_resources("clipboard")
    assert row == {}
    released = context.execution.owned
    assert released["clipboard:clipboard"]["released"] is True


def test_bridge_clear_windows_runs_powershell_under_ownership(_no_subprocess):
    bridge = SystemClipboardBridge()
    with best_effort_operation("act", action_type="enter_text") as context:
        bridge.write("windows", "held value")
        monkey_read = ClipboardSnapshot(format="text/plain", text="held value")
        bridge.read = lambda platform: monkey_read
        bridge.clear("windows")
    clear_runs = [
        args[0] for kind, args in _no_subprocess
        if kind == "run" and any("Clear()" in str(part) for part in args[0])
    ]
    assert clear_runs, "the powershell Clipboard::Clear never ran"
    assert context.execution.owned["clipboard:clipboard"]["released"] is True
    # The cleanup row and the fresh write both appear in the ledger.
    kinds = [e.kind for e in context.execution.effects]
    assert kinds.count(authority.CLIPBOARD_RESTORE) == 1
    assert kinds.count(authority.CLIPBOARD_WRITE) == 1


# ── 5. discovery launch refuses before Popen ─────────────────────────────────


def test_discover_launch_refuses_before_popen(monkeypatch):
    def fail_popen(*args, **kwargs):
        raise AssertionError("Popen must not run without an admitted operation")

    monkeypatch.setattr(discover_win.subprocess, "Popen", fail_popen)
    with pytest.raises(AuthorityRefusedError) as info:
        discover_win._launch_and_get_pid("C:\\apps\\tool.exe", 0)
    assert info.value.code == authority.AUTHORITY_MISSING


def test_discover_launch_runs_under_admitted_operation(monkeypatch):
    launched = []

    class _Proc:
        def __init__(self):
            self.pid = 4242

    monkeypatch.setattr(discover_win.subprocess, "Popen",
                        lambda cmd: launched.append(cmd) or _Proc())
    with best_effort_operation("launch") as context:
        pid = discover_win._launch_and_get_pid("C:\\apps\\tool.exe", 0)
    assert pid == 4242
    (effect,) = context.execution.effects
    assert effect.kind == authority.PROCESS_LAUNCH
    assert effect.outcome == authority.APPLIED
    assert effect.material == {"exe": "C:\\apps\\tool.exe"}


# ── 6. the UIA clip.exe fallback writes are guarded clipboard effects ────────


def test_uia_set_text_clipboard_write_is_guarded_and_owned(monkeypatch):
    calls = {"run": 0}

    def fake_run(args, **kwargs):
        calls["run"] += 1
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.hotkey = lambda *keys: None
    pyautogui_stub.typewrite = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None
    monkeypatch.setattr(backend, "_find_control", lambda **_: object())
    monkeypatch.setattr(backend, "_coord_click", lambda *_: None)
    monkeypatch.setattr("time.sleep", lambda _: None)

    with best_effort_operation("act", action_type="enter_text") as context:
        method = backend.set_text(text="wörld", automation_id="x")

    assert method == "type"
    assert calls["run"] == 1
    (clipboard,) = (e for e in context.execution.effects if e.kind == authority.CLIPBOARD_WRITE)
    assert clipboard.outcome == authority.APPLIED
    assert clipboard.material == {"text": "wörld"}
    owned = context.execution.owned_resources("clipboard")
    assert owned["clipboard:clipboard"]["state"] == "wörld"
    # Every keyboard primitive of the tier is its own guarded leg now.
    keys = [e.material.get("key") for e in context.execution.effects if e.kind == "keyboard.key"]
    assert keys == ["ctrl+a", "ctrl+v"]
