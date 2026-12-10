"""A Windows attachment never passes to another window when its window closes.

No Windows attachment holds an exact native binding (``src/session_exact_binding.py`` anchors only an X11 XID it can
probe), so the backend's adopted window is the attachment itself. Previously a closed attached window was
replaced by whatever ``_sync_active_window`` found next - the focused window of the same process, else "the first
normal window" of its inventory - on the next ``observe`` (adopted without activation), ``recover`` or act refresh
(adopted and activated), and the next click was invoked there.

``DesktopSession`` runs over the real Windows backend - ``WindowMixin.switch_window``/``_bind_window``/``list_windows``,
the UIA click route, ``_native_activate_window`` over a fake ``user32`` - and every request crosses the Windows
companion's own transport (``serve_jsonl`` over an ``InProcessClient``), as in ``test_attach_title_constraint.py``.
Only the UIA controls, ``user32`` and host reads stand in; a destroyed window's element raises on every read, as a
real element does. The world records whose button each effect invoked and every activation primitive.
"""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional, TextIO, cast

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.sdk.client import InProcessClient, serve_jsonl  # noqa: E402
from src.session import DesktopSession  # noqa: E402

#: The attached editor A, its same-process sibling S (listed FIRST, so a "first normal window" guess picks it), an
#: unrelated application U, and two dialogs of the editor process: D owned by A, M owned by nobody.
S, A, U, D, M = 2360410, 2099592, 6030424, 2491100, 2555904
EDITOR, OTHER = 13960, 16780
ACTIVATION = ("SetActive", "BringWindowToTop", "SetForegroundWindow")

Step = Dict[str, Any] | Callable[[], None]


class _Destroyed(RuntimeError):
    """What a destroyed window's UIA element raises on every read."""


class _Window:
    """A staged top-level ``uiautomation.Control`` with one "SaveBtn"; destroyed, every read raises."""

    ControlTypeName = "WindowControl"
    ClassName = "WindowsForms10.Window.8.app.0.test"
    AutomationId = ""
    HasKeyboardFocus = False

    def __init__(self, w: SimpleNamespace, hwnd: int, pid: int, title: str, modal: bool) -> None:
        self._w, self._hwnd, self._pid, self._title, self._modal = w, hwnd, pid, title, modal
        self.closed = False
        self._save = _SaveButton(w, self)

    def _alive(self) -> None:
        if self.closed:
            raise _Destroyed(f"UIA element of window {self._hwnd} is not available")

    @property
    def NativeWindowHandle(self) -> int:
        self._alive()
        return self._hwnd

    @property
    def ProcessId(self) -> int:
        self._alive()
        return self._pid

    @property
    def Name(self) -> str:
        self._alive()
        return self._title

    @property
    def BoundingRectangle(self) -> Any:
        self._alive()
        return SimpleNamespace(left=100, top=100, right=688, bottom=513)

    def GetChildren(self) -> List[Any]:
        self._alive()
        return [self._save]

    def GetWindowPattern(self) -> Any:
        if not self._modal:
            raise RuntimeError("no WindowPattern")
        return SimpleNamespace(IsModal=True)

    def GetRuntimeId(self) -> List[int]:
        self._alive()
        return [42, self._hwnd]

    def SetActive(self, waitTime: float = 0) -> bool:
        self._alive()
        self._w.primitives.append(("SetActive", self._hwnd))
        self._w.foreground = self._hwnd
        return True

    def SetFocus(self) -> bool:
        self._alive()
        self._w.primitives.append(("SetFocus", self._hwnd))
        return True

    def SendKeys(self, keys: str, *args: Any, **kwargs: Any) -> None:
        """``{Alt}{F4}`` closes the window, as an application answering it does."""
        self._alive()
        if keys == "{Alt}{F4}":
            close(self._w, self._hwnd, self._w.focus_after_close.get(self._hwnd))


class _SaveButton:
    Name, AutomationId, ControlTypeName, ClassName = "Save", "SaveBtn", "ButtonControl", "Button"
    IsEnabled, IsOffscreen, HasKeyboardFocus, NativeWindowHandle = True, False, False, 0

    def __init__(self, w: SimpleNamespace, owner: _Window) -> None:
        self._w, self._owner = w, owner
        self.BoundingRectangle = SimpleNamespace(left=120, top=400, right=200, bottom=430)

    @property
    def ProcessId(self) -> int:
        self._owner._alive()
        return self._owner._pid

    @property
    def RuntimeId(self) -> List[int]:
        return [42, self._owner._hwnd, 7]

    def GetRuntimeId(self) -> List[int]:
        self._owner._alive()
        return [42, self._owner._hwnd, 7]

    def GetChildren(self) -> List[Any]:
        return []

    def GetInvokePattern(self) -> Any:
        def invoke() -> None:
            self._owner._alive()
            self._w.invoked.append(self._owner._hwnd)
        return SimpleNamespace(Invoke=invoke)

    def GetSelectionItemPattern(self) -> None:
        return None

    def GetTogglePattern(self) -> None:
        return None

    def GetPattern(self, _pattern_id: Any) -> None:
        return None


class _Fn:
    def __init__(self, call: Callable[..., Any]) -> None:
        self._call, self.argtypes, self.restype = call, None, None

    def __call__(self, *args: Any) -> Any:
        return self._call(*args)


class _NtOs:
    name = "nt"

    def __getattr__(self, attr: str) -> Any:
        return getattr(os, attr)


class _Host(WinBackend):
    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((8, 8, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


def add(w: SimpleNamespace, hwnd: int, pid: int, title: str, owner: Optional[int] = None, modal: bool = False) -> None:
    w.windows[hwnd] = _Window(w, hwnd, pid, title, modal)
    if owner is not None:
        w.owners[hwnd] = owner
    w.session._windows_inventory_ts = 0.0


def close(w: SimpleNamespace, hwnd: int, focus: Optional[int]) -> None:
    w.windows.pop(hwnd).closed = True
    if focus is not None:
        w.foreground = focus
    w.session._windows_inventory_ts = 0.0


def focus(w: SimpleNamespace, hwnd: int) -> None:
    w.foreground = hwnd
    w.session._windows_inventory_ts = 0.0


@pytest.fixture
def world(tmp_path: Path, monkeypatch: Any) -> Iterator[SimpleNamespace]:
    w = SimpleNamespace(primitives=[], invoked=[], windows={}, owners={}, foreground=None, focus_after_close={})

    def user32_call(name: str, moves_foreground: bool) -> _Fn:
        def call(hwnd: Any, *_rest: Any) -> bool:
            handle = int(getattr(hwnd, "value", hwnd))
            w.primitives.append((name, handle))
            if handle not in w.windows:
                return False
            if moves_foreground:
                w.foreground = handle
            return True
        return _Fn(call)

    user32 = SimpleNamespace(
        IsIconic=_Fn(lambda _hwnd: False),
        ShowWindow=user32_call("ShowWindow", False),
        BringWindowToTop=user32_call("BringWindowToTop", False),
        SetForegroundWindow=user32_call("SetForegroundWindow", True),
    )
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])
    monkeypatch.setattr(win_helpers, "os", _NtOs())
    monkeypatch.setattr(win_helpers.ctypes, "windll", SimpleNamespace(user32=user32), raising=False)
    monkeypatch.setattr(win_helpers, "_native_foreground_window", lambda: w.foreground)
    monkeypatch.setattr(win_helpers, "_native_owner_window", lambda hwnd: w.owners.get(int(hwnd)))
    monkeypatch.setattr(win_helpers, "_native_process_name", lambda _pid: "RequalEditor.exe")
    monkeypatch.setattr(win_helpers, "_native_window_class", lambda _hwnd: _Window.ClassName)
    host = _Host()
    host.uia = SimpleNamespace(GetRootControl=lambda: SimpleNamespace(GetChildren=lambda: list(w.windows.values())))
    # An unreadable display model: a coordinate fallback is refused before any pointer input.
    host._capture_broker = SimpleNamespace(refresh_display_model=lambda: None, display_model=None, close=lambda: None)
    w.host = host
    w.session = DesktopSession(host, tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(w.session, "_update_topology_guard", lambda *, force=False: False)
    for hwnd, pid, title in ((S, EDITOR, "Doc B - Editor"), (A, EDITOR, "Doc A - Editor"), (U, OTHER, "Terminal")):
        add(w, hwnd, pid, title)
    yield w
    if not w.session.closed:
        w.session.close()


def serve(w: SimpleNamespace, *steps: Step) -> List[Dict[str, Any]]:
    """Requests through the companion's own transport, world changes between them; one wire frame per request."""
    out = io.StringIO()

    def lines() -> Iterator[str]:
        for index, step in enumerate(steps):
            if callable(step):
                step()
            else:
                yield json.dumps({"id": f"r{index}", **step}) + "\n"

    serve_jsonl(InProcessClient(w.session), cast(TextIO, lines()), out)
    return [frame for frame in map(json.loads, out.getvalue().splitlines()) if frame.get("event") != "ready"]


def attach(hwnd: int) -> Dict[str, Any]:
    return {"command": "attach", "mode": "best_effort", "observe": False, "window_id": str(hwnd)}


def surface(w: SimpleNamespace) -> Optional[int]:
    window = getattr(w.host, "_window", None)
    return None if window is None else window._hwnd


OBSERVE = {"command": "observe"}
RECOVER = {"command": "recover", "mode": "best_effort"}
CLICK = {"command": "act", "mode": "best_effort", "observe": False,
         "action": {"type": "click", "automation_id": "SaveBtn"}}


# ── The attachment's window closes: nothing inherits it ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("focused", [S, U], ids=["sibling-focused", "unrelated-app-focused"])
def test_a_closed_attached_window_is_not_replaced_by_a_survivor(world, focused):
    """With the sibling or another application in front, ``observe`` keeps the closed window as the surface (it
    used to adopt the sibling), nothing is activated, and the next click reaches no window at all."""
    _attached, observed, clicked = serve(world, attach(A), lambda: close(world, A, focused), OBSERVE, CLICK)

    assert observed["ok"] is True
    assert (observed["result"].get("window") or {}).get("window_id") is None
    assert (clicked["ok"], clicked["dispatched"]) == (False, False)
    assert world.invoked == []
    assert surface(world) == A
    assert world.primitives == [(name, A) for name in ACTIVATION]


def test_a_click_after_the_closure_neither_activates_nor_adopts_the_sibling(world):
    """Without any observe in between, the click's own scene refresh used to activate (``SetActive``,
    ``SetForegroundWindow``, ``SetFocus``) and adopt the sibling under the click's grant."""
    serve(world, attach(A), lambda: close(world, A, S), CLICK)

    assert world.invoked == []
    assert surface(world) == A
    assert [handle for _name, handle in world.primitives] == [A, A, A]


@pytest.mark.parametrize("close_dialogs", [False, True], ids=["escape", "close"])
def test_recover_after_the_closure_never_visits_the_survivor(world, close_dialogs):
    """The sibling took focus in the same process - no association to the attachment.
    ``recover`` reports it and neither activates, keys nor closes it (it used to visit it: three activation legs, then
    Escape or Alt+F4 through the foreground); the next click reaches nothing."""
    serve(world, attach(A), lambda: close(world, A, S), dict(RECOVER, close=close_dialogs), CLICK)

    assert [leg for leg in world.primitives if leg[1] == S] == []
    assert S in world.windows
    assert world.invoked == []
    assert surface(world) == A


def test_recover_on_a_live_attachment_never_visits_an_unseen_focused_sibling(world):
    serve(world, attach(A), lambda: focus(world, S), RECOVER, CLICK)

    assert [leg for leg in world.primitives if leg[1] == S] == []
    assert world.invoked == [A]
    assert surface(world) == A


# ── Legitimate continuity is kept - by its links, not by luck ─────────────────────────────────────────────────────


def test_an_owned_dialog_is_followed_and_its_closing_returns_to_its_owner(world):
    """A destroyed dialog's own UIA element can no longer say which window it was, so the way back to its owner
    needs the identity the backend adopted. Without it, focus moving elsewhere sent the session to the sibling
    listed first (2360410) instead of the dialog's owner."""
    serve(world, attach(A), lambda: add(world, D, EDITOR, "Save changes?", owner=A), lambda: focus(world, D),
          OBSERVE, CLICK, lambda: close(world, D, U), OBSERVE, CLICK)

    assert world.invoked == [D, A]
    assert surface(world) == A


def test_an_unowned_modal_is_reported_and_never_followed(world):
    """An unowned modal of the same process names no owner, so focus and modality do not
    make it the attachment. ``observe`` reports it in ``modal_stack``; both clicks reach the attached window - while
    the modal holds focus and after it closes - never the modal, and never the sibling a "first normal window" guess
    would pick."""
    frames = serve(world, attach(A), lambda: add(world, M, EDITOR, "Confirm", modal=True), lambda: focus(world, M),
                   OBSERVE, CLICK, lambda: close(world, M, U), OBSERVE, CLICK)

    assert world.invoked == [A, A]
    assert surface(world) == A
    stack = frames[1]["result"]["modal_stack"]
    assert [(entry["window_id"], entry["focused"]) for entry in stack] == [(M, True)]


def test_a_dialog_dismissed_by_its_id_returns_the_session_to_its_window(world):
    """``dismiss_dialog`` naming a window is a visit: closing that dialog leaves the session on its own window,
    not on the dead dialog and not on the sibling."""
    world.focus_after_close[M] = U
    serve(world, attach(A), lambda: add(world, M, EDITOR, "Notice"), lambda: focus(world, M),
          {"command": "act", "mode": "best_effort", "observe": False,
           "action": {"type": "dismiss_dialog", "window_id": str(M), "close": True}},
          OBSERVE, CLICK)

    assert M not in world.windows
    assert world.invoked == [A]
    assert surface(world) == A


def test_an_explicit_attach_binds_the_survivor(world):
    serve(world, attach(A), lambda: close(world, A, S), attach(S), CLICK)

    assert world.invoked == [S]
    assert surface(world) == S
