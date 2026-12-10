"""Text that needs the keyboard does not take the frame out of a paired attach.

A paired attach binds a native window by its id and pins the accessibility
frame the agent chose beside it. Text that needs the keyboard - ``type`` with
``submit: {key}``, an append - first brings the window forward. It did that
with ``switch_window``, the verb that *selects* a window: selecting adopts the
window from scratch, and that clears the pinned frame. The focus request that
followed named a window with no frame, the worker refused it against a grant
that had bound both halves, and the reply was ``error`` with ``terminal:
true``. Under Xvfb with no window manager a window never reads as active, so
it happened on every such call.

Bringing the bound window forward is not a selection: it sends the two focus
verbs to the bound id and leaves the binding as it is.
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.platform.contracts import InputError
from src.script.executor import Executor

WINDOW = 2097167
FRAME = {"bus_name": ":1.7", "object_path": "/net/avaloniaui/a11y/1"}


def _backend(monkeypatch: pytest.MonkeyPatch, *, paired: bool = True, active: bool = False,
             pid_now: int = 4242) -> tuple[LinuxBackend, List[tuple[str, ...]]]:
    """A backend bound to ``WINDOW``, with every xdotool call recorded."""
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = WINDOW
    backend._native_window_pid = 4242
    backend._pid = 4242
    backend._atspi_pid = 4242 if paired else None
    backend._atspi_window_title = "VulcansTrace" if paired else ""
    backend._atspi_root = 0 if paired else None
    backend._atspi_path = [0] if paired else None
    backend._atspi_frame_address = dict(FRAME) if paired else None
    sent: List[tuple[str, ...]] = []

    def xdotool(*args: Any, **_kwargs: Any) -> str:
        sent.append(tuple(str(arg) for arg in args))
        if args[0] == "getactivewindow":
            if not active:
                raise RuntimeError("no window manager answers _NET_ACTIVE_WINDOW")
            return str(WINDOW)
        if args[0] == "getwindowpid":
            return str(pid_now)
        if args[0] == "getwindowname":
            return "VulcansTrace"
        return ""

    monkeypatch.setattr(_helpers, "_xdotool", xdotool)
    monkeypatch.setattr(_helpers, "_xwininfo_geometry", lambda wid: None)
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {}, raising=False)
    monkeypatch.setattr(backend, "_window_pid", lambda wid: pid_now, raising=False)
    monkeypatch.setattr(backend, "application_identity", lambda title="": {}, raising=False)
    monkeypatch.setattr(backend, "list_desktop_windows",
                        lambda: [{"window_id": WINDOW, "title": "VulcansTrace", "source": "x11"}], raising=False)
    monkeypatch.setattr(backend, "_reconcile_atspi_identity", lambda **kwargs: None, raising=False)
    return backend, sent


def _frame(backend: LinuxBackend) -> Dict[str, Any]:
    return {"window": backend._window_id, "root": backend._atspi_root, "path": backend._atspi_path,
            "address": backend._atspi_frame_address}


def _focus_verbs(sent: List[tuple[str, ...]]) -> List[tuple[str, ...]]:
    return [call for call in sent if call[0] in ("windowactivate", "windowfocus")]


def test_bringing_the_window_forward_for_text_keeps_the_pinned_frame(monkeypatch):
    backend, sent = _backend(monkeypatch)
    before = _frame(backend)

    method = Executor._activate_window_for_input(backend)

    assert _frame(backend) == before
    assert before["root"] == 0 and before["address"] == FRAME
    assert _focus_verbs(sent) == [("windowactivate", str(WINDOW)), ("windowfocus", str(WINDOW))]
    assert method == "xdotool:windowfocus"


def test_a_window_bound_alone_is_brought_forward_the_same_way(monkeypatch):
    backend, sent = _backend(monkeypatch, paired=False)

    Executor._activate_window_for_input(backend)

    assert _frame(backend) == {"window": WINDOW, "root": None, "path": None, "address": None}
    assert _focus_verbs(sent) == [("windowactivate", str(WINDOW)), ("windowfocus", str(WINDOW))]


def test_a_window_that_already_reads_active_is_left_alone(monkeypatch):
    backend, sent = _backend(monkeypatch, active=True)

    assert Executor._activate_window_for_input(backend) == "already_focused"
    assert _focus_verbs(sent) == []


def test_an_id_that_now_names_another_process_is_not_brought_forward(monkeypatch):
    """An X11 id outlives its window. The selecting verb would have adopted
    whatever the id names now; bringing the bound window forward refuses."""
    backend, sent = _backend(monkeypatch, pid_now=31337)
    before = _frame(backend)

    with pytest.raises(InputError, match="another process") as refused:
        Executor._activate_window_for_input(backend)

    assert refused.value.outcome == "not_applied"
    assert _focus_verbs(sent) == [] and _frame(backend) == before


def test_a_frame_bound_with_no_window_has_nothing_to_bring_forward(monkeypatch):
    backend, sent = _backend(monkeypatch)
    backend._window_id = None

    assert Executor._activate_window_for_input(backend) is None
    assert backend.focus_bound_window() is None
    assert _focus_verbs(sent) == []


def test_selecting_a_window_still_starts_from_the_window_alone(monkeypatch):
    """``switch_window`` is how an attach selects: a bare ``window_id`` binds
    the window alone, and a paired attach pins its frame after it."""
    backend, _sent = _backend(monkeypatch)

    backend.switch_window(window_id=WINDOW)

    assert _frame(backend) == {"window": WINDOW, "root": None, "path": None, "address": None}


def test_a_backend_that_can_only_select_still_selects():
    class _SelectingBackend:
        def __init__(self) -> None:
            self.switched: List[Any] = []

        def get_window_info(self) -> Dict[str, Any]:
            return {"window_id": "0x123", "focused": False}

        def switch_window(self, window_id: Any = None, **_selector: Any) -> str:
            self.switched.append(window_id)
            return "selected"

    backend = _SelectingBackend()

    assert Executor._activate_window_for_input(backend) == "selected"
    assert backend.switched == ["0x123"]
