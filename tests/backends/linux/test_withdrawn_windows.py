"""A window its application took off the screen without destroying it.

GTK hides a file chooser that Cancel closed: the X window stays, unmapped,
still typed a modal dialog and transient for the window that opened it.
Measured on VulcansTrace Linux Edition (Avalonia, with GTK's chooser in the
same process): `windows` went on listing "Select Baseline Log" as open and
modal, beside GTK's never-mapped 10x10 leader window titled "dotnet".
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from src.backends import linux as linux_backend
from src.backends.linux import LinuxBackend
from tests.test_session import FakeBackend, _session

_MAIN, _LEADER, _DIALOG, _COMBO = 2097167, 14680065, 14680071, 14680090


def _backend() -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = _MAIN
    return backend


def _x11(monkeypatch, *, map_state: Dict[int, str], wm_state: Dict[int, str]):
    """An X server with a main window, GTK's leader, a dialog and a combo
    popup, each in the map state and ``WM_STATE`` given ("" is unreadable)."""
    titles = {_MAIN: "VulcansTrace", _LEADER: "dotnet", _DIALOG: "Select Baseline Log", _COMBO: ""}
    types = {_MAIN: "NORMAL", _DIALOG: "DIALOG", _COMBO: "COMBO"}

    def xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return " ".join(str(wid) for wid in titles)
        if args[:1] == ("getwindowname",):
            return titles[int(args[1])]
        return ""

    def xprop(*args, check=False):
        if args[:1] == ("-root",):
            return ""
        wid = int(args[1])
        if args[2:] == ("WM_STATE",):
            return wm_state.get(wid, "WM_STATE:  not found.")
        lines = ["_NET_WM_PID(CARDINAL) = 42"]
        if wid in types:
            lines.append(f"_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_{types[wid]}")
        if wid == _DIALOG:
            lines += ["_NET_WM_STATE(ATOM) = _NET_WM_STATE_MODAL",
                      f"WM_TRANSIENT_FOR(WINDOW): window id # {hex(_MAIN)}"]
        return "\n".join(lines)

    def xwininfo(*args, check=False):
        if args[:1] != ("-id",):
            return ""
        state = map_state.get(int(args[1]), "IsViewable")
        if not state:
            return ""
        return (
            f"xwininfo: Window id: {hex(int(args[1]))}\n"
            "  Absolute upper-left X:  10\n  Absolute upper-left Y:  10\n"
            "  Width: 400\n  Height: 300\n"
            f"  Map State: {state}\n  Override Redirect State: no\n"
        )

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xprop", xprop)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", xwininfo)


@pytest.mark.parametrize("map_state, wm_state, withdrawn", [
    ("IsViewable", "WM_STATE:  not found.", False),
    ("IsUnMapped", "WM_STATE:  not found.", True),       # no window manager, or never mapped
    ("IsUnMapped", "WM_STATE(WM_STATE):\n\t\twindow state: Withdrawn\n\t\ticon window: 0x0", True),
    ("IsUnMapped", "WM_STATE(WM_STATE):\n\t\twindow state: Iconic\n\t\ticon window: 0x0", False),
    ("IsUnMapped", "WM_STATE(WM_STATE):\n\t\twindow state: Normal\n\t\ticon window: 0x0", False),
    ("IsUnviewable", "WM_STATE:  not found.", False),    # mapped inside an unmapped parent
    ("", "WM_STATE:  not found.", None),                 # the map state could not be read
    ("IsUnMapped", "", None),                            # the property could not be read
])
def test_a_window_is_withdrawn_when_it_is_unmapped_and_no_window_manager_holds_it(
        monkeypatch, map_state, wm_state, withdrawn):
    _x11(monkeypatch, map_state={_DIALOG: map_state}, wm_state={_DIALOG: wm_state})
    assert _backend().native_window_withdrawn(_DIALOG) is withdrawn


def _listed(monkeypatch, map_state, wm_state=None):
    _x11(monkeypatch, map_state=map_state, wm_state=wm_state or {})
    return {row["window_id"]: row for row in _backend().list_windows()}


def test_a_dialog_the_application_hid_is_not_listed_as_a_window(monkeypatch):
    rows = _listed(monkeypatch, {_LEADER: "IsUnMapped", _DIALOG: "IsUnMapped"})
    assert set(rows) == {_MAIN, _COMBO}


def test_a_dialog_on_screen_is_listed_with_what_it_is(monkeypatch):
    rows = _listed(monkeypatch, {_LEADER: "IsUnMapped"})
    assert set(rows) == {_MAIN, _DIALOG, _COMBO}
    dialog = rows[_DIALOG]
    assert (dialog["modal"], dialog["transient_for"], dialog["window_type"]) == (True, _MAIN, "dialog")


def test_a_minimized_window_is_still_listed(monkeypatch):
    iconic = "WM_STATE(WM_STATE):\n\t\twindow state: Iconic\n\t\ticon window: 0x0"
    rows = _listed(monkeypatch, {_MAIN: "IsUnMapped", _LEADER: "IsUnMapped"}, {_MAIN: iconic})
    assert _MAIN in rows


def test_a_window_whose_state_cannot_be_read_is_still_listed(monkeypatch):
    rows = _listed(monkeypatch, {_DIALOG: "", _LEADER: "IsUnMapped"})
    assert _DIALOG in rows
    rows = _listed(monkeypatch, {_DIALOG: "IsUnMapped", _LEADER: "IsUnMapped"}, {_DIALOG: ""})
    assert _DIALOG in rows


def test_an_unmapped_popup_keeps_its_row_and_says_it_is_not_showing(monkeypatch):
    """A typed popup's row is how a scene knows the popup closed."""
    rows = _listed(monkeypatch, {_COMBO: "IsUnMapped", _LEADER: "IsUnMapped"})
    assert rows[_COMBO]["viewable"] is False


# -- the session bound to a window that was hidden under it -----------------

_UNMAPPED = {"status": "refused", "error": "exact_binding_surface_unmapped"}
_EDITOR = {"window_id": 77, "title": "VulcansTrace", "atspi_root": 0, "atspi_path": [0],
           "mode": "best_effort"}


def _bound_to_the_dialog(tmp_path, monkeypatch, *, withdrawn: Any, frame_registered: Any = False):
    from src.session_dispatch import _remember_attach

    backend = FakeBackend()
    backend._window_id = 9001
    backend.asked = []
    backend.native_window_withdrawn = lambda window_id: backend.asked.append(window_id) or withdrawn
    backend.native_window_liveness = lambda window_id: "live"
    backend.list_desktop_windows = lambda: [{"window_id": 77, "title": "VulcansTrace"}]
    session = _session(tmp_path, backend)
    _remember_attach(session, {"command": "attach", **_EDITOR})
    _remember_attach(session, {"command": "attach", "window_id": 9001, "title": "Select Baseline Log",
                               "atspi_root": 1, "atspi_path": [0], "mode": "best_effort"})
    monkeypatch.setattr(session, "exact_binding_state",
                        lambda: {"native_id": 9001, "attachment_epoch": 2, "status": "live"})
    monkeypatch.setattr(session, "_bound_frame_registered_after_close", lambda: frame_registered)
    return backend, session


def test_an_action_that_hides_the_bound_window_says_it_closed_and_offers_the_earlier_attach(
        tmp_path, monkeypatch):
    backend, session = _bound_to_the_dialog(tmp_path, monkeypatch, withdrawn=True)

    assert session._bound_window_gone(_UNMAPPED) == 9001
    result: Dict[str, Any] = {"status": "error", "outcome": "applied", "observation": dict(_UNMAPPED)}
    session.note_bound_window_closed(result)

    assert result["bound_window_closed"] is True
    assert result["next"]["attach"] == _EDITOR
    session.close()


@pytest.mark.parametrize("withdrawn, frame_registered", [
    (False, False),     # minimized, or back on screen
    (None, False),      # could not be read
    (True, True),       # off the screen, and its frame still answers
])
def test_a_bound_window_that_is_not_proved_hidden_claims_nothing(
        tmp_path, monkeypatch, withdrawn, frame_registered):
    backend, session = _bound_to_the_dialog(
        tmp_path, monkeypatch, withdrawn=withdrawn, frame_registered=frame_registered)

    assert session._bound_window_gone(_UNMAPPED) is None
    result: Dict[str, Any] = {"status": "error", "observation": dict(_UNMAPPED)}
    session.note_bound_window_closed(result)
    assert "bound_window_closed" not in result and "next" not in result
    session.close()


def test_a_reply_that_read_its_window_asks_nothing_about_it(tmp_path, monkeypatch):
    backend, session = _bound_to_the_dialog(tmp_path, monkeypatch, withdrawn=True)

    for observation in ({"status": "ok"}, {"status": "refused", "error": "execution_surface_unauthorized"}):
        assert session._bound_window_gone(observation) is None
        result: Dict[str, Any] = {"status": "ok", "observation": observation}
        session.note_bound_window_closed(result)
        assert "bound_window_closed" not in result
    assert backend.asked == []
    session.close()
