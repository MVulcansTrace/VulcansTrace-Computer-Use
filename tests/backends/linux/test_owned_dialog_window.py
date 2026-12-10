"""A dialog window the bound window owns, with the bound window's own title.

VulcansTrace Linux Edition confirms an export with a small Avalonia window:
"Evidence bundle saved." and one OK button. The window is a top level of its
own, transient for the main window, and it carries the main window's title.
On a window attached with its frame the scene held the main frame alone, the
second "VulcansTrace" of the window inventory was placed on that frame by its
title, and the main window became the dialog: ``dialogs`` gave the message
window with the main window's text and buttons. ``recover`` left it, having
seen it before, and said nothing of how to dismiss it; named, it sent Escape,
which this window does not take.

The message window's own frame is now read with the bound window when its box
is that of exactly one window transient for it, one scene root is one window,
and ``recover`` names the call that goes one step further.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.backends.linux.tree import _admit_popup_frames, _scope_native_controls, _sibling_frames
from src.scene import build_scene_graph, collect_dialogs
from src.sdk.navigation_brief import blocker_projection
from src.session_act import _recover_next
from tests.backends.linux.test_popup_frames import _MAIN, _MAIN_WINDOW, _POPUP_WINDOW, _control
from tests.test_session import FakeBackend, _dialog, _session

_MESSAGE = {"left": 929, "top": 594, "width": 189, "height": 91}
_MESSAGE_WINDOW = {
    "window_id": 2097192, "title": "VulcansTrace", "pid": 4242, "transient_for": 2097167,
    "geometry": {"x": 929, "y": 594, "width": 189, "height": 91},
}


def _walk():
    """The whole-application walk with the message window open."""
    return [
        _control("Avalonia Application", "application", []),
        _control("VulcansTrace", "frame", [0], 0, _MAIN),
        _control("VulcansTrace", "frame", [1], 0, _MESSAGE),
        _control("Findings", "button", [0, 0], 1, {"left": 150, "top": 150, "width": 150, "height": 40}),
        _control("Toggle sidebar", "button", [0, 1], 1, {"left": 150, "top": 200, "width": 50, "height": 40}),
        _control("Findings 3 High 1", "text", [0, 2], 1, {"left": 150, "top": 250, "width": 300, "height": 20}),
        _control("Evidence bundle saved.", "text", [1, 0], 2, {"left": 945, "top": 610, "width": 157, "height": 20}),
        _control("OK", "button", [1, 1], 2, {"left": 1022, "top": 640, "width": 80, "height": 30},
                 states=("showing", "visible", "enabled", "sensitive")),
    ]


def _admitted(windows=None, owner=2097167):
    walk = _walk()
    return _admit_popup_frames(
        _scope_native_controls(walk, 0, [0]),
        _sibling_frames(walk, 0, [0]),
        [_MAIN_WINDOW, _MESSAGE_WINDOW] if windows is None else windows,
        owner,
    )


def _scene(controls, windows=None):
    return build_scene_graph(
        controls, [], window=_MAIN_WINDOW,
        windows=[_MAIN_WINDOW, _MESSAGE_WINDOW] if windows is None else windows,
    )


_BOUND_ALONE = ["VulcansTrace", "Findings", "Toggle sidebar", "Findings 3 High 1"]


def test_the_frame_of_a_window_transient_for_the_bound_window_is_read_with_it():
    controls = _admitted()

    assert [c["name"] for c in controls] == [*_BOUND_ALONE, "VulcansTrace", "Evidence bundle saved.", "OK"]
    frame = controls[4]
    assert (frame["role"], frame["window_id"], frame["__atspi_index_path"]) == ("frame", 2097192, [1])
    assert "__parent_index" not in frame and "raw_role" not in frame
    assert [controls[c["__parent_index"]]["__atspi_index_path"] for c in controls[5:]] == [[1], [1]]


@pytest.mark.parametrize("windows, owner", [
    ([_MAIN_WINDOW, {**_MESSAGE_WINDOW, "transient_for": None}], 2097167),      # owned by nobody
    ([_MAIN_WINDOW, {**_MESSAGE_WINDOW, "transient_for": 4194305}], 2097167),   # another window's dialog
    ([_MAIN_WINDOW, _MESSAGE_WINDOW], None),                                    # no window is bound
    ([_MAIN_WINDOW, {**_MESSAGE_WINDOW, "viewable": False}], 2097167),          # not showing
    ([_MAIN_WINDOW, {**_MESSAGE_WINDOW, "geometry": {"x": 929, "y": 594, "width": 400, "height": 300}}], 2097167),
    ([_MAIN_WINDOW, _MESSAGE_WINDOW, {**_MESSAGE_WINDOW, "window_id": 2097198}], 2097167),   # two could be it
], ids=["unowned", "another owner", "nothing bound", "unmapped", "another box", "two candidates"])
def test_a_sibling_frame_that_is_not_the_bound_window_s_one_dialog_stays_out(windows, owner):
    assert [c["name"] for c in _admitted(windows, owner)] == _BOUND_ALONE


def test_a_popup_surface_is_still_a_popup():
    surface = {**_POPUP_WINDOW, "geometry": dict(_MESSAGE_WINDOW["geometry"]), "transient_for": 2097167}

    controls = _admitted([_MAIN_WINDOW, surface])

    assert (controls[4]["role"], controls[4]["raw_role"], controls[4]["window_id"]) == (
        "popup menu", "frame", surface["window_id"])


def test_the_dialog_is_described_by_what_it_holds():
    scene = _scene(_admitted())
    (dialog,) = collect_dialogs(scene)

    assert (dialog["window_id"], dialog["title"], dialog["owner_window"]) == (2097192, "VulcansTrace", 2097167)
    assert dialog["message"] == "Evidence bundle saved."
    assert [button["label"] for button in dialog["buttons"]] == ["OK"]
    assert dialog["purpose"] == "info"
    assert scene["nodes"][dialog["node_id"]]["atspi_index_path"] == [1]
    main = next(node for node in scene["nodes"].values() if node.get("atspi_index_path") == [0])
    assert main["window_id"] == 2097167 and "dialog" not in main


def test_a_window_whose_frame_is_not_in_the_scene_is_not_placed_on_another_by_its_title():
    """The frame stayed out (here: nothing told the reader which window is
    bound). Two listed windows carry the title, so the title places neither,
    and the main window is not turned into the dialog."""
    scene = _scene(_admitted(owner=None))

    assert collect_dialogs(scene) == []
    (main,) = [node for node in scene["nodes"].values() if node.get("role") in ("window", "frame")]
    assert main["window_id"] == 2097167 and main.get("transient_for") is None


def test_a_title_no_other_window_carries_still_places_its_window():
    """The fallback the title exists for: a dialog whose accessible box
    misses its X11 rectangle, and whose title is its own."""
    walk = _walk()
    walk[2] = _control("Save Evidence Bundle", "frame", [1], 0, {"left": 0, "top": 0, "width": 900, "height": 700})
    controls = [control for control in walk if control["role"] != "application"]
    for control in controls:
        control.pop("__parent_index", None)
    save = {**_MESSAGE_WINDOW, "window_id": 14680071, "title": "Save Evidence Bundle"}

    scene = _scene(controls, [_MAIN_WINDOW, save])

    placed = {
        node["name"]: node.get("window_id")
        for node in scene["nodes"].values() if node.get("role") in ("window", "frame")
    }
    assert placed == {"VulcansTrace": 2097167, "Save Evidence Bundle": 14680071}


def test_a_button_of_a_dialog_titled_like_its_owner_expects_the_dialog_s_own_node_gone():
    """``control_removed: "VulcansTrace"`` can never be met while the main
    window is still called that; the click closed the message window and was
    answered ``error``."""
    scene = _scene(_admitted())
    (dialog,) = collect_dialogs(scene)

    blocker = blocker_projection(
        platform="wslg", scope={"platform": "wslg", "window_identity": "2097167"}, scene_status="current",
        modal_windows=[], dialogs=[dialog], popups=[], scene=scene,
    )

    (press,) = blocker["recovery"]
    assert press["request"]["action"]["query"] == {"name": "OK", "role": "button", "within": "VulcansTrace"}
    assert press["request"]["expect"] == {"control_removed": dialog["node_id"]} == press["postcondition"]
    assert dialog["node_id"] != "tree:vulcanstrace"


def _entry(**facts):
    return {"window_id": 2097192, "title": "VulcansTrace", "reason": "observed", "method": None,
            "dismissed": False, **facts}


def test_recover_names_the_call_for_a_window_it_left_because_it_was_known():
    onward = _recover_next([_entry()], close=False)

    assert (onward["command"], onward["arguments"]) == ("recover", {"window_id": 2097192})
    assert "already seen" in onward["reason"]


def test_recover_names_close_for_a_named_window_escape_did_not_close():
    onward = _recover_next([_entry(reason="explicit", method="xdotool")], close=False)

    assert onward["arguments"] == {"window_id": 2097192, "close": True}
    assert "Escape did not close" in onward["reason"]


@pytest.mark.parametrize("entry, close", [
    (_entry(dismissed=True, reason="explicit", method="xdotool"), False),
    (_entry(reason="explicit", method="close_window"), True),
    (_entry(reason="explicit", method="xdotool"), True),
    (_entry(reason="transient", error="not owned by the attached window"), False),
    (_entry(reason="explicit", method="xdotool", outcome="unknown"), False),
    (_entry(window_id=None, reason="native_modal", method="atspi_action"), False),
    (_entry(reason="in_window", window_id=None), False),
], ids=["dismissed", "close was asked", "close did not help", "refused", "unresolved", "no window", "in the window"])
def test_recover_names_no_call_where_none_would_help(entry, close):
    assert _recover_next([entry], close=close) is None


class _EscapeIgnored(FakeBackend):
    """A dialog window that does not take Escape, as Avalonia's does not."""

    def press_key(self, key: str = ""):
        self.key_calls.append(key)
        return "fake_key"


def test_a_named_window_that_ignores_escape_is_closed_in_one_more_call(tmp_path):
    backend = _EscapeIgnored()
    backend.extra_windows = [_dialog("0x999", "VulcansTrace", transient_for="0x123")]
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        named = session.recover(window_id="0x999")
        closed = session.recover(**named["next"]["arguments"])

    assert named["recovered"] is False and named["dialogs"][0]["method"] == "fake_key"
    assert named["next"]["arguments"] == {"window_id": "0x999", "close": True}
    assert closed["recovered"] is True and closed["dialogs"][0]["method"] == "close_window"
    assert "next" not in closed and backend.close_calls == ["0x999"]
    session.close()
