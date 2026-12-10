"""`find` for a control of the window while a popup is open over it.

Measured on VulcansTrace Linux Edition: with a menu open, and again with only
a tooltip showing, `find` for a button of the window answered `inconclusive`
with no limitation, named no popup, and advised `compositor_windows`: the
route for a name that was not found, for a name that was.
"""

from __future__ import annotations

import pytest

from src.mcp_agent_results import _mark_native_actions_unsearched, _project_agent_result
from src.scene import build_scene_graph, collect_popups
from src.sdk.navigation_brief import blocker_projection
from tests.backends.linux.test_popup_frames import (
    _MAIN_WINDOW, _POPUP, _POPUP_WINDOW, _admitted, _control, _walk,
)
from tests.test_session import FakeBackend, _session

_WINDOW = {
    "window_id": "4194309", "title": "Text Editor",
    "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
    "pid": 1063640, "pid_source": "x11", "platform": "wslg", "focused": True,
}
_BUTTON = {"name": "Main Button", "role": "button", "bbox": [10, 10, 60, 40], "depth": 1}
_MENU = [
    {"name": "Tools", "role": "popup menu", "bbox": [100, 100, 300, 300], "depth": 1},
    {"name": "Export Evidence", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
    {"name": "Compare Logs", "role": "menu item", "bbox": [105, 140, 295, 170], "depth": 2},
]
_TOOLTIP = [
    {"name": "Port Scan", "role": "tooltip", "bbox": [100, 100, 180, 130], "depth": 1},
]
_ESCAPE = {"type": "press_key", "key": "Escape"}


def _finding(tmp_path, popup, *, focused=True):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    window = {**_WINDOW, "focused": focused}
    controls = [
        {"name": "Text Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        _BUTTON, *popup,
    ]
    scene = build_scene_graph(controls, [], windows=[window])
    session.scene = scene
    backend.get_window_info = lambda: window
    session._current_window = lambda: window
    backend.list_windows = lambda: [window]
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)
    return session


def test_a_control_behind_an_open_menu_names_the_menu_and_how_to_close_it(tmp_path):
    session = _finding(tmp_path, _MENU)
    found = session.find(query={"name": "Main Button"}, scope="current_window")

    assert found["status"] == "inconclusive" and found["partial"] == "blocker_inconclusive"
    assert [match["state"] for match in found["matches"]] == ["inconclusive"]
    (limit,) = [limit for limit in found["limitations"] if limit["code"] == "popup_blocks_target"]
    assert limit["node_id"] == "tree:tools"
    assert limit["type"] == "menu"
    assert limit["items"] == ["Export Evidence", "Compare Logs"]
    assert "close" in limit["message"]
    assert found["next"]["command"] == "act"
    assert found["next"]["arguments"] == {"action": _ESCAPE}
    assert "menu" in found["next"]["reason"] and "find" in found["next"]["reason"]
    session.close()


def test_without_proof_that_the_window_has_the_keyboard_no_key_is_proposed(tmp_path):
    """Escape goes to whatever has focus."""
    session = _finding(tmp_path, _MENU, focused=False)
    found = session.find(query={"name": "Main Button"}, scope="current_window")

    assert found["status"] == "inconclusive"
    assert found["next"] is None
    codes = {limit["code"]: limit for limit in found["limitations"]}
    assert "popup_blocks_target" in codes
    assert codes["popup_recovery_unsupported"]["missing_prerequisites"] == ["focused"]
    session.close()


def test_an_item_of_the_open_menu_is_found_as_before(tmp_path):
    session = _finding(tmp_path, _MENU)
    found = session.find(query={"name": "Compare Logs", "role": "menu item"}, scope="current_window")
    assert found["status"] == "visible"
    assert not [limit for limit in found["limitations"] if limit["code"] == "popup_blocks_target"]
    session.close()


def test_a_tooltip_is_in_nobody_s_way(tmp_path):
    session = _finding(tmp_path, _TOOLTIP)
    found = session.find(query={"name": "Main Button"}, scope="current_window")

    assert found["status"] == "visible" and found.get("partial") is None
    assert [match["state"] for match in found["matches"]] == ["visible"]
    assert found["next"]["command"] == "act"
    assert found["next"]["arguments"]["action"]["type"] == "click"
    session.close()


def test_a_menu_beside_a_tooltip_still_blocks(tmp_path):
    session = _finding(tmp_path, [*_MENU, {**_TOOLTIP[0], "bbox": [400, 400, 480, 430]}])
    found = session.find(query={"name": "Main Button"}, scope="current_window")
    assert found["status"] == "inconclusive"
    (limit,) = [limit for limit in found["limitations"] if limit["code"] == "popup_blocks_target"]
    assert limit["node_id"] == "tree:tools"
    session.close()


@pytest.mark.parametrize("types, classification", [
    (["tooltip"], "non_blocking"),
    (["tooltip", "tooltip"], "non_blocking"),
    (["menu"], "ambiguous"),
    (["tooltip", "dropdown"], "ambiguous"),
    (["unknown"], "ambiguous"),
])
def test_only_a_popup_that_takes_input_counts_against_the_window(types, classification):
    projected = blocker_projection(
        platform="wslg", scope={"window_identity": "4194309"}, scene_status="current",
        modal_windows=[], dialogs=[],
        popups=[{"node_id": f"tree:popup:{n}", "type": kind} for n, kind in enumerate(types)],
    )
    assert projected["classification"] == classification


def test_an_avalonia_tooltip_is_one_popup_and_a_tooltip():
    """Its frame holds a `tool tip`; the surface and the tooltip are one thing."""
    walk = [
        *_walk()[:4],
        _control("ToolTip", "tooltip", [1, 0], 2, _POPUP),
        _control("Port Scan", "label", [1, 0, 0], 4, _POPUP),
    ]
    scene = build_scene_graph(
        _admitted(walk), [], window=_MAIN_WINDOW, windows=[_MAIN_WINDOW, _POPUP_WINDOW])
    (popup,) = collect_popups(scene)
    assert popup["type"] == "tooltip"
    assert popup["window_id"] == _POPUP_WINDOW["window_id"]
    assert popup["owner_window"] == "tree:vulcanstrace"


def _projected(status, matches):
    raw = {
        "schema": "vtcu.deep_find/1", "status": status, "query": {"name": "Main Button"},
        "matches": matches, "next": None, "near_misses": [],
        "partial": "blocker_inconclusive" if matches else None,
        "searched_windows": [],
    }
    projected = _project_agent_result("find", raw)
    _mark_native_actions_unsearched(projected)
    return projected


def test_the_native_catalog_is_advised_for_a_name_that_was_not_found_only():
    match = {"node_id": "tree:main-button", "state": "inconclusive", "rank": 1,
             "observed": {"name": "Main Button", "role": "button"}}
    found = _projected("inconclusive", [match])
    assert found["next"] is None
    assert "native_actions_unsearched" not in found["postcondition"]

    missed = _projected("inconclusive", [])
    assert missed["next"]["command"] == "compositor_windows"
    assert missed["postcondition"]["native_actions_unsearched"] is True
