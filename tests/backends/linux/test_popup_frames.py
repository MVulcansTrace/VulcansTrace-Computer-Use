"""A popup a toolkit publishes as a top level of its own.

Avalonia opens a menu, a flyout or a dropdown on an override-redirect X11
window with no type, and publishes its content as a second frame of the
application, ``PopupRoot``, beside the window that opened it. Measured on
VulcansTrace Linux Edition: the frame and the X11 window report the same box,
and the menu items publish no action.
"""

from __future__ import annotations

import pytest

from src.backends.linux import LinuxBackend
from src.backends.linux.tree import (
    _POPUP_FRAME_CONTROL_LIMIT,
    _admit_popup_frames,
    _scope_native_controls,
    _sibling_frames,
)
from src.scene import build_scene_graph, collect_popups
from src.sdk.navigation_brief import owned_popup_read_scope

_MAIN = {"left": 124, "top": 90, "width": 1800, "height": 1100}
_POPUP = {"left": 1735, "top": 194, "width": 164, "height": 94}


def _control(name, role, path, parent=None, bbox=None, states=("showing", "visible")):
    control = {
        "name": name,
        "role": role,
        "bbox": dict(bbox or {}),
        "states": list(states),
        "__atspi_root_index": 0,
        "__atspi_index_path": list(path),
    }
    if parent is not None:
        control["__parent_index"] = parent
    return control


def _walk(item_role="menu item", items=("Export Evidence", "Compare Logs", "Copy Signing Key")):
    """The whole-application walk with a menu open, as the worker reads it."""
    controls = [
        _control("Avalonia Application", "application", []),
        _control("VulcansTrace", "frame", [0], 0, _MAIN),
        _control("PopupRoot", "frame", [1], 0, _POPUP),
        _control("Session tools", "button", [0, 0], 1,
                 {"left": 1740, "top": 150, "width": 150, "height": 40}),
        _control("MenuFlyoutPresenter", "list", [1, 0], 2, _POPUP),
    ]
    for index, name in enumerate(items):
        controls.append(_control(
            name, item_role, [1, 0, index], 4,
            {"left": 1736, "top": 199 + 28 * index, "width": 162, "height": 28},
        ))
    return controls


_MAIN_WINDOW = {
    "window_id": 2097167, "title": "VulcansTrace", "pid": 4242,
    "geometry": {"x": 124, "y": 90, "width": 1800, "height": 1100},
}
_POPUP_WINDOW = {
    "window_id": 2097186, "title": "", "pid": 4242,
    "override_redirect": True, "viewable": True,
    "geometry": {"x": 1735, "y": 194, "width": 164, "height": 94},
}


def _admitted(walk=None, windows=None):
    walk = _walk() if walk is None else walk
    return _admit_popup_frames(
        _scope_native_controls(walk, 0, [0]),
        _sibling_frames(walk, 0, [0]),
        [_MAIN_WINDOW, _POPUP_WINDOW] if windows is None else windows,
    )


def test_the_other_top_levels_of_the_application_are_read_apart_from_the_bound_frame():
    walk = _walk()
    assert [c["name"] for c in _scope_native_controls(walk, 0, [0])] == [
        "VulcansTrace", "Session tools",
    ]
    (frame,) = _sibling_frames(walk, 0, [0])
    assert [c["name"] for c in frame] == [
        "PopupRoot", "MenuFlyoutPresenter", "Export Evidence", "Compare Logs", "Copy Signing Key",
    ]
    assert "__parent_index" not in frame[0]
    assert [c.get("__parent_index") for c in frame[1:]] == [0, 1, 1, 1]


def test_a_frame_bound_below_the_top_level_has_no_sibling_frames():
    assert _sibling_frames(_walk(), 0, [0, 0]) == []


def test_a_sibling_with_a_window_s_worth_of_controls_is_not_carried():
    walk = _walk(items=[f"item {n}" for n in range(_POPUP_FRAME_CONTROL_LIMIT)])
    assert _sibling_frames(walk, 0, [0]) == []


def test_a_frame_on_an_override_redirect_window_is_admitted_as_that_window_s_popup():
    controls = _admitted()
    assert [c["name"] for c in controls[:2]] == ["VulcansTrace", "Session tools"]
    popup = controls[2]
    assert (popup["name"], popup["role"], popup["raw_role"]) == ("PopupRoot", "popup menu", "frame")
    assert popup["window_id"] == 2097186
    assert "__parent_index" not in popup
    assert [controls[c["__parent_index"]]["name"] for c in controls[3:]] == [
        "PopupRoot", "MenuFlyoutPresenter", "MenuFlyoutPresenter", "MenuFlyoutPresenter",
    ]
    assert controls[5]["__atspi_index_path"] == [1, 0, 1]


@pytest.mark.parametrize("change", [
    {"override_redirect": False},                      # a window of its own: a dialog
    {"override_redirect": None},
    {"viewable": False},                               # unmapped
    {"window_id": None},
    {"geometry": {"x": 1735, "y": 194, "width": 164, "height": 120}},   # another surface
    {"geometry": None},
])
def test_a_sibling_frame_that_is_no_popup_surface_stays_out(change):
    controls = _admitted(windows=[_MAIN_WINDOW, {**_POPUP_WINDOW, **change}])
    assert [c["name"] for c in controls] == ["VulcansTrace", "Session tools"]


def test_a_frame_two_surfaces_could_hold_stays_out():
    twin = {**_POPUP_WINDOW, "window_id": 2097190}
    controls = _admitted(windows=[_MAIN_WINDOW, _POPUP_WINDOW, twin])
    assert [c["name"] for c in controls] == ["VulcansTrace", "Session tools"]


def test_the_window_inventory_is_read_only_when_the_application_has_another_top_level():
    backend = LinuxBackend.__new__(LinuxBackend)
    reads = []
    backend.list_windows = lambda: reads.append(1) or [_MAIN_WINDOW, _POPUP_WINDOW]
    walk = _walk()
    bound = _scope_native_controls(walk, 0, [0])

    assert backend._with_popup_frames(bound, []) is bound
    assert backend._with_popup_frames(bound, None) is bound
    assert reads == []
    assert len(backend._with_popup_frames(bound, _sibling_frames(walk, 0, [0]))) == 7
    assert reads == [1]


def test_an_inventory_that_cannot_be_read_leaves_the_bound_frame_alone():
    backend = LinuxBackend.__new__(LinuxBackend)

    def unreadable():
        raise RuntimeError("no display")

    backend.list_windows = unreadable
    walk = _walk()
    bound = _scope_native_controls(walk, 0, [0])
    assert backend._with_popup_frames(bound, _sibling_frames(walk, 0, [0])) is bound


def test_the_worker_returns_the_sibling_frames_beside_the_bound_frame(monkeypatch):
    import src.discover.linux as discover_linux
    from src.platform.a11y_worker import _op_snapshot

    monkeypatch.setattr(discover_linux, "discover_tree_bfs", lambda **kw: _walk())
    result = _op_snapshot({"pid": 200, "atspi_root": 0, "atspi_path": [0]})

    assert [c["name"] for c in result["controls"]] == ["VulcansTrace", "Session tools"]
    assert [[c["name"] for c in frame][:2] for frame in result["sibling_frames"]] == [
        ["PopupRoot", "MenuFlyoutPresenter"],
    ]
    assert _op_snapshot({"pid": 200})["sibling_frames"] == []


def _scene(controls, windows=None):
    return build_scene_graph(
        controls, [], window=_MAIN_WINDOW,
        windows=[_MAIN_WINDOW, _POPUP_WINDOW] if windows is None else windows,
    )


def test_the_scene_shows_the_menu_as_the_window_s_popup_with_its_items():
    scene = _scene(_admitted())
    (popup,) = collect_popups(scene)

    assert popup["type"] == "menu"
    assert popup["window_id"] == 2097186
    assert popup["items"] == ["Export Evidence", "Compare Logs", "Copy Signing Key"]
    assert popup["owner_window"] == "tree:vulcanstrace"
    assert popup["owner_identity"] == "2097167"
    assert popup["anchor_node"] == "tree:session-tools"
    assert "top-level accessible frame of the application" in popup["type_evidence"]
    assert not [node_id for node_id in scene["nodes"] if node_id.startswith("x11:popup")]

    item = scene["nodes"]["tree:compare-logs"]
    assert (item["role"], item["atspi_root_index"], item["atspi_index_path"]) == (
        "menu item", 0, [1, 0, 1],
    )
    assert scene["nodes"][popup["node_id"]]["parent_id"] == "tree:vulcanstrace"


def test_a_search_may_read_the_menu_s_items_as_the_bound_window_s_own():
    scene = _scene(_admitted())
    scope = owned_popup_read_scope(scene, {"window_id": 2097167})

    assert scope["owner_identity"] == "2097167"
    assert {"tree:export-evidence", "tree:compare-logs", "tree:copy-signing-key"} <= scope["node_ids"]
    assert "tree:session-tools" not in scope["node_ids"]
    assert not [
        limit for limit in scope["limitations"]
        if limit["code"] in {"popup_unowned", "popup_detached", "popup_foreign_root"}
    ]


def test_a_dropdown_s_list_is_a_dropdown():
    walk = _walk(item_role="list item", items=("Low", "Medium", "High"))
    (popup,) = collect_popups(_scene(_admitted(walk)))
    assert popup["type"] == "dropdown"
    assert popup["items"] == ["Low", "Medium", "High"]


def test_a_popup_beside_two_windows_of_the_application_has_no_owner():
    """Either window could have opened it."""
    controls = _admitted()
    controls.append(_control("Second window", "frame", [2], None,
                             {"left": 0, "top": 0, "width": 600, "height": 400}))
    (popup,) = collect_popups(_scene(controls))
    assert popup["owner_window"] is None
    assert popup["anchor_node"] == "tree:session-tools"


def test_without_the_popup_surface_the_scene_is_the_bound_window_alone():
    """The frame that is admitted nowhere leaves the scene as it was: the
    surface alone, with no content."""
    walk = _walk()
    scene = _scene(_scope_native_controls(walk, 0, [0]))
    (popup,) = collect_popups(scene)
    assert popup["node_id"].startswith("x11:popup")
    assert popup["owner_window"] is None
    assert "tree:compare-logs" not in scene["nodes"]
