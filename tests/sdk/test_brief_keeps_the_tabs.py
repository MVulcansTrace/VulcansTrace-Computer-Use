"""A navigation brief keeps the tabs and what is selected.

``brief {navigation}`` lists a window's landmarks inside a byte budget. On
VulcansTrace Linux Edition it listed 0 of 3 tabs on one view and left the
selected tab out on every view, for three reasons:

* a caller that asked for the largest reply, ``max_bytes: 16384``, was still
  cut at the 6 KiB a brief aims at when no size is asked for;
* what was left out was taken from the end of the list, and the list is in
  byte order, which puts the selected rows and the tabs last and the scroll
  bar's buttons first;
* ``workspace.page`` named the first tab by name that was *not* selected.

The reply said only that landmarks had been left out, not which kind.
"""

from __future__ import annotations

from typing import Any

from src.sdk.navigation_brief import (
    NavigationBriefHistory,
    NavigationBriefOptions,
    current_page,
    parse_navigation_brief_options,
    project_scene_landmarks,
)
from tests.sdk.test_navigation_brief import _payload

TABS = ("Rules", "Threat Intel", "Suppressions", "Coverage", "Compliance", "Risk")
VIEWS = ("Agent", "Investigations", "Policy & Intelligence", "Operations", "System")


def _node(role: str, name: str, *, selected: bool = False, actionable: bool = True,
          actions: tuple[str, ...] = ()) -> dict[str, Any]:
    return {"role": role, "name": name, "actionable": actionable, "actions": list(actions),
            "state": {"selected": selected}}


def _scene(*, selected_tab: str = "Rules", buttons: int = 24) -> dict[str, Any]:
    """A view shaped like VulcansTrace's: a list of views, a row of tabs,
    one search field and a toolbar of long-named buttons."""
    nodes: dict[str, Any] = {
        "tree:window": _node("window", "VulcansTrace", actionable=False),
        "tree:sections": _node("tab", "Policy & Intelligence sections", actionable=False),
        "tree:search": {**_node("edit", "Search rules"), "state": {"editable": True, "selected": False}},
    }
    for view in VIEWS:
        nodes[f"tree:view:{view}"] = _node("list item", view, selected=view == "Policy & Intelligence")
    for tab in TABS:
        nodes[f"tree:tab:{tab}"] = _node("tab item", tab, selected=tab == selected_tab)
    for index in range(buttons):
        nodes[f"tree:button:{index}"] = _node("button", f"Toolbar command number {index} with a long accessible name")
    return {"nodes": nodes}


def _brief(options: NavigationBriefOptions, **scene: Any) -> dict[str, Any]:
    payload = _payload()
    payload["landmarks"] = project_scene_landmarks(_scene(**scene))
    return NavigationBriefHistory().issue(payload, options)


def _labels(brief: dict[str, Any], *, group: str | None = None, role: str | None = None) -> set[str]:
    return {row["label"] for row in brief["landmarks"]
            if (group is None or row["group"] == group) and (role is None or row["role"] == role)}


def _omission(brief: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in brief["limitations"] if row["code"] == "omitted_for_budget")


def _left_out(brief: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in _omission(brief)["sections"] if row["section"] == "landmarks")


def test_a_brief_cut_to_its_usual_size_keeps_every_tab_and_what_is_selected():
    brief = _brief(NavigationBriefOptions())

    assert brief["budget"]["truncated"] is True and brief["budget"]["actual_bytes"] <= 6 * 1024
    assert _labels(brief, role="tab item") == set(TABS)
    assert _labels(brief, group="selection") == {"Rules", "Policy & Intelligence"}
    assert _labels(brief, role="list item") == set(VIEWS)
    assert "Search rules" in _labels(brief, group="action")
    assert 0 < len(_labels(brief, role="button")) < 24


def test_what_is_left_out_is_named_by_kind_with_the_way_to_get_it():
    brief = _brief(NavigationBriefOptions())

    left_out = _left_out(brief)
    assert set(left_out["groups"]) == {"action"}
    assert left_out["groups"]["action"] == left_out["count"] == 24 - len(_labels(brief, role="button"))
    assert "navigation.max_bytes" in _omission(brief)["message"]
    assert "16384" in _omission(brief)["message"]


def test_a_brief_asked_for_at_its_largest_size_is_not_cut_at_the_usual_one():
    options = parse_navigation_brief_options({"navigation": {"max_bytes": 16384}})

    brief = _brief(options)

    assert 6 * 1024 < brief["budget"]["actual_bytes"] <= 16384
    assert len(_labels(brief, role="button")) == 24
    assert not any(row["section"] == "landmarks"
                   for limitation in brief["limitations"] if limitation["code"] == "omitted_for_budget"
                   for row in limitation["sections"])


def test_a_smaller_size_asked_for_is_kept_to_and_says_nothing_of_a_larger_one():
    options = parse_navigation_brief_options({"navigation": {"max_bytes": 4096}})

    brief = _brief(options)

    assert brief["budget"]["actual_bytes"] <= 4096
    assert _labels(brief, role="tab item") == set(TABS)
    assert "message" not in _omission(brief)


def _tight(landmarks: int) -> dict[str, Any]:
    """A brief with room for ``landmarks`` of the view's 20: 6 buttons, the
    window, 4 views that are not selected, the field, the row of tabs with
    its 5 that are not selected, and the 2 selected rows."""
    return _brief(NavigationBriefOptions(max_items=landmarks + 2), buttons=6)


def test_plain_commands_are_given_up_first():
    brief = _tight(14)

    assert _labels(brief, role="button") == set()
    assert _labels(brief, role="list item") == set(VIEWS)
    assert _left_out(brief)["groups"] == {"action": 6}


def test_the_window_s_own_row_and_then_the_places_to_go_are_given_up_next():
    brief = _tight(9)

    assert _labels(brief, group="workspace") == set()
    assert _labels(brief, role="list item") == {"Policy & Intelligence"}
    assert "Search rules" in _labels(brief, group="action")
    assert _left_out(brief)["groups"] == {"action": 10, "workspace": 1}


def test_tabs_and_what_is_selected_are_given_up_last():
    brief = _tight(7)

    assert _labels(brief, group="action") == set()
    assert _labels(brief, role="tab item") == set(TABS)
    assert _labels(brief, group="selection") == {"Rules", "Policy & Intelligence"}
    assert _left_out(brief)["groups"] == {"action": 11, "page": 1, "workspace": 1}
    assert _labels(brief, role="tab") == set()


def _file_dialog(options: int = 60) -> dict[str, Any]:
    """A Save dialog: its buttons, a name field and a combo box in view, and
    the options of that closed combo box, which are not."""
    nodes: dict[str, Any] = {
        "tree:name": {**_node("edit", "Name"), "state": {"editable": True, "selected": False}},
        "tree:save": _node("button", "Save"),
        "tree:cancel": _node("button", "Cancel"),
        "tree:encoding": _node("combo box", "Character Encoding"),
    }
    for index in range(options):
        nodes[f"tree:option:{index}"] = {
            **_node("menu item", f"Encoding option number {index} (ISO-8859-{index})"),
            "state": {"selected": False, "offscreen": True},
        }
    return {"nodes": nodes}


def test_the_options_of_a_closed_combo_box_do_not_crowd_out_what_is_in_view():
    """A menu item is a place to go by its role. A file dialog carries dozens
    that are not showing, and kept as places they pushed out Save and
    Cancel."""
    payload = _payload()
    payload["landmarks"] = project_scene_landmarks(_file_dialog())

    brief = NavigationBriefHistory().issue(payload, NavigationBriefOptions())

    assert brief["budget"]["truncated"] is True
    assert {"Save", "Cancel", "Name", "Character Encoding"} <= _labels(brief)
    options = [row for row in brief["landmarks"] if row["role"] == "menu item"]
    assert 0 < len(options) < 60 and all(row["offscreen"] is True for row in options)
    assert _left_out(brief)["groups"] == {"action": 60 - len(options)}


def test_a_landmark_that_is_not_in_view_says_so_and_one_in_view_says_nothing():
    landmarks = {row["label"]: row for row in project_scene_landmarks(_file_dialog(options=1))}

    assert landmarks["Encoding option number 0 (ISO-8859-0)"]["offscreen"] is True
    assert all("offscreen" not in landmarks[label] for label in ("Save", "Cancel", "Name", "Character Encoding"))


def test_the_page_is_the_selected_tab_not_the_first_by_name():
    landmarks = project_scene_landmarks(_scene(selected_tab="Threat Intel"))

    page = current_page(landmarks)

    assert page is not None and (page["label"], page["role"], page["selected"]) == ("Threat Intel", "tab item", True)


def test_with_no_tab_selected_the_page_is_the_first_page_landmark_as_before():
    landmarks = project_scene_landmarks(_scene(selected_tab=""))

    page = current_page(landmarks)

    assert page is not None and page["group"] == "page" and page["selected"] is False
    assert page == next(row for row in landmarks if row["group"] == "page")
