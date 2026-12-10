"""Tests for fused semantic scene graphs and state deltas."""

from __future__ import annotations

from typing import Any, Dict

import pytest

from src.scene import (
    ancestor_path,
    build_scene_graph,
    build_scene_targets,
    check_expectations,
    collect_dialogs,
    collect_popups,
    diff_scenes,
    node_label,
    resolve_query,
    summarize_effects,
    with_window_closed,
)
from src.session_common import _expectation_effect_cap


def _ocr(text: str, left: int, top: int, width: int = 70, height: int = 20):
    return {
        "text": text,
        "left": left,
        "top": top,
        "right": left + width,
        "bottom": top + height,
        "width": width,
        "height": height,
        "center_x": left + width // 2,
        "center_y": top + height // 2,
        "confidence": 0.91,
    }


def test_scene_fuses_tree_and_ocr_with_hierarchy_states_and_coordinates():
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "VulcansTrace",
                "role": "window",
                "bbox": [100, 200, 500, 600],
                "depth": 0,
                "states": ["enabled", "visible"],
            },
            {
                "automation_id": "AgentToolsToggleButton",
                "parent_automation_id": "MainWindow",
                "name": "Agent Tools",
                "role": "button",
                "bbox": [120, 230, 240, 270],
                "depth": 1,
                "states": ["enabled", "visible", "focused", "expanded"],
                "actions": ["click"],
            },
        ]
    }

    scene = build_scene_graph(
        tree,
        [_ocr("Agent Tools", 20, 30, 120, 40)],
        screenshot_size={"width": 400, "height": 400},
        window={"geometry": {"x": 100, "y": 200, "width": 400, "height": 400}},
    )

    assert scene["summary"] == {
        "nodes": 2,
        "controls": 2,
        "text": 0,
        "actionable": 1,
        "fused": 1,
        "occluded": 0,
        "dialogs": 0,
        "popups": 0,
    }
    button = scene["nodes"]["tree:agenttoolstogglebutton"]
    assert button["sources"] == ["ocr", "tree"]
    assert button["bbox"]["left"] == 20
    assert button["screen_bbox"]["left"] == 120
    assert button["parent_id"] == "tree:mainwindow"
    assert button["state"]["focused"] is True
    assert button["state"]["expanded"] is True
    assert scene["nodes"]["tree:mainwindow"]["children"] == [
        "tree:agenttoolstogglebutton"
    ]


def test_scene_uses_capture_origin_for_partially_offscreen_window_fusion():
    tree = {
        "controls": [
            {
                "name": "Oversized app",
                "role": "window",
                "bbox": [-260, -150, 1540, 950],
                "depth": 0,
            },
            {
                "name": "Results",
                "role": "data grid",
                "bbox": [7, 215, 1280, 800],
                "depth": 1,
            },
        ]
    }

    scene = build_scene_graph(
        tree,
        [_ocr("Renew", 163, 268, 66, 17)],
        screenshot_size={"width": 1280, "height": 800},
        frame_origin={"x": 0, "y": 0},
        window={"geometry": {"x": -260, "y": -150, "width": 1800, "height": 1100}},
    )

    renew = scene["nodes"]["ocr:renew"]
    assert renew["bbox"]["left"] == 163
    assert renew["screen_bbox"]["left"] == 163
    assert renew["parent_id"] == "tree:results"


def test_scene_targets_prefer_tree_selector_after_ocr_fusion():
    scene = build_scene_graph(
        [{
            "automation_id": "AnalyzeButton",
            "name": "Analyze",
            "role": "button",
            "bbox": {"left": 10, "top": 10, "width": 100, "height": 30},
            "states": ["enabled", "visible"],
        }],
        [_ocr("Analyze", 20, 15)],
        screenshot_size={"width": 200, "height": 100},
    )

    targets = build_scene_targets(scene, {"width": 200, "height": 100})

    assert list(targets) == ["tree:analyzebutton"]
    assert targets["tree:analyzebutton"]["sources"] == ["ocr", "tree"]
    assert targets["tree:analyzebutton"]["suggested_action"] == {
        "type": "click",
        "automation_id": "AnalyzeButton",
        "role": "button",
        "bbox": {
            "left": 10,
            "top": 10,
            "width": 100,
            "height": 30,
            "right": 110,
            "bottom": 40,
        },
    }
    assert targets["tree:analyzebutton"]["capabilities"] == ["focus"]


def test_short_ocr_label_not_absorbed_by_window_with_long_text():
    """A short control label must not merge into the window node.

    Regression: the intro OCR line merged into the window (its name is a
    substring of the intro text), giving the window a paragraph-length text
    blob; the "Firewall" quick-action line then substring-matched that blob
    and was absorbed too — making the button unfindable and unclickable.
    """
    intro = (
        "Hi, I'm VulcansTrace. Paste a Linux firewall log, choose scan "
        "intensity, and I'll flag port scans."
    )
    scene = build_scene_graph(
        [
            {
                "automation_id": "",
                "name": "VulcansTrace",
                "role": "window",
                "bbox": {"left": 0, "top": 0, "width": 1800, "height": 1100},
                "states": ["enabled", "visible"],
            },
            {
                "automation_id": "",
                "name": intro,
                "role": "text",
                "bbox": {"left": 294, "top": 254, "width": 1477, "height": 39},
                "states": ["visible"],
            },
        ],
        [
            _ocr(intro, 291, 255, 1481, 21),
            _ocr("Firewall", 841, 777, 63, 21),
        ],
        screenshot_size={"width": 1800, "height": 1100},
    )

    nodes = scene["nodes"]
    window = nodes["tree:vulcanstrace"]
    # The window absorbed nothing: not the intro (it belongs to the intro
    # TextBlock) and not the short Firewall label (length-bounded matching).
    assert not (window.get("ocr") or [])
    assert not window.get("text")

    intro_block = next(n for n in nodes.values() if n.get("name") == intro)
    assert any(
        (line.get("text") or "").startswith("Hi, I'm VulcansTrace")
        for line in intro_block.get("ocr") or []
    )

    firewall = nodes.get("ocr:firewall")
    assert firewall is not None
    assert firewall["sources"] == ["ocr"]
    assert firewall["text"] == "Firewall"


def test_text_related_bounds_substring_matching():
    from src.scene import _text_related

    assert _text_related("firewall", "firewall")
    assert _text_related("analyze", "analyze")
    # Short label vs similar-length label: substring allowed.
    assert _text_related("firewall", "firewall log input")
    assert _text_related("vulcanstrace", "vulcanstrace app")
    # Short label vs paragraph-length blob: blocked (the window-merge bug).
    intro = "Hi, I'm VulcansTrace. Paste a Linux firewall log, choose scan intensity."
    assert not _text_related("firewall", intro)
    assert not _text_related("vulcanstrace", intro)
    # Empty inputs never match.
    assert not _text_related("", "anything")
    assert not _text_related("anything", "")


def test_scene_targets_advertise_semantic_control_capabilities():
    scene = build_scene_graph(
        [
            {"name": "Query", "role": "edit", "states": ["focusable", "editable"]},
            {"name": "Pinned", "role": "toggle button", "states": ["focusable"]},
            {"name": "Severity", "role": "combo box", "states": ["focusable"]},
            {"name": "Findings", "role": "table", "states": ["focusable"]},
            {"name": "Details", "role": "tree item", "states": ["focusable", "collapsed"]},
        ],
        [],
    )
    targets = build_scene_targets(scene)

    assert targets["tree:query"]["capabilities"] == ["focus", "enter_text"]
    assert targets["tree:pinned"]["capabilities"] == ["focus", "toggle"]
    assert targets["tree:severity"]["capabilities"] == ["focus", "select_option"]
    assert targets["tree:findings"]["capabilities"] == ["focus", "select_row"]
    assert targets["tree:details"]["capabilities"] == ["focus", "expand", "collapse"]


def test_scene_targets_keep_spin_composite_and_hide_template_children():
    scene = {
        "nodes": {
            "tree:duration": {
                "id": "tree:duration",
                "name": "Live stream scenario duration seconds",
                "role": "spin button",
                "sources": ["tree"],
                "actionable": True,
                "state": {"focusable": True, "visible": True},
                "bbox": {"left": 10, "top": 10, "width": 120, "height": 35},
                "children": ["tree:textbox", "tree:pathicon"],
            },
            "tree:textbox": {
                "id": "tree:textbox",
                "name": "TextBox",
                "role": "edit",
                "sources": ["tree"],
                "actionable": True,
                "state": {"editable": True, "visible": True},
                "bbox": {"left": 10, "top": 10, "width": 60, "height": 35},
                "parent_id": "tree:duration",
            },
            "tree:pathicon": {
                "id": "tree:pathicon",
                "name": "Avalonia.Controls.PathIcon",
                "role": "button",
                "sources": ["tree"],
                "actionable": True,
                "state": {"focusable": True, "visible": True},
                "bbox": {"left": 70, "top": 10, "width": 30, "height": 35},
                "parent_id": "tree:duration",
            },
        },
        "roots": ["tree:duration"],
    }

    targets = build_scene_targets(scene)

    assert list(targets) == ["tree:duration"]
    assert targets["tree:duration"]["role"] == "spin button"


def test_scene_targets_hide_scroll_chrome_clr_rows_and_chat_message_rows():
    scene = {
        "nodes": {
            "tree:scrollviewer": {
                "id": "tree:scrollviewer",
                "name": "ScrollViewer",
                "role": "pane",
                "sources": ["tree"],
                "actionable": True,
                "state": {"visible": True},
                "bbox": {"left": 0, "top": 0, "width": 100, "height": 100},
            },
            "tree:line-down": {
                "id": "tree:line-down",
                "name": "Line down",
                "role": "button",
                "sources": ["tree"],
                "actionable": True,
                "state": {"visible": True},
                "bbox": {"left": 90, "top": 80, "width": 10, "height": 20},
            },
            "tree:slash-item": {
                "id": "tree:slash-item",
                "name": "VulcansTrace.Linux.Avalonia.ViewModels.SlashCommandItem",
                "role": "list item",
                "sources": ["tree"],
                "actionable": True,
                "state": {"visible": True},
                "bbox": {"left": 0, "top": 0, "width": 100, "height": 30},
            },
            "tree:conversation": {
                "id": "tree:conversation",
                "name": "Agent conversation",
                "role": "list",
                "sources": ["tree"],
                "actionable": False,
                "state": {"visible": True},
                "bbox": {"left": 0, "top": 0, "width": 300, "height": 200},
                "children": ["tree:message"],
            },
            "tree:message": {
                "id": "tree:message",
                "name": "VulcansTrace at 12:00: Ready.",
                "role": "list item",
                "sources": ["tree"],
                "actionable": True,
                "state": {"visible": True},
                "bbox": {"left": 0, "top": 0, "width": 250, "height": 60},
                "parent_id": "tree:conversation",
            },
        },
        "roots": [
            "tree:scrollviewer",
            "tree:line-down",
            "tree:slash-item",
            "tree:conversation",
        ],
    }

    targets = build_scene_targets(scene)

    assert "tree:scrollviewer" not in targets
    assert "tree:line-down" not in targets
    assert "tree:slash-item" not in targets
    assert "tree:message" not in targets


def test_duplicate_ocr_text_keeps_identity_when_detection_order_changes():
    previous = build_scene_graph(
        [],
        [_ocr("none", 10, 10), _ocr("none", 110, 10)],
        screenshot_size={"width": 300, "height": 100},
    )
    current = build_scene_graph(
        [],
        [_ocr("none", 112, 11), _ocr("none", 12, 11)],
        screenshot_size={"width": 300, "height": 100},
        previous=previous,
    )

    assert current["nodes"]["ocr:none"]["bbox"]["left"] == 12
    assert current["nodes"]["ocr:none:2"]["bbox"]["left"] == 112


def test_identity_survives_accessibility_to_ocr_source_transition():
    previous = build_scene_graph(
        [{
            "automation_id": "RunButton",
            "name": "Run",
            "role": "button",
            "bbox": {"left": 10, "top": 10, "width": 70, "height": 20},
        }],
        [],
    )
    current = build_scene_graph([], [_ocr("Run", 12, 11)], previous=previous)

    assert list(current["nodes"]) == ["tree:runbutton"]
    assert current["nodes"]["tree:runbutton"]["sources"] == ["ocr"]


def test_short_ocr_label_does_not_inherit_unrelated_long_text_identity():
    previous = build_scene_graph(
        [],
        [_ocr("Paste or type firewall log lines here", 10, 10, 260)],
    )
    current = build_scene_graph(
        [],
        [_ocr("Firewall", 12, 10)],
        previous=previous,
    )

    assert list(current["nodes"]) == ["ocr:firewall"]


def test_replaced_semantic_control_does_not_keep_previous_view_identity():
    previous = build_scene_graph(
        [{"name": "Findings Table", "role": "data grid", "bbox": [10, 10, 300, 200]}],
        [],
    )
    current = build_scene_graph(
        [{"name": "Rules Catalog Table", "role": "data grid", "bbox": [10, 10, 300, 200]}],
        [],
        previous=previous,
    )

    assert list(current["nodes"]) == ["tree:rules-catalog-table"]


def test_relayout_does_not_move_a_label_derived_id_onto_a_differently_labelled_cell():
    """A cell "src" scrolled into
    view above "test"; with no id of its own from before it adopted
    ``tree:test`` on role, source and geometry alone, which pushed "test" onto
    ``tree:vtcu-papers-navigation-files`` and the real cell onto ``:2``. A name
    query then resolved to an id whose retained record named another cell."""
    previous = build_scene_graph(
        [
            {"name": "test", "role": "table cell", "bbox": [141, 250, 615, 282]},
            {"name": "vtcu-papers-navigation-files", "role": "table cell", "bbox": [141, 282, 615, 314]},
        ],
        [],
    )
    current = build_scene_graph(
        [
            {"name": "src", "role": "table cell", "bbox": [141, 218, 615, 250]},
            {"name": "test", "role": "table cell", "bbox": [141, 250, 615, 282]},
            {"name": "vtcu-papers-navigation-files", "role": "table cell", "bbox": [141, 282, 615, 314]},
        ],
        [],
        previous=previous,
    )

    assert {node_id: node["name"] for node_id, node in current["nodes"].items()} == {
        "tree:src": "src",
        "tree:test": "test",
        "tree:vtcu-papers-navigation-files": "vtcu-papers-navigation-files",
    }


def test_a_label_derived_id_does_not_pass_through_a_nameless_node_to_another_label():
    """FeatherPad's Open dialog had Open at `tree:open:3` and Cancel at
    `tree:cancel`. The editor's next read lent those ids to two nameless
    buttons, and the next Open dialog took them back crosswise: its reply
    listed `tree:cancel` labeled "Open" and `tree:open:3` labeled "Cancel",
    and a model that trusted the id pressed Cancel."""
    def dialog(previous=None):
        return build_scene_graph([
            {"name": "Open", "role": "button", "bbox": {"left": 541, "top": 347, "width": 80, "height": 24}},
            {"name": "Cancel", "role": "button", "bbox": {"left": 541, "top": 377, "width": 80, "height": 24}},
        ], [], previous=previous)

    editor = build_scene_graph([
        {"name": "", "role": "button", "bbox": {"left": 560, "top": 449, "width": 24, "height": 23}},
        {"name": "", "role": "button", "bbox": {"left": 587, "top": 449, "width": 24, "height": 23}},
    ], [], previous=dialog())
    again = {node["name"]: node_id for node_id, node in dialog(previous=editor)["nodes"].items()}

    assert not [node_id for node_id in editor["nodes"] if node_id.startswith(("tree:open", "tree:cancel"))]
    assert not again["Open"].startswith("tree:cancel") and not again["Cancel"].startswith("tree:open")


def test_a_dialog_opened_again_after_another_window_keeps_its_buttons_ids():
    """Each FeatherPad Open dialog is a new window, read after the editor.
    Boxes are relative to the window a scene was read from, yet the editor's
    nameless buttons took the dialog's ids on position and the next dialog
    took them back in another order: one id named Open in one dialog and
    Cancel in the next. Beside another window's scene, only a shared label,
    automation id or native window carries an id over."""
    def dialog(window_id, previous=None):
        return build_scene_graph([
            {"name": "Open", "role": "button", "bbox": {"left": 541, "top": 347, "width": 80, "height": 24}},
            {"name": "Cancel", "role": "button", "bbox": {"left": 541, "top": 377, "width": 80, "height": 24}},
        ], [], window={"window_id": window_id, "title": "Open file..."}, previous=previous)

    def labeled(scene):
        return {node["name"]: node_id for node_id, node in scene["nodes"].items() if node["name"]}

    first = dialog(12582998)
    editor = build_scene_graph([
        {"name": "", "role": "button", "bbox": {"left": 560, "top": 449, "width": 24, "height": 23}},
        {"name": "", "role": "button", "bbox": {"left": 587, "top": 449, "width": 24, "height": 23}},
    ], [], window={"window_id": 12582919, "title": "notes.txt"}, previous=first)

    assert labeled(dialog(12583003, previous=editor)) == labeled(first)


def test_nested_tree_builds_parent_child_relationships():
    scene = build_scene_graph(
        {
            "automation_id": "RootPanel",
            "name": "Root",
            "role": "panel",
            "children": [{
                "automation_id": "ChildButton",
                "name": "Child",
                "role": "button",
                "bbox": [10, 10, 80, 40],
            }],
        },
        [],
    )

    assert scene["roots"] == ["tree:rootpanel"]
    assert scene["nodes"]["tree:childbutton"]["parent_id"] == "tree:rootpanel"


def test_scene_delta_reports_state_geometry_focus_and_membership_changes():
    previous = build_scene_graph(
        [
            {
                "automation_id": "Input",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 110, 40],
                "states": ["enabled", "visible", "focused"],
            },
            {
                "automation_id": "OldButton",
                "name": "Old",
                "role": "button",
                "bbox": [10, 60, 80, 90],
            },
        ],
        [],
    )
    current = build_scene_graph(
        [{
            "automation_id": "Input",
            "name": "Query",
            "role": "edit",
            "bbox": [20, 15, 120, 45],
            "states": ["enabled", "visible"],
        }],
        [_ocr("Done", 10, 70)],
        previous=previous,
    )

    delta = diff_scenes(previous, current)

    assert delta["removed"] == ["tree:oldbutton"]
    assert delta["added"] == ["ocr:done"]
    assert "bbox" in delta["changed"]["tree:input"]
    assert "state" in delta["changed"]["tree:input"]
    assert delta["focus"] == {
        "before": ["tree:input"],
        "after": [],
        "changed": True,
    }
    assert delta["summary"] == {"added": 1, "removed": 1, "changed": 1, "total": 2}


def test_mismatched_text_does_not_fuse_only_because_boxes_overlap():
    scene = build_scene_graph(
        [{
            "automation_id": "SaveButton",
            "name": "Save",
            "role": "button",
            "bbox": [10, 10, 100, 40],
        }],
        [_ocr("Cancel", 20, 15)],
    )

    assert set(scene["nodes"]) == {"tree:savebutton", "ocr:cancel"}


def test_placeholder_automation_ids_do_not_override_semantic_identity():
    scene = build_scene_graph(
        [
            {"automation_id": "-1", "name": "Panel", "role": "panel", "bbox": [0, 0, 50, 50]},
            {"automation_id": "-1", "name": "Panel", "role": "panel", "bbox": [50, 0, 100, 50]},
        ],
        [],
    )

    assert set(scene["nodes"]) == {"tree:panel", "tree:panel:2"}
    assert all(not node["automation_id"] for node in scene["nodes"].values())


def test_off_window_accessibility_box_is_not_clipped_into_visible_scene():
    scene = build_scene_graph(
        [{
            "name": "Offscreen",
            "role": "button",
            "bbox": [900, 900, 1000, 950],
            "states": [],
        }],
        [],
        screenshot_size={"width": 400, "height": 300},
        window={"geometry": {"x": 100, "y": 100, "width": 400, "height": 300}},
    )

    node = scene["nodes"]["tree:offscreen"]
    assert node["bbox"] is None
    assert node["screen_bbox"]["left"] == 900
    assert node["state"]["visible"] is False


def test_accessibility_window_origin_overrides_decorated_window_geometry():
    scene = build_scene_graph(
        [
            {"name": "App", "role": "window", "bbox": [100, 50, 500, 350], "depth": 0},
            {"name": "Button", "role": "button", "bbox": [120, 150, 220, 190], "depth": 1},
        ],
        [],
        screenshot_size={"width": 400, "height": 300},
        window={"geometry": {"x": 100, "y": 100, "width": 400, "height": 300}},
    )

    assert scene["nodes"]["tree:button"]["bbox"]["top"] == 100


def test_diff_ignores_subpixel_bbox_jitter():
    before = build_scene_graph(
        [{"name": "OK", "role": "button", "bbox": [10, 10, 70, 34], "depth": 0}],
        [],
    )
    after = build_scene_graph(
        [{"name": "OK", "role": "button", "bbox": [11, 10, 71, 34], "depth": 0}],
        [],
        previous=before,
    )

    delta = diff_scenes(before, after)

    assert delta["summary"]["changed"] == 0


def test_diff_reports_real_bbox_moves():
    before = build_scene_graph(
        [{"name": "OK", "role": "button", "bbox": [10, 10, 70, 34], "depth": 0}],
        [],
    )
    after = build_scene_graph(
        [{"name": "OK", "role": "button", "bbox": [25, 10, 85, 34], "depth": 0}],
        [],
        previous=before,
    )

    delta = diff_scenes(before, after)

    assert delta["summary"]["changed"] == 1
    assert "bbox" in delta["changed"]["tree:ok"]


def test_effects_report_window_focus_and_control_changes():
    previous = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 110, 40],
                "states": ["focused"],
            }
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 110, 40],
            },
            {"name": "Log Diff", "role": "dialog", "bbox": [200, 100, 700, 500]},
            {
                "automation_id": "DiffCloseButton",
                "name": "Close",
                "role": "button",
                "bbox": [640, 110, 690, 135],
                "states": ["focused"],
            },
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["initial"] is False
    assert effects["windows_opened"] == [
        {
            "id": "tree:log-diff",
            "title": "Log Diff",
            "purpose": "info",
            "buttons": ["Close"],
            "message": "",
        }
    ]
    assert effects["windows_closed"] == []
    assert effects["focus"] == {
        "before": ["tree:queryinput"],
        "after": ["tree:diffclosebutton"],
        "changed": True,
    }
    added_ids = [entry["id"] for entry in effects["controls_added"]]
    assert added_ids == ["tree:diffclosebutton"]
    assert effects["controls_removed"] == []
    assert effects["counts"]["windows_opened"] == 1
    assert effects["counts"]["controls_added"] == 1


def test_effects_flatten_state_transitions_by_flag():
    previous = build_scene_graph(
        [
            {
                "automation_id": "CancelButton",
                "name": "Cancel",
                "role": "button",
                "bbox": [10, 10, 90, 40],
                "visible": False,
            }
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "automation_id": "CancelButton",
                "name": "Cancel",
                "role": "button",
                "bbox": [10, 10, 90, 40],
            }
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["states_changed"] == {
        "tree:cancelbutton.offscreen": [True, False],
        "tree:cancelbutton.visible": [False, True],
    }
    assert effects["counts"]["states_changed"] == 2


def test_effects_report_text_changes_and_changed_regions():
    previous = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 200, 30],
                "value": "",
            }
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 200, 30],
                "value": "hello",
            }
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["text_changed"] == [
        {
            "id": "tree:queryinput",
            "field": "value",
            "before": "",
            "after": "hello",
        }
    ]
    assert effects["changed_regions"] == [
        {"left": 10, "top": 10, "right": 200, "bottom": 30}
    ]


def test_effects_cap_noisy_buckets_and_report_counts():
    previous = build_scene_graph([], [])
    current = build_scene_graph(
        [
            {
                "name": f"Row {index}",
                "role": "list item",
                "bbox": [10, 10 + index * 24, 200, 30 + index * 24],
            }
            for index in range(15)
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert len(effects["controls_added"]) == 10
    assert effects["counts"]["controls_added"] == 15
    added_ids = [entry["id"] for entry in effects["controls_added"]]
    assert added_ids == sorted(added_ids)
    assert all(
        entry["label"].startswith("Row ")
        for entry in effects["controls_added"]
    )
    assert effects["controls_removed"] == []
    assert effects["counts"]["text_changed"] == 0


def test_effects_initial_when_no_previous_scene():
    current = build_scene_graph(
        [
            {
                "automation_id": "SendButton",
                "name": "Send",
                "role": "button",
                "bbox": [10, 10, 90, 40],
            }
        ],
        [],
    )

    effects = summarize_effects(None, current)

    assert effects["initial"] is True
    assert effects["windows_opened"] == []
    assert effects["controls_added"] == []
    assert effects["text_changed"] == []
    assert effects["states_changed"] == {}
    assert effects["changed_regions"] == []
    assert effects["focus"] == {"before": [], "after": [], "changed": False}
    assert effects["counts"]["controls_added"] == 0


def _expectation_scenes():
    previous = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 110, 40],
                "states": ["focused"],
            }
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "automation_id": "QueryInput",
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 110, 40],
            },
            {"name": "Log Diff", "role": "dialog", "bbox": [200, 100, 700, 500]},
            {
                "automation_id": "DiffCloseButton",
                "name": "Close",
                "role": "button",
                "bbox": [640, 110, 690, 135],
                "states": ["focused"],
            },
        ],
        [],
        previous=previous,
    )
    return summarize_effects(previous, current)


def test_expectations_all_met():
    effects = _expectation_scenes()

    verdict = check_expectations(
        effects,
        {
            "focus": "tree:diffclosebutton",
            "window_opened": "Log Diff",
            "control_added": "Close",
            "state": {"tree:queryinput.focused": False},
        },
    )

    assert verdict["expectations_met"] is True
    assert len(verdict["results"]) == 4
    assert all(result["met"] for result in verdict["results"])


def test_dialog_opened_counts_a_dialog_another_process_opened():
    """Ctrl+Shift+S in GNOME Text Editor opens the portal's "Save a File",
    a window of another process: the editor's own effects never list it,
    and `expect: dialog_opened` read unmet though the dialog was on screen."""
    effects = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    opened = [{"id": None, "title": "Save a File", "source": "external"}]

    with_external = check_expectations(effects, {"dialog_opened": "Save"},
                                       external_dialogs_opened=opened)
    without = check_expectations(effects, {"dialog_opened": "Save"})

    assert with_external["expectations_met"] is True
    assert without["expectations_met"] is False


def test_a_null_clause_expects_nothing_of_its_kind():
    """A Mousepad save whose model added `dialog_opened: null` to say "no
    further dialog" answered error with the copy written: read as a
    substring, null named nothing and could never hold. It holds when
    nothing of that kind happened, and fails when something did."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    nulls = {key: None for key in ("window_opened", "window_closed", "dialog_opened", "popup_opened",
                                   "popup_closed", "control_added", "control_removed", "text_added",
                                   "text_removed")}
    verdict = check_expectations(quiet, nulls)
    assert verdict["expectations_met"] is True
    assert {row["expectation"] for row in verdict["results"]} == {f"{key}: null" for key in nulls}

    replace = [{"id": None, "title": "Replace File?", "source": "external"}]
    opened = check_expectations(quiet, {"dialog_opened": None}, external_dialogs_opened=replace)
    assert opened["expectations_met"] is False
    assert opened["results"][0]["actual"] == replace


def test_an_empty_window_clause_expects_one_of_its_kind():
    """Models meaning "a window closes" after Ctrl+W wrote
    `window_closed: null`, which expects none. `{}` expects one, whichever
    it is, and a `title` narrows it as in dialog_opened's mapping."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    closed = dict(quiet, windows_closed=[{"id": "tree:revised", "title": "revised-note.txt - Mousepad"}])
    assert check_expectations(closed, {"window_closed": {}})["expectations_met"] is True
    assert check_expectations(closed, {"window_closed": {"title": "revised"}})["expectations_met"] is True
    assert check_expectations(closed, {"window_closed": {"title": "source"}})["expectations_met"] is False
    assert check_expectations(quiet, {"window_closed": {}})["expectations_met"] is False
    assert check_expectations(closed, {"window_closed": None})["expectations_met"] is False


def test_an_empty_text_clause_expects_some_text_of_its_kind():
    """A KCalc run pressed 1 with `text_added: null`, and two work-order
    approvals clicked with it, meaning "some text appears"; each met an
    error over the text that had appeared. `{}` expects some text on the
    clause's side, whatever it reads; null still expects none, and a text
    clause takes no other mapping."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    typed = dict(quiet, text_changed=[{"id": "tree:edit:3", "field": "text", "before": "", "after": "1"}])
    assert check_expectations(typed, {"text_added": {}})["expectations_met"] is True
    assert check_expectations(typed, {"text_added": None})["expectations_met"] is False
    assert check_expectations(typed, {"text_removed": {}})["expectations_met"] is False
    assert check_expectations(quiet, {"text_added": {}})["expectations_met"] is False
    assert check_expectations(quiet, {"text_removed": {}})["expectations_met"] is False

    cleared = dict(quiet, text_changed=[{"id": "tree:edit:3", "field": "text", "before": "1", "after": ""}])
    assert check_expectations(cleared, {"text_removed": {}})["expectations_met"] is True
    assert check_expectations(cleared, {"text_added": {}})["expectations_met"] is False

    saved = dict(quiet, text_added=[{"id": "tree:status", "text": "Saved", "role": "label"}])
    verdict = check_expectations(saved, {"text_added": {}})
    assert verdict["expectations_met"] is True
    assert verdict["results"][0]["expectation"] == "text_added: {}"

    named = check_expectations(typed, {"text_added": {"text": "1"}})
    assert named["expectations_met"] is None
    assert named["results"][0]["unsupported"] is True


def test_an_unmet_window_opened_names_the_dialogs_other_windows_opened():
    """Mousepad's Save As is a window of its own: the editor's observation
    listed only the chooser inside it, so `window_opened: "Save"` was unmet
    while `dialog_opened: "Save"`, which reads the dialogs other windows
    opened, held. The unmet row names those dialogs."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    chooser = dict(quiet, windows_opened=[
        {"id": "tree:file-chooser-widget", "title": "File Chooser Widget", "purpose": "file_chooser"}])
    save_as = [{"id": None, "title": "Save As", "source": "external"}]
    verdict = check_expectations(
        chooser, {"window_opened": "Save", "dialog_opened": "Save"}, external_dialogs_opened=save_as)
    rows = {row["expectation"]: row for row in verdict["results"]}
    assert rows["window_opened: Save"]["met"] is False
    assert rows["window_opened: Save"]["dialogs_opened"] == ["Save As"]
    assert rows["dialog_opened: Save"]["met"] is True
    assert "dialogs_opened" not in rows["dialog_opened: Save"]


def test_an_unmet_opening_check_says_when_text_appeared_in_the_window():
    """Work-order runs clicked Open with `window_opened: {}` or
    `dialog_opened: {}`; the order's detail replaces the queue inside the
    window, so nothing opened. Such a row says text appeared in the
    window; one that names what did open, a met one, and one over a
    window where no text appeared do not."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    detail = dict(quiet, text_added=[{"id": "tree:summary", "text": "Replace the cooling pump", "role": "label"}])
    verdict = check_expectations(detail, {"window_opened": {}, "dialog_opened": {}, "popup_opened": "menu"})
    assert verdict["expectations_met"] is False
    assert [row.get("window_text_added") for row in verdict["results"]] == [True, True, True]

    assert "window_text_added" not in check_expectations(quiet, {"window_opened": {}})["results"][0]
    opened = dict(detail, windows_opened=[{"id": "tree:about", "title": "About"}])
    rows = check_expectations(opened, {"window_opened": "Save", "dialog_opened": {}})["results"]
    assert [row["met"] for row in rows] == [False, True]
    assert not any("window_text_added" in row for row in rows)


def test_text_a_control_gains_or_drops_in_place_meets_its_clause():
    """Saving the copy dropped the `*` that marks unsaved changes from
    Mousepad's title, yet `text_removed: "*"` answered unmet: the clauses
    read only controls that appeared or vanished. Text a control gains or
    drops in place meets them and text it keeps does not; an unmet row
    names the changes it saw, as a work order's status going to processing
    before it reads approved. A clipped side proves no text absent."""
    quiet = summarize_effects(build_scene_graph([], []), build_scene_graph([], []))
    saved = dict(quiet, text_changed=[{"id": "tree:902", "field": "name",
                                       "before": "*~/notes/revised-note.txt - Mousepad",
                                       "after": "~/notes/revised-note.txt - Mousepad"}])
    assert check_expectations(saved, {"text_removed": "*"})["expectations_met"] is True
    assert check_expectations(saved, {"text_added": "revised-note"})["expectations_met"] is False
    assert check_expectations(saved, {"text_added": None})["expectations_met"] is True
    assert check_expectations(saved, {"text_removed": None})["expectations_met"] is False

    processing = dict(quiet, text_changed=[{"id": "tree:status-review", "field": "name",
                                            "before": "status: review", "after": "status: processing"}])
    assert check_expectations(
        processing, {"text_added": "processing", "text_removed": "review"})["expectations_met"] is True
    unmet = check_expectations(processing, {"text_added": "approved"})
    assert unmet["expectations_met"] is False
    assert unmet["results"][0]["changed"] == [
        {"id": "tree:status-review", "from": "status: review", "to": "status: processing"}]

    clipped = dict(quiet, text_changed=[{"id": "tree:document", "field": "text",
                                         "before": "x" * 77 + "...",
                                         "after": "Dear Mike, " + "x" * 66 + "..."}])
    assert check_expectations(clipped, {"text_added": "Dear Mike"})["expectations_met"] is False


def test_text_whose_ids_move_with_it_is_read_across_the_shown_controls():
    """KCalc names its controls by their text, so their ids move with it:
    after Return its hidden history edit took the input line's id, and the
    input line, which had read `1234*5678`, took the id of the result
    panel. `text_removed: "1234*5678"` answered unmet though no shown
    control read it any more. Text a shown control holds on one side of the
    action and no shown control holds on the other meets the clause; a
    hidden control neither shows text nor hides it."""
    def scene(*nodes: Dict[str, Any]) -> Dict[str, Any]:
        return {"nodes": {node["id"]: node for node in nodes}}

    before = scene(
        {"id": "tree:edit", "role": "edit", "name": "", "text": "", "state": {"hidden": True}},
        {"id": "tree:1234-5678", "role": "edit", "name": "1234*5678", "text": "1234*5678", "state": {}},
        {"id": "tree:7006652", "role": "panel", "name": "7006652", "text": "", "state": {}},
    )
    history = {"id": "tree:1234-5678", "role": "edit", "name": "1234*5678=7006652",
               "text": "1234*5678=7006652", "state": {"hidden": True}}
    line = {"id": "tree:7006652", "role": "edit", "name": "7006652", "text": "7006652", "state": {}}
    expect = {"text_added": "7006652", "text_removed": "1234*5678"}

    after = scene(history, line)
    verdict = check_expectations(
        summarize_effects(before, after), expect, before_scene=before, after_scene=after)
    assert verdict["expectations_met"] is True

    shown = scene(dict(history, state={}), line)
    verdict = check_expectations(
        summarize_effects(before, shown), expect, before_scene=before, after_scene=shown)
    assert [(row["expectation"], row["met"]) for row in verdict["results"]] == [
        ("text_added: 7006652", True), ("text_removed: 1234*5678", False)]


def test_control_removed_matches_before_scene_label() -> None:
    before = build_scene_graph(
        [
            {
                "automation_id": "ConfirmationPanel",
                "name": "Discard result set confirmation",
                "role": "panel",
                "bbox": [10, 10, 300, 200],
            }
        ],
        [],
    )
    after = build_scene_graph([], [], previous=before)
    effects = summarize_effects(before, after)

    verdict = check_expectations(
        effects,
        {"control_removed": "Discard result set confirmation"},
        before_scene=before,
        after_scene=after,
    )

    assert verdict["expectations_met"] is True

def test_control_removed_uses_semantic_before_after_absence() -> None:
    before = build_scene_graph(
        [
            {
                "automation_id": "ConfirmationPanel",
                "name": "Discard result set confirmation",
                "role": "panel",
                "bbox": [10, 10, 300, 200],
            },
            {
                "automation_id": "KeepResult",
                "name": "Keep result set",
                "role": "button",
                "bbox": [20, 150, 120, 190],
            },
        ],
        [],
    )
    after = build_scene_graph([], [], previous=before)
    effects = summarize_effects(before, after)
    effects["controls_removed"] = ["tree:keepresult"]

    verdict = check_expectations(
        effects,
        {"control_removed": "Discard result set confirmation"},
        before_scene=before,
        after_scene=after,
    )

    assert verdict["expectations_met"] is True


def test_expectations_partial_failure_reports_actuals():
    effects = _expectation_scenes()

    verdict = check_expectations(
        effects,
        {"window_opened": "Log Diff", "window_closed": "Nope"},
    )

    assert verdict["expectations_met"] is False
    met, failed = verdict["results"]
    assert met["met"] is True
    assert failed["expectation"] == "window_closed: Nope"
    assert failed["met"] is False
    assert failed["actual"] == []


def test_expectations_without_effects_are_inconclusive():
    verdict = check_expectations(None, {"focus": "tree:queryinput"})

    assert verdict["expectations_met"] is None
    assert verdict["results"] == []
    assert "no effects computed" in verdict["note"]


def test_expectations_state_flag_checks_after_value():
    effects = _expectation_scenes()

    verdict = check_expectations(
        effects,
        {
            "state": {"tree:queryinput.focused": True},
            "bogus_key": "x",
        },
    )

    # A typo never passes as verified, and never reads as the action failing.
    assert verdict["expectations_met"] is None
    state_result, bogus_result = verdict["results"]
    assert state_result["expectation"] == "state: tree:queryinput.focused -> True"
    assert state_result["met"] is False
    assert state_result["actual"] is False
    assert bogus_result["expectation"] == "bogus_key (unsupported)"
    assert bogus_result["met"] is None
    assert bogus_result["unsupported"] is True
    assert "supported:" in bogus_result["reason"]


def test_expectations_state_key_that_names_no_node_flag_is_unknown_vocabulary():
    """``state: {chooser_view: ...}``
    on an applied click scored as an unmet check and read as a failed action."""
    effects = _expectation_scenes()

    verdict = check_expectations(
        effects, {"state": {"chooser_view": "project folder listing"}}
    )

    assert verdict["expectations_met"] is None
    (row,) = verdict["results"]
    assert row["met"] is None
    assert row["unsupported"] is True
    assert "node_id.flag" in row["reason"]


def test_expectations_window_opened_unmet_names_the_attached_scope():
    """The picker's Open click closed the
    picker and opened a toplevel the attached observation cannot see."""
    effects = {"windows_opened": [], "windows_closed": [{"id": "tree:pick-files", "title": "Pick Files"}]}

    verdict = check_expectations(effects, {"window_opened": "maintenance-final.pdf"})

    assert verdict["expectations_met"] is False
    (row,) = verdict["results"]
    assert row["met"] is False
    assert row["scope"] == "attached_window"
    assert "`windows`" in row["reason"]


def test_expectations_match_beyond_display_cap():
    anchor = {
        "automation_id": "Anchor",
        "name": "Anchor",
        "role": "pane",
        "bbox": [0, 0, 50, 20],
    }
    fillers = [
        {
            "text": f"Filler {i:02d}",
            "role": "text",
            "bbox": [10, 30 + i * 20, 110, 44 + i * 20],
        }
        for i in range(12)
    ]
    wanted = {
        "text": "Zeta Findings",
        "role": "text",
        "bbox": [10, 300, 160, 320],
    }
    previous = build_scene_graph([anchor], [])
    current = build_scene_graph(
        [anchor] + fillers + [wanted], [], previous=previous
    )

    narrow = summarize_effects(previous, current)
    assert check_expectations(
        narrow, {"control_added": "Zeta Findings"}
    )["expectations_met"] is False

    wide = summarize_effects(previous, current, cap=100)
    verdict = check_expectations(wide, {"control_added": "Zeta Findings"})
    assert verdict["expectations_met"] is True


def test_expectations_match_beyond_legacy_100_entry_cap():
    anchor = {
        "automation_id": "Anchor",
        "name": "Anchor",
        "role": "pane",
        "bbox": [0, 0, 50, 20],
    }
    fillers = [
        {
            "automation_id": f"Filler{index:03d}",
            "name": f"Filler {index:03d}",
            "role": "text",
            "bbox": [10, 30 + index * 20, 110, 44 + index * 20],
        }
        for index in range(150)
    ]
    wanted = {
        "automation_id": "ZetaRulesCatalog",
        "name": "Rules Catalog Table",
        "role": "data grid",
        "bbox": [10, 3040, 160, 3080],
    }
    previous = build_scene_graph([anchor], [])
    current = build_scene_graph(
        [anchor] + fillers + [wanted],
        [],
        previous=previous,
    )

    legacy = summarize_effects(previous, current, cap=100)
    assert check_expectations(
        legacy,
        {"control_added": "Rules Catalog Table"},
    )["expectations_met"] is False

    scene_sized = summarize_effects(
        previous,
        current,
        cap=_expectation_effect_cap(previous, current),
    )
    assert check_expectations(
        scene_sized,
        {"control_added": "Rules Catalog Table"},
    )["expectations_met"] is True


def test_expectations_match_state_transition_beyond_default_state_cap():
    previous = build_scene_graph(
        [
            {
                "automation_id": f"Node{index:02d}",
                "name": f"Node {index:02d}",
                "role": "button",
                "bbox": [0, index * 25, 50, index * 25 + 20],
            }
            for index in range(20)
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "automation_id": f"Node{index:02d}",
                "name": f"Node {index:02d}",
                "role": "button",
                "bbox": [0, index * 25, 50, index * 25 + 20],
                "states": ["focused"],
            }
            for index in range(20)
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current, cap=100)
    wanted = "tree:node19.focused"

    assert effects["counts"]["states_changed"] == 20
    assert wanted in effects["states_changed"]
    assert check_expectations(
        effects, {"state": {wanted: True}}
    )["expectations_met"] is True


def _id_fallback_scenes(after_state):
    before = {
        "nodes": {
            "tree:operations": {
                "name": "Operations",
                "role": "list item",
                "bbox": {"left": 0, "top": 100, "right": 120, "bottom": 130},
                "state": {"selected": False},
            }
        }
    }
    after = {
        "nodes": {
            "tree:operations:1": {
                "name": "Operations",
                "role": "list item",
                "bbox": {"left": 0, "top": 100, "right": 120, "bottom": 130},
                "state": after_state,
            }
        }
    }
    return before, after


def test_state_expect_identity_fallback_across_rebuild():
    """A rebuilt node id must not defeat a state expect: identity wins."""
    before, after = _id_fallback_scenes({"selected": True})
    verdict = check_expectations(
        {"states_changed": {}},
        {"state": {"tree:operations.selected": True}},
        before_scene=before,
        after_scene=after,
    )
    assert verdict["expectations_met"] is True
    assert verdict["results"][0]["actual"] is True


def test_state_expect_identity_fallback_negative():
    before, after = _id_fallback_scenes({"selected": False})
    verdict = check_expectations(
        {"states_changed": {}},
        {"state": {"tree:operations.selected": True}},
        before_scene=before,
        after_scene=after,
    )
    assert verdict["expectations_met"] is False
    assert verdict["results"][0]["actual"] is False


def test_state_expect_without_scenes_stays_null():
    verdict = check_expectations(
        {"states_changed": {}},
        {"state": {"tree:operations.selected": True}},
    )
    assert verdict["expectations_met"] is False
    assert verdict["results"][0]["actual"] is None


def test_identity_not_inherited_across_large_distance():
    before = build_scene_graph(
        [{"name": "Close", "role": "button", "bbox": [10, 10, 70, 34], "depth": 0}],
        [],
    )
    after = build_scene_graph(
        [{"name": "Close", "role": "button", "bbox": [810, 410, 870, 434], "depth": 0}],
        [],
        previous=before,
    )

    assert next(iter(after["nodes"])) != next(iter(before["nodes"]))
    delta = diff_scenes(before, after)
    assert delta["summary"]["added"] == 1
    assert delta["summary"]["removed"] == 1
    assert delta["summary"]["changed"] == 0


def test_identity_survives_small_move():
    before = build_scene_graph(
        [{"name": "Close", "role": "button", "bbox": [10, 10, 70, 34], "depth": 0}],
        [],
    )
    after = build_scene_graph(
        [{"name": "Close", "role": "button", "bbox": [100, 60, 160, 84], "depth": 0}],
        [],
        previous=before,
    )

    assert next(iter(after["nodes"])) == next(iter(before["nodes"]))


def test_scene_exposes_calibrated_coordinate_window():
    scene = build_scene_graph(
        [
            {"name": "App", "role": "window", "bbox": [200, 150, 1480, 950], "depth": 0},
            {"name": "OK", "role": "button", "bbox": [220, 200, 280, 224], "depth": 1},
        ],
        [],
        screenshot_size={"width": 1280, "height": 800},
        window={"geometry": {"x": 200, "y": 180, "width": 1280, "height": 770}},
    )

    geometry = scene["coordinate_window"]["geometry"]
    assert geometry["x"] == 200
    assert geometry["y"] == 150  # AT-SPI client origin, not decorated y=180


# ── Scoped targeting (resolve_query, ancestor_path) ─────────────────────


def _duplex_scene() -> dict:
    """Two panels each owning a 'Firewall' list item (duplicate labels)."""
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "VulcansTrace",
                "role": "window",
                "depth": 0,
                "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
            },
            {
                "automation_id": "AgentToolsPanel",
                "name": "Agent Tools",
                "role": "pane",
                "depth": 1,
                "parent_automation_id": "MainWindow",
                "bbox": {"left": 0, "top": 0, "width": 400, "height": 600},
            },
            {
                "name": "Firewall",
                "role": "list item",
                "depth": 2,
                "parent_automation_id": "AgentToolsPanel",
                "actions": ["click"],
                "bbox": {"left": 10, "top": 40, "width": 120, "height": 24},
            },
            {
                "automation_id": "FindingsPanel",
                "name": "Findings",
                "role": "pane",
                "depth": 1,
                "parent_automation_id": "MainWindow",
                "bbox": {"left": 400, "top": 0, "width": 400, "height": 600},
            },
            {
                "name": "Firewall",
                "role": "list item",
                "depth": 2,
                "parent_automation_id": "FindingsPanel",
                "actions": ["click"],
                "bbox": {"left": 410, "top": 40, "width": 120, "height": 24},
            },
        ]
    }
    return build_scene_graph(
        tree, [], screenshot_size={"width": 800, "height": 600}
    )


def test_resolve_query_scoped_by_landmark_label():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall", "within": "Agent Tools"})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:firewall"
    (match,) = result["matches"]
    assert match["path"] == ["VulcansTrace", "Agent Tools"]
    assert match["bbox"]["left"] == 10
    assert result["alternatives"] == 0


def test_resolve_query_within_accepts_node_id():
    scene = _duplex_scene()

    result = resolve_query(
        scene, {"name": "Firewall", "within": "tree:findingspanel"}
    )

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:firewall:2"


def test_resolve_query_ambiguous_duplicates_carry_paths():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall"})

    assert result["status"] == "ambiguous"
    assert "node_id" not in result
    paths = sorted(match["path"][-1] for match in result["matches"])
    assert paths == ["Agent Tools", "Findings"]
    for match in result["matches"]:
        assert match["role"] == "list item"
        assert match["bbox"]
        assert "state" in match


def _chooser_rows(*rows: str, nested: bool = True) -> dict:
    """GTK4's file chooser as the live tree showed it: each file a named
    table cell holding a same-named table cell."""
    controls: list = [
        {"name": "Pick Files", "role": "dialog", "depth": 0, "bbox": [0, 0, 600, 400]},
        {"name": "Files", "role": "pane", "depth": 1, "bbox": [0, 40, 600, 360]},
    ]
    for index, row in enumerate(rows):
        top = 40 + 30 * index
        controls.append({"name": row, "role": "table cell", "depth": 2, "bbox": [0, top, 600, 30]})
        if nested:
            controls.append({"name": row, "role": "table cell", "depth": 3, "bbox": [0, top, 600, 30]})
    return build_scene_graph(controls, [])


def test_a_file_shown_as_a_cell_inside_a_same_named_cell_resolves_to_one_match():
    """Every find for the copy in the chooser came back ambiguous between a
    row and its own same-named child, and models re-asked with an index."""
    scene = _chooser_rows("revised-note.txt", "source-note.txt")

    result = resolve_query(scene, {"name": "revised-note.txt", "role": "table cell"})

    assert result["status"] == "resolved" and result["alternatives"] == 0
    node = scene["nodes"][result["node_id"]]
    # The inner cell is kept: what index 0 selected, and what opened the file.
    assert scene["nodes"][node["parent_id"]]["name"] == "revised-note.txt"


def test_two_rows_that_share_a_name_stay_ambiguous():
    scene = _chooser_rows("notes.txt", "notes.txt", nested=False)

    result = resolve_query(scene, {"name": "notes.txt", "role": "table cell"})

    assert result["status"] == "ambiguous" and len(result["matches"]) == 2


def test_a_query_names_a_control_whose_label_only_adds_an_ellipsis():
    """Mousepad's File menu lists "Open...", and its Filetype menu OpenCL and
    OpenGL Shading Language: a find for the menu item "Open" tied all three
    as substrings, ordered by node id, and the reply's two shown matches
    were the two languages. A label that differs only by its ellipsis now
    outranks substrings, and a whole label still outranks it."""
    menu = [{"name": name, "role": "menu item", "depth": 1, "bbox": [0, 20 * index, 200, 20]}
            for index, name in enumerate(["OpenCL", "OpenGL Shading Language", "Open..."])]
    scene = build_scene_graph([{"name": "Mousepad", "role": "frame", "depth": 0,
                                "bbox": [0, 0, 400, 300]}, *menu], [])

    result = resolve_query(scene, {"name": "Open", "role": "menu item"})

    assert result["status"] == "resolved"
    assert scene["nodes"][result["node_id"]]["name"] == "Open..."

    button = {"name": "Open", "role": "push button", "depth": 1, "bbox": [0, 200, 80, 20]}
    scene = build_scene_graph([{"name": "Mousepad", "role": "frame", "depth": 0,
                                "bbox": [0, 0, 400, 300]}, *menu, button], [])
    result = resolve_query(scene, {"name": "Open"})
    assert result["status"] == "resolved"
    assert scene["nodes"][result["node_id"]]["name"] == "Open"


def test_a_query_for_a_digit_or_operator_names_the_button_named_in_words():
    """KCalc names its buttons as a screen reader reads them, "One" and
    "Multiply": a click on "1" tied the hidden 1/x, C1 and x·10^y buttons
    as names containing it, and "×" matched nothing. A button labelled with
    the symbol itself still outranks the word."""
    names = ["1/x", "C1", "x<small>·10</small><sup>y</sup>", "One", "Multiply", "Equals"]
    buttons = [{"name": name, "role": "button", "depth": 1, "bbox": [40 * index, 40, 40, 30]}
               for index, name in enumerate(names)]
    frame = {"name": "KCalc", "role": "frame", "depth": 0, "bbox": [0, 0, 400, 300]}
    scene = build_scene_graph([frame, *buttons], [])
    for query, named in (({"name": "1", "role": "button"}, "One"), ({"name": "×"}, "Multiply"),
                         ({"name": "*"}, "Multiply"), ({"name": "="}, "Equals")):
        result = resolve_query(scene, query)
        assert result["status"] == "resolved", query
        assert scene["nodes"][result["node_id"]]["name"] == named

    labelled = {"name": "1", "role": "button", "depth": 1, "bbox": [300, 40, 40, 30]}
    scene = build_scene_graph([frame, *buttons, labelled], [])
    result = resolve_query(scene, {"name": "1"})
    assert result["status"] == "resolved"
    assert scene["nodes"][result["node_id"]]["name"] == "1"


def test_resolve_query_index_selects_ranked_match():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall", "index": 1})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:firewall:2"
    assert result["alternatives"] == 1


def test_ambiguous_matches_carry_reissuable_suggested_queries():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall"})

    assert result["status"] == "ambiguous"
    assert len(result["matches"]) == 2
    for match in result["matches"]:
        suggestion = match.get("suggested_query")
        assert suggestion
        assert suggestion["name"] == "Firewall"
        assert suggestion["within"] in {
            "tree:agenttoolspanel",
            "tree:findingspanel",
        }
        resolved = resolve_query(scene, suggestion)
        assert resolved["status"] == "resolved"
        assert resolved["node_id"] == match["id"]


def _nav_rail_scene() -> dict:
    """Avalonia nav-rail shape: a clickable list item plus a text echo.

    Live Avalonia trees carry every navigation target twice — the
    clickable ``list item`` and a non-actionable text echo with the
    same accessible name (measured, 291-peer capture).
    """
    return build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "MainWindow",
                    "name": "VulcansTrace",
                    "role": "window",
                    "depth": 0,
                },
                {
                    "automation_id": "NavRail",
                    "name": "Primary navigation",
                    "role": "list",
                    "depth": 1,
                    "parent_automation_id": "MainWindow",
                },
                {
                    "automation_id": "NavInvestigations",
                    "name": "Investigations",
                    "role": "list item",
                    "depth": 2,
                    "parent_automation_id": "NavRail",
                    "actions": ["click"],
                    "bbox": {"left": 0, "top": 100, "width": 220, "height": 40},
                },
                {
                    "name": "Investigations",
                    "role": "text",
                    "depth": 3,
                    "parent_automation_id": "NavInvestigations",
                    "bbox": {"left": 48, "top": 110, "width": 120, "height": 20},
                },
            ]
        },
        [],
    )


def test_resolve_query_actionable_outranks_text_echo():
    # A name-only query against a doubled nav
    # target resolves to the clickable control, not the echo —
    # without targets history and without a role in the query.
    scene = _nav_rail_scene()

    result = resolve_query(scene, {"name": "Investigations"})

    assert result["status"] == "resolved"
    assert result["matches"][0]["role"] == "list item"
    assert result["alternatives"] == 1


def test_resolve_query_role_filter_still_disambiguates_echo():
    scene = _nav_rail_scene()

    result = resolve_query(
        scene, {"name": "Investigations", "role": "list item"}
    )

    assert result["status"] == "resolved"
    assert result["matches"][0]["role"] == "list item"
    assert result["alternatives"] == 0


def test_resolve_query_echo_only_tie_stays_ambiguous():
    # Two non-actionable nodes sharing a name remain ambiguous —
    # actionability breaks ties, it never fabricates a preference.
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Main",
                    "name": "Main",
                    "role": "window",
                    "depth": 0,
                },
                {
                    "name": "Caption",
                    "role": "text",
                    "depth": 1,
                    "parent_automation_id": "Main",
                },
                {
                    "name": "Caption",
                    "role": "text",
                    "depth": 1,
                    "parent_automation_id": "Main",
                },
            ]
        },
        [],
    )

    result = resolve_query(scene, {"name": "Caption"})

    assert result["status"] == "ambiguous"
    assert len(result["matches"]) == 2


def _twin_panel_scene() -> dict:
    """Two same-named panels each owning a 'Run' button."""
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "VulcansTrace",
                "role": "window",
                "depth": 0,
                "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
            },
            {
                "automation_id": "LeftTools",
                "name": "Tools",
                "role": "pane",
                "depth": 1,
                "parent_automation_id": "MainWindow",
                "bbox": {"left": 0, "top": 0, "width": 400, "height": 600},
            },
            {
                "name": "Run",
                "role": "button",
                "depth": 2,
                "parent_automation_id": "LeftTools",
                "actions": ["click"],
                "bbox": {"left": 10, "top": 40, "width": 80, "height": 24},
            },
            {
                "automation_id": "RightTools",
                "name": "Tools",
                "role": "pane",
                "depth": 1,
                "parent_automation_id": "MainWindow",
                "bbox": {"left": 400, "top": 0, "width": 400, "height": 600},
            },
            {
                "name": "Run",
                "role": "button",
                "depth": 2,
                "parent_automation_id": "RightTools",
                "actions": ["click"],
                "bbox": {"left": 410, "top": 40, "width": 80, "height": 24},
            },
        ]
    }
    return build_scene_graph(
        tree, [], screenshot_size={"width": 800, "height": 600}
    )


def test_suggested_query_uses_ids_when_ancestor_labels_collide():
    scene = _twin_panel_scene()

    # A label-based scope cannot separate same-named panels (union semantics).
    result = resolve_query(scene, {"name": "Run", "within": "Tools"})
    assert result["status"] == "ambiguous"

    result = resolve_query(scene, {"name": "Run"})
    assert result["status"] == "ambiguous"
    withins = sorted(
        match["suggested_query"]["within"] for match in result["matches"]
    )
    assert withins == ["tree:lefttools", "tree:righttools"]
    for match in result["matches"]:
        resolved = resolve_query(scene, match["suggested_query"])
        assert resolved["status"] == "resolved"
        assert resolved["node_id"] == match["id"]


def _same_container_twins_scene() -> dict:
    """One panel owning two identical 'Copy' buttons."""
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "VulcansTrace",
                "role": "window",
                "depth": 0,
                "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
            },
            {
                "automation_id": "ClipboardPanel",
                "name": "Clipboard",
                "role": "pane",
                "depth": 1,
                "parent_automation_id": "MainWindow",
                "bbox": {"left": 0, "top": 0, "width": 400, "height": 600},
            },
            {
                "name": "Copy",
                "role": "button",
                "depth": 2,
                "parent_automation_id": "ClipboardPanel",
                "actions": ["click"],
                "bbox": {"left": 10, "top": 40, "width": 80, "height": 24},
            },
            {
                "name": "Copy",
                "role": "button",
                "depth": 2,
                "parent_automation_id": "ClipboardPanel",
                "actions": ["click"],
                "bbox": {"left": 10, "top": 70, "width": 80, "height": 24},
            },
        ]
    }
    return build_scene_graph(
        tree, [], screenshot_size={"width": 800, "height": 600}
    )


def test_suggested_query_falls_back_to_index_without_isolating_ancestor():
    scene = _same_container_twins_scene()

    result = resolve_query(scene, {"name": "Copy"})

    assert result["status"] == "ambiguous"
    assert len(result["matches"]) == 2
    for position, match in enumerate(result["matches"]):
        suggestion = match["suggested_query"]
        assert suggestion == {"name": "Copy", "index": position}
        resolved = resolve_query(scene, suggestion)
        assert resolved["status"] == "resolved"
        assert resolved["node_id"] == match["id"]


def test_suggested_query_preserves_role_filter():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall", "role": "list item"})

    assert result["status"] == "ambiguous"
    for match in result["matches"]:
        suggestion = match["suggested_query"]
        assert suggestion["role"] == "list item"
        resolved = resolve_query(scene, suggestion)
        assert resolved["status"] == "resolved"
        assert resolved["node_id"] == match["id"]


def test_resolve_query_role_filter_excludes_matches():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall", "role": "button"})

    assert result["status"] == "no_match"
    labels = {suggestion["label"] for suggestion in result["suggestions"]}
    assert "Firewall" in labels


def test_resolve_query_scope_not_found_suggests_landmarks():
    scene = _duplex_scene()

    result = resolve_query(scene, {"name": "Firewall", "within": "Nowhere"})

    assert result["status"] == "scope_not_found"
    labels = {suggestion["label"] for suggestion in result["suggestions"]}
    assert "Agent Tools" in labels
    assert "Findings" in labels


def test_resolve_query_matches_automation_id_exact_and_substring():
    scene = _duplex_scene()

    exact = resolve_query(scene, {"name": "AgentToolsPanel"})
    substring = resolve_query(scene, {"name": "agenttools"})

    assert exact["status"] == "resolved"
    assert exact["node_id"] == "tree:agenttoolspanel"
    assert substring["status"] == "resolved"
    assert substring["node_id"] == "tree:agenttoolspanel"


def test_resolve_query_prefers_targets_over_plain_text():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Main",
                    "name": "Main",
                    "role": "window",
                    "depth": 0,
                },
                {
                    "name": "Status",
                    "role": "text",
                    "depth": 1,
                    "parent_automation_id": "Main",
                },
                {
                    "name": "Status",
                    "role": "button",
                    "depth": 1,
                    "parent_automation_id": "Main",
                    "actions": ["click"],
                },
            ]
        },
        [],
    )
    targets = build_scene_targets(scene)

    result = resolve_query(scene, {"name": "Status"}, targets)

    assert result["status"] == "resolved"
    assert result["matches"][0]["role"] == "button"
    assert result["matches"][0]["target"] is True


def test_resolve_query_requires_a_name():
    scene = _duplex_scene()

    # A query with no name, role, label_text, or relation still fails.
    result = resolve_query(scene, {})
    assert result["status"] == "no_match"
    assert "name" in result["error"]

    # Role-only queries are valid and return matches.
    result = resolve_query(scene, {"role": "list item"})
    assert result["status"] in ("resolved", "ambiguous")
    assert len(result["matches"]) > 0


def test_scene_targets_include_ancestor_path():
    scene = _duplex_scene()

    targets = build_scene_targets(scene)

    assert targets["tree:firewall"]["path"] == ["VulcansTrace", "Agent Tools"]
    assert targets["tree:firewall:2"]["path"] == ["VulcansTrace", "Findings"]
    assert targets["tree:mainwindow"]["path"] == []


def test_ancestor_path_caps_depth_at_nearest_ancestors():
    controls = [
        {
            "automation_id": f"L{depth}",
            "name": f"L{depth}",
            "role": "pane",
            "depth": depth,
            "parent_automation_id": f"L{depth - 1}" if depth else None,
            "bbox": {"left": 0, "top": 0, "width": 100, "height": 100},
        }
        for depth in range(6)
    ]
    scene = build_scene_graph({"controls": controls}, [])

    path = ancestor_path(scene, "tree:l5")

    assert [entry["label"] for entry in path] == ["L1", "L2", "L3", "L4"]


# ── Geometric containment parenting (flat-hierarchy adoption) ───────────


def test_geometric_adoption_parents_ocr_text_under_deepest_control():
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "VulcansTrace",
                "role": "window",
                "depth": 0,
                "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
            },
            {
                "automation_id": "ChatPanel",
                "name": "Chat",
                "role": "pane",
                "depth": 0,  # flat tree: no explicit parent
                "bbox": {"left": 400, "top": 0, "width": 400, "height": 600},
            },
        ]
    }
    scene = build_scene_graph(
        tree,
        [_ocr("Paste a firewall log", 450, 300, 200, 24)],
        screenshot_size={"width": 800, "height": 600},
    )

    nodes = scene["nodes"]
    text_id = "ocr:paste-a-firewall-log"
    assert nodes[text_id]["parent_id"] == "tree:chatpanel"
    assert text_id in nodes["tree:chatpanel"]["children"]
    assert nodes["tree:chatpanel"]["parent_id"] == "tree:mainwindow"
    assert scene["roots"] == ["tree:mainwindow"]


def test_geometric_adoption_prefers_the_smallest_container():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
                },
                {
                    "automation_id": "Outer",
                    "name": "Outer",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 400, "height": 400},
                },
                {
                    "automation_id": "Inner",
                    "name": "Inner",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 200, "height": 200},
                },
                {
                    "name": "Go",
                    "role": "button",
                    "depth": 0,
                    "actions": ["click"],
                    "bbox": {"left": 50, "top": 50, "width": 40, "height": 20},
                },
            ]
        },
        [],
        screenshot_size={"width": 800, "height": 600},
    )
    nodes = scene["nodes"]

    assert nodes["tree:go"]["parent_id"] == "tree:inner"
    assert nodes["tree:inner"]["parent_id"] == "tree:outer"
    assert nodes["tree:outer"]["parent_id"] == "tree:win"
    assert scene["roots"] == ["tree:win"]


def test_geometric_adoption_keeps_windows_and_bboxless_nodes_as_roots():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
                },
                {"automation_id": "Ghost", "name": "Ghost", "role": "button", "depth": 0},
            ]
        },
        [],
        screenshot_size={"width": 800, "height": 600},
    )
    nodes = scene["nodes"]

    assert nodes["tree:win"]["parent_id"] is None
    assert nodes["tree:ghost"]["parent_id"] is None
    assert set(scene["roots"]) == {"tree:win", "tree:ghost"}


def test_geometric_adoption_never_creates_cycles():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "A",
                    "name": "A",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 100, "height": 100},
                },
                {
                    "name": "C",
                    "role": "pane",
                    "depth": 1,
                    "parent_automation_id": "A",
                    # Overflowing child: geometrically contains its parent.
                    "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
                },
            ]
        },
        [],
        screenshot_size={"width": 800, "height": 600},
    )

    assert scene["nodes"]["tree:a"]["parent_id"] is None
    assert scene["nodes"]["tree:c"]["parent_id"] == "tree:a"


def test_resolve_query_within_works_on_a_flat_tree_via_adoption():
    """Avalonia-shaped: everything depth 0; adoption rebuilds containment."""
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "MainWindow",
                    "name": "VulcansTrace",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
                },
                {
                    "automation_id": "toggle-agent-tools-panel",
                    "name": "Agent Tools",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 10, "top": 10, "width": 380, "height": 300},
                },
                {
                    "name": "Firewall",
                    "role": "list item",
                    "depth": 0,
                    "bbox": {"left": 20, "top": 50, "width": 120, "height": 24},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 800, "height": 600},
    )
    targets = build_scene_targets(scene)

    result = resolve_query(
        scene, {"name": "Firewall", "within": "Agent Tools"}, targets
    )

    assert result["status"] == "resolved"
    assert result["matches"][0]["path"] == ["VulcansTrace", "Agent Tools"]


def test_within_binds_hyphenated_and_camelcase_automation_ids():
    def scene_with(auto_id: str) -> dict:
        return build_scene_graph(
            {
                "controls": [
                    {
                        "automation_id": auto_id,
                        "name": "",
                        "role": "pane",
                        "depth": 0,
                        "bbox": {"left": 0, "top": 0, "width": 400, "height": 400},
                    },
                    {
                        "name": "Firewall",
                        "role": "list item",
                        "depth": 0,
                        "bbox": {"left": 20, "top": 50, "width": 120, "height": 24},
                        "actions": ["click"],
                    },
                ]
            },
            [],
            screenshot_size={"width": 800, "height": 600},
        )

    for auto_id in ("toggle-agent-tools-panel", "AgentToolsPanel"):
        scene = scene_with(auto_id)
        result = resolve_query(scene, {"name": "Firewall", "within": "Agent Tools"})
        assert result["status"] == "resolved", auto_id


# ── Header↔region association (`heads` edges) ───────────────────────────


def _header_scene() -> dict:
    """Avalonia-shaped: a header bar sibling stacked above a tool region."""
    return build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "MainWindow",
                    "name": "VulcansTrace",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 1000, "height": 700},
                },
                {
                    "automation_id": "AgentToolsBar",
                    "name": "Agent Tools",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 600, "height": 35},
                },
                {
                    "automation_id": "ToolRegion",
                    "name": "WrapPanel",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 200, "width": 600, "height": 200},
                },
                {
                    "name": "Firewall",
                    "role": "list item",
                    "depth": 0,
                    "bbox": {"left": 120, "top": 220, "width": 120, "height": 24},
                    "actions": ["click"],
                },
                {
                    "name": "Ports",
                    "role": "list item",
                    "depth": 0,
                    "bbox": {"left": 260, "top": 220, "width": 120, "height": 24},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 1000, "height": 700},
    )


def test_header_label_heads_the_region_below_it():
    scene = _header_scene()
    nodes = scene["nodes"]

    assert nodes["tree:agenttoolsbar"]["heads"] == ["tree:toolregion"]
    # Parentage stays truthful: the region is NOT reparented under the header.
    assert nodes["tree:toolregion"]["parent_id"] == "tree:mainwindow"
    assert nodes["tree:agenttoolsbar"]["parent_id"] == "tree:mainwindow"

    result = resolve_query(scene, {"name": "Firewall", "within": "Agent Tools"})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:firewall"


def test_label_inside_header_bar_also_scopes_the_region():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 1000, "height": 700},
                },
                {
                    "automation_id": "Bar",
                    "name": "",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 600, "height": 35},
                },
                {
                    "name": "Agent Tools",
                    "role": "text",
                    "depth": 1,
                    "parent_automation_id": "Bar",
                    "bbox": {"left": 110, "top": 108, "width": 99, "height": 21},
                },
                {
                    "automation_id": "ToolRegion",
                    "name": "WrapPanel",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 200, "width": 600, "height": 200},
                },
                {
                    "name": "Firewall",
                    "role": "list item",
                    "depth": 0,
                    "bbox": {"left": 120, "top": 220, "width": 120, "height": 24},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 1000, "height": 700},
    )
    nodes = scene["nodes"]

    assert nodes["tree:agent-tools"]["heads"] == ["tree:toolregion"]
    assert "heads" not in nodes["tree:bar"]  # unlabeled nodes never head

    result = resolve_query(scene, {"name": "Firewall", "within": "Agent Tools"})

    assert result["status"] == "resolved"


def test_header_association_respects_the_gap_cap():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 1000, "height": 900},
                },
                {
                    "name": "Status",
                    "role": "text",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 200, "height": 24},
                },
                {
                    "automation_id": "FarRegion",
                    "name": "Far",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 700, "width": 600, "height": 100},
                },
                {
                    "name": "Inside",
                    "role": "button",
                    "depth": 0,
                    "bbox": {"left": 120, "top": 720, "width": 80, "height": 24},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 1000, "height": 900},
    )

    assert "heads" not in scene["nodes"]["tree:status"]


def test_header_association_requires_horizontal_overlap():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 1000, "height": 700},
                },
                {
                    "name": "Status",
                    "role": "text",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 200, "height": 24},
                },
                {
                    "automation_id": "SideRegion",
                    "name": "Side",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 500, "top": 140, "width": 400, "height": 200},
                },
                {
                    "name": "Inside",
                    "role": "button",
                    "depth": 0,
                    "bbox": {"left": 520, "top": 160, "width": 80, "height": 24},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 1000, "height": 700},
    )

    assert "heads" not in scene["nodes"]["tree:status"]


def test_header_association_picks_the_nearest_container_below():
    scene = build_scene_graph(
        {
            "controls": [
                {
                    "automation_id": "Win",
                    "name": "W",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 1000, "height": 900},
                },
                {
                    "name": "Tools",
                    "role": "text",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 100, "width": 200, "height": 24},
                },
                {
                    "automation_id": "NearRegion",
                    "name": "Near",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 144, "width": 600, "height": 300},
                },
                {
                    "automation_id": "FarRegion",
                    "name": "Far",
                    "role": "pane",
                    "depth": 0,
                    "bbox": {"left": 100, "top": 184, "width": 400, "height": 200},
                },
                {
                    "name": "A",
                    "role": "button",
                    "depth": 0,
                    "bbox": {"left": 120, "top": 160, "width": 60, "height": 20},
                    "actions": ["click"],
                },
                {
                    "name": "B",
                    "role": "button",
                    "depth": 0,
                    "bbox": {"left": 120, "top": 200, "width": 60, "height": 20},
                    "actions": ["click"],
                },
            ]
        },
        [],
        screenshot_size={"width": 1000, "height": 900},
    )

    # Gap (20 vs 60) beats area (Near is the larger container too).
    assert scene["nodes"]["tree:tools"]["heads"] == ["tree:nearregion"]


def test_container_landmarks_get_no_heads_and_scope_by_descent():
    scene = _header_scene()
    nodes = scene["nodes"]

    assert "heads" not in nodes["tree:toolregion"]  # too tall to be a header
    result = resolve_query(scene, {"name": "Firewall", "within": "WrapPanel"})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:firewall"


def test_unlabeled_text_node_does_not_steal_labeled_text_identity():
    previous = build_scene_graph(
        [{"name": "Clear", "role": "text", "bbox": [1280, 399, 1320, 419]}],
        [],
    )
    current = build_scene_graph(
        [
            # Unlabeled text element traversed first (the Firewall row label).
            {"role": "text", "bbox": [1293, 417, 1359, 437]},
            {"name": "Clear", "role": "text", "bbox": [1280, 438, 1320, 458]},
        ],
        [_ocr("Firewall", 1293, 417, 66, 20)],
        previous=previous,
    )

    assert current["nodes"]["tree:clear"]["name"] == "Clear"
    assert current["nodes"]["tree:text"]["name"] == "Firewall"
    assert current["nodes"]["tree:text"]["sources"] == ["ocr", "tree"]


def test_unlabeled_text_node_keeps_identity_when_geometry_unchanged():
    previous = build_scene_graph(
        [{"role": "text", "bbox": [1293, 417, 1359, 437]}],
        [_ocr("Firewall", 1293, 417, 66, 20)],
    )
    assert previous["nodes"]["tree:text"]["name"] == "Firewall"
    current = build_scene_graph(
        [{"role": "text", "bbox": [1293, 417, 1359, 437]}],
        [_ocr("Firewall", 1293, 417, 66, 20)],
        previous=previous,
    )

    assert list(current["nodes"]) == ["tree:text"]
    assert current["nodes"]["tree:text"]["name"] == "Firewall"


def test_ocr_fuses_into_tightest_unlabeled_container():
    scene = build_scene_graph(
        [
            {"role": "text", "bbox": [20, 20, 90, 40]},
            # Big unlabeled container traversed second; its id sorts later,
            # so only a tightest-fit rule keeps the label off it.
            {"role": "unknown", "bbox": [10, 10, 210, 110]},
        ],
        [_ocr("Run", 20, 20, 70, 20)],
    )

    assert scene["nodes"]["tree:text"]["name"] == "Run"
    assert scene["nodes"]["tree:unknown"]["name"] == ""


def test_ocr_does_not_fuse_into_labeled_control_with_mismatched_text():
    scene = build_scene_graph(
        [{"name": "Send", "role": "button", "bbox": [10, 10, 90, 30]}],
        [_ocr("Firewall", 15, 15, 60, 20)],
    )

    assert scene["nodes"]["tree:send"]["name"] == "Send"
    assert scene["nodes"]["ocr:firewall"]["text"] == "Firewall"


def test_ocr_text_node_does_not_steal_relocated_text_control_identity():
    previous = build_scene_graph(
        [{"name": "Clear", "role": "text", "bbox": [1280, 438, 1320, 458]}],
        [_ocr("@ Clear", 1280, 438, 40, 20)],
    )
    # Layout shift: the labeled control relocates far away while an
    # unrelated OCR line appears near its old position.
    current = build_scene_graph(
        [{"name": "Clear", "role": "text", "bbox": [1280, 800, 1320, 820]}],
        [_ocr("Firewall", 1293, 417, 66, 20), _ocr("@ Clear", 1280, 800, 40, 20)],
        previous=previous,
    )

    assert "tree:clear" not in current["nodes"]
    assert current["nodes"]["ocr:firewall"]["text"] == "Firewall"
    assert current["nodes"]["tree:clear:2"]["name"] == "Clear"


def _scroller_tree(raw_role: str = "scroll pane"):
    scroller = {
        "name": "ScrollViewer",
        "role": "pane",
        "bbox": [10, 10, 210, 110],
        "children": [
            {
                "name": "Inner Panel",
                "role": "panel",
                "bbox": [15, 15, 205, 55],
                "children": [
                    {"name": "Deep Row", "role": "text", "bbox": [20, 20, 120, 40]},
                ],
            },
            {"name": "Clipped Row", "role": "text", "bbox": [20, 100, 120, 140]},
            {"name": "Hidden Row", "role": "text", "bbox": [20, 200, 120, 240]},
        ],
    }
    if raw_role:
        scroller["raw_role"] = raw_role
    return [
        scroller,
        {"name": "Outside", "role": "text", "bbox": [300, 20, 400, 40]},
    ]


def test_scroller_ownership_and_viewport_clipping():
    scene = build_scene_graph(_scroller_tree(), [])
    nodes = scene["nodes"]

    assert nodes["tree:scrollviewer"].get("scroll_parent") is None
    assert nodes["tree:scrollviewer"]["state"]["offscreen"] is False
    assert nodes["tree:inner-panel"]["scroll_parent"] == "tree:scrollviewer"
    # Nested descendants inherit the nearest scroller ancestor.
    assert nodes["tree:deep-row"]["scroll_parent"] == "tree:scrollviewer"
    assert nodes["tree:deep-row"]["state"]["offscreen"] is False
    # 25% of the clipped row overlaps the viewport — below the half-area rule.
    assert nodes["tree:clipped-row"]["state"]["offscreen"] is True
    assert nodes["tree:hidden-row"]["state"]["offscreen"] is True
    assert "scroll_parent" not in nodes["tree:outside"]
    assert nodes["tree:outside"]["state"]["offscreen"] is False


def test_scroller_detected_by_name_and_scroll_pattern_fallbacks():
    by_name = build_scene_graph(_scroller_tree(raw_role=""), [])
    assert by_name["nodes"]["tree:deep-row"]["scroll_parent"] == "tree:scrollviewer"

    by_pattern = build_scene_graph(
        [
            {
                "role": "pane",
                "actions": ["Scroll"],
                "bbox": [10, 10, 210, 110],
                "children": [
                    {"name": "Row", "role": "text", "bbox": [20, 20, 120, 40]},
                ],
            }
        ],
        [],
    )
    assert by_pattern["nodes"]["tree:row"]["scroll_parent"] == "tree:pane"


def test_bfs_parent_index_links_survive_flattening():
    """Level-order (BFS) walks carry __parent_index because the scene's
    depth stack assumes DFS order. Without it a node adopts the wrong
    parent — and the wrong scroller, flipping its offscreen state (live:
    the composer combo was parented into the inspector scroll pane and
    then refused as offscreen/scroll_exhausted)."""
    tree = [
        # 0: window
        {"name": "VulcansTrace", "role": "window",
         "bbox": [386, 197, 2186, 1297], "depth": 0},
        # 1: composer panel — the combo's real parent, NOT in any scroller
        {"name": "Composer", "role": "panel",
         "bbox": [641, 1150, 1759, 1268], "depth": 1},
        # 2: inspector scroll pane — the depth stack's pick (last depth-1)
        {"name": "InspectorScroll", "role": "pane", "raw_role": "scroll pane",
         "bbox": [1849, 288, 2145, 1268], "depth": 1},
        # 3: grid inside the scroller
        {"name": "Grid", "role": "panel",
         "bbox": [1849, 288, 2145, 1268], "depth": 2, "__parent_index": 2},
        # 4: combo — real parent is #1, but it follows #3 in level order
        {"name": "Agent composer scan intensity", "role": "combo box",
         "bbox": [1468, 1198, 1702, 1230], "depth": 2, "__parent_index": 1},
    ]
    scene = build_scene_graph(tree, [])
    nodes = scene["nodes"]

    combo = nodes["tree:agent-composer-scan-intensity"]
    assert combo["parent_id"] == "tree:composer"
    assert "scroll_parent" not in combo
    assert combo["state"]["offscreen"] is False
    # The grid really is owned by the scroller.
    assert nodes["tree:grid"]["scroll_parent"] == "tree:inspectorscroll"


def test_left_of_label_associates_with_unnamed_input():
    scene = build_scene_graph(
        [
            {
                "role": "edit",
                "bbox": [200, 100, 400, 124],
                "states": ["editable", "enabled", "focusable", "visible"],
            },
            {"name": "Max size", "role": "text", "bbox": [120, 102, 190, 122]},
        ],
        [],
    )
    nodes = scene["nodes"]
    input_node = nodes["tree:edit"]

    assert input_node["labeled_by"] == "tree:max-size"
    assert input_node["label_text"] == "Max size"
    assert node_label(input_node) == "Max size"

    # The role filter reaches the input through its associated label.
    result = resolve_query(scene, {"name": "Max size", "role": "edit"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:edit"

    targets = build_scene_targets(scene)
    assert targets["tree:edit"]["label"] == "Max size"


def test_above_label_associates_with_editable_roleless_input():
    # The Avalonia shape: an unnamed role-less control that only exposes an
    # editable state, labeled from directly above.
    scene = build_scene_graph(
        [
            {
                "role": "unknown",
                "bbox": [200, 100, 400, 124],
                "states": ["editable", "enabled", "visible"],
            },
            {"name": "Search pattern", "role": "text", "bbox": [200, 70, 310, 90]},
        ],
        [],
    )
    input_node = scene["nodes"]["tree:unknown"]

    assert input_node["labeled_by"] == "tree:search-pattern"
    assert input_node["label_text"] == "Search pattern"


def test_placeholder_text_inside_input_is_not_a_label():
    scene = build_scene_graph(
        [
            {
                "name": "Agent query input",
                "role": "edit",
                "bbox": [700, 960, 1100, 990],
                "states": ["editable", "enabled", "focusable", "visible"],
            },
        ],
        [_ocr("Ask the agent or type / for commands", 710, 965, 380, 20)],
    )
    input_node = scene["nodes"]["tree:agent-query-input"]

    assert "labeled_by" not in input_node
    assert "label_text" not in input_node


def test_own_name_outranks_associated_label():
    scene = build_scene_graph(
        [
            {
                "name": "Severity filter",
                "role": "edit",
                "bbox": [200, 100, 400, 124],
                "states": ["editable", "enabled", "focusable", "visible"],
            },
            {"name": "Threshold", "role": "text", "bbox": [120, 102, 190, 122]},
        ],
        [],
    )
    input_node = scene["nodes"]["tree:severity-filter"]
    assert input_node["labeled_by"] == "tree:threshold"
    assert input_node["label_text"] == "Threshold"

    # A bare query resolves the node that OWNS the name (rank 3), not the
    # input that borrows it (rank 2).
    result = resolve_query(scene, {"name": "Threshold"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:threshold"

    # The role filter reaches the input through its associated label.
    result = resolve_query(scene, {"name": "Threshold", "role": "edit"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:severity-filter"

    # The input's own name still resolves it directly.
    result = resolve_query(scene, {"name": "Severity filter"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:severity-filter"


def test_distant_or_misaligned_label_is_not_associated():
    # A 210px gap exceeds the 48px left-of reach.
    scene = build_scene_graph(
        [
            {
                "role": "edit",
                "bbox": [400, 100, 600, 124],
                "states": ["editable", "enabled", "visible"],
            },
            {"name": "Max size", "role": "text", "bbox": [120, 102, 190, 122]},
        ],
        [],
    )
    assert "labeled_by" not in scene["nodes"]["tree:edit"]

    # Vertically offset beyond the center-delta allowance.
    scene = build_scene_graph(
        [
            {
                "role": "edit",
                "bbox": [200, 100, 400, 124],
                "states": ["editable", "enabled", "visible"],
            },
            {"name": "Max size", "role": "text", "bbox": [120, 160, 190, 180]},
        ],
        [],
    )
    assert "labeled_by" not in scene["nodes"]["tree:edit"]


def test_empty_validation_panel_binds_input_without_message():
    # The real app's shape: a parentless DataValidationErrors panel with a
    # bbox identical to its combo (probe 7: Severity/Category filters).
    scene = build_scene_graph(
        [
            {
                "name": "Category filter",
                "role": "combo box",
                "bbox": [1083, 392, 1241, 425],
                "states": ["enabled", "visible"],
            },
            {
                "name": "DataValidationErrors",
                "role": "panel",
                "bbox": [1083, 392, 1241, 425],
            },
        ],
        [],
    )
    nodes = scene["nodes"]

    assert nodes["tree:datavalidationerrors"]["validates"] == "tree:category-filter"
    assert "validation" not in nodes["tree:category-filter"]


def test_populated_validation_panel_sets_input_validation():
    # The sandbox shape (Avalonia 12.0.5): the error renders as a tree-sourced
    # text descendant of the panel; the panel bbox grows below the input and
    # no 'invalid' AT-SPI state fires.
    scene = build_scene_graph(
        [
            {
                "name": "Port",
                "role": "edit",
                "bbox": [24, 49, 456, 102],
                "states": ["editable", "enabled", "focusable", "visible"],
                "children": [
                    {
                        "name": "DataValidationErrors",
                        "role": "panel",
                        "bbox": [24, 49, 456, 102],
                        "children": [
                            {
                                "name": "DockPanel",
                                "role": "panel",
                                "bbox": [24, 49, 456, 102],
                                "children": [
                                    {
                                        "name": "ItemsControl",
                                        "role": "list",
                                        "bbox": [24, 81, 456, 102],
                                        "children": [
                                            {
                                                "name": "Port must be between 1 and 65535",
                                                "role": "text",
                                                "bbox": [24, 85, 456, 102],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        ],
        [],
    )
    nodes = scene["nodes"]

    assert nodes["tree:datavalidationerrors"]["validates"] == "tree:port"
    assert nodes["tree:port"]["validation"] == "Port must be between 1 and 65535"
    # Error text is template content: never a form label for its own input.
    assert "labeled_by" not in nodes["tree:port"]

    result = resolve_query(scene, {"name": "Port"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:port"
    assert result["matches"][0]["validation"] == "Port must be between 1 and 65535"


def test_input_keeps_tightest_validation_panel():
    # A big panel wrapping input+label area and a small one exactly on the
    # input (the real app's two DVE shapes); the message comes from the
    # tightest panel.
    scene = build_scene_graph(
        [
            {"name": "Log Source", "role": "text", "bbox": [419, 600, 520, 622]},
            {
                "name": "Firewall Log Input",
                "role": "edit",
                "bbox": [419, 629, 700, 700],
                "states": ["editable", "enabled", "visible"],
            },
            {
                "name": "DataValidationErrors",
                "role": "panel",
                "bbox": [419, 629, 700, 720],
                "children": [
                    {
                        "name": "ItemsControl",
                        "role": "list",
                        "bbox": [419, 698, 700, 720],
                        "children": [
                            {
                                "name": "Bad log line",
                                "role": "text",
                                "bbox": [423, 700, 690, 718],
                            }
                        ],
                    }
                ],
            },
            {"name": "DataValidationErrors", "role": "panel", "bbox": [419, 560, 788, 849]},
        ],
        [],
    )
    nodes = scene["nodes"]

    assert nodes["tree:datavalidationerrors"]["validates"] == "tree:firewall-log-input"
    assert nodes["tree:datavalidationerrors:2"]["validates"] == "tree:firewall-log-input"
    assert nodes["tree:firewall-log-input"]["validation"] == "Bad log line"
    # Label association still coexists on the same input.
    assert nodes["tree:firewall-log-input"]["label_text"] == "Log Source"


def test_no_validation_panel_means_no_validation_keys():
    scene = build_scene_graph(
        [
            {
                "name": "Query",
                "role": "edit",
                "bbox": [10, 10, 200, 30],
                "states": ["editable", "enabled", "visible"],
            }
        ],
        [],
    )

    assert all(
        "validates" not in node and "validation" not in node
        for node in scene["nodes"].values()
    )


def test_invalid_state_flows_from_atspi_states():
    scene = build_scene_graph(
        [
            {
                "name": "Port",
                "role": "edit",
                "bbox": [24, 49, 456, 81],
                "states": ["editable", "enabled", "focusable", "invalid", "visible"],
            }
        ],
        [],
    )
    node = scene["nodes"]["tree:port"]
    assert node["state"]["invalid"] is True

    result = resolve_query(scene, {"name": "Port"})
    match = result["matches"][0]
    assert match["state"]["invalid"] is True
    assert match["validation"] is None


def test_selected_value_without_list_hop_is_not_a_validation_message():
    # The real app's combo (probe 8): the selected value "All categories"
    # descends from the panel through plain presenters — no ItemsControl —
    # and must not be mistaken for an error.
    scene = build_scene_graph(
        [
            {
                "name": "Category filter",
                "role": "combo box",
                "bbox": [1083, 392, 1241, 425],
                "states": ["enabled", "visible"],
                "children": [
                    {
                        "name": "DataValidationErrors",
                        "role": "panel",
                        "bbox": [1083, 392, 1241, 425],
                        "children": [
                            {
                                "name": "DockPanel",
                                "role": "panel",
                                "bbox": [1083, 392, 1241, 425],
                                "children": [
                                    {
                                        "name": "ContentPresenter",
                                        "role": "panel",
                                        "bbox": [1083, 392, 1241, 425],
                                        "children": [
                                            {
                                                "name": "All categories",
                                                "role": "text",
                                                "bbox": [1091, 398, 1201, 419],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        ],
        [],
    )
    nodes = scene["nodes"]

    assert nodes["tree:datavalidationerrors"]["validates"] == "tree:category-filter"
    assert "validation" not in nodes["tree:category-filter"]
    assert "validation_of" not in nodes["tree:all-categories"]


def _spatial_scene():
    """Anchor panel with elements on every bearing plus a diagonal one."""
    return build_scene_graph(
        [
            {"name": "Anchor Panel", "role": "panel", "bbox": [100, 100, 300, 140]},
            {"name": "Form", "role": "panel", "bbox": [100, 150, 240, 260]},
            {
                "name": "Near Button",
                "role": "button",
                "bbox": [120, 160, 220, 190],
                "actions": ["click"],
            },
            {
                "role": "button",
                "automation_id": "RunScan",
                "bbox": [240, 170, 340, 200],
                "actions": ["click"],
            },
            {
                "name": "Far Button",
                "role": "button",
                "bbox": [120, 220, 220, 250],
                "actions": ["click"],
            },
            {
                "name": "Above Button",
                "role": "button",
                "bbox": [120, 60, 220, 90],
                "actions": ["click"],
            },
            {"name": "Left Combo", "role": "combo box", "bbox": [10, 105, 90, 135]},
            {"name": "Right Combo", "role": "combo box", "bbox": [310, 105, 410, 135]},
            {
                "name": "Diagonal",
                "role": "button",
                "bbox": [400, 200, 500, 230],
                "actions": ["click"],
            },
            {
                "name": "Twin A",
                "role": "button",
                "bbox": [120, 300, 220, 330],
                "actions": ["click"],
            },
            {
                "name": "Twin B",
                "role": "button",
                "bbox": [230, 300, 330, 330],
                "actions": ["click"],
            },
            {
                "name": "Run Scan",
                "role": "button",
                "bbox": [120, 400, 220, 430],
                "actions": ["click"],
            },
        ],
        [],
    )


def test_below_relation_resolves_nearest_with_distance():
    scene = _spatial_scene()

    result = resolve_query(scene, {"role": "button", "below": "Anchor Panel"})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:near-button"
    assert result["alternatives"] == 5  # RunScan node, Far, Twin A/B, Run Scan
    assert result["matches"][0]["distance"] == 20.0


def test_cardinal_relations_and_diagonal_exclusion():
    scene = _spatial_scene()

    result = resolve_query(scene, {"name": "Above Button", "above": "Anchor Panel"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:above-button"

    result = resolve_query(scene, {"name": "Left Combo", "left_of": "Anchor Panel"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:left-combo"

    result = resolve_query(scene, {"name": "Right Combo", "right_of": "Anchor Panel"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:right-combo"

    # Diagonally-placed elements share no axis overlap: neither direction.
    for relation in ("below", "above", "left_of", "right_of"):
        result = resolve_query(scene, {"name": "Diagonal", relation: "Anchor Panel"})
        assert result["status"] == "no_match", relation


def test_name_rank_beats_distance():
    scene = _spatial_scene()
    # "Run Scan" exactly names the far button (rank 3); the near button's
    # automation id RunScan only squashes to a rank-1 match.
    result = resolve_query(scene, {"name": "Run Scan", "below": "Anchor Panel"})

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:run-scan"
    assert result["alternatives"] == 1


def test_relation_only_query_and_missing_name_error():
    scene = _spatial_scene()

    result = resolve_query(scene, {"role": "combo box", "right_of": "Anchor Panel"})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:right-combo"

    result = resolve_query(scene, {"role": "combo box"})
    assert result["status"] in ("resolved", "ambiguous")
    assert len(result["matches"]) > 0


def test_resolve_query_by_label_text_only():
    """A control whose only stable attribute is its associated form label
    (e.g. an unlabeled combo exposed as ``name="ComboBox"``) must resolve
    through a ``{"label_text": ...}`` query without needing a name, role, or
    spatial-relation workaround. The label field must not select the static
    label text node itself."""
    scene = build_scene_graph(
        [
            {
                "name": "ComboBox",  # generic accessible name (no AutomationProperties.Name)
                "role": "combo box",
                "bbox": [50, 100, 200, 130],
                "label_text": "Scan intensity:",
                "actions": ["click"],
            },
            {"name": "Scan intensity:", "role": "text", "bbox": [50, 70, 200, 90]},
        ],
        [],
        screenshot_size={"width": 400, "height": 400},
    )

    # label_text + role resolves the combo (not the label text node).
    result = resolve_query(
        scene, {"label_text": "Scan intensity:", "role": "combo box"}
    )
    assert result["status"] == "resolved"
    combo_id = next(
        nid for nid, n in scene["nodes"].items() if n.get("role") == "combo box"
    )
    assert result["node_id"] == combo_id

    # label_text alone also resolves the labeled control, never the static text.
    result = resolve_query(scene, {"label_text": "Scan intensity:"})
    assert result["status"] == "resolved"
    assert result["node_id"] == combo_id

    # When both fields are provided they are independent filters.
    result = resolve_query(
        scene,
        {"name": "ComboBox", "label_text": "Scan intensity:"},
    )
    assert result["status"] == "resolved"
    assert result["node_id"] == combo_id

    result = resolve_query(
        scene,
        {"name": "ComboBox", "label_text": "Machine role:"},
    )
    assert result["status"] == "no_match"

    # a role-only query now resolves directly
    result = resolve_query(scene, {"role": "combo box"})
    assert result["status"] == "resolved"
    assert result["node_id"] == combo_id


def test_unknown_anchor_reports_anchor_not_found():
    scene = _spatial_scene()

    result = resolve_query(scene, {"name": "Send", "below": "No Such Landmark"})
    assert result["status"] == "anchor_not_found"
    assert result["relations"] == ["below"]
    assert result["suggestions"]

    result = resolve_query(
        scene, {"name": "Send", "below": "Nope", "right_of": "Nada"}
    )
    assert result["status"] == "anchor_not_found"
    assert result["relations"] == ["below", "right_of"]


def test_within_composition_and_equidistant_ambiguity():
    scene = _spatial_scene()

    # Scope and relation intersect: only the two Form buttons qualify.
    result = resolve_query(
        scene, {"role": "button", "below": "Anchor Panel", "within": "Form"}
    )
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:near-button"
    assert result["alternatives"] == 1

    # Empty intersection is an honest no_match.
    result = resolve_query(
        scene, {"name": "Twin", "below": "Anchor Panel", "within": "Form"}
    )
    assert result["status"] == "no_match"

    # Equidistant twins tie: ambiguous until index picks deterministically.
    result = resolve_query(scene, {"name": "Twin", "below": "Anchor Panel"})
    assert result["status"] == "ambiguous"
    assert "node_id" not in result
    assert len(result["matches"]) == 2

    result = resolve_query(scene, {"name": "Twin", "below": "Anchor Panel", "index": 1})
    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:twin-b"


def _occlusion_tree() -> Dict[str, Any]:
    """Main window with two buttons plus a popup window with its own button.

    Bboxes are already screen coordinates (no window geometry is passed, so
    no window-relative conversion happens). The popup rect is (50,50)-(300,300).
    """
    return {
        "controls": [
            {
                "automation_id": "MainWindow",
                "name": "Main",
                "role": "window",
                "bbox": [0, 0, 800, 600],
                "depth": 0,
                "states": ["visible"],
            },
            {
                "automation_id": "CoveredButton",
                "parent_automation_id": "MainWindow",
                "name": "Covered",
                "role": "button",
                "bbox": [100, 100, 200, 140],
                "depth": 1,
                "states": ["visible"],
                "actions": ["click"],
            },
            {
                "automation_id": "EdgeButton",
                "parent_automation_id": "MainWindow",
                "name": "Edge",
                "role": "button",
                "bbox": [280, 100, 460, 140],
                "depth": 1,
                "states": ["visible"],
                "actions": ["click"],
            },
            {
                "automation_id": "PopupWindow",
                "name": "Popup",
                "role": "window",
                "bbox": [50, 50, 300, 300],
                "depth": 0,
                "states": ["visible"],
            },
            {
                "automation_id": "PopupButton",
                "parent_automation_id": "PopupWindow",
                "name": "Inside",
                "role": "button",
                "bbox": [80, 80, 160, 120],
                "depth": 1,
                "states": ["visible"],
                "actions": ["click"],
            },
        ]
    }


def _popup_window(**overrides: Any) -> Dict[str, Any]:
    window = {
        "window_id": 2,
        "title": "Popup",
        "geometry": {"x": 50, "y": 50, "width": 250, "height": 250},
        "modal": False,
        "transient_for": 1,
    }
    window.update(overrides)
    return window


def test_occlusion_flags_nodes_covered_by_transient_window():
    scene = build_scene_graph(_occlusion_tree(), [], windows=[_popup_window()])

    covered = scene["nodes"]["tree:coveredbutton"]
    assert covered["state"]["occluded"] is True
    assert covered["occluded_by"] == {"window_id": 2, "title": "Popup"}
    assert scene["summary"]["occluded"] == 1


def test_occlusion_flags_with_modal_window_without_transient():
    scene = build_scene_graph(
        _occlusion_tree(),
        [],
        windows=[_popup_window(modal=True, transient_for=None)],
    )

    assert scene["nodes"]["tree:coveredbutton"]["state"]["occluded"] is True


def test_occlusion_exempts_occluder_own_subtree():
    scene = build_scene_graph(_occlusion_tree(), [], windows=[_popup_window()])

    for node_id in ("tree:popupwindow", "tree:popupbutton"):
        node = scene["nodes"][node_id]
        assert "occluded" not in node["state"], node_id
        assert "occluded_by" not in node, node_id


def test_occlusion_ignores_non_transient_overlapping_window():
    scene = build_scene_graph(
        _occlusion_tree(),
        [],
        windows=[_popup_window(modal=False, transient_for=None)],
    )

    assert scene["summary"]["occluded"] == 0
    assert "occluded" not in scene["nodes"]["tree:coveredbutton"]["state"]


def test_occlusion_requires_half_coverage():
    scene = build_scene_graph(_occlusion_tree(), [], windows=[_popup_window()])

    # EdgeButton overlaps the popup by 20 of 180 px (~11%): not occluded.
    assert "occluded" not in scene["nodes"]["tree:edgebutton"]["state"]
    # The main window itself is only ~13% covered: not occluded either.
    assert "occluded" not in scene["nodes"]["tree:mainwindow"]["state"]


def test_occlusion_absent_without_windows_inventory():
    scene = build_scene_graph(_occlusion_tree(), [])

    assert scene["summary"]["occluded"] == 0
    for node in scene["nodes"].values():
        assert "occluded" not in node["state"]
        assert "occluded_by" not in node


def test_occlusion_surfaces_in_query_matches_and_targets():
    scene = build_scene_graph(_occlusion_tree(), [], windows=[_popup_window()])

    result = resolve_query(scene, {"name": "Covered"})
    assert result["status"] == "resolved"
    assert result["matches"][0]["state"]["occluded"] is True

    targets = build_scene_targets(scene)
    assert targets["tree:coveredbutton"]["state"]["occluded"] is True


def test_non_modal_higher_z_window_occludes_lower_window_controls():
    windows = [
        {
            "window_id": 1,
            "title": "Main",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "modal": False,
            "transient_for": None,
            "z_order": 0,
        },
        _popup_window(modal=False, transient_for=None, z_order=1),
    ]

    scene = build_scene_graph(_occlusion_tree(), [], windows=windows)

    assert scene["nodes"]["tree:mainwindow"]["z_order"] == 0
    assert scene["nodes"]["tree:popupwindow"]["z_order"] == 1
    assert scene["nodes"]["tree:coveredbutton"]["state"]["occluded"] is True


def test_vision_regions_become_stable_clickable_scene_nodes():
    region = {
        "template": "templates/firewall_chip.png",
        "match": {
            "left": 20, "top": 30, "right": 120, "bottom": 60,
            "width": 100, "height": 30,
            "center_x": 70, "center_y": 45, "confidence": 0.94,
        },
    }
    first = build_scene_graph([], [], image_regions=[region])
    second = build_scene_graph([], [], image_regions=[region], previous=first)

    assert list(first["nodes"]) == ["vision:firewall-chip"]
    assert list(second["nodes"]) == ["vision:firewall-chip"]
    target = build_scene_targets(second)["vision:firewall-chip"]
    assert target["kind"] == "vision_template"
    assert target["sources"] == ["vision"]
    assert target["suggested_action"]["visual"] == "templates/firewall_chip.png"


def test_effects_report_added_removed_text_and_old_removed_region():
    before = build_scene_graph(
        [{"name": "Old message", "role": "text", "bbox": [10, 20, 110, 40]}],
        [],
    )
    after = build_scene_graph(
        [{"name": "New message", "role": "text", "bbox": [200, 50, 320, 75]}],
        [],
        previous=before,
    )

    effects = summarize_effects(before, after)

    assert effects["text_added"][0]["text"] == "New message"
    assert effects["text_removed"][0]["text"] == "Old message"
    assert {region["left"] for region in effects["changed_regions"]} == {10, 200}


# ── Dialog descriptors ──


def _dialog_tree(children, **dialog):
    """A dialog root (depth 0) followed by its subtree controls (depth 1)."""
    controls = [
        {
            "name": dialog.pop("name", "Dialog"),
            "role": dialog.pop("role", "dialog"),
            "bbox": dialog.pop("bbox", [200, 100, 700, 500]),
            "depth": 0,
            **dialog,
        }
    ]
    for child in children:
        controls.append({"depth": 1, "bbox": [220, 140, 300, 170], **child})
    return controls


def _descriptor(children, **dialog):
    scene = build_scene_graph(_dialog_tree(children, **dialog), [])
    root = next(
        node for node in scene["nodes"].values() if node.get("dialog")
    )
    return scene, root["dialog"]


def test_dialog_descriptor_extracts_buttons_and_message():
    scene, descriptor = _descriptor(
        [
            {"name": "Apply these changes?", "role": "text"},
            {"name": "Apply", "role": "button", "states": ["enabled"]},
            {"name": "Cancel", "role": "button", "states": ["enabled"]},
            {"name": "Help", "role": "button"},
            # Choices, not actions: excluded from the button list.
            {"name": "Remember choice", "role": "check box"},
            {"name": "Later", "role": "radio button"},
        ],
        name="Remediation Preview",
    )

    assert descriptor["purpose"] == "confirmation"
    assert descriptor["purpose_evidence"] == "cancel + affirmative buttons"
    assert descriptor["message"] == "Apply these changes?"
    assert descriptor["buttons"] == [
        {"id": "tree:apply", "label": "Apply", "enabled": True},
        {"id": "tree:cancel", "label": "Cancel", "enabled": True},
        {"id": "tree:help", "label": "Help", "enabled": False},
    ]
    assert scene["summary"]["dialogs"] == 1


def test_dialog_descriptor_omits_what_is_not_on_screen():
    """A GTK chooser keeps unopened stack pages and popover content in the
    tree (``showing`` clear, sentinel extents), so the message read
    "New bookmark / Server addresses are made up of a protocol prefix" —
    text no agent could see."""
    _, descriptor = _descriptor(
        [
            {"name": "Name", "role": "text", "states": ["visible", "showing"]},
            {"name": "New bookmark", "role": "text", "states": ["visible"], "bbox": None},
            {
                "name": "Server addresses are made up of a protocol prefix",
                "role": "text",
                "states": ["visible"],
                "bbox": None,
            },
            {"name": "Save", "role": "button", "states": ["enabled", "showing"]},
            {"name": "Connect", "role": "button", "states": ["enabled"], "bbox": None},
        ],
        name="Save a File",
    )

    assert descriptor["message"] == "Name"
    assert [button["label"] for button in descriptor["buttons"]] == ["Save"]


def test_dialog_descriptor_marks_the_current_path_segment():
    """Every path-bar segment is on screen, including the folder the agent
    just navigated out of, so only ``checked`` says where the chooser is.
    Unnamed segments echo the chooser's shared accessible id and are dropped
    rather than spending a bounded slot."""
    _, descriptor = _descriptor(
        [
            {
                "name": "aaa-other-files",
                "role": "toggle button",
                "states": ["enabled", "showing"],
            },
            {
                "name": "files",
                "role": "toggle button",
                "states": ["enabled", "showing", "checked"],
            },
            {
                "name": "",
                "automation_id": "24",
                "role": "button",
                "states": ["enabled", "showing"],
            },
        ],
        name="Save a File",
        automation_id="24",
    )

    assert descriptor["buttons"] == [
        {
            "id": "tree:aaa-other-files",
            "label": "aaa-other-files",
            "enabled": True,
            "toggle": True,
        },
        {
            "id": "tree:files",
            "label": "files",
            "enabled": True,
            "toggle": True,
            "checked": True,
        },
    ]


def test_dialog_descriptor_classifies_purposes():
    def purpose(children, **dialog):
        return _descriptor(children, **dialog)[1]["purpose"]

    assert purpose([], raw_role="file chooser") == "file_chooser"
    assert purpose([{"name": "", "role": "progress bar"}]) == "progress"
    assert purpose([], raw_role="alert") == "error"
    assert purpose([], raw_role="alert", name="Warning: low disk") == "warning"
    assert purpose([], name="Error") == "error"
    assert purpose(
        [
            {"name": "Path", "role": "edit", "states": ["enabled"]},
            {"name": "OK", "role": "button", "states": ["enabled"]},
            {"name": "Cancel", "role": "button", "states": ["enabled"]},
        ]
    ) == "prompt"
    assert (
        purpose([{"name": "OK", "role": "button", "states": ["enabled"]}])
        == "info"
    )
    assert purpose([{"name": "Some text", "role": "text"}]) == "unknown"


def test_dialog_descriptor_keywords_match_title_not_message():
    # "no errors found" in the body must not masquerade as an error dialog.
    _, descriptor = _descriptor(
        [
            {"name": "Scan complete: no errors found", "role": "text"},
            {"name": "OK", "role": "button", "states": ["enabled"]},
        ],
        name="Scan Results",
    )

    assert descriptor["purpose"] == "info"


def test_dialog_descriptor_clips_message():
    _, descriptor = _descriptor(
        [{"name": "x" * 500, "role": "text"}],
    )

    assert len(descriptor["message"]) == 240
    assert descriptor["message"].endswith("...")


def test_plain_main_window_has_no_dialog_descriptor():
    scene = build_scene_graph(
        [
            {"name": "VulcansTrace", "role": "window", "bbox": [0, 0, 900, 700], "depth": 0},
            {"name": "Analyze", "role": "button", "depth": 1, "states": ["enabled"]},
        ],
        [],
    )

    assert "dialog" not in scene["nodes"]["tree:vulcanstrace"]
    assert scene["summary"]["dialogs"] == 0


def test_dialog_descriptor_is_diff_tracked():
    previous = build_scene_graph(
        _dialog_tree(
            [{"name": "Cancel", "role": "button", "states": ["enabled"]}],
            name="Confirm",
        ),
        [],
    )
    current = build_scene_graph(
        _dialog_tree(
            [
                {"name": "Apply", "role": "button", "states": ["enabled"]},
                {"name": "Cancel", "role": "button", "states": ["enabled"]},
            ],
            name="Confirm",
        ),
        [],
        previous=previous,
    )

    delta = diff_scenes(previous, current)

    assert "dialog" in delta["changed"]["tree:confirm"]


def test_replaced_titled_dialog_fires_close_and_open():
    # A same-sized dialog swap is a replacement, not a retitle: identity
    # must not survive wholly disjoint titles or the close+open events
    # expectations assert on are silently dropped.
    previous = build_scene_graph(
        [{"name": "Audit Diff", "role": "dialog", "bbox": [100, 100, 500, 400]}],
        [],
    )
    current = build_scene_graph(
        [{"name": "Log Diff", "role": "dialog", "bbox": [100, 100, 500, 400]}],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["counts"]["windows_opened"] == 1
    assert effects["counts"]["windows_closed"] == 1
    opened = check_expectations(effects, {"dialog_opened": "Log Diff"})
    assert opened["expectations_met"] is True


def test_retitled_dialog_keeps_identity_when_titles_similar():
    previous = build_scene_graph(
        [
            {
                "name": "Audit Diff (3 findings)",
                "role": "dialog",
                "bbox": [100, 100, 500, 400],
            }
        ],
        [],
    )
    current = build_scene_graph(
        [
            {
                "name": "Audit Diff (4 findings)",
                "role": "dialog",
                "bbox": [100, 100, 500, 400],
            }
        ],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["counts"]["windows_opened"] == 0
    assert effects["counts"]["windows_closed"] == 0


def test_native_window_handle_change_fires_close_open_for_similar_title():
    tree = [
        {
            "name": "Audit Diff",
            "role": "dialog",
            "bbox": [100, 100, 500, 400],
        }
    ]
    previous = build_scene_graph(
        tree,
        [],
        windows=[
            {
                "window_id": 1,
                "title": "Audit Diff",
                "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
                "modal": False,
                "transient_for": 99,
            }
        ],
    )
    current = build_scene_graph(
        [dict(tree[0], name="Audit Diff Preview")],
        [],
        windows=[
            {
                "window_id": 2,
                "title": "Audit Diff Preview",
                "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
                "modal": False,
                "transient_for": 99,
            }
        ],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["counts"]["windows_opened"] == 1
    assert effects["counts"]["windows_closed"] == 1
    assert effects["windows_opened"][0]["window_id"] == 2
    assert effects["windows_closed"][0]["window_id"] == 1


def test_same_native_window_handle_keeps_identity_across_full_retitle():
    inventory = [
        {
            "window_id": 7,
            "title": "Audit Diff",
            "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
            "modal": False,
            "transient_for": 99,
        }
    ]
    previous = build_scene_graph(
        [
            {
                "automation_id": "AuditWindow",
                "name": "Audit Diff",
                "role": "dialog",
                "bbox": [100, 100, 500, 400],
            }
        ],
        [],
        windows=inventory,
    )
    current_inventory = [
        dict(
            inventory[0],
            title="Developer Tools",
            geometry={"x": 500, "y": 100, "width": 400, "height": 300},
        )
    ]
    current = build_scene_graph(
        [
            {
                "automation_id": "DeveloperWindow",
                "name": "Developer Tools",
                "role": "dialog",
                "bbox": [500, 100, 900, 400],
            }
        ],
        [],
        windows=current_inventory,
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["counts"]["windows_opened"] == 0
    assert effects["counts"]["windows_closed"] == 0


def test_overlapping_window_geometry_prefers_exact_title_for_native_binding():
    scene = build_scene_graph(
        [
            {"name": "Audit Diff", "role": "dialog", "bbox": [100, 100, 500, 400]},
            {"name": "Log Diff", "role": "dialog", "bbox": [100, 100, 500, 400]},
        ],
        [],
        windows=[
            {
                "window_id": 10,
                "title": "Audit Diff",
                "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
                "modal": False,
                "transient_for": 1,
            },
            {
                "window_id": 20,
                "title": "Log Diff",
                "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
                "modal": False,
                "transient_for": 1,
            },
        ],
    )

    assert scene["nodes"]["tree:audit-diff"]["window_id"] == 10
    assert scene["nodes"]["tree:log-diff"]["window_id"] == 20


def test_replaced_bare_menu_fires_popup_close_and_open():
    previous = build_scene_graph(
        [{"name": "Actions", "role": "menu", "bbox": [100, 100, 300, 250]}],
        [],
    )
    current = build_scene_graph(
        [{"name": "Developer", "role": "menu", "bbox": [100, 100, 300, 250]}],
        [],
        previous=previous,
    )

    effects = summarize_effects(previous, current)

    assert effects["counts"]["popups_opened"] == 1
    assert effects["counts"]["popups_closed"] == 1

def test_popover_that_inherits_a_departed_buttons_scene_id_still_counts_as_opened():
    """With the Search
    sidebar open a viewer has four 'Main Menu' nodes, so their label-derived
    ids run to ``:4``. Clicking the header's toggle re-layouts the scene:
    the sidebar's header nodes leave, the popover arrives, and the popover is
    assigned ``tree:main-menu:3`` - the id a *button* held a moment ago. An
    id-only diff then reports nothing opened while the observation lists the
    flyout. Popup effects compare popup identity, not id presence."""
    header = [
        {"name": "Main Menu", "role": "button", "bbox": [10, 0, 40, 30]},
        {"name": "Main Menu", "role": "toggle button", "bbox": [50, 0, 80, 30]},
    ]
    sidebar_header = [
        {"name": "Main Menu", "role": "button", "bbox": [10, 40, 40, 70]},
        {"name": "Main Menu", "role": "toggle button", "bbox": [50, 40, 80, 70]},
    ]
    previous = build_scene_graph(header + sidebar_header, [])
    assert previous["nodes"]["tree:main-menu:3"]["role"] == "button"

    popover = [{"name": "Main Menu", "role": "menu", "bbox": [50, 30, 250, 200]}]
    # Built as the live re-layout was: fresh ids by traversal order, so the
    # popover lands on ``:3`` right after the two surviving header nodes.
    current = build_scene_graph(header + popover, [])
    assert isinstance(current["nodes"]["tree:main-menu:3"].get("popup"), dict)

    effects = summarize_effects(previous, current)
    assert [e["id"] for e in effects["popups_opened"]] == ["tree:main-menu:3"]
    assert effects["counts"]["popups_closed"] == 0
    checks = check_expectations(effects, {"popup_opened": "Main Menu"})
    assert checks["results"][0]["met"] is True

    # And the reverse re-layout: the popover leaves, the button returns.
    effects = summarize_effects(current, build_scene_graph(header + sidebar_header, []))
    assert [e["id"] for e in effects["popups_closed"]] == ["tree:main-menu:3"]
    assert effects["counts"]["popups_opened"] == 0


def _open_menu_button(*, expanded: bool) -> list[dict[str, Any]]:
    """GNOME Text Editor's Open menu button, as AT-SPI showed it live: the
    popover is a panel added inside the button, which turns expanded, and
    every box is reported at its parent's origin."""
    controls: list[dict[str, Any]] = [
        {"name": "Text Editor", "role": "frame", "bbox": [0, 0, 700, 520], "depth": 0},
        {"name": "Open", "role": "button", "bbox": [0, 0, 79, 34], "depth": 1,
         "states": ["visible", "showing"] + (["expanded", "expandable"] if expanded else [])},
        {"name": "Open", "role": "toggle button", "bbox": [0, 0, 79, 34], "depth": 2,
         "states": ["visible", "showing", "focusable"] + (["pressed"] if expanded else [])},
        {"name": "", "role": "panel", "bbox": [0, 0, 79, 34], "depth": 3},
    ]
    if expanded:
        controls += [
            {"name": "", "role": "panel", "bbox": [0, 0, 300, 200], "depth": 2},
            {"name": "", "role": "entry", "bbox": [0, 0, 200, 30], "depth": 3},
            {"name": "Open New Document", "role": "button", "bbox": [0, 0, 40, 30], "depth": 3},
            {"name": "No Recent Documents", "role": "label", "bbox": [0, 0, 200, 20], "depth": 3},
        ]
    return controls


def test_a_gtk4_popover_inside_an_expanded_menu_button_counts_as_opened():
    """GNOME Text Editor's Open popover has no popup role: the reply counted
    popups_opened 0 while listing its controls, and the model treated it as
    nothing it could name."""
    closed = build_scene_graph(_open_menu_button(expanded=False), [])
    opened = build_scene_graph(_open_menu_button(expanded=True), [], previous=closed)

    effects = summarize_effects(closed, opened)

    assert effects["counts"]["popups_opened"] == 1
    (entry,) = effects["popups_opened"]
    assert entry["type"] == "popover"
    assert opened["nodes"][entry["anchor_node"]]["role"] == "button"
    assert entry["items"] == ["Open New Document", "No Recent Documents"]
    assert check_expectations(effects, {"popup_opened": "popover"})["expectations_met"] is True
    # The toggle's own content panel (under a pressed, not expanded,
    # toggle) is part of the button, not a popup.
    assert len(collect_popups(opened)) == 1

    closing = summarize_effects(opened, build_scene_graph(_open_menu_button(expanded=False), [], previous=opened))
    assert closing["counts"]["popups_closed"] == 1


def test_check_expectations_dialog_opened():
    previous = build_scene_graph(
        [{"name": "Editor", "role": "window", "bbox": [0, 0, 800, 600]}],
        [],
    )
    current = build_scene_graph(
        [{"name": "Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0}]
        + _dialog_tree(
            [
                {"name": "Apply", "role": "button", "states": ["enabled"]},
                {"name": "Cancel", "role": "button", "states": ["enabled"]},
            ],
            name="Remediation Preview",
        ),
        [],
        previous=previous,
    )
    effects = summarize_effects(previous, current)

    by_string = check_expectations(effects, {"dialog_opened": "confirmation"})
    assert by_string["expectations_met"] is True

    by_clauses = check_expectations(
        effects,
        {
            "dialog_opened": {
                "purpose": "confirm",
                "title": "remediation",
                "button": "apply",
            }
        },
    )
    assert by_clauses["expectations_met"] is True

    failing = check_expectations(effects, {"dialog_opened": "error"})
    assert failing["expectations_met"] is False

    typo = check_expectations(effects, {"dialog_opend": "confirmation"})
    assert typo["expectations_met"] is None
    assert typo["results"][0]["expectation"] == "dialog_opend (unsupported)"


def test_collect_dialogs_distills_scene_and_binds_window_id():
    scene = build_scene_graph(
        _dialog_tree(
            [
                {"name": "Save", "role": "button", "states": ["enabled"]},
                {"name": "Cancel", "role": "button", "states": ["enabled"]},
            ],
            name="Rule Policy",
        ),
        [],
        windows=[
            {
                "window_id": "0x999",
                "title": "Rule Policy",
                "modal": True,
                "transient_for": "0x123",
                "geometry": {"x": 200, "y": 100, "width": 500, "height": 400},
            }
        ],
    )

    dialogs = collect_dialogs(scene)

    assert len(dialogs) == 1
    entry = dialogs[0]
    assert entry["title"] == "Rule Policy"
    assert entry["window_id"] == "0x999"
    assert entry["modal"] is True
    assert entry["owner_window"] == "0x123"
    assert entry["purpose"] == "confirmation"
    assert [button["label"] for button in entry["buttons"]] == ["Save", "Cancel"]


def test_a_file_chooser_entry_says_how_to_pick_a_file_without_key_chords():
    """A model in the portal Open dialog pressed Ctrl+L, which a frame-bound
    chooser refuses, and ran out of budget. The entry names the row-and-button
    route, which every chooser exposes."""
    scene = {"nodes": {
        "tree:chooser": {"name": "Pick Files", "role": "dialog",
                         "dialog": {"purpose": "file_chooser", "buttons": []}},
        "tree:confirm": {"name": "Rule Policy", "role": "dialog",
                         "dialog": {"purpose": "confirmation", "buttons": []}},
    }}

    by_title = {entry["title"]: entry for entry in collect_dialogs(scene)}

    assert "click_target that row" in by_title["Pick Files"]["how"]
    assert "how" not in by_title["Rule Policy"]


def test_a_save_chooser_names_the_field_its_new_name_goes_in():
    """The hint said "type it into the name field" without naming it, and 18
    of 30 DeepSeek save-copy runs spent 29 calls finding it: a find for role
    edit also met the chooser's hidden new-folder entry. An open chooser has
    no name to type, and two fields on screen name neither."""
    def chooser(children, name):
        scene = build_scene_graph(_dialog_tree(children, name=name, raw_role="file chooser"), [])
        (entry,) = collect_dialogs(scene)
        return scene, entry

    save, entry = chooser([
        {"name": "source-note.txt", "role": "edit", "states": ["enabled", "visible", "showing"]},
        {"name": "Folder Name", "role": "edit", "states": ["enabled", "visible"], "bbox": None},
        {"name": "Save", "role": "button", "states": ["enabled", "showing"]},
        {"name": "Cancel", "role": "button", "states": ["enabled", "showing"]},
    ], "Save a File")
    field = next(node_id for node_id, node in save["nodes"].items() if node.get("name") == "source-note.txt")
    assert entry["name_field"] == field

    _, pick = chooser([
        {"name": "Search", "role": "edit", "states": ["enabled", "visible", "showing"]},
        {"name": "Open", "role": "button", "states": ["enabled", "showing"]},
    ], "Pick Files")
    assert "name_field" not in pick

    _, two = chooser([
        {"name": "source-note.txt", "role": "edit", "states": ["enabled", "visible", "showing"]},
        {"name": "Location", "role": "edit", "states": ["enabled", "visible", "showing"]},
        {"name": "Save", "role": "button", "states": ["enabled", "showing"]},
    ], "Save a File")
    assert "name_field" not in two


def test_a_save_dialog_that_is_a_plain_dialog_is_read_as_a_save_chooser():
    """FeatherPad's Save dialog (Qt) is a plain dialog, not a toolkit file
    chooser, so it read as a prompt: no name_field and no one-call save, and
    DeepSeek runs spent up to four finds on its name field. A field for the
    name, a view of the folder's entries and a Save button make it a save
    chooser. A combo box's drop-down list is no such view, and an Open
    dialog gets no one-call save."""
    from src.session_common import _save_chooser_next

    showing = ["enabled", "visible", "showing"]

    def dialog(*, view=True, affirm="Save"):
        children = [
            {"name": "Look in:", "role": "text", "states": showing},
            {"name": "*.txt", "role": "combo box", "states": showing},
            {"name": "", "role": "list", "states": showing, "depth": 2},
            {"name": "All Files (*)", "role": "list item", "states": showing, "depth": 3},
            {"name": "File name:", "role": "edit", "states": showing},
            {"name": affirm, "role": "button", "states": showing},
            {"name": "Cancel", "role": "button", "states": showing},
        ]
        if view:
            children[1:1] = [
                {"name": "Files", "role": "tree", "states": showing},
                {"name": "source-note.txt", "role": "table cell", "states": showing, "depth": 2},
            ]
        scene = build_scene_graph(_dialog_tree(children, name="Save as..."), [])
        (entry,) = collect_dialogs(scene)
        return scene, entry

    scene, entry = dialog()
    field = next(node_id for node_id, node in scene["nodes"].items() if node.get("name") == "File name:")
    assert entry["purpose"] == "file_chooser" and entry["name_field"] == field
    proposal = _save_chooser_next(scene)
    assert proposal["arguments"] == {"target": field,
                                     "submit": {"button": {"name": "Save", "role": "button"}}}

    scene, entry = dialog(view=False)
    assert entry["purpose"] == "prompt" and _save_chooser_next(scene) is None
    scene, entry = dialog(affirm="Open")
    assert "name_field" not in entry and _save_chooser_next(scene) is None


def test_a_save_chooser_says_it_saves_in_one_type_call_and_its_file_list_adds_no_row_route():
    """Every one of 90 DeepSeek save-copy runs typed the name and clicked
    Save as two calls, and a fifth first searched the rows the chooser hint
    leads with. A save chooser's hint names the one-call save; the file list
    inside it, a chooser of its own, adds no row route; an Open dialog keeps
    the row route."""
    scene = {"nodes": {
        "tree:save": {"name": "Save a File", "role": "dialog", "children": ["tree:list", "tree:name"],
                      "dialog": {"purpose": "file_chooser", "name_field": "tree:name",
                                 "buttons": [{"id": "tree:save-button", "label": "Save", "enabled": True}]}},
        "tree:list": {"name": "File Chooser Widget", "role": "dialog", "children": [],
                      "dialog": {"purpose": "file_chooser", "buttons": []}},
        "tree:name": {"name": "source-note.txt", "role": "edit"},
        "tree:pick": {"name": "Pick Files", "role": "dialog",
                      "dialog": {"purpose": "file_chooser", "buttons": []}},
    }}

    by_title = {entry["title"]: entry for entry in collect_dialogs(scene)}

    assert "one call" in by_title["Save a File"]["how"] and "submit" in by_title["Save a File"]["how"]
    assert "how" not in by_title["File Chooser Widget"]
    assert "click_target that row" in by_title["Pick Files"]["how"]


# ── Popup descriptors ──


_CONTEXT_MENU = [
    {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
    {"name": "Actions", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
    {"name": "Context", "role": "popup menu", "bbox": [110, 140, 260, 250], "depth": 0},
    {"name": "Copy", "role": "menu item", "bbox": [115, 145, 250, 165], "depth": 1},
    {"name": "Paste", "role": "menu item", "bbox": [115, 170, 250, 190], "depth": 1},
    {"name": "Delete", "role": "menu item", "bbox": [115, 195, 250, 215], "depth": 1},
]


def test_popup_descriptor_menu_with_items():
    scene = build_scene_graph(_CONTEXT_MENU, [])

    popup = scene["nodes"]["tree:context"]["popup"]
    assert popup["type"] == "menu"
    assert popup["type_evidence"] == "role=popup menu, body=3 menu items"
    assert popup["items"] == ["Copy", "Paste", "Delete"]
    assert popup["anchor_node"] == "tree:actions"
    assert popup["owner_window"] == "tree:main"
    assert scene["summary"]["popups"] == 1
    # Chrome and plain controls stay undecorated.
    assert "popup" not in scene["nodes"]["tree:main"]
    assert "popup" not in scene["nodes"]["tree:actions"]


def test_popup_descriptor_dropdown():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Profile", "role": "combo box", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled", "expanded"]},
            {"name": "Options", "role": "popup menu", "bbox": [110, 140, 260, 240], "depth": 0},
            {"name": "Fast", "role": "list item", "bbox": [115, 145, 250, 165], "depth": 1},
            {"name": "Full", "role": "list item", "bbox": [115, 170, 250, 190], "depth": 1},
        ],
        [],
    )

    popup = scene["nodes"]["tree:options"]["popup"]
    assert popup["type"] == "dropdown"
    assert popup["type_evidence"] == "role=popup menu, body=2 list items"
    assert popup["items"] == ["Fast", "Full"]
    assert popup["anchor_node"] == "tree:profile"


def test_popup_descriptor_unknown_without_items():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Context", "role": "popup menu", "bbox": [110, 140, 260, 250], "depth": 0},
            {"name": "Nothing here", "role": "text", "bbox": [115, 145, 250, 165], "depth": 1},
        ],
        [],
    )

    popup = scene["nodes"]["tree:context"]["popup"]
    assert popup["type"] == "unknown"
    assert popup["type_evidence"] == "role=popup menu, no item descendants"
    assert "items" not in popup


def test_popup_descriptor_tooltip():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Run", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
            {"name": "Runs the audit", "role": "tooltip", "bbox": [110, 140, 260, 162], "depth": 0},
        ],
        [],
    )

    popup = scene["nodes"]["tree:runs-the-audit"]["popup"]
    assert popup["type"] == "tooltip"
    assert "items" not in popup


def test_hidden_popup_like_nodes_omitted_from_popups():
    hidden_popup_menu = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {
            "name": "Context",
            "role": "popup menu",
            "bbox": None,
            "states": ["enabled", "sensitive"],
            "showing": False,
            "depth": 1,
        },
        {
            "name": "Filters",
            "role": "menu",
            "bbox": None,
            "states": ["enabled", "sensitive"],
            "showing": False,
            "depth": 1,
        },
        {
            "name": "Runs the audit",
            "role": "tooltip",
            "bbox": None,
            "states": ["enabled", "sensitive"],
            "showing": False,
            "depth": 1,
        },
    ]

    scene = build_scene_graph(hidden_popup_menu, [])

    assert collect_popups(scene) == []
    assert scene["summary"]["popups"] == 0
    assert "popup" not in scene["nodes"]["tree:context"]
    assert "popup" not in scene["nodes"]["tree:filters"]
    assert "popup" not in scene["nodes"]["tree:runs-the-audit"]


def test_popup_menu_hidden_then_visible_then_hidden_by_showing_state():
    hidden = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {
            "name": "Context",
            "role": "popup menu",
            "bbox": None,
            "states": ["enabled", "sensitive"],
            "showing": False,
            "depth": 1,
        },
    ]
    visible = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {
            "name": "Context",
            "role": "popup menu",
            "bbox": [110, 140, 260, 250],
            "states": ["enabled", "sensitive"],
            "showing": True,
            "depth": 1,
        },
    ]

    frame1 = build_scene_graph(hidden, [])
    assert collect_popups(frame1) == []
    assert frame1["summary"]["popups"] == 0

    frame2 = build_scene_graph(visible, [], previous=frame1)
    popups_open = collect_popups(frame2)
    assert [entry["node_id"] for entry in popups_open] == ["tree:context"]
    assert popups_open[0]["type"] == "unknown"
    assert frame2["summary"]["popups"] == 1

    frame3 = build_scene_graph(hidden, [], previous=frame2)
    assert collect_popups(frame3) == []
    assert frame3["summary"]["popups"] == 0


def test_popup_menu_without_bbox_visible_remains_classified():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {
                "name": "Context",
                "role": "popup menu",
                "bbox": None,
                "visible": True,
                "states": ["enabled", "sensitive"],
                "depth": 1,
            },
        ],
        [],
    )

    popup = scene["nodes"]["tree:context"]["popup"]
    assert popup["type"] == "unknown"

def test_popup_with_unknown_visibility_and_no_geometry_remains_a_blocker():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "depth": 0},
            {"name": "Uncertain", "role": "popup menu", "bbox": None, "depth": 1},
        ],
        [],
    )

    assert [entry["node_id"] for entry in collect_popups(scene)] == ["tree:uncertain"]



def test_menu_under_menubar_is_chrome_not_popup():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "", "role": "menubar", "bbox": [0, 0, 800, 30], "depth": 1},
            {"name": "File", "role": "menu", "bbox": [0, 0, 60, 30], "depth": 2},
            {"name": "Open", "role": "menu item", "bbox": [0, 30, 120, 50], "depth": 3},
        ],
        [],
    )

    assert scene["summary"]["popups"] == 0
    assert all("popup" not in node for node in scene["nodes"].values())


def test_bare_menu_is_flyout():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Filters", "role": "menu", "bbox": [300, 200, 450, 300], "depth": 1},
            {"name": "Errors only", "role": "menu item", "bbox": [305, 205, 440, 225], "depth": 2},
        ],
        [],
    )

    popup = scene["nodes"]["tree:filters"]["popup"]
    assert popup["type"] == "flyout"
    assert popup["type_evidence"] == "role=menu, no menubar ancestor"
    assert popup["owner_window"] == "tree:main"


def test_popup_anchor_none_without_nearby_candidate():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Actions", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
            {"name": "Context", "role": "popup menu", "bbox": [400, 400, 550, 500], "depth": 0},
            {"name": "Copy", "role": "menu item", "bbox": [405, 405, 540, 425], "depth": 1},
        ],
        [],
    )

    popup = scene["nodes"]["tree:context"]["popup"]
    assert popup["anchor_node"] is None
    assert popup["owner_window"] == "tree:main"


def test_popup_anchor_prefers_focused_candidate():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Near", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
            {"name": "Far", "role": "button", "bbox": [110, 60, 260, 116], "depth": 1, "states": ["enabled", "focused"]},
            {"name": "Context", "role": "popup menu", "bbox": [110, 140, 260, 250], "depth": 0},
            {"name": "Copy", "role": "menu item", "bbox": [115, 145, 250, 165], "depth": 1},
        ],
        [],
    )

    # "Near" is closer (4px) but "Far" is focused: state wins over distance.
    assert scene["nodes"]["tree:context"]["popup"]["anchor_node"] == "tree:far"


def test_popup_x11_refines_type_binds_window_id_and_owner():
    scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 300, 200], "depth": 0},
            # Outside the main window rect: stays a scene root.
            {"name": "Float", "role": "popup menu", "bbox": [320, 100, 500, 220], "depth": 0},
        ],
        [],
        windows=[
            {
                "window_id": 1,
                "title": "Main",
                "window_type": "normal",
                "geometry": {"x": 0, "y": 0, "width": 300, "height": 200},
                "modal": False,
                "transient_for": None,
            },
            {
                "window_id": 55,
                "title": "",
                "window_type": "popup_menu",
                "geometry": {"x": 320, "y": 100, "width": 180, "height": 120},
                "modal": False,
                "transient_for": 1,
            },
        ],
    )

    node = scene["nodes"]["tree:float"]
    popup = node["popup"]
    assert node["window_id"] == 55
    assert popup["type"] == "menu"
    assert popup["type_evidence"] == (
        "x11 window_type=popup_menu (tree: role=popup menu, no item descendants)"
    )
    # No tree parentage: ownership follows the X11 transient_for chain.
    assert popup["owner_window"] == "tree:main"
    assert popup["anchor_node"] is None


def test_popups_open_close_effects_and_controls_exclusion():
    before = build_scene_graph(_CONTEXT_MENU[:2], [])
    after = build_scene_graph(_CONTEXT_MENU, [], previous=before)

    effects = summarize_effects(before, after)

    assert effects["counts"]["popups_opened"] == 1
    (entry,) = effects["popups_opened"]
    assert entry["id"] == "tree:context"
    assert entry["type"] == "menu"
    assert entry["label"] == "Context"
    assert entry["anchor_node"] == "tree:actions"
    assert entry["items"] == ["Copy", "Paste", "Delete"]
    added = [control["id"] for control in effects["controls_added"]]
    # The popup root diverts to popups_opened; its items still count.
    assert "tree:context" not in added
    assert "tree:copy" in added

    closed = summarize_effects(after, before)
    assert closed["counts"]["popups_closed"] == 1
    assert closed["popups_closed"][0]["id"] == "tree:context"
    assert "tree:context" not in closed["controls_removed"]
    assert "tree:copy" in closed["controls_removed"]


def test_check_expectations_popup_opened_and_closed():
    before = build_scene_graph(_CONTEXT_MENU[:2], [])
    after = build_scene_graph(_CONTEXT_MENU, [], previous=before)
    effects = summarize_effects(before, after)

    by_string = check_expectations(effects, {"popup_opened": "menu"})
    assert by_string["expectations_met"] is True

    by_clauses = check_expectations(
        effects,
        {"popup_opened": {"type": "menu", "label": "context", "anchor": "actions"}},
    )
    assert by_clauses["expectations_met"] is True

    failing = check_expectations(effects, {"popup_opened": "tooltip"})
    assert failing["expectations_met"] is False

    closed = check_expectations(
        summarize_effects(after, before), {"popup_closed": "menu"}
    )
    assert closed["expectations_met"] is True

    typo = check_expectations(effects, {"popup_opend": "menu"})
    assert typo["expectations_met"] is None
    assert typo["results"][0]["expectation"] == "popup_opend (unsupported)"


def test_check_expectations_export_completed_is_unsupported():
    # export_completed is a session-level wait_for key (filesystem probe), not
    # scene vocabulary: in act expect blocks it fails loudly as unsupported.
    verdict = check_expectations({}, {"export_completed": "/tmp/x.json"})
    assert verdict["expectations_met"] is None
    assert verdict["results"][0]["expectation"] == (
        "export_completed (unsupported)"
    )
    assert verdict["results"][0]["met"] is None
    assert verdict["results"][0]["unsupported"] is True


def test_collect_popups_distills_scene():
    scene = build_scene_graph(_CONTEXT_MENU, [])

    popups = collect_popups(scene)

    (entry,) = popups
    assert entry["node_id"] == "tree:context"
    assert entry["window_id"] is None
    assert entry["type"] == "menu"
    assert entry["type_evidence"] == "role=popup menu, body=3 menu items"
    assert entry["label"] == "Context"
    assert entry["anchor_node"] == "tree:actions"
    assert entry["owner_window"] == "tree:main"
    assert entry["items"] == ["Copy", "Paste", "Delete"]
    assert collect_popups(None) == []


_ORPHAN_TREE = [
    {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
    {
        "name": "Profile",
        "role": "combo box",
        "bbox": [110, 100, 310, 130],
        "depth": 1,
        "states": ["enabled"],
    },
]

_ORPHAN_MAIN_WINDOW = {
    "window_id": 1,
    "title": "Main",
    "window_type": "normal",
    "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
    "modal": False,
    "transient_for": None,
}

# A bare Avalonia dropdown: untyped, unnamed, override-redirect, viewable.
_ORPHAN_POPUP_WINDOW = {
    "window_id": 77,
    "title": "",
    "window_type": None,
    "override_redirect": True,
    "viewable": True,
    "geometry": {"x": 110, "y": 134, "width": 200, "height": 90},
    "modal": False,
    "transient_for": None,
}


def test_orphan_override_redirect_window_adopted_as_popup():
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, _ORPHAN_POPUP_WINDOW]
    )

    node = scene["nodes"]["x11:popup-77"]
    assert node["role"] == "popup menu"
    assert node["sources"] == ["x11"]
    assert node["window_id"] == 77
    assert "x11:popup-77" in scene["roots"]
    popup = node["popup"]
    assert popup["type"] == "unknown"
    assert popup["type_evidence"] == (
        "override-redirect x11 window, untyped, no AT-SPI"
    )
    # The combo 4px above the surface is the geometric anchor.
    assert popup["anchor_node"] == "tree:profile"
    assert popup["owner_window"] is None
    assert scene["summary"]["popups"] == 1


def test_orphan_popup_open_close_effects_and_expectations():
    before = build_scene_graph(_ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW])
    after = build_scene_graph(
        _ORPHAN_TREE,
        [],
        windows=[_ORPHAN_MAIN_WINDOW, _ORPHAN_POPUP_WINDOW],
        previous=before,
    )

    effects = summarize_effects(before, after)
    assert effects["counts"]["popups_opened"] == 1
    (entry,) = effects["popups_opened"]
    assert entry["id"] == "x11:popup-77"
    assert entry["type"] == "unknown"
    assert entry["anchor_node"] == "tree:profile"

    by_id = check_expectations(effects, {"popup_opened": "x11:popup"})
    assert by_id["expectations_met"] is True
    by_type = check_expectations(effects, {"popup_opened": {"type": "unknown"}})
    assert by_type["expectations_met"] is True

    closed_effects = summarize_effects(after, before)
    assert closed_effects["counts"]["popups_closed"] == 1
    closed = check_expectations(closed_effects, {"popup_closed": "x11:popup"})
    assert closed["expectations_met"] is True


def _save_dialog_scene(*, open: bool) -> dict:
    """The portal Save dialog as a bound frame, before and after Save."""
    controls = [
        {"name": "Save a File", "role": "dialog", "bbox": [0, 0, 600, 400], "depth": 0},
        {"name": "Save", "role": "push button", "bbox": [500, 360, 580, 390], "depth": 1},
    ]
    return build_scene_graph(controls if open else [], [])


def test_naming_a_dialog_that_closed_as_a_popup_is_met():
    """23 replies said error while the Save dialog the model named had closed:
    `window_closed` for the same close was met, `popup_closed` was not."""
    effects = summarize_effects(_save_dialog_scene(open=True), _save_dialog_scene(open=False))

    for expect in ({"popup_closed": "Save a File"}, {"popup_closed": {"label": "save a file"}},
                   {"window_closed": "Save a File"}):
        assert check_expectations(effects, expect)["expectations_met"] is True, expect


@pytest.mark.parametrize("expect", [{"popup_closed": "Pick Files"},
                                    {"popup_closed": {"type": "menu", "label": "Save a File"}}],
                         ids=["another_name", "typed_as_a_menu"])
def test_a_closed_dialog_meets_only_a_popup_clause_naming_it(expect):
    effects = summarize_effects(_save_dialog_scene(open=True), _save_dialog_scene(open=False))

    assert check_expectations(effects, expect)["expectations_met"] is False


def test_popup_closed_for_a_dialog_still_open_is_unmet():
    effects = summarize_effects(_save_dialog_scene(open=True), _save_dialog_scene(open=True))

    assert check_expectations(effects, {"popup_closed": "Save a File"})["expectations_met"] is False


def test_a_bound_window_proven_closed_is_listed_as_closed():
    """The observation after Save closed FeatherPad's Save dialog, the bound
    window, was refused, so the scenes compared were the same and
    `window_closed: "Save as..."` was judged unmet in 4 of 5 runs. A window
    proven closed is listed from its node in the scene before, or from the
    window that scene was read from; another window adds nothing."""
    scene = build_scene_graph([
        {"name": "Save as...", "role": "dialog", "bbox": [0, 0, 600, 400], "depth": 0,
         "window_id": 9001},
        {"name": "Save", "role": "push button", "bbox": [500, 360, 580, 390], "depth": 1},
    ], [])
    unchanged = summarize_effects(scene, scene)
    closed = with_window_closed(unchanged, scene, 9001)

    (entry,) = closed["windows_closed"]
    assert entry["id"] in scene["nodes"] and (entry["title"], entry["window_id"]) == ("Save as...", 9001)
    assert closed["counts"]["windows_closed"] == 1
    for expect in ({"window_closed": "Save as..."}, {"popup_closed": "Save as..."}):
        assert check_expectations(unchanged, expect)["expectations_met"] is False, expect
        assert check_expectations(closed, expect)["expectations_met"] is True, expect

    bare = {"coordinate_window": {"window_id": 9001, "title": "Save as..."}, "nodes": {}}
    assert with_window_closed(summarize_effects(bare, bare), bare, 9001)["windows_closed"] == [
        {"id": "window:9001", "title": "Save as...", "window_id": 9001}]
    assert with_window_closed(unchanged, scene, 77) is unchanged


def test_typed_orphan_popup_is_adopted_without_accessibility_node():
    typed = dict(_ORPHAN_POPUP_WINDOW, window_type="popup_menu")
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, typed]
    )

    assert "x11:popup-77" not in scene["nodes"]
    popup = scene["nodes"]["native:popup-77"]
    assert popup["sources"] == ["native"]
    assert popup["popup"]["type"] == "menu"
    assert popup["popup"]["anchor_node"] == "tree:profile"
    assert scene["summary"]["popups"] == 1


def test_orphan_popup_not_adopted_when_unmapped_or_geometry_less():

    # Unmapped leftovers of closed popups must not resurrect.
    unmapped = dict(_ORPHAN_POPUP_WINDOW, viewable=False)
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, unmapped]
    )
    assert "x11:popup-77" not in scene["nodes"]
    assert scene["summary"]["popups"] == 0

    typed_unmapped = dict(
        _ORPHAN_POPUP_WINDOW,
        window_type="popup_menu",
        viewable=False,
    )
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, typed_unmapped]
    )
    assert "native:popup-77" not in scene["nodes"]
    assert scene["summary"]["popups"] == 0

    geometry_less = dict(
        _ORPHAN_POPUP_WINDOW,
        geometry={"x": 0, "y": 0, "width": 0, "height": 0},
    )
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, geometry_less]
    )
    assert "x11:popup-77" not in scene["nodes"]
    assert scene["summary"]["popups"] == 0


def test_orphan_popup_adopted_once_for_duplicate_inventory_entries():
    scene = build_scene_graph(
        _ORPHAN_TREE,
        [],
        windows=[
            _ORPHAN_MAIN_WINDOW,
            _ORPHAN_POPUP_WINDOW,
            dict(_ORPHAN_POPUP_WINDOW),
        ],
    )

    assert "x11:popup-77" in scene["nodes"]
    assert scene["summary"]["popups"] == 1


def test_orphan_popup_is_not_a_click_target():
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, _ORPHAN_POPUP_WINDOW]
    )

    targets = build_scene_targets(scene, {"width": 800, "height": 600})

    assert "x11:popup-77" not in targets


def test_collect_popups_includes_orphan_override_redirect():
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, _ORPHAN_POPUP_WINDOW]
    )

    popups = collect_popups(scene)

    (entry,) = popups
    assert entry["node_id"] == "x11:popup-77"
    assert entry["window_id"] == 77
    assert entry["type"] == "unknown"
    assert entry["label"] == "popup menu"
    assert entry["anchor_node"] == "tree:profile"
    assert entry["owner_window"] is None
    assert "items" not in entry


def test_normal_type_override_redirect_popup_adopted():
    """Avalonia PopupRoot reports window_type='normal'; override-redirect
    surfaces must still be adopted as popup nodes."""
    popup = dict(
        _ORPHAN_POPUP_WINDOW,
        window_type="normal",
        override_redirect=True,
        viewable=True,
    )
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, popup]
    )
    assert "x11:popup-77" in scene["nodes"]
    assert scene["nodes"]["x11:popup-77"]["sources"] == ["x11"]
    assert scene["summary"]["popups"] == 1


def test_normal_type_untitled_popup_adopted():
    """window_type='normal' with no title and viewable is adopted (Avalonia
    PopupRoot without override-redirect flag)."""
    popup = dict(
        _ORPHAN_POPUP_WINDOW,
        window_type="normal",
        title="",
        override_redirect=False,
        viewable=True,
    )
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, popup]
    )
    assert "x11:popup-77" in scene["nodes"]
    assert scene["summary"]["popups"] == 1


def test_normal_type_titled_window_not_adopted_as_popup():
    """A titled window_type='normal' window is a real app window, not a popup."""
    window = dict(
        _ORPHAN_POPUP_WINDOW,
        window_type="normal",
        title="Settings",
        override_redirect=False,
        viewable=True,
    )
    scene = build_scene_graph(
        _ORPHAN_TREE, [], windows=[_ORPHAN_MAIN_WINDOW, window]
    )
    assert "x11:popup-77" not in scene["nodes"]
    assert scene["summary"]["popups"] == 0


# ── Multi-registration hierarchy & window binding (gap 4 follow-ups) ──


def _gtk_chooser_tree() -> Dict[str, Any]:
    """The in-process GTK file chooser pattern: get_id() repeats one toolkit
    id ("18") on every accessible of the registration, so the explicit
    parent-id link is ambiguous for all of them; only ``depth`` is truthful."""
    return {
        "controls": [
            {
                "automation_id": "18", "name": "dotnet", "role": "window",
                "bbox": [0, 0, 100, 100], "depth": 0, "states": ["visible"],
            },
            {
                "automation_id": "18", "parent_id": "18",
                "name": "Save Evidence Bundle", "role": "dialog",
                "bbox": [10, 10, 90, 90], "depth": 1,
                "states": ["visible", "modal"],
            },
            {
                "automation_id": "18", "parent_id": "18",
                "name": "File Chooser Widget", "role": "dialog",
                "bbox": [15, 15, 85, 85], "depth": 2, "states": ["visible"],
            },
            {
                "automation_id": "18", "parent_id": "18", "name": "",
                "role": "panel", "bbox": [15, 15, 85, 40], "depth": 3,
                "states": ["visible"],
            },
            {
                "automation_id": "18", "parent_id": "18", "name": "",
                "role": "panel", "bbox": [60, 20, 80, 35], "depth": 4,
                "states": ["visible"],
            },
            {
                "automation_id": "18", "parent_id": "18", "name": "Save",
                "role": "button", "bbox": [62, 22, 78, 32], "depth": 5,
                "states": ["visible", "enabled"], "actions": ["click"],
            },
        ]
    }


def test_duplicate_automation_ids_fall_back_to_depth_hierarchy():
    scene = build_scene_graph(_gtk_chooser_tree(), [])

    nodes = scene["nodes"]
    by_name = {node.get("name"): node_id for node_id, node in nodes.items()}
    root_id = by_name["dotnet"]
    dialog_id = by_name["Save Evidence Bundle"]
    save_id = by_name["Save"]
    assert nodes[dialog_id]["parent_id"] == root_id
    assert nodes[save_id]["parent_id"] not in (None, root_id)

    seen = set()
    cursor = save_id
    while cursor and cursor not in seen:
        seen.add(cursor)
        cursor = nodes[cursor].get("parent_id")
    assert dialog_id in seen

    # The descriptor distils the real subtree once hierarchy is rebuilt.
    assert [b["label"] for b in nodes[dialog_id]["dialog"]["buttons"]] == ["Save"]


def test_window_metadata_falls_back_to_title_when_geometry_misses():
    tree = {
        "controls": [
            {
                "automation_id": "MainWindow", "name": "VulcansTrace",
                "role": "window", "bbox": [100, 100, 700, 500], "depth": 0,
                "states": ["visible"],
            },
            {
                # AT-SPI extents include the GTK dialog's decoration/shadow,
                # so the X11 rect misses the 64px geometry tolerance.
                "automation_id": "18", "name": "Save Evidence Bundle",
                "role": "dialog", "bbox": [678, 269, 1957, 1268], "depth": 1,
                "states": ["visible", "modal"],
            },
        ]
    }
    windows = [
        {
            "window_id": 1, "title": "VulcansTrace",
            "geometry": {"x": 100, "y": 100, "width": 600, "height": 400},
            "modal": False, "transient_for": None,
        },
        {
            "window_id": 2, "title": "Save Evidence Bundle",
            "geometry": {"x": 754, "y": 387, "width": 1203, "height": 902},
            "modal": True, "transient_for": 1,
        },
    ]

    scene = build_scene_graph(tree, [], windows=windows)

    main = scene["nodes"]["tree:mainwindow"]
    dialog = scene["nodes"]["tree:18"]
    assert main["window_id"] == 1
    assert dialog["window_id"] == 2
    assert dialog["transient_for"] == 1
    assert dialog["state"]["modal"] is True


# ── #3: role inference for role-less editable controls ─────────────────────

def test_role_inferred_for_editable_unknown_control():
    scene = build_scene_graph(
        [{
            "automation_id": "AgentInput",
            "name": "Agent input",
            "role": "unknown",
            "bbox": {"left": 10, "top": 10, "width": 200, "height": 30},
            "states": ["enabled", "visible", "editable", "focusable"],
        }],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    node = scene["nodes"]["tree:agentinput"]
    assert node["role"] == "text box"
    assert node["actionable"] is True
    targets = build_scene_targets(scene, {"width": 400, "height": 200})
    assert targets["tree:agentinput"]["role"] == "text box"
    assert targets["tree:agentinput"]["interactive"] is True
    assert "enter_text" in targets["tree:agentinput"]["capabilities"]


def test_role_inferred_for_focusable_input_named_control():
    scene = build_scene_graph(
        [{
            "automation_id": "SearchQuery",
            "name": "Search query",
            "role": "unknown",
            "bbox": {"left": 10, "top": 10, "width": 200, "height": 30},
            "states": ["enabled", "visible", "focusable"],
        }],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    assert scene["nodes"]["tree:searchquery"]["role"] == "text box"


def test_role_not_inferred_for_non_input_unknown_control():
    scene = build_scene_graph(
        [{
            "automation_id": "SettingsThing",
            "name": "Settings",
            "role": "unknown",
            "bbox": {"left": 10, "top": 10, "width": 200, "height": 30},
            "states": ["enabled", "visible", "focusable"],
        }],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    assert scene["nodes"]["tree:settingsthing"]["role"] == "unknown"


# ── #2: clickable-container/label de-duplication ───────────────────────────

def test_text_label_inside_clickable_ancestor_is_absorbed():
    scene = build_scene_graph(
        [
            {
                "automation_id": "FindingsCard",
                "name": "Findings",
                "role": "button",
                "bbox": {"left": 10, "top": 10, "width": 200, "height": 80},
                "depth": 0,
                "states": ["enabled", "visible"],
                "actions": ["click"],
            },
            {
                "automation_id": "FindingsCaption",
                "parent_automation_id": "FindingsCard",
                "name": "Findings",
                "role": "text",
                "bbox": {"left": 20, "top": 20, "width": 100, "height": 20},
                "depth": 1,
                "states": ["enabled", "visible"],
            },
        ],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    targets = build_scene_targets(scene, {"width": 400, "height": 200})
    assert "tree:findingscard" in targets
    assert "tree:findingscaption" not in targets


def test_text_with_distinct_label_inside_clickable_is_kept():
    scene = build_scene_graph(
        [
            {
                "automation_id": "FindingsCard",
                "name": "Findings",
                "role": "button",
                "bbox": {"left": 10, "top": 10, "width": 200, "height": 80},
                "depth": 0,
                "states": ["enabled", "visible"],
                "actions": ["click"],
            },
            {
                "automation_id": "FindingsSubtitle",
                "parent_automation_id": "FindingsCard",
                "name": "current scan",
                "role": "text",
                "bbox": {"left": 20, "top": 40, "width": 100, "height": 20},
                "depth": 1,
                "states": ["enabled", "visible"],
            },
        ],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    targets = build_scene_targets(scene, {"width": 400, "height": 200})
    assert "tree:findingscard" in targets
    assert "tree:findingssubtitle" in targets
    assert targets["tree:findingscard"]["interactive"] is True
    assert targets["tree:findingssubtitle"]["interactive"] is False


def test_text_geometrically_inside_same_label_clickable_is_absorbed():
    # Siblings with no parent link: Avalonia renders a card caption beside the
    # clickable card, but the caption bbox sits inside the card bbox.
    scene = build_scene_graph(
        [
            {
                "automation_id": "FindingsCard",
                "name": "Findings",
                "role": "button",
                "bbox": {"left": 10, "top": 10, "width": 200, "height": 80},
                "depth": 0,
                "states": ["enabled", "visible"],
                "actions": ["click"],
            },
            {
                "automation_id": "FindingsCaption",
                "name": "Findings",
                "role": "text",
                "bbox": {"left": 20, "top": 20, "width": 60, "height": 20},
                "depth": 0,
                "states": ["enabled", "visible"],
            },
        ],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    targets = build_scene_targets(scene, {"width": 400, "height": 200})
    assert "tree:findingscard" in targets
    assert "tree:findingscaption" not in targets


# ── #4: drop non-interactive bbox-null nodes ───────────────────────────────

def test_non_interactive_bbox_null_node_dropped_but_interactive_kept():
    scene = build_scene_graph(
        [
            {
                "automation_id": "AppRoot",
                "name": "App",
                "role": "unknown",
                "bbox": None,
                "states": ["enabled"],
            },
            {
                "automation_id": "VirtualizedButton",
                "name": "Deep Row",
                "role": "button",
                "bbox": None,
                "states": ["enabled", "visible"],
                "actions": ["click"],
            },
        ],
        [],
        screenshot_size={"width": 400, "height": 200},
    )
    targets = build_scene_targets(scene, {"width": 400, "height": 200})
    # Non-interactive with no location (a window/root) is dropped.
    assert "tree:approot" not in targets
    # Interactive but bbox-less (virtualized control) is kept.
    assert "tree:virtualizedbutton" in targets


# ── Tab label association ──────────────────────────────────────────────


def _tab_scene():
    """Scene mimicking Avalonia NavigationHub: class-named tab items + separate text labels."""
    tree = [
        # Parent tab control (index 0)
        {
            "automation_id": "PolicyTabs",
            "name": "",
            "role": "tab",
            "bbox": {"left": 90, "top": 40, "width": 300, "height": 60},
            "states": ["enabled", "visible", "showing"],
            "actions": [],
        },
        # Tab items (indices 1-3, children of index 0)
        {
            "automation_id": "",
            "name": "VulcansTrace.Linux.Avalonia.Models.NavigationHubSection",
            "role": "tab item",
            "bbox": {"left": 100, "top": 50, "width": 80, "height": 40},
            "states": ["enabled", "visible", "showing"],
            "actions": ["click"],
            "parent_index": 0,
            "__parent_index": 0,
        },
        {
            "automation_id": "",
            "name": "VulcansTrace.Linux.Avalonia.Models.NavigationHubSection",
            "role": "tab item",
            "bbox": {"left": 180, "top": 50, "width": 100, "height": 40},
            "states": ["enabled", "visible", "showing"],
            "actions": ["click"],
            "parent_index": 0,
            "__parent_index": 0,
        },
        {
            "automation_id": "",
            "name": "VulcansTrace.Linux.Avalonia.Models.NavigationHubSection",
            "role": "tab item",
            "bbox": {"left": 280, "top": 50, "width": 90, "height": 40},
            "states": ["enabled", "visible", "showing"],
            "actions": ["click"],
            "parent_index": 0,
            "__parent_index": 0,
        },
        # Text labels in a separate branch (not children of tab items)
        {
            "automation_id": "",
            "name": "Rules",
            "role": "text",
            "bbox": {"left": 110, "top": 55, "width": 40, "height": 20},
            "states": ["enabled", "visible", "showing"],
            "actions": [],
        },
        {
            "automation_id": "",
            "name": "@ Threat Intel",
            "role": "text",
            "bbox": {"left": 195, "top": 55, "width": 80, "height": 20},
            "states": ["enabled", "visible", "showing"],
            "actions": [],
        },
        {
            "automation_id": "",
            "name": "Suppressions",
            "role": "text",
            "bbox": {"left": 290, "top": 55, "width": 70, "height": 20},
            "states": ["enabled", "visible", "showing"],
            "actions": [],
        },
    ]
    return build_scene_graph(tree, [], screenshot_size={"width": 500, "height": 200})


def test_associate_tab_labels_derives_label_text():
    """Tab items with class names get label_text from overlapping text nodes."""
    scene = _tab_scene()
    nodes = scene["nodes"]
    tab_nodes = [n for n in nodes.values() if n.get("role") == "tab item"]
    assert len(tab_nodes) == 3
    labels = sorted(n.get("label_text", "") for n in tab_nodes)
    assert labels == ["Rules", "Suppressions", "Threat Intel"]


def test_associate_tab_labels_strips_icon_prefix():
    """Icon glyphs like '@' are stripped from derived tab labels."""
    scene = _tab_scene()
    nodes = scene["nodes"]
    tab_nodes = [n for n in nodes.values() if n.get("role") == "tab item"]
    threat_tab = next(n for n in tab_nodes if n.get("label_text") == "Threat Intel")
    assert "@" not in threat_tab["label_text"]


def test_build_scene_targets_tab_uses_click_tab():
    """Tab items with derived labels produce click_tab suggested actions."""
    scene = _tab_scene()
    targets = build_scene_targets(scene, {"width": 500, "height": 200})
    tab_targets = [t for t in targets.values() if t["role"] == "tab item"]
    assert len(tab_targets) == 3
    for t in tab_targets:
        assert t["suggested_action"]["type"] == "click_tab"
        assert t["suggested_action"]["value"] == t["label"]
        assert t["label"] in ("Rules", "Threat Intel", "Suppressions")


def test_build_scene_targets_tab_includes_index():
    """Tab targets include index for positional disambiguation."""
    scene = _tab_scene()
    targets = build_scene_targets(scene, {"width": 500, "height": 200})
    tab_targets = sorted(
        [t for t in targets.values() if t["role"] == "tab item"],
        key=lambda t: t["label"],
    )
    # Rules=0, Suppressions=2, Threat Intel=1 (by tree order)
    indices = {t["label"]: t["suggested_action"].get("index") for t in tab_targets}
    assert indices["Rules"] == 0
    assert indices["Threat Intel"] == 1
    assert indices["Suppressions"] == 2


def test_resolve_query_matches_tab_by_label_text():
    """resolve_query finds tab items via their derived label_text."""
    scene = _tab_scene()
    result = resolve_query(scene, {"name": "Threat Intel", "role": "tab item"})
    assert result["status"] == "resolved"
    node = scene["nodes"][result["node_id"]]
    assert node.get("label_text") == "Threat Intel"



def test_hidden_edit_with_showing_false_marked_not_visible():
    """Edits with visible in states but showing=False and no bbox must not be marked visible."""
    tree = [
        {"name": "Dialog", "role": "dialog", "bbox": [0, 0, 800, 600], "depth": 0, "states": ["visible", "showing"]},
        {
            "automation_id": "540",
            "name": "",
            "role": "edit",
            "raw_role": "text",
            "bbox": {},
            "states": ["enabled", "visible", "focusable", "editable", "sensitive"],
            "depth": 1,
        },
    ]
    scene = build_scene_graph(tree, [])
    edits = [n for n in scene["nodes"].values() if n.get("role") == "edit"]
    assert len(edits) == 1
    assert edits[0]["state"]["showing"] is False
    assert edits[0]["state"]["visible"] is False
    assert edits[0]["state"]["offscreen"] is True


def _gtk_like_tree(*, extra_leaf: bool = False, renamed: bool = False):
    """A GTK-shaped tree: named leaves under anonymous, geometry-less
    containers. Real providers publish these scaffold nodes with no
    automation_id, no label and no bbox at all."""
    kids: list[Dict[str, Any]] = []
    for index in range(3):
        kids.append(
            {
                "role": "panel",
                "name": "",
                "bbox": {},
                "depth": 1,
                "children": [
                    {
                        "role": "group",
                        "name": "",
                        "bbox": {},
                        "depth": 2,
                        "children": [
                            {
                                "name": f"Go {index}",
                                "role": "button",
                                "bbox": [10, 10 + index * 40, 80, 20],
                                "depth": 3,
                            }
                        ],
                    }
                ],
            }
        )
    if extra_leaf:
        kids.append(
            {
                "role": "panel",
                "name": "",
                "bbox": {},
                "depth": 1,
                "children": [
                    {"name": "Added", "role": "button", "bbox": [10, 200, 80, 20], "depth": 2}
                ],
            }
        )
    if renamed:
        kids[0]["name"] = "Now Labelled"
    return [{"name": "W", "role": "window", "bbox": [0, 0, 400, 400], "depth": 0}] + kids


def test_an_untouched_screen_reports_no_delta_across_repeated_walks():
    """Anonymous containers could never reach the identity threshold - there
    is nothing to score - so every walk re-minted them, and the mint loop's
    refusal to reuse a seen id pushed the whole scaffold into a new number
    range. A real GTK window reported 71 added, 71 removed and 16 changed
    on an untouched screen, marking all 12 targets changed."""
    first = build_scene_graph(_gtk_like_tree(), [])
    second = build_scene_graph(_gtk_like_tree(), [], previous=first)

    delta = diff_scenes(first, second)

    assert delta["summary"]["added"] == 0
    assert delta["summary"]["removed"] == 0
    assert delta["summary"]["changed"] == 0
    assert set(first["nodes"]) == set(second["nodes"])


def test_a_stable_scaffold_still_reports_a_genuine_addition():
    """The guard must not buy quiet by masking structural change: reusing
    ids positionally would make every insertion invisible."""
    first = build_scene_graph(_gtk_like_tree(), [])
    second = build_scene_graph(_gtk_like_tree(extra_leaf=True), [], previous=first)

    delta = diff_scenes(first, second)

    assert delta["summary"]["removed"] == 0
    assert delta["summary"]["added"] == 2
    assert any(
        (second["nodes"][node_id].get("name") or "") == "Added"
        for node_id in delta["added"]
    )


def test_a_scaffold_node_that_gains_a_label_is_not_the_same_node():
    """Anything that could distinguish the two nodes withdraws the identity:
    a container that publishes a name is no longer anonymous."""
    first = build_scene_graph(_gtk_like_tree(), [])
    second = build_scene_graph(_gtk_like_tree(renamed=True), [], previous=first)

    delta = diff_scenes(first, second)

    assert delta["summary"]["added"] + delta["summary"]["changed"] > 0


def _chooser_scene():
    """A portal file chooser: unnamed controls sharing one accessible id,
    beside a named one. Measured live."""
    tree = [
        {"name": "Save a File", "role": "dialog", "bbox": [0, 0, 800, 600], "depth": 0},
        {
            "name": "", "role": "panel", "automation_id": "56",
            "bbox": [10, 10, 700, 100], "depth": 1,
            "children": [{
                "name": "", "role": "edit", "automation_id": "56",
                "bbox": [20, 20, 300, 30], "depth": 2,
                "states": ["enabled", "visible", "showing", "editable"],
            }],
        },
        {
            "name": "", "role": "panel", "automation_id": "56",
            "bbox": [10, 200, 700, 100], "depth": 1,
            "children": [{
                "name": "", "role": "edit", "automation_id": "56",
                "bbox": [20, 210, 300, 30], "depth": 2,
                "states": ["enabled", "visible", "showing", "editable"],
            }],
        },
    ]
    return build_scene_graph(tree, [])


def test_every_disambiguation_suggestion_re_resolves():
    """The invariant that keeps the advice honest: whatever shape a
    suggestion takes, re-issuing it must land on exactly the row it was
    offered for. A suggestion built from a label fallback named a role
    ('name': 'edit') and came back absent on a live chooser."""
    scene = _chooser_scene()

    ambiguous = resolve_query(scene, {"role": "edit"}, {})
    assert ambiguous["status"] == "ambiguous"

    suggestions = [row["suggested_query"] for row in ambiguous["matches"]]
    assert all(suggestions), "an ambiguous row without advice is a dead end"
    for row, suggestion in zip(ambiguous["matches"], suggestions):
        again = resolve_query(scene, suggestion, {})
        assert again["status"] == "resolved", (suggestion, again.get("status"))
        assert again["node_id"] == row["id"]


def test_a_chooser_row_is_never_labelled_with_its_accessible_id():
    """Three distinct controls shared the id 56, so labelling by it made
    them read identically and invited a query for text that is not on
    screen."""
    scene = _chooser_scene()

    edits = [n for n in scene["nodes"].values() if n.get("role") == "edit"]
    assert len(edits) == 2
    assert all(node_label(node) == "edit" for node in edits)
    # The identity is still there, in the field that means it.
    assert all(node.get("automation_id") == "56" for node in edits)


@pytest.mark.parametrize(("control", "hidden"), [
    # KCalc's (Qt 6.10.2) two edits, as the Linux walk reads them: the
    # hidden history edit, then the shown one.
    ({"visible": False, "states": ["enabled", "focusable", "multi_line", "sensitive", "read_only"],
      "bbox": {"left": 0, "top": 0, "right": 0, "bottom": 0, "width": 0, "height": 0}}, True),
    ({"visible": True, "states": ["editable", "enabled", "focusable", "sensitive", "showing", "visible"],
      "bbox": {"left": 1546, "top": 868, "right": 2164, "bottom": 888, "width": 618, "height": 20}}, False),
    # Visible though not showing, its box empty: a closed GTK 3 menu's item.
    ({"visible": False, "states": ["enabled", "visible"], "bbox": {"left": 0, "top": 0, "width": 0, "height": 0}},
     False),
    # No box published: GTK's unrealized sentinel arrives as {}.
    ({"visible": False, "states": ["enabled", "focusable"], "bbox": {}}, False),
    # A box with area is never hidden, wherever it lies.
    ({"visible": False, "states": ["enabled", "focusable"],
      "bbox": {"left": -634, "top": -663, "width": 200, "height": 20}}, False),
    # UIA publishes a visibility verdict, not a state set: read as it says.
    ({"visible": False, "bbox": [0, 0, 0, 0]}, False),
    # No states published: nothing says it is not shown.
    ({"states": [], "bbox": {"left": 0, "top": 0, "width": 0, "height": 0}}, False),
])
def test_a_control_shown_nowhere_is_hidden_not_off_the_viewport(control: Dict[str, Any], hidden: bool) -> None:
    """Hidden is narrower than off the viewport: the provider's own states say
    neither showing nor visible and its box has no area, so no scroll can
    reveal it. Every other control keeps the visibility it had."""
    scene = build_scene_graph([{"name": "", "role": "edit", **control}], [])
    node = next(node for node in scene["nodes"].values() if node.get("role") == "edit")
    assert (node["state"].get("hidden") is True) is hidden
    if hidden:
        assert node["state"]["offscreen"] is True
