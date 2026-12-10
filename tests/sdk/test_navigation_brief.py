"""W8.2 deterministic navigation-brief projection contracts."""

from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest

from src.sdk.navigation_brief import (
    NavigationBriefError,
    NavigationBriefHistory,
    NavigationBriefOptions,
    blocker_projection,
    parse_navigation_brief_options,
    project_runtime_source,
    project_window,
    safe_label,
    project_scene_landmarks,
    project_transition,
)
from src.sdk.navigation_contract import (
    BRIEF_BUDGET_LIMITS,
    NAVIGATION_BRIEF_SCHEMA,
    canonical_json_bytes,
    validate_navigation_payload,
)


def _payload(*, title: str = "Workspace", landmarks: int = 3) -> dict[str, Any]:
    window = project_window(
        {
            "window_id": "101",
            "title": title,
            "focused": True,
        },
        platform="wslg",
    )
    assert window is not None
    blocker = blocker_projection(
        platform="wslg",
        scope={
            "platform": "wslg",
            "window_identity": "101",
        },
        scene_status="current",
        modal_windows=[],
        dialogs=[],
        popups=[],
    )
    return {
        "router": {
            "kind": "local",
            "source": project_runtime_source({}, protocol=11),
            "protocol": 11,
            "active_platform": "wslg",
            "attachment": copy.deepcopy(window),
            "freshness": {
                "requested": False,
                "class": "retained_current",
                "probes": [],
                "probe_count": 0,
                "max_fresh_probes": 4,
                "deadline_ms": 2000,
            },
        },
        "children": [
            {
                "platform": "wslg",
                "status": "healthy",
                "protocol": 11,
                "session_generation": "session-1",
                "serving_runtime": project_runtime_source({}, protocol=11),
                "watcher": {
                    "active": True,
                    "generation": 1,
                    "revision": 4,
                    "scene_revision": 4,
                    "scene_stale": False,
                    "resync_required": False,
                },
                "attachment": copy.deepcopy(window),
            }
        ],
        "windows": {"scope": "active_platform", "known": [window]},
        "workspace": {
            "active_platform": "wslg",
            "attachment": copy.deepcopy(window),
            "page": None,
            "selection": None,
        },
        "blocker": blocker,
        "transition": None,
        "scene": {
            "status": "current",
            "freshness": "retained_current",
            "scene_revision": 4,
            "current_revision": 4,
            "counts": {"nodes": landmarks},
            "truncated": False,
        },
        "landmarks": [
            {
                "group": "action",
                "id": f"tree:{index}",
                "role": "button",
                "label": f"Action {index}",
                "actionable": True,
                "selected": False,
            }
            for index in range(landmarks)
        ],
        "cleanup_liabilities": [],
        "safe_next_reads": [
            {"command": "changed_since", "since_revision": 4},
        ],
    }


def _dynamic_item_count(brief: dict[str, Any]) -> int:
    return sum(
        (
            len(brief["children"]),
            len(brief["windows"]["known"]),
            len(brief["windows"]["changes"]),
            len(brief["blocker"]["evidence"]),
            len(brief["blocker"]["recovery"]),
            len(brief["blocker"]["limitations"]),
            len(brief["landmarks"]),
            len(brief["cleanup_liabilities"]),
            len(brief["safe_next_reads"]),
            len(brief["limitations"]),
        )
    )


def test_options_are_additive_and_frozen_bounded() -> None:
    options = parse_navigation_brief_options(
        {
            "acts": 3,
            "navigation": {
                "fresh": True,
                "since_revision": 7,
                "max_bytes": 4096,
                "max_items": 12,
                "max_fresh_probes": 2,
                "deadline_ms": 500,
            },
        }
    )

    assert options == NavigationBriefOptions(
        fresh=True,
        since_revision=7,
        max_bytes=4096,
        max_items=12,
        max_fresh_probes=2,
        deadline_ms=500,
    )
    with pytest.raises(NavigationBriefError) as raised:
        _ = parse_navigation_brief_options(
            {"navigation": {"max_fresh_probes": 5}}
        )
    assert raised.value.code == "invalid_request"
    assert raised.value.path == "request.navigation.max_fresh_probes"
    blank_optional = parse_navigation_brief_options(
        {"navigation": {"max_fresh_probes": ""}}
    )
    assert blank_optional.max_fresh_probes == BRIEF_BUDGET_LIMITS[
        "max_fresh_probes"
    ]


def test_unchanged_briefs_are_byte_stable_and_self_measure() -> None:
    history = NavigationBriefHistory()
    options = NavigationBriefOptions()

    first = history.issue(_payload(), options)
    second = history.issue(_payload(), options)

    assert first == second
    assert first["schema"] == NAVIGATION_BRIEF_SCHEMA
    assert first["revision"] == 1
    assert first["budget"]["actual_bytes"] == len(canonical_json_bytes(first))
    assert first["budget"]["actual_bytes"] <= first["budget"]["max_bytes"]
    _ = validate_navigation_payload(NAVIGATION_BRIEF_SCHEMA, first)


def test_default_brief_projects_to_agent_response_target() -> None:
    brief = NavigationBriefHistory().issue(
        _payload(landmarks=50),
        NavigationBriefOptions(),
    )

    assert brief["budget"]["actual_bytes"] <= 6 * 1024
    assert brief["budget"]["truncated"] is True
    assert any(
        row.get("code") == "omitted_for_budget"
        for row in brief["limitations"]
    )


def test_brief_revision_reports_exact_window_changes() -> None:
    history = NavigationBriefHistory()
    initial = history.issue(
        _payload(title="Workspace"),
        NavigationBriefOptions(since_revision=0),
    )
    changed = history.issue(
        _payload(title="Findings"),
        NavigationBriefOptions(since_revision=initial["revision"]),
    )

    assert initial["windows"]["changes"][0]["change"] == "added"
    assert changed["revision"] == initial["revision"] + 1
    assert changed["windows"]["changes"] == [
        {
            "change": "changed",
            "identity": "wslg:101",
            "window": changed["windows"]["known"][0],
        }
    ]


def test_item_budget_is_typed_and_never_silently_overruns() -> None:
    brief = NavigationBriefHistory().issue(
        _payload(landmarks=20),
        NavigationBriefOptions(max_items=5),
    )

    assert brief["budget"]["truncated"] is True
    assert _dynamic_item_count(brief) <= 5
    omission = next(
        row for row in brief["limitations"] if row["code"] == "omitted_for_budget"
    )
    assert {row["section"] for row in omission["sections"]} >= {"landmarks"}

def test_byte_budget_keeps_landmarks_over_known_windows_on_a_busy_desktop() -> None:
    """Fresh-use pass 7: with Settings, Alienware Command Center, Realtek
    and VS Code open, ``windows.known`` grew and the 6 KB agent target
    dropped all 20 landmarks of the attached window while keeping the
    inventory the agent already had. Landmarks are the point of an attached
    brief; known windows go first."""
    payload = _payload(landmarks=20)
    for index in range(40):
        window = project_window(
            {"hwnd": str(1000 + index), "title": f"Some desktop application window number {index} with a long title"},
            platform="windows",
        )
        assert window is not None
        payload["windows"]["known"].append(window)

    brief = NavigationBriefHistory().issue(payload, NavigationBriefOptions())

    assert brief["budget"]["truncated"] is True
    assert len(brief["landmarks"]) >= 4
    omission = next(row for row in brief["limitations"] if row["code"] == "omitted_for_budget")
    omitted = {row["section"]: row["count"] for row in omission["sections"]}
    assert omitted.get("windows.known", 0) > 0



def test_byte_budget_refuses_when_mandatory_authority_cannot_fit() -> None:
    with pytest.raises(NavigationBriefError) as raised:
        _ = NavigationBriefHistory().issue(
            _payload(),
            NavigationBriefOptions(max_bytes=1),
        )

    assert raised.value.code == "context_budget_exceeded"
    assert raised.value.path == "request.navigation.max_bytes"


def test_private_paths_are_hashed_not_retained() -> None:
    raw = r"C:\Users\Ada\private\evidence.json - Notepad"
    projected = safe_label(raw)

    assert projected is not None
    assert "Ada" not in projected
    assert "private-path:" in projected

def test_blocker_summary_preserves_platform_evidence_quality() -> None:
    window = project_window(
        {
            "hwnd": "202",
            "title": "Confirm",
            "modal": True,
            "owner_hwnd": "201",
        },
        platform="windows",
    )
    assert window is not None
    native = blocker_projection(
        platform="windows",
        scope={"platform": "windows", "window_identity": "201"},
        scene_status="current",
        modal_windows=[window],
        dialogs=[],
        popups=[],
    )
    transient = blocker_projection(
        platform="wslg",
        scope={"platform": "wslg", "window_identity": "101"},
        scene_status="current",
        modal_windows=[],
        dialogs=[
            {
                "window_id": "102",
                "transient_for": "101",
                "title": "Confirm",
            }
        ],
        popups=[],
    )

    assert (native["classification"], native["evidence_quality"]) == (
        "blocking",
        "proved",
    )
    assert (transient["classification"], transient["evidence_quality"]) == (
        "inconclusive",
        "partial",
    )
    assert native["evidence"][0] == {
        "source": "native_window",
        "classification": "blocking",
        "freshness": "retained_current",
        "window_identity": "202",
        "owner_identity": "201",
        "revision": None,
    }


def test_inline_blocker_recovery_retains_choice_label() -> None:
    blocker = blocker_projection(
        platform="wslg",
        scope={"platform": "wslg", "window_identity": "101"},
        scene_status="current",
        modal_windows=[],
        dialogs=[
            {
                "source": "accessibility_confirmation_region",
                "node_id": "tree:confirmation",
                "title": "Discard result set confirmation",
                "buttons": [
                    {
                        "id": "tree:keep",
                        "label": "Keep result set",
                        "enabled": True,
                    }
                ],
            }
        ],
        popups=[],
    )

    assert blocker["recovery"] == [
        {
            "command": "act",
            "label": "Keep result set",
            "request": {
                "action": {
                    "type": "click",
                    "query": {
                        "name": "Keep result set",
                        "role": "button",
                        "within": "Discard result set confirmation",
                    },
                },
                "expect": {
                    "control_removed": "Discard result set confirmation",
                },
            },
            "postcondition": {
                "control_removed": "Discard result set confirmation",
            },
        }
    ]


def test_blocker_recovery_request_includes_removed_control_expectation() -> None:
    test_inline_blocker_recovery_retains_choice_label()


@pytest.mark.parametrize(
    ("role", "state"),
    [("EditControl", {}), ("text", {"editable": True})],
)
def test_nameless_native_editor_is_discoverable_without_becoming_the_tab(role, state) -> None:
    from src.scene import build_scene_graph, resolve_query

    scene = build_scene_graph(
        [
            {"name": "", "role": role, "states": list(state), "bbox": [0, 40, 500, 400]},
            {"name": "new 1", "role": "TabItemControl", "bbox": [0, 0, 100, 30]},
        ],
        [],
    )
    landmarks = project_scene_landmarks(scene)
    editor = next(row for row in landmarks if "enter_text" in row["capabilities"])
    tab = next(row for row in landmarks if row["group"] == "page")
    assert editor["label"] is None
    assert tab["label"] == "new 1"
    assert resolve_query(scene, {"role": editor["role"]})["node_id"] == editor["id"]
    assert resolve_query(scene, {"name": tab["label"]})["node_id"] == tab["id"]
    assert editor["id"] != tab["id"]
    assert scene["nodes"][editor["id"]]["role"] == role
    assert scene["nodes"][tab["id"]]["role"] == "TabItemControl"


def test_a_control_shown_nowhere_is_not_offered_as_a_place_to_type() -> None:
    """KCalc's display (Qt 6.10.2) holds two nameless edits, the first shown
    nowhere: enabled, focusable and read-only, with a 0x0 box. Listed first as
    an ``enter_text`` landmark, it is where two models typed and stopped; only
    the edit on screen is offered now."""
    from src.scene import build_scene_graph

    scene = build_scene_graph(
        [
            {"name": "", "role": "edit", "visible": False,
             "states": ["enabled", "focusable", "multi_line", "sensitive", "read_only"],
             "bbox": {"left": 0, "top": 0, "width": 0, "height": 0}},
            {"name": "", "role": "edit", "visible": True,
             "states": ["editable", "enabled", "focusable", "sensitive", "showing", "visible"],
             "bbox": [11, 39, 629, 59]},
        ],
        [],
    )
    entries = [row for row in project_scene_landmarks(scene) if "enter_text" in row["capabilities"]]
    shown = [node_id for node_id, node in scene["nodes"].items() if not node["state"].get("hidden")]
    assert [row["id"] for row in entries] == shown and len(shown) == 1


def test_native_pane_editor_advertises_text_without_relabeling_generic_panes() -> None:
    from types import SimpleNamespace
    from src.discover.win import _control_to_dict
    from src.scene import build_scene_graph, build_scene_targets, resolve_query

    def control(native_class: str, name: str, left: int) -> SimpleNamespace:
        return SimpleNamespace(
            AutomationId="", Name=name, ControlTypeName="PaneControl",
            ClassName=native_class, IsEnabled=True, IsOffscreen=False,
            BoundingRectangle=SimpleNamespace(left=left, top=40, right=left + 400, bottom=440),
        )

    scene = build_scene_graph(
        [
            _control_to_dict(control("Scintilla", "", 0), 1),
            _control_to_dict(control("Container", "", 500), 1),
            {"name": "new 1", "role": "TabItemControl", "bbox": [0, 0, 100, 30]},
        ], [],
    )
    targets = build_scene_targets(scene)
    landmarks = project_scene_landmarks(scene)
    editor = next(row for row in landmarks if "enter_text" in row["capabilities"])
    assert editor["label"] is None
    assert editor["role"] == "pane"
    target = targets[editor["id"]]
    assert resolve_query(scene, {"role": editor["role"], "below": "new 1"})["node_id"] == editor["id"]
    assert "enter_text" in target["capabilities"]
    assert not any(
        "enter_text" in row["capabilities"] and row["id"] != editor["id"]
        for row in targets.values()
    )
    assert not any(
        "enter_text" in row["capabilities"] and row["id"] != editor["id"]
        for row in landmarks
    )
    assert scene["nodes"][editor["id"]]["role"] == "pane"



def test_landmarks_and_transition_exclude_arbitrary_content() -> None:
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:workspace": {
                    "role": "window",
                    "name": "Workspace",
                },
                "tree:selection": {
                    "role": "list item",
                    "name": "Selected finding",
                    "state": {"selected": True},
                },
                "tree:path": {
                    "role": "button",
                    "name": r"Open C:\Users\Ada\private\evidence.json",
                    "actionable": True,
                },
                "tree:toggle": {
                    "role": "toggle button",
                    "name": "Feature toggle",
                    "actionable": True,
                },
                "tree:body": {
                    "role": "text",
                    "text": "arbitrary document body",
                },
            }
        }
    )
    transition = project_transition(
        [
            {
                "command": "type",
                "status": "ok",
                "outcome": "verified",
                "text": "secret typed body",
                "target": "tree:selection",
            },
            {
                "command": "hello",
                "status": "ok",
            },
        ],
        revision=9,
    )

    assert {row["group"] for row in landmarks} == {
        "workspace",
        "selection",
        "action",
    }
    assert "Feature toggle" in {
        row["label"] for row in landmarks if row["group"] == "action"
    }
    assert "Ada" not in canonical_json_bytes(landmarks).decode("utf-8")
    assert "arbitrary document body" not in canonical_json_bytes(
        landmarks
    ).decode("utf-8")
    assert transition == {
        "command": "type",
        "status": "ok",
        "outcome": "verified",
        "revision": 9,
        "target": "tree:selection",
    }


def test_enter_text_landmark_names_its_single_actionable_sibling_button() -> None:
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:form": {
                    "role": "panel",
                    "name": "Agent form",
                },
                "tree:input": {
                    "role": "edit",
                    "name": "Agent workspace input",
                    "parent_id": "tree:form",
                    "state": {"editable": True},
                },
                "tree:submit": {
                    "role": "button",
                    "name": "Run Agent input",
                    "actions": ["press"],
                    "parent_id": "tree:form",
                },
            }
        }
    )
    editor = next(row for row in landmarks if row["id"] == "tree:input")
    assert "enter_text" in editor["capabilities"]
    assert editor["submit"] == {"name": "Run Agent input", "role": "button"}


def test_enter_text_landmark_with_two_submit_candidates_omits_submit() -> None:
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:form": {
                    "role": "panel",
                    "name": "Agent form",
                },
                "tree:input": {
                    "role": "edit",
                    "name": "Agent workspace input",
                    "parent_id": "tree:form",
                    "state": {"editable": True},
                },
                "tree:submit": {
                    "role": "button",
                    "name": "Run Agent input",
                    "actions": ["press"],
                    "parent_id": "tree:form",
                },
                "tree:submit_alt": {
                    "role": "button",
                    "name": "Run Agent workflow",
                    "actions": ["press"],
                    "parent_id": "tree:form",
                },
            }
        }
    )
    editor = next(row for row in landmarks if row["id"] == "tree:input")
    assert "enter_text" in editor["capabilities"]
    assert "submit" not in editor

def test_enter_text_landmark_prefers_the_sibling_sharing_words_with_the_edit() -> None:
    """The live composer (fresh-use passes 5-6): two actionable buttons under
    the input's grid, ``Run Agent input`` and a ``Checks — …`` suggestion
    chip. Only one shares a word with the edit's name; that one submits."""
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:grid": {"role": "panel", "name": ""},
                "tree:input": {
                    "role": "edit",
                    "name": "Agent workspace input",
                    "parent_id": "tree:grid",
                    "state": {"editable": True},
                },
                "tree:chip": {
                    "role": "button",
                    "name": "Checks \u2014 run a focused security check",
                    "actions": ["press"],
                    "parent_id": "tree:grid",
                },
                "tree:submit": {
                    "role": "button",
                    "name": "Run Agent input",
                    "actions": ["press"],
                    "parent_id": "tree:grid",
                },
            }
        }
    )
    editor = next(row for row in landmarks if row["id"] == "tree:input")
    assert editor["submit"] == {"name": "Run Agent input", "role": "button"}

def test_enter_text_landmark_never_names_a_clear_button_as_submit() -> None:
    """Live: ``Search Agent messages`` sits beside ``Clear Agent message
    search``; sharing words does not make a clear button the submit."""
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:bar": {"role": "panel", "name": ""},
                "tree:search": {
                    "role": "edit",
                    "name": "Search Agent messages",
                    "parent_id": "tree:bar",
                    "state": {"editable": True},
                },
                "tree:clear": {
                    "role": "button",
                    "name": "Clear Agent message search",
                    "actions": ["press"],
                    "parent_id": "tree:bar",
                },
            }
        }
    )
    editor = next(row for row in landmarks if row["id"] == "tree:search")
    assert "submit" not in editor




def test_enter_text_landmark_without_actionable_button_omits_submit() -> None:
    landmarks = project_scene_landmarks(
        {
            "nodes": {
                "tree:form": {
                    "role": "panel",
                    "name": "Agent form",
                },
                "tree:input": {
                    "role": "edit",
                    "name": "Agent workspace input",
                    "parent_id": "tree:form",
                    "state": {"editable": True},
                },
                "tree:toggle": {
                    "role": "toggle button",
                    "name": "Run Agent input",
                    "actions": ["press"],
                    "parent_id": "tree:form",
                },
                "tree:hint": {
                    "role": "text",
                    "name": "Run Agent input",
                    "parent_id": "tree:form",
                },
            }
        }
    )
    editor = next(row for row in landmarks if row["id"] == "tree:input")
    assert "submit" not in editor


def test_runtime_source_and_window_projection_are_source_safe() -> None:
    source = project_runtime_source(
        {
            "tool_commit": "a" * 40,
            "tool_dirty": True,
            "pin_manifest_hash": "b" * 64,
            "display_server": "wayland",
            "module_sha256": {
                "src/sdk/navigation_brief.py": "c" * 64,
                "src/session.py": "d" * 64,
            },
            "app_root": "/home/Ada/private",
        },
        protocol=11,
    )
    hidden = project_window(
        {
            "window_id": "100",
            "title": "python",
            "override_redirect": True,
            "viewable": False,
        },
        platform="wslg",
    )

    assert source == {
        "protocol": 11,
        "installed": False,
        "verified": False,
        "package": None,
        "version": None,
        "manifest_sha256": None,
        "module_sha256": {},
        "source_commit": "a" * 40,
        "source_dirty": True,
        "pin_manifest_sha256": "b" * 64,
        "runtime_file_tree_sha256": hashlib.sha256(
            canonical_json_bytes(
                {
                    "src/sdk/navigation_brief.py": "c" * 64,
                    "src/session.py": "d" * 64,
                }
            )
        ).hexdigest(),
        "display_server": "wayland",
    }
    assert hidden is None
