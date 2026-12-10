"""Unit tests for scene graph query resolution with AutomationId prioritization."""

import pytest
from src.scene import resolve_query, _query_auto_rank, _query_rank


def _build_test_scene():
    return {
        "nodes": {
            "tree:btn1": {
                "id": "tree:btn1",
                "name": "Run Agent input",
                "role": "button",
                "automation_id": "RunAgentInputBtn",
                "actionable": True,
                "bbox": {"left": 10, "top": 10, "right": 100, "bottom": 40},
            },
            "tree:text1": {
                "id": "tree:text1",
                "name": "Run Agent input",
                "role": "text",
                "automation_id": "",
                "actionable": False,
                "bbox": {"left": 10, "top": 10, "right": 100, "bottom": 40},
            },
            "tree:grid1": {
                "id": "tree:grid1",
                "name": "Findings Data Table",
                "role": "data grid",
                "automation_id": "FindingsDataGrid",
                "actionable": True,
                "bbox": {"left": 0, "top": 100, "right": 800, "bottom": 600},
            },
            "tree:edit1": {
                "id": "tree:edit1",
                "name": "",
                "role": "edit",
                "automation_id": "AgentWorkspaceInput",
                "label_text": "Agent Workspace",
                "actionable": True,
                "bbox": {"left": 10, "top": 50, "right": 300, "bottom": 80},
            },
        }
    }


def test_resolve_query_by_explicit_automation_id():
    scene = _build_test_scene()
    res = resolve_query(scene, {"automation_id": "RunAgentInputBtn"})
    assert res["status"] == "resolved"
    assert res["node_id"] == "tree:btn1"


def test_resolve_query_by_squashed_automation_id():
    scene = _build_test_scene()
    res = resolve_query(scene, {"automation_id": "run-agent-input-btn"})
    assert res["status"] == "resolved"
    assert res["node_id"] == "tree:btn1"


def test_resolve_query_by_automation_id_and_role():
    scene = _build_test_scene()
    res = resolve_query(scene, {"automation_id": "FindingsDataGrid", "role": "data grid"})
    assert res["status"] == "resolved"
    assert res["node_id"] == "tree:grid1"


def test_resolve_query_by_name_matching_automation_id():
    scene = _build_test_scene()
    # Name matching automation_id directly
    res = resolve_query(scene, {"name": "AgentWorkspaceInput"})
    assert res["status"] == "resolved"
    assert res["node_id"] == "tree:edit1"


def test_query_auto_rank_scoring():
    node = {"automation_id": "VerifyRemediationBtn", "name": "Verify"}
    assert _query_auto_rank(node, "VerifyRemediationBtn") == 5
    assert _query_auto_rank(node, "verify-remediation-btn") == 4
    assert _query_auto_rank(node, "Verify") == 2
    assert _query_auto_rank(node, "Unrelated") == 0


def test_query_rank_automation_id_priority():
    node = {"automation_id": "RunAgentInputBtn", "name": "Different Label"}
    # Match on name gives rank 3 (direct visible label)
    assert _query_rank(node, "Different Label") == 3
    # Exact match on automation_id via name query gives rank 2
    assert _query_rank(node, "RunAgentInputBtn") == 2
    # Squashed match on automation_id via name query gives rank 1
    assert _query_rank(node, "run-agent-input-btn") == 1
