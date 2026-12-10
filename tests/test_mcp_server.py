"""Tests for the MCP stdio server wrapping the desktop session."""

from __future__ import annotations

import copy
import io
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

import pytest

import src.mcp_server as mcp_server
from src.mcp_agent_results import (
    _agent_failed_result,
    _finalize_agent_mutation_result,
    _project_agent_mutation_result,
    _project_agent_result,
)
from src.mcp_server import (
    INSTRUCTIONS,
    MCP_PROTOCOL_VERSION,
    SERVER_INFO,
    McpSessionServer,
    TOOL_DEFS,
    _MISSION_TOOL_DEFS,
    COMPOSITOR_TOOL_NAMES,
    _AGENT_COMPLETION_INSTRUCTION,
    _LATEST_STATE_GUIDANCE,
)
from src.mcp_surface import (
    AGENT_TOOL_NAMES,
    agent_tool_definitions,
    build_surface_manifest,
)
from src.sdk import DesktopClient
from src.session import DesktopSession

from .test_session import (  # noqa: F401
    ColdStartBackend,
    CollapsedRealizationBackend,
    FakeBackend,
    NavigationBackend,
    ScopedBackend,
    _session,
)


#: The agent surface's default instructions: the shared text without the
#: full-surface `latest_state` sentence, plus the agent completion rule.
_AGENT_DEFAULT_INSTRUCTIONS = (
    INSTRUCTIONS.replace(_LATEST_STATE_GUIDANCE, "", 1) + _AGENT_COMPLETION_INSTRUCTION
)


def _rpc(method: str, params=None, request_id: int = 1) -> str:
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return json.dumps(message)


def _serve(session, *messages: str, tool_surface: str = "full") -> list:
    """Feed raw JSON-RPC lines through the server; return parsed responses."""
    input_stream = io.StringIO("".join(message + "\n" for message in messages))
    output_stream = io.StringIO()
    McpSessionServer(session, tool_surface=tool_surface).serve(input_stream, output_stream)
    return [json.loads(line) for line in output_stream.getvalue().splitlines()]


def _call(name: str, arguments=None, request_id: int = 1) -> str:
    return _rpc(
        "tools/call",
        {"name": name, "arguments": arguments or {}},
        request_id=request_id,
    )


def _result_payload(response: dict) -> dict:
    block = next(block for block in response["result"]["content"] if block["type"] == "text")
    assert block["type"] == "text"
    return json.loads(block["text"])


def test_mcp_initialize_handshake(tmp_path):
    session = _session(tmp_path)
    (response,) = _serve(session, _rpc("initialize", {"clientInfo": {}}))

    assert response["id"] == 1
    result = response["result"]
    assert result["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert result["serverInfo"] == SERVER_INFO
    assert "tools" in result["capabilities"]




def test_mcp_tool_result_meta_carries_protocol(tmp_path):
    session = _session(tmp_path)
    (response,) = _serve(session, _call("status"))

    assert response["result"]["_meta"] == {"protocol": DesktopSession.PROTOCOL_VERSION}


def test_mcp_tools_list_covers_session_commands(tmp_path):
    session = _session(tmp_path)
    (response,) = _serve(session, _rpc("tools/list"))

    tools = response["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert names == {
        "observe",
        "act",
        "type",
        "fill_form",
        "perform",
        "find",
        "navigation_route",
        "launch",
        "close_launch",
        "applications",
        "activate",
        "close_activation",
        "attach",
        "windows",
        "status",
        "recall",
        "recover",
        "scroll_into_view",
        "wait_for",
        "wait_delta",
        "events",
        "watch_status",
        "brief",
        "goal",
        "close",
        "latest_state",
        "get_node",
        "by_role",
        "by_label",
        "children_of",
        "ancestor_path",
        "changed_since",
        "history",
    }

    for tool in tools:
        assert tool["description"]
        assert tool["inputSchema"]["type"] == "object"
    act = next(tool for tool in tools if tool["name"] == "act")
    assert set(act["inputSchema"]["required"]) == {"action", "mode"}
    observe = next(tool for tool in tools if tool["name"] == "observe")
    assert observe["inputSchema"]["properties"]["visuals"]["items"] == {"type": "string"}
    assert observe["inputSchema"]["properties"]["include_screenshot"]["type"] == "boolean"
    attach = next(tool for tool in tools if tool["name"] == "attach")
    assert "window_id" in attach["inputSchema"]["properties"]
    assert attach["inputSchema"]["properties"]["window_id"]["oneOf"] == [
        {"type": "string"},
        {"type": "integer"},
    ]
    assert attach["inputSchema"]["properties"]["active"]["type"] == "boolean"
    windows = next(tool for tool in tools if tool["name"] == "windows")
    assert windows["inputSchema"]["properties"]["desktop"]["type"] == "boolean"
    find = next(tool for tool in tools if tool["name"] == "find")
    assert find["inputSchema"]["oneOf"] == [
        {"required": ["query"]},
        {"required": ["handle"]},
    ]
    label_prop = find["inputSchema"]["properties"]["query"]["properties"]["label_text"]
    assert label_prop["type"] == "string"
    assert find["inputSchema"]["properties"]["query"]["properties"]["automation_id"]["type"] == "string"
    # A single-platform session serves no workspace scope, so its catalog
    # does not offer one (a federated catalog does).
    assert find["inputSchema"]["properties"]["scope"]["enum"] == [
        "current_window",
        "active_platform",
    ]
    realization = find["inputSchema"]["properties"]["realization"]
    assert realization["properties"]["mechanisms"]["items"]["enum"] == [
        "provider_native",
        "scroll",
        "navigation_safe_expand",
    ]
    assert realization["properties"]["max_view_transitions"]["maximum"] == 6
    assert find["inputSchema"]["properties"]["budget"]["properties"]["max_bytes"]["maximum"] == 32_768
    type_tool = next(tool for tool in tools if tool["name"] == "type")
    assert {"required": ["handle"]} in type_tool["inputSchema"]["oneOf"]
    scroll = next(tool for tool in tools if tool["name"] == "scroll_into_view")
    assert {"required": ["handle"]} in scroll["inputSchema"]["oneOf"]
    wait_for = next(tool for tool in tools if tool["name"] == "wait_for")
    wait_expect = wait_for["inputSchema"]["properties"]["expect"]["description"]
    assert "dialog_opened" in wait_expect
    assert "popup_opened" in wait_expect
    assert "popup_closed" in wait_expect
    assert "latest session action" in wait_for["description"]
    brief = next(tool for tool in tools if tool["name"] == "brief")
    navigation = brief["inputSchema"]["properties"]["navigation"]
    assert navigation["additionalProperties"] is False
    assert navigation["properties"]["max_bytes"]["maximum"] == 16_384
    assert navigation["properties"]["max_items"]["maximum"] == 64
    assert navigation["properties"]["max_fresh_probes"]["maximum"] == 4
    assert navigation["properties"]["deadline_ms"]["maximum"] == 2_000


def test_mcp_agent_surface_hides_low_level_and_diagnostic_tools(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(
        _rpc("initialize", {"clientInfo": {}}, request_id=1)
        + "\n"
        + _rpc("tools/list", request_id=2)
        + "\n"
        + _call("by_label", {"prefix": "Agent"}, request_id=3)
        + "\n"
    )
    output_stream = io.StringIO()
    McpSessionServer(
        session,
        tool_surface="agent",
        federated=True,
    ).serve(
        input_stream,
        output_stream,
    )
    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]

    assert responses[0]["result"]["_meta"]["vulcanstrace"]["toolSurface"] == ("agent")
    names = [tool["name"] for tool in responses[1]["result"]["tools"]]
    assert names == [name for name in AGENT_TOOL_NAMES if name in session.COMMANDS]
    assert "find" in names
    assert "by_label" not in names
    assert "feature_map" not in names
    tools = {tool["name"]: tool for tool in responses[1]["result"]["tools"]}
    assert tools["brief"]["inputSchema"]["required"] == ["navigation"]
    find_schema = tools["find"]["inputSchema"]
    assert find_schema["additionalProperties"] is False
    assert find_schema["properties"]["query"]["additionalProperties"] is False
    assert "oneOf" not in find_schema
    assert "oneOf" not in tools["type"]["inputSchema"]
    assert "oneOf" not in tools["scroll_into_view"]["inputSchema"]
    for bounded_tool in tools.values():
        verbosity = bounded_tool["inputSchema"].get("properties", {}).get("verbosity")
        if verbosity is not None:
            assert verbosity["enum"] == ["compact"]
            assert verbosity["default"] == "compact"
    action_schema = tools["act"]["inputSchema"]["properties"]["action"]
    observe_schema = tools["observe"]["inputSchema"]
    assert "include_screenshot" not in observe_schema["properties"]
    assert observe_schema["additionalProperties"] is False
    assert "include_screenshot" in tools["act"]["inputSchema"]["properties"]
    assert action_schema["required"] == ["type"]
    handle_schema = action_schema["properties"]["handle"]
    assert handle_schema["type"] == "string"
    assert handle_schema["pattern"] == r"^target:[0-9a-f]{32}:[1-9a-f][0-9a-f]{0,15}$"
    assert handle_schema.get("maxLength") == 56
    assert {
        key: value
        for key, value in action_schema["properties"]["coords"].items()
        if key != "description"
    } == {
        "type": "object",
        "properties": {
            "x": {"type": "integer"},
            "y": {"type": "integer"},
        },
        "required": ["x", "y"],
        "additionalProperties": False,
    }
    assert {
        key: value
        for key, value in action_schema["properties"]["repeat"].items()
        if key != "description"
    } == {"type": "integer", "minimum": 1, "maximum": 20}
    expect_schema = tools["act"]["inputSchema"]["properties"]["expect"]
    assert expect_schema["additionalProperties"] is False
    assert expect_schema["properties"]["focus"] == {"type": "string"}
    for field in ("control_added", "control_removed"):
        assert expect_schema["properties"][field] == {"type": ["string", "null"]}
    for field in ("window_opened", "window_closed", "dialog_opened", "text_added", "text_removed"):
        assert expect_schema["properties"][field]["type"] == [
            "string",
            "object",
            "null",
        ]
    assert expect_schema["properties"]["state"] == {"type": "object"}
    assert "visual_probe" not in action_schema["properties"]["type"]["enum"]
    assert "visual" not in action_schema["properties"]
    assert "acts" not in tools["brief"]["inputSchema"]["properties"]
    assert "status" not in names
    assert "watch_status" not in names
    assert "latest_state" not in names
    assert "applications" not in names
    assert "mission_validate" not in names
    assert "Use find for one target" in tools["navigation_route"]["description"]
    assert responses[2]["error"]["message"] == "unknown tool 'by_label'"




def test_surface_builder_has_one_module_owner() -> None:
    assert build_surface_manifest.__module__ == "src.mcp_surface"
    assert agent_tool_definitions.__module__ == "src.mcp_surface"
    assert not hasattr(mcp_server, "AGENT_TOOL_NAMES")
    assert not hasattr(mcp_server, "agent_tool_definitions")


def test_surface_builder_admits_optional_groups_atomically() -> None:
    base = [{"name": "base", "inputSchema": {"type": "object"}}]
    mission = [
        {"name": "mission_one", "inputSchema": {"type": "object"}},
        {"name": "mission_two", "inputSchema": {"type": "object"}},
    ]

    partial = build_surface_manifest(
        base,
        optional_tool_groups={"mission": mission},
        negotiated_commands=("mission_one",),
        tool_surface="full",
        federated=False,
        instructions="test instructions",
        server_info={"name": "test"},
    )
    complete = build_surface_manifest(
        base,
        optional_tool_groups={"mission": mission},
        negotiated_commands=("mission_two", "mission_one"),
        tool_surface="full",
        federated=False,
        instructions="test instructions",
        server_info={"name": "test"},
    )

    assert partial["tool_names"] == ["base"]
    assert partial["negotiated_commands"] == ["mission_one"]
    assert partial["optional_tool_groups"]["mission"] == {
        "tool_names": ["mission_one", "mission_two"],
        "included": False,
    }
    assert complete["tool_names"] == [
        "base",
        "mission_one",
        "mission_two",
    ]
    assert complete["optional_tool_groups"]["mission"]["included"] is True
    assert complete["tools"][0] is base[0]
    assert base == [{"name": "base", "inputSchema": {"type": "object"}}]


def test_surface_builder_projects_after_effective_membership() -> None:
    mission_names = tuple(str(tool["name"]) for tool in _MISSION_TOOL_DEFS)

    absent = build_surface_manifest(
        TOOL_DEFS,
        optional_tool_groups={"mission": _MISSION_TOOL_DEFS},
        negotiated_commands=(),
        tool_surface="agent",
        federated=True,
        instructions=INSTRUCTIONS,
        server_info=SERVER_INFO,
    )
    present = build_surface_manifest(
        TOOL_DEFS,
        optional_tool_groups={"mission": _MISSION_TOOL_DEFS},
        negotiated_commands=mission_names,
        tool_surface="agent",
        federated=True,
        instructions=INSTRUCTIONS,
        server_info=SERVER_INFO,
    )

    assert absent["tool_names"] == [name for name in AGENT_TOOL_NAMES if name not in mission_names]
    assert present["tool_names"] == list(AGENT_TOOL_NAMES)
    assert absent["optional_tool_groups"]["mission"]["included"] is False
    assert present["optional_tool_groups"]["mission"]["included"] is True


def test_agent_result_projection_has_one_module_owner() -> None:
    assert _project_agent_result.__module__ == "src.mcp_agent_results"
    assert _agent_failed_result.__module__ == "src.mcp_agent_results"
    assert not hasattr(mcp_server, "_project_agent_result")
    assert not hasattr(mcp_server, "_agent_failed_result")


def test_agent_failed_result_contract_boundaries() -> None:
    failed_checks = {
        "postcondition": {
            "verified": False,
            "checks": [{"expectation": "text_added: 1", "met": False}],
        }
    }
    blocked_mission = {
        "postcondition": {
            "claim_success_allowed": False,
        }
    }

    for name in ("act", "type", "fill_form", "perform", "recover"):
        assert _agent_failed_result(name, failed_checks) is True
    assert _agent_failed_result("act", {"postcondition": {"verified": False, "checks": []}}) is False
    assert _agent_failed_result("act", {"postcondition": {"verified": True, "checks": [{}]}}) is False
    assert _agent_failed_result("mission_run", blocked_mission) is True
    assert _agent_failed_result("mission_resume", blocked_mission) is True
    assert _agent_failed_result("mission_status", blocked_mission) is False
    assert _agent_failed_result("status", {}) is False


def test_agent_act_projection_marks_returned_state_fresh_without_expectation() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "observation": {
            "status": "ok",
            "revision": 12,
            "dialogs": [],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["postcondition"] == {
        "verified": False,
        "requires_additional_observation": False,
        "fresh_post_action_state_returned": True,
        "claim_blocker": "no_named_expectation",
        "checks": [],
        "mutation_outcome": "applied",
        "retry_allowed": False,
        "terminal": False,
    }


def test_agent_applied_act_with_failed_observation_forbids_replay() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "observation": {
            "status": "timeout",
            "error": "provider read timed out",
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["status"] == "error"
    assert projected["runner_status"] == "ok"
    assert projected["next"]["command"] == "observe"
    postcondition = projected["postcondition"]
    assert postcondition["verified"] is False
    assert postcondition["requires_additional_observation"] is True
    assert postcondition["mutation_outcome"] == "applied"
    assert postcondition["retry_allowed"] is False
    assert postcondition["claim_blocker"] == "post_action_observation_failed"
    assert postcondition["terminal"] is False


def test_agent_route_refusal_stays_refused_when_an_expectation_is_named() -> None:
    """The same native-Wayland double_click
    read `refused` without `expect` and `error` with it. Nothing was
    dispatched, so the unmet expectation must not outrank the refusal."""
    raw = {
        "status": "refused",
        "outcome": "not_applied",
        "retry_allowed": False,
        "error": "route_unavailable",
        "refusal": {"code": "route_unavailable", "path": "request.action.type",
                    "message": "pointer route", "route": 'act with {"type": "click"}'},
        "expectations": {"expectations_met": False,
                         "results": [{"expectation": "text_removed: x", "met": False}]},
    }

    projected = _project_agent_result("act", raw)

    assert projected["status"] == "refused"
    assert projected["refusal"]["code"] == "route_unavailable"
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["postcondition"]["checks"] == [{"expectation": "text_removed: x", "met": False}]


def test_agent_applied_act_with_unknown_expectation_vocabulary_stays_ok() -> None:
    """An applied click carrying
    `state: {chooser_view: ...}` read `error` with an unmet check. Vocabulary
    the tool cannot evaluate is neither met nor unmet: the mutation stays
    `ok`, unverified, and the check row says what the supported form is."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "revision": 12,
        "dialogs": [],
        "expectations": {"expectations_met": None,
                         "results": [{"expectation": "state: chooser_view -> listing", "met": None,
                                      "unsupported": True, "reason": "state keys are `node_id.flag`"}],
                         "note": "expectation vocabulary the tool cannot evaluate"},
    }

    projected = _project_agent_result("act", raw)

    assert projected["status"] == "ok"
    assert projected["postcondition"]["verified"] is False
    (check,) = projected["postcondition"]["checks"]
    assert check["met"] is None
    assert check["unsupported"] is True
    assert "node_id.flag" in check["reason"]



def test_agent_type_projection_verifies_readback_and_forbids_replay() -> None:
    projected = _project_agent_result(
        "type",
        {
            "status": "ok",
            "enter": {
                "status": "ok",
                "outcome": "applied",
                "verified": True,
            },
            "submit": None,
            "expectations": None,
        },
    )

    assert projected["postcondition"] == {
        "verified": True,
        "requires_additional_observation": False,
        "checks": [],
        "mutation_outcome": "applied",
        "retry_allowed": False,
        "terminal": False,
    }


def test_agent_unknown_type_projection_is_terminal_and_failed() -> None:
    projected = _project_agent_result(
        "type",
        {
            "status": "unknown",
            "enter": {
                "status": "unknown",
                "outcome": "unknown",
                "verified": False,
            },
            "submit": None,
            "expectations": None,
        },
    )

    assert projected["postcondition"] == {
        "verified": False,
        "requires_additional_observation": True,
        "checks": [],
        "mutation_outcome": "unknown",
        "retry_allowed": False,
        "terminal": True,
        "claim_blocker": "mutation_outcome_unknown",
    }
    assert _agent_failed_result("type", projected) is True


def test_agent_type_rejects_string_index_without_input_or_terminal_stop(reference_server):
    backend = FakeBackend()
    backend.with_input = True
    backend.text_value = "existing text"
    server, _ = reference_server(backend, surface="agent")

    response = _reference_rpc(server, "type", {
        "mode": "best_effort",
        "query": {"role": "textbox", "index": "0"},
        "text": "replacement",
        "submit": {"key": "Return"},
    })
    result = _result_payload(response)

    assert backend.text_value == "existing text"
    assert backend.focus_calls == []
    assert backend.scroll_calls == []
    assert backend.key_calls == []
    assert result["postcondition"]["mutation_outcome"] == "not_applied"
    assert result["postcondition"]["terminal"] is False

    corrected = _reference_rpc(server, "type", {
        "mode": "best_effort",
        "query": {"role": "textbox", "index": 0},
        "text": "replacement",
    })
    assert _result_payload(corrected)["status"] == "ok"
    assert backend.text_value == "replacement"


def test_agent_type_ambiguous_query_refuses_before_any_input(
    reference_server, monkeypatch,
):
    backend = FakeBackend()
    backend.with_input = True
    backend.text_value = "existing text"
    snapshot_tree = backend.snapshot_tree

    def duplicate_inputs():
        tree = snapshot_tree()
        tree["controls"].append({
            **tree["controls"][-1],
            "automation_id": "OtherInput",
            "bbox": {"left": 10, "top": 80, "width": 200, "height": 24},
        })
        return tree

    monkeypatch.setattr(backend, "snapshot_tree", duplicate_inputs)
    server, _ = reference_server(backend, surface="agent")
    input_attempts = []

    def forbidden_input(*args, **kwargs):
        input_attempts.append((args, kwargs))
        raise AssertionError("unresolved query dispatched input")

    for name in (
        "enter_text", "set_text", "type_text", "press_key",
        "focus", "click", "click_at", "scroll",
    ):
        monkeypatch.setattr(backend, name, forbidden_input, raising=False)

    response = _reference_rpc(server, "type", {
        "mode": "best_effort",
        "query": {"name": "Ask the Security Agent", "role": "textbox"},
        "text": "replacement",
        "submit": {"key": "Return"},
        "verbosity": "compact",
    })
    result = _result_payload(response)

    assert input_attempts == []
    assert backend.text_value == "existing text"
    assert response["result"]["isError"] is True
    assert result["resolution"]["status"] == "ambiguous"
    assert result["resolution"]["matches_total"] == 2
    assert all(match["suggested_query"] for match in result["resolution"]["matches"])
    assert result["outcome"] == "not_applied"
    assert result["postcondition"]["mutation_outcome"] == "not_applied"
    assert result["postcondition"]["verified"] is False
    assert result["postcondition"]["retry_allowed"] is True
    assert result["postcondition"]["terminal"] is False


@pytest.mark.parametrize("lost_scroll_ack", [False, True])
def test_agent_type_resolution_failure_after_scroll_remains_unknown(
    reference_server, monkeypatch, lost_scroll_ack,
):
    backend = FakeBackend()
    backend.scroll_mode = True
    snapshot_tree = backend.snapshot_tree
    scroll = backend.scroll

    def ambiguous_after_scroll():
        tree = snapshot_tree()
        if backend.scrolled:
            children = tree["controls"][0]["children"]
            children.append({
                **children[0],
                "automation_id": "OtherRow",
                "bbox": {"left": 10, "top": 60, "width": 100, "height": 20},
            })
        return tree

    def scroll_with_lost_ack(**kwargs):
        scroll(**kwargs)
        raise RuntimeError("scroll acknowledgement lost")

    monkeypatch.setattr(backend, "snapshot_tree", ambiguous_after_scroll)
    if lost_scroll_ack:
        monkeypatch.setattr(backend, "scroll", scroll_with_lost_ack)
    server, _ = reference_server(backend, surface="agent")
    response = _reference_rpc(server, "type", {
        "mode": "best_effort",
        "query": {"name": "Deep Row"},
        "text": "must not be entered",
        "submit": {"key": "Return"},
        "verbosity": "compact",
    })
    result = _result_payload(response)

    assert len(backend.scroll_calls) == 1
    assert backend.scrolled is True
    assert backend.text_value == ""
    assert backend.click_at_calls == []
    assert backend.key_calls == []
    assert result["resolution"]["status"] == (
        "error" if lost_scroll_ack else "ambiguous"
    )
    assert response["result"]["isError"] is True
    assert result["postcondition"]["mutation_outcome"] == "unknown"
    assert result["postcondition"]["retry_allowed"] is False
    assert result["postcondition"]["terminal"] is True


@pytest.mark.parametrize("classified", [True, False])
def test_agent_type_lost_text_ack_does_not_replay_or_submit(
    reference_server, monkeypatch, classified,
):
    from src.platform.contracts import InputError

    backend = FakeBackend()
    backend.with_input = True
    entries = []

    def enter_without_ack(text="", **kwargs):
        entries.append(text)
        backend.text_value = text
        if classified:
            raise InputError("text acknowledgement lost", outcome="unknown")
        raise RuntimeError("text acknowledgement lost")

    monkeypatch.setattr(backend, "enter_text", enter_without_ack, raising=False)
    server, _ = reference_server(backend, surface="agent")
    response = _reference_rpc(server, "type", {
        "mode": "best_effort",
        "query": {"name": "Ask the Security Agent"},
        "text": "entered once",
        "submit": {"key": "Return"},
        "verbosity": "compact",
    })
    result = _result_payload(response)

    assert entries == ["entered once"]
    assert backend.text_value == "entered once"
    assert backend.key_calls == []
    assert response["result"]["isError"] is True
    assert result["enter"]["outcome"] == "unknown"
    assert result["postcondition"]["mutation_outcome"] == "unknown"
    assert result["postcondition"]["retry_allowed"] is False
    assert result["postcondition"]["terminal"] is True


def test_agent_partial_perform_forbids_whole_plan_replay() -> None:
    projected = _project_agent_result(
        "perform",
        {
            "status": "failed",
            "completed_steps": ["opened"],
            "steps": [
                {
                    "step_id": "opened",
                    "status": "applied",
                    "outcome": "applied",
                },
                {
                    "step_id": "submit",
                    "status": "failed",
                    "outcome": "not_applied",
                },
            ],
            "expectations": None,
        },
    )

    assert projected["postcondition"] == {
        "verified": False,
        "requires_additional_observation": False,
        "checks": [],
        "mutation_outcome": "applied",
        "retry_allowed": False,
        "terminal": False,
        "claim_blocker": "mutation_not_verified",
    }
    assert _agent_failed_result("perform", projected) is True


def test_agent_refused_mutation_is_explicitly_retryable_not_applied() -> None:
    projected = _project_agent_result(
        "act",
        {
            "status": "risk_policy_blocked",
            "error": "approval_required",
        },
    )

    assert projected["postcondition"] == {
        "verified": False,
        "requires_additional_observation": False,
        "checks": [],
        "mutation_outcome": "not_applied",
        "retry_allowed": True,
        "terminal": False,
    }
    assert _agent_failed_result("act", projected) is True


def test_agent_stale_handle_refusal_projection_forbids_retry_and_offers_fresh_find() -> None:
    raw = {
        "status": "refused",
        "outcome": "not_applied",
        "error": "scene_revision_drift",
        "refusal": {
            "code": "scene_revision_drift",
            "path": "handle.authority.scene_revision",
            "expected": 8589934592,
            "actual": 12884901888,
            "query": {"name": "OPERATIONS NOTE", "role": "edit"},
        },
        "next": {
            "command": "find",
            "arguments": {
                "query": {"name": "OPERATIONS NOTE", "role": "edit"},
                "scope": "current_window",
                "fresh": True,
                "return_handle": True,
            },
            "reason": "relocate after not_applied authority refusal",
        },
        "postcondition": {
            "verified": False,
            "requires_additional_observation": False,
            "checks": [],
            "mutation_outcome": "not_applied",
            "retry_allowed": True,  # Unpatched default builder set this to True
            "terminal": False,
        },
    }

    projected = _finalize_agent_mutation_result("type", raw)

    assert projected["status"] == "refused"
    assert projected["outcome"] == "not_applied"
    assert projected["postcondition"]["mutation_outcome"] == "not_applied"
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["postcondition"]["requires_fresh_target"] is True
    assert projected["postcondition"]["continuation_available"] is True
    assert projected["postcondition"]["requires_exact_next_replay"] is True
    assert projected["postcondition"]["terminal"] is False
    assert projected["next"]["command"] == "find"


@pytest.mark.parametrize("outcome", ["applied", "unknown", "reconciled_applied", "ambiguous"])
def test_agent_mutation_projection_guards_no_replay_outcomes_against_metadata_leak(outcome: str) -> None:
    raw = {
        "status": "ok" if outcome in {"applied", "reconciled_applied"} else "failed",
        "outcome": outcome,
        "postcondition": {
            "verified": False,
            "retry_allowed": True,  # errant or adversarial upstream metadata
        },
    }

    projected = _finalize_agent_mutation_result("type", raw)

    assert projected["postcondition"]["mutation_outcome"] == outcome
    assert projected["postcondition"]["retry_allowed"] is False


def test_single_use_refusal_cannot_become_retryable_in_projection() -> None:
    projected = _project_agent_result("act", {
        "status": "error",
        "outcome": "not_applied",
        "error": "popup lifetime changed",
        "retry_allowed": False,
        "postcondition": {"retry_allowed": True},
    })
    assert projected["postcondition"]["mutation_outcome"] == "not_applied"
    assert projected["postcondition"]["retry_allowed"] is False

def test_agent_unclassified_mutation_failure_is_terminal_unknown() -> None:
    projected = _project_agent_result(
        "fill_form",
        {
            "status": "failed",
            "error": "transport ended before an outcome receipt",
        },
    )

    assert projected["postcondition"] == {
        "verified": False,
        "requires_additional_observation": True,
        "checks": [],
        "mutation_outcome": "unknown",
        "retry_allowed": False,
        "terminal": True,
        "claim_blocker": "mutation_outcome_unknown",
    }
    assert _agent_failed_result("fill_form", projected) is True


def test_agent_mutation_projection_bounds_diagnostics_and_preserves_authority() -> None:
    targets = {
        f"tree:target:{index}": {
            "id": f"tree:target:{index}",
            "label": f"Target {index}",
            "role": "button",
            "path": ["app", "panel", f"Target {index}"],
            "bbox": {
                "left": index,
                "top": index,
                "width": 100,
                "height": 20,
            },
            "state": {
                "enabled": True,
                "focused": index == 0,
                "visible": True,
                "busy": False,
                "sensitive": True,
            },
            "suggested_action": {
                "type": "click",
                "name": f"Target {index}",
                "role": "button",
                "bbox": {"left": index, "top": index},
            },
        }
        for index in range(20)
    }
    events = [
        {
            "revision": index + 1,
            "timestamp": f"2026-09-04T00:00:{index:02d}Z",
            "type": "object:property-change:accessible-name",
            "source": "atspi",
            "action_id": "action:bounded",
            "structural": False,
            "target": {"name": f"Target {index}", "role": "button"},
        }
        for index in range(20)
    ]
    checks = [
        {
            "expectation": f"text_added: Result {index}",
            "met": index >= 10,
            "actual": [f"irrelevant-{item}" for item in range(20)],
        }
        for index in range(20)
    ]
    input_receipt = {
        "driver": "pyautogui",
        "outcome": "applied",
        "delivery_confirmed": True,
        "coordinate_receipt": {
            "topology_generation": 7,
            "window_generation": 4,
        },
    }
    raw = {
        "action": {"type": "click", "name": "Target 0", "role": "button"},
        "status": "ok",
        "outcome": "applied",
        "trace_entry": {
            "status": "ok",
            "outcome": "applied",
            "elapsed_ms": 25.0,
            "detail": {
                "method": "pyautogui",
                "input": input_receipt,
            },
        },
        "trace": "/tmp/session.jsonl",
        "action_id": "action:bounded",
        "revision_before": 0,
        "revision_after": 20,
        "input": input_receipt,
        "observation": {
            "status": "ok",
            "timestamp": "2026-09-04T00:00:20Z",
            "revision": 20,
            "output": "/tmp/observation",
            "screenshot": "/tmp/observation/screenshot.png",
            "scene": "/tmp/observation/scene.json",
            "state_delta_file": "/tmp/observation/state_delta.json",
            "changed_targets": targets,
            "changed_target_count": 20,
            "incremental": {"events": events},
            "input_state": {"clipboard": {"length": 100_000}},
            "splice": {"spans": list(range(20))},
        },
        "causal_events": events,
        "causal_event_count": 20,
        "expectations": {
            "expectations_met": False,
            "results": checks,
        },
    }
    original = json.dumps(raw, ensure_ascii=False, sort_keys=True)

    projected = _project_agent_result("act", raw)

    assert json.dumps(raw, ensure_ascii=False, sort_keys=True) == original
    assert len(json.dumps(projected, ensure_ascii=False).encode("utf-8")) < 8_192
    assert next(iter(projected)) == "postcondition"
    assert projected["postcondition"]["mutation_outcome"] == "applied"
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["postcondition"]["check_count"] == 20
    assert projected["postcondition"]["checks_truncated"] is True
    assert all(
        check["met"] is False
        for check in projected["postcondition"]["checks"][:10]
    )
    assert projected["input"]["coordinate_receipt"] == {
        "topology_generation": 7,
        "window_generation": 4,
    }
    # The trace entry restated the input receipt verbatim; the request echo
    # and the causal event stream are diagnostics the journal keeps.
    assert "trace_entry" not in projected
    assert "trace" not in projected
    assert "causal_events" not in projected
    assert projected["causal_event_count"] == 20
    assert "incremental" not in projected["observation"]
    assert "input_state" not in projected["observation"]
    assert "output" not in projected["observation"]
    assert "scene" not in projected["observation"]
    assert "/tmp/observation" not in json.dumps(projected)
    assert len(projected["observation"]["changed_targets"]) == 8
    assert projected["observation"]["changed_targets_truncated"] is True
    assert all(
        "actual" not in check
        for check in projected["expectations"]["results"]
    )
    # No effects block in this reply, so the actuals live in the session trace.
    assert projected["expectations"]["actuals_in"] == "session trace"
    assert projected["expectations"]["results_truncated"] is True
    assert "result_projection" not in projected


def test_unmet_dialog_opened_names_the_dialog_that_did_open() -> None:
    """A model expected "Save As"; the portal opened "Save a File", which
    belongs to another process, so `effects` - where the reply sent it -
    listed nothing. It took the dialog for absent and spent a windows call
    and seven finds. The verdict stays unmet; the row says what opened."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "effects": {"counts": {"windows_opened": 0}, "windows_opened": []},
        "expectations": {
            "expectations_met": False,
            "results": [
                {"expectation": "dialog_opened: Save As", "met": False,
                 "actual": [{"title": "Save a File", "source": "external"}]},
                {"expectation": "dialog_opened: Replace", "met": False, "actual": []},
                {"expectation": "dialog_opened: Save", "met": True,
                 "actual": [{"title": "Save a File", "source": "external"}]},
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["expectations"]["results"] == [
        {"expectation": "dialog_opened: Save As", "met": False, "opened": ["Save a File"]},
        {"expectation": "dialog_opened: Replace", "met": False, "opened": []},
        {"expectation": "dialog_opened: Save", "met": True},
    ]
    assert projected["postcondition"]["checks"][0]["opened"] == ["Save a File"]


def test_unmet_window_checks_say_what_happened_and_how_to_check_it() -> None:
    """Two Mousepad calls answered error over what they had done: Ctrl+W
    with `window_closed: null`, meant as "a window closes", got a bare
    `met: false`, and Ctrl+Shift+S with `window_opened: "Save"` named only
    the chooser, though the Save dialog had opened as a window of its own.
    A null row names what closed and that {} expects one; a window_opened
    row names the dialog and the clause that reads it."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "effects": {"counts": {"windows_closed": 1}, "windows_closed": []},
        "expectations": {
            "expectations_met": False,
            "results": [
                {"expectation": "window_closed: null", "met": False,
                 "actual": [{"id": "tree:revised", "title": "revised-note.txt - Mousepad"}]},
                {"expectation": "window_opened: Save", "met": False,
                 "actual": [{"id": "tree:file-chooser-widget", "title": "File Chooser Widget"}],
                 "dialogs_opened": ["Save As"]},
                {"expectation": "popup_closed: menu", "met": False, "actual": []},
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["expectations"]["results"] == [
        {"expectation": "window_closed: null", "met": False, "closed": ["revised-note.txt - Mousepad"],
         "note": "null expects none of this kind; {} expects one"},
        {"expectation": "window_opened: Save", "met": False, "opened": ["File Chooser Widget"],
         "dialogs_opened": ["Save As"],
         "note": 'dialog_opened reads the dialogs other windows opened: dialog_opened: "Save As"'},
        {"expectation": "popup_closed: menu", "met": False, "closed": []},
    ]


def test_an_unmet_opening_check_names_the_text_check_when_text_appeared() -> None:
    """Work-order runs clicked Open with `window_opened: {}`; the detail
    replaced the queue inside the window and the reply said only that
    nothing opened. The row names the check that reads what happened; the
    marker it is told by stays out of the reply."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "effects": {"counts": {"text_added": 4}, "windows_opened": []},
        "expectations": {
            "expectations_met": False,
            "results": [
                {"expectation": "window_opened: {}", "met": False, "actual": [], "window_text_added": True},
                {"expectation": "dialog_opened: Details", "met": False, "actual": []},
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["status"] == "error"
    assert projected["expectations"]["results"] == [
        {"expectation": "window_opened: {}", "met": False, "opened": [],
         "note": "none opened; text appeared in the window, which text_added: {} reads"},
        {"expectation": "dialog_opened: Details", "met": False, "opened": []},
    ]


def test_an_unmet_text_check_names_the_text_that_changed() -> None:
    """Five work-order approvals expected `text_added: "approved"` while the
    status went from review to processing, and each reply said only
    `met: false`. An unmet text row names the changes of a control's own
    text and the text of the controls of its kind that appeared or
    vanished; a row with nothing to name stays bare."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "effects": {"counts": {"text_changed": 1, "controls_removed": 1}},
        "expectations": {
            "expectations_met": False,
            "results": [
                {"expectation": "text_added: approved", "met": False, "actual": [],
                 "changed": [{"id": "tree:status-review", "from": "status: review",
                              "to": "status: processing"}]},
                {"expectation": "text_removed: Draft", "met": False,
                 "actual": [{"id": "tree:saved", "text": "Saved", "role": "label"}]},
                {"expectation": "text_added: never", "met": False, "actual": []},
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["expectations"]["results"] == [
        {"expectation": "text_added: approved", "met": False,
         "changed": [{"id": "tree:status-review", "from": "status: review", "to": "status: processing"}]},
        {"expectation": "text_removed: Draft", "met": False, "removed": ["Saved"]},
        {"expectation": "text_added: never", "met": False},
    ]


def test_an_unmet_null_text_check_says_that_braces_expect_some() -> None:
    """A KCalc run pressed 1 with `text_added: null`, meaning "the digit
    shows", and met an error over the 1 that had appeared. An unmet null
    text row names what changed and that {} expects some text; an unmet
    {} row names nothing more."""
    raw = {
        "status": "ok",
        "outcome": "applied",
        "effects": {"counts": {"text_changed": 1}},
        "expectations": {
            "expectations_met": False,
            "results": [
                {"expectation": "text_added: null", "met": False, "actual": [],
                 "changed": [{"id": "tree:edit:3", "from": "", "to": "1"}]},
                {"expectation": "text_removed: {}", "met": False, "actual": []},
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["expectations"]["results"] == [
        {"expectation": "text_added: null", "met": False,
         "changed": [{"id": "tree:edit:3", "from": "", "to": "1"}],
         "note": "null expects none of this kind; {} expects some, or name the text"},
        {"expectation": "text_removed: {}", "met": False},
    ]


_EDITOR_ROW = {
    "id": "tree:source-note-txt",
    "label": "source-note.txt - Text Editor",
    "role": "window",
    "bbox": {"left": 0, "top": 0, "width": 700, "height": 520, "right": 700, "bottom": 520},
    "suggested_action": {"type": "click", "name": "source-note.txt - Text Editor",
                         "role": "window", "atspi_root_index": 0, "atspi_index_path": [0]},
    "state": {"enabled": True, "focused": False, "selected": False,
              "checked": False, "expanded": True, "offscreen": False},
}
_DISABLED_ROW = {"id": "tree:save", "label": "Save", "role": "button",
                 "state": {"enabled": False, "focused": False}}


def _attach_with_rows(verbosity: str = "compact") -> dict:
    return {
        "status": "ok", "attached": True, "window": {"window_id": 7, "title": "doc"},
        "observation": {"status": "ok", "verbosity": verbosity, "changed_targets": {
            "tree:source-note-txt": copy.deepcopy(_EDITOR_ROW),
            "tree:save": copy.deepcopy(_DISABLED_ROW),
        }},
    }


def test_changed_target_rows_drop_only_what_they_already_say() -> None:
    """The id repeats the key, right/bottom are sums, the action's name and
    role repeat the row's, and default flags say nothing. What is not
    derivable - the address, a disabled control, an expanded one - stays."""
    rows = _project_agent_result("attach", _attach_with_rows())["observation"]["changed_targets"]

    assert rows["tree:source-note-txt"] == {
        "label": "source-note.txt - Text Editor",
        "role": "window",
        "bbox": {"left": 0, "top": 0, "width": 700, "height": 520},
        "suggested_action": {"type": "click", "atspi_root_index": 0, "atspi_index_path": [0]},
        "state": {"expanded": True},
    }
    assert rows["tree:save"]["state"] == {"enabled": False}


def test_a_changed_target_shown_nowhere_says_it_is_hidden() -> None:
    """KCalc's history edit (Qt 6.10.2) changes with every result but is shown
    nowhere: its row says ``hidden``, as ``find`` does, not only ``offscreen``,
    which a scroll could cure."""
    payload = _attach_with_rows()
    payload["observation"]["changed_targets"]["tree:1234-5678"] = {
        "id": "tree:1234-5678", "label": "1234*5678=7006652", "role": "edit",
        "state": {"enabled": True, "focused": False, "offscreen": True, "hidden": True},
    }
    rows = _project_agent_result("attach", payload)["observation"]["changed_targets"]
    assert rows["tree:1234-5678"]["state"] == {"offscreen": True, "hidden": True}
    assert "hidden" not in rows["tree:source-note-txt"]["state"]


def test_a_full_verbosity_attach_keeps_its_target_rows_whole() -> None:
    rows = _project_agent_result("attach", _attach_with_rows("full"))["observation"]["changed_targets"]
    row = rows["tree:source-note-txt"]
    assert row["id"] == "tree:source-note-txt" and row["bbox"]["right"] == 700
    assert row["state"] == _EDITOR_ROW["state"]
    assert row["suggested_action"]["name"] == _EDITOR_ROW["label"]


def test_effect_counts_carry_only_what_changed() -> None:
    raw = {"status": "ok", "outcome": "applied", "effects": {"counts": {
        "windows_opened": 0, "popups_opened": 1, "controls_added": 3, "text_changed": 0,
    }}}
    assert _project_agent_result("act", raw)["effects"]["counts"] == {"popups_opened": 1, "controls_added": 3}


def test_an_alternating_standing_error_is_sent_once_per_session() -> None:
    """The OCR note (editor bound) and the capture refusal (dialog bound)
    alternated, and a last-value cache resent each at every switch."""
    repeats: dict = {}
    ocr = {"ocr": "RapidOCR is required"}
    shot = {"screenshot": "No capture provider binds pixels to this window"}

    def errors_after(errors):
        reply = _project_agent_result("observe", {"status": "ok", "errors": dict(errors)}, repeats=repeats)
        return reply.get("errors")

    assert errors_after(ocr) == ocr
    assert errors_after(shot) == shot
    assert errors_after(ocr) is None
    assert errors_after({**ocr, "vision": "new"}) == {"vision": "new"}


def test_compact_dialog_entries_drop_nulls_and_send_the_how_hint_once() -> None:
    repeats: dict = {}
    chooser = {"title": "Pick Files", "purpose": "file_chooser", "window_id": None,
               "owner": None, "present": True, "modal": False,
               "how": "Pick a file or folder by its row", "attach": {"title": "Pick Files"}}

    def dialogs_after():
        reply = _project_agent_result(
            "observe", {"status": "ok", "verbosity": "compact", "dialogs": [dict(chooser)]},
            repeats=repeats)
        return reply["dialogs"]

    (first,) = dialogs_after()
    assert first == {"title": "Pick Files", "purpose": "file_chooser", "modal": False,
                     "how": "Pick a file or folder by its row", "attach": {"title": "Pick Files"}}
    (second,) = dialogs_after()
    assert "how" not in second and second["title"] == "Pick Files"
    full = _project_agent_result(
        "observe", {"status": "ok", "verbosity": "full", "dialogs": [dict(chooser)]}, repeats=repeats)
    assert full["dialogs"] == [chooser]


def test_agent_resolution_projection_is_bounded_and_actionable() -> None:
    raw = {
        "status": "not_applied",
        "outcome": "not_applied",
        "resolution": {
            "status": "ambiguous",
            "query": {"name": "Save", "role": "button"},
            "matches": [
                {
                    "id": f"tree:save:{index}",
                    "label": "Save",
                    "role": "button",
                    "path": ["app", "panel"],
                    "bbox": {"left": index, "top": index},
                    "state": {
                        "enabled": True,
                        "visible": True,
                        "busy": False,
                    },
                    "suggested_query": {
                        "name": "Save",
                        "role": "button",
                        "index": index,
                    },
                }
                for index in range(12)
            ],
        },
    }

    projected = _project_agent_result("type", raw)

    assert projected["postcondition"]["mutation_outcome"] == "not_applied"
    assert projected["postcondition"]["retry_allowed"] is True
    assert projected["resolution"]["matches_total"] == 12
    assert projected["resolution"]["matches_truncated"] is True
    assert len(projected["resolution"]["matches"]) == 8
    assert projected["resolution"]["matches"][0]["suggested_query"]["index"] == 0
    # Only flags that differ from a control's default ride: enabled only
    # when false, the rest only when true.
    assert projected["resolution"]["matches"][0]["state"] == {"visible": True}
    assert "path" not in projected["resolution"]["matches"][0]
    assert "bbox" not in projected["resolution"]["matches"][0]
    assert "result_projection" not in projected


def test_agent_submitted_type_compacts_nested_action_and_large_readback() -> None:
    readback = "π" * 600
    nested_action = {
        "status": "ok",
        "outcome": "applied",
        "trace_entry": {
            "status": "ok",
            "outcome": "applied",
            "elapsed_ms": 10.0,
            "detail": {
                "method": "atspi_action:click",
                "input": {"delivery_confirmed": True},
            },
        },
        "input": {"delivery_confirmed": True},
        "observation": {
            "status": "ok",
            "revision": 4,
            "output": "/tmp/type-submit",
            "scene": "/tmp/type-submit/scene.json",
            "incremental": {
                "events": [{"type": "object:children-changed"}] * 20,
            },
        },
        "causal_events": [
            {
                "revision": index,
                "timestamp": f"2026-09-04T00:00:{index:02d}Z",
                "type": "object:state-changed",
                "source": "atspi",
                "action_id": "action:submit",
                "target": {"name": "Submit", "role": "button"},
            }
            for index in range(12)
        ],
        "causal_event_count": 12,
        "expectations": {
            "expectations_met": True,
            "results": [
                {
                    "expectation": "text_added: complete",
                    "met": True,
                    "actual": ["tree:complete"],
                }
            ],
        },
    }
    raw = {
        "status": "ok",
        "enter": {
            "status": "ok",
            "outcome": "applied",
            "verified": True,
            "readback": readback,
        },
        "submit": {"kind": "button", "result": nested_action},
        "expectations": nested_action["expectations"],
    }

    projected = _project_agent_result("type", raw)

    assert projected["postcondition"]["verified"] is True
    assert "readback" not in projected["enter"]
    assert projected["enter"]["readback_bytes"] == len(readback.encode("utf-8"))
    assert len(projected["enter"]["readback_sha256"]) == 64
    # The enter receipt's input frame duplicated the enter frame's own
    # outcome, method and delivery facts.
    assert "input" not in projected["enter"]
    assert "result_projection" not in projected
    submit_result = projected["submit"]["result"]
    # One verdict per reply: the call's postcondition above judges both
    # stages, and the stage no longer restates it.
    assert "postcondition" not in submit_result
    assert submit_result["status"] == "ok"
    assert "incremental" not in submit_result["observation"]
    assert "trace_entry" not in submit_result
    assert "causal_events" not in submit_result
    assert "/tmp/type-submit" not in json.dumps(projected)
    assert raw["enter"]["readback"] == readback
    assert "incremental" in raw["submit"]["result"]["observation"]


def test_agent_action_echo_is_dropped_not_reshaped() -> None:
    """The action echo restates the request the caller just sent, with any
    large text inside it; the input receipt names the primitive that ran."""
    text = "sensitive-value-" * 100
    raw = {
        "status": "ok",
        "outcome": "applied",
        "action": {
            "type": "enter_text",
            "target": "tree:input",
            "text_value": text,
        },
        "input": {
            "driver": "atspi_action",
            "action": "set_text",
            "outcome": "applied",
            "delivery_confirmed": True,
            "requested": {"text_length": len(text)},
            "timing": {},
        },
    }

    projected = _project_agent_result("act", raw)

    assert "action" not in projected
    assert text not in json.dumps(projected)
    assert projected["input"] == {
        "driver": "atspi_action",
        "action": "set_text",
        "outcome": "applied",
        "delivery_confirmed": True,
    }
    assert raw["action"]["text_value"] == text


def test_agent_refusal_names_code_message_and_next_exactly_once() -> None:
    """A refusal's decision facts ride once: the trace entry that used to
    restate the refusal, input receipt and error beside the top-level copy
    is gone, so no fact is paid for twice."""
    next_request = {
        "command": "observe",
        "arguments": {"verbosity": "compact"},
        "reason": "re-read after the refusal",
    }
    raw = {
        "status": "refused",
        "outcome": "not_applied",
        "error": "route_unavailable",
        "refusal": {
            "code": "route_unavailable",
            "path": "request.action.type",
            "message": "pointer route",
            "route": 'act with {"type": "click"}',
        },
        "next": next_request,
        "trace_entry": {
            "status": "refused",
            "outcome": "not_applied",
            "method": "click",
            "detail": {"selector": {"name": "Save", "role": "button"}},
        },
        "input": {
            "driver": "atspi_action",
            "action": "click",
            "outcome": "refused",
            "dispatched": False,
        },
    }

    projected = _project_agent_result("act", raw)

    assert "trace_entry" not in projected
    assert projected["refusal"]["code"] == "route_unavailable"
    assert projected["error"] == "route_unavailable"
    assert projected["next"] == next_request
    text = json.dumps(projected, ensure_ascii=False)
    # The refusal code appears once as `error` and once inside its own
    # refusal record; the message and the proposed next step appear once.
    assert text.count("pointer route") == 1
    assert text.count("re-read after the refusal") == 1


def test_agent_capture_refusal_is_sent_once_until_it_changes() -> None:
    """A window that cannot be captured refuses identically on every read;
    the first reply states the refusal, later identical reads go silent,
    and a changed refusal is stated again immediately."""
    repeats: dict = {}
    refusal = {
        "code": "native_window_capture_unavailable",
        "message": "No capture provider binds pixels to this native Wayland window.",
        "route": "find",
    }

    def observe_payload(**extra):
        return {
            "status": "ok",
            "window": {"window_id": 7, "title": "doc", "generation": 1},
            "capture_refusal": dict(refusal, **extra.pop("refusal_extra", {})),
            "errors": {"screenshot": "No capture provider binds pixels."},
            "revision": extra.pop("revision", 3),
            **extra,
        }

    first = _project_agent_result("observe", observe_payload(), repeats=repeats)
    assert first["capture_refusal"]["code"] == "native_window_capture_unavailable"
    assert first["errors"] == {"screenshot": "No capture provider binds pixels."}

    second = _project_agent_result("observe", observe_payload(revision=4), repeats=repeats)
    assert "capture_refusal" not in second
    assert "errors" not in second

    changed = _project_agent_result(
        "observe",
        observe_payload(refusal_extra={"message": "changed: portal consent revoked"}),
        repeats=repeats,
    )
    assert changed["capture_refusal"]["message"] == "changed: portal consent revoked"
    # The error echo is deduped on its own content: it did not change here.
    assert "errors" not in changed

    changed_errors = _project_agent_result(
        "observe",
        {**observe_payload(), "errors": {"screenshot": "changed: provider swapped"}},
        repeats=repeats,
    )
    assert changed_errors["errors"] == {"screenshot": "changed: provider swapped"}

    # A refusal cannot arrive empty: an empty map is no fact at all.
    assert "capture_refusal" not in _project_agent_result(
        "observe", {"status": "ok", "capture_refusal": {}}, repeats=repeats
    )


def test_agent_window_identity_is_sent_once_until_it_changes() -> None:
    repeats: dict = {}
    window = {
        "window_id": 7,
        "title": "doc - Editor",
        "focused": True,
        "generation": 1,
        "geometry": {"x": 0, "y": 0, "width": 700, "height": 520},
        "pid": 42,
        "pid_source": "x11",
        "identity": {
            "window_id": "7",
            "title": "doc - Editor",
            "launch_pid": None,
            "agent_pid": None,
            "window_pid": 42,
            "atspi_pid": 42,
            "authoritative": "window_id",
            "provenance": {"window_pid": "X11 _NET_WM_PID via xdotool"},
            "relations": {"window_pid_to_atspi_pid": "same"},
            "warnings": [],
        },
    }

    first = _project_agent_result("observe", {"status": "ok", "window": window}, repeats=repeats)
    # The identity record's provenance prose is trimmed on the agent
    # surface; the block itself rides in full the first time.
    assert first["window"]["title"] == "doc - Editor"
    assert first["window"]["identity"] == {
        "window_id": "7",
        "window_pid": 42,
        "atspi_pid": 42,
        "authoritative": "window_id",
    }

    second = _project_agent_result("observe", {"status": "ok", "window": dict(window)}, repeats=repeats)
    assert second["window"] == {
        "identity_unchanged": True,
        "window_id": 7,
        # Safeguard: the deduplicated block names its whole-read route,
        # once per session.
        "full_in": "observe {verbosity: full} returns the whole window",
    }
    third = _project_agent_result("observe", {"status": "ok", "window": dict(window)}, repeats=repeats)
    assert third["window"] == {"identity_unchanged": True, "window_id": 7}

    moved = dict(window, geometry={"x": 40, "y": 0, "width": 700, "height": 520})
    fourth = _project_agent_result("observe", {"status": "ok", "window": moved}, repeats=repeats)
    assert fourth["window"]["geometry"] == {"x": 40, "y": 0, "width": 700, "height": 520}

    # Provenance fields that differ between the block's two projection
    # sites (generation on attach, pid_source on observations) do not
    # defeat the pointer: only decision facts do.
    provenance = dict(moved, generation=9, pid_source=None)
    fifth = _project_agent_result("observe", {"status": "ok", "window": provenance}, repeats=repeats)
    assert fifth["window"] == {"identity_unchanged": True, "window_id": 7}

    # A change of focus is a decision fact and rides whole.
    refocused = dict(window, focused=False)
    sixth = _project_agent_result("observe", {"status": "ok", "window": refocused}, repeats=repeats)
    assert sixth["window"]["focused"] is False

    # A full-verbosity read is the whole-state route: never pointed.
    seventh = _project_agent_result(
        "observe", {"status": "ok", "window": dict(window), "verbosity": "full"}, repeats=repeats
    )
    assert seventh["window"]["title"] == "doc - Editor"

    # Without a session cache (direct projection) nothing is deduped.
    stateless = _project_agent_result(
        "observe", {"status": "ok", "window": dict(window)}, repeats={})
    assert stateless["window"]["title"] == "doc - Editor"


def test_agent_retained_artifacts_note_is_sent_once_per_session() -> None:
    repeats: dict = {}
    raw = {"status": "ok", "screenshot": "/tmp/only-on-host/screenshot.png"}

    first = _project_agent_result("observe", dict(raw), repeats=repeats)
    assert "Capture artifacts are retained" in first["host_artifacts"]
    assert "/tmp/only-on-host" not in json.dumps(first)

    second = _project_agent_result("observe", dict(raw), repeats=repeats)
    assert "host_artifacts" not in second
    assert "/tmp/only-on-host" not in json.dumps(second)


def test_agent_ledger_constants_are_sent_once_until_they_change() -> None:
    repeats: dict = {}
    goal = "save a copy of the note"

    def ledger(established):
        return {
            "goal": goal,
            "calls_since_goal": 3,
            "last_action": {"command": "act", "changed_scene": True},
            "established": established,
        }

    first = _project_agent_result(
        "act", {"status": "ok", "outcome": "applied", "ledger": ledger(["act Save: applied"])},
        repeats=repeats,
    )
    assert first["ledger"]["goal"] == goal
    assert first["ledger"]["established"] == ["act Save: applied"]

    second = _project_agent_result(
        "act", {"status": "ok", "outcome": "applied", "ledger": ledger(["act Save: applied"])},
        repeats=repeats,
    )
    assert "goal" not in second["ledger"]
    assert "established" not in second["ledger"]
    # last_action changes per call and always rides, minus its echo of the
    # call this reply answers (the command).
    assert second["ledger"]["last_action"] == {"changed_scene": True}

    grown = _project_agent_result(
        "act",
        {"status": "ok", "outcome": "applied",
         "ledger": ledger(["act Save: applied", "type note: verified"])},
        repeats=repeats,
    )
    # A grown list rides as a delta: only the entries the model has not
    # seen yet, with the whole-ledger route named once beside the first
    # delta.
    assert grown["ledger"]["established_new"] == ["type note: verified"]
    assert "established" not in grown["ledger"]
    assert "goal {}" in grown["ledger"]["delta_note"]
    grown_again = _project_agent_result(
        "act",
        {"status": "ok", "outcome": "applied",
         "ledger": ledger(["act Save: applied", "type note: verified"])},
        repeats=repeats,
    )
    assert "established_new" not in grown_again["ledger"]
    assert "delta_note" not in grown_again["ledger"]


def test_agent_goal_read_returns_the_whole_ledger_uncompacted() -> None:
    """The delta note names `goal {}`; that read must really return every
    established and unverified entry, never deduped against what the
    riding ledger already sent."""
    repeats: dict = {"ledger.established.sent": ["act Save: applied"]}
    raw = {
        "status": "ok",
        "goal": "save a copy",
        "declared": True,
        "ledger": {
            "goal": "save a copy",
            "calls_since_goal": 9,
            "established": ["act Save: applied", "type note: verified"],
            "unverified": ["attach picker: unknown"],
        },
    }
    projected = _project_agent_result("goal", dict(raw), repeats=repeats)
    assert projected["ledger"]["established"] == [
        "act Save: applied", "type note: verified",
    ]
    assert projected["ledger"]["unverified"] == ["attach picker: unknown"]
    assert projected["ledger"]["goal"] == "save a copy"


def test_agent_whole_state_routes_return_whole_fields_through_the_server(tmp_path):
    """Safeguard: whatever the compact surface dedupes or sends as a
    delta, one read returns the field whole. ``observe {verbosity: full}``
    never points the window and never touches the dialog lists; ``goal
    {}`` returns the whole ledger the riding deltas shortened."""
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        # Arm the ledger, then prove two facts, so the riding ledger has
        # something to shorten; the same session then serves the
        # whole-state reads.
        session.ledger.declare("save a copy under a new name", revision=0)
        session.ledger.record(
            "attach", {"window_id": "0x123"},
            {"status": "ok",
             "window": {"window_id": "0x123", "title": "VulcansTrace"}},
            revision_before=0, revision_after=0,
        )
        session.ledger.record(
            "type", {"query": {"name": "hi"}},
            {"status": "ok", "outcome": "verified"},
            revision_before=0, revision_after=1,
        )
        (first, second, whole, goal_read) = _serve(
            session,
            _call("observe"),
            _call("observe"),
            _call("observe", {"verbosity": "full"}),
            _call("goal"),
            tool_surface="agent",
        )

    compact_first = _result_payload(first)
    assert compact_first["window"]["title"] == "VulcansTrace"
    assert compact_first["ledger"]["established"] == [
        "attached to VulcansTrace (native 0x123)",
        "type 'hi': verified",
    ]

    compact_second = _result_payload(second)
    # The compact surface dedupes: the window is a pointer and the
    # unchanged ledger lists are dropped.
    assert compact_second["window"]["identity_unchanged"] is True
    assert "established" not in compact_second["ledger"]

    whole_read = _result_payload(whole)
    assert whole_read["window"]["title"] == "VulcansTrace"
    assert "identity_unchanged" not in whole_read["window"]

    goal_payload = _result_payload(goal_read)
    assert goal_payload["declared"] is True
    assert goal_payload["ledger"]["goal"] == "save a copy under a new name"
    assert goal_payload["ledger"]["established"] == [
        "attached to VulcansTrace (native 0x123)",
        "type 'hi': verified",
    ]


def test_agent_authorization_keeps_decision_and_denial_drops_grant_plumbing() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "authorization": {
            "request_id": "14",
            "grant_id": "c145b2941aa84768ab2ebd2c1405a6fe",
            "requested_mode": "best_effort",
            "decision": "granted",
            "denial": None,
            "route_id": "backend.best_effort_cascade",
            "qualification": {"id": "backend.best_effort_cascade/unqualified"},
            "target": {"intended": {"pid": 1209643}, "authoritative": None},
            "effects": [
                {"kind": "atspi.action", "outcome": "applied"},
                {"kind": "atspi.action", "outcome": "applied"},
            ],
            "primary_outcome": "applied",
            "applied_prefix": [1, 2],
            "uncertainty": None,
            "retry_safe": False,
            "requested_mutation_applied": True,
            "completion_source": "operation_verdict",
            "exact_recipient_claimed": False,
            "owned_resources": {},
            "derived_material": [],
            "plan_cursor": None,
            "remote_retirement": "confirmed",
        },
    }

    projected = _project_agent_result("act", raw)
    compact = projected["authorization"]

    assert compact["decision"] == "granted"
    assert compact["requested_mode"] == "best_effort"
    assert compact["route_id"] == "backend.best_effort_cascade"
    assert compact["effects"] == {
        "count": 2,
        "by_kind": {"atspi.action": {"applied": 2}},
    }
    for dropped in (
        "request_id", "grant_id", "qualification", "target", "applied_prefix",
        "retry_safe", "requested_mutation_applied", "completion_source",
        "exact_recipient_claimed", "owned_resources", "remote_retirement",
    ):
        assert dropped not in compact
    # A null denial is silence; a real denial must survive verbatim.
    assert "denial" not in compact
    raw["authorization"]["denial"] = {"code": "budget_exhausted", "message": "no budget"}
    denied = _project_agent_result("act", raw)
    assert denied["authorization"]["denial"] == {
        "code": "budget_exhausted", "message": "no budget"
    }


def test_agent_settled_execution_receipt_is_dropped_unsettled_is_kept() -> None:
    from src.mcp_server import _drop_settled_execution_receipt

    settled = {
        "primary": {"dispatched": True, "effect": "applied"},
        "auxiliary": {"dispatched": False},
        "unresolved_effects": False,
        "retry_safe": False,
        "retry_blocked_by": ["requested_mutation_applied"],
    }
    result = {"execution": dict(settled)}
    _drop_settled_execution_receipt(result)
    assert "execution" not in result

    unresolved = {
        "primary": {"dispatched": None},
        "auxiliary": {"dispatched": False},
        "unresolved_effects": True,
    }
    result = {"execution": dict(unresolved)}
    _drop_settled_execution_receipt(result)
    assert result["execution"] == unresolved

    # A compound call's submit stage is judged by the same rule: settled,
    # its receipt goes; unresolved, it stays beside the call's own.
    result = {"submit": {"kind": "button", "result": {"status": "ok", "execution": dict(settled)}}}
    _drop_settled_execution_receipt(result)
    assert "execution" not in result["submit"]["result"]
    result = {"submit": {"kind": "button", "result": {"status": "ok", "execution": dict(unresolved)}}}
    _drop_settled_execution_receipt(result)
    assert result["submit"]["result"]["execution"] == unresolved

    # No receipt at all stays no receipt.
    result = {}
    _drop_settled_execution_receipt(result)
    assert result == {}


def test_agent_duplicate_active_modal_is_named_once_per_reply() -> None:
    modal = {
        "title": "Save a File",
        "role": "dialog",
        "modal": True,
        "attach": {"title": "Save a File", "pid": 1209643},
    }
    projected = _project_agent_result("observe", {
        "status": "ok",
        "active_modal": dict(modal),
        "external_modals": [dict(modal)],
        "dialogs": [dict(modal)],
    })
    assert "active_modal" not in projected
    # The same dialog is no longer listed twice: the dialogs row absorbs
    # the external row's unique facts plus the `external` marker, and the
    # duplicate external row goes.
    assert "external_modals" not in projected
    merged = projected["dialogs"][0]
    assert merged["title"] == "Save a File"
    assert merged["external"] is True
    assert merged["attach"] == modal["attach"]

    # A distinct active modal is never dropped.
    kept = _project_agent_result("observe", {
        "status": "ok",
        "active_modal": dict(modal, title="Replace"),
        "external_modals": [dict(modal)],
    })
    assert kept["active_modal"]["title"] == "Replace"


def test_agent_external_modal_without_dialog_twin_stays_listed() -> None:
    """An external modal the scene walk cannot see has no dialogs row to
    absorb it, so its external_modals row stays exactly as it was."""
    external = {
        "title": "Hidden Modal",
        "role": "dialog",
        "modal": True,
        "pid": 4242,
        "attach": {"title": "Hidden Modal", "pid": 4242, "atspi_root": 2, "atspi_path": [1]},
    }
    dialogs = [{
        "node_id": "tree:other",
        "title": "Other Dialog",
        "modal": False,
        "pid": 7,
        "atspi_root_index": 0,
        "atspi_index_path": [0],
    }]
    projected = _project_agent_result("observe", {
        "status": "ok",
        "verbosity": "compact",
        "external_modals": [dict(external)],
        "dialogs": [dict(row) for row in dialogs],
    })
    assert projected["external_modals"] == [external]
    assert projected["dialogs"][0]["title"] == "Other Dialog"
    assert "dialog_note" not in projected


def test_agent_chooser_path_bar_buttons_are_trimmed_with_a_whole_route() -> None:
    """A file chooser's path-bar segments are location shortcuts, not steps:
    they are dropped from the compact row (declared inline), the action
    buttons and the `how` hint stay, and observe full returns the row
    whole."""
    chooser = {
        "node_id": "tree:pick-files",
        "title": "Pick Files",
        "modal": True,
        "purpose": "file_chooser",
        "how": "Pick a file or folder by its row",
        "buttons": [
            {"id": "b1", "label": "Open", "enabled": True},
            {"id": "b2", "label": "Cancel", "enabled": True},
            {"id": "b3", "label": "files", "enabled": True, "toggle": True, "checked": True},
            {"id": "b4", "label": "state", "enabled": True, "toggle": True},
        ],
        "pid": 1209643,
        "atspi_root_index": 0,
        "atspi_index_path": [0],
    }
    repeats: dict = {}
    compact = _project_agent_result(
        "observe",
        {"status": "ok", "verbosity": "compact", "dialogs": [dict(chooser)]},
        repeats=repeats,
    )
    row = compact["dialogs"][0]
    assert [b["label"] for b in row["buttons"]] == ["Open", "Cancel"]
    assert row["path_bar_buttons_omitted"] == 2
    assert row["how"] == "Pick a file or folder by its row"
    assert "observe {verbosity: full}" in compact["dialog_note"]
    again = _project_agent_result(
        "observe",
        {"status": "ok", "verbosity": "compact", "dialogs": [dict(chooser)]},
        repeats=repeats,
    )
    assert "dialog_note" not in again

    whole = _project_agent_result(
        "observe",
        {"status": "ok", "verbosity": "full", "dialogs": [dict(chooser)]},
        repeats=repeats,
    )
    assert [b["label"] for b in whole["dialogs"][0]["buttons"]] == [
        "Open", "Cancel", "files", "state",
    ]
    assert "path_bar_buttons_omitted" not in whole["dialogs"][0]
    assert "dialog_note" not in whole


def test_agent_handle_revalidation_receipt_stays_off_surface_when_resolved() -> None:
    """A resolved revalidation proved what the model already assumed: its
    match dump rides the session trace, not the agent surface. The first
    drop names where the receipt lives. A scene revision the action itself
    moved on drops too, as the handle is re-proven at its next use; one
    whose recovery superseded the caller's expectation stays whole."""
    repeats: dict = {}
    receipt = {
        "status": "resolved",
        "node_id": "tree:field",
        "resolution": {"query": {"name": "field"}, "matches": [{"id": "tree:field"}]},
        "previous_handle_id": "handle:abc",
        "revalidated": True,
        "phase": "pre_dispatch",
    }
    first = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "handle_revalidation": dict(receipt)},
        repeats=repeats,
    )
    assert first["handle_revalidation"] == {
        "resolved": True, "receipt_in": "session trace",
    }
    second = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "handle_revalidation": dict(receipt)},
        repeats=repeats,
    )
    assert "handle_revalidation" not in second

    drifted = dict(receipt, invalidated_by="scene_revision_drift")
    third = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "handle_revalidation": drifted},
        repeats=repeats,
    )
    assert "handle_revalidation" not in third

    superseded = _project_agent_mutation_result(
        {
            "status": "ok",
            "outcome": "applied",
            "handle_revalidation": dict(receipt),
            "expectation_authority": {"source": "handle_revalidation.blocker.recovery"},
        },
        repeats=repeats,
    )
    assert superseded["handle_revalidation"]["revalidated"] is True


def test_agent_attach_target_refusal_notice_is_sent_once_until_it_changes() -> None:
    """The notice rides every native attach on an unattributing display;
    an identical repeat is one marker, not the prose again. A changed
    notice (the listed frame moved) ships whole immediately."""
    repeats: dict = {}
    window = {"window_id": 7, "title": "doc", "pid": 42}
    notice = {
        "limitations": [{
            "code": "window_ownership_ambiguous",
            "reason": "native_attribution_unavailable",
            "message": "ownership cannot be proven; targeting unavailable.",
        }],
        "next": {
            "command": "attach",
            "attach": {"window_id": 7, "atspi_root": 0, "atspi_path": [0],
                       "title": "doc", "mode": "best_effort"},
            "reason": "suggestion, not proof",
        },
    }
    first = _project_agent_result(
        "attach",
        {"status": "ok", "attached": True, "window": dict(window),
         "observation": {"status": "ok", "verbosity": "compact"},
         **{k: copy.deepcopy(v) for k, v in notice.items()}},
        repeats=repeats,
    )
    assert first["limitations"] == notice["limitations"]
    assert first["next"]["command"] == "attach"
    # Behind the observation, models read past it in three of four runs.
    assert list(first)[:4] == ["status", "attached", "next", "limitations"]

    second = _project_agent_result(
        "attach",
        {"status": "ok", "attached": True, "window": dict(window),
         "observation": {"status": "ok", "verbosity": "compact"},
         **{k: copy.deepcopy(v) for k, v in notice.items()}},
        repeats=repeats,
    )
    assert "limitations" not in second and "next" not in second
    assert second["target_refusal_notice_unchanged"] is True

    moved = copy.deepcopy(notice)
    moved["next"]["attach"]["atspi_path"] = [1]
    changed = _project_agent_result(
        "attach",
        {"status": "ok", "attached": True, "window": dict(window),
         "observation": {"status": "ok", "verbosity": "compact"},
         **moved},
        repeats=repeats,
    )
    assert changed["next"]["attach"]["atspi_path"] == [1]
    assert "target_refusal_notice_unchanged" not in changed


def test_agent_attach_pointer_limitation_leads_and_stays_out_of_the_notice_fingerprint() -> None:
    """The pointer limitation rides one attach; the target-refusal notice
    beside it is still sent once, so the next attach - without the pointer
    row - answers with the unchanged marker, not the notice again."""
    repeats: dict = {}
    window = {"window_id": 7, "title": "doc", "pid": 42}
    ownership = {"code": "window_ownership_ambiguous", "reason": "native_attribution_unavailable",
                 "message": "ownership cannot be proven; targeting unavailable."}
    pointer = {"code": "pointer_input_not_delivered", "message": "click on Open (button) is refused."}
    nxt = {"command": "attach", "attach": {"window_id": 7, "atspi_root": 0, "atspi_path": [0],
                                           "title": "doc", "mode": "best_effort"},
           "reason": "suggestion, not proof"}

    def attach(limitations: list) -> dict:
        return _project_agent_result(
            "attach",
            {"status": "ok", "attached": True, "window": dict(window),
             "observation": {"status": "ok", "verbosity": "compact"},
             "limitations": copy.deepcopy(limitations), "next": copy.deepcopy(nxt)},
            repeats=repeats,
        )

    first = attach([ownership, pointer])
    assert first["limitations"] == [ownership, pointer]
    assert list(first)[:4] == ["status", "attached", "next", "limitations"]
    second = attach([ownership])
    assert second["target_refusal_notice_unchanged"] is True
    assert "limitations" not in second and "next" not in second

    paired = _project_agent_result(
        "attach",
        {"status": "ok", "attached": True, "window": dict(window),
         "observation": {"status": "ok", "verbosity": "compact"},
         "limitations": [copy.deepcopy(pointer)]},
        repeats={},
    )
    assert list(paired)[:3] == ["status", "attached", "limitations"]


def test_mcp_agent_reply_text_is_compact_json(tmp_path):
    """The text block is the model's per-turn quota: it serializes with
    compact separators, not json.dumps defaults."""
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        input_stream = io.StringIO(_call("observe") + "\n")
        output_stream = io.StringIO()
        McpSessionServer(session, tool_surface="agent").serve(
            input_stream, output_stream,
        )
    text = json.loads(output_stream.getvalue())["result"]["content"][0]["text"]
    assert '", "' not in text
    assert '": ' not in text


def test_mcp_agent_surface_sends_retained_artifacts_note_once(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        (first, second) = _serve(
            session, _call("observe"), _call("observe"), tool_surface="agent",
        )

    observed = _result_payload(first)
    assert "Capture artifacts are retained" in observed["host_artifacts"]
    assert "host_artifacts" not in _result_payload(second)


def test_agent_wait_delta_keeps_events_and_drops_watcher_internals() -> None:
    repeats: dict = {}
    raw = {
        "status": "ok",
        "satisfied": True,
        "since_revision": 55,
        "revision": 58,
        "events": [
            {
                "revision": 56,
                "timestamp": "2026-12-02T16:22:56.432469Z",
                "type": "object:state-changed:focused",
                "source": "atspi",
                "action_id": None,
                "structural": False,
                "target": {"name": "Approve", "role": "button"},
            }
        ],
        "event_count": 1,
        "events_truncated": False,
        "batches": 1,
        "elapsed": 0.423,
        "fallback_observation": None,
        "event_stream": {
            "mode": "native",
            "source": "LinuxBackend",
            "active": True,
            "revision": 58,
            "capacity": 2048,
            "dropped": 0,
            "resync_required": True,
            "resync_reasons": ["structural event: object:children-changed:add"],
            "last_event_at": "2026-12-02T16:22:56.437228Z",
            "started_at": "2026-12-02T16:22:52.769704Z",
            "journal": {"segment_bytes": 28796},
        },
        "observation": {
            "status": "ok",
            "revision": 58,
            "timestamp": "2026-12-02T16:22:56.5Z",
            "scene_summary": {"nodes": 47},
            "state_delta": {"summary": {"added": 1}},
            "capture_refusal": {
                "code": "native_window_capture_unavailable",
                "message": "No capture provider binds pixels.",
            },
        },
    }

    projected = _project_agent_result("wait_delta", raw, repeats=repeats)

    assert projected["satisfied"] is True
    assert projected["revision"] == 58
    assert projected["events"] == [
        {
            "revision": 56,
            "type": "object:state-changed:focused",
            "structural": False,
            "target": {"name": "Approve", "role": "button"},
        }
    ]
    for dropped in ("elapsed", "batches", "since_revision", "fallback_observation"):
        assert dropped not in projected
    assert projected["event_stream"] == {
        "revision": 58,
        "resync_required": True,
        "resync_reasons": ["structural event: object:children-changed:add"],
    }
    assert "scene_summary" not in projected["observation"]
    assert "state_delta" not in projected["observation"]
    assert projected["observation"]["capture_refusal"]["code"] == "native_window_capture_unavailable"
    # The refusal rides once per session, exactly as on observe.
    again = _project_agent_result("wait_delta", dict(raw), repeats=repeats)
    assert "capture_refusal" not in again["observation"]


def test_full_surface_preserves_unprojected_mutation_diagnostics() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "observation": {
            "status": "ok",
            "incremental": {"events": [{"type": "object:state-changed"}]},
            "input_state": {"clipboard": {"length": 42}},
        },
    }
    client = SimpleNamespace(
        commands={"act"},
        process=lambda request: SimpleNamespace(
            ok=True,
            result=raw,
            error=None,
        ),
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="full",
    )

    projected = _result_payload(
        server._call_tool(
            1,
            {
                "name": "act",
                "arguments": {"action": {"type": "click", "coords": [1, 1]}},
            },
        )
    )

    assert projected == raw
    assert "result_projection" not in projected



def test_agent_duplicate_verified_mutation_returns_prior_receipt_without_dispatch() -> None:
    calls = []

    def process(request):
        calls.append(request)
        return SimpleNamespace(
            ok=True,
            result={
                "status": "ok",
                "outcome": "applied",
                "expectations": {
                    "expectations_met": True,
                    "results": [
                        {
                            "expectation": "text_added: saved",
                            "met": True,
                        }
                    ],
                },
            },
            error=None,
        )

    client = SimpleNamespace(
        commands={"act"},
        process=process,
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="agent",
    )
    params = {
        "name": "act",
        "arguments": {
            "action": {"type": "click", "name": "Save", "role": "button"},
            "expect": {"text_added": "saved"},
        },
    }

    first = server._call_tool(1, params)
    replay = server._call_tool(2, params)

    assert len(calls) == 1
    assert first["result"].get("isError") is not True
    projected = _result_payload(replay)
    assert projected["postcondition"]["verified"] is True
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["replay"] == {
        "dispatched": False,
        "reason": "duplicate_mutation",
        "request_sha256": projected["replay"]["request_sha256"],
        "prior_mutation_outcome": "applied",
    }
    assert "observation" not in projected


def test_agent_not_applied_mutation_can_be_dispatched_again() -> None:
    calls = []

    def process(request):
        calls.append(request)
        return SimpleNamespace(
            ok=True,
            result={
                "status": "error",
                "outcome": "not_applied",
                "error": "stale_handle",
            },
            error=None,
        )

    client = SimpleNamespace(
        commands={"act"},
        process=process,
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="agent",
    )
    params = {
        "name": "act",
        "arguments": {
            "action": {"type": "click", "name": "Save", "role": "button"},
        },
    }

    first = server._call_tool(1, params)
    second = server._call_tool(2, params)

    assert len(calls) == 2
    assert first["result"]["isError"] is True
    assert second["result"]["isError"] is True
    assert _result_payload(first)["postcondition"]["retry_allowed"] is True
    assert "replay" not in _result_payload(second)


def test_agent_equivalent_find_loop_stops_before_third_dispatch() -> None:
    calls = []

    def process(request):
        calls.append(request)
        return SimpleNamespace(
            ok=True,
            result={
                "schema": "vtcu.deep_find/1",
                "status": "ambiguous",
                "matches": [
                    {"state": "visible", "name": "Run"},
                    {"state": "visible", "name": "Run"},
                ],
                "next": None,
                "timing": {"elapsed_ms": len(calls)},
            },
            error=None,
        )

    client = SimpleNamespace(
        commands={"find"},
        process=process,
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="agent",
    )
    params = {
        "name": "find",
        "arguments": {
            "query": {"name": "Run", "role": "button"},
            "scope": "current_window",
        },
    }

    first = server._call_tool(1, params)
    second = server._call_tool(2, params)
    blocked = server._call_tool(3, params)

    assert len(calls) == 2
    assert first["result"].get("isError") is not True
    assert second["result"].get("isError") is not True
    assert blocked["result"]["isError"] is True
    projected = _result_payload(blocked)
    assert projected["status"] == "blocked"
    assert projected["error"] == "no_progress"
    assert projected["dispatched"] is False
    assert projected["next"] is None
    # Nothing dispatched, so the task is not over: only this repeated read
    # is refused, which retry_allowed already says.
    assert projected["postcondition"]["terminal"] is False
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["postcondition"]["equivalent_results"] == 2


def test_full_surface_does_not_apply_agent_progress_guard() -> None:
    calls = []

    def process(request):
        calls.append(request)
        return SimpleNamespace(
            ok=True,
            result={"status": "ambiguous", "matches": [], "next": None},
            error=None,
        )

    client = SimpleNamespace(
        commands={"find"},
        process=process,
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="full",
    )
    params = {
        "name": "find",
        "arguments": {"query": {"name": "Run"}},
    }

    for request_id in range(1, 4):
        response = server._call_tool(request_id, params)
        assert response["result"].get("isError") is not True

    assert len(calls) == 3

def test_agent_find_projection_leads_with_its_next_and_says_what_a_proposal_lacks() -> None:
    next_request = {
        "command": "act",
        "arguments": {
            "action": {
                "type": "click",
                "query": {"automation_id": "num1Button"},
            }
        },
        "reason": "exact current provider continuation",
    }
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "visible",
        "matches": [
            {
                "handle": {
                    "schema": "vtcu.semantic_handle/1",
                    "handle_id": "semantic-handle:sha256:" + "a" * 64,
                },
                "state": "visible",
            }
        ],
        "next": next_request,
    }

    projected = _project_agent_result("find", raw)

    assert next(iter(projected)) == "next"
    assert projected["next"] == next_request
    assert projected["matches"][0]["handle"] is None
    # The Candidate-B shape stands - `next` leads, the handle is withheld -
    # but an `act` proposal names no mode, so replaying it unchanged is not
    # the request: it is guidance the caller completes with its own mode.
    assert projected["postcondition"] == {
        "query_complete": True,
        "query_outcome": "visible",
        "verified": True,
        "continuation_available": False,
        "requires_exact_next_replay": False,
        "next_requires": ["mode"],
        "additional_find_required": False,
    }
    with_mode = _project_agent_result("find", {
        **raw, "next": {**next_request, "arguments": {**next_request["arguments"], "mode": "best_effort"}}})
    assert (with_mode["postcondition"]["continuation_available"],
            with_mode["postcondition"]["requires_exact_next_replay"]) == (True, True)
    assert "next_requires" not in with_mode["postcondition"]
    assert raw["matches"][0]["handle"] is not None


def test_agent_filter_projection_marks_nested_find_required() -> None:
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "filter_required",
        "matches": [],
        "next": {
            "command": "type",
            "arguments": {
                "query": {
                    "name": "Search Agent commands",
                    "role": "edit",
                },
                "text": "PORTS",
                "verify": True,
                "observe": True,
            },
            "then": {
                "command": "find",
                "arguments": {
                    "query": {"name": "/ports", "role": "button"},
                    "scope": "current_window",
                    "fresh": False,
                    "return_handle": True,
                },
            },
        },
    }

    projected = _project_agent_result("find", raw)

    assert projected["postcondition"]["additional_find_required"] is True
    assert projected["postcondition"]["query_complete"] is False
    assert projected["postcondition"]["query_outcome"] == "filter_required"
    assert projected["postcondition"]["verified"] is False


def test_agent_exact_filter_type_replay_promotes_nested_find() -> None:
    type_arguments = {
        "query": {
            "name": "Search Agent commands",
            "role": "edit",
        },
        "text": "PORTS",
        "verify": True,
        "observe": True,
    }
    find_arguments = {
        "query": {"name": "/ports", "role": "button"},
        "scope": "current_window",
        "fresh": False,
        "return_handle": True,
    }

    def process(request):
        result = (
            {
                "status": "filter_required",
                "matches": [],
                "next": {
                    "command": "type",
                    "arguments": type_arguments,
                    "then": {
                        "command": "find",
                        "arguments": find_arguments,
                    },
                },
            }
            if request.command == "find"
            else {"status": "ok", "observation": {"status": "ok"}}
        )
        return SimpleNamespace(ok=True, result=result, error=None)

    client = SimpleNamespace(
        commands={"find", "type"},
        process=process,
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="agent",
    )

    _ = server._call_tool(
        1,
        {
            "name": "find",
            "arguments": {
                "query": {"name": "/ports", "role": "button"},
                "scope": "current_window",
            },
        },
    )
    reply = server._call_tool(
        2,
        {"name": "type", "arguments": type_arguments},
    )

    assert reply["result"].get("isError") is not True
    projected = _result_payload(reply)
    assert projected["next"] == {
        "command": "find",
        "arguments": find_arguments,
    }
    assert projected["postcondition"] == {
        "continuation_available": True,
        "requires_exact_next_replay": True,
        "additional_find_required": True,
        "prior_continuation_completed": True,
        "verified": False,
        "requires_additional_observation": False,
        "checks": [],
    }


def test_agent_cold_brief_projection_promotes_target_selection_next() -> None:
    next_request = {
        "command": "find",
        "arguments": {
            "query": {"name": "Agent workspace input", "role": "edit"},
            "scope": "workspace",
            "fresh": True,
        },
        "reason": "resolve one native target before attachment",
    }
    raw = {
        "schema": "vtcu.workspace_brief/2",
        "router": {
            "active_platform": None,
            "target_selection_gate": {"default_next": next_request},
        },
    }

    # A workspace brief is a federated router's; only a federated catalog
    # serves its `scope: workspace`, so that is the surface it projects on.
    from src.mcp_server import TOOL_DEFS
    from src.mcp_surface import agent_tool_definitions

    federated_tools = {
        tool["name"]: tool["inputSchema"]
        for tool in agent_tool_definitions(TOOL_DEFS, federated=True)
    }
    projected = _project_agent_result("brief", raw, tools=federated_tools)

    assert next(iter(projected)) == "next"
    assert projected["next"] == next_request
    assert projected["postcondition"] == {
        "continuation_available": True,
        "requires_exact_next_replay": True,
    }
    assert "next" not in raw
    # A single-platform catalog serves no workspace: nothing to promote.
    assert "next" not in _project_agent_result("brief", raw)


def test_agent_attach_projection_omits_competing_observation() -> None:
    next_request = {
        "command": "brief",
        "arguments": {"navigation": {"fresh": True}},
        "reason": "orient to the newly attached workspace",
    }
    raw = {
        "status": "ok",
        "platform": "wslg",
        "next": next_request,
        "observation": {"status": "ok"},
    }

    projected = _project_agent_result("attach", raw)

    assert next(iter(projected)) == "next"
    assert projected["next"] == next_request
    assert projected["postcondition"] == {
        "continuation_available": True,
        "requires_exact_next_replay": True,
        # This shape drops the observation, so it must not claim one.
        "observation_included": False,
        "requires_observe": True,
    }
    assert "observation" not in projected
    assert raw["observation"] == {"status": "ok"}


def test_agent_failed_expectation_sets_tool_error() -> None:
    response = SimpleNamespace(
        ok=True,
        result={
            "status": "ok",
            "outcome": "applied",
            "expectations": {
                "expectations_met": False,
                "results": [
                    {
                        "expectation": "text_added: 1",
                        "met": False,
                        "actual": [],
                    }
                ],
            },
        },
        error=None,
    )
    client = SimpleNamespace(
        commands=set(),
        process=lambda _request: response,
        close=lambda: None,
    )
    server = McpSessionServer(client, tool_surface="agent")

    reply = server._call_tool(
        1,
        {
            "name": "act",
            "arguments": {
                "action": {"type": "press_key", "key": "1"},
                "expect": {"text_added": "1"},
            },
        },
    )

    assert reply["result"]["isError"] is True
    projected = _result_payload(reply)
    assert projected["status"] == "error"
    assert projected["runner_status"] == "ok"
    assert projected["postcondition"]["verified"] is False
    assert projected["postcondition"]["checks"] == [{"expectation": "text_added: 1", "met": False}]
    assert projected["postcondition"]["mutation_outcome"] == "applied"
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["next"]["command"] == "observe"
    assert projected["next"]["arguments"] == {"verbosity": "compact"}


def test_agent_windows_projection_separates_selection_from_continuation() -> None:
    projected = _project_agent_result(
        "windows",
        {
            "status": "ok",
            "windows": [
                {
                    "platform": "wslg",
                    "title": "VulcansTrace",
                    "attach": {
                        "platform": "wslg",
                        "window_id": "6291471",
                    },
                }
            ],
            "next": {
                "command": "find",
                "scope": "workspace",
                "conditional_attach": {
                    "choose": "windows[].attach",
                },
            },
        },
    )

    assert "next" not in projected
    assert projected["selection_guidance"]["command"] == "find"
    assert projected["postcondition"] == {
        "inventory_complete": True,
        "continuation_available": False,
        "requires_task_bound_selection": True,
        "exact_attach_candidate_count": 1,
    }
    assert projected["windows"][0]["attach"] == {
        "platform": "wslg",
        "window_id": "6291471",
    }


def test_agent_windows_projection_excludes_excluded_rows_from_candidate_count() -> None:
    projected = _project_agent_result(
        "windows",
        {
            "status": "ok",
            "windows": [
                {"platform": "wslg", "title": "VulcansTrace", "selection": "candidate",
                 "attach": {"platform": "wslg", "window_id": "1"}},
                {"platform": "windows", "title": "VulcansTrace (Ubuntu-26.04)",
                 "kind": "wslg_mirror", "selection": "excluded",
                 "attach": {"platform": "windows", "hwnd": "2"}},
                {"platform": "windows", "title": "Taskbar", "kind": "desktop_shell",
                 "selection": "excluded",
                 "attach": {"platform": "windows", "hwnd": "3"}},
            ],
            "next": {"command": "find", "scope": "workspace"},
        },
    )

    assert projected["postcondition"]["exact_attach_candidate_count"] == 1
    assert [row["selection"] for row in projected["windows"]] == [
        "candidate", "excluded", "excluded",
    ]


def test_agent_find_projection_marks_definitive_results_complete() -> None:
    for status in ("visible", "resolved", "absent"):
        raw = {
            "schema": "vtcu.deep_find/1",
            "status": status,
            "matches": [] if status == "absent" else [{"state": status}],
            "next": None,
        }

        projected = _project_agent_result("find", raw)

        assert list(projected)[:2] == ["next", "postcondition"]
        assert projected["next"] is None
        assert projected["postcondition"] == {
            "query_complete": True,
            "query_outcome": status,
            "verified": True,
            "continuation_available": False,
            "requires_exact_next_replay": False,
            "additional_find_required": False,
            **(
                {
                    "verified_absent": True,
                    "search_complete": True,
                }
                if status == "absent"
                else {}
            ),
        }
        assert "postcondition" not in raw
        assert len(
            json.dumps(projected, ensure_ascii=False).encode("utf-8")
        ) < 1_024


def _near_miss(name: str, tokens: list[str]) -> dict:
    return {
        "observed": {"name": name, "role": "button", "automation_id": ""},
        "platform": "wslg",
        "identity": "4194319",
        "shared_tokens": tokens,
        "state": "other_window",
    }


def test_agent_absent_find_projection_keeps_near_misses_and_names_one_exact_query() -> None:
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "absent",
        "matches": [],
        "next": None,
        "near_misses": [_near_miss("Commands \u2014 command help", ["command"])],
    }

    projected = _project_agent_result("find", raw)

    assert projected["next"] is None
    assert projected["near_misses"] == raw["near_misses"]
    assert projected["postcondition"]["verified_absent"] is True
    assert projected["postcondition"]["near_miss_exact_query"] == {
        "name": "Commands \u2014 command help",
        "role": "button",
    }


def test_agent_absent_find_projection_omits_exact_query_unless_exactly_one() -> None:
    for near in ([], [_near_miss("A command", ["command"]), _near_miss("B command", ["command"])]):
        raw = {
            "schema": "vtcu.deep_find/1",
            "status": "absent",
            "matches": [],
            "next": None,
            "near_misses": near,
        }

        projected = _project_agent_result("find", raw)

        assert projected["near_misses"] == near
        assert "near_miss_exact_query" not in projected["postcondition"]

def _searched(platform: str, *, ocr: bool, reason: str | None = None, status: str = "searched") -> dict:
    return {
        "platform": platform,
        "identity": "1",
        "generation": 1,
        "current": True,
        "provider_revision": None,
        "provider_reads": 0,
        "freshness": "retained_current",
        "complete": True,
        "status": status,
        "match_count": 0,
        "realization": None,
        "coverage": {"tree": True, "ocr": ocr, "ocr_reason": reason},
    }


def test_agent_absent_find_projection_flags_unsearched_screen_text() -> None:
    """Absent for a name query when no searched lane read screen
    text is a tree verdict and says so."""
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "absent",
        "query": {"name": "PROC-001"},
        "matches": [],
        "next": None,
        "near_misses": [],
        "searched_windows": [_searched("wslg", ocr=False, reason="RapidOCR is required")],
    }

    projected = _project_agent_result("find", raw)

    assert projected["postcondition"]["verified_absent"] is True
    assert projected["postcondition"]["screen_text_unsearched"] is True
    assert projected["searched_windows"][0]["coverage"]["ocr"] is False


def test_agent_absent_find_projection_refuses_to_verify_absence_over_truncated_text() -> None:
    """A bounded-prefix tree read cannot verify absence.

    Measured model-free on a 240-step runbook in FeatherPad: the provider
    read the first 500 characters of the document node, `find` compared the
    query against that prefix, and the payload still said `verified_absent`
    and `search_complete` for a line the buffer really holds.
    """
    window = _searched("wslg", ocr=False, reason="no_text_recognized")
    window["coverage"]["tree_text_truncated"] = True
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "absent",
        "query": {"name": "Step 196: escalate to the on-call engineer after 15 minutes."},
        "matches": [],
        "next": None,
        "near_misses": [],
        "searched_windows": [window],
    }

    projected = _project_agent_result("find", raw)
    postcondition = projected["postcondition"]

    assert projected["status"] == "absent"
    assert postcondition["verified_absent"] is False
    assert postcondition["search_complete"] is False
    assert postcondition["verified"] is False
    assert postcondition["tree_text_truncated_unsearched"] is True


def test_agent_absent_find_projection_omits_flag_when_any_lane_read_screen_text() -> None:
    for windows in (
        [_searched("wslg", ocr=True)],
        [_searched("wslg", ocr=False, reason="x"), _searched("windows", ocr=True)],
    ):
        raw = {
            "schema": "vtcu.deep_find/1",
            "status": "absent",
            "query": {"name": "PROC-001"},
            "matches": [],
            "next": None,
            "near_misses": [],
            "searched_windows": windows,
        }
        projected = _project_agent_result("find", raw)
        assert "screen_text_unsearched" not in projected["postcondition"]


def test_agent_absent_find_projection_omits_flag_for_role_only_query() -> None:
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "absent",
        "query": {"role": "button", "within": "Nowhere"},
        "matches": [],
        "next": None,
        "near_misses": [],
        "searched_windows": [_searched("wslg", ocr=False, reason="x")],
    }
    projected = _project_agent_result("find", raw)
    assert "screen_text_unsearched" not in projected["postcondition"]


def test_named_find_miss_flags_native_catalog_unsearched_only_on_compositor_surface(tmp_path) -> None:
    """Two fresh agents read a named
    absent/inconclusive as "no such command" although the window root's
    native catalog (win.open) was never searched. The flag rides the opt-in
    surface; a role-only miss and a hit stay unflagged; default is untouched."""
    from src.mcp_agent_results import _mark_native_actions_unsearched

    def miss(status, query, next=None, tools=None):
        raw = {
            "schema": "vtcu.deep_find/1", "status": status, "query": query,
            "matches": [], "next": next, "near_misses": [],
            "searched_windows": [_searched("wslg", ocr=True)],
        }
        projected = _project_agent_result("find", raw, tools=tools)
        _mark_native_actions_unsearched(projected, tools=tools)
        return projected

    absent = miss("absent", {"name": "Open"})
    assert absent["postcondition"]["native_actions_unsearched"] is True
    # The route rides in the reply as an operation,
    # not only in the initialize paragraph, and never displaces a next the
    # find already proposed.
    assert absent["next"]["command"] == "compositor_windows"
    # The catalog route needs an AT-SPI root the
    # compositor publishes, so the advice states that precondition and names
    # the menu route for the toolkits (Qt) that publish none. Advising
    # compositor_actions unconditionally cost two calls and
    # ended in a11y_binding_unavailable.
    for reason in (
        absent["next"]["reason"],
        miss("inconclusive", {"name": "Open"})["next"]["reason"],
    ):
        assert "compositor_windows" in reason
        assert "a11y_address" in reason
        assert "compositor_actions reads" in reason
        assert "menu item" in reason
    proposed = {"command": "brief", "arguments": {}, "reason": "orient"}
    assert miss("absent", {"name": "Open"}, next=proposed)["next"] == proposed
    unflagged = miss("absent", {"role": "button", "index": 2})
    assert "native_actions_unsearched" not in unflagged["postcondition"]
    assert unflagged.get("next") is None
    assert "native_actions_unsearched" not in miss("visible", {"name": "Open"})["postcondition"]

    default = McpSessionServer(_session(tmp_path), tool_surface="agent")
    opted = McpSessionServer(
        _session(tmp_path), tool_surface="agent",
        reference_journal_directory=tmp_path, compositor_tools=True,
    )
    sentence = "never a window's native command catalog"
    assert default._instructions == _AGENT_DEFAULT_INSTRUCTIONS
    assert sentence not in default._instructions
    assert sentence in opted._instructions

    # Route-advice rank 2: the payload clause was repaired but the
    # opt-in prose and the tool description still named the catalog route with
    # no precondition, and 3 of the 5 recorded Qt dead ends were self-initiated
    # with no prior native_actions_unsearched flag. Both surfaces must state
    # what compositor_actions needs.
    for surface in (opted._instructions,
                    next(t["description"] for t in opted._tool_defs
                         if t["name"] == "compositor_actions")):
        assert "a11y_address" in surface
        assert "null" in surface
        assert "menu" in surface

    # The route it writes is a whole request exactly where the compositor
    # tools are exposed, and the replay flags say so on each surface.
    on_opted = miss("absent", {"name": "Open"}, tools=opted._tool_schemas)["postcondition"]
    assert (on_opted["continuation_available"], on_opted["requires_exact_next_replay"]) == (True, True)
    on_default = miss("absent", {"name": "Open"}, tools=default._tool_schemas)["postcondition"]
    assert (on_default["continuation_available"], on_default["next_requires"]) == (False, ["available_tool"])
    # The server hands its projection its own exposed tools: served through
    # the opt-in surface, the find miss's catalog route is a whole request.
    with patch("src.vision.ocr.list_text", return_value=[]):
        opted._call_tool(1, {"name": "observe", "arguments": {}})
        served = _result_payload(opted._call_tool(2, {"name": "find", "arguments": {
            "query": {"name": "Open"}, "scope": "current_window"}}))
    assert served["next"]["command"] == "compositor_windows"
    assert (served["postcondition"]["native_actions_unsearched"],
            served["postcondition"]["requires_exact_next_replay"]) == (True, True)


def test_instructed_cold_find_scope_is_one_this_session_serves(tmp_path) -> None:
    """INSTRUCTIONS told every
    session to open with `find scope='workspace'`, which only a federated
    session serves - `find` gates scope to current_window/active_platform
    and refuses `unsupported_scope` otherwise, and the find schema in this
    same module already said so. 15 of 20 recorded lanes hit that refusal,
    10 of them on call 1. The instructed cold scope must be one the session
    can answer."""
    local = McpSessionServer(_session(tmp_path), tool_surface="agent")
    federated = McpSessionServer(
        _session(tmp_path), tool_surface="agent", federated=True,
    )
    # The behavioural contract, asserted before any new symbol is imported
    # so this fails on the old build for the right reason.
    assert "scope='active_platform'" in local._instructions
    assert "scope='workspace'" not in local._instructions
    assert "scope='workspace'" in federated._instructions

    from src.mcp_server import _LOCAL_COLD_SELECTION, _FEDERATED_COLD_SELECTION

    assert _FEDERATED_COLD_SELECTION not in local._instructions
    assert _LOCAL_COLD_SELECTION not in federated._instructions



def test_agent_find_projection_keeps_match_window() -> None:
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "ambiguous",
        "partial": "multiple_windows_ambiguous",
        "query": {"name": "Agent"},
        "next": None,
        "matches": [
            {"handle": None, "state": "visible", "ancestor_path": [], "rank": 1, "observed": {"name": "Agent", "role": "list item", "automation_id": ""}, "window": {"platform": "wslg", "identity": "4194319"}},
            {"handle": None, "state": "other_window", "ancestor_path": [], "rank": 2, "observed": {"name": "Open in Agents Window", "role": "ButtonControl", "automation_id": ""}, "window": {"platform": "windows", "identity": "132376"}},
        ],
        "searched_windows": [],
    }
    projected = _project_agent_result("find", raw)
    assert [m["window"]["platform"] for m in projected["matches"]] == ["wslg", "windows"]



def test_agent_ambiguous_find_projection_names_population_filter() -> None:
    """A role-only find that hit the result cap inside
    a registered filter-driven population tells the agent where to type."""
    discovery = {
        "registration": "vulcanstrace.agent_command_help/1",
        "population": {"state": "virtualized", "registration": "vulcanstrace.agent_command_help/1", "query": {"name": "Agent command palette results", "role": "list"}},
        "filter_query": {"name": "Search Agent commands", "role": "edit"},
    }
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "ambiguous",
        "partial": "ambiguity_cap_reached",
        "matches_total": 21,
        "matches": [{"handle": {"handle_id": "h"}, "state": "visible", "rank": 1}],
        "searched_windows": [{"platform": "wslg", "identity": "4194319", "current": True, "discovery": discovery}],
        "next": None,
    }

    projected = _project_agent_result("find", raw)

    assert projected["next"] is None
    assert projected["postcondition"]["ambiguity_preserved"] is True
    assert projected["postcondition"]["population_filter_query"] == discovery["filter_query"]
    assert projected["postcondition"]["population_registration"] == discovery["registration"]
    assert projected["matches"][0]["handle"] == {"handle_id": "h"}

    # Without the cap, or outside a registered population, no hint.
    for raw_variant in (
        {**raw, "partial": None},
        {**raw, "searched_windows": [{"platform": "wslg", "identity": "4194319", "current": True}]},
    ):
        projected = _project_agent_result("find", raw_variant)
        assert "population_filter_query" not in projected["postcondition"]


def test_agent_capped_find_projection_reports_the_enumeration_receipt() -> None:
    """A role-only find capped at
    two must say how many matched and exactly which ``query.index`` values
    remain (two agents read the 1-based ``rank`` and resumed at 3),
    and must never look like a ``max_results`` budget limit."""
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "ambiguous",
        "partial": "ambiguity_cap_reached",
        "matches_total": 9,
        "query": {"role": "text", "within": "Agent conversation"},
        "budget": {"max_results": 50, "max_bytes": 32768, "truncated": True, "actual_bytes": 1},
        "matches": [
            {"handle": {"handle_id": "h0"}, "state": "visible", "rank": 1, "index": 0},
            {"handle": {"handle_id": "h1"}, "state": "visible", "rank": 2, "index": 1},
        ],
        "searched_windows": [{"platform": "wslg", "identity": "4194319", "current": True}],
        "next": None,
    }

    projected = _project_agent_result("find", raw)

    assert projected["partial"] == "ambiguity_cap_reached"
    assert projected["matches_total"] == 9
    assert projected["matches_truncated"] is True
    assert projected["postcondition"]["enumeration"] == {"shown": 2, "total": 9, "remaining_indexes": [2, 3, 4, 5, 6, 7, 8]}
    assert [row["index"] for row in projected["matches"]] == [0, 1]

    # A real budget limit is not an enumeration receipt.
    limited = _project_agent_result("find", {**raw, "status": "inconclusive", "partial": "result_limit_reached", "matches_total": None})
    assert "enumeration" not in limited["postcondition"]


def test_agent_find_projection_keeps_nondefinitive_results_incomplete() -> None:
    for status in ("blocked", "inconclusive", "error"):
        raw = {
            "schema": "vtcu.deep_find/1",
            "status": status,
            "matches": [],
            "next": None,
        }

        projected = _project_agent_result("find", raw)

        assert projected["next"] is None
        assert projected["postcondition"] == {
            "query_complete": False,
            "query_outcome": status,
            "verified": False,
            "continuation_available": False,
            "requires_exact_next_replay": False,
            "completion_blocker": f"find_{status}",
        }


def test_full_surface_preserves_raw_definitive_find_result() -> None:
    raw = {
        "schema": "vtcu.deep_find/1",
        "status": "absent",
        "matches": [],
        "next": None,
    }
    client = SimpleNamespace(
        commands={"find"},
        process=lambda request: SimpleNamespace(
            ok=True,
            result=raw,
            error=None,
        ),
        close=lambda: None,
    )
    server = McpSessionServer(
        cast(DesktopClient, cast(object, client)),
        tool_surface="full",
    )

    response = server._call_tool(
        1,
        {
            "name": "find",
            "arguments": {"query": {"name": "Definitely absent"}},
        },
    )

    assert _result_payload(response) == raw


def test_agent_find_projection_marks_ambiguity_complete() -> None:
    projected = _project_agent_result(
        "find",
        {
            "schema": "vtcu.deep_find/1",
            "status": "ambiguous",
            "matches": [{"state": "visible"}, {"state": "visible"}],
            "next": None,
        },
    )

    assert projected["postcondition"] == {
        "query_complete": True,
        "query_outcome": "ambiguous",
        "verified": True,
        "continuation_available": False,
        "requires_exact_next_replay": False,
        "additional_find_required": False,
        "ambiguity_preserved": True,
        "dispatch_performed": False,
        "selection_required": True,
    }




def test_agent_result_surfaces_verified_postcondition_without_actual_dump() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "expectations": {
            "expectations_met": True,
            "results": [
                {
                    "expectation": ("control_removed: Discard result set confirmation"),
                    "met": True,
                    "actual": ["tree:confirmation", "tree:keep-result"],
                }
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["postcondition"] == {
        "verified": True,
        "requires_additional_observation": False,
        "checks": [
            {
                "expectation": ("control_removed: Discard result set confirmation"),
                "met": True,
            }
        ],
        "mutation_outcome": "applied",
        "retry_allowed": False,
        "terminal": False,
    }
    assert projected["expectations"]["actuals_in"] == "session trace"
    assert "actual" not in projected["expectations"]["results"][0]
    assert raw["expectations"]["results"][0]["actual"] == [
        "tree:confirmation",
        "tree:keep-result",
    ]


def test_agent_blocker_recovery_projects_source_verified_removal() -> None:
    raw = {
        "status": "ok",
        "outcome": "applied",
        "expectation_authority": {
            "source": "handle_revalidation.blocker.recovery",
            "recovery_label": "Keep result set",
            "requested_expectation_superseded": True,
        },
        "expectations": {
            "expectations_met": True,
            "results": [
                {
                    "expectation": ("control_removed: Discard result set confirmation"),
                    "met": True,
                    "actual": ["tree:keep-result"],
                }
            ],
        },
    }

    projected = _project_agent_result("act", raw)

    assert projected["postcondition"] == {
        "verified": True,
        "requires_additional_observation": False,
        "checks": [
            {
                "expectation": ("control_removed: Discard result set confirmation"),
                "met": True,
            }
        ],
        "mutation_outcome": "applied",
        "retry_allowed": False,
        "terminal": False,
    }
    assert projected["expectation_authority"] == {
        "source": "handle_revalidation.blocker.recovery",
        "recovery_label": "Keep result set",
        "requested_expectation_superseded": True,
    }


def test_agent_mission_result_exposes_success_claim_eligibility() -> None:
    raw = {
        "status": "completed",
        "mission_outcome": "unknown",
        "task_outcome": "unknown",
        "cleanup_outcome": "verified",
    }

    projected = _project_agent_result("mission_run", raw)

    assert projected["postcondition"] == {
        "verified": False,
        "claim_success_allowed": False,
        "claim_blocker": "mission_not_verified",
        "task_effect_step_count": 0,
        "terminal": True,
        "retry_allowed": False,
        "mission_outcome": "unknown",
        "task_outcome": "unknown",
        "cleanup_outcome": "verified",
    }
    assert raw == {
        "status": "completed",
        "mission_outcome": "unknown",
        "task_outcome": "unknown",
        "cleanup_outcome": "verified",
    }


def test_agent_terminal_mission_projection_prioritizes_claim_blocker() -> None:
    projected = _project_agent_result(
        "mission_run",
        {
            "status": "completed",
            "mission_outcome": "ambiguous",
            "task_outcome": "unknown",
            "cleanup_outcome": "verified",
        },
    )

    assert next(iter(projected)) == "status"
    assert projected["postcondition"]["claim_success_allowed"] is False
    assert projected["postcondition"]["terminal"] is True
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["postcondition"]["mission_outcome"] == "ambiguous"
    assert projected["status"] == "error"
    assert projected["runner_status"] == "completed"


def test_agent_navigation_only_mission_cannot_claim_task_success() -> None:
    raw = {
        "status": "completed",
        "mission_outcome": "verified",
        "task_outcome": "verified",
        "cleanup_outcome": "verified",
        "task_steps": [
            {"command": "attach", "mutation": True},
            {"command": "find", "mutation": False},
            {"command": "attach", "mutation": True},
        ],
    }

    projected = _project_agent_result("mission_run", raw)

    assert projected["postcondition"] == {
        "verified": True,
        "claim_success_allowed": False,
        "claim_blocker": "no_verified_task_effect",
        "task_effect_step_count": 0,
        "terminal": False,
        "retry_allowed": None,
        "mission_outcome": "verified",
        "task_outcome": "verified",
        "cleanup_outcome": "verified",
    }


def test_agent_effectful_mission_can_claim_task_success() -> None:
    raw = {
        "status": "completed",
        "mission_outcome": "verified",
        "task_outcome": "verified",
        "cleanup_outcome": "verified",
        "task_steps": [
            {"command": "attach", "mutation": True},
            {"command": "perform", "mutation": True},
            {"command": "attach", "mutation": True},
        ],
    }

    projected = _project_agent_result("mission_run", raw)

    assert projected["postcondition"]["claim_success_allowed"] is True
    assert projected["postcondition"]["claim_blocker"] is None
    assert projected["postcondition"]["task_effect_step_count"] == 1
    assert projected["postcondition"]["retry_allowed"] is False


def test_mcp_cli_defaults_to_agent_surface_with_full_opt_in() -> None:
    from src.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["mcp", "--mode", "best_effort"]).full_tool_surface is False
    assert (
        parser.parse_args(["mcp", "--mode", "best_effort", "--full-tool-surface"]).full_tool_surface
        is True
    )


def test_mcp_agent_surface_omits_unrequested_direct_image(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(_call("observe") + "\n")
    output_stream = io.StringIO()
    with patch("src.vision.ocr.list_text", return_value=[]):
        McpSessionServer(session, tool_surface="agent").serve(
            input_stream,
            output_stream,
        )
    (response,) = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert [block["type"] for block in response["result"]["content"]] == ["text"]


def test_mcp_agent_surface_blocks_requested_direct_observe_image(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(_call("observe", {"include_screenshot": True}) + "\n")
    output_stream = io.StringIO()
    with patch("src.vision.ocr.list_text", return_value=[]):
        McpSessionServer(session, tool_surface="agent").serve(
            input_stream,
            output_stream,
        )
    (response,) = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert [block["type"] for block in response["result"]["content"]] == ["text"]


@pytest.mark.parametrize("tool_name", ["observe", "act"])
def test_agent_popup_pixels_survive_host_path_projection(tmp_path, tool_name):
    import base64

    session = _session(tmp_path)
    image = tmp_path / "popup.png"
    image.write_bytes(b"receipt-scoped-popup-pixels")
    popup = {
        "status": "ok",
        "capture_id": "popup_capture_0123456789abcdef0123456789abcdef",
        "receipt": {"parent_native_id": "0x100", "popup_native_id": "0x200"},
        "capture": {"coordinate_space": "window_pixels"},
        "files": {"popup_image": str(image)},
    }
    with (
        patch("src.vision.ocr.list_text", return_value=[]),
        patch.object(session, "_capture_popup_evidence", return_value=popup),
    ):
        session.observe(label="initial")
        arguments = {"mode": "best_effort", "action": {"type": "screenshot"}} if tool_name == "act" else {}
        (response,) = _serve(
            session, _call(tool_name, arguments), tool_surface="agent"
        )

    result = response["result"]
    images = [block for block in result["content"] if block["type"] == "image"]
    assert [base64.b64decode(block["data"]) for block in images] == [image.read_bytes()]
    assert str(tmp_path) not in json.dumps(result)
    assert result["_meta"]["popup_capture"]["receipt"]["popup_native_id"] == "0x200"
    assert result["_meta"]["popup_capture"]["capture_id"] == popup["capture_id"]
    payload = _result_payload(response)
    observation = payload if tool_name == "observe" else payload["observation"]
    assert observation["popup_capture"]["capture_id"] == popup["capture_id"]


def test_mcp_agent_surface_strips_host_paths_but_keeps_requested_act_image(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        (observe_response, act_response) = _serve(
            session,
            _call("observe"),
            _call(
                "act",
                {"mode": "best_effort", "action": {"type": "screenshot"}, "include_screenshot": True},
            ),
            tool_surface="agent",
        )

    observed = _result_payload(observe_response)
    assert "output" not in observed and "screenshot" not in observed
    assert "scene" not in observed and "brief" not in observed
    assert "host_artifacts" in observed
    assert str(tmp_path) not in json.dumps(observed)

    acted = _result_payload(act_response)
    assert str(tmp_path) not in json.dumps(acted)
    assert "screenshot" not in (acted.get("observation") or {})
    image_blocks = [
        block for block in act_response["result"]["content"] if block["type"] == "image"
    ]
    assert len(image_blocks) == 1


def test_agent_projection_strips_nested_host_paths_and_keeps_contract_paths():
    """A host path under any nesting (round-10 `event_stream.journal.path`)
    is stripped; a contract ``path`` such as ``refusal.path`` is not."""
    from src.mcp_agent_results import _strip_host_artifacts

    projected = _strip_host_artifacts(
        {
            "status": "ok",
            "event_stream": {
                "journal": {"path": "/home/op/state/session/events.jsonl", "rotations": 0}
            },
            "windows": [{"trace": r"C:\Users\op\trace.json", "hwnd": "1"}],
            "refusal": {"code": "scene_revision_drift", "path": "handle.authority.scene_revision"},
        }
    )
    assert "path" not in projected["event_stream"]["journal"]
    assert projected["event_stream"]["journal"]["rotations"] == 0
    assert "trace" not in projected["windows"][0]
    assert projected["refusal"]["path"] == "handle.authority.scene_revision"
    assert "host_artifacts" in projected
    assert "/home/" not in json.dumps(projected) and "Users" not in json.dumps(projected)

def test_agent_projection_types_argument_validation_as_never_dispatched():
    """A misshaped `act` request stopped a budgeted run: the schema refusal
    reported mutation_outcome 'unknown' with terminal true, so a harness
    honouring terminal ended the task on a caller typo that never reached
    the desktop."""
    from src.mcp_agent_results import _project_agent_result

    refused = _project_agent_result(
        "act",
        {
            "status": "error",
            "error": "Action is missing a string 'type'",
            "error_type": "ScriptError",
        },
    )["postcondition"]
    assert refused["mutation_outcome"] == "not_applied"
    assert refused["retry_allowed"] is True
    assert refused["terminal"] is False

    # An unclassified failure may have reached the desktop: stay conservative.
    opaque = _project_agent_result(
        "act",
        {"status": "error", "error": "backend RPC timeout during value write"},
    )["postcondition"]
    assert opaque["mutation_outcome"] == "unknown"
    assert opaque["terminal"] is True

    # Validation that somehow carried dispatch evidence keeps the doubt.
    dispatched = _project_agent_result(
        "act",
        {
            "status": "error",
            "error": "Action is missing a string 'type'",
            "error_type": "ScriptError",
            "trace_entry": {"action": "click"},
        },
    )["postcondition"]
    assert dispatched["mutation_outcome"] == "unknown"


def test_agent_projection_types_federated_platform_guards_as_never_dispatched():
    """A federated guard that refuses before any child dispatch latched a
    terminal stop, and the stop then refused the route the tool itself named.

    Verbatim from a live lane, calls 31-33: an
    `act` after the attached window closed was answered
    `ActivePlatformRequired` - the first statement of
    `FederatedDesktopClient._target`, so no child dispatch can exist - yet it
    was journalled `mutation_outcome: unknown`, `terminal: true`. The next
    `find` answered `other_window` and advertised `next: attach`, and that
    `attach` came back `task_stopped`. The lane ended with 26 calls and 1200
    seconds unspent.
    """
    from src.mcp_agent_results import _project_agent_result

    refused = _project_agent_result(
        "act",
        {
            "status": "error",
            "active_platform": None,
            "federated_session": True,
            "error": "attach a platform-qualified window before targeted commands",
            "error_type": "ActivePlatformRequired",
        },
    )["postcondition"]
    assert refused["mutation_outcome"] == "not_applied"
    assert refused["terminal"] is False
    assert refused.get("claim_blocker") != "mutation_outcome_unknown"

    # The handle-platform guard sits in the same pre-dispatch block.
    drifted = _project_agent_result(
        "type",
        {
            "status": "error",
            "error": "semantic handle platform does not match the active child",
            "error_type": "SemanticHandleRefused",
        },
    )["postcondition"]
    assert drifted["mutation_outcome"] == "not_applied"
    assert drifted["terminal"] is False

    # Dispatch evidence still wins: if one of these is ever raised after a
    # child ran, the doubt stands.
    dispatched = _project_agent_result(
        "act",
        {
            "status": "error",
            "error": "attach a platform-qualified window before targeted commands",
            "error_type": "ActivePlatformRequired",
            "effects": {"windows_changed": True},
        },
    )["postcondition"]
    assert dispatched["mutation_outcome"] == "unknown"
    assert dispatched["terminal"] is True


def test_mcp_agent_surface_strips_host_paths_from_attach(tmp_path):
    """A cold start's first response carried every capture path plus the
    operator's home directory, and attach is the one call every session
    makes first."""
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        (response,) = _serve(
            session,
            _call("attach", {"mode": "best_effort", "window_id": "1"}),
            tool_surface="agent",
        )

    attached = _result_payload(response)
    assert str(tmp_path) not in json.dumps(attached)
    observation = attached.get("observation") or {}
    assert "screenshot" not in observation and "brief" not in observation
    assert "candidates" not in observation and "proposals" not in observation


def test_a_correctable_request_refusal_is_not_terminal():
    """A fresh agent sent a handle-bound act that also carried 'query'.
    The refusal named the conflicting field, then reported terminal with
    retry_allowed false - telling it to abandon a one-field mistake."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "act",
        {
            "status": "refused",
            "outcome": "not_applied",
            "error": "invalid_request",
            "refusal": {
                "code": "invalid_request",
                "path": "request.action.handle",
                "message": "handle-bound act cannot carry alternate target locators",
                "conflicting_fields": ["query"],
            },
        },
    )

    postcondition = projected["postcondition"]
    assert postcondition["mutation_outcome"] == "not_applied"
    assert postcondition["retry_allowed"] is True
    assert postcondition["terminal"] is False
    assert postcondition["claim_blocker"] == "invalid_request"


def test_a_state_refusal_asks_for_a_fresh_target_without_ending_the_task():
    """Retrying a drifted target unchanged cannot work, so retry_allowed is
    False and requires_fresh_target says what to do instead. That is the
    whole signal: the refusal dispatched nothing, so the desktop is
    untouched and the task is not over. Calling it terminal made a fresh
    agent stop on a re-observable condition."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "act",
        {
            "status": "refused",
            "outcome": "not_applied",
            "error": "scene_revision_drift",
            "refusal": {"code": "scene_revision_drift", "path": "action.target"},
        },
    )

    postcondition = projected["postcondition"]
    assert postcondition["retry_allowed"] is False
    assert postcondition["terminal"] is False
    assert postcondition["requires_fresh_target"] is True


def test_a_refusal_that_omits_dispatched_is_still_not_terminal():
    """Most refusal builders omit ``dispatched`` rather than writing False.
    Demanding a literal False left handle-authority refusals terminal, so
    an agent that had just been told which addressing to use instead
    obeyed the stop and spent its remaining budget on empty waits."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "type",
        {
            "status": "refused",
            "outcome": "not_applied",
            "error": "handle_authority_unavailable",
            "refusal": {
                "code": "handle_authority_unavailable",
                "path": "handle.authority.window.identity",
                "message": "address controls by 'target' or by 'query'",
            },
        },
    )

    assert "dispatched" not in projected
    assert projected["postcondition"]["terminal"] is False
    assert projected["postcondition"]["retry_allowed"] is False


def test_the_finalizer_overrides_a_builder_that_contradicts_itself():
    """One place decides terminality. A builder asserting ``terminal: True``
    beside ``dispatched: False`` states a contradiction, and deferring to
    it is how the target-reference refusal stayed wrong."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "act",
        {
            "status": "refused",
            "outcome": "not_applied",
            "dispatched": False,
            "error": "some_future_refusal",
            "refusal": {"code": "some_future_refusal", "path": "action.target"},
            "postcondition": {"terminal": True},
        },
    )

    assert projected["postcondition"]["terminal"] is False


def test_an_uncertain_outcome_stays_terminal_whatever_the_builder_says():
    """The one case that outranks "nothing dispatched": an unknown outcome
    means the desktop may have changed and nobody can say how. That is
    uncertainty about the world, which is what terminal is for."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "act",
        {
            "status": "error",
            "outcome": "unknown",
            "error": "input_uncertain",
        },
    )

    assert projected["postcondition"]["terminal"] is True
    assert projected["postcondition"]["retry_allowed"] is False


def test_a_refusal_that_never_dispatched_is_not_terminal():
    """Terminality is about the world, not the request. A stale reference
    cannot be replayed - but the desktop is untouched, so the session can
    re-observe and continue; reporting terminal ended a lane that had 27
    calls left."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "act",
        {
            "status": "refused",
            "outcome": "not_applied",
            "error": "target_reference_unknown",
            "dispatched": False,
            "refusal": {"code": "target_reference_unknown", "path": "action.handle"},
        },
    )

    postcondition = projected["postcondition"]
    # Replaying this exact call still cannot work.
    assert postcondition["retry_allowed"] is False
    assert postcondition["terminal"] is False


def test_close_receipt_drops_what_a_closed_session_cannot_use():
    """close was the largest call of a measured round - 17.2 KB, 9.5 KB of
    it a static capability matrix - delivered as the session ended."""
    from src.mcp_agent_results import _project_agent_result

    raw = {
        "closing": True,
        "status": {
            "observations": 11,
            "selector_count": 0,
            "session_generation": "4e2695bf",
            "capabilities": {"runtime": ["x" * 4000]},
            "runtime_provenance": {"module_sha256": {"a": "b" * 64}},
            "trace": "/home/operator/state/session/session.jsonl",
            "known_windows": [{"window_id": "1"}],
        },
    }

    projected = _project_agent_result("close", raw)

    status = projected["status"]
    assert status["observations"] == 11
    assert status["session_generation"] == "4e2695bf"
    assert "capabilities" not in status
    assert "capabilities" in status["omitted_fields"]
    assert "runtime_provenance" in status["omitted_fields"]
    # The operator's home directory is not agent-readable anywhere else.
    assert "/home/operator" not in json.dumps(projected)
    # The top-level note already says where the rest is kept.
    assert "omitted_note" not in status
    assert raw["status"]["capabilities"] == {"runtime": ["x" * 4000]}


def test_attach_states_that_it_already_carries_an_observation():
    """A successful attach observes the window it switched to, but said
    nothing about it, so agents spent the next call re-observing."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "attach",
        {
            "status": "ok",
            "attached": True,
            "window": {"window_id": "123", "title": "source-note.txt"},
            "observation": {
                "status": "ok",
                "revision": 4,
                "targets_total": 12,
                "candidates": [],
            },
        },
    )

    assert projected["postcondition"]["observation_included"] is True
    assert projected["postcondition"]["requires_observe"] is False
    assert projected["postcondition"]["observation_revision"] == 4
    assert projected["postcondition"]["observation_targets_total"] == 12


def test_attach_without_an_observation_says_one_is_needed():
    """A refused or bare attach must not claim a bundle it never captured."""
    from src.mcp_agent_results import _project_agent_result

    projected = _project_agent_result(
        "attach",
        {"status": "error", "error": "window not found"},
    )

    assert projected["postcondition"]["observation_included"] is False
    assert projected["postcondition"]["requires_observe"] is True
    assert "observation_revision" not in projected["postcondition"]


def test_agent_projection_bounds_a_file_chooser_button_dump():
    """A chooser contributes every breadcrumb and bookmark to the dialog's
    ``buttons``; an agent read one sidebar label as the current folder."""
    from src.mcp_agent_results import _compact_agent_dialog

    bounded: dict[str, dict[str, int]] = {}
    dialog = {
        "title": "Save a File",
        "purpose": "file_chooser",
        "buttons": (
            [{"id": f"tree:crumb-{index}", "label": f"crumb {index}", "enabled": False}
             for index in range(14)]
            + [{"id": "tree:save", "label": "Save", "enabled": True}]
        ),
    }

    compact = _compact_agent_dialog(dialog, path="observation.dialogs", bounded=bounded)

    assert compact["title"] == "Save a File"
    assert len(compact["buttons"]) == 6
    assert compact["buttons_total"] == 15
    assert compact["buttons_truncated"] is True
    assert bounded["observation.dialogs.buttons"] == {"returned": 6, "total": 15}
    # The one enabled control is what the agent can act on, so it survives.
    assert any(button["label"] == "Save" for button in compact["buttons"])


def test_mcp_agent_surface_strips_host_paths_from_wait_delta(tmp_path):
    """wait_delta's fallback observation leaked the
    session directory, and both agents read screenshot files through it."""
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        (response,) = _serve(
            session,
            _call("wait_delta", {"timeout": 0.01, "expect": {"text_added": "never"}}),
            tool_surface="agent",
        )

    waited = _result_payload(response)
    assert waited["fallback_observation"] is True
    assert str(tmp_path) not in json.dumps(waited)
    assert "screenshot" not in waited["observation"]



def test_mcp_full_surface_keeps_host_paths(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        (response,) = _serve(session, _call("observe"))
    result = _result_payload(response)
    assert str(tmp_path) in result["output"]
    assert "host_artifacts" not in result


def test_mcp_call_navigation_brief_returns_w8_projection(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    (response,) = _serve(
        session,
        _call("brief", {"navigation": {}}),
    )

    brief = _result_payload(response)
    assert brief["schema"] == "vtcu.agent_navigation_brief/1"
    assert brief["router"]["kind"] == "local"
    assert brief["budget"]["actual_bytes"] <= 16_384


def test_mcp_call_status_returns_session_status(tmp_path):
    session = _session(tmp_path)
    (response,) = _serve(session, _call("status"))

    payload = response["result"]
    assert "isError" not in payload
    status = _result_payload(response)
    assert status["protocol"] == DesktopSession.PROTOCOL_VERSION
    assert "recover" in status["commands"]
    assert "find" in status["commands"]


def test_mcp_call_observe_with_fake_backend(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        (response,) = _serve(session, _call("observe", {"label": "mcp"}))

    result = _result_payload(response)
    assert result["candidate_count"] == 1
    assert result["verbosity"] == "compact"
    assert "mcp" in result["output"]
    image_blocks = [block for block in response["result"]["content"] if block["type"] == "image"]
    assert len(image_blocks) == 1
    assert image_blocks[0]["mimeType"] == "image/png"
    assert image_blocks[0]["data"].startswith("iVBOR")


def test_mcp_observe_can_omit_direct_image(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        (response,) = _serve(
            session,
            _call(
                "observe",
                {"label": "text-only", "include_screenshot": False},
            ),
        )

    assert [block["type"] for block in response["result"]["content"]] == ["text"]


def test_agent_projection_keeps_the_checked_control_inside_the_bound():
    """Every path-bar segment is on screen; only ``checked`` says which folder
    the chooser is in, so it cannot be the row that falls off the end."""
    from src.mcp_agent_results import _compact_agent_dialog

    bounded: dict[str, dict[str, int]] = {}
    dialog = {
        "title": "Save a File",
        "buttons": (
            [{"id": f"tree:crumb-{index}", "label": f"crumb {index}", "enabled": True}
             for index in range(9)]
            + [{"id": "tree:here", "label": "files", "enabled": True, "checked": True}]
        ),
    }

    compact = _compact_agent_dialog(dialog, path="observation.dialogs", bounded=bounded)

    assert len(compact["buttons"]) == 6
    assert [b for b in compact["buttons"] if b.get("checked")] == [
        {"id": "tree:here", "label": "files", "enabled": True, "checked": True}
    ]


def test_agent_projection_bounds_a_direct_observation_like_a_nested_one():
    """``observe`` answers with the observation itself. A live chooser handed a
    direct ``observe`` twelve buttons while an ``act`` got six."""
    from src.mcp_agent_results import _project_agent_result

    dialogs = [{
        "title": "Save a File",
        "buttons": [
            {"id": f"tree:crumb-{index}", "label": f"crumb {index}", "enabled": True}
            for index in range(12)
        ],
    }]

    observed = _project_agent_result("observe", {"status": "ok", "dialogs": dialogs})
    acted = _project_agent_result(
        "act", {"status": "ok", "observation": {"status": "ok", "dialogs": dialogs}}
    )

    assert len(observed["dialogs"][0]["buttons"]) == 6
    assert observed["dialogs"][0]["buttons_total"] == 12
    assert len(acted["observation"]["dialogs"][0]["buttons"]) == 6


def test_mcp_cold_agent_windows_attach_act_contract(tmp_path):
    """A fresh client can see and act in three calls without PID discovery."""
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        responses = _serve(
            session,
            _call("windows", request_id=1),
            _call(
                "attach",
                {"mode": "best_effort", "window_id": 9001, "observe": True},
                request_id=2,
            ),
            _call(
                "act",
                {
                    "mode": "best_effort",
                    "action": {
                        "type": "click_target",
                        "query": {"name": "Agent Tools", "role": "button"},
                    },
                },
                request_id=3,
            ),
        )

    inventory = _result_payload(responses[0])
    attached = _result_payload(responses[1])
    acted = _result_payload(responses[2])

    assert inventory["scope"] == "desktop"
    assert inventory["windows"][0]["attach"] == {"window_id": 9001}
    assert attached["identity"]["window_pid"] == 8037
    assert acted["status"] == "ok"
    assert backend.find_calls == []
    assert [block["type"] for block in responses[1]["result"]["content"]] == ["text", "image"]
    assert [block["type"] for block in responses[2]["result"]["content"]] == ["text", "image"]


def test_mcp_failed_act_marks_is_error(tmp_path):
    session = _session(tmp_path)
    session.backend.window_id = None  # exercise an OCR miss, not attached-input admission
    with patch("src.vision.ocr.list_text", return_value=[]):
        (response,) = _serve(
            session,
            _call(
                "act",
                {
                    "mode": "best_effort",
                    "action": {"type": "click_text", "text": "Definitely Not There"},
                    "observe": False,
                },
            ),
        )

    payload = response["result"]
    assert payload["isError"] is True
    assert _result_payload(response)["status"] == "error"


def test_mcp_unknown_method_and_tool_errors(tmp_path):
    session = _session(tmp_path)
    responses = _serve(
        session,
        _rpc("bogus/method", request_id=1),
        _rpc("tools/call", {"name": "nope"}, request_id=2),
        _rpc("tools/call", {"name": "status", "arguments": []}, request_id=3),
    )

    assert responses[0]["error"]["code"] == -32601
    assert responses[1]["error"]["code"] == -32602
    assert responses[2]["error"]["code"] == -32602


def test_mcp_notifications_and_bad_json(tmp_path):
    session = _session(tmp_path)
    responses = _serve(
        session,
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "not-json",
        _rpc("ping", request_id=7),
    )

    assert len(responses) == 2
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["id"] == 7
    assert responses[1]["result"] == {}


def test_mcp_close_ends_session(tmp_path):
    session = _session(tmp_path)
    responses = _serve(
        session,
        _call("close", request_id=1),
        _rpc("ping", request_id=2),  # never answered: server stopped
    )

    assert len(responses) == 1
    assert _result_payload(responses[0])["closing"] is True
    assert session.closed is True


def test_mcp_find_tool_resolves_query(tmp_path):
    session = _session(tmp_path, ScopedBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        responses = _serve(
            session,
            _call("observe", {"label": "mcp"}, request_id=1),
            _call(
                "find",
                {"query": {"name": "Firewall", "within": "Agent Tools"}},
                request_id=2,
            ),
        )

    payload = _result_payload(responses[1])
    assert payload["schema"] == "vtcu.deep_find/1"
    assert payload["status"] == "visible"
    assert payload["matches"][0]["ancestor_path"][-1] == "Agent Tools"
    handle = payload["matches"][0]["handle"]
    assert isinstance(handle, str)
    assert re.match(r"^target:[0-9a-f]{32}:[1-9a-f][0-9a-f]{0,15}$", handle)
    assert payload.get("target_reference_projection", {}).get("schema") == "vtcu.mcp_target_reference/1"
    assert payload.get("target_reference_projection", {}).get("session_bound") is True
    assert payload["matches"][0]["observed"]["name"] == "Firewall"
    assert "coords" not in payload["matches"][0]


def test_mcp_scroll_into_view_tool_scrolls_offscreen_node(tmp_path):
    """The MCP success receipt proves containment after scrolling."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        responses = _serve(
            session,
            _call("observe", {"label": "init"}, request_id=1),
            _call(
                "scroll_into_view",
                {"mode": "best_effort", "query": {"name": "Deep Row"}},
                request_id=2,
            ),
        )

    payload = _result_payload(responses[1])
    assert payload["status"] == "ok"
    assert payload["scrolled"] >= 1
    assert payload["offscreen"] is False
    assert payload["fully_visible"] is True


@pytest.mark.parametrize("verbosity", ["compact", "full"])
def test_capture_refusal_preserves_accessibility_without_stale_pixels(tmp_path, verbosity):
    import numpy as np
    from src.platform.contracts import CaptureResult, CaptureUnavailableError

    backend = FakeBackend()
    backend._last_capture_result = CaptureResult(
        provider="xwd", frame=np.ones((20, 20, 3), dtype=np.uint8),
        frame_origin={"x": 300, "y": 200},
    )

    def unavailable_capture(bbox=None):
        raise CaptureUnavailableError(
            "An exact-window capture route is required.",
            code="native_window_capture_unavailable", route="find",
        )

    backend.screenshot_region = unavailable_capture
    session = _session(tmp_path, backend)
    responses = _serve(
        session,
        _call("observe", {"verbosity": verbosity}, request_id=1),
        _call("find", {"query": {"name": "Agent Tools"}, "fresh": False}, request_id=2),
        _call("wait_delta", {"timeout": 0, "verbosity": verbosity}, request_id=3),
    )
    observed, found, waited = [_result_payload(response) for response in responses]
    assert observed["status"] == "ok"
    assert observed["capture_refusal"]["code"] == "native_window_capture_unavailable"
    assert "screenshot" not in observed and "screenshot_annotated" not in observed
    assert not observed.get("capture")
    assert found["status"] == "visible"
    assert found["matches"][0]["observed"]["name"] == "Agent Tools"
    assert waited["observation"]["capture_refusal"]["code"] == "native_window_capture_unavailable"


def test_mcp_tool_names_match_session_commands():
    from src.mcp_server import TOOL_DEFS
    from src.session import DesktopSession

    assert {tool["name"] for tool in TOOL_DEFS} == set(DesktopSession.COMMANDS)


def test_attach_tool_schema_replays_federated_inventory_selectors() -> None:
    from src.mcp_server import TOOL_DEFS

    tool = next(definition for definition in TOOL_DEFS if definition["name"] == "attach")
    schema = tool["inputSchema"]
    properties = schema["properties"]

    assert properties["platform"]["enum"] == ["wslg", "windows"]
    assert properties["hwnd"]["oneOf"] == properties["window_id"]["oneOf"]
    assert schema["additionalProperties"] is False
    for selector in (
        {"platform": "wslg", "window_id": "101"},
        {"platform": "windows", "hwnd": "202"},
    ):
        assert selector.keys() <= properties.keys()


def test_mcp_partial_and_failed_statuses_mark_is_error(tmp_path, monkeypatch):
    session = _session(tmp_path)
    monkeypatch.setattr(session, "process", lambda request: {"status": request.get("status", "ok")})

    for index, status in enumerate(("failed", "partial", "action_failed", "expectation_failed"), start=1):
        (response,) = _serve(session, _call("status", {"status": status}, request_id=index))
        assert response["result"]["isError"] is True, status

    (response,) = _serve(session, _call("status", {}, request_id=99))
    assert "isError" not in response["result"]


def test_mcp_server_with_in_process_client(tmp_path):
    from src.sdk import InProcessClient

    session = _session(tmp_path)
    client = InProcessClient(session)
    responses = _serve(
        client,
        _rpc("initialize", {}, request_id=1),
        _call("status", {}, request_id=2),
    )
    assert responses[0]["result"]["serverInfo"]["name"] == "vulcanstrace-computer-use"
    assert responses[1]["result"]["content"][0]["type"] == "text"
    payload = _result_payload(responses[1])
    assert payload["protocol"] == DesktopSession.PROTOCOL_VERSION
    assert "commands" in payload


def test_mcp_server_with_daemon_client(tmp_path):
    from src.sdk import DaemonClient
    from src.sdk.daemon_server import DaemonServer

    session = _session(tmp_path)
    runtime_dir = tmp_path / "runtime"
    daemon = DaemonServer(session, runtime_dir=runtime_dir, generation=1)
    daemon.start()
    try:
        client = DaemonClient(daemon.socket_path, timeout=5.0)
        client.handshake(DesktopSession.PROTOCOL_VERSION)
        responses = _serve(
            client,
            _rpc("initialize", {}, request_id=1),
            _call("status", {}, request_id=2),
        )
        assert responses[0]["result"]["serverInfo"]["name"] == "vulcanstrace-computer-use"
        payload = _result_payload(responses[1])
        assert payload["protocol"] == DesktopSession.PROTOCOL_VERSION
        assert "commands" in payload
        client.close()
    finally:
        daemon.stop()


def test_navigation_route_tool_exposes_frozen_read_only_budget_surface():
    from src.mcp_server import TOOL_DEFS

    tool = next(definition for definition in TOOL_DEFS if definition["name"] == "navigation_route")
    schema = tool["inputSchema"]
    assert schema["required"] == [
        "goal",
        "scope",
        "source_brief_revision",
        "budget",
    ]
    assert schema["properties"]["scope"]["enum"] == [
        "current_window",
        "active_platform",
        "workspace",
    ]
    budget = schema["properties"]["budget"]["properties"]
    assert budget["max_bytes"]["maximum"] == 32_768
    assert budget["max_steps"]["maximum"] == 32
    assert budget["max_mutations"]["maximum"] == 8
    assert budget["deadline_seconds"]["maximum"] == 120.0


@pytest.fixture
def reference_server(tmp_path, monkeypatch):
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *args, **kwargs: [])
    servers = []

    def open_server(backend=None, surface="full"):
        backend = backend or ScopedBackend()
        session = _session(tmp_path / str(len(servers)), backend)
        server = McpSessionServer(session, tool_surface=surface)
        servers.append(server)
        _reference_rpc(server, "observe", {"verbosity": "compact"})
        return server, backend

    yield open_server
    for server in servers:
        _reference_rpc(server, "close")


def _reference_rpc(server, name, arguments=None):
    response = server._handle_line(_call(name, arguments))
    assert response is not None and "result" in response, response
    return response


def _reference_find(server, query):
    response = _reference_rpc(server, "find", {"query": query})
    payload = _result_payload(response)
    assert payload["status"] == "visible", payload
    assert isinstance(payload["matches"][0]["handle"], str), payload
    return payload["matches"][0]["handle"]


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_mcp_reference_click_reaches_selected_native_target(reference_server, surface):
    server, backend = reference_server(surface=surface)
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})
    clicked = _result_payload(_reference_rpc(
        server, "act", {"mode": "best_effort", "action": {"type": "click", "handle": token}, "observe": False},
    ))
    assert clicked["outcome"] == "applied", clicked
    assert len(backend.click_calls) == 1
    assert backend.click_calls[0]["name"] == "Firewall"
    assert backend.click_at_calls == []


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_mcp_reference_keeps_native_generation_refusal(reference_server, surface):
    server, backend = reference_server(surface=surface)
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})
    server.session._event_watcher = None
    server.session._event_stream_epoch += 1
    response = _reference_rpc(server, "act", {"mode": "best_effort", "action": {"type": "click", "handle": token}})
    refused = _result_payload(response)
    if surface == "agent":
        assert response["result"]["isError"] is True
    assert refused["outcome"] == "not_applied", refused
    assert backend.click_calls == [] and backend.click_at_calls == []
    assert refused["error"] == "watcher_generation_drift"


@pytest.mark.parametrize("kind,code", [
    ("foreign", "target_reference_foreign_session"),
    ("unknown", "target_reference_unknown"),
    ("object", "target_reference_invalid"),
    ("malformed", "target_reference_invalid"),
])
def test_mcp_unavailable_reference_never_contacts_native_client(reference_server, kind, code):
    from .test_mcp_target_refs import _make_handle

    server, backend = reference_server()
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})
    values = {
        "foreign": "target:" + "f" * 32 + ":1",
        "unknown": token.rsplit(":", 1)[0] + ":ffffffffffffffff",
        "object": _make_handle(),
        "malformed": "not-a-returned-reference",
    }
    with patch.object(server.client, "process", wraps=server.client.process) as dispatch:
        response = _reference_rpc(server, "act", {"mode": "best_effort", "action": {"type": "click", "handle": values[kind]}})
    refused = _result_payload(response)
    assert response["result"]["isError"] is True
    assert refused["error"] == code
    assert refused["outcome"] == "not_applied" and refused["dispatched"] is False
    # A malformed reference is correctable in place; a foreign or expired
    # one needs a fresh reference, not a replay. Neither is terminal:
    # nothing dispatched, so the desktop is untouched.
    postcondition = refused["postcondition"]
    assert postcondition["terminal"] is False
    if kind in {"object", "malformed"}:
        assert postcondition["retry_allowed"] is True
    else:
        assert postcondition["retry_allowed"] is False
        assert postcondition["requires_fresh_target"] is True
    dispatch.assert_not_called()
    assert backend.click_calls == []


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_mcp_reference_type_preserves_literal_token_text(reference_server, surface):
    backend = FakeBackend()
    backend.with_input = True
    server, _ = reference_server(backend, surface)
    token = _reference_find(server, {"name": "Ask the Security Agent", "role": "textbox"})
    text = "target:" + "f" * 32 + ":1"
    typed = _result_payload(_reference_rpc(
        server, "type", {"mode": "best_effort", "handle": token, "text": text, "real_focus": False, "observe": False},
    ))
    assert typed["status"] == "ok", typed
    assert backend.text_value == text


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_mcp_scene_id_sent_as_handle_reaches_that_target_and_says_how_it_was_read(reference_server, surface):
    """A model sent handle 'target:tree:source-note-txt:2' - the scene id it
    had read, dressed as a reference - and was refused; its next call put the
    same id where it belonged."""
    server, backend = reference_server(surface=surface)
    observed = _result_payload(_reference_rpc(server, "observe", {"verbosity": "full"}))
    targets = observed.get("targets") or observed["observation"]["targets"]
    node_id = next(key for key, row in targets.items() if row.get("label") == "Firewall")
    clicked = _result_payload(_reference_rpc(
        server, "act",
        {"mode": "best_effort", "action": {"type": "click_target", "handle": "target:" + node_id}},
    ))
    assert clicked["status"] == "ok", clicked
    assert backend.click_calls and backend.click_calls[0]["name"] == "Firewall"
    assert clicked["request_read_as"]["read_as"] == {"target": node_id}


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_mcp_click_target_with_its_query_beside_the_type_clicks_and_says_how_it_was_read(reference_server, surface):
    """`{"type": "click_target", "name": ..., ...}` was refused with the
    corrected call shown back, and the model sent that call next."""
    server, backend = reference_server(surface=surface)
    clicked = _result_payload(_reference_rpc(
        server, "act",
        {"mode": "best_effort",
         "action": {"type": "click_target", "name": "Firewall", "within": "Agent Tools"}},
    ))
    assert clicked["status"] == "ok", clicked
    assert backend.click_calls and backend.click_calls[0]["name"] == "Firewall"
    assert clicked["request_read_as"]["read_as"] == {"query": {"name": "Firewall", "within": "Agent Tools"}}


def test_an_identical_press_key_names_repeat_and_repeat_presses_again(reference_server):
    """Walking Mousepad's View menu from F10 took Right three times and Down
    five times; sent as identical calls, every press after the first was
    answered from the first and never sent, and the reply did not say how to
    press again. It names repeat, and press_key with repeat presses the key
    that many times in one call."""
    class _Keys(FakeBackend):
        def press_key(self, key: str = "", repeat: int = 1):
            self.key_calls.extend([key] * repeat)
            return "xdotool"

    server, backend = reference_server(_Keys(), "agent")
    down = {"mode": "best_effort", "action": {"type": "press_key", "key": "Down"}}
    _reference_rpc(server, "act", down)
    again = _result_payload(_reference_rpc(server, "act", down))
    assert backend.key_calls == ["Down"]
    assert again["replay"]["reason"] == "duplicate_mutation"
    assert "repeat" in again["replay"]["press_again"]
    repeated = _result_payload(_reference_rpc(
        server, "act", {**down, "action": {"type": "press_key", "key": "Down", "repeat": 3}}))
    assert repeated["status"] == "ok", repeated
    assert backend.key_calls == ["Down"] * 4


def test_mcp_reference_stale_handle_refusal_forbids_retry_and_replays_fresh_find(reference_server):
    backend = FakeBackend()
    backend.with_input = True
    server, _ = reference_server(backend, "agent")
    token = _reference_find(server, {"name": "Ask the Security Agent", "role": "textbox"})
    # Induce scene revision drift on the underlying session
    server.session.observe(label="revision-bump")
    response = _reference_rpc(
        server,
        "type",
        {"mode": "best_effort", "handle": token, "text": "fresh notes", "real_focus": False, "observe": False},
    )
    refused = _result_payload(response)
    assert response["result"]["isError"] is True
    assert refused["status"] == "refused"
    assert refused["outcome"] == "not_applied"
    assert refused["error"] == "scene_revision_drift"
    assert backend.text_value == ""

    postcondition = refused["postcondition"]
    assert postcondition["mutation_outcome"] == "not_applied"
    assert postcondition["retry_allowed"] is False
    assert postcondition["requires_fresh_target"] is True
    assert postcondition["continuation_available"] is True
    assert postcondition["requires_exact_next_replay"] is True
    assert postcondition["terminal"] is False

    next_step = refused["next"]
    assert next_step["command"] == "find"
    assert next_step["arguments"]["query"] == {"name": "Ask the Security Agent", "role": "textbox"}

    # Follow the returned next continuation via the public MCP RPC
    find_response = _reference_rpc(server, next_step["command"], next_step["arguments"])
    refreshed = _result_payload(find_response)
    assert refreshed["status"] == "visible"
    fresh_token = refreshed["matches"][0]["handle"]
    assert fresh_token != token

    # Execute type using the fresh token and verify actual backend state is updated
    type_response = _reference_rpc(
        server,
        "type",
        {"mode": "best_effort", "handle": fresh_token, "text": "fresh notes", "real_focus": False, "observe": False},
    )
    typed = _result_payload(type_response)
    assert typed["status"] == "ok"
    assert backend.text_value == "fresh notes"

def test_mcp_projected_route_executes_without_reconstructing_authority(reference_server):
    backend = CollapsedRealizationBackend()
    server, _ = reference_server(backend, "full")
    route = _result_payload(_reference_rpc(server, "navigation_route", {
        "goal": {"name": "Advanced navigation", "role": "expander"},
        "scope": "current_window", "source_brief_revision": None,
        "budget": {"max_bytes": 32768, "max_steps": 4, "max_mutations": 1, "deadline_seconds": 30},
    }))
    execution = dict(route["source"]["execution"]["request"])
    assert backend.expand_calls == 0
    executed = _result_payload(_reference_rpc(server, execution.pop("command"), {"mode": "best_effort", **execution}))
    assert executed["status"] == "verified", executed
    assert backend.expand_calls == 1 and backend.expanded is True


def test_mcp_reference_replay_guard_uses_original_wire_request(reference_server):
    server, backend = reference_server(surface="agent")
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})
    arguments = {"mode": "best_effort", "action": {"type": "click", "handle": token}, "observe": False}
    applied = _result_payload(_reference_rpc(server, "act", arguments))
    repeated = _result_payload(_reference_rpc(server, "act", arguments))
    assert applied["outcome"] == "applied", applied
    assert repeated["replay"]["dispatched"] is False, repeated
    assert repeated["postcondition"]["retry_allowed"] is False
    assert len(backend.click_calls) == 1


def test_mcp_projection_failure_preserves_applied_outcome_and_blocks_replay(reference_server, monkeypatch):
    from src.mcp_target_refs import TargetReferenceError

    server, backend = reference_server(surface="agent")
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})

    def fail_publication(result):
        raise TargetReferenceError("target_reference_journal_error", "result", "injected failure")

    monkeypatch.setattr(server._target_references, "project_result", fail_publication)
    arguments = {"mode": "best_effort", "action": {"type": "click", "handle": token}, "observe": False}
    response = _reference_rpc(server, "act", arguments)
    failed = _result_payload(response)
    assert response["result"]["isError"] is True
    assert failed["outcome"] == "applied", failed
    assert failed["postcondition"]["retry_allowed"] is False
    repeated = _result_payload(_reference_rpc(server, "act", arguments))
    assert repeated["replay"]["dispatched"] is False
    assert len(backend.click_calls) == 1


def test_mcp_perform_recovery_revalidates_opaque_target_before_dispatch(reference_server):
    server, backend = reference_server()
    token = _reference_find(server, {"name": "Firewall", "within": "Agent Tools"})
    server.session._event_watcher = None
    server.session._event_stream_epoch += 1
    backend.fail_keys = 1
    result = _result_payload(_reference_rpc(server, "perform", {
        "mode": "best_effort",
        "plan": {"steps": [{
            "action": {"type": "press_key", "key": "F5"},
            "on_error": {"action": {"type": "click", "handle": token}, "max_retries": 1},
        }]},
        "budget": {"max_steps": 1, "deadline_seconds": 30},
    }))
    assert result["status"] not in {"verified", "applied"}, result
    assert backend.fail_keys == 0
    assert backend.click_calls == [] and backend.key_calls == []


def test_mcp_find_unreadable_popup_projects_escape_continuation() -> None:
    raw_unreadable = {
        "schema": "vtcu.deep_find/1",
        "status": "inconclusive",
        "scope": "current_window",
        "query": {"name": "Save a Copy", "role": "menu item"},
        "searched_windows": [{"platform": "wslg", "identity": "4194309", "limitations": [{"code": "popup_content_unreadable"}]}],
        "matches": [],
        "budget": {"max_bytes": 32768, "max_results": 50, "max_windows": 32, "max_provider_reads": 8, "max_view_transitions": 6, "actual_bytes": 500, "truncated": False},
        "freshness": "retained_current",
        "partial": "blocker_inconclusive",
        "refusal": None,
        "limitations": [{"code": "popup_content_unreadable"}],
        "next": {
            "command": "act",
            "arguments": {
                "action": {
                    "type": "press_key",
                    "key": "Escape",
                }
            },
            "reason": "dismiss unreadable current window popup with Escape; re-search after popup is removed",
        },
    }
    projected = _project_agent_result("find", raw_unreadable)
    assert projected["next"] == raw_unreadable["next"]
    # An Escape `act` proposal names no mode: the caller adds its own.
    assert projected["postcondition"]["continuation_available"] is False
    assert projected["postcondition"]["requires_exact_next_replay"] is False
    assert projected["postcondition"]["next_requires"] == ["mode"]
    assert projected["postcondition"]["query_complete"] is False

    raw_unowned = {
        "schema": "vtcu.deep_find/1",
        "status": "inconclusive",
        "scope": "current_window",
        "query": {"name": "Save a Copy", "role": "menu item"},
        "searched_windows": [{"platform": "wslg", "identity": "4194309"}],
        "matches": [],
        "budget": {"max_bytes": 32768, "max_results": 50, "max_windows": 32, "max_provider_reads": 8, "max_view_transitions": 6, "actual_bytes": 500, "truncated": False},
        "freshness": "retained_current",
        "partial": "blocker_inconclusive",
        "refusal": None,
        "limitations": [{"code": "popup_recovery_unsupported"}],
        "next": None,
    }
    projected_unowned = _project_agent_result("find", raw_unowned)
    assert projected_unowned["next"] is None
    assert projected_unowned["postcondition"]["continuation_available"] is False
    assert projected_unowned["postcondition"]["query_complete"] is False



# ── Opt-in native chooser group (--compositor-tools) ────────────────────


_COMPOSITOR_TARGET = {
    "compositor_instance": "00000000-0000-0000-0000-000000000001",
    "window_id": "42",
}


class _FakeCompositorSession:
    """Chooser-lane double: records calls, returns canned broker receipts."""

    def __init__(self):
        self.calls = []
        self.closed = False
        self.inventory = {
            "version": 1,
            "compositor_instance": _COMPOSITOR_TARGET["compositor_instance"],
            "windows": [
                {
                    "target": dict(_COMPOSITOR_TARGET),
                    "pid": 7,
                    "title": "Pick Files",
                    "client_type": "wayland",
                    "a11y_address": {"bus_name": None, "object_path": None},
                }
            ],
        }
        self.png = b"\x89PNG-fake-bytes"
        self.receipt = {
            "target": dict(_COMPOSITOR_TARGET),
            "input_authority": False,
            "atspi_binding": "unproven",
            "window": {"pid": 7, "frame": {"x": 0, "y": 0, "width": 10, "height": 10}},
        }
        self.selection = {
            "capture_id": "d3b07384-d9a0-4f71-8f52-9b5c2aa80d6e",
            "method": "atspi_click",
            "single_use": True,
            "coordinate_space": "window_buffer",
        }
        self.click_result = {
            "status": "ok",
            "outcome": "applied",
            "dispatched": True,
            "target": dict(_COMPOSITOR_TARGET),
            "capture_id": self.selection["capture_id"],
            "verified": False,
        }
        self.observe_error = None
        self.click_error = None

    def list_windows(self):
        self.calls.append("windows")
        return self.inventory

    def capture(self, target, timeout=8.0):
        self.calls.append(("capture", target, timeout))
        return self.png, self.receipt

    def observe(self, target, timeout=8.0):
        self.calls.append(("observe", target, timeout))
        if self.observe_error is not None:
            raise self.observe_error
        return self.png, self.receipt, dict(self.selection)

    def click(self, capture_id, x, y, timeout=8.0):
        self.calls.append(("click", capture_id, x, y, timeout))
        if self.click_error is not None:
            raise self.click_error
        return dict(self.click_result), self.png, self.receipt

    def invoke(self, action_token, action, timeout=8.0):
        self.calls.append(("invoke", action_token, action, timeout))
        if self.click_error is not None:
            raise self.click_error
        return dict(self.click_result)

    def focus(self, target, timeout=8.0):
        self.calls.append(("focus", target, timeout))
        if self.click_error is not None:
            raise self.click_error
        return {**self.click_result, "keyboard_token": "focus-token",
                "postcondition": {"verified": False, "terminal": False,
                                  "retry_allowed": False, "mutation_outcome": "applied"}}, self.png, self.receipt

    def key(self, keyboard_token, key, timeout=8.0):
        self.calls.append(("key", keyboard_token, key, timeout))
        if self.click_error is not None:
            raise self.click_error
        return dict(self.click_result), self.png, self.receipt

    def _discard(self):
        self.calls.append("discard")

    def close(self):
        self.closed = True


def _compositor_server(tmp_path, fake, monkeypatch, *, tool_surface="full"):
    server = McpSessionServer(
        _session(tmp_path),
        tool_surface=tool_surface,
        reference_journal_directory=tmp_path,
        compositor_tools=True,
    )
    def fake_session(self):
        # Mirror the real accessor's caching: disposal closes what the
        # server actually retained.
        if self._compositor is None:
            self._compositor = fake
        return self._compositor

    monkeypatch.setattr(McpSessionServer, "_compositor_session", fake_session)
    return server


def _run(server, *messages):
    """Feed raw JSON-RPC lines through one live server instance."""
    input_stream = io.StringIO("".join(message + "\n" for message in messages))
    output_stream = io.StringIO()
    server.serve(input_stream, output_stream)
    return [json.loads(line) for line in output_stream.getvalue().splitlines()]


def _images(response):
    return [b for b in response["result"]["content"] if b["type"] == "image"]


def test_compositor_group_is_atomic_opt_in(tmp_path, monkeypatch):
    default = McpSessionServer(_session(tmp_path), tool_surface="full")
    assert not (set(COMPOSITOR_TOOL_NAMES) & set(default._tool_names))
    assert default._surface_manifest["optional_tool_groups"]["compositor"] == {
        "tool_names": list(COMPOSITOR_TOOL_NAMES),
        "included": False,
    }
    (refusal,) = _serve(_session(tmp_path), _call("compositor_windows"))
    assert refusal["error"]["code"] == -32602
    assert "compositor_windows" in refusal["error"]["message"]

    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (listing,) = _run(server, _rpc("tools/list"))
    names = {tool["name"] for tool in listing["result"]["tools"]}
    assert set(COMPOSITOR_TOOL_NAMES) <= names
    assert server._surface_manifest["optional_tool_groups"]["compositor"] == {
        "tool_names": list(COMPOSITOR_TOOL_NAMES),
        "included": True,
    }
    assert fake.calls == [] and fake.closed is False


def test_compositor_tools_ride_bounded_agent_surface_when_opted_in(tmp_path):
    bounded = McpSessionServer(_session(tmp_path), tool_surface="agent")
    assert set(bounded._tool_names) == set(AGENT_TOOL_NAMES)
    server = McpSessionServer(
        _session(tmp_path),
        tool_surface="agent",
        reference_journal_directory=tmp_path,
        compositor_tools=True,
    )
    assert set(server._tool_names) == (
        set(AGENT_TOOL_NAMES) | set(COMPOSITOR_TOOL_NAMES)
    )
    by_name = {tool["name"]: tool for tool in server._tool_defs}
    click = by_name["compositor_click"]
    assert set(click["inputSchema"]["required"]) == {"capture_id", "x", "y", "mode"}
    capture = by_name["compositor_capture"]
    assert capture["inputSchema"]["properties"]["prepare_click"]["default"] is False


def test_page_indicator_guidance_only_ships_with_compositor_opt_in(tmp_path):
    """Guidance: a continuous
    viewer's page indicator names the dominant page, the result row locates
    the hit. It rides the opt-in paragraph only; default instructions stay
    byte-identical."""
    default = McpSessionServer(_session(tmp_path), tool_surface="agent")
    opted = McpSessionServer(
        _session(tmp_path), tool_surface="agent",
        reference_journal_directory=tmp_path, compositor_tools=True,
    )
    sentence = "report the page from the row and the highlighted text, not the indicator"
    assert default._instructions == _AGENT_DEFAULT_INSTRUCTIONS
    assert sentence not in default._instructions
    assert sentence in opted._instructions




def test_compositor_capture_readonly_lane_never_prepares_input(
    tmp_path, monkeypatch
):
    fake = _FakeCompositorSession()

    def forbidden_observe(*args, **kwargs):
        raise AssertionError("prepare_click=false must not prepare input")

    fake.observe = forbidden_observe
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(
        server, _call("compositor_capture", {"target": dict(_COMPOSITOR_TARGET)}),
    )
    assert fake.calls == [("capture", dict(_COMPOSITOR_TARGET), 8.0)]
    result = _result_payload(response)
    assert result["status"] == "ok"
    assert result["screenshot_sha256"]
    assert "selection" not in result
    assert "capture_id" not in json.dumps(result)
    # Exact pixels ride both surfaces by default, without include_screenshot.
    assert len(_images(response)) == 1
    # The read-only receipt keeps its no-authority truth.
    assert result["capture"]["input_authority"] is False
    assert result["capture"]["atspi_binding"] == "unproven"


def test_compositor_capture_agent_surface_strips_host_paths(tmp_path, monkeypatch):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch, tool_surface="agent")
    (response,) = _run(
        server, _call("compositor_capture", {"target": dict(_COMPOSITOR_TARGET)}),
    )
    result = _result_payload(response)
    assert str(tmp_path) not in json.dumps(result)
    assert result["host_artifacts"]
    assert len(_images(response)) == 1


def test_compositor_capture_explicit_include_false_suppresses_pixels(
    tmp_path, monkeypatch
):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_capture",
        {"target": dict(_COMPOSITOR_TARGET), "include_screenshot": False},
    ))
    assert _images(response) == []
    assert _result_payload(response)["status"] == "ok"


def test_prepare_click_true_returns_separate_token_not_a_reference(
    tmp_path, monkeypatch
):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_capture",
        {"target": dict(_COMPOSITOR_TARGET), "prepare_click": True},
    ))
    result = _result_payload(response)
    assert fake.calls == [("observe", dict(_COMPOSITOR_TARGET), 8.0)]
    selection = result["selection"]
    assert selection["capture_id"] == fake.selection["capture_id"]
    assert selection["single_use"] is True
    # The token is its own chooser authority: never rewritten into an MCP
    # target reference and never wrapped as semantic handle authority.
    assert not selection["capture_id"].startswith("target:")
    assert "target_reference_projection" not in result
    assert len(_images(response)) == 1


def test_prepare_click_refusal_is_fail_closed_without_fallback(
    tmp_path, monkeypatch
):
    from src.backends.linux.mutter_visual import VisualSelectionError

    fake = _FakeCompositorSession()
    fake.observe_error = VisualSelectionError(
        "a11y_binding_unavailable",
        "The retained native surface publishes no exact AT-SPI root",
        route="find role 'menu item' by name, then act click",
    )
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_capture",
        {"target": dict(_COMPOSITOR_TARGET), "prepare_click": True},
    ))
    result = _result_payload(response)
    assert result["status"] == "refused"
    assert result["code"] == "a11y_binding_unavailable"
    assert result["outcome"] == "not_applied"
    assert result["dispatched"] is False
    assert result["postcondition"]["mutation_outcome"] == "not_applied"
    # A toolkit that announces no AT-SPI root to the compositor (Qt) has
    # no named-action route; the refusal names the one that exists.
    assert result["route"] == "find role 'menu item' by name, then act click"
    assert _images(response) == []


def test_compositor_click_applied_keeps_post_image_and_unverified_truth(
    tmp_path, monkeypatch
):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_click",
        {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
    ))
    assert fake.calls == [("click", fake.selection["capture_id"], 3, 4, 8.0)]
    result = _result_payload(response)
    assert result["status"] == "ok"
    assert result["outcome"] == "applied"
    assert result["postcondition"]["verified"] is False
    assert result["postcondition"]["terminal"] is False
    assert result["postcondition"]["retry_allowed"] is False
    assert result["postcondition"]["mutation_outcome"] == "applied"
    assert len(_images(response)) == 1  # post_capture evidence


def test_compositor_click_unknown_is_terminal_and_latches_replay(
    tmp_path, monkeypatch
):
    from src.backends.linux.mutter_visual import VisualSelectionError

    fake = _FakeCompositorSession()
    fake.click_error = VisualSelectionError(
        "dispatch_unknown", "Native action reply was lost", outcome="unknown",
    )
    server = _compositor_server(
        tmp_path, fake, monkeypatch, tool_surface="agent",
    )
    request = _call(
        "compositor_click",
        {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
    )
    first, replay = _run(server, request, _call(
        "compositor_click",
        {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
        request_id=2,
    ))
    first_result = _result_payload(first)
    assert first_result["status"] == "error"
    assert first_result["outcome"] == "unknown"
    assert first_result["dispatched"] is None
    assert first_result["postcondition"]["terminal"] is True
    assert first_result["postcondition"]["retry_allowed"] is False
    assert first["result"].get("isError") is True
    assert len(fake.calls) == 1

    # The guard forbids replaying the unsafe mutation without consulting
    # the chooser session again.
    replay_result = _result_payload(replay)
    assert replay_result["replay"]["dispatched"] is False
    assert replay_result["replay"]["reason"] == "duplicate_mutation"
    assert replay["result"].get("isError") is True
    assert len(fake.calls) == 1


@pytest.mark.parametrize("native_tool,native_arguments", [
    ("compositor_invoke", {"action_token": "t", "action": "win.open"}),
    ("compositor_focus", {"target": dict(_COMPOSITOR_TARGET)}),
    ("compositor_key", {"keyboard_token": "t", "key": "Ctrl+L"}),
])
@pytest.mark.parametrize("tool_surface", ["agent", "full"])
def test_native_unknown_blocks_different_semantic_input_after_read(tmp_path, tool_surface, native_tool, native_arguments):
    from src.backends.linux.mutter_visual import VisualSelectionError

    backend = FakeBackend()
    fake = _FakeCompositorSession()
    fake.click_error = VisualSelectionError("dispatch_unknown", "reply lost", outcome="unknown")
    server = McpSessionServer(_session(tmp_path, backend), tool_surface=tool_surface, compositor_tools=True)
    server._compositor = fake
    attached, first, read, blocked, closed = _run(
        server,
        _call("attach", {"mode": "best_effort", "window_id": "0x123"}),
        _call(native_tool, {"mode": "best_effort", **native_arguments}, request_id=2),
        _call("windows", request_id=3),
        _call("act", {"mode": "best_effort", "action": {"type": "press_key", "key": "Return"}}, request_id=4),
        _call("close", request_id=5),
    )
    assert _result_payload(first)["outcome"] == "unknown"
    assert backend.key_calls == []
    refused = _result_payload(blocked)
    assert refused["replay"]["dispatched"] is False
    assert refused["postcondition"]["terminal"] is True
    assert len(fake.calls) == 1
    assert fake.closed is True


def test_unknown_receipt_is_terminal_on_the_full_surface_too(
    tmp_path, monkeypatch
):
    from src.backends.linux.mutter_visual import VisualSelectionError

    fake = _FakeCompositorSession()
    fake.click_error = VisualSelectionError(
        "dispatch_unknown", "Native action reply was lost", outcome="unknown",
    )
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_click",
        {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
    ))
    # The full surface carries the same terminal receipt the budget proxy
    # parses, so an unknown native input stops the mixed lane too.
    body = _result_payload(response)
    assert body["postcondition"]["terminal"] is True
    assert body["postcondition"]["mutation_outcome"] == "unknown"


def test_compositor_click_refusal_does_not_latch_retries(tmp_path, monkeypatch):
    from src.backends.linux.mutter_visual import VisualSelectionError

    fake = _FakeCompositorSession()
    fake.click_error = VisualSelectionError(
        "selection_consumed", "Capture a fresh image before selecting a point",
    )
    server = _compositor_server(tmp_path, fake, monkeypatch)
    first, second = _run(
        server,
        _call("compositor_click", {"mode": "best_effort", "capture_id": "stale", "x": 1, "y": 2}),
        _call(
            "compositor_click", {"mode": "best_effort", "capture_id": "stale", "x": 1, "y": 2},
            request_id=2,
        ),
    )
    first_result = _result_payload(first)
    assert first_result["status"] == "refused"
    assert first_result["outcome"] == "not_applied"
    assert first_result["dispatched"] is False
    second_result = _result_payload(second)
    assert second_result["code"] == "selection_consumed"
    assert "replay" not in second_result
    assert len(fake.calls) == 2


def test_reads_survive_unknown_input_but_prepare_stays_refused(
    tmp_path, monkeypatch
):
    from src.backends.linux.mutter_visual import VisualSelectionError

    fake = _FakeCompositorSession()
    fake.click_error = VisualSelectionError(
        "dispatch_unknown", "Native action reply was lost", outcome="unknown",
    )
    fake.observe_error = VisualSelectionError(
        "input_unknown",
        "Prior input is unresolved; start no further actions in this session",
        outcome="unknown",
    )
    server = _compositor_server(tmp_path, fake, monkeypatch)
    unknown, read, prepare = _run(
        server,
        _call(
            "compositor_click",
            {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
        ),
        _call(
            "compositor_capture", {"target": dict(_COMPOSITOR_TARGET)},
            request_id=2,
        ),
        _call(
            "compositor_capture",
            {"target": dict(_COMPOSITOR_TARGET), "prepare_click": True},
            request_id=3,
        ),
    )
    # Read-only pixels never lose their availability, while the input
    # authority stays latched terminal.
    assert _result_payload(read)["status"] == "ok"
    prepare_result = _result_payload(prepare)
    assert prepare_result["outcome"] == "unknown"
    assert prepare_result["postcondition"]["terminal"] is True
    assert _result_payload(unknown)["postcondition"]["terminal"] is True


def test_artifact_failure_preserves_applied_click_and_reports_limitation(
    tmp_path, monkeypatch
):
    import src.backends.linux.compositor_artifacts as compositor_artifacts

    fake = _FakeCompositorSession()

    def disk_full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(compositor_artifacts, "write_compositor_capture", disk_full)
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call(
        "compositor_click",
        {"mode": "best_effort", "capture_id": fake.selection["capture_id"], "x": 3, "y": 4},
    ))
    result = _result_payload(response)
    assert result["status"] == "ok"
    assert result["outcome"] == "applied"
    assert result["dispatched"] is True
    assert result["post_capture_error"] == "disk full"
    assert result["postcondition"]["mutation_outcome"] == "applied"
    assert _images(response) == []


def test_compositor_windows_refusal_carries_capture_route(tmp_path, monkeypatch):
    from src.platform.contracts import CaptureUnavailableError

    fake = _FakeCompositorSession()

    def no_bus():
        raise CaptureUnavailableError(
            "A private cell session bus is required",
            code="bus_unavailable",
            route="compositor-capture --list",
        )

    fake.list_windows = no_bus
    server = _compositor_server(tmp_path, fake, monkeypatch)
    (response,) = _run(server, _call("compositor_windows"))
    result = _result_payload(response)
    assert result["status"] == "refused"
    assert result["capture_refusal"]["code"] == "bus_unavailable"
    assert result["capture_refusal"]["route"] == "compositor-capture --list"
    assert result["postcondition"]["terminal"] is False


def test_compositor_session_disposed_on_close_and_eof(tmp_path, monkeypatch):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch)
    # Owning starts with the first compositor call, never at construction.
    assert fake.closed is False
    _run(
        server,
        _call("compositor_windows"),
        _call("close", request_id=2),
    )
    assert fake.calls == ["windows"]
    assert fake.closed is True

    second = _FakeCompositorSession()
    other = _compositor_server(tmp_path, second, monkeypatch)
    # EOF without close still disposes the owned native connection.
    _run(
        other,
        _call("compositor_windows"),
        _rpc("status", request_id=2),
    )
    assert second.calls == ["windows"]
    assert second.closed is True


def test_focus_encoding_failure_removes_authority_without_relabeling_focus(tmp_path, monkeypatch):
    fake = _FakeCompositorSession()
    server = _compositor_server(tmp_path, fake, monkeypatch, tool_surface="agent")
    read_bytes = Path.read_bytes

    def vanished_image(path):
        if path.suffix == ".png":
            raise OSError("capture vanished after artifact publication")
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", vanished_image)
    (response,) = _run(server, _call("compositor_focus", {"mode": "best_effort", "target": dict(_COMPOSITOR_TARGET)}))
    result = _result_payload(response)
    assert result["outcome"] == "applied"
    assert result["dispatched"] is True
    assert "keyboard_token" not in result
    assert result["keyboard_ready"] is False
    assert _images(response) == []


def test_federated_error_result_states_its_status_so_pre_dispatch_typing_runs():
    """A federated child returns bare details - platform/transport keys plus
    error/error_type - with no `status`. The agent projection gates its entire
    outcome classifier on `status in {"error","failed"}`, so on that path it
    never ran and the body shipped with no `outcome` and no `terminal`.

    The budget oracle reads the wire, not the journal: an outcome-less mutation
    is `unknown_mutation`, which latches the terminal stop. That ended an
    agent's run over a mistyped argument
    (`invoke_menu_item` without `path`) while the desktop was untouched.
    """
    from src.mcp_agent_results import _project_agent_result

    federated_details = {
        "postcondition": {"verified": False, "requires_additional_observation": False,
                          "checks": []},
        "platform": "windows",
        "federated_session": True,
        "companion_transport": "wsl_interop_stdio",
        "error": "Action at index 0: 'invoke_menu_item' requires 'path' or 'value'",
        "error_type": "ScriptError",
    }

    # Without the status the classifier is bypassed entirely - the shape that
    # shipped and cost the lane.
    unstated = _project_agent_result("act", dict(federated_details))["postcondition"]
    assert "mutation_outcome" not in unstated

    # With the invariant restored, the existing tested typing applies.
    stated = dict(federated_details, status="error")
    projected = _project_agent_result("act", stated)["postcondition"]
    assert projected["mutation_outcome"] == "not_applied"
    assert projected["terminal"] is False
    assert projected["retry_allowed"] is True

    # And a federated failure that is NOT provably pre-dispatch still states the
    # conservative reading instead of omitting it.
    opaque = _project_agent_result(
        "act",
        {"status": "error", "platform": "windows", "federated_session": True,
         "error": "companion transport closed mid-write"},
    )["postcondition"]
    assert opaque["mutation_outcome"] == "unknown"
    assert opaque["terminal"] is True


def test_agent_surface_publishes_not_applied_for_a_federated_validation_error(tmp_path):
    """End-to-end on the server path: a client whose error carries bare details
    (the federated child's shape - transport keys, error_type, no `status`)
    must still reach the wire with a decided outcome. Without it the body ships
    outcome-less, the budget oracle reads `unknown_mutation`, and the terminal
    stop latches on a caller typo.
    """
    from src.sdk.contracts import ErrorPayload, Response

    class FederatedValidationClient:
        commands = list(AGENT_TOOL_NAMES)
        protocol = 11

        def close(self):
            return None

        def process(self, request):
            return Response(
                ok=False,
                protocol=11,
                request_id=getattr(request, "id", 1),
                error=ErrorPayload(
                    type="ScriptError",
                    message="Action at index 0: 'invoke_menu_item' requires 'path' or 'value'",
                    details={
                        "postcondition": {"verified": False, "checks": []},
                        "platform": "windows",
                        "federated_session": True,
                        "error_type": "ScriptError",
                    },
                ),
            )

    responses = _serve(
        FederatedValidationClient(),
        _call("act", {"action": {"type": "invoke_menu_item"}}),
        tool_surface="agent",
    )
    body = json.loads(responses[-1]["result"]["content"][0]["text"])
    assert body["error_type"] == "ScriptError"
    assert body["postcondition"]["mutation_outcome"] == "not_applied"
    assert body["postcondition"]["terminal"] is False
    assert body["postcondition"]["retry_allowed"] is True
