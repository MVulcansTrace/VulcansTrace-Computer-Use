"""An advertised continuation is a request you can make as it stands.

`continuation_available` / `requires_exact_next_replay` promise that calling
`next.command` with `next.arguments` unchanged IS the proposed request. A
string command beside an object `arguments` used to be enough to earn them,
so a `find` that proposed an `act` - which names no `mode`, because a
producer cannot choose the caller's mode and nothing may default it - was
advertised as an exact replay that the server then refused `mode_required`;
a cold federated `find` proposal with no query and its `scope` outside
`arguments` was advertised too. These tests replay what the producers
actually return, through the real agent surface, and hold the flags to what
the replay does.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

import pytest

from src.mcp_server import McpSessionServer
from src.sdk.client import InProcessClient
from src.sdk.contracts import Request
from src.sdk.federated_client import FederatedDesktopClient
from src.session import DesktopSession
from tests.test_session import FakeBackend


def _payload(wire: Dict[str, Any]) -> Dict[str, Any]:
    block = next(block for block in wire["result"]["content"] if block["type"] == "text")
    return json.loads(block["text"])


def _session(tmp_path: Path, backend: FakeBackend, name: str, *, observed: bool = True) -> DesktopSession:
    session = DesktopSession(backend, tmp_path / name, settle=0, annotate=False)
    if observed:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
    return session


def _call(server: McpSessionServer, request_id: int, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        return _payload(server._call_tool(request_id, {"name": name, "arguments": dict(arguments)}))


def test_a_find_that_proposes_an_act_advertises_what_replaying_it_makes(tmp_path: Path) -> None:
    """The proposal is complete except for the caller's own mode: unchanged
    it is refused before anything runs, with the mode added and nothing
    else it is the click. The flags and `next_requires` say exactly that."""
    backend = FakeBackend()
    server = McpSessionServer(_session(tmp_path, backend, "session"), tool_surface="agent")
    try:
        found = _call(server, 1, "find", {"query": {"name": "Agent Tools", "role": "button"},
                                         "scope": "current_window", "fresh": False, "return_handle": True})
        proposal = found["next"]
        assert proposal["command"] == "act" and "mode" not in proposal["arguments"]
        post = found["postcondition"]
        assert (post["continuation_available"], post["requires_exact_next_replay"]) == (False, False)
        assert post.get("next_requires") == ["mode"]
        unchanged = _call(server, 2, proposal["command"], proposal["arguments"])
        assert (unchanged["status"], unchanged["error"]) == ("refused", "mode_required")
        assert backend.click_calls == []
        completed = _call(server, 3, proposal["command"], {**proposal["arguments"], "mode": "best_effort"})
        assert completed["status"] == "ok" and len(backend.click_calls) == 1
    finally:
        server._dispose()


def test_a_complete_continuation_is_still_advertised_and_replays_unchanged(tmp_path: Path) -> None:
    """A read needs no mode: a `find` with no retained scene proposes an
    `observe`, which stays an exact replay - and replays."""
    server = McpSessionServer(_session(tmp_path, FakeBackend(), "session", observed=False), tool_surface="agent")
    try:
        found = _call(server, 1, "find", {"query": {"name": "Agent Tools", "role": "button"},
                                         "scope": "current_window"})
        proposal = found["next"]
        assert proposal["command"] == "observe"
        post = found["postcondition"]
        assert (post["continuation_available"], post["requires_exact_next_replay"]) == (True, True)
        assert "next_requires" not in post
        replayed = _call(server, 2, proposal["command"], proposal.get("arguments", {}))
        assert replayed.get("status") in (None, "ok") and "error" not in replayed
    finally:
        server._dispose()


def test_cold_federated_guidance_to_find_is_not_advertised_as_a_request(tmp_path: Path) -> None:
    """Cold, a federated attach refusal and a brief point at a workspace
    `find` with no query and `scope` beside `command`: guidance the task
    completes, never an exact replay - its literal replay is refused."""
    left = _session(tmp_path, FakeBackend(), "left")
    right = _session(tmp_path, FakeBackend(), "right")
    router = FederatedDesktopClient(InProcessClient(left), InProcessClient(right), mission_root=tmp_path / "mission")
    server = McpSessionServer(router, tool_surface="agent", federated=True)
    try:
        brief = _call(server, 1, "brief", {"navigation": {"fresh": False, "max_bytes": 16384, "max_items": 64,
                                                          "max_fresh_probes": 0, "deadline_ms": 2000}})
        default_next = brief["router"]["target_selection_gate"]["default_next"]
        assert default_next["command"] == "find" and "arguments" not in default_next
        assert brief.get("next") is None  # not promoted: there is no request to make yet
        _call(server, 2, "windows", {})
        refused = _call(server, 3, "attach", {"platform": "wslg", "window_id": "0x123", "mode": "best_effort"})
        assert refused["error_type"] == "ColdAttachRefused"
        post = refused["postcondition"]
        assert (post["continuation_available"], post["requires_exact_next_replay"]) == (False, False)
        assert post["next_requires"] == ["query|handle", "arguments.scope", "arguments.fresh"]
        literal = _call(server, 4, refused["next"]["command"], refused["next"].get("arguments", {}))
        assert literal["status"] == "error"
        assert literal["postcondition"]["continuation_available"] is False
        # The router's own result - what a JSONL or SDK caller reads - presets
        # no continuation either.
        raw = router.process(Request(command="attach", args={
            "platform": "wslg", "window_id": "0x123", "mode": "best_effort"}))
        assert raw.ok is False and raw.error is not None and raw.error.details is not None
        assert raw.error.details["postcondition"]["continuation_available"] is False
    finally:
        server._dispose()


@pytest.mark.parametrize(("proposal", "gaps"), [
    pytest.param({"command": "act", "arguments": {"action": {"type": "click"}, "mode": "best_effort"}}, [],
                 id="effectful_with_its_mode"),
    pytest.param({"command": "act", "arguments": {"action": {"type": "click"}, "mode": "fast"}}, ["mode"],
                 id="effectful_with_no_valid_mode"),
    pytest.param({"command": "find", "arguments": {"handle": "target:x", "realization": {"enabled": True}}}, ["mode"],
                 id="realizing_find"),
    pytest.param({"command": "find", "arguments": {"query": {"name": "Save"}, "handle": "target:x"}},
                 ["query|handle"], id="two_locators"),
    pytest.param({"command": "type", "arguments": {"query": {"name": "Box"}, "mode": "best_effort"}}, ["text"],
                 id="schema_required_argument"),
    pytest.param({"command": "observe", "verbosity": "compact"}, ["arguments.verbosity"],
                 id="request_field_outside_arguments"),
    pytest.param({"command": "get_node", "arguments": {"node_id": "tree:x"}}, ["available_tool"],
                 id="not_a_tool_of_this_surface"),
])
def test_continuation_gaps_name_what_an_unchanged_replay_lacks(
        proposal: Dict[str, Any], gaps: list[str]) -> None:
    from src.continuation_contract import continuation_gaps
    from src.mcp_agent_results import _default_agent_tool_schemas

    assert continuation_gaps(proposal, tools=_default_agent_tool_schemas()) == gaps
