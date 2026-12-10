"""An advertised request is one the serving surface can make.

Replayed what
real producers publish, on the surface that served them, and found claims
the surface then refused:

* A single-platform `find` proposed its corrected query with the
  caller's `scope: "workspace"` and advertised it as an exact replay; only a
  federated session serves that scope, so the replay was `unsupported_scope`.
* `navigation_route` called its `perform` runner compatible on the
  bounded agent surface, which does not expose `perform`.
* The served instructions and tool descriptions called a mode-less
  `windows[].attach` value the complete tool input (unchanged it is refused
  `mode_required`), the route description said to replay steps unchanged,
  and a single-platform `windows` description named the unserved scope.
* A wrapped `attach` published its correction under `next.request`, an
  alias the continuation predicate never read, so `next_requires` said only
  a mode was missing while there were no `arguments` at all.

The same
replay across the federated boundary and the route projection:

* The federated router consumed the caller's `platform` before the
  child built its wrapped-attach correction, which was then advertised as an
  exact replay the same router refused for the missing platform.
* A wrapper hid the window identity from the router's cold-selection
  gate; flattened, the correction was advertised as an exact replay the gate
  then refused `ColdAttachRefused`.
* Withdrawing an unserved runner changed the route's canonical bytes
  but kept its `route_id` and `budget.actual_bytes`, so the served route
  failed both production route validators.
* The withdrawn mission runner was replaced by "submit steps[i].request
  in order", which cannot execute: its attach steps lacked the router's
  `platform`, and its return to the starting lane - mission cleanup - has no
  selection authority outside a mission. A served mission template never
  said its caller's mode goes inside each effectful manifest request.

Every test below drives the real producer through the real MCP surface,
replays exactly what that surface advertised, and holds the claim to what
the replay does - with the controls that must keep working.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

import pytest

from src.mcp_agent_results import _next_facts, _serve_route_execution
from src.mcp_server import McpSessionServer
from src.platform import authority
from src.sdk.client import InProcessClient
from src.sdk.contracts import Request
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.navigation_contract import (
    NAVIGATION_ROUTE_SCHEMA,
    NAVIGATION_SCOPES,
    NavigationContractError,
    canonical_json_bytes,
    validate_navigation_payload,
)
from src.sdk.navigation_route import verify_route_digest
from src.session import DesktopSession
from tests.sdk.test_federated_client import _router
from tests.test_session import ColdStartBackend, CollapsedRealizationBackend, FakeBackend

_ROUTE_BUDGET = {"max_bytes": 32768, "max_steps": 8, "max_mutations": 2, "deadline_seconds": 30}
# The route producer's embedded runner requests (perform's, a mission's).
_RUNNER_REQUESTS = {"request", "validate_request", "run_request"}


def _call(server: McpSessionServer, request_id: int, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        wire = server._call_tool(request_id, {"name": name, "arguments": dict(arguments)})
    if "error" in wire:
        return {"jsonrpc_error": wire["error"]}
    block = next(block for block in wire["result"]["content"] if block["type"] == "text")
    return json.loads(block["text"])


def _session(tmp_path: Path, backend: Any, name: str) -> DesktopSession:
    session = DesktopSession(backend, tmp_path / name, settle=0, annotate=False)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    return session


def _federated_server(tmp_path: Path, surface: str = "agent") -> McpSessionServer:
    router = FederatedDesktopClient(
        InProcessClient(_session(tmp_path, FakeBackend(), "left")),
        InProcessClient(_session(tmp_path, FakeBackend(), "right")),
        mission_root=tmp_path / "mission",
    )
    return McpSessionServer(router, tool_surface=surface, federated=True)


def _flags(result: Dict[str, Any]) -> tuple[Any, Any]:
    post = result["postcondition"]
    return post["continuation_available"], post["requires_exact_next_replay"]


def _refused_unsupported_scope(result: Dict[str, Any]) -> bool:
    refusal = result.get("refusal")
    codes = {result.get("error"), result.get("code"),
             refusal.get("code") if isinstance(refusal, dict) else None}
    return "unsupported_scope" in codes


def _cold_federated_server(tmp_path: Path, surface: str) -> tuple[McpSessionServer, ColdStartBackend]:
    """A federated server over two cold sessions, as the CLI builds one: the
    router serves an inventory whose rows no find has vouched for."""
    wslg = ColdStartBackend()
    router = FederatedDesktopClient(
        InProcessClient(DesktopSession(wslg, tmp_path / "left", settle=0, annotate=False)),
        InProcessClient(DesktopSession(ColdStartBackend(), tmp_path / "right", settle=0, annotate=False)),
        mission_root=tmp_path / "mission",
    )
    return McpSessionServer(router, tool_surface=surface, federated=True), wslg


def _assert_sealed(route: Dict[str, Any]) -> None:
    """Both production route validators accept the route exactly as served,
    and its byte receipt measures exactly those canonical bytes."""
    validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, route)
    verify_route_digest(route)
    assert route["budget"]["actual_bytes"] == len(canonical_json_bytes(route))


def _produced_and_served(server: McpSessionServer, request_id: int, arguments: Dict[str, Any]):
    """The route the producer returned to the server, and the route served."""
    produced: list[Dict[str, Any]] = []
    process = server.client.process

    def recording(request: Request) -> Any:
        response = process(request)
        if request.command == "navigation_route":
            produced.append(copy.deepcopy(response.result))
        return response

    with patch.object(server.client, "process", side_effect=recording):
        served = _call(server, request_id, "navigation_route", arguments)
    return produced[-1], served


def _replay_steps(server: McpSessionServer, route: Dict[str, Any], first_id: int) -> list[Dict[str, Any]]:
    """Submit each steps[i].request in order exactly as published, adding
    only the caller's own mode to an effectful step; stop at a failure."""
    results = []
    for request_id, step in enumerate(route["steps"], start=first_id):
        request = dict(step["request"])
        command = request.pop("command")
        if authority.requires_mode(command, request):
            assert step["class"] != "read"
            request["mode"] = "best_effort"  # the caller's own; a route cannot choose it
        result = _call(server, request_id, command, request)
        results.append({"step_id": step["step_id"], **result})
        if result.get("status") in {"error", "refused", "failed"} or "jsonrpc_error" in result:
            break
    return results


# -- F1: a scope the serving session does not serve -------------------------


def test_a_scope_this_session_does_not_serve_is_never_advertised_as_a_replay(tmp_path: Path) -> None:
    """The corrected query keeps the caller's own scope - nothing chooses
    another for it - so on a single-platform surface it is guidance that
    names the scopes served: unchanged it is refused exactly as the flags
    now say, and with a served scope it runs."""
    server = McpSessionServer(_session(tmp_path, FakeBackend(), "local"), tool_surface="agent")
    try:
        refused = _call(server, 1, "find", {"query": {"label": "Agent Tools"}, "scope": "workspace"})
        proposal = refused["next"]
        assert proposal["command"] == "find"
        assert proposal["arguments"]["query"] == {"name": "Agent Tools"}
        assert proposal["arguments"]["scope"] == "workspace"
        assert _flags(refused) == (False, False)
        assert refused["postcondition"]["next_requires"] == ["scope=current_window|active_platform"]

        literal = _call(server, 2, proposal["command"], proposal["arguments"])
        assert literal["status"] == "refused" and _refused_unsupported_scope(literal)

        served = _call(server, 3, "find", {**proposal["arguments"], "scope": "active_platform"})
        assert served["status"] == "visible"
    finally:
        server._dispose()


@pytest.mark.parametrize("scope", ["current_window", "active_platform"])
def test_a_served_scope_keeps_its_exact_replay(tmp_path: Path, scope: str) -> None:
    """Control: the same producer at a scope this session serves still
    advertises an exact replay, and the unchanged replay finds the target."""
    server = McpSessionServer(_session(tmp_path, FakeBackend(), "local"), tool_surface="agent")
    try:
        refused = _call(server, 1, "find", {"query": {"label": "Agent Tools"}, "scope": scope})
        assert _flags(refused) == (True, True)
        assert "next_requires" not in refused["postcondition"]
        replayed = _call(server, 2, refused["next"]["command"], refused["next"]["arguments"])
        assert replayed["status"] == "visible"
    finally:
        server._dispose()


def test_the_same_workspace_request_is_an_exact_replay_where_it_is_served(tmp_path: Path) -> None:
    """The federated/non-federated distinction: the byte-identical request
    the single-platform producer published is a whole request on a
    federated surface, which serves it."""
    local = McpSessionServer(_session(tmp_path, FakeBackend(), "local"), tool_surface="agent")
    federated = _federated_server(tmp_path)
    try:
        proposal = _call(local, 1, "find", {"query": {"label": "Agent Tools"}, "scope": "workspace"})["next"]
        facts = _next_facts(proposal, federated._tool_schemas)
        assert (facts["continuation_available"], facts["requires_exact_next_replay"]) == (True, True)
        replayed = _call(federated, 2, proposal["command"], proposal["arguments"])
        assert replayed["status"] == "ambiguous" and len(replayed["searched_windows"]) == 2
        assert not _refused_unsupported_scope(replayed)
    finally:
        local._dispose()
        federated._dispose()


@pytest.mark.parametrize("surface", ["agent", "full"])
@pytest.mark.parametrize("federated", [False, True], ids=["single_platform", "federated"])
def test_each_surface_publishes_exactly_the_scopes_its_session_serves(
        tmp_path: Path, surface: str, federated: bool) -> None:
    """The served `scope` enum is what a caller - and the continuation
    predicate - reads to know whether a scope can be served, so it must be
    exactly the scopes the serving session does not refuse."""
    server = (
        _federated_server(tmp_path, surface)
        if federated
        else McpSessionServer(_session(tmp_path, FakeBackend(), "local"), tool_surface=surface)
    )
    requests = {
        "find": lambda scope: {"query": {"name": "Agent Tools"}, "scope": scope},
        "navigation_route": lambda scope: {"goal": {"name": "Agent Tools"}, "scope": scope,
                                           "source_brief_revision": None, "budget": _ROUTE_BUDGET},
    }
    try:
        request_id = 0
        for tool, request in requests.items():
            published = server._tool_schemas[tool]["properties"]["scope"]["enum"]
            for scope in NAVIGATION_SCOPES:
                request_id += 1
                result = _call(server, request_id, tool, request(scope))
                assert (not _refused_unsupported_scope(result)) == (scope in published), (tool, scope, result)
    finally:
        server._dispose()


# -- F2: a route runner the serving surface does not expose -----------------


def _at(value: Any, path: list[Any]) -> Any:
    for key in path:
        value = value[key]
    return value


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_route_runner_is_compatible_only_where_it_is_served(tmp_path: Path, surface: str) -> None:
    """Where `perform` is a tool the embedded runner request runs with the
    caller's own mode at the path `caller_mode` names; where it is not, no
    runner is advertised and the steps the route offers run in its place,
    each completed only with the caller's mode. Either way one expansion."""
    backend = CollapsedRealizationBackend()
    server = McpSessionServer(_session(tmp_path, backend, "route"), tool_surface=surface)
    try:
        route = _call(server, 1, "navigation_route", {
            "goal": {"name": "Advanced navigation", "role": "expander"},
            "scope": "current_window", "source_brief_revision": None, "budget": _ROUTE_BUDGET})
        execution = route["source"]["execution"]
        served = "perform" in server._tool_names
        assert served is (surface == "full")
        assert execution["compatible"] is served
        assert execution["direct_steps"] is True
        if served:
            assert execution["caller_mode"] == [["request"]]
            completed = copy.deepcopy(execution)
            for path in execution["caller_mode"]:
                _at(completed, path)["mode"] = "best_effort"
            runner = dict(completed["request"])
            ran = _call(server, 2, runner.pop("command"), runner)
            assert ran["status"] == "verified"
        else:
            assert execution["runner"] is None
            assert not (_RUNNER_REQUESTS | {"caller_mode"}) & set(execution)
            assert "perform:available_tool" in execution["reason"]
            refused = _call(server, 2, "perform", {"plan": {"steps": []}, "mode": "best_effort"})
            assert "unknown tool 'perform'" in refused["jsonrpc_error"]["message"]
            replayed = _replay_steps(server, route, 3)
            assert [step.get("status") for step in replayed] == ["ok"] * len(route["steps"])
        assert (backend.expand_calls, backend.expanded) == (1, True)
    finally:
        server._dispose()


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_mission_runner_is_compatible_only_where_the_mission_tools_are_served(surface: str) -> None:
    """A cross-platform route's runner is the mission, served on the full
    surface only; its steps are never offered in its place, because its
    return to the starting lane is the mission's own cleanup."""
    router, wslg, _windows = _router()
    server = McpSessionServer(router, tool_surface=surface, federated=True)
    try:
        assert router.process(Request(command="attach", args={
            "platform": "wslg", "window_id": "101", "observe": False})).ok
        wslg.find_absent = True
        route = _call(server, 1, "navigation_route", {
            "goal": {"name": "Windows sentinel", "role": "EditControl"},
            "scope": "workspace", "source_brief_revision": None, "budget": _ROUTE_BUDGET})
        execution = route["source"]["execution"]
        served = {"mission_validate", "mission_run"} <= server._tool_names
        assert served is (surface == "full")
        assert execution["compatible"] is served
        assert execution["direct_steps"] is False
        assert execution["conditional_next"]["manual_mutation_fallback"] == "forbidden_when_required"
        _assert_sealed(route)
        if served:
            assert execution["caller_mode"]
        else:
            assert execution["runner"] is None
            assert not (_RUNNER_REQUESTS | {"caller_mode"}) & set(execution)
            assert "mission_run:available_tool" in execution["reason"]
    finally:
        server._dispose()


# -- F4: the wrapped-attach correction --------------------------------------


def test_a_wrapped_attach_proposes_its_own_request_flattened(tmp_path: Path) -> None:
    """The caller's own request with the wrapped row's fields at the top
    level - its own mode included - is a whole request: advertised as an
    exact replay, and the unchanged replay attaches the row's window."""
    backend = ColdStartBackend()
    server = McpSessionServer(
        DesktopSession(backend, tmp_path / "cold", settle=0, annotate=False), tool_surface="agent")
    try:
        row = _call(server, 1, "windows", {})["windows"][0]["attach"]
        wrapped = _call(server, 2, "attach", {"selector": dict(row), "mode": "best_effort"})
        assert wrapped["attached"] is False and backend.attached is False
        proposal = wrapped["next"]
        assert proposal["command"] == "attach"
        assert proposal["arguments"] == {**row, "mode": "best_effort"}
        assert _flags(wrapped) == (True, True)
        assert "next_requires" not in wrapped["postcondition"]

        replayed = _call(server, 3, proposal["command"], proposal["arguments"])
        assert (replayed["status"], replayed["attached"]) == ("ok", True)
        assert str(replayed["window_id"]) == str(row["window_id"]) and backend.attached is True
    finally:
        server._dispose()


# -- R1: a federated attach correction is a request this router admits -------


def _wslg_row(server: McpSessionServer) -> Dict[str, Any]:
    return next(row for row in _call(server, 1, "windows", {})["windows"] if row["platform"] == "wslg")


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_federated_wrapped_attach_keeps_the_platform_the_router_consumed(
        tmp_path: Path, surface: str) -> None:
    """The router routes by the caller's `platform` and removes it before the
    child sees the request; the child's flattened correction is qualified
    with that same platform - nothing else is added - so the exact replay it
    is advertised as attaches. The selector carries the caller's exact
    title, which isolates routing context from window selection."""
    server, wslg = _cold_federated_server(tmp_path, surface)
    try:
        row = _wslg_row(server)
        selector = {key: value for key, value in row["attach"].items() if key != "platform"}
        sent = {"platform": "wslg", "mode": "best_effort", "selector": {**selector, "title": row["title"]}}
        wrapped = _call(server, 2, "attach", sent)
        assert wrapped["attached"] is False and wslg.switch_calls == []
        proposal = wrapped["next"]
        assert proposal["arguments"] == {
            **selector, "title": row["title"], "platform": "wslg", "mode": "best_effort"}
        assert "requires" not in proposal
        assert _flags(wrapped) == (True, True)

        replayed = _call(server, 3, proposal["command"], proposal["arguments"])
        assert (replayed["attached"], replayed["active_platform"]) == (True, "wslg")
    finally:
        server._dispose()


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_federated_correction_no_find_vouched_for_stays_guidance(tmp_path: Path, surface: str) -> None:
    """A wrapper hid the row's identity from the router's cold-selection
    gate. Flattened, the correction is a complete request - the caller's own
    platform, selector and mode - that the gate refuses until a find vouches
    for that window or the task names its exact title, so it is guidance
    naming the selection it lacks: replayed unchanged it is refused exactly
    as the flags say, and nothing switches. Nothing supplies the title, a
    voucher, a platform or a mode for the caller; with the caller's exact
    title the same request attaches."""
    server, wslg = _cold_federated_server(tmp_path, surface)
    try:
        row = _wslg_row(server)
        wrapped = _call(server, 2, "attach", {
            "platform": "wslg", "mode": "best_effort", "selector": dict(row["attach"])})
        proposal = wrapped["next"]
        assert proposal["arguments"] == {**row["attach"], "mode": "best_effort"}
        assert _flags(wrapped) == (False, False)
        assert wrapped["postcondition"]["next_requires"] == ["task_bound_selection"]
        assert proposal["requires"] == ["task_bound_selection"]

        literal = _call(server, 3, proposal["command"], proposal["arguments"])
        assert literal.get("attached") is not True
        assert literal["error_type"] == "ColdAttachRefused"
        assert wslg.switch_calls == []

        titled = _call(server, 4, "attach", {**proposal["arguments"], "title": row["title"]})
        assert (titled["attached"], titled["active_platform"]) == (True, "wslg")
    finally:
        server._dispose()


# -- a served route is sealed over the bytes it serves --------------------


def _cross_platform_route_server(surface: str) -> tuple[McpSessionServer, Any]:
    router, wslg, _windows = _router()
    server = McpSessionServer(router, tool_surface=surface, federated=True)
    assert router.process(Request(command="attach", args={
        "platform": "wslg", "window_id": "101", "observe": False})).ok
    wslg.find_absent = True
    return server, router


_SENTINEL_ROUTE = {
    "goal": {"name": "Windows sentinel", "role": "EditControl"},
    "scope": "workspace", "source_brief_revision": None, "budget": _ROUTE_BUDGET,
}


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_served_route_is_sealed_over_the_bytes_it_serves(surface: str) -> None:
    """Withdrawing an unserved runner changes the route's canonical bytes, so
    the served route carries its own seal over exactly those bytes - both
    production validators accept it unchanged - and names the producer's
    route it was projected from. A route the catalog leaves alone is served
    exactly as produced."""
    server, _router_client = _cross_platform_route_server(surface)
    try:
        produced, served = _produced_and_served(server, 1, _SENTINEL_ROUTE)
        _assert_sealed(produced)
        _assert_sealed(served)
        if surface == "full":
            assert served == produced
        else:
            assert served["source"]["execution"]["projected_from"] == produced["route_id"]
            assert served["route_id"] != produced["route_id"]
            assert served["budget"]["actual_bytes"] < produced["budget"]["actual_bytes"]
            unprojected = {"route_id", "source", "budget"}
            assert ({key: value for key, value in served.items() if key not in unprojected}
                    == {key: value for key, value in produced.items() if key not in unprojected})
    finally:
        server._dispose()


def test_a_route_whose_own_seal_fails_is_never_sealed_by_its_projection() -> None:
    """The projection seals only over a route whose own seal holds: a route
    altered after the producer sealed it still loses its unserved runner -
    no false runner claim - but stays unsealed, so a strict consumer keeps
    refusing it, and it is attributed to no producer route."""
    server, _router_client = _cross_platform_route_server("agent")
    try:
        produced, _served = _produced_and_served(server, 1, _SENTINEL_ROUTE)
        altered = copy.deepcopy(produced)
        altered["steps"][2]["request"]["query"]["name"] = "Another target"
        projected = _serve_route_execution(altered, tools=server._tool_schemas)
        assert projected["source"]["execution"]["runner"] is None
        assert "projected_from" not in projected["source"]["execution"]
        with pytest.raises(NavigationContractError) as refused:
            validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, projected)
        assert refused.value.code == "route_invalidated"
    finally:
        server._dispose()


# -- route steps are offered only where they execute ---------------------


def test_steps_a_surface_does_not_serve_are_not_offered(tmp_path: Path) -> None:
    """Catalog control: the steps take a withdrawn runner's place only as
    requests the serving catalog has. Served by a table without `act`, the
    act-only route offers neither `perform` nor its `act` step - it names
    both gaps and offers no request - while the agent table offers the step,
    and either projection is sealed over what it serves."""
    server = McpSessionServer(_session(tmp_path, CollapsedRealizationBackend(), "route"), tool_surface="agent")
    try:
        produced, _served = _produced_and_served(server, 1, {
            "goal": {"name": "Advanced navigation", "role": "expander"},
            "scope": "current_window", "source_brief_revision": None, "budget": _ROUTE_BUDGET})
        without_act = {name: schema for name, schema in server._tool_schemas.items() if name != "act"}
        unserved = _serve_route_execution(produced, tools=without_act)["source"]["execution"]
        assert (unserved["compatible"], unserved["direct_steps"]) == (False, False)
        assert "perform:available_tool" in unserved["reason"]
        assert "expand-navigation:available_tool" in unserved["reason"]
        assert unserved["certainty"] == "no request of this route executes on this surface"
        served = _serve_route_execution(produced, tools=server._tool_schemas)
        assert served["source"]["execution"]["direct_steps"] is True
        _assert_sealed(served)
        _assert_sealed(_serve_route_execution(produced, tools=without_act))
    finally:
        server._dispose()


def test_a_withdrawn_mission_runner_leaves_no_substitute_on_this_surface() -> None:
    """The agent surface serves neither mission tool, and the route's steps
    are no substitute for the mission: submitted anyway, in order, each as
    published plus the caller's mode on effectful steps, the target is
    reached but the return to the starting lane is refused - outside a
    mission that cleanup attach has no selection authority - and the session
    is left on the other lane. So the served route offers no request that
    executes it, and says so."""
    server, router = _cross_platform_route_server("agent")
    try:
        route = _call(server, 1, "navigation_route", _SENTINEL_ROUTE)
        replayed = _replay_steps(server, route, 2)
        assert [step["step_id"] for step in replayed] == [step["step_id"] for step in route["steps"]]
        assert replayed[1]["attached"] is True
        assert replayed[-1]["step_id"] == "return-starting-attachment"
        assert replayed[-1]["error_type"] == "ColdAttachRefused"
        assert router.active_platform == "windows"

        execution = route["source"]["execution"]
        assert (execution["compatible"], execution["runner"]) == (False, None)
        assert execution["direct_steps"] is False
        assert "mission_validate:available_tool" in execution["reason"]
    finally:
        server._dispose()


def test_a_federated_route_attach_step_is_a_request_the_router_admits() -> None:
    """A single-lane federated route runs as its own steps. Its attach step
    carries the platform the router admits it by - the step row's own - so,
    replayed in order with only the caller's mode on effectful steps, it
    attaches the target window and the target is found there."""
    router, wslg, _windows = _router()
    server = McpSessionServer(router, tool_surface="agent", federated=True)
    try:
        wslg.find_absent = True
        route = _call(server, 1, "navigation_route", _SENTINEL_ROUTE)
        replayed = _replay_steps(server, route, 2)
        assert [step.get("status") for step in replayed] == ["ok", "ok", "visible"]
        attach = next(step for step in route["steps"] if step["request"]["command"] == "attach")
        assert attach["request"]["platform"] == attach["platform"]
        assert router.active_platform == attach["platform"]
        execution = route["source"]["execution"]
        assert (execution["compatible"], execution["direct_steps"]) == (False, True)
    finally:
        server._dispose()


class _AdmittingWslgBackend(FakeBackend):
    """The WSLg window behind a real session, so its attach meets the
    session's own admission - which refuses an attach that names no mode."""

    def __init__(self) -> None:
        super().__init__()
        self.window_id = "101"

    def list_windows(self) -> list[Dict[str, Any]]:
        return [{"window_id": "101", "title": "Wslg", "focused": True}]


@pytest.mark.parametrize("completion", ["literal", "top_level_mode", "caller_mode"])
def test_a_mission_template_runs_only_completed_where_caller_mode_says(
        tmp_path: Path, completion: str) -> None:
    """`mission_run` takes no mode of its own: the caller's mode goes inside
    each effectful manifest request, at the paths `caller_mode` lists. With a
    real admitting session for the WSLg attach, the literal template stops
    at that attach, a top-level mode is refused before anything dispatches,
    and only the template completed exactly at `caller_mode` validates and
    runs to verified - the return to the starting lane included."""
    router, wslg, windows = _router()
    server = McpSessionServer(router, tool_surface="full", federated=True)
    session = DesktopSession(_AdmittingWslgBackend(), tmp_path / "wslg", settle=0, annotate=False)
    admitting = InProcessClient(session)
    admitted: list[tuple[Any, bool]] = []
    fixture_process = wslg.process

    def dispatch(request: Request) -> Any:
        if request.command != "attach":
            return fixture_process(request)
        response = admitting.process(request)
        admitted.append((request.args.get("mode"), response.ok))
        return response

    try:
        assert router.process(Request(command="attach", args={
            "platform": "windows", "hwnd": "202", "observe": False, "mode": "best_effort"})).ok
        windows.find_absent = True
        route = _call(server, 1, "navigation_route", {
            "goal": {"name": "Agent Tools", "role": "button"},
            "scope": "workspace", "source_brief_revision": None, "budget": _ROUTE_BUDGET})
        execution = copy.deepcopy(route["source"]["execution"])
        assert (execution["runner"], execution["direct_steps"]) == ("mission", False)
        assert execution["caller_mode"]
        arguments: Dict[str, Any] = {"manifest": copy.deepcopy(execution["run_request"]["manifest"])}
        if completion == "top_level_mode":
            arguments["mode"] = "best_effort"
        elif completion == "caller_mode":
            for path in execution["caller_mode"]:
                _at(execution, path)["mode"] = "best_effort"
            validated = _call(server, 2, "mission_validate", {"manifest": execution["validate_request"]["manifest"]})
            assert validated["valid"] is True
            arguments = {"manifest": execution["run_request"]["manifest"]}
        with patch.object(wslg, "process", side_effect=dispatch):
            ran = _call(server, 3, "mission_run", arguments)
        if completion == "literal":
            assert ran["mission_outcome"] != "verified"
            assert admitted == [(None, False)]
        elif completion == "top_level_mode":
            assert "unknown fields: ['mode']" in ran["error"]
            assert admitted == []
        else:
            assert ran["mission_outcome"] == "verified"
            assert admitted == [("best_effort", True)]
            assert router.active_platform == "windows"
    finally:
        server._dispose()
        session.close()


# -- F3: what the surface tells a caller to send is what it accepts ----------

#: A sentence that hands the caller a `windows[].attach` value to send.
_ATTACH_HANDOFF = re.compile(r"windows\[\]\.attach|`attach` value|attach object|selected value", re.IGNORECASE)
_SEND = re.compile(r"\b(pass|replay|send)\b", re.IGNORECASE)
#: A sentence that tells the caller to replay a route's step requests.
_ROUTE_STEPS = re.compile(r"steps\[i\]\.request")
#: A scope a sentence tells the caller to search with.
_NAMED_SCOPE = re.compile(r"scope\s*=\s*'?(current_window|active_platform|workspace)\b")
#: The sentence asks for the caller's own explicit mode (not merely names
#: `mode_required`).
_CALLERS_MODE = re.compile(r"explicit `?mode\b")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return []


def _served_guidance(server: McpSessionServer, *, federated: bool) -> Dict[str, list[str]]:
    """Every sentence this surface tells a caller: its `initialize`
    instructions, each served tool description, and the guidance its own
    `windows` - and, single-platform, a target-less `attach` - return."""
    initialize = server._handle_line(json.dumps({"jsonrpc": "2.0", "id": 101, "method": "initialize"}))
    listed = server._handle_line(json.dumps({"jsonrpc": "2.0", "id": 102, "method": "tools/list"}))
    texts = {"instructions": [initialize["result"]["instructions"]]}
    for tool in listed["result"]["tools"]:
        texts[f"{tool['name']} description"] = [tool["description"]]
    windows = _call(server, 103, "windows", {})
    texts["windows result"] = _strings(windows.get("next")) + _strings(windows.get("selection_guidance"))
    if not federated:
        texts["target-less attach"] = _strings(_call(server, 104, "attach", {"mode": "best_effort"}).get("next"))
    return {
        where: [sentence for text in found for sentence in re.split(r"(?<=\.)\s+", text) if sentence]
        for where, found in texts.items()
    }


@pytest.mark.parametrize("surface", ["agent", "full"])
@pytest.mark.parametrize("federated", [False, True], ids=["single_platform", "federated"])
def test_served_guidance_asks_for_what_the_served_contract_requires(
        tmp_path: Path, surface: str, federated: bool) -> None:
    """`attach` is effectful: its served schema requires `mode`, the
    selector alone is refused `mode_required`, and nothing defaults the mode.
    So every sentence that hands the caller a `windows[].attach` value, or
    route steps to replay, must name the caller's own mode; a route's steps
    are a way to submit it only where `source.execution.direct_steps` says
    so (a mission's never are), so every sentence handing them over must
    be conditioned on it; and every scope a sentence tells the caller to
    search with must be one the serving `find` accepts."""
    if federated:
        server = _federated_server(tmp_path, surface)
    else:
        server = McpSessionServer(
            DesktopSession(ColdStartBackend(), tmp_path / "cold", settle=0, annotate=False), tool_surface=surface)
    try:
        assert "mode" in server._tool_schemas["attach"]["required"]
        guidance = _served_guidance(server, federated=federated)
        handoffs = {
            where: [s for s in sentences if _ATTACH_HANDOFF.search(s) and _SEND.search(s)]
            for where, sentences in guidance.items()
        }
        # Not vacuous: the instructions, the attach description and the
        # inventory's own guidance each hand over the selector.
        assert all(handoffs[where] for where in ("instructions", "attach description", "windows result"))
        assert [s for found in handoffs.values() for s in found if not _CALLERS_MODE.search(s)] == []
        route_steps = [s for sentences in guidance.values() for s in sentences
                       if _ROUTE_STEPS.search(s) and _SEND.search(s)]
        assert route_steps and [s for s in route_steps if not _CALLERS_MODE.search(s)] == []
        assert [s for s in route_steps if "direct_steps" not in s] == []
        request_id = 200
        for sentences in guidance.values():
            for scope in (match for s in sentences for match in _NAMED_SCOPE.findall(s)):
                request_id += 1
                searched = _call(server, request_id, "find", {"query": {"name": "Agent Tools"}, "scope": scope})
                assert not _refused_unsupported_scope(searched), (scope, searched)
        if not federated:
            # The contract the sentences describe: the selector alone is
            # refused before anything runs; with the caller's mode it attaches.
            row = _call(server, 300, "windows", {})["windows"][0]["attach"]
            alone = _call(server, 301, "attach", dict(row))
            assert (alone["status"], alone["error"]) == ("refused", "mode_required")
            completed = _call(server, 302, "attach", {**row, "mode": "best_effort"})
            assert (completed["status"], completed["attached"]) == ("ok", True)
    finally:
        server._dispose()
