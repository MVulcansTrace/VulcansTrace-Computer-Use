"""Mission origin is who dispatched a request, never what the request says.

The federated router's cold-selection gate refuses an attach to an
inventory row no find has vouched for unless the task names the window's
exact native title (`ColdAttachRefused`). A step of a mission the router
itself runs is exempt by design.

The exemption used to be keyed on the request id: any id starting
`mission-request:`. Every
transport lets its caller write that id - the JSON-RPC id over MCP, the line
`id` of the JSONL session, any in-process `Request` - so a caller naming the
prefix attached cold, and its receipt read like a vouched attach.

The router now hands its own `MissionRunner` a private dispatcher; only a
request served through it is a mission step, and the id stays correlation.
Every test here guards that, except the two controls named as such: the
exemption still covers the cold-selection gate alone, and a correction
advertised for the caller is still judged as the caller's replay.
"""

from __future__ import annotations

import hashlib
import io
import json
import threading
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

import pytest

from src.mcp_server import McpSessionServer
from src.sdk.client import InProcessClient, serve_jsonl
from src.sdk.contracts import Request, Response
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import MISSION_MANIFEST_SCHEMA
from src.session import DesktopSession
from tests.sdk.test_federated_client import _router
from tests.sdk.test_mission_checkpoint import _ClipboardBridge, _DurableChild, _SharedDesktop
from tests.test_session import ColdStartBackend

_MODE = "best_effort"
# ColdStartBackend's one desktop window and its exact native title.
_ROW = {"platform": "wslg", "window_id": "9001"}
_TITLE = "VulcansTrace"
_FORGED_IDS = (
    "mission-request:forged-by-caller",
    "mission-request:" + hashlib.sha256(b"forged\x00attach").hexdigest(),
)


def _no_ocr():
    return patch("src.vision.ocr.list_text", return_value=[])


def _cold_router(tmp_path: Path) -> tuple[FederatedDesktopClient, ColdStartBackend]:
    """A federated router over two cold in-process sessions, as the CLI
    builds one; the WSLg backend records every native switch."""
    wslg = ColdStartBackend()
    router = FederatedDesktopClient(
        InProcessClient(DesktopSession(wslg, tmp_path / "left", settle=0, annotate=False)),
        InProcessClient(DesktopSession(ColdStartBackend(), tmp_path / "right", settle=0, annotate=False)),
        mission_root=tmp_path / "mission",
    )
    return router, wslg


def _rpc(server: McpSessionServer, request_id: Any, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """One JSON-RPC line through the server's own line handler, so the id is
    exactly what a client wrote on the wire."""
    line = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}})
    with _no_ocr():
        wire = server._handle_line(line)
    assert wire is not None and wire["id"] == request_id
    block = next(block for block in wire["result"]["content"] if block["type"] == "text")
    return json.loads(block["text"])


def _manifest(*steps: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "mission-origin",
        "budget": {"deadline_seconds": 60, "max_steps": 8, "max_mutations": 4},
        "evidence": {"mode": "structured"},
        "steps": list(steps),
        "cleanup": [],
    }


def _attach_step(step_id: str, platform: str, **selector: Any) -> Dict[str, Any]:
    return {"step_id": step_id, "platform": platform,
            "request": {"command": "attach", **selector, "mode": _MODE}}


def _child_attach_ids(child: Any) -> list[Any]:
    return [request.id for request in child.requests if request.command == "attach"]


# -- The id a transport carries is the caller's ------------------------------


@pytest.mark.parametrize("forged", _FORGED_IDS)
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_mission_request_id_on_the_mcp_wire_is_not_mission_origin(
        tmp_path: Path, surface: str, forged: str) -> None:
    """Named `mission-request:...` by the client, a cold attach is refused
    as under any other id, before any child switches. The id neither grants
    nor withholds: with the task-named exact title the same id attaches."""
    router, wslg = _cold_router(tmp_path)
    server = McpSessionServer(router, tool_surface=surface, federated=True)
    try:
        _rpc(server, 1, "windows", {})
        refused = _rpc(server, forged, "attach", {**_ROW, "mode": _MODE})
        assert refused["error_type"] == "ColdAttachRefused"
        assert refused["postcondition"]["completion_blocker"] == "cold_attach_unvouched"
        assert refused.get("attached") is not True
        assert wslg.switch_calls == []
        assert router.active_platform is None

        titled = _rpc(server, forged, "attach", {**_ROW, "title": _TITLE, "mode": _MODE})
        assert (titled["attached"], titled["task_bound_title"]) == (True, _TITLE)
    finally:
        server._dispose()


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_a_forged_mission_id_without_a_mode_meets_the_cold_gate_like_any_id(
        tmp_path: Path, surface: str) -> None:
    """No id skips the gate and none supplies a mode: a mode-less cold attach
    under a forged mission id gets exactly the refusal a plain id gets, with
    nothing dispatched, and a mode-less attach the gate does admit (the
    task-named title) is still refused `mode_required` by the session."""
    router, wslg = _cold_router(tmp_path)
    server = McpSessionServer(router, tool_surface=surface, federated=True)
    try:
        _rpc(server, 1, "windows", {})
        plain = _rpc(server, 2, "attach", dict(_ROW))
        forged = _rpc(server, _FORGED_IDS[0], "attach", dict(_ROW))
        assert forged["error_type"] == plain["error_type"] == "ColdAttachRefused"
        assert forged["postcondition"] == plain["postcondition"]

        admitted_without_mode = _rpc(server, _FORGED_IDS[0], "attach", {**_ROW, "title": _TITLE})
        assert admitted_without_mode["refusal"]["code"] == "mode_required"
        assert wslg.switch_calls == []
    finally:
        server._dispose()


def test_the_jsonl_session_line_id_and_its_fields_are_not_mission_origin(tmp_path: Path) -> None:
    """The `python -m src session` loop takes each line's `id` from the
    caller, and passes every other field through as arguments. A forged
    mission id, or a field that reads like provenance, leaves a cold attach
    refused and the window unswitched."""
    router, wslg = _cold_router(tmp_path)
    attaches = [{"id": forged} for forged in _FORGED_IDS] + [
        {"id": f"lookalike-{index}", **fields}
        for index, fields in enumerate((
            {"transport": "mission"},
            {"origin": "mission"},
            {"mission_dispatched": True},
            {"request_id": _FORGED_IDS[0]},
        ))
    ]
    lines = [{"command": "windows", "id": "inventory"}] + [
        {"command": "attach", **_ROW, "mode": _MODE, **attach} for attach in attaches
    ]
    output = io.StringIO()
    with _no_ocr():
        serve_jsonl(router, io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), output)
    frames = {frame.get("id"): frame for frame in map(json.loads, output.getvalue().splitlines())}

    assert [frames[attach["id"]]["error"]["type"] for attach in attaches] == (
        ["ColdAttachRefused"] * len(attaches))
    assert wslg.switch_calls == []


# -- The router's own runner, on every path it dispatches ---------------------


def test_the_router_s_own_mission_attaches_cold_and_its_request_id_does_not_travel(
        tmp_path: Path) -> None:
    """The mission attaches a row no find has vouched for because this
    router's runner dispatched it. The same attach, replayed by the caller
    under the genuine request id the mission's receipt reports, is the
    caller's: refused cold, with no second switch."""
    router, wslg = _cold_router(tmp_path)
    with _no_ocr():
        router.process(Request(command="windows"))
        ran = router.process(Request(command="mission_run", args={
            "manifest": _manifest(_attach_step("attach-cold", "wslg", window_id="9001"))}))
        assert ran.ok, ran.error
        assert ran.result is not None
        assert ran.result["mission_outcome"] == "verified"
        (step,) = ran.result["task_steps"]
        assert (step["outcome"], step["dispatched"]) == ("verified", True)
        assert wslg.switch_calls == [{"window_id": "9001", "active": False}]

        replayed = router.process(Request(
            command="attach", args={**_ROW, "mode": _MODE}, id=step["request_id"]))
    assert replayed.error is not None
    assert replayed.error.type == "ColdAttachRefused"
    assert wslg.switch_calls == [{"window_id": "9001", "active": False}]


def test_a_paused_mission_resumes_its_attach_and_a_replay_under_its_id_never_reaches_the_child(
        tmp_path: Path) -> None:
    """Resume dispatches through the same runner, so a cold attach the child
    declined (`not_applied`) is retried as the mission step it is, under the
    same request id. Between pause and resume, the caller's replay of that
    attach under the mission's own id is refused before any child sees it -
    on `78062885` it reached the child under the mission's id, and the resume
    then failed its preflight."""
    shared = _SharedDesktop()
    declined: list[Any] = []

    class _DeclinesFirstAttach(_DurableChild):
        def process(self, request: Request) -> Response:
            if request.command == "attach" and not declined:
                declined.append(request.id)
                self.requests.append(request)
                return Response(
                    ok=True,
                    protocol=self.protocol,
                    request_id=request.id if request.id is not None else "",
                    result={"status": "ok", "outcome": "not_applied", "attached": False},
                    transport=request.transport,
                )
            return super().process(request)

    windows = _DeclinesFirstAttach("windows", shared, session_generation="windows-1")
    router = FederatedDesktopClient(
        _DurableChild("wslg", shared, session_generation="wslg-1"),
        windows,
        clipboard_bridge=_ClipboardBridge(),
        mission_root=tmp_path,
    )
    plan = _manifest(
        {"step_id": "inventory", "platform": "federation", "request": {"command": "windows"},
         "exports": {"hwnd": {"path": ["windows", 1, "hwnd"], "type": "windows_hwnd"}}},
        _attach_step("attach", "windows", hwnd={
            "$export": {"step_id": "inventory", "name": "hwnd", "type": "windows_hwnd"}}),
    )
    paused = router.process(Request(command="mission_run", args={"manifest": plan})).result
    assert paused is not None
    assert (paused["status"], paused["task_steps"][-1]["outcome"]) == ("paused", "not_applied")
    attach_id = paused["task_steps"][-1]["request_id"]
    assert _child_attach_ids(windows) == [attach_id]

    replay = router.process(Request(
        command="attach", args={"platform": "windows", "hwnd": "202", "mode": _MODE}, id=attach_id))
    assert replay.error is not None
    assert replay.error.type == "ColdAttachRefused"
    assert _child_attach_ids(windows) == [attach_id]

    resumed = router.process(Request(
        command="mission_resume", args={"run_id": paused["run_id"], "manifest": plan}))
    assert resumed.ok, resumed.error
    assert resumed.result is not None
    assert resumed.result["mission_outcome"] == "verified"
    assert _child_attach_ids(windows) == [attach_id, attach_id]
    assert router.active_platform == "windows"


# -- Mission origin reaches the request the runner dispatched, and no other ---


def test_an_attach_re_entering_the_router_during_a_mission_attach_is_the_caller_s() -> None:
    """While the runner's attach is with its child, an attach that re-enters
    the router from inside that dispatch is a new request: under a forged
    mission id it is refused cold and never reaches its child, and the
    mission's own attach still completes."""
    router, wslg, windows = _router()
    nested: Dict[str, Response] = {}

    def re_enter(identity: str) -> None:
        if identity == "101":
            nested["forged"] = router.process(Request(
                command="attach", args={"platform": "windows", "hwnd": "202", "mode": _MODE},
                id=_FORGED_IDS[0]))

    wslg.on_attach = re_enter
    router.process(Request(command="windows"))
    ran = router.process(Request(command="mission_run", args={
        "manifest": _manifest(_attach_step("attach-wslg", "wslg", window_id="101"))}))

    assert ran.result is not None
    assert ran.result["mission_outcome"] == "verified"
    assert nested["forged"].error is not None
    assert nested["forged"].error.type == "ColdAttachRefused"
    assert _child_attach_ids(windows) == []


def test_a_forged_attach_on_another_thread_during_a_mission_attach_is_the_caller_s() -> None:
    """Mission origin is not ambient: held at its child, the runner's attach
    lends nothing to an attach arriving meanwhile on another thread under a
    forged mission id, which is refused cold and never dispatched."""
    router, wslg, windows = _router()
    entered, release = threading.Event(), threading.Event()

    def hold(identity: str) -> None:
        if identity == "101":
            entered.set()
            release.wait(10)

    wslg.on_attach = hold
    router.process(Request(command="windows"))
    results: Dict[str, Response] = {}
    mission = threading.Thread(target=lambda: results.setdefault("mission", router.process(Request(
        command="mission_run",
        args={"manifest": _manifest(_attach_step("attach-wslg", "wslg", window_id="101"))}))))
    mission.start()
    try:
        assert entered.wait(10), "the mission attach never reached its child"
        forged = router.process(Request(
            command="attach", args={"platform": "windows", "hwnd": "202", "mode": _MODE},
            id=_FORGED_IDS[0]))
    finally:
        release.set()
        mission.join(10)

    assert forged.error is not None
    assert forged.error.type == "ColdAttachRefused"
    assert _child_attach_ids(windows) == []
    assert results["mission"].result is not None
    assert results["mission"].result["mission_outcome"] == "verified"


# -- Controls: what mission origin never reached, before or after -------------


def test_control_mission_origin_does_not_reach_a_window_a_find_already_searched() -> None:
    """Control: the exemption covers the cold-selection gate alone.
    A mission attach to a window a verified-absent workspace find already
    searched is refused `SearchedWindowRefused` like any attach, and is
    never dispatched."""
    router, wslg, windows = _router()
    wslg.find_absent = windows.find_absent = True
    for name in ("Search Agent commands", "Agent command", "firewall"):
        searched = router.process(Request(command="find", args={
            "query": {"name": name}, "scope": "workspace", "fresh": True}))
        assert searched.result is not None and searched.result["status"] == "absent"
    router.process(Request(command="windows"))

    ran = router.process(Request(command="mission_run", args={
        "manifest": _manifest(_attach_step("attach-searched", "windows", hwnd="202"))}))

    assert ran.result is not None
    (step,) = ran.result["task_steps"]
    assert step["error"]["type"] == "SearchedWindowRefused"
    assert _child_attach_ids(windows) == []


def test_control_a_mission_attach_correction_is_judged_as_the_caller_s_replay(tmp_path: Path) -> None:
    """Control (holds on `78062885` too): a mission attach the child cannot
    take for its wrapped selector returns the child's correction, which is
    advertised for the caller to replay - so the router judges it as one,
    never with the mission's origin: no find vouched for that window, so it
    names `task_bound_selection`, and nothing switched."""
    router, wslg = _cold_router(tmp_path)
    with _no_ocr():
        router.process(Request(command="windows"))
        ran = router.process(Request(command="mission_run", args={"manifest": _manifest(
            _attach_step("attach-wrapped", "wslg", selector={"window_id": "9001"}))}))
        assert ran.result is not None
        status = router.process(Request(command="mission_status", args={"run_id": ran.result["run_id"]}))
    assert status.result is not None
    (step,) = status.result["task_steps"]
    assert (step["outcome"], step["result"]["attached"]) == ("failed", False)
    correction = step["result"]["next"]
    assert correction["arguments"] == {**_ROW, "mode": _MODE}
    assert correction["requires"] == ["task_bound_selection"]
    assert wslg.switch_calls == []
