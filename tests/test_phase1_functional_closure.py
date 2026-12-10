"""Defects a model-free live workflow
reproduced on the qualified WSLg host, each pinned at the boundary that
decided it. The GTK4 client-leader correspondence repair is pinned in
``tests/test_window_identity_resolution.py``.

* Wayland bound-node continuity: GTK 4.22 on native Wayland answers every
  screen-space extents query with a degenerate origin, so a node bound from
  its window-local geometry could never be proven "at its bound bounds" and
  every semantic act on a native Wayland window refused.
  (Text entry on GTK 4.22 stays blocked and is not pinned here: its
  ``Component.GrabFocus`` and ``ScrollTo`` answer with an error, which the
  uncertainty rule makes mutation-terminal.)
* ``expand``/``collapse``: the act material never named the state the
  set_expanded sink presents, so the worker refused every expand/collapse.
* ``find_window``: declared no effects although it activates the window it
  finds, so every script using it was refused at its own activation.
* xdotool wheel steps (buttons 4-7) were admitted as ``pointer.button``; a
  ``scroll_into_view`` grant (wheel, no button) refused its own wheel after
  the pointer had moved.
* MCP: an argument named ``command`` replaced the called tool; an attach that
  attached nothing was a successful tool call; the agent surface's
  instructions named ``latest_state``, a tool it does not serve.
* ``perform`` published no top-level outcome, even after applying steps.
* CLI: ``observe`` with a window selector ran its attach with no grant;
  ``act`` passed an unset ``--confidence`` (None) to the session.
"""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from src import cli
from src.backends.linux import LinuxBackend, _helpers
from src.mcp_server import McpSessionServer
from src.platform import authority
from src.platform.contracts import InputError
from src.session_perform import _plan_outcome


# -- Wayland bound-node continuity -------------------------------------------------

_SCREEN, _WINDOW = 0, 1


class _Node:
    def __init__(self, window_box: Dict[str, int]) -> None:
        self.window_box = window_box


def _gtk4_wayland_bounds(acc: Any, *, interfaces: Any = None, coord_type: Any = None) -> Optional[Dict[str, int]]:
    """``_get_bounds`` on GTK 4.22/Wayland: a pinned screen query is
    unprovable (None), window-local is truthful, the default rule falls back
    to window-local."""
    if coord_type == _SCREEN:
        return None
    return dict(acc.window_box)


def _box(left: int, top: int, width: int = 436, height: int = 34) -> Dict[str, int]:
    return {"left": left, "top": top, "right": left + width, "bottom": top + height,
            "width": width, "height": height}


def _bound_backend(monkeypatch: pytest.MonkeyPatch, node: _Node, *, window_id: Optional[int]) -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = window_id
    monkeypatch.setattr(backend, "_find_control_at_path", lambda **kw: [node], raising=False)
    monkeypatch.setattr(backend, "_fresh_window_geometry", lambda: (_ for _ in ()).throw(RuntimeError("no X11")),
                        raising=False)
    monkeypatch.setattr(_helpers, "_accessible_address", lambda acc: {"bus_name": ":1.5", "object_path": "/n/1"})
    monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(CoordType=SimpleNamespace(SCREEN=_SCREEN, WINDOW=_WINDOW)))
    monkeypatch.setattr("src.discover.linux._get_bounds", _gtk4_wayland_bounds)
    return backend


def _binding(bbox: Dict[str, int]) -> Dict[str, Any]:
    return {"provable": True, "name": "Oracle toggle", "role": "toggle button", "automation_id": "",
            "atspi_root_index": 0, "atspi_index_path": [0, 0, 0], "bbox": bbox,
            authority.ATSPI_OBJECT_KEY: {"bus_name": ":1.5", "object_path": "/n/1"}}


def test_a_windowless_binding_is_judged_in_its_window_local_space(monkeypatch):
    node = _Node(_box(12, 51))
    backend = _bound_backend(monkeypatch, node, window_id=None)
    assert backend._find_bound_node(_binding(_box(12, 51))) is node


def test_a_windowless_binding_still_refuses_a_moved_node(monkeypatch):
    node = _Node(_box(12, 300))
    backend = _bound_backend(monkeypatch, node, window_id=None)
    with pytest.raises(InputError, match="not at the bound screen bounds") as refused:
        backend._find_bound_node(_binding(_box(12, 51)))
    assert refused.value.outcome == "not_applied"


def test_an_x11_binding_without_screen_bounds_still_refuses(monkeypatch):
    """Unchanged for a native window: no translatable origin is no proof."""
    node = _Node(_box(12, 51))
    backend = _bound_backend(monkeypatch, node, window_id=0x600005)
    with pytest.raises(InputError, match="not at the bound screen bounds"):
        backend._find_bound_node(_binding(_box(12, 51)))


# -- act material and effect tables -------------------------------------------------

@pytest.mark.parametrize("kind, state", [("expand", True), ("collapse", False)])
def test_expand_and_collapse_bind_the_state_their_sink_presents(kind, state):
    material = authority.effect_relevant_arguments(
        "act", {"action": {"type": kind, "name": "Oracle details"}})
    assert material["expanded"] is state


def test_find_window_declares_the_activation_it_performs():
    kinds = {d.kind for d in authority.enumerate_effects("act", {"action": {"type": "find_window",
                                                                              "title_re": "^Oracle$"}})}
    assert authority.FOCUS_ACTIVATE in kinds


@pytest.mark.parametrize("button, kind", [
    ("4", authority.POINTER_WHEEL), ("5", authority.POINTER_WHEEL),
    ("6", authority.POINTER_WHEEL), ("7", authority.POINTER_WHEEL),
    ("1", authority.POINTER_BUTTON), ("3", authority.POINTER_BUTTON),
])
def test_xdotool_wheel_buttons_are_wheel_effects(button, kind):
    assert _helpers._parse_xdotool(("click", button))["kind"] == kind


def test_a_scroll_into_view_grant_admits_its_wheel_step_and_no_button(monkeypatch):
    from tests.test_b4_repair10_operation_terminal import SCENE
    from tests.test_b4_repair7_recipient_instance import _Issuer
    from src.platform.dispatch_scope import request_scope

    ran: List[List[str]] = []
    monkeypatch.setattr(_helpers, "_run_contained_helper",
                        lambda tool, cmd, **kw: ran.append(cmd) or kw["on_release"]() or
                        SimpleNamespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(_helpers.shutil, "which", lambda name: "/usr/bin/" + name)
    operation = _Issuer(SCENE)._admit_operation(
        "scroll_into_view", {"mode": "best_effort", "query": {"name": "Notes", "role": "edit"}})
    assert operation.decision.grant is not None, operation.decision.denial
    with request_scope():
        with authority.executing(operation.context):
            _helpers._xdotool("click", "5")
            with pytest.raises(Exception):
                _helpers._xdotool("click", "1")
    assert ran == [["xdotool", "click", "5"]]


# -- perform: a plan-level outcome ---------------------------------------------------

@pytest.mark.parametrize("receipts, outcome", [
    ([{"status": "applied", "outcome": "applied"},
      {"status": "failed", "outcome": "applied"}], "applied"),
    ([{"status": "applied", "outcome": "applied"},
      {"status": "unknown", "outcome": "unknown"}], "unknown"),
    ([{"status": "unsupported", "outcome": None}], "not_applied"),
    ([{"status": "failed", "outcome": None}], "unknown"),
    ([], "not_applied"),
])
def test_perform_states_the_plans_mutation_outcome(receipts, outcome):
    assert _plan_outcome(receipts) == outcome


# -- MCP ----------------------------------------------------------------------------

def _stub_server(result: Dict[str, Any], *, surface: str = "agent") -> tuple:
    seen: List[Any] = []
    response = SimpleNamespace(ok=True, result=result, error=None)
    client = SimpleNamespace(commands=set(), process=lambda request: seen.append(request) or response,
                             close=lambda: None)
    return McpSessionServer(client, tool_surface=surface), seen


@pytest.mark.parametrize("field", ["command", "client_protocol"])
def test_an_argument_never_replaces_the_called_tool(field):
    server, seen = _stub_server({"status": "ok"})
    reply = server._call_tool(1, {"name": "windows", "arguments": {field: "act", "mode": "best_effort"}})
    assert reply["error"]["code"] == -32602
    assert field in reply["error"]["message"]
    assert seen == []


def test_an_attach_that_attached_nothing_is_a_tool_error():
    server, _ = _stub_server({"status": "unattached", "attached": False, "outcome": "not_applied"})
    reply = server._call_tool(1, {"name": "attach", "arguments": {"mode": "best_effort"}})
    assert reply["result"]["isError"] is True


def test_an_attach_that_attached_is_not_an_error():
    server, _ = _stub_server({"status": "ok", "attached": True, "window_id": 6291461})
    reply = server._call_tool(1, {"name": "attach", "arguments": {"window_id": 6291461, "mode": "best_effort"}})
    assert reply["result"].get("isError") is not True


def test_agent_instructions_name_no_tool_the_agent_surface_does_not_serve():
    agent, _ = _stub_server({"status": "ok"})
    full, _ = _stub_server({"status": "ok"}, surface="full")
    assert "latest_state" not in agent._instructions
    assert "latest_state" in full._instructions


# -- CLI ----------------------------------------------------------------------------

def _observe_args(**overrides: Any) -> argparse.Namespace:
    values = dict(exe=None, title=None, title_re=None, automation_id=None, pid=None, window_id="6291461",
                  active=False, output="out", launch_wait=3.0, visual=None, ocr_confidence=0.5,
                  no_annotate=True, timeout=60, mode=None)
    values.update(overrides)
    return argparse.Namespace(**values)


class _Session:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.attached_directly = False
        _Session.last = self

    def attach(self, **kwargs: Any) -> Dict[str, Any]:  # the ungranted path the repair removed
        self.attached_directly = True
        return {"attached": True}

    def process(self, request: Dict[str, Any]) -> Dict[str, Any]:
        self.requests.append(request)
        return {"status": "refused", "refusal": {"code": "route_unqualified", "message": "no exact route"}}

    def close(self) -> None:
        pass


def test_cli_observe_with_a_selector_requires_an_explicit_mode(monkeypatch):
    monkeypatch.setenv("VT_ATSPI_WALK_BUDGET_S", "30")
    monkeypatch.setattr(cli, "_make_backend", lambda: object())
    monkeypatch.setattr("src.session.DesktopSession", _Session)
    with pytest.raises(SystemExit) as stopped:
        cli.cmd_observe(_observe_args())
    assert "--mode" in str(stopped.value)
    assert _Session.last.attached_directly is False and _Session.last.requests == []


def test_cli_observe_attaches_through_the_admitted_command(monkeypatch, capsys):
    monkeypatch.setenv("VT_ATSPI_WALK_BUDGET_S", "30")
    monkeypatch.setattr(cli, "_make_backend", lambda: object())
    monkeypatch.setattr("src.session.DesktopSession", _Session)
    assert cli.cmd_observe(_observe_args(mode="exact")) == 1
    request = _Session.last.requests[0]
    assert request["command"] == "attach" and request["mode"] == "exact"
    assert request["window_id"] == "6291461"
    assert _Session.last.attached_directly is False
    assert "route_unqualified" in capsys.readouterr().err


def test_cli_act_without_confidence_builds_a_session(monkeypatch):
    captured: Dict[str, Any] = {}
    monkeypatch.setattr("src.platform.factory.create_platform", lambda: SimpleNamespace(backend=object()))
    monkeypatch.setattr("src.session.DesktopSession",
                        lambda backend, output, **kw: captured.update(kw) or SimpleNamespace())
    cli._build_session(argparse.Namespace(output="out", settle=1.0, confidence=None))
    assert captured["min_ocr_confidence"] == 0.5
    cli._build_session(argparse.Namespace(output="out", settle=1.0, confidence=0.7))
    assert captured["min_ocr_confidence"] == 0.7


def test_a_cli_session_keeps_learned_selectors_out_of_the_working_directory(
    monkeypatch, tmp_path
):
    from src import selector_memory

    captured: Dict[str, Any] = {}
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.platform.factory.create_platform", lambda: SimpleNamespace(backend=object()))
    monkeypatch.setattr("src.session.DesktopSession",
                        lambda backend, output, **kw: captured.update(kw) or SimpleNamespace())
    args = cli.build_parser().parse_args(["session", "--output", str(tmp_path / "out")])
    cli._build_session(args)
    assert captured["selector_memory"] == tmp_path / "state" / "vtcu" / "selectors"
    cli._build_session(argparse.Namespace(output="out"))  # `run` and `act` carry no option
    assert captured["selector_memory"] == selector_memory.default_store_dir()


# -- a refused attach keeps the federated lane --------------------------------------

@pytest.mark.parametrize("mode", [None, "exact"])
def test_an_attach_refused_at_admission_states_the_binding_is_preserved(tmp_path, mode):
    """Over federation the router clears its active lane
    for an attach and restores it only on ``binding_preserved``; an admission
    refusal never said so, so a refused attach dropped a live Windows
    attachment and every later call answered ActivePlatformRequired."""
    from tests.test_session import _session

    session = _session(tmp_path)
    request = {"command": "attach", "window_id": 4242, **({"mode": mode} if mode else {})}
    response = session.process(request)
    assert response["status"] == "refused" and response["outcome"] == "not_applied"
    assert response["binding_preserved"] is True
