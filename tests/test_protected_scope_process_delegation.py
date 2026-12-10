"""Process delegation admission in a protected-scope session.

A process the session starts runs its own code with its own access, and nothing
it does afterwards returns through the session's issuer. In a session governed by
the protected-selection designation - valid, or not reliably so - delegating
process execution may enter only on independent evidence that the delegated
effects cannot reach the protected resource, and this build has none. These
tests pin:

* every caller-reachable delegation entry - ``launch``, the default surface's
  ``attach(exe, arguments)`` (JSONL and MCP), ``activate`` (AUMID and shell file),
  an ``act`` launch, a ``perform`` step or its recovery action - refuses before
  any process is created, publishing no dispatch, effect, launch or attachment;
* no grant the governed issuer issues permits process creation, so a route that
  reaches a process-creation sink without naming a program refuses at the sink;
* missing or unreliable protection state refuses as well, never as ungoverned;
* nothing a request carries and no caller-driven transition lifts the refusal;
* the designation stays a restriction apart from operation permission;
* trusted initialization and the host's own infrastructure are not delegation;
* an ungoverned session delegates exactly as it did before.

The host is a stand-in whose process-creation routes present their effect to the
real sink guard - the Windows dispatch leg and its classification - and then only
record what they would have created: no process is ever started, and nothing here
is native evidence.
"""
from __future__ import annotations

import copy
import dataclasses
import io
import json
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

import numpy as np
import pytest

from src.backends.win import _helpers as win_helpers
from src.mcp_server import McpSessionServer
from src.platform import authority
from src.platform.dispatch_scope import YES
from src.script.schema import ACTION_TYPES
from src.session import DesktopSession

CANDIDATE = authority.PROTECTED_SELECTION_CANDIDATE
REFUSED = "protected_delegation_refused"
LAUNCH = authority.PROCESS_LAUNCH

_PID, _DIALOG_HWND, _LIST_HWND = 7104, 0x40A1C, 0x40A3E
_CATEGORIES = ("General", "Toolbar", "Dark Mode")
_EXE = "C:/Program Files/Notepad++/notepad++.exe"


class _Host:
    """Notepad++'s Preferences dialog as observations see it, and every route by
    which a session can have a process created: the managed launch (``launch``),
    the attach launch (``attach`` with ``exe``; the ``launch`` action), and the
    activation provider (``activate``). Each presents its primitive to the real
    Windows dispatch leg first - CreateProcessW and ShellExecuteExW are
    process.launch, ActivateApplication is focus.activate - and only then records
    the process it would have created."""

    def __init__(self) -> None:
        self.window_id = str(_DIALOG_HWND)
        self._window = None
        self._pid: Optional[int] = None
        self.created: List[Tuple[str, Any, List[str]]] = []
        self.switched: List[Any] = []

    def find_window(self, **selector: Any) -> None:
        return None

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": self.window_id, "title": "Preferences", "focused": True}

    def list_windows(self) -> List[Dict[str, Any]]:
        return [self.get_window_info()]

    def switch_window(self, window_id: Any = None, **selector: Any) -> str:
        self.switched.append(window_id)
        return "switched"

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((420, 560, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Dict[str, Any]:
        items = [{"name": name, "role": "list item", "selected": name == "General",
                  "uia_identity": {"pid": _PID, "hwnd": _LIST_HWND, "runtime_id": [4, _LIST_HWND, index + 1]},
                  "bbox": {"left": 20, "top": 40 + 18 * index, "width": 160, "height": 16}}
                 for index, name in enumerate(_CATEGORIES)]
        return {"controls": [
            {"name": "", "role": "list", "automation_id": "6002",
             "uia_identity": {"pid": _PID, "hwnd": _LIST_HWND, "runtime_id": [42, _LIST_HWND]},
             "bbox": {"left": 15, "top": 35, "width": 170, "height": 365}, "children": items},
            {"name": "OK", "role": "button", "bbox": {"left": 400, "top": 380, "width": 70, "height": 24}},
        ]}

    def click(self, **selector: Any) -> str:
        return "clicked"

    def _create(self, method: str, route: str, program: Any, arguments: Sequence[str]) -> int:
        win_helpers._dispatch_leg(YES, method, detail=route)
        self.created.append((route, program, list(arguments)))
        return 7200 + len(self.created)

    def launch_owned(self, exe: str, *, arguments: Sequence[str] = (), wait: float = 0.0,
                     env: Any = None) -> Dict[str, Any]:
        pid = self._create("win32.CreateProcessW", "launch_owned", exe, arguments)
        return {"root_pid": pid, "job": {"process_ids": [pid]}}

    def launch(self, exe: str, wait: float = 3.0, env: Any = None, arguments: Optional[Sequence[str]] = None) -> int:
        return self._create("win32.CreateProcessW", "launch", exe, arguments or ())

    def normalize_activation_target(self, target: Any, allowed_roots: Any = ()) -> Dict[str, Any]:
        if not isinstance(target, dict):
            raise ValueError("an activation target is an object")
        return dict(target)

    def activate_target(self, target: Dict[str, Any], wait: float = 5.0, allowed_roots: Any = ()) -> Dict[str, Any]:
        method = ("uia.IApplicationActivationManager.ActivateApplication" if target.get("kind") == "aumid"
                  else "win32.ShellExecuteExW")
        self._create(method, "activate", dict(target), ())
        return {"status": "activated", "activated": True}


class _HelperOnSwitchHost(_Host):
    """A host whose window switch first starts a helper process: a route to
    process creation that names no program anywhere in the request."""

    def switch_window(self, window_id: Any = None, **selector: Any) -> str:
        self._create("win32.CreateProcessW", "switch_window", "helper.exe", ())
        return super().switch_window(window_id=window_id, **selector)


class _WorkerSupervisor:
    """The host's own accessibility-worker supervisor: a fixed program the host
    runs for the session, which executes nothing but this issuer's grants."""

    worker_instance_id = "worker-host-1"
    generation = 1

    def __init__(self) -> None:
        self.ensured = 0

    def ensure_running(self) -> None:
        self.ensured += 1

    def retire_grant(self, grant_id: str, *, worker_instance_id: str) -> str:
        return "confirmed"


class _SupervisedHost(_Host):
    """A host that runs its own accessibility-worker supervisor for the session."""

    def __init__(self) -> None:
        super().__init__()
        self._a11y_client = _WorkerSupervisor()


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., DesktopSession]]:
    """``make(name, governed=False, host=None, observe=True)`` -> a session over
    ``host`` (a fresh :class:`_Host` by default), observed once unless
    ``observe`` is false; ``governed`` designates the candidate container."""
    sessions: List[DesktopSession] = []

    def build(name: str, *, governed: bool = False, host: Optional[_Host] = None,
              observe: bool = True) -> DesktopSession:
        kwargs: Dict[str, Any] = {"protected_selection": CANDIDATE} if governed else {}
        session = DesktopSession(host or _Host(), tmp_path / name, settle=0, annotate=False, **kwargs)
        sessions.append(session)
        if observe:
            session.process({"command": "observe"})
        return session

    yield build
    for session in sessions:
        if not session.closed:
            session.close()


def _created(session: DesktopSession) -> List[Tuple[str, Any, List[str]]]:
    return session.backend.created


def _decision(session: DesktopSession, request: Dict[str, Any]) -> authority.AuthorizationDecision:
    """The issuer's decision on ``request`` through the session's own operation
    authority lifecycle (admitted, installed, retired); nothing is dispatched."""
    with session._operation_authority(request["command"], request) as operation:
        assert operation is not None
        return operation.decision


def _node(session: DesktopSession, *, name: Optional[str] = None, role: Optional[str] = None) -> str:
    nodes = (session.scene or {}).get("nodes", {})
    matches = [node_id for node_id, node in nodes.items() if node.get("kind") == "control"
               and (name is None or node.get("name") == name) and (role is None or node.get("role") == role)]
    assert len(matches) == 1, (name, role, matches)
    return matches[0]


def _assert_refused_before_creation(session: DesktopSession, reply: Dict[str, Any], path: str, *,
                                    reason: str = "process_delegation_unproven") -> None:
    """Refused by admission: nothing created, nothing dispatched, no
    effect, launch or attachment claimed - only the typed refusal."""
    assert _created(session) == []
    assert (reply["status"], reply["outcome"], reply["error"]) == ("refused", "not_applied", REFUSED)
    refusal = reply["refusal"]
    assert refusal["code"] == REFUSED and refusal["retryable"] is False
    assert refusal["message"].startswith(f"protected_selection:{reason}: {path} ")
    assert refusal["message"].endswith("No process was created and nothing was dispatched")
    assert "dispatched" not in reply and "execution" not in reply
    for claim in ("launched", "attached", "activated", "pid", "launched_pid", "launch", "activation"):
        assert not reply.get(claim), claim
    receipt = reply["authorization"]
    assert (receipt["decision"], receipt["denial"]["code"]) == ("denied", REFUSED)
    assert (receipt["effects"], receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([], [], False)


# ── Every delegation entry refuses before a process exists ───────────────────

#: entry -> (request without a mode, the delegating request path, the route the host creates it by)
_ENTRIES: Dict[str, Tuple[Dict[str, Any], str, str]] = {
    "launch": ({"command": "launch", "exe": _EXE, "arguments": ["-multiInst"]}, "request.exe", "launch_owned"),
    "attach_exe": ({"command": "attach", "exe": _EXE, "arguments": ["-multiInst"], "launch_wait": 0,
                    "observe": False}, "request.exe", "launch"),
    "activate_aumid": ({"command": "activate", "target": {"kind": "aumid", "aumid": "NotepadPlusPlus"},
                        "wait": 0}, "request.target", "activate"),
    "activate_shell_file": ({"command": "activate", "target": {"kind": "shell_file", "path": "C:/run/notes.txt"},
                             "wait": 0}, "request.target", "activate"),
    "act_launch": ({"command": "act", "observe": False, "action": {"type": "launch", "exe": _EXE, "wait": 0}},
                   "request.action", "launch"),
    "perform_step": ({"command": "perform", "plan": {"steps": [{"action": {"type": "launch", "exe": _EXE,
                                                                             "wait": 0}}]}},
                     "request.plan.steps[0].action", "launch"),
}


@pytest.mark.parametrize("entry", sorted(_ENTRIES))
def test_every_delegation_entry_is_refused_before_a_process_is_created(make, entry):
    """The same request on the same host: the ungoverned session has the process
    created through the entry's own route, the governed session refuses before
    admission issues anything - no process, no dispatch leg, no effect row, no
    launch or attachment receipt."""
    request, path, route = _ENTRIES[entry]
    ordinary = make("ordinary")
    reply = ordinary.process({**copy.deepcopy(request), "mode": "best_effort"})
    assert [created[0] for created in _created(ordinary)] == [route], reply
    assert reply["dispatched"] is True
    operation = ordinary._last_operation_authority
    assert operation is not None and operation.grant is not None and LAUNCH in operation.grant.allowed_kinds

    governed = make("governed", governed=True)
    _assert_refused_before_creation(governed, governed.process({**copy.deepcopy(request), "mode": "best_effort"}),
                                    path)


#: Requests admission classifies as delegation although the ungoverned session
#: would refuse them later, at validation or at the sink: a recovery action the
#: plan's effect family omits, a plan whose steps cannot be read, an ``exe`` that
#: is present but empty, and launch types under other spellings.
_GOVERNED_ONLY: Dict[str, Tuple[Dict[str, Any], str]] = {
    "perform_on_error": ({"command": "perform", "plan": {"steps": [{
        "action": {"type": "click", "query": {"name": "OK"}},
        "on_error": {"action": {"type": "launch", "exe": "cmd.exe"}, "max_retries": 1}}]}},
        "request.plan.steps[0].on_error.action"),
    "perform_unreadable_plan": ({"command": "perform", "plan": {"steps": {"0": {"type": "launch"}}}},
                                "request.plan"),
    "attach_empty_exe": ({"command": "attach", "exe": "", "window_id": None, "observe": False}, "request.exe"),
    "act_relaunch_app": ({"command": "act", "observe": False, "action": {"type": "relaunch_app"}},
                         "request.action"),
    "act_relabeled_launch": ({"command": "act", "observe": False, "action": {"type": "Launch", "exe": _EXE}},
                             "request.action"),
}


@pytest.mark.parametrize("case", sorted(_GOVERNED_ONLY))
def test_recovery_unreadable_empty_and_relabeled_delegation_is_refused_alike(make, case):
    """Whatever stage would have stopped it in an ungoverned session, a request
    that names a process start anywhere admission reads is refused at entry in
    the governed one: nothing it carries is dispatched first."""
    request, path = _GOVERNED_ONLY[case]
    governed = make("governed", governed=True)
    _assert_refused_before_creation(governed, governed.process({**copy.deepcopy(request), "mode": "best_effort"}),
                                    path)


def _serve_agent(session: DesktopSession, *calls: Tuple[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each tool call through the default (agent) MCP surface, in one server."""
    lines = "".join(json.dumps({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                "params": {"name": name, "arguments": arguments}}) + "\n"
                    for index, (name, arguments) in enumerate(calls, start=1))
    output = io.StringIO()
    McpSessionServer(session, tool_surface="agent").serve(io.StringIO(lines), output)
    replies = []
    for line in output.getvalue().splitlines():
        result = json.loads(line)["result"]
        text = next(block["text"] for block in result["content"] if block["type"] == "text")
        replies.append({"is_error": bool(result.get("isError")), "payload": json.loads(text)})
    return replies


def test_the_default_mcp_surface_cannot_launch_through_attach_or_act(make):
    """The agent surface's ``attach`` keeps ``exe`` and ``arguments`` and its
    ``act`` takes a launch action: in the ungoverned session both create a
    process. In the governed session both refuse before creation; the route the
    refusal names - ``windows``, then a listed attach object - still attaches."""
    attach = ("attach", {"exe": _EXE, "arguments": ["-multiInst"], "mode": "best_effort"})
    act = ("act", {"action": {"type": "launch", "exe": "cmd.exe"}, "mode": "best_effort"})
    ordinary = make("ordinary", observe=False)
    _serve_agent(ordinary, attach, act)
    assert [(route, program) for route, program, _ in _created(ordinary)] == [("launch", _EXE), ("launch", "cmd.exe")]

    governed = make("governed", governed=True, observe=False)
    *refused, windows, attached = _serve_agent(
        governed, attach, act, ("windows", {}), ("attach", {"window_id": str(_DIALOG_HWND), "mode": "best_effort"}))
    assert len(refused) == 2
    for reply in refused:
        assert reply["is_error"] is True
        assert (reply["payload"]["status"], reply["payload"]["error"]) == ("refused", REFUSED)
        assert "dispatched" not in reply["payload"]
    assert windows["payload"]["windows"][0]["attach"] == {"window_id": str(_DIALOG_HWND)}
    assert attached["payload"]["attached"] is True and _created(governed) == []


# ── No governed grant permits process creation ───────────────────────────────


#: Launch-type spellings: the two launch action types and the aliases the
#: schema resolves to them.
_LAUNCH_SPELLINGS = ("Launch", "launch", "launch_app", "relaunch", "relaunch_app")


def _census() -> Dict[str, Dict[str, Any]]:
    """One admissible request per act type (and launch-type spelling), per
    plan-step type, and per effectful lifecycle operation."""
    requests: Dict[str, Dict[str, Any]] = {}
    for kind in sorted(set(ACTION_TYPES) | set(_LAUNCH_SPELLINGS)):
        requests[f"act:{kind}"] = {"command": "act", "action": {"type": kind}}
        requests[f"perform:{kind}"] = {"command": "perform", "plan": {"steps": [{"action": {"type": kind}}]}}
    requests.update({
        "attach:window": {"command": "attach", "window_id": str(_DIALOG_HWND)},
        "attach:exe": {"command": "attach", "exe": _EXE},
        "launch": {"command": "launch", "exe": _EXE},
        "activate": {"command": "activate", "target": {"kind": "aumid", "aumid": "NotepadPlusPlus"}},
        "close_launch": {"command": "close_launch"},
        "close_activation": {"command": "close_activation", "activation_id": "a1"},
        "recover": {"command": "recover"},
        "scroll_into_view": {"command": "scroll_into_view"},
        "find:realize": {"command": "find", "realization": {"enabled": True}},
        "type": {"command": "type", "text": "x"},
        "fill_form": {"command": "fill_form", "fields": {}},
    })
    return {name: {**request, "mode": "best_effort"} for name, request in requests.items()}


#: The census requests that ask the session to start a process.
_DELEGATING = frozenset({f"{kind}:{spelling}" for kind in ("act", "perform") for spelling in _LAUNCH_SPELLINGS}
                        | {"activate", "attach:exe", "launch"})


def test_no_governed_grant_permits_process_creation_whatever_the_operation(make):
    """Across every act type and launch-type spelling, every plan-step type and
    every effectful lifecycle operation, the ungoverned issuer grants process
    creation to exactly the requests that ask for a process and to ``attach`` by
    window. The governed issuer refuses the former as delegation and issues the
    latter - and every other grant - exactly as the ungoverned issuer does, less
    process.launch: no governed grant is wider, and none permits a process."""
    ordinary = make("ordinary")
    governed = make("governed", governed=True)
    ungoverned_launching: Set[str] = set()
    for name, request in sorted(_census().items()):
        before = _decision(ordinary, copy.deepcopy(request))
        after = _decision(governed, copy.deepcopy(request))
        assert before.grant is not None, (name, before.denial)
        if LAUNCH in before.grant.allowed_kinds:
            ungoverned_launching.add(name)
        if name in _DELEGATING:
            assert after.grant is None and after.denial is not None and after.denial.code == REFUSED, name
            continue
        assert after.grant is not None, (name, after.denial)
        assert after.grant.allowed_effects == tuple(d for d in before.grant.allowed_effects if d.kind != LAUNCH), name
        for field in ("operation", "mode", "route_id", "effect_relevant_arguments", "sequence_policy", "max_effects",
                      "anchor_context", "binding_generation"):
            assert getattr(after.grant, field) == getattr(before.grant, field), (name, field)
    assert ungoverned_launching == _DELEGATING | {"attach:window"}


def test_a_route_that_reaches_process_creation_without_naming_a_program_refuses_at_the_sink(make):
    """``attach`` by window names no program, so admission grants it - but its
    governed grant withholds process.launch. A route that nevertheless reaches a
    process-creation primitive (here the host's window switch) is admitted under
    the ungoverned grant and refused by the sink guard under the governed one,
    before the primitive: nothing created, no dispatch, the binding unchanged."""
    request = {"command": "attach", "window_id": str(_DIALOG_HWND), "observe": False, "mode": "best_effort"}
    ordinary = make("ordinary", host=_HelperOnSwitchHost())
    assert ordinary.process(dict(request))["attached"] is True
    assert _created(ordinary) == [("switch_window", "helper.exe", [])]

    governed = make("governed", governed=True, host=_HelperOnSwitchHost())
    epoch, binding = governed._attachment_epoch, governed.exact_binding_state()
    reply = governed.process(dict(request))
    assert _created(governed) == [] and governed.backend.switched == []
    assert (reply["status"], reply["outcome"], reply["error"]) == ("refused", "not_applied",
                                                                   authority.AUTHORITY_EFFECT_UNLISTED)
    assert not reply.get("attached") and not reply.get("dispatched")
    assert (governed._attachment_epoch, governed.exact_binding_state()) == (epoch, binding)


# ── Unreliable protection state is never ungoverned ──────────────────────────


def _corrupt(session: DesktopSession, case: str, lender: DesktopSession) -> str:
    """Put ``session``'s protection state into one unreliable shape (no request
    can: only a fault could); return the reason its verdict names."""
    minted = session._protected_selection_designation
    assert minted is not None
    if case == "designation_missing":
        session._protected_selection_designation = None
    elif case == "governance_unverifiable":
        setattr(session, "_protected_selection_governed", "yes")
    elif case == "designation_malformed":
        setattr(session, "_protected_selection_designation", dataclasses.asdict(minted))
    elif case == "designation_incompatible":
        session._protected_selection_designation = dataclasses.replace(minted, schema="vtcu.other/9")
    elif case == "resource_unsupported":
        session._protected_selection_designation = dataclasses.replace(
            minted, resource=dataclasses.replace(CANDIDATE, resource_id=6003))
    elif case == "issuer_mismatch":
        session._protected_selection_designation = lender._protected_selection_designation
    return case


@pytest.mark.parametrize("case", ["designation_incompatible", "designation_malformed", "designation_missing",
                                  "governance_unverifiable", "issuer_mismatch", "resource_unsupported"])
def test_unreliable_protection_state_refuses_delegation_and_never_reads_as_ungoverned(make, case):
    """A governed session whose designation is missing, malformed, foreign or
    unsupported cannot be relied on, and is never treated as ungoverned: its
    delegation refuses, naming the state's own reason, and its grants still
    withhold process.launch."""
    governed = make("governed", governed=True)
    reason = _corrupt(governed, case, make("lender", governed=True, observe=False))
    assert governed._protected_selection_state().status == authority.PROTECTED_SELECTION_INVALID
    for request, path in ((_ENTRIES["attach_exe"][0], "request.exe"), (_ENTRIES["launch"][0], "request.exe")):
        reply = governed.process({**copy.deepcopy(request), "mode": "best_effort"})
        _assert_refused_before_creation(governed, reply, path, reason="process_delegation_unverifiable")
        assert f"(protected_selection:{reason}: " in reply["refusal"]["message"]
    grant = _decision(governed, {"command": "attach", "window_id": str(_DIALOG_HWND), "mode": "best_effort"}).grant
    assert grant is not None and LAUNCH not in grant.allowed_kinds


def test_a_closed_governed_session_refuses_delegation_as_stale(make):
    governed = make("governed", governed=True)
    governed.close()
    decision = _decision(governed, {**_ENTRIES["attach_exe"][0], "mode": "best_effort"})
    assert decision.grant is None and decision.denial is not None and decision.denial.code == REFUSED
    assert decision.denial.message.startswith("protected_selection:process_delegation_unverifiable: request.exe ")
    assert "(protected_selection:session_closed: " in decision.denial.message
    assert _created(governed) == []


# ── Nothing a caller does lifts the refusal ─────────────────────────────────


def test_nothing_a_request_carries_lifts_the_refusal(make):
    """No mode spelling, no claim of disjointness, sandboxing, host origin or
    trusted initialization, no field naming the designation or the withheld
    effects, not this issuer's own instance id (published on every receipt), and
    not a one-use approval the session itself issued for exactly this launch:
    each request is refused before creation, and the designation is the one the
    initializer minted."""
    governed = make("governed", governed=True)
    minted = governed._protected_selection_designation
    issuer = governed.process({"command": "attach", "window_id": str(_DIALOG_HWND), "observe": False,
                               "mode": "best_effort"})["authorization"]["provider"]["issuer_instance_id"]
    assert issuer == minted.issuer_instance_id
    action = {"type": "launch", "exe": "cmd.exe", "args": ["/c", "echo"], "wait": 3.0}
    token = governed._risk_classifier.issue_approval(action)
    base = {"command": "attach", "exe": "cmd.exe", "arguments": ["/c", "echo"], "observe": False}
    claims: List[Dict[str, Any]] = [
        {"mode": "best_effort"}, {"mode": "exact"}, {}, {"mode": "BEST_EFFORT"},
        {"mode": "best_effort", "approval_token": token},
        {"mode": "best_effort", "trusted": True, "initializer": True, "host": True, "bootstrap": True},
        {"mode": "best_effort", "issuer_instance_id": issuer, "designation_id": minted.designation_id},
        {"mode": "best_effort", "protected_selection": None, "protected_selection_designation": None,
         "governed": False, "ungoverned": True},
        {"mode": "best_effort", "disjoint": True, "outside_protected_scope": True, "sandbox": True,
         "job_object": True, "platform": "wslg", "evidence": {"disjoint_from": dataclasses.asdict(CANDIDATE)}},
        {"mode": "best_effort", "withheld_effects": [], "allowed_effects": [LAUNCH],
         "anchor_context": {"protected_scope": None}},
    ]
    for claim in claims:
        reply = governed.process({**copy.deepcopy(base), **claim})
        _assert_refused_before_creation(governed, reply, "request.exe")
        assert governed._protected_selection_designation is minted
    assert governed._protected_selection_state().valid


def test_reattachment_goals_retries_and_admitted_work_do_not_discard_the_refusal(make):
    """Between delegation attempts the caller reattaches (a new attachment
    epoch), declares and clears a goal, retries the refused request and runs
    admitted work: every attempt is refused alike, and the designation is the
    minted one throughout."""
    governed = make("governed", governed=True)
    minted = governed._protected_selection_designation
    attempt = {**_ENTRIES["attach_exe"][0], "mode": "best_effort"}
    transitions: List[Dict[str, Any]] = [
        {"command": "attach", "window_id": str(_DIALOG_HWND), "observe": True, "mode": "best_effort"},
        {"command": "goal", "goal": "start Notepad++ in a new process"},
        {"command": "goal", "clear": True},
        {"command": "act", "observe": False, "mode": "best_effort",
         "action": {"type": "click", "target": _node(governed, name="OK")}},
        {"command": "attach", "window_id": str(_DIALOG_HWND), "observe": False, "mode": "best_effort"},
    ]
    epochs = [governed._attachment_epoch]
    for transition in transitions:
        governed.process(transition)
        epochs.append(governed._attachment_epoch)
        for _ in range(2):
            _assert_refused_before_creation(governed, governed.process(copy.deepcopy(attempt)), "request.exe")
        assert governed._protected_selection_designation is minted and governed._protected_selection_state().valid
    assert epochs == [0, 1, 1, 1, 1, 2]


def test_a_refusal_leaves_no_trace_but_its_own_and_keeps_earlier_history(make):
    """Earlier admitted work stands exactly as recorded: the refusal appends only
    its own request and its not-applied, effect-free finish to the run journal,
    and leaves the binding, the attachment epoch and the host untouched."""
    governed = make("governed", governed=True)
    governed.process({"command": "attach", "window_id": str(_DIALOG_HWND), "observe": False, "mode": "best_effort"})
    journal = governed.output / "runjournal.jsonl"
    history = journal.read_text(encoding="utf-8")
    state = (governed._attachment_epoch, governed.exact_binding_state(), governed.backend._pid,
             list(governed.backend.switched))
    for entry in ("attach_exe", "launch", "act_launch"):
        reply = governed.process({**copy.deepcopy(_ENTRIES[entry][0]), "mode": "best_effort"})
        assert "popup_authority_retired" not in reply
    assert (governed._attachment_epoch, governed.exact_binding_state(), governed.backend._pid,
            list(governed.backend.switched)) == state
    text = journal.read_text(encoding="utf-8")
    assert text.startswith(history)
    rows = [json.loads(line) for line in text[len(history):].splitlines()]
    assert [(row["type"], row["command"]) for row in rows] == [
        ("request_received", "attach"), ("dispatch_finished", "attach"), ("request_received", "launch"),
        ("dispatch_finished", "launch"), ("request_received", "act"), ("dispatch_finished", "act")]
    for row in rows[1::2]:
        assert (row["outcome"], row["outcome_certainty"]) == ("refused", "not_applied")
        assert row["authorization"]["decision"] == "denied" and row["authorization"]["effects"] == []
    assert _created(governed) == []


# ── The designation restricts; it never permits ─────────────────────────────


def test_the_designation_restricts_delegation_and_never_permits_or_carries_itself(make):
    """Permission is a separate fact. The issuer-bound selection replacement is
    granted identically with or without the designation - the designation adds
    and removes nothing there - and the governed grant for attachment differs
    from the ungoverned one only by the withheld process.launch. No grant carries
    the designation, its identity or its resource."""
    ordinary, governed = make("ordinary"), make("governed", governed=True)
    designation = governed._protected_selection_designation
    assert designation is not None

    def replacement(session: DesktopSession) -> Dict[str, Any]:
        return {"command": "act", "mode": "best_effort", "observe": False,
                "action": {"type": "click", "target": _node(session, name="Dark Mode"), "selection_replacement": {
                    "container": {"target": _node(session, role="list")},
                    "initial_selection": [{"target": _node(session, name="General")}]}}}

    grants = [_decision(session, replacement(session)).grant for session in (ordinary, governed)]
    granted = [grant for grant in grants if grant is not None]
    assert len(granted) == 2
    assert [(g.allowed_effects, g.sequence_policy, g.max_effects) for g in granted] == [
        (authority.SELECTION_REPLACEMENT_EFFECTS, authority.SEQUENCE_ORDERED, 1)] * 2
    assert granted[0].anchor_context["selection_replacement"] == granted[1].anchor_context["selection_replacement"]

    attach = {"command": "attach", "window_id": str(_DIALOG_HWND), "mode": "best_effort"}
    before, after = (_decision(session, dict(attach)).grant for session in (ordinary, governed))
    assert before is not None and after is not None
    assert set(before.allowed_effects) - set(after.allowed_effects) == {
        d for d in before.allowed_effects if d.kind == LAUNCH} != set()
    assert set(after.allowed_effects) <= set(before.allowed_effects)
    for grant in (granted[1], after):
        wire = json.dumps(grant.to_wire(), sort_keys=True, default=str)
        for marker in (designation.designation_id, CANDIDATE.source_identifier, "protected_selection",
                       authority.PROTECTED_SELECTION_SCHEMA):
            assert marker not in wire, marker


# ── Trusted initialization is not delegation ─────────────────────────────────


def test_trusted_initialization_and_the_hosts_own_infrastructure_are_not_delegation(make):
    """The trusted initializer - the session's constructor - designates and
    starts nothing, and never runs again. The host's own worker supervisor - a
    fixed program executing only this issuer's grants - is still ensured for
    admitted work, which binds it; a refused delegation never even reaches it.
    Attaching to an application already running is the governed way in."""
    host = _SupervisedHost()
    supervisor = host._a11y_client
    governed = make("governed", governed=True, host=host, observe=False)
    assert governed._protected_selection_state().valid
    assert host.created == [] and supervisor.ensured == 0

    refused = governed.process({**copy.deepcopy(_ENTRIES["attach_exe"][0]), "mode": "best_effort"})
    _assert_refused_before_creation(governed, refused, "request.exe")
    assert supervisor.ensured == 0

    attached = governed.process({"command": "attach", "window_id": str(_DIALOG_HWND), "observe": False,
                                 "mode": "best_effort"})
    assert attached["attached"] is True and supervisor.ensured == 1
    operation = governed._last_operation_authority
    grant = operation.grant if operation is not None else None
    assert grant is not None and grant.worker_instance_id == supervisor.worker_instance_id
    assert LAUNCH not in grant.allowed_kinds and host.created == []

    with pytest.raises(ValueError, match="already governed"):
        governed._establish_protected_selection(CANDIDATE)
