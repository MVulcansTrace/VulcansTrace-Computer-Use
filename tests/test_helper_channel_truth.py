"""Helper-channel and lasting-refusal reporting truth (``vtcu.helper_domain/1``).

No X server and no namespaces: the worker's end of its helper channel and the
supervisor's end are driven over a real socket pair, and the public
projections over a session whose sink raises the refusal a worker sends. The
same contract with a real worker, real domains and an independent X observer
is ``tests/test_helper_domain_closure.py`` sections 11 and 12.

1. A request that can never have reached the supervisor - the channel was
   already broken, or its send failed before the request's terminating
   newline - is a refusal (nothing ran); once that newline's send began, a
   failure - even one raised after the newline left - is ``unknown``, as is a
   request that got no reply. The supervisor acts only on a whole,
   newline-terminated request line.
2. Absent and broken channels are told apart, say why and since when, and
   last until the worker is replaced; either end records why it stopped.
3. A lasting refusal is published as one - ``refused``, ``retry_allowed:
   false``, a ``next`` that says what must change - on ``act``, on ``type``,
   on the sink envelope and through the agent projection, and the act's own
   retry loop never replays it. Only a lasting refusal over a requested
   mutation that never ran is promoted. Its guidance names who can replace
   the worker: the caller holding the session, or - for a session a daemon
   hosts - the daemon's operator, never a peer's close and reconnect. It
   crosses the daemon socket whole, and a ``next`` that names no command is
   projected as guidance, never as an exact replay.
4. A compound call (``type`` with submit, ``fill_form``) whose later stage
   refused after an earlier stage applied is a partial application: an
   ``error`` whose refusal stays on its stage, never a refusal of the whole.
5. A helper killed mid-command is counted once - by its own timeout or by
   the closure, whichever came first - and one that exited by itself is never
   counted as timed out (a stand-in domain around real processes and pidfds
   models a member whose death is slow).
"""

from __future__ import annotations

import copy
import errno
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, NoReturn, Tuple
from unittest.mock import patch

import pytest

from src.mcp_agent_results import _project_agent_result
from src.mcp_server import McpSessionServer
from src.platform import authority, helper_domain
from src.platform.contracts import AuthorityRefusedError, RouteUnavailableError
from src.platform.dispatch_scope import mark
from src.sdk.contracts import Request
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer
from src.session import DesktopSession
from src.session_authority import (
    SESSION_OWNER_CALLER,
    SESSION_OWNER_DAEMON,
    lasting_refusal_guidance,
    sink_refusal_envelope,
)
from tests.test_session import FakeBackend, _session

_ARGV = ["xdotool", "click", "1"]


@pytest.fixture
def worker_end(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """This process plays a worker with no adopted channel until a test
    installs one; the module-level slot is restored afterwards."""
    monkeypatch.delitem(helper_domain._WORKER, "channel", raising=False)
    yield


def _pair() -> Tuple[socket.socket, socket.socket]:
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)


def _never(_request: Any) -> Any:
    raise AssertionError("the supervisor must not be asked")


def _wait_ended(server: helper_domain.HelperChannelServer) -> Dict[str, Any]:
    deadline = time.monotonic() + 5
    while server.status()["state"] != "ended":
        assert time.monotonic() < deadline, "the supervisor end never recorded that it stopped"
        time.sleep(0.01)
    return server.status()


def _run(binding: helper_domain.RemoteHelperDomain, released: List[int], timeout: float = 10.0) -> Any:
    return binding.run("xdotool", _ARGV, origin=helper_domain.ORIGIN_WORKER, timeout=timeout,
                       on_release=lambda: released.append(1))


# -- 1/2. the channel's two ends -------------------------------------------------------------


def test_a_request_to_a_supervisor_end_that_already_stopped_is_refused_unsent(
        worker_end: None, monkeypatch: pytest.MonkeyPatch) -> None:
    supervisor_end, worker_sock = _pair()
    server = helper_domain.HelperChannelServer(supervisor_end, _never)

    def defect(_request: Any) -> Dict[str, Any]:
        raise RuntimeError("injected serving defect")

    monkeypatch.setattr(server, "handle", defect)
    server.start()
    worker_sock.sendall(b'{"op": "run", "id": 0}\n')  # the defect ends the serving thread
    ended = _wait_ended(server)
    assert ended["cause"] == "crashed" and "injected serving defect" in ended["error"]
    channel = helper_domain._WorkerChannel(worker_sock)
    released: List[int] = []
    started = time.monotonic()
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(helper_domain.RemoteHelperDomain(channel, "g", "d"), released)
    # At once, not at the channel's deadline (here 30 s), and as a refusal:
    # the request never reached a supervisor that could have run it.
    assert time.monotonic() - started < 2
    assert released == []
    assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    facts = refused.value.receipt["helper_domain"]
    assert (facts["stage"], facts["channel"], facts["cause"], facts["until"]) == (
        "binding", "broken", "send_failed", helper_domain.UNTIL_WORKER_REPLACED)
    assert channel.status()["state"] == "broken"


def test_the_supervisor_acts_only_on_a_whole_request_line() -> None:
    asked: List[Any] = []

    def authorize(request: Any) -> Any:
        asked.append(request)
        return _never(request)

    supervisor_end, worker_sock = _pair()
    server = helper_domain.HelperChannelServer(supervisor_end, authorize).start()
    # A complete run request whose final newline never arrived: the worker's
    # send failed part-way, then its end closed.
    worker_sock.sendall(b'{"op": "run", "id": 1, "grant_id": "g", "dispatch_id": "d", "helper": "xdotool", '
                        b'"argv": ["xdotool", "click", "1"], "timeout": 10}')
    worker_sock.shutdown(socket.SHUT_WR)
    ended = _wait_ended(server)
    assert ended["cause"] == "read_failed" and "unterminated" in ended["error"]
    assert asked == []  # never parsed into a request, never authorized
    worker_sock.close()


class _SendsThenRaises:
    """The worker's real socket, except that a ``sendall`` whose data holds
    ``trigger`` raises once that data has gone out - as ``sendall`` does when
    a signal handler raises after the last byte left (CPython runs pending
    signal handlers after every send, the final one included)."""

    def __init__(self, sock: socket.socket, trigger: bytes) -> None:
        self._sock = sock
        self._trigger = trigger

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)
        if self._trigger in data:
            raise InterruptedError(errno.EINTR, "a signal handler raised after the data left")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _asking_supervisor() -> Tuple[helper_domain.HelperChannelServer, socket.socket, List[Any]]:
    """A real supervisor end that records each request it is asked to
    authorize and then refuses it: whether a request COULD have run is
    observable, and nothing runs."""
    asked: List[Any] = []

    def authorize(request: Any) -> Any:
        asked.append(request)
        raise helper_domain.refusal(authority.HELPER_DISPATCH_UNBOUND, "this test admits nothing",
                                    stage="dispatch_binding")

    supervisor_end, worker_sock = _pair()
    return helper_domain.HelperChannelServer(supervisor_end, authorize).start(), worker_sock, asked


def test_a_send_that_raised_after_the_terminating_newline_left_is_unknown_never_a_refusal(
        worker_end: None) -> None:
    """A raise from ``sendall`` proves nothing about delivery once the
    newline - the byte that makes a request actionable - was being sent.
    Here the supervisor did receive the request and was asked to run it, so
    a refusal (nothing ran) would be false: the request is unknown."""
    server, worker_sock, asked = _asking_supervisor()
    channel = helper_domain._WorkerChannel(_SendsThenRaises(worker_sock, b"\n"))
    released: List[int] = []
    with pytest.raises(helper_domain.HelperDomainLost) as lost:
        _run(helper_domain.RemoteHelperDomain(channel, "g", "d"), released)
    assert lost.value.helper_released is None
    _wait_ended(server)
    assert [request.get("grant_id") for request in asked] == ["g"]
    status = channel.status()
    assert (status["state"], status["cause"]) == ("broken", "send_failed")
    assert released == []


def test_a_send_that_failed_before_the_terminating_newline_is_refused_and_never_reaches_authorization(
        worker_end: None) -> None:
    """Every byte of the request's body went out, then the send raised.
    Without its newline the supervisor ends the channel instead of acting on
    it, so the refusal is true: it was never asked to run anything."""
    server, worker_sock, asked = _asking_supervisor()
    channel = helper_domain._WorkerChannel(_SendsThenRaises(worker_sock, b'"op":"run"'))
    released: List[int] = []
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(helper_domain.RemoteHelperDomain(channel, "g", "d"), released)
    facts = refused.value.receipt["helper_domain"]
    assert (facts["channel"], facts["cause"], facts["until"]) == (
        "broken", "send_failed", helper_domain.UNTIL_WORKER_REPLACED)
    ended = _wait_ended(server)
    assert ended["cause"] == "read_failed" and "unterminated" in ended["error"]
    assert asked == [] and released == []


def test_a_request_sent_before_the_channel_broke_is_unknown_and_every_later_one_refuses(
        worker_end: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helper_domain, "_CHANNEL_MARGIN_S", 0.0)  # only the deadline's duration is shortened
    supervisor_end, worker_sock = _pair()
    answered = threading.Event()

    def late(_request: Any) -> Any:
        time.sleep(0.6)  # past the worker's 0.2 s deadline
        answered.set()
        raise helper_domain.refusal(authority.HELPER_DISPATCH_UNBOUND, "the dispatch ended", stage="dispatch_binding")

    server = helper_domain.HelperChannelServer(supervisor_end, late).start()
    monkeypatch.setitem(helper_domain._WORKER, "channel", helper_domain._WorkerChannel(worker_sock))
    assert helper_domain.worker_channel_status() == {"state": "open"}
    released: List[int] = []
    with pytest.raises(helper_domain.HelperDomainLost) as lost:
        _run(helper_domain.worker_binding("g", "d"), released, timeout=0.2)
    assert lost.value.helper_released is None  # it was sent: whether it ran is unknown
    status = helper_domain.worker_channel_status()
    assert (status["state"], status["cause"]) == ("broken", "no_reply")
    assert answered.wait(5)
    assert _wait_ended(server)["cause"] in {"reply_failed", "worker_closed"}
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(helper_domain.worker_binding("another-grant", "d2"), released)
    facts = refused.value.receipt["helper_domain"]
    assert (facts["channel"], facts["cause"], facts["since"], facts["until"]) == (
        "broken", "no_reply", status["since"], helper_domain.UNTIL_WORKER_REPLACED)
    assert released == []


def test_a_worker_that_never_adopted_a_channel_refuses_lastingly_and_says_absent(worker_end: None) -> None:
    assert helper_domain.worker_channel_status() == {"state": "absent"}
    released: List[int] = []
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(helper_domain.worker_binding("g", "d"), released)
    assert refused.value.receipt == {"helper_domain": {
        "protocol": helper_domain.PROTOCOL, "stage": "binding", "channel": "absent",
        "until": helper_domain.UNTIL_WORKER_REPLACED}}
    assert released == []


def test_the_supervisor_end_records_an_issuer_close_as_closed() -> None:
    supervisor_end, worker_sock = _pair()
    server = helper_domain.HelperChannelServer(supervisor_end, _never).start()
    assert server.status() == {"state": "serving"}
    server.close()
    assert _wait_ended(server)["cause"] == "closed"
    worker_sock.close()


# -- the guidance a lasting refusal carries ------------------------------------------------


@pytest.mark.parametrize("receipt", [
    None,
    {},
    {"helper_domain": {"protocol": helper_domain.PROTOCOL, "stage": "binding"}},
    {"helper_domain": {"protocol": "another/1", "channel": "broken", "until": helper_domain.UNTIL_WORKER_REPLACED}},
    {"helper_domain": {"protocol": helper_domain.PROTOCOL, "channel": "broken", "until": "something_else"}},
], ids=["none", "empty", "not_lasting", "other_protocol", "other_condition"])
def test_only_a_refusal_that_waits_for_a_replaced_worker_is_lasting(receipt: Any) -> None:
    assert helper_domain.lasting_refusal_reason(receipt) is None


def test_the_lasting_guidance_names_the_break_and_the_change_it_waits_for() -> None:
    broken = helper_domain.lasting_refusal_reason({"helper_domain": {
        "protocol": helper_domain.PROTOCOL, "channel": "broken", "cause": "no_reply", "since": 0.0,
        "until": helper_domain.UNTIL_WORKER_REPLACED}})
    absent = helper_domain.lasting_refusal_reason({"helper_domain": {
        "protocol": helper_domain.PROTOCOL, "channel": "absent", "until": helper_domain.UNTIL_WORKER_REPLACED}})
    assert broken is not None and absent is not None
    assert "no reply within its deadline at 1970-01-01T00:00:00Z" in broken
    assert "never established" in absent
    for reason in (broken, absent):
        assert "refuses until the worker is replaced" in reason and "cannot succeed" in reason


@pytest.mark.parametrize("since", [1e300, float("inf"), float("nan"), 2 ** 63])
def test_malformed_facts_from_another_process_never_turn_a_refusal_into_an_error(since: Any) -> None:
    receipt = {"helper_domain": {"protocol": helper_domain.PROTOCOL, "channel": "broken", "cause": "x" * 500,
                                 "since": since, "until": helper_domain.UNTIL_WORKER_REPLACED}}
    reason = helper_domain.lasting_refusal_reason(receipt)
    assert reason is not None and "refuses until the worker is replaced" in reason
    refused = AuthorityRefusedError(authority.HELPER_DOMAIN_UNAVAILABLE, "a foreign worker's refusal", receipt=receipt)
    assert sink_refusal_envelope(refused, dispatched=False)["next"]["reason"] == lasting_refusal_guidance(receipt)


def test_the_guidance_names_who_can_replace_the_worker_for_each_session_owner() -> None:
    """What broke is the same for every reader; who can replace the worker
    is not. A peer of a daemon cannot - its close ends only its connection -
    so the guidance a daemon-hosted session publishes must not be the one a
    caller holding its own session follows."""
    receipt = _lasting().receipt
    reason = helper_domain.lasting_refusal_reason(receipt)
    assert reason is not None
    caller = lasting_refusal_guidance(receipt, owner=SESSION_OWNER_CALLER)
    daemon = lasting_refusal_guidance(receipt, owner=SESSION_OWNER_DAEMON)
    assert caller is not None and daemon is not None and caller != daemon
    assert caller.startswith(reason) and daemon.startswith(reason)
    assert lasting_refusal_guidance({"helper_domain": {"protocol": helper_domain.PROTOCOL, "stage": "binding"}},
                                    owner=SESSION_OWNER_DAEMON) is None


def test_a_session_a_daemon_hosts_addresses_its_lasting_guidance_to_the_daemons_operator(tmp_path: Path) -> None:
    refusal = _lasting()
    session = DesktopSession(_RefusingBackend(refusal), tmp_path / "session", settle=0, annotate=False)
    try:
        held = session.process(dict(_ACT))
        DaemonServer(session, runtime_dir=tmp_path / "runtime", generation=1)  # hosting it hands it to the daemon
        hosted = session.process(dict(_ACT))
        envelope = sink_refusal_envelope(refusal, dispatched=False, owner=session.session_owner)
    finally:
        session.close()
    assert held["next"]["reason"] == lasting_refusal_guidance(refusal.receipt, owner=SESSION_OWNER_CALLER)
    assert hosted["next"]["reason"] == lasting_refusal_guidance(refusal.receipt, owner=SESSION_OWNER_DAEMON)
    assert envelope["next"]["reason"] == hosted["next"]["reason"]


# -- 3. the published projections ------------------------------------------------------------


def _lasting(channel: str = "broken") -> AuthorityRefusedError:
    facts: Dict[str, Any] = {"channel": channel, "until": helper_domain.UNTIL_WORKER_REPLACED}
    if channel == "broken":
        facts.update(cause="no_reply", since=1791900000.0)
    return helper_domain.refusal(authority.HELPER_DOMAIN_UNAVAILABLE, f"the worker's helper channel is {channel}",
                                 stage="binding", **facts)


class _RefusingBackend(FakeBackend):
    """A click whose one effect a worker sink refused."""

    def __init__(self, refusal: AuthorityRefusedError, *, ran_first: bool = False) -> None:
        super().__init__()
        self.refusal = refusal
        self.ran_first = ran_first
        self.attempts = 0

    def click_at(self, x: int, y: int, **_kwargs: Any) -> NoReturn:
        self.attempts += 1
        if self.ran_first:
            mark()  # the requested mutation's own primitive was invoked first
        raise self.refusal


_ACT: Dict[str, Any] = {"command": "act", "mode": "best_effort", "observe": False, "settle": 0,
                        "action": {"type": "click", "coords": {"x": 30, "y": 30}}}


def _act(backend: FakeBackend, output: Path, **extra: Any) -> Dict[str, Any]:
    session = DesktopSession(backend, output, settle=0, annotate=False)
    try:
        return session.process({**_ACT, **extra})
    finally:
        session.close()


@pytest.mark.parametrize("channel", ["broken", "absent"])
def test_a_lasting_refusal_is_published_as_a_refusal_no_replay_clears(tmp_path: Path, channel: str) -> None:
    refusal = _lasting(channel)
    response = _act(_RefusingBackend(refusal), tmp_path / "session")
    assert (response["status"], response["outcome"], response["retry_allowed"]) == ("refused", "not_applied", False)
    assert response["error"] == authority.HELPER_DOMAIN_UNAVAILABLE
    assert response["refusal"]["code"] == authority.HELPER_DOMAIN_UNAVAILABLE
    assert response["refusal"]["receipt"] == refusal.receipt
    assert response["next"] == {"command": None, "reason": lasting_refusal_guidance(refusal.receipt)}
    postcondition = _project_agent_result("act", response)["postcondition"]
    assert (postcondition["retry_allowed"], postcondition["terminal"]) == (False, False)
    assert postcondition["claim_blocker"] == authority.HELPER_DOMAIN_UNAVAILABLE
    # Guidance, not a continuation: `{"command": null}` replayed is an unknown command.
    assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)


def test_the_acts_own_retry_loop_never_replays_a_lasting_refusal(tmp_path: Path) -> None:
    backend = _RefusingBackend(_lasting())
    response = _act(backend, tmp_path / "session", retry={"max": 3})
    assert backend.attempts == 1  # no recover() on its behalf, no second dispatch
    assert response["status"] == "refused" and response["retries"] == 0
    assert response["attempts"][0]["replay_suppressed"] is True


def test_a_refusal_that_does_not_last_is_not_published_as_lasting(tmp_path: Path) -> None:
    unbound = helper_domain.refusal(authority.HELPER_DOMAIN_UNAVAILABLE,
                                    "no operation-owned helper domain is bound to this xdotool invocation",
                                    stage="binding")
    response = _act(_RefusingBackend(unbound), tmp_path / "session")
    assert response["status"] == "error" and response["outcome"] == "not_applied"
    assert "refusal" not in response and "next" not in response


def test_a_lasting_refusal_after_the_requested_mutation_ran_is_not_published_as_untouched(tmp_path: Path) -> None:
    response = _act(_RefusingBackend(_lasting(), ran_first=True), tmp_path / "session")
    assert response["outcome"] == "unknown" and response["status"] != "refused"
    assert "refusal" not in response and "next" not in response
    postcondition = _project_agent_result("act", response)["postcondition"]  # no contract self-violation
    assert postcondition["retry_allowed"] is False


def test_type_carries_a_lasting_refusal_and_what_it_waits_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = _lasting()
    backend = FakeBackend()
    backend.with_input = True

    def refuse(**_selector: Any) -> NoReturn:
        raise refusal

    monkeypatch.setattr(backend, "focus", refuse)
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            result = session.type(query={"name": "ask the security agent"}, text="x", settle=0)
    finally:
        session.close()
    assert (result["status"], result["outcome"], result["retry_allowed"]) == ("refused", "not_applied", False)
    assert result["refusal"]["receipt"] == refusal.receipt
    assert result["next"] == {"command": None, "reason": lasting_refusal_guidance(refusal.receipt)}
    assert backend.text_value == ""


def test_the_sink_envelope_says_what_a_lasting_refusal_waits_for() -> None:
    refusal = _lasting("absent")
    envelope = sink_refusal_envelope(refusal, dispatched=False)
    assert envelope["next"] == {"command": None, "reason": lasting_refusal_guidance(refusal.receipt)}
    unbound = helper_domain.refusal(authority.HELPER_DOMAIN_UNAVAILABLE, "no domain", stage="binding")
    assert "replaced" not in sink_refusal_envelope(unbound, dispatched=False)["next"]["reason"]


def _agent_payload(reply: Dict[str, Any]) -> Dict[str, Any]:
    block = next(block for block in reply["result"]["content"] if block["type"] == "text")
    return json.loads(block["text"])


def test_a_lasting_refusal_crosses_the_daemon_socket_whole_to_jsonl_and_agent_peers(tmp_path: Path) -> None:
    """The refusal, its receipt, the authorization decision, ``retry_allowed``
    and the guidance reach a daemon peer - in the typed response a JSONL peer
    writes out and in the projection an MCP peer gives its agent - addressed
    to the daemon's operator. Rebuilt from the error's type and message
    alone, the peer got a failure without anything it had to act on."""
    refusal = _lasting()
    session = DesktopSession(_RefusingBackend(refusal), tmp_path / "session", settle=0, annotate=False)
    daemon = DaemonServer(session, runtime_dir=tmp_path / "runtime", generation=1)
    daemon.start()
    peer = DaemonClient(daemon.socket_path, timeout=10.0)
    arguments = {key: value for key, value in _ACT.items() if key != "command"}
    try:
        peer.handshake(DesktopSession.PROTOCOL_VERSION)
        response = peer.request(Request(command="act", args=dict(arguments)))
        agent = _agent_payload(McpSessionServer(peer, tool_surface="agent")._call_tool(
            1, {"name": "act", "arguments": dict(arguments)}))
    finally:
        peer.close()
        daemon.stop()
        session.close()
    guidance = lasting_refusal_guidance(refusal.receipt, owner=SESSION_OWNER_DAEMON)
    assert response.ok is False
    assert (response.error.type, response.error.code, response.error.retryable) == (
        "Refused", authority.HELPER_DOMAIN_UNAVAILABLE, False)
    for result in (response.result, response.error.details):
        assert (result["status"], result["outcome"], result["retry_allowed"]) == ("refused", "not_applied", False)
        assert result["refusal"]["receipt"] == refusal.receipt
        assert result["next"] == {"command": None, "reason": guidance}
        assert result["authorization"]["decision"] == "granted"
    assert (agent["status"], agent["next"]["reason"]) == ("refused", guidance)
    postcondition = agent["postcondition"]
    assert (postcondition["retry_allowed"], postcondition["terminal"], postcondition["continuation_available"],
            postcondition["requires_exact_next_replay"]) == (False, False, False, False)
    assert postcondition["claim_blocker"] == authority.HELPER_DOMAIN_UNAVAILABLE


_REFUSED_BEFORE_DISPATCH: Dict[str, Any] = {"status": "refused", "outcome": "not_applied", "error": "mode_required",
                                            "refusal": {"code": "mode_required"}, "dispatched": False}


@pytest.mark.parametrize("guidance", [
    {"command": None, "reason": "what has to change"},
    {"reason": "what has to change"},
    {"command": "", "reason": "what has to change"},
    {"command": ["act"], "reason": "what has to change"},
    {"command": "observe", "arguments": "verbosity=compact"},
], ids=["null_command", "no_command", "empty_command", "non_string_command", "arguments_not_an_object"])
def test_a_next_that_names_no_replayable_request_is_projected_as_guidance(guidance: Dict[str, Any]) -> None:
    """Not even a producer's own preset can advertise an exact replay of it."""
    preset = {"postcondition": {"continuation_available": True, "requires_exact_next_replay": True}}
    for value in ({**_REFUSED_BEFORE_DISPATCH, "next": guidance},
                  {**_REFUSED_BEFORE_DISPATCH, "next": guidance, **preset}):
        projected = _project_agent_result("act", copy.deepcopy(value))
        postcondition = projected["postcondition"]
        assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)
        assert (postcondition["retry_allowed"], postcondition["terminal"]) == (False, False)
        assert projected["next"] == guidance  # still there to be read


@pytest.mark.parametrize("continuation", [
    {"command": "find", "arguments": {"query": {"name": "Save"}}, "reason": "relocate"},
    {"command": "observe", "reason": "refresh before retry"},
], ids=["with_arguments", "without_arguments"])
def test_a_next_that_names_a_request_stays_an_exact_replay(continuation: Dict[str, Any]) -> None:
    postcondition = _project_agent_result("act", {**_REFUSED_BEFORE_DISPATCH, "next": continuation})["postcondition"]
    assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (True, True)


@pytest.mark.parametrize("request_", [
    {"command": "attach", "window_id": "0x1"},
    {"command": "find", "query": {"name": "Agent Tools"}, "realization": {"enabled": True}},
], ids=["attach", "find"])
def test_an_admission_refusal_of_attach_or_find_projects_its_guidance_as_guidance(
        tmp_path: Path, request_: Dict[str, Any]) -> None:
    """Refused before anything ran (no `mode`), with `next: {command:
    null, reason}`: the agent projection of these tools, too, keeps the
    reason to read and never advertises an exact replay of it."""
    session = DesktopSession(FakeBackend(), tmp_path / "session", settle=0, annotate=False)
    try:
        raw = session.process(dict(request_))
    finally:
        session.close()
    assert (raw["status"], raw["error"], raw["next"]["command"]) == ("refused", "mode_required", None)
    projected = _project_agent_result(request_["command"], raw)
    postcondition = projected["postcondition"]
    assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)
    assert projected["next"] == raw["next"]


def test_a_window_left_to_choose_is_selection_guidance_not_an_exact_replay() -> None:
    failed = {"status": "error", "error": "ambiguous_window", "attached": False,
              "candidates": [{"attach": {"window_id": "0x1"}}, {"attach": {"window_id": "0x2"}}],
              "next": {"command": "attach", "choose": "candidates[].attach", "reason": "Choose one window."}}
    projected = _project_agent_result("attach", copy.deepcopy(failed))
    postcondition = projected["postcondition"]
    assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)
    assert projected["next"] == failed["next"] and projected["candidates"] == failed["candidates"]


# -- 4. compound calls: a later stage refused after an earlier one applied ------------------


class _SubmitRefusedBackend(FakeBackend):
    """Text entry whose primitive really runs, then a submit click that an
    effect sink refuses before it dispatched."""

    def __init__(self, refusal: AuthorityRefusedError | RouteUnavailableError) -> None:
        super().__init__()
        self.with_input = True
        self.refusal = refusal

    def set_text(self, text: str = "", **selector: Any) -> Any:
        mark()  # the text write's own primitive was invoked
        return super().set_text(text=text, **selector)

    def click(self, **selector: Any) -> NoReturn:
        self.click_calls.append(selector)
        raise self.refusal


_SUBMITTED_TYPE: Dict[str, Any] = {"mode": "best_effort", "query": {"name": "ask the security agent"},
                                   "text": "partial", "settle": 0, "observe": False,
                                   "submit": {"button": {"name": "Agent Tools", "role": "button"}}}

_SUBMIT_REFUSALS = [
    pytest.param(_lasting, id="lasting_refusal"),
    pytest.param(lambda: RouteUnavailableError("no pointer route on this attachment",
                                               route="act on a control that advertises an action"),
                 id="route_refusal"),
]


def _observed_session(backend: FakeBackend, output: Path) -> DesktopSession:
    session = DesktopSession(backend, output, settle=0, annotate=False)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    return session


@pytest.mark.parametrize("make_refusal", _SUBMIT_REFUSALS)
def test_a_submit_refused_after_the_text_was_written_is_a_partial_application(
        tmp_path: Path, make_refusal: Any) -> None:
    """The text is written and stays written; the submit refused before it
    dispatched. The call is an ``error`` whose refusal stays on its submit
    stage - never a refusal of the whole call, which the agent projection
    rejects beside an invoked mutation - and it is never replayable."""
    refusal = make_refusal()
    backend = _SubmitRefusedBackend(refusal)
    session = _observed_session(backend, tmp_path / "session")
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            raw = session.process({"command": "type", **_SUBMITTED_TYPE})
    finally:
        session.close()
    assert backend.text_value == "partial" and len(backend.click_calls) == 1
    assert raw["status"] == "error"  # not "refused": the text before the submit was written
    assert (raw.get("error"), raw.get("retry_allowed")) == ("submit_refused", False)
    assert "refusal" not in raw and raw["enter"]["outcome"] == "applied"
    assert raw["execution"]["primary"]["dispatched"] is True
    staged = raw["submit"]["result"]
    assert (staged["status"], staged["outcome"], staged["refusal"]["code"]) == ("refused", "not_applied", refusal.code)
    assert staged["execution"]["primary"]["dispatched"] is False
    projected = _project_agent_result("type", raw)  # no contract self-violation
    postcondition = projected["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
        "applied", False, False)
    assert projected["submit"]["result"]["status"] == "refused"
    if isinstance(refusal, AuthorityRefusedError):  # what has to change rides up to the call, as guidance
        assert raw["next"] == staged["next"] and raw["next"]["command"] is None
        assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)
    # The agent surface reports the same staged result, receipts included.
    backend = _SubmitRefusedBackend(make_refusal())
    session = _observed_session(backend, tmp_path / "mcp-session")
    server = McpSessionServer(session, tool_surface="agent")
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            agent = _agent_payload(server._call_tool(1, {"name": "type", "arguments": dict(_SUBMITTED_TYPE)}))
    finally:
        server._dispose()
    assert agent.get("type") != "NavigationContractError" and agent["status"] == "error"
    assert agent["enter"]["outcome"] == "applied"
    assert agent["submit"]["result"]["refusal"]["code"] == refusal.code
    assert agent["authorization"]["decision"] == "granted"
    assert agent["postcondition"]["retry_allowed"] is False


class _FormBackend(_SubmitRefusedBackend):
    """Two form fields (``fill_form`` asks for role ``edit`` off win32); the
    named field's focus - the first step of its write - is refused by its
    sink before anything of that field was written."""

    def __init__(self, refusal: AuthorityRefusedError, *, refused_field: str = "") -> None:
        super().__init__(refusal)
        self.refused_field = refused_field
        self.focused_control = False  # no keyboard fallback past a refused write

    def snapshot_tree(self) -> Dict[str, Any]:
        tree = super().snapshot_tree()
        tree["controls"].extend([
            {"automation_id": "FirstField", "name": "First Field", "role": "edit",
             "bbox": {"left": 10, "top": 70, "width": 200, "height": 24}},
            {"automation_id": "SecondField", "name": "Second Field", "role": "edit",
             "bbox": {"left": 10, "top": 100, "width": 200, "height": 24}},
        ])
        return tree

    def focus(self, **selector: Any) -> Any:
        if selector.get("automation_id") == self.refused_field:
            raise self.refusal
        return super().focus(**selector)


def _fill(backend: _FormBackend, output: Path, **extra: Any) -> Dict[str, Any]:
    session = _observed_session(backend, output)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            return session.process({"command": "fill_form", "mode": "best_effort",
                                    "fields": {"First Field": "one", "Second Field": "two"}, **extra})
    finally:
        session.close()


def test_a_later_field_refused_after_an_earlier_one_was_written_is_a_partial_application(tmp_path: Path) -> None:
    refusal = _lasting()
    result = _fill(_FormBackend(refusal, refused_field="SecondField"), tmp_path / "session")
    assert result["status"] == "error"  # not "refused": the first field was written
    assert (result.get("error"), result.get("retry_allowed")) == ("field_refused", False)
    assert "refusal" not in result and result["fields_filled"] == 1
    first, second = result["field_results"]
    assert first["verified"] is True and second["status"] == "refused"
    assert (second["outcome"], second["refusal"]["receipt"]) == ("not_applied", refusal.receipt)
    assert result["next"] == second["next"] == {"command": None, "reason": lasting_refusal_guidance(refusal.receipt)}
    postcondition = _project_agent_result("fill_form", result)["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
        "applied", False, False)
    assert postcondition["continuation_available"] is False


def test_a_first_field_refused_before_anything_was_written_is_the_refusal_of_the_call(tmp_path: Path) -> None:
    refusal = _lasting()
    result = _fill(_FormBackend(refusal, refused_field="FirstField"), tmp_path / "session")
    assert result["status"] == "refused"
    assert (result.get("outcome"), result.get("error"), result.get("retry_allowed")) == (
        "not_applied", authority.HELPER_DOMAIN_UNAVAILABLE, False)
    assert result["fields_filled"] == 0 and len(result["field_results"]) == 1
    assert (result["refusal"]["path"], result["refusal"]["field"]) == ("request.fields", "First Field")
    assert result["refusal"]["receipt"] == refusal.receipt
    assert result["next"] == {"command": None, "reason": lasting_refusal_guidance(refusal.receipt)}
    postcondition = _project_agent_result("fill_form", result)["postcondition"]
    assert (postcondition["retry_allowed"], postcondition["terminal"]) == (False, False)
    assert postcondition["claim_blocker"] == authority.HELPER_DOMAIN_UNAVAILABLE
    assert (postcondition["continuation_available"], postcondition["requires_exact_next_replay"]) == (False, False)


def test_a_form_submit_refused_after_every_field_was_written_is_a_partial_application(tmp_path: Path) -> None:
    refusal = _lasting()
    result = _fill(_FormBackend(refusal), tmp_path / "session",
                   submit={"button": {"name": "Agent Tools", "role": "button"}})
    assert result["status"] == "error"  # not "refused": every field was written
    assert (result.get("error"), result.get("retry_allowed")) == ("submit_refused", False)
    assert result["fields_filled"] == 2 and "refusal" not in result
    staged = result["submit"]["result"]
    assert (staged["status"], staged["outcome"], staged["refusal"]["receipt"]) == (
        "refused", "not_applied", refusal.receipt)
    assert result["next"] == staged["next"]
    postcondition = _project_agent_result("fill_form", result)["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
        "applied", False, False)


# -- 5. helper-timeout accounting -------------------------------------------------------------


class _StandIn:
    """A ``_KernelDomain`` around plain processes this test owns - no
    namespace. Its "init" is a sleep that ``dispose`` kills; members are
    separate processes it does not reach, so a member outlives the closure's
    kill the way a member whose death is slow (a D-state one) would."""

    def __init__(self) -> None:
        self.processes: List["subprocess.Popen[bytes]"] = []
        domain = object.__new__(helper_domain._KernelDomain)
        domain._cond = threading.Condition()
        domain._statuses = {}
        domain._spawned = {}
        domain._channel_closed = False
        domain.disposed = False
        domain.members = {}
        domain.init_pidfd = os.pidfd_open(self._start(["sleep", "30"]).pid)
        domain.launcher = self._start(["sleep", "0"])
        domain._reader = threading.Thread(target=lambda: None)
        domain._reader.start()
        domain._sock, self._peer = socket.socketpair()
        domain._pidns_fd = os.open("/dev/null", os.O_RDONLY)
        domain._userns_fd = os.open("/dev/null", os.O_RDONLY)
        self.domain = domain

    def _start(self, argv: List[str], **kwargs: Any) -> "subprocess.Popen[bytes]":
        process = subprocess.Popen(argv, start_new_session=True, **kwargs)
        self.processes.append(process)
        return process

    def member(self, rid: str, shell: str) -> Any:
        (out_r, out_w), (err_r, err_w) = os.pipe(), os.pipe()
        process = self._start(["sh", "-c", shell], stdout=out_w, stderr=err_w)
        os.close(out_w)
        os.close(err_w)
        member = helper_domain._Member(
            rid=rid, helper="stand-in", origin=helper_domain.ORIGIN_SESSION, dispatch_id=None,
            argv=["sh", "-c", shell], executable={}, pidfd=os.pidfd_open(process.pid), pid=process.pid,
            out_r=out_r, err_r=err_r, released=True)
        self.domain.members[rid] = member
        return member

    def close(self) -> None:
        for process in self.processes:
            try:
                os.killpg(process.pid, 9)
            except OSError:
                pass
            process.wait(5)
        self._peer.close()


@pytest.fixture
def stand_in() -> Iterator[_StandIn]:
    domain = _StandIn()
    yield domain
    domain.close()


def test_a_helper_its_own_timeout_killed_is_never_also_counted_as_cut_short_by_the_closure(
        stand_in: _StandIn) -> None:
    member = stand_in.member("timed-out-first", "exec sleep 30")
    member.timed_out = True  # its own timeout fired; the kill has not taken effect yet
    stand_in.domain.dispose(timeout=0.5)
    assert (member.timed_out, member.interrupted) == (True, False)


def test_a_helper_the_closure_cut_short_is_never_also_counted_as_timed_out(stand_in: _StandIn) -> None:
    member = stand_in.member("closed-first", "exec sleep 30")
    outcome: Dict[str, Any] = {}

    def wait() -> None:
        try:
            outcome["value"] = stand_in.domain.wait(member, 0.4)
        except BaseException as exc:  # recorded for the assertions
            outcome["value"] = exc

    waiter = threading.Thread(target=wait)
    waiter.start()
    time.sleep(0.1)
    stand_in.domain.dispose(timeout=0.2)  # still running: the closure cuts it short
    waiter.join(5)
    # Its own deadline passed later, while its death was slow: still one count.
    assert isinstance(outcome["value"], subprocess.TimeoutExpired)
    assert (member.timed_out, member.interrupted) == (False, True)


def test_a_helper_that_exited_by_itself_is_not_timed_out_while_a_descendant_holds_its_pipes(
        stand_in: _StandIn) -> None:
    exited = stand_in.member("exited", "sleep 3 & exit 0")
    stand_in.domain._statuses["exited"] = 0  # what the domain's init reports for its exit
    started = time.monotonic()
    completed = stand_in.domain.wait(exited, 0.1)
    assert completed.returncode == 0 and time.monotonic() - started < 1.0
    assert (exited.timed_out, exited.exit_observed) == (False, True)
    running = stand_in.member("running", "exec sleep 3")  # the contrast: still running at its deadline
    with pytest.raises(subprocess.TimeoutExpired):
        stand_in.domain.wait(running, 0.1)
    assert running.timed_out is True
