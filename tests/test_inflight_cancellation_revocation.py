"""An accepted cancellation revokes the in-flight operation's authority.

A grant expires on cancellation. Earlier the daemon's
``__cancel`` only flagged its own token: the operation it was cancelling kept a
valid grant in the issuer and in the AT-SPI worker, so every effect it reached
after the cancellation was accepted still executed.

The contract proven here, on the production paths - the daemon socket and its
side-connection ``__cancel``, the session issuer and admission, the real
``_xdotool`` effect sink, the real A11yClient and a real worker subprocess with
its own ingress and ledger. The only stand-ins are the primitives themselves
(an xdotool argv recorder, a fake AT-SPI focus provider), each recording the
moment it was invoked.

* Linearization: a sink's admission is decided and recorded under the same
  lock :meth:`GrantLedger.revoke` takes. An effect is either admitted before the
  revocation - it keeps its permit and settles its own outcome - or refused
  after it with no record, permit, invocation or dispatch mark.
* Revocation reaches every sink of the request before ``accepted`` is
  answered: the issuer's ledger first, then the worker over its out-of-band
  channel; a worker that cannot acknowledge is terminated, and its in-flight
  dispatch resolves ``may_have_applied``, never clean.
* Effects entered before the cancellation keep truthful evidence; cancellation
  implies neither rollback nor non-execution, and manufactures no cleanup.
* One request's cancellation never touches another request's authority.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import random
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

import pytest

from src.backends.linux import _helpers
from src.platform import a11y_client as a11y_client_module
from src.platform import authority
from src.platform.a11y_client import A11yClient
from src.platform.contracts import AuthorityRefusedError, WorkerError
from src.platform.dispatch_scope import mark, request_scope
from src.sdk.contracts import Request, Response
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer
from src.session import DesktopSession
from tests.authority_helpers import admission_context, best_effort_operation

test_session = importlib.import_module("tests.test_session")

_ROOT = Path(__file__).resolve().parents[1]
_CLICK = {"mode": "best_effort", "action": {"type": "click", "coords": {"x": 30, "y": 30}}}
_CLICK_REQUEST = {"action": {"type": "click", "coords": {"x": 30, "y": 30}}}


# -- primitive boundary --------------------------------------------------------


class _Completed:
    returncode = 0
    stdout = ""
    stderr = ""


class _Primitives:
    """The xdotool primitive, faked at its own invocation: the verb is
    recorded the moment the sink invokes it. A verb in ``hold`` blocks there
    (``entered`` set, waiting for ``release``); one in ``timeout`` then raises
    the way a hung xdotool does."""

    def __init__(self) -> None:
        self.calls: List[str] = []
        self.hold: Dict[str, Tuple[threading.Event, threading.Event]] = {}
        self.timeout: Set[str] = set()

    def run(self, _binary: str, cmd: List[str], **_kwargs: Any) -> Any:
        verb = cmd[1]
        self.calls.append(verb)
        gate = self.hold.get(verb)
        if gate is not None:
            gate[0].set()
            assert gate[1].wait(20), f"{verb} was never released"
        if verb in self.timeout:
            raise subprocess.TimeoutExpired(cmd, 10)
        return _Completed()


@pytest.fixture
def primitives(monkeypatch: pytest.MonkeyPatch) -> _Primitives:
    recorder = _Primitives()
    monkeypatch.setattr(_helpers, "_run_timed_subprocess", recorder.run)
    monkeypatch.setattr(_helpers, "_run_contained_helper", recorder.run)
    monkeypatch.setattr(_helpers.shutil, "which", lambda _name: "/usr/bin/xdotool")
    return recorder


# -- daemon harness ------------------------------------------------------------


class _ScriptedBackend(test_session.FakeBackend):
    """A backend whose click runs the next scripted body: real effect sinks,
    with the test's barriers between them."""

    def __init__(self, *scripts: Callable[[], None]) -> None:
        super().__init__()
        self.scripts = list(scripts)
        self.entered: List[int] = []

    def click_at(self, *_args: Any, **_kwargs: Any) -> str:
        return self.click()

    def click(self, *_args: Any, **_kwargs: Any) -> str:
        self.entered.append(len(self.entered))
        self.scripts.pop(0)()
        return "xdotool"


@contextlib.contextmanager
def _daemon(session: DesktopSession, tmp_path: Path) -> Iterator[Tuple[DaemonServer, Callable[[], DaemonClient]]]:
    server = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
    server.start()
    clients: List[DaemonClient] = []

    def connect() -> DaemonClient:
        client = DaemonClient(server.socket_path, timeout=30.0)
        client.handshake(10)
        clients.append(client)
        return client

    try:
        yield server, connect
    finally:
        for client in clients:
            client.close()
        server.stop()
        session.close()


def _send(client: DaemonClient, request_id: str) -> Tuple[threading.Thread, Dict[str, Response]]:
    box: Dict[str, Response] = {}

    def run() -> None:
        box["response"] = client.request(Request(command="act", args=dict(_CLICK), id=request_id))

    thread = threading.Thread(target=run, name=f"request-{request_id}")
    thread.start()
    return thread, box


def _wait(predicate: Callable[[], bool], what: str, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.005)


def _cancelled(response: Response) -> Dict[str, Any]:
    assert response.ok is False and response.error is not None
    assert response.error.type == "cancelled"
    return dict(response.error.details or {})


def _result(response: Response) -> Dict[str, Any]:
    assert response.ok is True and isinstance(response.result, dict)
    return response.result


def _effect_rows(receipt: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [(row["kind"], row["outcome"]) for row in receipt["effects"]]


def _execution(context: authority.ExecutionContext) -> authority.GrantExecution:
    execution = context.execution
    assert execution is not None
    return execution


def _motion() -> authority.EffectPermit:
    permit = authority.require_effect(authority.POINTER_MOTION, material={"coords": [30, 30]})
    assert permit is not None
    return permit


# -- the guard: linearization against revocation (in process) ------------------


def test_an_accepted_revocation_refuses_every_later_admission_and_records_nothing() -> None:
    revocation = authority.Revocation()
    with request_scope() as scope, authority.revocation_scope(revocation), \
            best_effort_operation("act", _CLICK_REQUEST) as context:
        outcome = revocation.revoke("operator")
        assert outcome["revoked"] is True and outcome["reason"] == "operator"
        assert outcome["grants"] == [{"grant_id": context.grant.grant_id, "effects_admitted": 0,
                                      "worker": {"outcome": "not_bound"}}]
        for attempt in (
            lambda: authority.require_effect(authority.POINTER_MOTION, material={"coords": [30, 30]}),
            lambda: authority.check_effect(authority.POINTER_BUTTON, material={"button": "1"}),
            lambda: authority.require_effect(authority.ATSPI_FOCUS),
        ):
            with pytest.raises(AuthorityRefusedError) as refused:
                attempt()
            assert refused.value.code == authority.AUTHORITY_REVOKED
            assert refused.value.receipt["revoked"]["reason"] == "operator"
        assert _execution(context).effects == [] and _execution(context).permits == []
        assert scope.peek_marks() == (0, 0)
        # The grant opens no execution anywhere afterwards either.
        with pytest.raises(AuthorityRefusedError) as reopened:
            context.ledger.open(context.grant, origin="worker")
        assert reopened.value.code == authority.AUTHORITY_REVOKED


def test_sink_admission_racing_a_revocation_is_linearizable() -> None:
    """Many genuine races between a sink loop and the revocation: whatever
    the interleaving, every effect the revocation counted was admitted,
    recorded and invoked exactly once, nothing was admitted after it, and the
    refused attempt left no record, permit or mark."""
    rng = random.Random(20261012)
    for _trial in range(200):
        revocation = authority.Revocation()
        target = rng.randrange(0, 30)
        state: Dict[str, Any] = {"invoked": 0, "refusal": None}
        ready = threading.Event()

        def operation() -> None:
            with request_scope() as scope, authority.revocation_scope(revocation), \
                    best_effort_operation("act", _CLICK_REQUEST) as context:
                ready.set()
                for _ in range(400):
                    try:
                        with authority.effect(authority.POINTER_MOTION, detail="race",
                                              material={"coords": [30, 30]}):
                            mark()
                            state["invoked"] += 1
                    except AuthorityRefusedError as exc:
                        state["refusal"] = exc.code
                        break
                    time.sleep(0)
                state["marks"] = scope.peek_marks()
                state["outcomes"] = [row.outcome for row in _execution(context).effects]
                state["open_permits"] = [permit for permit in _execution(context).permits if permit.open]

        thread = threading.Thread(target=operation)
        thread.start()
        assert ready.wait(5)
        while state["invoked"] < target and thread.is_alive():
            time.sleep(0)
        outcome = revocation.revoke("race")
        thread.join(10)
        assert not thread.is_alive()
        admitted = outcome["grants"][0]["effects_admitted"]
        assert state["refusal"] == authority.AUTHORITY_REVOKED
        assert admitted == state["invoked"] == len(state["outcomes"])
        assert set(state["outcomes"]) <= {authority.APPLIED}
        assert state["open_permits"] == []
        assert state["marks"] == (admitted, 0)


def test_an_owned_cleanup_after_revocation_is_withheld_and_stays_reported(primitives: _Primitives) -> None:
    """Cleanup is an effect and the grant has expired: the
    held button is not released by a cancelled operation, and the receipt
    says it is still held rather than manufacturing a cleanup."""
    revocation = authority.Revocation()
    with request_scope(), authority.revocation_scope(revocation), \
            best_effort_operation("act", _CLICK_REQUEST) as context:
        _helpers._xdotool("mousedown", "1")
        revocation.revoke("operator")
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._xdotool("mouseup", "1")
        assert refused.value.code == authority.AUTHORITY_REVOKED
        receipt = authority.build_receipt(
            decision=authority.AuthorizationDecision("best_effort", grant=context.grant),
            execution=context.execution,
        )
        assert primitives.calls == ["mousedown"]
        assert receipt["owned_resources"]["pointer.button:1"]["released"] is False
        assert _effect_rows(receipt) == [("pointer.button", "applied")]
        assert receipt["revoked"]["effects_at_revocation"] == 1
        assert receipt["retry_safe"] is False


def test_a_fallback_leg_after_revocation_is_refused_at_its_own_sink_and_marks_nothing(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The production GrabFocus helper: its GIR leg falls back to the legacy
    leg. The cancellation lands after the helper's pre-flight check, before
    either leg; each leg's own sink refuses, no grab is invoked, and neither
    leaves a dispatch fact (the marks used to precede the guard)."""
    grabs: List[str] = []

    class _Component:
        def grab_focus(self) -> bool:
            grabs.append("legacy")
            return True

    class _Accessible:
        def get_component(self) -> _Component:
            return _Component()

    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
    monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(
        Component=SimpleNamespace(grab_focus=lambda _acc: grabs.append("gir") or True)))
    monkeypatch.setattr(_helpers, "_component_is_focused", lambda _acc: False)
    monkeypatch.setattr(_helpers, "_focus_journal_poll", lambda *_a, **_k: ([], None))
    revocation = authority.Revocation()
    watermark = authority.effect_watermark

    def cancelled_after_preflight() -> Any:
        revocation.revoke("operator")
        return watermark()

    monkeypatch.setattr(authority, "effect_watermark", cancelled_after_preflight)
    with request_scope() as scope, authority.revocation_scope(revocation), \
            best_effort_operation("act", _CLICK_REQUEST) as context:
        assert _helpers._component_grab_focus(_Accessible()) is False
        assert grabs == []
        assert _execution(context).effects == []
        assert scope.peek_marks() == (0, 0)
        assert scope.evidence().dispatched is False


def test_revoking_one_operation_leaves_a_concurrent_operations_authority_intact() -> None:
    ledger = authority.GrantLedger("shared-issuer")
    revocations = {"cancelled": authority.Revocation(), "kept": authority.Revocation()}
    admitted_once = {name: threading.Event() for name in revocations}
    proceed = threading.Event()
    results: Dict[str, Any] = {}

    def operation(name: str) -> None:
        with authority.revocation_scope(revocations[name]), \
                best_effort_operation("act", _CLICK_REQUEST, ledger=ledger) as context:
            _motion().applied()
            admitted_once[name].set()
            assert proceed.wait(10)
            try:
                _motion().applied()
                results[name] = len(_execution(context).effects)
            except AuthorityRefusedError as exc:
                results[name] = exc.code

    threads = [threading.Thread(target=operation, args=(name,)) for name in revocations]
    for thread in threads:
        thread.start()
    for event in admitted_once.values():
        assert event.wait(10)
    revocations["cancelled"].revoke("operator")
    proceed.set()
    for thread in threads:
        thread.join(10)
    assert results == {"cancelled": authority.AUTHORITY_REVOKED, "kept": 2}


# -- daemon transport, issuer sinks --------------------------------------------


def test_a_cancellation_accepted_before_admission_issues_no_grant(tmp_path: Path, primitives: _Primitives) -> None:
    backend = _ScriptedBackend(lambda: pytest.fail("a cancelled request's operation ran"))
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    journaled, resume = threading.Event(), threading.Event()
    record_request = session._runjournal.record_request

    def held(command: str, request: Dict[str, Any]) -> Any:
        if command == "act":  # dispatching, before admission
            journaled.set()
            assert resume.wait(20)
        return record_request(command, request)

    session._runjournal.record_request = held  # type: ignore[method-assign]
    with _daemon(session, tmp_path) as (_server, connect):
        client = connect()
        thread, box = _send(client, "before-admission")
        assert journaled.wait(20)
        reply = client.cancel("before-admission", reason="operator")
        resume.set()
        thread.join(30)
    assert primitives.calls == [] and backend.entered == []
    assert reply["accepted"] is True and reply["phase"] == "dispatching"
    assert reply["revocation"]["grants"] == []
    details = _cancelled(box["response"])
    receipt = details["authorization"]
    assert receipt["decision"] == "denied" and receipt["grant_id"] is None
    assert receipt["denial"]["code"] == authority.AUTHORITY_REVOKED
    assert details.get("dispatched", False) is False


def test_a_cancellation_before_the_first_effect_lets_no_effect_enter(tmp_path: Path, primitives: _Primitives) -> None:
    entered, resume = threading.Event(), threading.Event()

    def script() -> None:
        entered.set()
        assert resume.wait(20)
        _helpers._xdotool("mousemove", "30", "30")

    session = DesktopSession(_ScriptedBackend(script), tmp_path / "session", settle=0, annotate=False)
    with _daemon(session, tmp_path) as (_server, connect):
        client = connect()
        thread, box = _send(client, "first")
        assert entered.wait(20)
        reply = client.cancel("first", reason="operator")
        resume.set()
        thread.join(30)
    assert primitives.calls == [], "an effect ran after the cancellation was accepted"
    assert reply["revocation"]["grants"][0]["effects_admitted"] == 0
    details = _cancelled(box["response"])
    assert details.get("dispatched", False) is False
    receipt = details["authorization"]
    assert receipt["effects"] == [] and receipt["applied_prefix"] == []
    assert receipt["revoked"]["cause"] == "cancelled"
    assert details["revocation"] == reply["revocation"]


def test_a_cancellation_between_effects_refuses_the_remainder_and_keeps_the_prefix(
        tmp_path: Path, primitives: _Primitives) -> None:
    between, resume = threading.Event(), threading.Event()

    def script() -> None:
        _helpers._xdotool("mousemove", "30", "30")
        between.set()
        assert resume.wait(20)
        _helpers._xdotool("click", "1")

    session = DesktopSession(_ScriptedBackend(script), tmp_path / "session", settle=0, annotate=False)
    with _daemon(session, tmp_path) as (_server, connect):
        client = connect()
        thread, box = _send(client, "between")
        assert between.wait(20)
        reply = client.cancel("between", reason="operator")
        resume.set()
        thread.join(30)
    assert reply["accepted"] is True
    assert primitives.calls == ["mousemove"], "an effect ran after the cancellation was accepted"
    details = _cancelled(box["response"])
    assert details["cancellation"]["outcome"] == "indeterminate"
    assert details["dispatched"] is True
    receipt = details["authorization"]
    assert _effect_rows(receipt) == [("pointer.motion", "applied")]
    assert receipt["retry_safe"] is False
    assert receipt["revoked"]["effects_at_revocation"] == 1
    assert reply["revocation"]["grants"][0]["effects_admitted"] == 1
    assert reply["revocation"]["grants"][0]["worker"] == {"outcome": "not_bound"}


@pytest.mark.parametrize("settles, outcome", [("returned", "applied"), ("timed_out", "may_have_applied")])
def test_an_effect_in_flight_at_the_cancellation_keeps_its_own_outcome(
        tmp_path: Path, primitives: _Primitives, settles: str, outcome: str) -> None:
    """The cancellation is accepted while the primitive is still executing:
    the control path is not blocked behind it, the entered effect settles
    exactly as it would have (applied, or may_have_applied when its result
    is lost), and only the remainder is refused."""
    invoked, release = threading.Event(), threading.Event()
    primitives.hold["mousemove"] = (invoked, release)
    if settles == "timed_out":
        primitives.timeout.add("mousemove")

    def script() -> None:
        try:
            _helpers._xdotool("mousemove", "30", "30")
        finally:
            _helpers._xdotool("click", "1")

    session = DesktopSession(_ScriptedBackend(script), tmp_path / "session", settle=0, annotate=False)
    with _daemon(session, tmp_path) as (_server, connect):
        client = connect()
        thread, box = _send(client, "in-flight")
        assert invoked.wait(20)
        reply = client.cancel("in-flight", reason="operator")
        assert not release.is_set() and thread.is_alive()  # answered while the primitive ran
        release.set()
        thread.join(30)
    assert primitives.calls == ["mousemove"]
    assert reply["revocation"]["grants"][0]["effects_admitted"] == 1
    details = _cancelled(box["response"])
    receipt = details["authorization"]
    assert _effect_rows(receipt) == [("pointer.motion", outcome)]
    assert receipt["retry_safe"] is False
    if settles == "timed_out":
        assert details["execution"]["unresolved_effects"] is True


def test_cancelling_a_queued_request_leaves_the_running_requests_authority_intact(
        tmp_path: Path, primitives: _Primitives) -> None:
    between, resume = threading.Event(), threading.Event()

    def running() -> None:
        _helpers._xdotool("mousemove", "30", "30")
        between.set()
        assert resume.wait(20)
        _helpers._xdotool("click", "1")

    backend = _ScriptedBackend(running, lambda: pytest.fail("the cancelled request ran"))
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    with _daemon(session, tmp_path) as (server, connect):
        first, second = connect(), connect()
        running_thread, running_box = _send(first, "running")
        assert between.wait(20)
        queued_thread, queued_box = _send(second, "queued")
        _wait(lambda: server._request_phases.get("queued") == "queued", "the second request to queue")
        reply = first.cancel("queued", reason="operator")
        resume.set()
        running_thread.join(30)
        queued_thread.join(30)
    assert primitives.calls == ["mousemove", "click"]
    assert reply["phase"] == "queued" and reply["revocation"]["grants"] == []
    assert running_box["response"].ok is True
    assert _effect_rows(_result(running_box["response"])["authorization"]) == [
        ("pointer.motion", "applied"), ("pointer.button", "applied")]
    assert _cancelled(queued_box["response"])["cancellation"]["outcome"] == "cancelled"
    assert backend.entered == [0]


def test_a_cancelled_operation_leaves_the_request_queued_behind_it_its_own_authority(
        tmp_path: Path, primitives: _Primitives) -> None:
    between, resume = threading.Event(), threading.Event()

    def cancelled() -> None:
        _helpers._xdotool("mousemove", "30", "30")
        between.set()
        assert resume.wait(20)
        _helpers._xdotool("click", "1")

    def queued() -> None:
        _helpers._xdotool("click", "1")

    session = DesktopSession(_ScriptedBackend(cancelled, queued), tmp_path / "session", settle=0, annotate=False)
    with _daemon(session, tmp_path) as (server, connect):
        first, second = connect(), connect()
        cancelled_thread, cancelled_box = _send(first, "cancelled")
        assert between.wait(20)
        queued_thread, queued_box = _send(second, "next")
        _wait(lambda: server._request_phases.get("next") == "queued", "the second request to queue")
        reply = second.cancel("cancelled", reason="operator")
        resume.set()
        cancelled_thread.join(30)
        queued_thread.join(30)
    # The cancelled operation's click was refused; the queued request's own
    # click, under its own grant, was admitted and ran.
    assert primitives.calls == ["mousemove", "click"]
    cancelled_receipt = _cancelled(cancelled_box["response"])["authorization"]
    assert _effect_rows(cancelled_receipt) == [("pointer.motion", "applied")]
    next_response = queued_box["response"]
    assert next_response.ok is True
    next_receipt = _result(next_response)["authorization"]
    assert _effect_rows(next_receipt) == [("pointer.button", "applied")]
    assert "revoked" not in next_receipt
    assert next_receipt["grant_id"] != cancelled_receipt["grant_id"] == reply["revocation"]["grants"][0]["grant_id"]


# -- a real worker subprocess --------------------------------------------------


_WORKER_LAUNCHER = r'''
import json, os, sys, time
from types import SimpleNamespace
sys.path.insert(0, {root!r})
from src.platform import a11y_worker as worker
from src.backends.linux import _helpers, LinuxBackend

LOG, MARK, GO, SCENARIO = {log!r}, {mark!r}, {go!r}, {scenario!r}


def _log(primitive):
    with open(LOG, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(primitive) + "\n")


def _wait_for_go():
    deadline = time.monotonic() + 20
    while not os.path.exists(GO) and time.monotonic() < deadline:
        time.sleep(0.005)


class _Completed:
    returncode = 0
    stdout = ""
    stderr = ""


def _run(binary, cmd, **kwargs):
    _log(cmd[1])  # recorded at invocation
    if SCENARIO == "inflight" and cmd[1] == "mousemove":
        open(MARK, "w").close()
        _wait_for_go()
    return _Completed()


_helpers._run_timed_subprocess = _run
_helpers._run_contained_helper = _run
# The AT-SPI focus provider, faked at its own calls; the production GIR ->
# legacy fallback runs unchanged around it. Observation-only journal reads
# are silenced so nothing touches a display.
_helpers.Atspi = SimpleNamespace(Component=SimpleNamespace(grab_focus=lambda acc: _log("gir_grab_focus") or True))
_helpers._HAS_ATSPI = True
_helpers._component_is_focused = lambda acc: False
_helpers._focus_journal_poll = lambda *a, **k: ([], None)
_helpers._focus_journal_wm_active = lambda: None


class _Component:
    def grab_focus(self):
        _log("legacy_grab_focus")
        return True


class _Accessible:
    def get_component(self):
        return _Component()


def click(self, *args, coords=None, **kwargs):
    x, y = (str(value) for value in (coords or [30, 30]))
    if SCENARIO == "loop":
        for count in range(1, 401):
            _helpers._xdotool("mousemove", x, y)
            if count == 3:
                open(MARK, "w").close()
            time.sleep(0.002)
        return "loop_exhausted"
    _helpers._xdotool("mousemove", x, y)
    if SCENARIO in ("between", "no_ack"):
        open(MARK, "w").close()
        _wait_for_go()
    if SCENARIO == "fallback":
        watermark = _helpers._authority.effect_watermark

        def after_preflight():
            open(MARK, "w").close()
            _wait_for_go()
            return watermark()

        _helpers._authority.effect_watermark = after_preflight
        _helpers._component_grab_focus(_Accessible())
    if SCENARIO != "plain":
        _helpers._xdotool("click", "1")
    return "xdotool"


LinuxBackend.click = click
# Post-dispatch observation asks the worker for the desktop's accessible
# applications: a read, answered here so no test enumerates the host bus.
worker._OPS["list_apps"] = lambda params: {{"apps": []}}

if SCENARIO == "no_ack":
    def _silent(read_fd, write_fd):
        with os.fdopen(read_fd, "r") as reader:
            for _line in reader:
                pass  # reads every revocation, acknowledges none

    worker._serve_revocations = _silent

worker.main()
'''


@dataclass
class _Worker:
    client: A11yClient
    log: Path
    mark: Path
    go: Path

    def primitives(self) -> List[str]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]


@pytest.fixture
def real_worker(tmp_path: Path) -> Iterator[Callable[[str], _Worker]]:
    try:
        import gi

        gi.require_version("Atspi", "2.0")
        importlib.import_module("gi.repository.Atspi")
    except Exception as exc:
        pytest.skip(f"GI/Atspi unavailable: {exc}")
    started: List[A11yClient] = []

    def start(scenario: str) -> _Worker:
        home = tmp_path / f"worker-{scenario}-{len(started)}"
        home.mkdir()
        log, mark_file, go = home / "primitives.jsonl", home / "entered", home / "go"
        script = home / "worker.py"
        script.write_text(_WORKER_LAUNCHER.format(
            root=str(_ROOT), log=str(log), mark=str(mark_file), go=str(go), scenario=scenario))
        launcher = home / "python"
        launcher.write_text(f"#!/bin/sh\nexec {sys.executable} {script}\n")
        launcher.chmod(0o755)
        client = A11yClient(str(launcher))
        try:
            client.start()
        except WorkerError as exc:
            pytest.skip(f"real AT-SPI worker unavailable: {exc}")
        started.append(client)
        return _Worker(client=client, log=log, mark=mark_file, go=go)

    yield start
    for client in started:
        client.stop()


class _WorkerRoutedBackend(test_session.FakeBackend):
    """The issuer side of a worker-executed click, routed as the production
    ``_worker_dispatch`` wrapper routes it: through ``backend_call``."""

    def __init__(self, client: A11yClient) -> None:
        super().__init__()
        self._a11y_client = client
        self._window_id = self.window_id = "0x400001"
        self._pid = 4242

    def click_at(self, x: int, y: int, **_kwargs: Any) -> Any:
        return self.click(coords=[x, y])

    def click(self, *_args: Any, coords: Optional[List[int]] = None, **_kwargs: Any) -> Any:
        return self._a11y_client.backend_call(
            "click", pid=4242, window_id="0x400001", kwargs={"coords": list(coords or [30, 30])}, mutating=True)


def _worker_rows(receipt: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [(row["kind"], row["outcome"]) for row in receipt["effects"] if row.get("origin") == "worker"]


def _run_worker_cancellation(tmp_path: Path, worker: _Worker, request_id: str,
                             *, delay: float = 0.0) -> Tuple[Dict[str, Any], Response, bool]:
    session = DesktopSession(_WorkerRoutedBackend(worker.client), tmp_path / f"session-{request_id}",
                             settle=0, annotate=False)
    with _daemon(session, tmp_path / f"daemon-{request_id}") as (_server, connect):
        client = connect()
        thread, box = _send(client, request_id)
        _wait(worker.mark.exists, "the worker to reach its barrier")
        time.sleep(delay)
        reply = client.cancel(request_id, reason="operator")
        still_held = not worker.go.exists() and thread.is_alive()
        worker.go.write_text("go")
        thread.join(30)
    return reply, box["response"], still_held


def test_worker_cancellation_between_effects_is_revoked_inside_the_worker(
        tmp_path: Path, real_worker: Callable[[str], _Worker]) -> None:
    worker = real_worker("between")
    reply, response, held = _run_worker_cancellation(tmp_path, worker, "w-between")
    assert held  # accepted while the worker's dispatch was still in progress
    assert worker.primitives() == ["mousemove"], "the worker ran an effect after the cancellation was accepted"
    grant_row = reply["revocation"]["grants"][0]
    assert grant_row["worker"] == {"outcome": "confirmed", "effects_admitted": 1}
    receipt = _cancelled(response)["authorization"]
    assert _worker_rows(receipt) == [("pointer.motion", "applied")]
    assert receipt["retry_safe"] is False


def test_worker_fallback_after_revocation_is_refused_at_every_leg(
        tmp_path: Path, real_worker: Callable[[str], _Worker]) -> None:
    """In the worker, after the cancellation: the GrabFocus GIR leg, its
    legacy fallback and the coordinate click after them are each refused at
    their own sink; none is invoked."""
    worker = real_worker("fallback")
    reply, response, _held = _run_worker_cancellation(tmp_path, worker, "w-fallback")
    assert worker.primitives() == ["mousemove"]
    assert reply["revocation"]["grants"][0]["worker"] == {"outcome": "confirmed", "effects_admitted": 1}
    assert _worker_rows(_cancelled(response)["authorization"]) == [("pointer.motion", "applied")]


def test_worker_admission_racing_the_revocation_never_admits_past_the_acknowledgement(
        tmp_path: Path, real_worker: Callable[[str], _Worker]) -> None:
    """The worker admits effects in a loop while the cancellation races it:
    exactly the effects its revocation counted ran, all applied and all
    reported; the loop's next admission was refused."""
    rng = random.Random(1012)
    for trial in range(3):
        worker = real_worker("loop")
        reply, response, _held = _run_worker_cancellation(
            tmp_path, worker, f"w-loop-{trial}", delay=rng.uniform(0.0, 0.05))
        ran = worker.primitives()
        assert 3 <= len(ran) < 400, "the cancellation did not stop the worker's loop"
        assert set(ran) == {"mousemove"}
        admitted = reply["revocation"]["grants"][0]["worker"]
        assert admitted == {"outcome": "confirmed", "effects_admitted": len(ran)}
        rows = _worker_rows(_cancelled(response)["authorization"])
        assert rows == [("pointer.motion", "applied")] * len(ran)


def test_worker_effect_in_flight_at_the_revocation_settles_truthfully(
        tmp_path: Path, real_worker: Callable[[str], _Worker]) -> None:
    """The worker's primitive is executing when the cancellation arrives: the
    worker's revocation thread acknowledges without waiting for it, the
    primitive's own outcome stands, and the next sink refuses."""
    worker = real_worker("inflight")
    reply, response, held = _run_worker_cancellation(tmp_path, worker, "w-inflight")
    assert held
    assert worker.primitives() == ["mousemove"]
    assert reply["revocation"]["grants"][0]["worker"] == {"outcome": "confirmed", "effects_admitted": 1}
    assert _worker_rows(_cancelled(response)["authorization"]) == [("pointer.motion", "applied")]


def test_a_worker_that_cannot_acknowledge_is_contained_and_its_dispatch_reported_unknown(
        tmp_path: Path, real_worker: Callable[[str], _Worker], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(a11y_client_module, "_REVOCATION_TIMEOUT_S", 0.3)
    worker = real_worker("no_ack")
    process = worker.client._proc
    assert process is not None
    reply, response, _held = _run_worker_cancellation(tmp_path, worker, "w-no-ack")
    assert reply["revocation"]["grants"][0]["worker"] == {"outcome": "worker_terminated"}
    assert process.poll() is not None
    assert worker.primitives() == ["mousemove"]
    receipt = _cancelled(response)["authorization"]
    # The dispatch in flight was cut short: never clean, never retryable.
    assert ("worker.dispatch", "may_have_applied") in _effect_rows(receipt)
    assert receipt["retry_safe"] is False
    assert receipt["requested_mutation_applied"] is None


def _admitted_grant(client: A11yClient) -> authority.OperationGrant:
    decision = authority.admit("act", {"mode": "best_effort", **_CLICK_REQUEST}, admission_context(
        worker_instance_id=client.worker_instance_id, provider_instance_generation=client.generation,
        target_identity={"window_id": "0x400001", "pid": 4242}))
    assert decision.grant is not None
    return decision.grant


def _dispatch(client: A11yClient, grant: authority.OperationGrant, label: str) -> Any:
    """A request presenting ``grant`` with a fresh dispatch id, straight to the
    worker - past every issuer-side check."""
    return client._call("backend_call", {
        "method": "click", "pid": 4242, "window_id": "0x400001", "args": [],
        "kwargs": {"coords": [30, 30]}, "operation_grant": grant.to_wire(),
        "dispatch_id": f"{grant.grant_id}:{label}",
    }, 10_000, read_only=False)


def test_a_revoked_grant_never_crosses_again_and_is_refused_at_worker_ingress(
        real_worker: Callable[[str], _Worker]) -> None:
    worker = real_worker("plain")
    client = worker.client
    grant = _admitted_grant(client)
    revocation = authority.Revocation()
    context = authority.ExecutionContext(
        grant=grant, ledger=authority.GrantLedger(grant.issuer_instance_id), origin="session",
        provider_generation=lambda: client.generation, binding_generation=lambda: None,
        environment=authority.environment_identity, provider_instance=lambda: client.worker_instance_id,
        remote_revoker=lambda facts: client.revoke_grant(grant.grant_id, dict(facts),
                                                         worker_instance_id=grant.worker_instance_id),
    )
    with authority.revocation_scope(revocation), authority.executing(context):
        outcome = revocation.revoke("operator")
        sent = client._request_counter
        with pytest.raises(AuthorityRefusedError) as presend:
            client.backend_call("click", pid=4242, window_id="0x400001",
                                kwargs={"coords": [30, 30]}, mutating=True)
        assert client._request_counter == sent  # nothing was written to the worker
    assert outcome["grants"][0]["worker"] == {"outcome": "confirmed", "effects_admitted": None}
    assert presend.value.code == authority.AUTHORITY_REVOKED
    with pytest.raises(AuthorityRefusedError) as ingress:
        _dispatch(client, grant, "after-revocation")
    assert ingress.value.code == authority.AUTHORITY_REVOKED
    assert worker.primitives() == []
    assert client.alive


def test_revoking_one_grant_in_a_shared_worker_leaves_another_grant_executing(
        real_worker: Callable[[str], _Worker]) -> None:
    worker = real_worker("plain")
    client = worker.client
    cancelled, kept = _admitted_grant(client), _admitted_grant(client)
    assert client.revoke_grant(cancelled.grant_id, {"cause": "cancelled", "reason": "operator"},
                               worker_instance_id=client.worker_instance_id)["outcome"] == "confirmed"
    assert _dispatch(client, kept, "kept") == {"value": "xdotool", "worker_generation": client.generation}
    with pytest.raises(AuthorityRefusedError) as refused:
        _dispatch(client, cancelled, "cancelled")
    assert refused.value.code == authority.AUTHORITY_REVOKED
    assert worker.primitives() == ["mousemove"]
