"""One thread at a time runs session code in the daemon.

Two paths ran it beside the dispatch lock. ``__readiness`` called
``session.status()`` - and with it the exact binding's X11 liveness read -
on its connection's own thread while another connection's request was being
dispatched. And teardown: handler threads are not joined, so after ``stop()``
the daemon's caller closed the session while a request could still be
running against it. On the real session both put two threads into the X11
libraries at once, which libXext does not survive.

Hermetic: a real ``AF_UNIX`` socket and the real ``DaemonServer`` over a
session stub that records which of its methods overlap.
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from src.sdk.contracts import Request, SdkRefusalReason
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer


class _Session:
    """Records every moment two of its methods were running at once."""

    PROTOCOL_VERSION = 10
    COMMANDS = ("status", "close")

    def __init__(self, status=None) -> None:
        self._status = {"window": {}} if status is None else status
        self._guard = threading.Lock()
        self._inside = 0
        self.overlaps: list = []
        self.calls: list = []
        self.started = threading.Event()
        self.release = threading.Event()
        self.release.set()
        self.closed = False

    def _enter(self, name: str) -> None:
        with self._guard:
            self._inside += 1
            self.calls.append(name)
            if self._inside > 1:
                self.overlaps.append(name)

    def _leave(self) -> None:
        with self._guard:
            self._inside -= 1

    def process(self, request):
        self._enter("process")
        try:
            self.started.set()
            assert self.release.wait(timeout=30.0)
            return {"status": "ok", "command": request.get("command")}
        finally:
            self._leave()

    def status(self):
        self._enter("status")
        try:
            time.sleep(0.05)
            return dict(self._status)
        finally:
            self._leave()

    def close(self) -> None:
        self._enter("close")
        try:
            time.sleep(0.05)
            self.closed = True
        finally:
            self._leave()

    def _hello(self, request):
        return {"status": "ok", "protocol": 10, "min_client_protocol": 1,
                "commands": ["status", "close"],
                "client_protocol": request.get("client_protocol"), "compat": "ok"}

    def _diagnose_silent_failure(self, _request, _result):
        return "unknown"

    def _write_response(self, stream, envelope):
        stream.write((json.dumps(envelope, default=str) + "\n").encode("utf-8"))
        stream.flush()


@pytest.fixture
def served(tmp_path):
    session = _Session()
    daemon = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
    daemon.start()
    yield daemon, session
    session.release.set()
    daemon.stop()


def _client(daemon: DaemonServer) -> DaemonClient:
    client = DaemonClient(daemon.socket_path, timeout=10.0)
    client.handshake(10)
    return client


def _in_flight(daemon: DaemonServer, session: _Session, replies: list) -> threading.Thread:
    """A request held inside ``session.process`` on its handler thread."""
    session.release.clear()
    session.started.clear()
    client = _client(daemon)

    def run() -> None:
        replies.append(client.request(Request(command="status", id="held")))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert session.started.wait(timeout=10.0)
    return thread


def test_readiness_never_reads_the_session_beside_a_request(served):
    daemon, session = served
    replies: list = []
    held = _in_flight(daemon, session, replies)

    other = DaemonClient(daemon.socket_path, timeout=10.0)
    other.connect()
    during = [other.meta("__readiness") for _ in range(3)]

    session.release.set()
    held.join(timeout=10.0)
    after = other.meta("__readiness")

    assert session.overlaps == []
    assert "status" not in session.calls[: session.calls.index("process") + 1]
    assert all(reply["busy"] is True and reply["ready"] is False for reply in during)
    assert "a request is being dispatched" in during[0]["detail"]
    assert replies[0].ok is True
    assert after["ready"] is False and "busy" not in after
    assert after["detail"] == "session not attached to a window"


def test_readiness_answered_during_a_request_is_the_last_one_read(tmp_path):
    session = _Session(status={"window": {"window_id": "0x200001"}})
    daemon = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
    daemon.start()
    try:
        probe = DaemonClient(daemon.socket_path, timeout=10.0)
        probe.connect()
        assert probe.meta("__readiness") == {"ready": True, "detail": "ready", "generation": 1}
        replies: list = []
        held = _in_flight(daemon, session, replies)
        during = probe.meta("__readiness")
        session.release.set()
        held.join(timeout=10.0)
        assert during["ready"] is True and during["busy"] is True
        assert during["detail"].endswith("last read: ready")
        assert session.overlaps == []
    finally:
        session.release.set()
        daemon.stop()


@pytest.mark.parametrize("status, ready", [
    ({"window": {"window_id": "0x200001"}}, True),   # what DesktopSession.status() reports
    ({"window": {"title": "Editor"}}, True),
    ({"window": {}}, False),
    ({"window": {"error": "no window"}}, False),
    ({"attached": True}, True),
    ({"attached": False, "window": {"window_id": "0x200001"}}, False),
])
def test_readiness_is_true_exactly_when_the_session_reports_an_attached_window(tmp_path, status, ready):
    """``DesktopSession.status()`` carries the attached ``window`` and no
    ``attached`` flag; read as a flag only, an attached session was never
    ready."""
    session = _Session(status=status)
    daemon = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
    daemon.start()
    try:
        probe = DaemonClient(daemon.socket_path, timeout=10.0)
        probe.connect()
        assert probe.meta("__readiness")["ready"] is ready
    finally:
        daemon.stop()


def test_readiness_of_a_closed_session_does_not_read_it(served):
    daemon, session = served
    session.closed = True
    probe = DaemonClient(daemon.socket_path, timeout=10.0)
    probe.connect()
    reply = probe.meta("__readiness")
    assert reply["ready"] is False and reply["detail"] == "session closed"
    assert session.calls == []


def test_stop_waits_for_the_request_in_flight_and_nothing_runs_after_it(served):
    """What the daemon's owner does next is close the session: by then no
    handler thread is inside it and none can enter."""
    daemon, session = served
    replies: list = []
    held = _in_flight(daemon, session, replies)
    late = _client(daemon)  # a connection that stays open across the stop

    threading.Timer(0.3, session.release.set).start()
    began = time.monotonic()
    drained = daemon.stop()
    waited = time.monotonic() - began

    assert drained is True and waited >= 0.25
    session.close()  # the owner's teardown, on this thread
    held.join(timeout=10.0)
    assert replies[0].ok is True  # the request in flight completed normally

    # A connection that outlived the stop is turned away before dispatch (the
    # socket is gone: the permission check refuses first).
    calls = list(session.calls)
    refused = late.request(Request(command="status", id="late"))
    assert refused.ok is False
    assert refused.error.type in (SdkRefusalReason.PERMISSION_DRIFT.value,
                                  SdkRefusalReason.TRANSPORT_CLOSED.value)
    with pytest.raises(RuntimeError):
        late.meta("__readiness")
    assert session.calls == calls  # neither reached the session
    assert session.overlaps == []


def test_a_request_that_was_waiting_when_the_daemon_stopped_is_refused_not_dispatched(served):
    """The hand-over itself, with the socket still in place: once dispatch
    has been handed to teardown, a frame that gets the dispatch lock is
    refused under it, and readiness answers without reading the session."""
    daemon, session = served
    client = _client(daemon)
    assert daemon._quiesce(5.0) is True

    refused = client.request(Request(command="status", id="after"))
    assert refused.ok is False
    assert refused.error.type == SdkRefusalReason.TRANSPORT_CLOSED.value
    assert "stopping" in refused.error.message
    readiness = client.meta("__readiness")
    assert readiness["ready"] is False and readiness["detail"] == "the daemon is stopping"
    assert session.calls == []


def test_stop_reports_a_request_that_outlives_the_drain(served):
    """The owner must be able to tell: closing the session now would run
    beside that request."""
    daemon, session = served
    replies: list = []
    held = _in_flight(daemon, session, replies)

    assert daemon.stop(drain_timeout=0.2) is False
    assert held.is_alive()

    session.release.set()
    held.join(timeout=10.0)
    assert daemon.stop(drain_timeout=5.0) is True  # asked again, it waits again
    assert session.overlaps == []


def test_an_idle_daemon_stops_drained(served):
    daemon, _session = served
    assert daemon.stop() is True
    assert daemon.stop() is True


# --- the ``daemon`` command's own teardown ---------------------------------


def _command(monkeypatch, tmp_path, drain: float):
    """The shipped ``cmd_daemon`` over the session stub, serving on a helper
    thread, with its drain bound set to ``drain`` seconds."""
    import argparse

    from src import cli
    from src.sdk import daemon_server

    session = _Session()
    daemons: list = []

    class _Daemon(DaemonServer):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            daemons.append(self)

        def stop(self, drain_timeout: float = drain) -> bool:
            return super().stop(drain_timeout)

    monkeypatch.setattr(daemon_server, "DaemonServer", _Daemon)
    monkeypatch.setattr(daemon_server, "_DRAIN_TIMEOUT_S", drain)
    monkeypatch.setattr(cli, "_build_session", lambda _args: session)
    monkeypatch.setattr(cli, "_attach_session", lambda _session, _args: {"attached": False})
    args = argparse.Namespace(no_initial_observe=True, runtime_dir=str(tmp_path / "rt"), generation=1,
                              socket_name="daemon.sock", max_in_flight=8)
    result: list = []
    command = threading.Thread(target=lambda: result.append(cli.cmd_daemon(args)), daemon=True)
    command.start()
    deadline = time.monotonic() + 10.0
    while not (daemons and daemons[0]._server is not None):
        assert time.monotonic() < deadline, "the daemon command did not start serving"
        time.sleep(0.01)
    return session, daemons[0], command, result


def test_the_daemon_command_leaves_the_session_to_a_request_that_outlives_the_drain(
        monkeypatch, tmp_path, capsys):
    """The command says what it did not do: the session is not closed under
    the request, and stderr names process exit as what releases it."""
    session, daemon, command, result = _command(monkeypatch, tmp_path, drain=0.2)
    replies: list = []
    held = _in_flight(daemon, session, replies)

    daemon._server.shutdown()  # the serving loop ends, as it does on SIGINT
    command.join(timeout=10.0)

    assert result == [0]
    assert held.is_alive() and "close" not in session.calls
    stderr = capsys.readouterr().err
    assert "a request was still being dispatched when the daemon stopped" in stderr
    assert "released by process exit" in stderr

    session.release.set()
    held.join(timeout=10.0)
    assert replies and replies[0].ok  # the request finished on the session it was given
    assert "close" not in session.calls and session.overlaps == []


def test_the_daemon_command_closes_the_session_once_dispatch_has_drained(monkeypatch, tmp_path, capsys):
    session, daemon, command, result = _command(monkeypatch, tmp_path, drain=5.0)

    daemon._server.shutdown()
    command.join(timeout=10.0)

    assert result == [0]
    assert session.calls == ["close"] and session.closed
    assert "still being dispatched" not in capsys.readouterr().err
