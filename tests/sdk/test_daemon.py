"""Local daemon transport tests.

Hermetic: uses a real ``AF_UNIX`` socket in a temp runtime dir over a null-
backend session (no display, no app).  Proves the transport contract: socket
mode 0600, version-negotiation-before-dispatch, health≠readiness, dispatch
serialization, meta-commands, malformed-frame handling, concurrent
connections, stale-file cleanup, and clean teardown.  This is the E0/E1
acceptance; the live Xvfb proof is ``ops/l8_task3_live_proof.py``.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import stat
import tempfile
import threading
import time
from pathlib import Path

import pytest

from src.session import DesktopSession
from src.sdk.contracts import Request, SdkRefusalReason, Transport
from src.sdk.client import InProcessClient
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer, MAX_FRAME_BYTES, _ThreadingUnixServer


class _NullBackend:
    """Backend stub that satisfies DesktopSession without I/O."""


@pytest.fixture
def runtime_dir(tmp_path):
    return tmp_path / "runtime"


@pytest.fixture
def daemon(runtime_dir):
    """A started daemon over a null-backend session."""
    sess = DesktopSession(
        _NullBackend(), runtime_dir / "session", settle=0, annotate=False
    )
    d = DaemonServer(sess, runtime_dir=runtime_dir, generation=1)
    d.start()
    yield d
    d.stop()
    sess.close()


@pytest.fixture
def client(daemon):
    c = DaemonClient(daemon.socket_path, timeout=5.0)
    c.handshake(10)
    yield c
    c.close()


# ── Socket and runtime files ──────────────────────────────────────────────


class TestSocketSecurity:
    def test_socket_is_mode_0600(self, daemon):
        st = os.stat(daemon.socket_path)
        assert stat.S_ISSOCK(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600

    def test_socket_same_user_owned(self, daemon):
        st = os.stat(daemon.socket_path)
        assert st.st_uid == os.getuid()

    def test_peer_credentials_are_same_user(self, daemon):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(daemon.socket_path))
            _pid, uid, _gid = daemon._peer_credentials(sock)
            assert uid == os.getuid()
        finally:
            sock.close()

    def test_peer_uid_mismatch_refused_before_handshake(self, daemon, monkeypatch):
        monkeypatch.setattr(
            daemon,
            "_peer_credentials",
            lambda _connection: (os.getpid(), os.getuid() + 1, os.getgid()),
        )
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        try:
            sock.connect(str(daemon.socket_path))
            response = json.loads(sock.recv(65536).decode("utf-8"))
            assert response["ok"] is False
            assert response["error"]["type"] == SdkRefusalReason.UNAUTHORIZED.value
        finally:
            sock.close()

    def test_namespace_dir_is_0700(self, daemon, runtime_dir):
        st = os.stat(runtime_dir / "vtcu")
        assert stat.S_IMODE(st.st_mode) == 0o700

    def test_pidfile_written(self, daemon, runtime_dir):
        pid_data = json.loads((runtime_dir / "vtcu" / "daemon.pid").read_text())
        assert pid_data["pid"] == os.getpid()
        assert pid_data["generation"] == 1

    def test_version_file_written(self, daemon, runtime_dir):
        vdata = json.loads((runtime_dir / "vtcu" / "daemon.version").read_text())
        assert vdata["protocol"] == DesktopSession.PROTOCOL_VERSION
        assert vdata["generation"] == 1
        assert len(vdata["commands"]) > 20
        assert stat.S_IMODE(os.stat(runtime_dir / "vtcu" / "daemon.pid").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(runtime_dir / "vtcu" / "daemon.version").st_mode) == 0o600

    def test_socket_cleaned_after_stop(self, runtime_dir):
        sess = DesktopSession(
            _NullBackend(), runtime_dir / "s2", settle=0, annotate=False
        )
        d = DaemonServer(sess, runtime_dir=runtime_dir, generation=1, socket_name="s2.sock")
        d.start()
        sock_path = Path(d.socket_path)
        assert sock_path.exists()
        d.stop()
        sess.close()
        assert not sock_path.exists()
        assert not (runtime_dir / "vtcu" / "s2.pid").exists()

    def test_stale_socket_replaced_on_start(self, runtime_dir):
        # Pre-create a stale socket file where the daemon will bind.
        namespace = runtime_dir / "vtcu"
        namespace.mkdir(parents=True)
        stale = namespace / "daemon.sock"
        stale.touch()
        sess = DesktopSession(
            _NullBackend(), runtime_dir / "s3", settle=0, annotate=False
        )
        d = DaemonServer(sess, runtime_dir=runtime_dir, generation=1)
        d.start()  # must not fail on the stale file
        assert d.is_serving
        d.stop()
        sess.close()

    def test_second_daemon_refuses_without_disrupting_first(self, daemon, runtime_dir):
        sess = DesktopSession(
            _NullBackend(), runtime_dir / "second-session", settle=0, annotate=False
        )
        second = DaemonServer(sess, runtime_dir=runtime_dir, generation=2)
        try:
            with pytest.raises(RuntimeError, match="another daemon owns"):
                second.start()
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            assert c.request(Request(command="status")).ok is True
            c.close()
        finally:
            second.stop()
            sess.close()


class TestCliSurface:
    def test_daemon_command_is_registered(self, tmp_path):
        from src.cli import build_parser, cmd_daemon

        args = build_parser().parse_args(
            [
                "daemon",
                "--mode",
                "best_effort",
                "--window-id",
                "42",
                "--runtime-dir",
                str(tmp_path),
                "--generation",
                "7",
            ]
        )
        assert args.func is cmd_daemon
        assert args.window_id == "42"
        assert args.generation == 7

    def test_session_command_accepts_daemon_sock(self, daemon, monkeypatch):
        import io
        from src.cli import build_parser, cmd_session

        args = build_parser().parse_args(
            [
                "session",
                "--mode",
                "best_effort",
                "--daemon-sock",
                str(daemon.socket_path),
            ]
        )
        assert args.daemon_sock == str(daemon.socket_path)

        # Feed close command over stdin
        in_stream = io.StringIO(json.dumps({"command": "close"}) + "\n")
        out_stream = io.StringIO()
        monkeypatch.setattr("sys.stdin", in_stream)
        monkeypatch.setattr("sys.stdout", out_stream)

        ret = cmd_session(args)
        assert ret == 0
        lines = [json.loads(line) for line in out_stream.getvalue().splitlines()]
        assert lines[0]["event"] == "ready"
        assert lines[1]["ok"] is True

    def test_mcp_command_accepts_daemon_sock(self, daemon, monkeypatch):
        import io
        from src.cli import build_parser, cmd_mcp

        args = build_parser().parse_args(
            [
                "mcp",
                "--mode",
                "best_effort",
                "--daemon-sock",
                str(daemon.socket_path),
            ]
        )
        assert args.daemon_sock == str(daemon.socket_path)

        in_stream = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "close", "arguments": {}}})
            + "\n"
        )
        out_stream = io.StringIO()
        monkeypatch.setattr("sys.stdin", in_stream)
        monkeypatch.setattr("sys.stdout", out_stream)

        ret = cmd_mcp(args)
        assert ret == 0
        lines = [json.loads(line) for line in out_stream.getvalue().splitlines()]
        assert lines[0]["result"]["serverInfo"]["name"] == "vulcanstrace-computer-use"
        assert lines[1]["result"]["content"][0]["type"] == "text"
# ── Handshake and version negotiation ─────────────────────────────────────


class TestHandshake:
    def test_handshake_returns_capabilities(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        caps = c.handshake(10)
        assert caps.protocol_version == DesktopSession.PROTOCOL_VERSION
        assert caps.generation == 1
        assert len(caps.commands) > 20
        c.close()

    def test_handshake_undeclared_client(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        caps = c.handshake(None)
        assert caps.protocol_version == DesktopSession.PROTOCOL_VERSION
        c.close()

    def test_dispatch_before_handshake_refused(self, daemon):
        # Connect without handshaking and try to dispatch.
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        resp = c.request(Request(command="status"))
        assert resp.ok is False
        assert resp.error.type == SdkRefusalReason.VERSION_MISMATCH.value
        c.close()


# ── Meta-commands (pre-handshake) ─────────────────────────────────────────


class TestMetaCommands:
    def test_health_without_handshake(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        h = c.meta("__health")
        assert h["status"] == "alive"
        assert h["pid"] == os.getpid()
        assert h["socket_mode_ok"] is True
        assert h["generation"] == 1
        c.close()

    def test_readiness_reports_not_attached(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        r = c.meta("__readiness")
        assert r["ready"] is False  # null backend → not attached
        c.close()

    def test_version_meta(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        v = c.meta("__version")
        assert v["protocol"] == DesktopSession.PROTOCOL_VERSION
        assert v["generation"] == 1
        c.close()

    def test_metrics_meta(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        c.request(Request(command="status"))
        m = c.meta("__metrics")
        assert m["served"] >= 1
        assert "uptime_s" in m
        c.close()

    def test_health_distinct_from_readiness(self, daemon):
        # Health (process alive) ≠ readiness (desktop ready).
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        h = c.meta("__health")
        r = c.meta("__readiness")
        assert h["status"] == "alive"
        assert r["ready"] is False  # null backend
        # Health keys ≠ readiness keys.
        assert "ready" not in h
        assert "status" not in r
        c.close()


# ── Dispatch through the socket ───────────────────────────────────────────


class TestDispatch:
    def test_status_through_socket(self, client):
        resp = client.request(Request(command="status"))
        assert resp.ok is True
        assert resp.protocol == DesktopSession.PROTOCOL_VERSION
        assert resp.transport == Transport.UNIX_SOCKET.value
        assert isinstance(resp.result, dict)
        assert "commands" in resp.result

    def test_unknown_command_is_error(self, client):
        resp = client.request(Request(command="not_a_real_command"))
        assert resp.ok is False
        assert resp.error.type in ("ScriptError", "ActionFailed")

    def test_request_id_correlated(self, client):
        resp = client.request(Request(command="status", id="corr-42"))
        assert resp.request_id == "corr-42"

    def test_numeric_request_id_correlated_without_coercion(self, client):
        resp = client.request(Request(command="status", id=42))
        assert resp.request_id == 42

    def test_a_refused_session_result_crosses_as_the_in_process_client_returns_it(self, daemon, client):
        """A refusal the session produced reaches a daemon peer as the
        in-process client hands it out: its result (refusal, ``next``) on
        both ``result`` and ``error.details``, and the error's ``code`` and
        retry statement - not a failure rebuilt from type and message."""
        request = Request(command="act", args={"action": {"type": "click", "coords": {"x": 1, "y": 1}}})
        local = InProcessClient(daemon._session).process(request)  # no mode: refused before anything runs
        remote = client.request(request)
        assert local.ok is False and remote.ok is False
        assert (remote.error.type, remote.error.code, remote.error.retryable) == (
            local.error.type, local.error.code, local.error.retryable) == ("Refused", "mode_required", False)
        for key in ("status", "outcome", "error", "refusal", "next"):
            assert remote.result[key] == local.result[key]
            assert remote.error.details[key] == local.error.details[key]

    def test_a_daemon_refusal_keeps_its_own_details_and_claims_no_session_result(self, daemon, client):
        resp = client.request(Request(command="act", args={}, deadline_mono=time.monotonic() - 1.0))
        assert resp.ok is False and resp.result is None
        assert resp.error.type == SdkRefusalReason.DEADLINE_EXCEEDED.value
        assert resp.error.details["cancellation"]["outcome"] == "cancelled"
        assert (resp.error.code, resp.error.retryable) == (None, None)


# ── Framing robustness ────────────────────────────────────────────────────


class TestFraming:
    def test_malformed_json_refused(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        # Send malformed JSON directly.
        sock = c._sock
        assert sock is not None
        sock.sendall(b"not valid json at all\n")
        line = sock.recv(65536).decode("utf-8")
        resp = json.loads(line)
        assert resp["ok"] is False
        assert resp["error"]["type"] == SdkRefusalReason.TRANSPORT_CLOSED.value
        c.close()

    def test_non_object_frame_refused(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        sock = c._sock
        assert sock is not None
        sock.sendall(b'[1, 2, 3]\n')
        line = sock.recv(65536).decode("utf-8")
        resp = json.loads(line)
        assert resp["ok"] is False
        assert resp["error"]["type"] == SdkRefusalReason.TRANSPORT_CLOSED.value
        c.close()

    def test_oversized_frame_refused(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.connect()
        sock = c._sock
        assert sock is not None
        # A frame larger than MAX_FRAME_BYTES.
        huge = b'{"command":"x","pad":"' + b"x" * (MAX_FRAME_BYTES + 10) + b'"}\n'
        sock.sendall(huge)
        # The daemon refuses with backpressure.
        line = sock.recv(65536).decode("utf-8")
        resp = json.loads(line)
        assert resp["ok"] is False
        assert resp["error"]["type"] == SdkRefusalReason.BACKPRESSURE.value
        c.close()


# ── Concurrency ───────────────────────────────────────────────────────────


class TestConcurrency:
    def test_two_concurrent_clients(self, daemon):
        # Two clients handshaking and dispatching concurrently.
        results = []

        def worker(idx):
            try:
                c = DaemonClient(daemon.socket_path, timeout=5.0)
                c.handshake(10)
                resp = c.request(Request(command="status", id=f"w{idx}"))
                results.append((idx, resp.ok))
                c.close()
            except Exception as exc:  # noqa: BLE001
                results.append((idx, False, str(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
        assert len(results) == 4
        for idx, ok in results:
            assert ok is True, f"worker {idx} failed: {results}"


# ── No remote networking ───────────────────────────────────────────────────


class TestNoRemoteNetworking:
    def test_daemon_binds_no_tcp_socket(self, daemon):
        # The daemon must not listen on any TCP port.
        import subprocess

        # List listening TCP sockets for this process.
        try:
            out = subprocess.check_output(
                ["ss", "-tlnp"], stderr=subprocess.DEVNULL, text=True
            )
        except (subprocess.CalledProcessError, FileNotFoundError):
            pytest.skip("ss not available")
        pid = os.getpid()
        # No line should name our pid as a TCP listener.
        tcp_lines_for_pid = [
            line for line in out.splitlines() if f"pid={pid}" in line and "tcp" in line.lower()
        ]
        assert not tcp_lines_for_pid, (
            f"daemon process {pid} appears to listen on TCP: {tcp_lines_for_pid}"
        )


# ── Shutdown wakeup ───────────────────────────────────────────────────────


class _CountingHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.server.handled.append(1)  # type: ignore[attr-defined]


def _counting_server(tmp_path):
    server = _ThreadingUnixServer(str(tmp_path / "w.sock"), _CountingHandler)
    server.handled = []  # type: ignore[attr-defined]
    return server


def _in_thread(target, **kwargs):
    """Run ``target`` on a daemon thread; exceptions land in the returned list."""
    errors = []

    def body():
        try:
            target(**kwargs)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    return thread, errors


def _wait_for(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.001)


def _connect_once(server):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(server.server_address)


class TestShutdownWakeup:
    """``shutdown()`` wakes the serving loop instead of waiting for its poll.

    ``poll_interval=None`` makes the loop wait forever unless woken, so these
    tests can only pass through the wakeup; their timeouts detect a hang and
    never decide a pass.
    """

    def test_shutdown_ends_a_wait_that_no_poll_would_end(self, tmp_path):
        server = _counting_server(tmp_path)
        loop, loop_errors = _in_thread(server.serve_forever, poll_interval=None)
        try:
            _connect_once(server)  # real traffic is still accepted and handled
            _wait_for(lambda: len(server.handled) == 1)
            stopper, stop_errors = _in_thread(server.shutdown)
            stopper.join(timeout=10.0)
            assert not stopper.is_alive(), "shutdown() waited for a poll that never comes"
            loop.join(timeout=10.0)
            assert not loop.is_alive()
            assert server.handled == [1], "the wakeup reached the request path"
            assert loop_errors == stop_errors == []
        finally:
            server.server_close()
        # A repeated shutdown after close returns at once and raises nothing.
        again, again_errors = _in_thread(server.shutdown)
        again.join(timeout=10.0)
        assert not again.is_alive() and again_errors == []

    def test_shutdown_returns_only_after_the_loop_has_exited(self, tmp_path):
        server = _counting_server(tmp_path)
        in_iteration = threading.Event()
        release = threading.Event()

        def busy_iteration():
            in_iteration.set()
            release.wait(10.0)

        server.service_actions = busy_iteration  # hold the loop mid-iteration
        loop, loop_errors = _in_thread(server.serve_forever, poll_interval=0.01)
        try:
            assert in_iteration.wait(10.0)
            stopper, stop_errors = _in_thread(server.shutdown)
            stopper.join(timeout=0.2)
            assert stopper.is_alive(), "shutdown() returned while the loop was still running"
            release.set()
            stopper.join(timeout=10.0)
            assert not stopper.is_alive()
            loop.join(timeout=10.0)
            assert not loop.is_alive()
            assert loop_errors == stop_errors == []
        finally:
            release.set()
            server.server_close()

    def test_early_wakeup_is_neither_lost_nor_replayed(self, tmp_path):
        server = _counting_server(tmp_path)
        iterations = []
        server.service_actions = lambda: iterations.append(1)
        try:
            # Requested before any loop runs: the next loop still honours it.
            stopper, stop_errors = _in_thread(server.shutdown)
            _wait_for(lambda: server._shutdown_requested)
            first, first_errors = _in_thread(server.serve_forever, poll_interval=None)
            first.join(timeout=10.0)
            stopper.join(timeout=10.0)
            assert not first.is_alive() and not stopper.is_alive()
            assert first_errors == stop_errors == []
            # Its wakeup is still queued; a later loop must neither stop on it
            # nor spin on it.
            second, second_errors = _in_thread(server.serve_forever, poll_interval=None)
            _connect_once(server)
            _wait_for(lambda: len(server.handled) == 1)
            assert second.is_alive(), "a stale wakeup ended a later loop"
            assert len(iterations) <= 2, f"loop spun {len(iterations)} times"
            stopper, stop_errors = _in_thread(server.shutdown)
            stopper.join(timeout=10.0)
            second.join(timeout=10.0)
            assert not second.is_alive() and second_errors == stop_errors == []
        finally:
            server.server_close()

    def test_stop_closes_the_wakeup_pair_with_the_listener(self, runtime_dir):
        sess = DesktopSession(
            _NullBackend(), runtime_dir / "s4", settle=0, annotate=False
        )
        d = DaemonServer(sess, runtime_dir=runtime_dir, generation=1)
        d.start()
        server = d._server
        owned = (server.socket, server._wakeup_reader, server._wakeup_writer)
        d.stop()
        d.stop()  # a repeated stop stays a no-op
        sess.close()
        assert [s.fileno() for s in owned] == [-1, -1, -1]

    def test_failed_bind_closes_the_wakeup_pair(self, tmp_path, monkeypatch):
        created = []
        real_socketpair = socket.socketpair

        def recording_socketpair(*args, **kwargs):
            pair = real_socketpair(*args, **kwargs)
            created.extend(pair)
            return pair

        monkeypatch.setattr(socket, "socketpair", recording_socketpair)
        with pytest.raises(OSError):
            _ThreadingUnixServer(str(tmp_path / "missing" / "w.sock"), _CountingHandler)
        assert len(created) == 2
        assert [s.fileno() for s in created] == [-1, -1]
