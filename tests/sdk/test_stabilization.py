"""Daemon stabilization suite (adversarial hard gates).

Sibling of ``test_daemon.py`` (transport) and ``test_daemon_l8.py``
(admission control).  This file covers the **adversarial** cases:
protocol fuzzing (non-UTF8, truncated,
semantically-wrong frames), slow clients (dripping bytes), version mismatch
through the live handshake, permission drift detection, duplicate request
ids, and connection-violence teardown.

Every adversarial case must yield a typed refusal or a clean reconciliation —
**never** a crash, a guessed dispatch, or an undefined state.  These are the
hard gates (the L6 zero-leakage discipline applied to the service
boundary).
"""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

from src.session import DesktopSession
from src.sdk.contracts import Request, SdkRefusalReason
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer


class _NullBackend:
    pass


@pytest.fixture
def daemon(tmp_path):
    sess = DesktopSession(
        _NullBackend(), tmp_path / "session", settle=0, annotate=False
    )
    d = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
    d.start()
    yield d
    d.stop()
    sess.close()


def _raw_connect(daemon) -> socket.socket:
    """Open a raw AF_UNIX socket to the daemon."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    sock.connect(str(daemon.socket_path))
    return sock


def _send_recv_raw(sock: socket.socket, data: bytes) -> str:
    """Send raw bytes and read one newline-terminated response line."""
    sock.sendall(data)
    buf = bytearray()
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed")
        buf.extend(chunk)
        if b"\n" in chunk:
            break
    return buf.split(b"\n", 1)[0].decode("utf-8", "replace")


# ── Protocol fuzzing: malformed frames ────────────────────────────────────


class TestProtocolFuzzing:
    def test_non_utf8_frame_refused(self, daemon):
        """Invalid UTF-8 bytes decode to garbled text → JSONDecodeError → refusal."""
        sock = _raw_connect(daemon)
        try:
            # First handshake so the connection is negotiated.
            resp = json.loads(_send_recv_raw(sock, b'{"command":"hello","client_protocol":10}\n'))
            assert resp["ok"]
            # Send invalid UTF-8.
            resp = json.loads(_send_recv_raw(sock, b'\xff\xfe\xfd\n'))
            assert resp["ok"] is False
            assert resp["error"]["type"] == SdkRefusalReason.TRANSPORT_CLOSED.value
        finally:
            sock.close()

    def test_truncated_frame_then_eof_clean(self, daemon):
        """A partial frame followed by EOF ends the connection cleanly (no crash)."""
        sock = _raw_connect(daemon)
        try:
            sock.sendall(b'{"command":"status"')  # no newline, no closing brace
            time.sleep(0.1)
            sock.close()  # abrupt EOF
        except OSError:
            pass
        # Daemon must still serve a new client.
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        assert c.request(Request(command="status")).ok
        c.close()

    def test_command_not_a_string_refused(self, daemon):
        """Valid JSON but command is a number → typed refusal."""
        sock = _raw_connect(daemon)
        try:
            resp = json.loads(_send_recv_raw(sock, b'{"command": 123}\n'))
            assert resp["ok"] is False
            assert resp["error"]["type"] == SdkRefusalReason.UNKNOWN_COMMAND.value
        finally:
            sock.close()

    def test_empty_frames_ignored(self, daemon):
        """Blank lines are skipped, not crashed on."""
        sock = _raw_connect(daemon)
        try:
            sock.sendall(b"\n\n\n")
            resp = json.loads(_send_recv_raw(sock, b'{"command":"__health"}\n'))
            assert resp["ok"]
            assert resp["result"]["status"] == "alive"
        finally:
            sock.close()

    def test_huge_string_command_refused(self, daemon):
        """A command name that is enormous but under the frame cap → unknown_command."""
        sock = _raw_connect(daemon)
        try:
            huge_cmd = "x" * 1000
            frame = json.dumps({"command": huge_cmd}).encode() + b"\n"
            resp = json.loads(_send_recv_raw(sock, frame))
            assert resp["ok"] is False
        finally:
            sock.close()


# ── Slow clients ──────────────────────────────────────────────────────────


class TestSlowClients:
    def test_dripping_bytes_assembled_correctly(self, daemon):
        """A frame sent byte-by-byte is reassembled and served correctly."""
        sock = _raw_connect(daemon)
        try:
            frame = b'{"command":"hello","client_protocol":10}\n'
            for byte in frame:
                sock.sendall(bytes([byte]))
                time.sleep(0.005)
            # Read the response.
            buf = bytearray()
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
            resp = json.loads(buf.split(b"\n", 1)[0].decode())
            assert resp["ok"] is True
            assert resp["result"]["protocol_version"] == DesktopSession.PROTOCOL_VERSION
        finally:
            sock.close()

    def test_slow_then_fast_sequence(self, daemon):
        """A slow handshake followed by a fast dispatch both succeed."""
        sock = _raw_connect(daemon)
        try:
            # Drip the handshake.
            frame = b'{"command":"hello","client_protocol":10}\n'
            for i in range(0, len(frame), 5):
                sock.sendall(frame[i : i + 5])
                time.sleep(0.01)
            buf = bytearray()
            while True:
                chunk = sock.recv(65536)
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
            assert json.loads(buf.split(b"\n", 1)[0].decode())["ok"]
            # Fast dispatch.
            resp = json.loads(_send_recv_raw(sock, b'{"command":"__version"}\n'))
            assert resp["ok"]
        finally:
            sock.close()


# ── Version mismatch and partial upgrade ──────────────────────────────────


class TestVersionMismatch:
    def test_below_minimum_refused(self, daemon):
        """A client protocol below MIN_CLIENT_PROTOCOL is refused version_mismatch."""
        sock = _raw_connect(daemon)
        try:
            resp = json.loads(_send_recv_raw(sock, b'{"command":"hello","client_protocol":0}\n'))
            assert resp["ok"] is False
            assert resp["error"]["type"] == SdkRefusalReason.VERSION_MISMATCH.value
        finally:
            sock.close()

    def test_newer_than_server_served_with_warning(self, daemon):
        """A client protocol newer than the server is served (compat warning)."""
        sock = _raw_connect(daemon)
        try:
            resp = json.loads(_send_recv_raw(sock, b'{"command":"hello","client_protocol":99}\n'))
            assert resp["ok"] is True
            # The capabilities are returned; the client is newer-than-server.
            assert resp["result"]["protocol_version"] == DesktopSession.PROTOCOL_VERSION
        finally:
            sock.close()

    def test_undeclared_client_served(self, daemon):
        """A client that declares no protocol is served (undeclared)."""
        sock = _raw_connect(daemon)
        try:
            resp = json.loads(_send_recv_raw(sock, b'{"command":"hello"}\n'))
            assert resp["ok"] is True
            assert resp["result"]["protocol_version"] == DesktopSession.PROTOCOL_VERSION
        finally:
            sock.close()


# ── Permission drift ──────────────────────────────────────────────────────


class TestPermissionDrift:
    def test_mode_drift_detected_by_health(self, daemon, tmp_path):
        """Tampering with the socket mode is detected: health reports mode_ok=False."""
        # Tamper: widen the socket mode.
        os.chmod(daemon.socket_path, 0o666)
        sock = _raw_connect(daemon)
        try:
            resp = json.loads(_send_recv_raw(sock, b'{"command":"__health"}\n'))
            assert resp["ok"] is True
            assert resp["result"]["socket_mode_ok"] is False
        finally:
            sock.close()
            # Restore for teardown.
            os.chmod(daemon.socket_path, 0o600)

    def test_mode_drift_refuses_existing_negotiated_client(self, daemon):
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        os.chmod(daemon.socket_path, 0o666)
        try:
            response = c.request(Request(command="status"))
            assert response.ok is False
            assert response.error.type == SdkRefusalReason.PERMISSION_DRIFT.value
        finally:
            os.chmod(daemon.socket_path, 0o600)
            c.close()

    def test_namespace_mode_drift_refuses_handshake(self, daemon):
        os.chmod(daemon.socket_path.parent, 0o755)
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        try:
            with pytest.raises(ConnectionError, match="permission_drift"):
                c.handshake(10)
        finally:
            c.close()
            os.chmod(daemon.socket_path.parent, 0o700)


# ── Duplicate request ids ─────────────────────────────────────────────────


class TestDuplicateRequestIds:
    def test_duplicate_ids_no_crosstalk(self, daemon):
        """Two requests with the same id are both served; responses carry the right result."""
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        try:
            r1 = c.request(Request(command="__version", id="dup"))
            r2 = c.request(Request(command="__health", id="dup"))
            assert r1.ok and r2.ok
            assert r1.request_id == r2.request_id == "dup"
            # The results are distinct (version vs health), proving no cross-talk.
            assert "protocol" in r1.result
            assert "status" in r2.result
        finally:
            c.close()


# ── Connection violence ───────────────────────────────────────────────────


class TestConnectionViolence:
    def test_many_rapid_connections(self, daemon):
        """20 rapid connect/handshake/disconnect cycles do not exhaust or crash."""
        for _ in range(20):
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            c.close()
        # Still alive.
        assert daemon.is_serving
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        assert c.request(Request(command="status")).ok
        c.close()

    def test_connect_no_frames_then_close(self, daemon):
        """A connection that sends nothing and closes does not crash the daemon."""
        sock = _raw_connect(daemon)
        time.sleep(0.1)
        sock.close()
        # Daemon survives.
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        assert c.request(Request(command="status")).ok
        c.close()

    def test_concurrent_malformed_and_valid(self, daemon):
        """Malformed frames on one connection do not affect a concurrent valid one."""
        results = {}

        def valid_worker():
            try:
                c = DaemonClient(daemon.socket_path, timeout=5.0)
                c.handshake(10)
                resp = c.request(Request(command="status"))
                results["valid"] = resp.ok
                c.close()
            except Exception as exc:
                results["valid"] = str(exc)

        def malformed_worker():
            try:
                sock = _raw_connect(daemon)
                sock.sendall(b"garbage\n")
                sock.recv(65536)
                sock.close()
                results["malformed"] = "handled"
            except Exception as exc:
                results["malformed"] = str(exc)

        t1 = threading.Thread(target=valid_worker)
        t2 = threading.Thread(target=malformed_worker)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert results.get("valid") is True, f"valid client failed: {results}"
        assert results.get("malformed") == "handled", f"malformed not handled: {results}"
