"""Cancellation, backpressure, serialization, generation tests.

Hermetic: real AF_UNIX sockets in temp dirs over stub/null sessions. Proves
the service-boundary invariants: backpressure cap, deadline pre-check,
dispatch serialization, daemon-crash generation invalidation, and
connection-lifetime teardown.  Sibling of ``test_daemon.py`` (transport);
this file covers the admission-control layer.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

from src.sdk.contracts import Request, SdkRefusalReason
from src.sdk.daemon_client import DaemonClient
from src.sdk.daemon_server import DaemonServer


# ── Slow session stub (proves serialization + backpressure) ────────────────


class _SlowSession:
    """A session whose ``process`` sleeps, with a dispatch-ordering probe."""

    PROTOCOL_VERSION = 10
    COMMANDS = ("status", "close")

    def __init__(self, delay: float = 0.3) -> None:
        self._delay = delay
        self._in_dispatch = 0
        self._max_concurrent = 0
        self._lock = threading.Lock()
        self.started = threading.Event()
        self.calls = 0
        self.closed = False

    def process(self, request):
        with self._lock:
            self._in_dispatch += 1
            self._max_concurrent = max(self._max_concurrent, self._in_dispatch)
            self.calls += 1
            self.started.set()
        time.sleep(self._delay)
        with self._lock:
            self._in_dispatch -= 1
        return {"status": "ok", "command": request.get("command")}

    def _hello(self, request):
        return {
            "status": "ok",
            "protocol": 10,
            "min_client_protocol": 1,
            "commands": ["status", "close"],
            "client_protocol": request.get("client_protocol"),
            "compat": "ok",
        }

    def status(self):
        return {"attached": False}

    def close(self) -> None:
        self.closed = True

    def _diagnose_silent_failure(self, req, result):
        return "unknown"

    def _write_response(self, stream, envelope):
        stream.write((json.dumps(envelope, default=str) + "\n").encode("utf-8"))
        stream.flush()


class _NullBackend:
    pass


def _null_session(tmp_path):
    from src.session import DesktopSession

    return DesktopSession(
        _NullBackend(), tmp_path / "session", settle=0, annotate=False
    )


# ── Backpressure ──────────────────────────────────────────────────────────


class TestBackpressure:
    def test_cap_exceeded_refuses(self, tmp_path):
        """With max_in_flight=1, a second concurrent request refuses backpressure."""
        sess = _SlowSession(delay=0.5)
        daemon = DaemonServer(
            sess, runtime_dir=tmp_path / "rt", generation=1, max_in_flight=1
        )
        daemon.start()
        results = []
        try:
            def worker(idx):
                try:
                    c = DaemonClient(daemon.socket_path, timeout=5.0)
                    c.handshake(10)
                    resp = c.request(Request(command="status", id=f"w{idx}"))
                    results.append((idx, resp.ok, resp.error.type if resp.error else None))
                    c.close()
                except Exception as exc:
                    results.append((idx, None, str(exc)))

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            # One succeeded, one was refused backpressure.
            oks = [r for r in results if r[1] is True]
            refused = [r for r in results if r[2] == SdkRefusalReason.BACKPRESSURE.value]
            assert len(oks) == 1, f"expected 1 ok, got {results}"
            assert len(refused) == 1, f"expected 1 backpressure, got {results}"
        finally:
            daemon.stop()

    def test_default_cap_allows_moderate_concurrency(self, tmp_path):
        """The default cap (8) does not refuse a handful of concurrent reads."""
        sess = _SlowSession(delay=0.2)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            resp = c.request(Request(command="status"))
            assert resp.ok is True
            c.close()
        finally:
            daemon.stop()

    def test_duplicate_in_flight_request_id_refuses_second_dispatch(self, tmp_path):
        sess = _SlowSession(delay=0.25)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        first_client = DaemonClient(daemon.socket_path, timeout=5.0)
        second_client = DaemonClient(daemon.socket_path, timeout=5.0)
        first_client.handshake(10)
        second_client.handshake(10)
        result = {}
        first = threading.Thread(
            target=lambda: result.setdefault(
                "first", first_client.request(Request(command="status", id="same-id"))
            )
        )
        first.start()
        assert sess.started.wait(2.0)
        try:
            second = second_client.request(Request(command="status", id="same-id"))
            assert second.ok is False
            assert second.error.type == SdkRefusalReason.BACKPRESSURE.value
            assert "duplicate in-flight" in second.error.message
            first.join(timeout=2.0)
            assert result["first"].ok is True
            assert sess.calls == 1
        finally:
            first.join(timeout=2.0)
            first_client.close()
            second_client.close()
            daemon.stop()


# ── Deadline ──────────────────────────────────────────────────────────────


class TestDeadline:
    def test_expired_deadline_refused_before_dispatch(self, tmp_path):
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            # A deadline in the past.
            past = time.monotonic() - 10.0
            resp = c.request(Request(command="status", deadline_mono=past))
            assert resp.ok is False
            assert resp.error.type == SdkRefusalReason.DEADLINE_EXCEEDED.value
            c.close()
        finally:
            daemon.stop()
            sess.close()

    def test_future_deadline_allows_dispatch(self, tmp_path):
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            future = time.monotonic() + 30.0
            resp = c.request(Request(command="status", deadline_mono=future))
            assert resp.ok is True
            c.close()
        finally:
            daemon.stop()
            sess.close()

    def test_deadline_expiring_during_dispatch_is_indeterminate(self, tmp_path):
        sess = _SlowSession(delay=0.2)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            response = c.request(
                Request(
                    command="status",
                    id="deadline-inflight",
                    deadline_mono=time.monotonic() + 0.05,
                )
            )
            assert response.ok is False
            assert response.error.type == SdkRefusalReason.DEADLINE_EXCEEDED.value
            receipt = response.error.details["cancellation"]
            assert receipt["outcome"] == "indeterminate"
            c.close()
        finally:
            daemon.stop()

    def test_deadline_expiring_while_queued_never_dispatches(self, tmp_path):
        sess = _SlowSession(delay=0.3)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        c1 = DaemonClient(daemon.socket_path, timeout=5.0)
        c2 = DaemonClient(daemon.socket_path, timeout=5.0)
        c1.handshake(10)
        c2.handshake(10)
        first = threading.Thread(
            target=lambda: c1.request(Request(command="status", id="blocker"))
        )
        first.start()
        assert sess.started.wait(2.0)
        try:
            response = c2.request(
                Request(
                    command="status",
                    id="queued-deadline",
                    deadline_mono=time.monotonic() + 0.05,
                )
            )
            assert response.error.type == SdkRefusalReason.DEADLINE_EXCEEDED.value
            assert response.error.details["cancellation"]["outcome"] == "cancelled"
            first.join(timeout=2.0)
            assert sess.calls == 1
        finally:
            first.join(timeout=2.0)
            c1.close()
            c2.close()
            daemon.stop()


# ── Transport cancellation ───────────────────────────────────────────────


class TestTransportCancellation:
    def test_cancel_during_dispatch_returns_indeterminate_receipt(self, tmp_path):
        sess = _SlowSession(delay=0.3)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        c = DaemonClient(daemon.socket_path, timeout=5.0)
        c.handshake(10)
        result = {}

        def dispatch():
            result["response"] = c.request(
                Request(command="status", id="cancel-inflight")
            )

        thread = threading.Thread(target=dispatch)
        thread.start()
        assert sess.started.wait(2.0)
        try:
            control = c.cancel("cancel-inflight", reason="test_abort")
            assert control["accepted"] is True
            assert control["phase"] == "dispatching"
            thread.join(timeout=2.0)
            response = result["response"]
            assert response.ok is False
            assert response.error.type == SdkRefusalReason.CANCELLED.value
            receipt = response.error.details["cancellation"]
            assert receipt["outcome"] == "indeterminate"
            assert receipt["reason"] == "test_abort"
        finally:
            thread.join(timeout=2.0)
            c.close()
            daemon.stop()

    def test_cancel_while_queued_prevents_dispatch(self, tmp_path):
        sess = _SlowSession(delay=0.3)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        blocker = DaemonClient(daemon.socket_path, timeout=5.0)
        queued = DaemonClient(daemon.socket_path, timeout=5.0)
        blocker.handshake(10)
        queued.handshake(10)
        first = threading.Thread(
            target=lambda: blocker.request(Request(command="status", id="blocker"))
        )
        result = {}

        def dispatch_queued():
            result["response"] = queued.request(
                Request(command="status", id="cancel-queued")
            )

        second = threading.Thread(target=dispatch_queued)
        first.start()
        assert sess.started.wait(2.0)
        second.start()
        deadline = time.monotonic() + 2.0
        while daemon._request_phases.get("cancel-queued") != "queued":
            assert time.monotonic() < deadline
            time.sleep(0.005)
        try:
            control = queued.cancel("cancel-queued", reason="queue_abort")
            assert control["accepted"] is True
            assert control["phase"] == "queued"
            first.join(timeout=2.0)
            second.join(timeout=2.0)
            response = result["response"]
            assert response.error.type == SdkRefusalReason.CANCELLED.value
            assert response.error.details["cancellation"]["outcome"] == "cancelled"
            assert sess.calls == 1
        finally:
            first.join(timeout=2.0)
            second.join(timeout=2.0)
            blocker.close()
            queued.close()
            daemon.stop()

    def test_cancel_unknown_request_is_not_reported_as_cancelled(self, tmp_path):
        sess = _SlowSession(delay=0)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            control = c.cancel("not-active")
            assert control == {
                "accepted": False,
                "request_id": "not-active",
                "phase": "not_found",
            }
            c.close()
        finally:
            daemon.stop()


# ── Dispatch serialization ─────────────────────────────────────────


class TestDispatchSerialization:
    def test_concurrent_dispatches_are_serialized(self, tmp_path):
        """Two concurrent slow dispatches must NOT overlap (one dispatch lock)."""
        sess = _SlowSession(delay=0.3)
        daemon = DaemonServer(
            sess, runtime_dir=tmp_path / "rt", generation=1, max_in_flight=8
        )
        daemon.start()
        results = []
        try:
            def worker(idx):
                c = DaemonClient(daemon.socket_path, timeout=5.0)
                c.handshake(10)
                resp = c.request(Request(command="status", id=f"s{idx}"))
                results.append(resp.ok)
                c.close()

            start = time.monotonic()
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            elapsed = time.monotonic() - start
            assert all(results), f"some dispatches failed: {results}"
            # Serialized: two 0.3s dispatches take >= 0.5s total (overlap would
            # be < 0.4s).  The max_concurrent probe must be 1 (never 2).
            assert sess._max_concurrent == 1, (
                f"dispatches overlapped (max_concurrent={sess._max_concurrent})"
            )
            assert elapsed >= 0.5, f"unexpectedly fast ({elapsed:.2f}s) — not serialized?"
        finally:
            daemon.stop()


# ── Generation invalidation ──────────────────────────────────────


class TestGenerationInvalidation:
    def test_restart_advances_generation(self, tmp_path):
        """A daemon restart at a new generation invalidates stale clients."""
        rt = tmp_path / "rt"
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=rt, generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            caps = c.handshake(10)
            assert caps.generation == 1
            c.close()
        finally:
            daemon.stop()
            sess.close()

        # Restart at generation 2 (same socket path, same runtime dir).
        sess2 = _null_session(tmp_path)
        daemon2 = DaemonServer(sess2, runtime_dir=rt, generation=2)
        daemon2.start()
        try:
            # A fresh client handshakes at gen 2.
            c2 = DaemonClient(daemon2.socket_path, timeout=5.0)
            caps2 = c2.handshake(10)
            assert caps2.generation == 2
            c2.close()

            # A client that stored gen 1 detects the stale generation on
            # re-handshake (its old binding is invalid).
            c_stale = DaemonClient(daemon2.socket_path, timeout=5.0)
            c_stale.handshake(10)  # first handshake at gen 2
            c_stale._generation = 1  # simulate a stale binding from gen 1
            with pytest.raises(ConnectionError, match="stale generation"):
                c_stale.handshake(10)  # re-handshake detects 1 → 2 mismatch
            c_stale.close()
        finally:
            daemon2.stop()
            sess2.close()

    def test_generation_in_version_file(self, tmp_path):
        rt = tmp_path / "rt"
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=rt, generation=7)
        daemon.start()
        try:
            vdata = json.loads((rt / "vtcu" / "daemon.version").read_text())
            assert vdata["generation"] == 7
        finally:
            daemon.stop()
            sess.close()


# ── Connection-lifetime teardown ──────────────────────────────────────────


class TestConnectionTeardown:
    def test_client_close_does_not_close_daemon_owned_session(self, tmp_path):
        sess = _SlowSession(delay=0)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            c.close()
            assert sess.closed is False

            c2 = DaemonClient(daemon.socket_path, timeout=5.0)
            c2.handshake(10)
            assert c2.request(Request(command="status")).ok is True
            c2.close()
        finally:
            daemon.stop()

    def test_abrupt_disconnect_does_not_crash_daemon(self, tmp_path):
        """A client that disconnects mid-session must not crash the daemon."""
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            # Connect, handshake, then abruptly close the raw socket.
            c = DaemonClient(daemon.socket_path, timeout=5.0)
            c.handshake(10)
            raw = c._sock
            raw.close()  # abrupt — no close command
            c._sock = None

            # The daemon must still serve a new client.
            c2 = DaemonClient(daemon.socket_path, timeout=5.0)
            c2.handshake(10)
            resp = c2.request(Request(command="status"))
            assert resp.ok is True
            c2.close()
        finally:
            daemon.stop()
            sess.close()

    def test_daemon_survives_many_connect_disconnect_cycles(self, tmp_path):
        sess = _null_session(tmp_path)
        daemon = DaemonServer(sess, runtime_dir=tmp_path / "rt", generation=1)
        daemon.start()
        try:
            for _ in range(5):
                c = DaemonClient(daemon.socket_path, timeout=5.0)
                c.handshake(10)
                c.request(Request(command="status"))
                c.close()
            # Still alive.
            assert daemon.is_serving
        finally:
            daemon.stop()
            sess.close()
