"""Regression tests for the isolated AT-SPI worker/client.

These tests verify the crash-isolation contract:
- killing the worker cannot kill the supervisor;
- the supervisor restarts the worker and bumps the generation;
- a crash during an operation is reported as unknown, not replayed;
- the worker responds to health and list_apps.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import threading

import pytest

from src.platform.a11y_client import A11yClient, RemoteAtspiEventWatcher
from src.platform.a11y_worker import _clear_app_cache, _error_outcome
from src.platform.contracts import ActionRefusedError, WorkerError
from src.platform.dispatch_scope import UNKNOWN, YES, ExecutionEvidence


# ── Worker process tests ─────────────────────────────────────────────


def test_worker_starts_and_responds_to_health():
    """The worker process starts and answers a health check."""
    client = A11yClient()
    client.start()
    try:
        assert client.alive
        result = client.health(deadline_ms=5000)
        assert result["alive"] is True
        assert "pid" in result
    finally:
        client.stop()


def test_worker_list_apps_returns_list():
    """list_apps returns a list of dicts (may be empty if no AT-SPI apps)."""
    client = A11yClient()
    client.start()
    try:
        apps = client.list_apps(deadline_ms=5000)
        assert isinstance(apps, list)
        for app in apps:
            assert "name" in app
            assert "pid" in app
    finally:
        client.stop()


def test_worker_generation_starts_at_one():
    """First start sets generation to 1."""
    client = A11yClient()
    client.start()
    try:
        assert client.generation == 1
    finally:
        client.stop()


# ── Crash isolation tests ────────────────────────────────────────────


def test_killing_worker_recovers_read_and_bumps_generation():
    """SIGKILL is isolated; the next read transparently uses a new worker."""
    client = A11yClient()
    client.start()
    assert client.alive
    worker_pid = client._proc.pid

    # Kill the worker with SIGKILL (unrecoverable)
    os.kill(worker_pid, signal.SIGKILL)
    # Wait for the real death (poll() reaps the child), never past the old 0.5 s.
    deadline = time.monotonic() + 0.5
    while client.alive and time.monotonic() < deadline:
        time.sleep(min(0.005, max(0.0, deadline - time.monotonic())))

    # Supervisor is still alive (we're running in it)
    assert not client.alive  # worker is dead
    result = client.health(deadline_ms=5000)
    assert result["alive"] is True
    assert client.alive
    assert client.generation == 2
    assert client._proc.pid != worker_pid

    client.stop()


def test_restart_bumps_generation():
    """restart() kills and respawns the worker, incrementing generation."""
    client = A11yClient()
    client.start()
    assert client.generation == 1
    first_pid = client._proc.pid

    new_gen = client.restart()
    assert new_gen == 2
    assert client.generation == 2
    assert client.alive
    assert client._proc.pid != first_pid  # new process

    # Worker responds after restart
    result = client.health(deadline_ms=5000)
    assert result["alive"] is True

    client.stop()


def test_crash_during_operation_reports_unknown_without_replay(tmp_path):
    """A dispatched mutation is never replayed after its worker crashes."""
    marker = tmp_path / "dispatches.txt"
    client = A11yClient(
        extra_env={"VTCU_ENABLE_WORKER_TEST_OPS": "1"}
    )
    client.start()

    with pytest.raises(WorkerError) as exc_info:
        client._call(
            "_test_crash",
            {"marker": str(marker)},
            deadline_ms=3000,
            read_only=False,
        )

    error_msg = str(exc_info.value).lower()
    assert exc_info.value.outcome == "unknown"
    assert "do not replay" in error_msg
    assert marker.read_text(encoding="utf-8").splitlines() == ["dispatched"]
    assert client.alive
    assert client.generation == 2

    client.stop()


def test_multiple_restarts_increment_generation():
    """Each restart bumps the generation monotonically."""
    client = A11yClient()
    client.start()
    assert client.generation == 1

    client.restart()
    assert client.generation == 2

    client.restart()
    assert client.generation == 3

    client.stop()


def test_stop_then_call_raises_worker_error():
    """Calling an operation after stop() raises WorkerError."""
    client = A11yClient()
    client.start()
    client.stop()

    with pytest.raises(WorkerError, match="stopped"):
        client.list_apps()


def test_start_is_idempotent():
    """Calling start() twice does not spawn a second worker."""
    client = A11yClient()
    client.start()
    first_pid = client._proc.pid
    client.start()  # should be a no-op
    assert client._proc.pid == first_pid
    assert client.generation == 1  # no bump
    client.stop()


def test_remote_event_watcher_starts_explicitly_after_construction():
    """Construction is inert; start owns registration and thread startup."""
    calls = []

    class Client:
        generation = 1

        def start_events(self, pid):
            calls.append(("start", pid))

        def poll_events(self, deadline_ms=1000):
            time.sleep(0.01)
            return []

        def stop_events(self):
            calls.append(("stop", None))

    watcher = RemoteAtspiEventWatcher(Client(), 42, lambda _event: None)
    assert watcher.active is False
    assert calls == []

    assert watcher.start() is watcher
    assert watcher.active is True
    assert ("start", 42) in calls

    watcher.stop()
    assert watcher.active is False
    assert ("stop", None) in calls


def test_remote_event_watcher_suspends_without_certifying_event_gap():
    calls = []

    class Client:
        generation = 1

        def start_events(self, pid):
            calls.append(("start", pid))

        def poll_events(self, deadline_ms=1000):
            time.sleep(0.01)
            return []

        def stop_events(self):
            calls.append(("stop", None))

    watcher = RemoteAtspiEventWatcher(Client(), 42, lambda _event: None).start()
    watcher.suspend()
    watcher.resume()
    watcher.stop()

    # The flag now means "the worker can carry a
    # revision certificate" (per-watcher-type capability), not "the most
    # recent read happened to be gap-free" (per-instance). Certification
    # always requires this capability AND a valid certificate plus a
    # successful synchronous attestation; the suspend/resume behavior
    # under test is verified by the call recording below.
    assert watcher.certifies_gap_free_reads is True
    assert callable(getattr(watcher, "attest_reuse", None))
    assert calls.count(("start", 42)) == 2
    assert calls.count(("stop", None)) == 2


# ── Worker protocol tests ────────────────────────────────────────────


def test_worker_unknown_op_returns_error():
    """The worker returns an error for unknown operations."""
    client = A11yClient()
    client.start()
    try:
        with pytest.raises(WorkerError, match="unknown op"):
            client._call("nonexistent_op", {}, deadline_ms=3000)
    finally:
        client.stop()


def test_worker_snapshot_requires_pid():
    """snapshot without a pid is a deterministic protocol error."""
    client = A11yClient()
    client.start()
    try:
        with pytest.raises(WorkerError, match="pid is required") as exc_info:
            client._call("snapshot", {}, deadline_ms=5000)
        assert exc_info.value.outcome == "not_applied"
    finally:
        client.stop()


def test_attached_visual_refusal_survives_worker_and_input_router(tmp_path, monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.backends.visual_policy import ATTACHED_VISUAL_INPUT_CODE, AttachedVisualInputRefused
    from tests.authority_helpers import admission_context, best_effort_operation

    # A retained identity is enough for this refusal. No desktop, bus service
    # or actual template is required; nothing could accept a stray hover.
    for key in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE"):
        monkeypatch.delenv(key, raising=False)
    for key in ("DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS"):
        monkeypatch.setenv(key, f"unix:path={tmp_path}/no-bus")
    client = A11yClient()
    backend = LinuxBackend()
    client.start()
    try:
        backend.attach_a11y_client(client)
        backend._platform_managed = True
        backend._atspi_pid = os.getpid()
        backend._window_id = 7
        context = admission_context(
            worker_instance_id=client.worker_instance_id,
            target_identity={"pid": os.getpid(), "window_id": backend.window_id},
        )
        template = str(tmp_path / "absent.png")
        with best_effort_operation(request={"action": {"type": "hover", "visual": template}}, context=context):
            with pytest.raises(AttachedVisualInputRefused) as refused:
                backend.hover(visual=template)
        assert refused.value.code == ATTACHED_VISUAL_INPUT_CODE
        assert refused.value.surface == "native window 7"
        assert refused.value.outcome == "not_applied"
        assert backend.consume_input_result().dispatched is False
    finally:
        client.stop()


def test_worker_route_refusal_rehydrates_as_typed_terminal_error():
    """A route refusal raised inside the worker crosses the boundary typed.

    double_click and type-focus on native Wayland arrived as
    WorkerError strings, so the session emitted retry_allowed on a call
    that can never work. The worker now ships ``refusal`` data and the
    client re-raises RouteUnavailableError — not a WorkerError, so the
    read-retry path never replays it either.
    """
    import io
    from unittest.mock import MagicMock
    from src.platform.contracts import RouteUnavailableError

    client = A11yClient()
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    fake_proc.stdin = io.StringIO()
    client._proc = fake_proc
    client._responses.put(json.dumps({
        "id": "1",
        "status": "error",
        "error": "RouteUnavailableError: native Wayland AT-SPI attachment: pointer",
        "outcome": "not_applied",
        "refusal": {"code": "route_unavailable", "route": 'act with {"type": "click"}'},
    }))

    with pytest.raises(RouteUnavailableError) as exc_info:
        client._call("backend_call", {"method": "control_coords"}, 1000, read_only=True)
    assert not isinstance(exc_info.value, WorkerError)
    assert exc_info.value.code == "route_unavailable"
    assert exc_info.value.route == 'act with {"type": "click"}'
    assert exc_info.value.outcome == "not_applied"
    assert str(exc_info.value) == "native Wayland AT-SPI attachment: pointer"
    # Exactly one request was written: no replay after the refusal.
    assert fake_proc.stdin.getvalue().count("\n") == 1

def test_a_route_refusal_s_keys_cross_the_worker_boundary():
    """A GTK 3 menu item's refusal names the keys that reach it instead.
    Raised inside the worker, they reach the session as data, for its reply
    to propose the first of them."""
    import io
    from unittest.mock import MagicMock
    from src.platform.contracts import RouteUnavailableError

    client = A11yClient()
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    fake_proc.stdin = io.StringIO()
    client._proc = fake_proc
    client._responses.put(json.dumps({
        "id": "1",
        "status": "error",
        "error": "RouteUnavailableError: 'Toolbar' (menu item): activated only from the keyboard",
        "outcome": "not_applied",
        "refusal": {"code": "menu_item_keyboard_only", "route": "its menu path", "keys": ["Alt+V", "t"]},
    }))

    with pytest.raises(RouteUnavailableError) as exc_info:
        client._call("backend_call", {"method": "control_coords"}, 1000, read_only=True)
    assert exc_info.value.code == "menu_item_keyboard_only"
    assert exc_info.value.keys == ("Alt+V", "t")


def test_worker_input_error_rehydrates_typed_and_is_not_a_worker_death():
    """A select_row
    shape refusal raised inside the worker arrived as a WorkerError string,
    which act's flake loop replayed three times as a worker death. The
    backend's own verdict crosses as InputError with its certainty."""
    import io
    from unittest.mock import MagicMock
    from src.platform.contracts import InputError

    client = A11yClient()
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    fake_proc.stdin = io.StringIO()
    client._proc = fake_proc
    client._responses.put(json.dumps({
        "id": "1",
        "status": "error",
        "error": "InputError: AT-SPI row lookup failed: not in a row of its parent ('panel')",
        "outcome": "not_applied",
        "input_error": True,
    }))

    with pytest.raises(InputError) as exc_info:
        client._call("backend_call", {"method": "select_row"}, 1000)
    assert not isinstance(exc_info.value, WorkerError)
    assert exc_info.value.outcome == "not_applied"
    assert str(exc_info.value) == "AT-SPI row lookup failed: not in a row of its parent ('panel')"
    assert "worker" not in str(exc_info.value)
    assert fake_proc.stdin.getvalue().count("\n") == 1



@pytest.mark.parametrize(
    "message",
    [
        "No control found matching {'automation_id': 'RulesDataGrid'}",
        "DataGrid row not found (where={'ID': 'FW-001'})",
        "DataGrid column not found for where key 'ID'",
        "DataGrid column index 8 out of range (7 cells in row 0)",
        "DataGrid row is ambiguous: 2 rows matched",
    ],
)
def test_worker_classifies_pre_dispatch_grid_failures_as_not_applied(message):
    request = {
        "op": "backend_call",
        "method": "select_row",
    }

    assert _error_outcome(request, RuntimeError(message)) == "not_applied"


def test_worker_keeps_unclassified_mutation_failure_unknown():
    request = {
        "op": "backend_call",
        "method": "select_row",
    }

    assert _error_outcome(
        request, RuntimeError("selection failed after action dispatch")
    ) == "unknown"


def test_worker_classifies_typed_action_refusal_as_not_applied():
    request = {
        "op": "backend_call",
        "method": "click",
    }

    assert _error_outcome(
        request,
        ActionRefusedError("provider refused before dispatch"),
    ) == "not_applied"


def test_a_failure_the_worker_recorder_measured_nothing_for_is_not_applied():
    """Asking a Mousepad tab for its action count failed before anything was
    sent; the reply carried all-NO evidence under an `unknown` label, was
    refused as inconsistent, and the harness stopped a model's run. A
    request whose recorder measured anything stays unknown."""
    request = {"op": "backend_call", "method": "click"}
    failure = RuntimeError("Error: atspi_error: Get failed (1)")
    assert _error_outcome(request, failure, ExecutionEvidence()) == "not_applied"
    for measured in (
        ExecutionEvidence(primary=YES),
        ExecutionEvidence(primary=UNKNOWN),
        ExecutionEvidence(auxiliary=YES),
        ExecutionEvidence(unresolved_effects=True),
    ):
        assert _error_outcome(request, failure, measured) == "unknown"


def test_post_mutation_cache_invalidation_only_drops_owned_references(monkeypatch):
    """Never call libatspi's potentially blocking global clear_cache."""
    class Backend:
        _app_accessible = object()
        _app_accessibles = [object()]
        _walk_cache = object()
        _scene_tree_cache = {"stale": object()}
        _last_spliced_scene = [object()]
        _last_spliced_rev = 7

    backend = Backend()
    monkeypatch.setattr("src.platform.a11y_worker._pump_main_context", lambda: None)

    _clear_app_cache(backend)

    assert backend._app_accessible is None
    assert backend._app_accessibles is None
    assert backend._walk_cache is None
    assert backend._scene_tree_cache == {}
    assert backend._last_spliced_scene is None
    assert backend._last_spliced_rev == 0


def test_poll_events_hold_cap_bounds_fence_queue_wait():
    """The poll hold is capped at 4ms: a fence sharing the client lock
    can never queue behind a longer blind hold (batch-5 preemption)."""
    client = A11yClient()
    captured = {}

    def fake_call(op, params, deadline_ms, *, read_only=True):
        captured["op"] = op
        captured["params"] = params
        return {"events": []}

    client._call = fake_call
    client.poll_events(deadline_ms=1_000)

    assert captured["op"] == "poll_events"
    assert captured["params"]["wait_ms"] <= 4


def test_event_status_fence_stays_fast_under_continuous_polling():
    """Fence latency under an active poll loop must stay near its floor.

    The authority client is shared: the watcher thread polls while the
    walk thread fences through the same lock. With the 20ms hold the
    fence mean sat ~17ms (queue-wait + IPC); the 4ms cap plus the
    worker's stdin-selectable hold must keep the mean well under that.
    """
    client = A11yClient()
    client.start()
    stop = threading.Event()

    def poll_loop():
        while not stop.is_set():
            try:
                client.poll_events(deadline_ms=1_000)
            except Exception:
                return

    try:
        poller = threading.Thread(target=poll_loop, daemon=True)
        poller.start()
        time.sleep(0.1)  # let the poll loop reach steady state
        samples = []
        for _ in range(20):
            t0 = time.monotonic()
            client.event_status(pid=None)
            samples.append((time.monotonic() - t0) * 1000.0)
        mean = sum(samples) / len(samples)
        assert mean < 13.0, f"fence mean {mean:.1f}ms too slow: {samples}"
    finally:
        stop.set()
        client.stop()
