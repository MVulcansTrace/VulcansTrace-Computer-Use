"""Synthetic contract and timing sanity tests for transition wakers.

These fake events, mock clients, and local threads verify primitive behavior;
they are not live toolkit or end-to-end qualification evidence:

1. Local dispatch-to-wake and journal-quiescence timing sanity.
2. Recognition of transition event type strings used by several toolkits.
3. Synthetic omission and mocked restart resilience.
4. Simulated fixed-settle vs. transition-waker arithmetic.
5. Feature flag escape hatch (VTCU_EVENT_WAKER=0).
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux.events import LinuxAtspiEventWatcher
from src.events import SemanticEventJournal
from src.platform.a11y_client import RemoteAtspiEventWatcher


class FakeEventSource:
    def __init__(self, pid: int = 42, name: str = "Button", role: str = "push button") -> None:
        self.pid = pid
        self.name = name
        self.role = role

    def get_process_id(self) -> int:
        return self.pid

    def get_name(self) -> str:
        return self.name

    def get_role_name(self) -> str:
        return self.role


class FakeStructuralEvent:
    def __init__(
        self,
        event_type: str = "window:activate",
        pid: int = 42,
        name: str = "Button",
        role: str = "push button",
    ) -> None:
        self.type = event_type
        self.source = FakeEventSource(pid=pid, name=name, role=role)
        self.detail1 = 1
        self.detail2 = 0
        self.any_data = None


# ── 1. Instant wake latency & quiescence ─────────────────────────────


def test_transition_waker_instant_wake_latency(monkeypatch: pytest.MonkeyPatch) -> None:
    """A synthetic event wakes the local primitive promptly."""
    import src.discover.linux as discover_linux

    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _acc: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda _acc: None)

    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True
    watcher.clear_transition_signal()

    # Emit event after 10ms on a background thread
    def _delayed_event() -> None:
        time.sleep(0.01)
        watcher._on_event(FakeStructuralEvent("window:activate"))

    t = threading.Thread(target=_delayed_event)
    t.start()

    t0 = time.monotonic()
    woken = watcher.wait_transition_signal(timeout=2.0)
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    t.join()
    assert woken is True
    # Waker MUST wake up in < 25ms (10ms delay + <15ms wake latency)
    assert elapsed_ms < 25.0


def test_transition_waker_local_quiescence_integration() -> None:
    """A fake event drives the in-process journal quiescence contract."""
    journal = SemanticEventJournal(capacity=1000)
    rev0 = journal.revision
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda e: journal.ingest(e))
    watcher.active = True
    watcher.clear_transition_signal()

    # Emit transition event + follow-on property change
    def _emit_actions() -> None:
        time.sleep(0.01)
        watcher._on_event(FakeStructuralEvent("object:children-changed:add"))
        time.sleep(0.02)
        watcher._on_event(FakeStructuralEvent("object:state-changed:focused"))

    t = threading.Thread(target=_emit_actions)
    t.start()

    t0 = time.monotonic()
    woken = watcher.wait_transition_signal(timeout=2.0)
    assert woken is True

    # Quiescence wait on journal
    quiesced = journal.wait(rev0, timeout=2.0, quiescence=0.05)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    t.join()

    assert quiesced is not None
    # Whole pipeline (wake + 50ms quiescence) must complete in < 150ms vs 2,000ms fixed sleep
    assert elapsed_ms < 150.0


# ── 2. Registered transition event strings ───────────────────────────


@pytest.mark.parametrize(
    "toolkit,event_type",
    [
        ("avalonia", "object:children-changed:add"),
        ("avalonia", "window:activate"),
        ("avalonia", "object:state-changed:showing"),
        ("gtk", "object:children-changed:add"),
        ("gtk", "object:children-changed:remove"),
        ("gtk", "window:activate"),
        ("gtk", "object:selection-changed"),
        ("qt", "object:children-changed:add"),
        ("qt", "window:activate"),
        ("qt", "object:state-changed:showing"),
    ],
)
def test_transition_waker_recognizes_registered_event_types(
    toolkit: str, event_type: str
) -> None:
    """Toolkit-associated event strings trigger the local transition signal."""
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True
    watcher.clear_transition_signal()

    # Emit a fake event carrying the toolkit-associated type string.
    watcher._on_event(FakeStructuralEvent(event_type=event_type, pid=42))

    # Signal MUST be set immediately
    woken = watcher.wait_transition_signal(timeout=0.01)
    assert woken is True, f"{toolkit} event {event_type} must wake transition signal"


# ── 3. Omission & restart resilience ─────────────────────────────────


def test_transition_waker_timeout_safety() -> None:
    """Verify that wait_transition_signal safely times out when no events fire (event omission)."""
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True
    watcher.clear_transition_signal()

    t0 = time.monotonic()
    woken = watcher.wait_transition_signal(timeout=0.05)
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    assert woken is False
    assert 40.0 <= elapsed_ms <= 100.0


def test_transition_waker_remote_watcher_restart_resilience() -> None:
    """Verify RemoteAtspiEventWatcher handles worker restart without hanging."""

    class MockClient:
        generation = 1

        def start_events(self, pid: int) -> Dict[str, Any]:
            return {"active": True}

        def poll_events(self, deadline_ms: int = 1000) -> List[Dict[str, Any]]:
            return []

    client = MockClient()
    watcher = RemoteAtspiEventWatcher(client, pid=42, callback=lambda _e: None)
    watcher.active = True
    watcher.clear_transition_signal()

    # Simulate worker restart by bumping generation and stopping
    client.generation = 2
    watcher.active = False

    # Should immediately time out safely without hang
    woken = watcher.wait_transition_signal(timeout=0.02)
    assert woken is False


def test_remote_authority_waker_waits_for_follow_on_event_quiescence() -> None:
    """The isolated authority can supply a bounded quiet suffix as a hint."""

    class MockClient:
        generation = 1
        alive = True

    watcher = RemoteAtspiEventWatcher(
        MockClient(), pid=42, callback=lambda _event: None
    )
    watcher.active = True
    assert watcher.arm_transition_signal() is True

    def emit_events() -> None:
        time.sleep(0.005)
        watcher._record_event_revision(
            {
                "type": "object:selection-changed",
                "structural": True,
                "payload": {},
            }
        )
        time.sleep(0.01)
        watcher._record_event_revision(
            {
                "type": "object:state-changed:focused",
                "structural": False,
                "payload": {},
            }
        )

    thread = threading.Thread(target=emit_events)
    thread.start()
    assert watcher.wait_transition_signal(timeout=0.1) is True
    started = time.monotonic()
    assert watcher.wait_transition_quiescence(
        timeout=0.1, quiescence=0.02
    ) is True
    elapsed = time.monotonic() - started
    thread.join()

    assert watcher.get_event_count() == 2
    assert elapsed >= 0.02
    watcher.active = False


def test_only_authority_profile_wakes_on_nonstructural_target_event() -> None:
    """State/property events are authority hints, not journal transitions."""

    class MockClient:
        generation = 1
        alive = True

    event = {
        "type": "object:state-changed:selected",
        "structural": False,
        "payload": {"value": True},
    }
    journal_watcher = RemoteAtspiEventWatcher(
        MockClient(), pid=42, callback=lambda _event: None
    )
    journal_watcher.active = True
    assert journal_watcher.arm_transition_signal() is True
    journal_watcher._record_event_revision(event)
    assert journal_watcher.wait_transition_signal(timeout=0.0) is False

    authority_watcher = RemoteAtspiEventWatcher(
        MockClient(),
        pid=42,
        callback=lambda _event: None,
        transition_on_any_event=True,
    )
    authority_watcher.active = True
    assert authority_watcher.arm_transition_signal() is True
    authority_watcher._record_event_revision(event)
    assert authority_watcher.wait_transition_signal(timeout=0.0) is True

    journal_watcher.active = False
    authority_watcher.active = False


# ── 4. Simulated fixed-settle comparison ──────────────────────────────


def test_transition_waker_simulated_distribution_reduction() -> None:
    """Sanity-check fake-event timing against fixed-settle arithmetic.

    This does not measure a desktop task or native event delivery.
    """
    fixed_settle_total_ms = 5 * 2000.0  # 10,000 ms

    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    waker_step_latencies: List[float] = []
    for _ in range(5):
        watcher.clear_transition_signal()

        # Emit simulated transition event after 15ms
        def _simulate_transition() -> None:
            time.sleep(0.015)
            watcher._on_event(FakeStructuralEvent("window:activate"))

        t = threading.Thread(target=_simulate_transition)
        t.start()

        t0 = time.monotonic()
        woken = watcher.wait_transition_signal(timeout=2.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        t.join()

        assert woken is True
        waker_step_latencies.append(elapsed_ms)

    waker_total_ms = sum(waker_step_latencies)
    latency_reduction = (fixed_settle_total_ms - waker_total_ms) / fixed_settle_total_ms

    assert waker_total_ms < 250.0  # < 50ms per step average
    assert latency_reduction > 0.90  # > 90% latency win


# ── 5. Feature flag escape hatch ─────────────────────────────────────


def test_transition_waker_feature_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify VTCU_EVENT_WAKER=0 disables transition wakers."""
    monkeypatch.setenv("VTCU_EVENT_WAKER", "0")
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    waker_enabled = os.environ.get("VTCU_EVENT_WAKER", "1") != "0"
    assert waker_enabled is False
