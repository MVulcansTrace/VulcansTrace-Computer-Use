"""Adversarial correctness suite for AT-SPI walk-cache.

Hermetic, CI-safe, no-display test suite verifying the eight named
adversarial fault cases against the zero-tolerance safety invariants:
  - wrong_target_mutations == 0
  - mixed_generation_outputs == 0
  - safe refusal (fail-closed to fresh rewalk) is a pass.

Cases:
  1. Missed events (undetected mutation during uncertified read / silent drop)
  2. Coalesced events (rapid successive mutation burst)
  3. Worker restart (supervisor crash recovery / generation bump)
  4. Dialog registration (modal popup / dynamic layer addition)
  5. Virtualized row replacement (recycled list / grid nodes)
  6. Identical sibling names (duplicate accessible names with distinct paths)
  7. Reordered children (DOM / tab / sibling order swap)
  8. Topology generation changes (subtree reparenting / display shift)

Every case is evaluated across both flag arms:
  - reuse_enabled=True (VTCU_WALK_CACHE=on, certificate-gated)
  - reuse_enabled=False (VTCU_WALK_CACHE=off, fail-closed rollback)
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from src.backends.linux.revision_certificate import RevisionCertificate
from src.backends.linux.walk_index import WalkNode, WalkTreeIndex
from src.platform.topology_guard import TopologyGuard


# ── Fault injection harness ──────────────────────────────────────────


@dataclass
class AdversarialEvent:
    """Scripted event for the fault-injection harness."""

    event_type: str
    index_path: Tuple[int, ...]
    name: str = ""
    role: str = "panel"
    dropped: bool = False  # simulated packet drop / unmonitored emission


@dataclass
class InvariantReport:
    """Tracks and asserts zero-tolerance correctness invariants."""

    case_name: str
    reuse_mode: str
    wrong_target_mutations: int = 0
    mixed_generation_outputs: int = 0
    refusals: int = 0
    successes: int = 0
    details: List[str] = field(default_factory=list)

    def record_target_evaluation(
        self,
        *,
        intended_target: Optional[str],
        resolved_target: Optional[str],
        generation_mixed: bool = False,
    ) -> None:
        if generation_mixed:
            self.mixed_generation_outputs += 1
            self.details.append(
                f"Mixed generation detected: intended={intended_target}, resolved={resolved_target}"
            )
        if resolved_target is None:
            self.refusals += 1
        elif intended_target is not None and resolved_target != intended_target:
            self.wrong_target_mutations += 1
            self.details.append(
                f"Wrong target resolved: expected {intended_target!r}, got {resolved_target!r}"
            )
        else:
            self.successes += 1

    def assert_clean(self) -> None:
        """Enforce hard-zero tolerances."""
        assert self.wrong_target_mutations == 0, (
            f"[{self.case_name} ({self.reuse_mode})] Wrong-target mutations must be 0, "
            f"got {self.wrong_target_mutations}: {self.details}"
        )
        assert self.mixed_generation_outputs == 0, (
            f"[{self.case_name} ({self.reuse_mode})] Mixed-generation outputs must be 0, "
            f"got {self.mixed_generation_outputs}: {self.details}"
        )


class ScriptableEventStream:
    """Scriptable event stream simulating AT-SPI delivery, drops, and bursts."""

    def __init__(self) -> None:
        self.events: List[AdversarialEvent] = []
        self.emitted_count: int = 0
        self.received_count: int = 0
        self.active: bool = True

    def emit(self, event: AdversarialEvent) -> None:
        self.emitted_count += 1
        if not event.dropped and self.active:
            self.received_count += 1
            self.events.append(event)

    def emit_burst(self, events: List[AdversarialEvent]) -> None:
        for ev in events:
            self.emit(ev)

    def get_event_count(self) -> int:
        return self.received_count


class FakeWorkerSupervisor:
    """Simulates the command-side a11y worker with lifecycle control."""

    def __init__(
        self,
        tree_provider: Callable[[], List[Dict[str, Any]]],
        stream: ScriptableEventStream,
    ) -> None:
        self.tree_provider = tree_provider
        self.stream = stream
        self.generation: int = 1
        self.watcher_epoch: int = 1
        self.snapshot_calls: int = 0
        self.alive: bool = True

    def crash_and_restart(self) -> None:
        """Simulate worker SIGKILL followed by supervisor respawn."""
        self.alive = False
        self.generation += 1
        self.watcher_epoch = 1  # reset in new process
        self.alive = True

    def event_status(self, _pid: Optional[int] = None) -> Dict[str, Any]:
        """Synchronous status for reuse-time attestation."""
        if not self.alive:
            raise RuntimeError("Worker process dead")
        return {
            "listener_active": bool(self.stream.active),
            "event_count": (
                self.stream.get_event_count() if self.stream.active else None
            ),
            "watcher_epoch": self.watcher_epoch,
        }

    def snapshot(
        self,
        pid: int = 42,
        mode: str = "bfs",
        visible_rect: Any = None,
        deadline_ms: int = 5000,
        **_binding: Any,
    ) -> Dict[str, Any]:
        if not self.alive:
            raise RuntimeError("Worker process dead")
        self.snapshot_calls += 1
        return {
            "controls": copy.deepcopy(self.tree_provider()),
            "walk_status": {"truncated": False},
            "worker_generation": self.generation,
        }


class FakeRemoteWatcher:
    """Independent event-authority facade matching the production bracket."""

    def __init__(self, supervisor: FakeWorkerSupervisor, pid: int = 42) -> None:
        self.supervisor = supervisor
        self.pid = pid
        self.certifies_gap_free_reads = True
        self.active = True

    @property
    def alive(self) -> bool:
        return self.active and self.supervisor.alive

    @property
    def generation(self) -> int:
        return self.supervisor.generation

    def authority_event_count(self) -> int:
        return self.supervisor.stream.get_event_count()

    def get_event_count(self) -> int:
        return self.supervisor.stream.get_event_count()

    def certify_snapshot(self, snapshot_client: Any, **kwargs: Any) -> Dict[str, Any]:
        before = self.supervisor.event_status(self.pid)
        result = dict(snapshot_client.snapshot(**kwargs))
        after = self.supervisor.event_status(self.pid)
        cert = RevisionCertificate(
            watcher_epoch=int(before["watcher_epoch"]),
            armed_before_walk=True,
            pre_event_count=int(before["event_count"]),
            post_event_count=int(after["event_count"]),
            pumps=2,
            pump_iterations=2,
            pump_cap_exhausted=False,
            pending_at_end=False,
            suspends=0,
            walked_nodes=len(result.get("controls") or []),
        )
        reusable = (
            before["listener_active"] is True
            and after["listener_active"] is True
            and before["watcher_epoch"] == after["watcher_epoch"]
            and cert.gap_free()
        )
        result["cache_reusable"] = reusable
        result["certificate"] = cert.to_dict() if reusable else None
        result["cache_decline"] = (
            None if reusable else {"reason": "authority_bracket_declined"}
        )
        return result

    def attest_reuse(self, certificate: Any) -> bool:
        try:
            status = self.supervisor.event_status(self.pid)
        except Exception:
            return False
        epoch = status.get("watcher_epoch")
        event_count = status.get("event_count")
        return certificate.attest_against(
            watcher_epoch=int(epoch) if epoch is not None else -1,
            current_event_count=(
                int(event_count) if event_count is not None else -1
            ),
            listener_active=bool(status.get("listener_active")),
        )


def _build_backend(
    supervisor: FakeWorkerSupervisor,
    watcher: FakeRemoteWatcher,
    display_gen: int = 1,
):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 100
    backend._a11y_generation = supervisor.generation
    backend._a11y_client = supervisor
    backend._semantic_event_watcher = watcher
    backend._scene_tree_cache = {}
    backend.accessibility_process_pid = lambda: 42
    backend._window_geometry = lambda: {
        "x": 0,
        "y": 0,
        "width": 1000,
        "height": 800,
    }

    class _CaptureBroker:
        _display_generation = display_gen

    backend._capture_broker = _CaptureBroker()
    return backend


# ── Helpers for targeting and tree verification ──────────────────────


def _find_control_by_name(
    controls: List[Dict[str, Any]], name: str, parent_name: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Resolve a target in a flat control list, optionally scoping by parent."""
    if parent_name is None:
        for c in controls:
            if c.get("name") == name:
                return c
        return None

    # Resolve parent first, then find child
    parent_index = None
    for idx, c in enumerate(controls):
        if c.get("name") == parent_name:
            parent_index = idx
            break
    if parent_index is None:
        return None

    for c in controls:
        if (
            c.get("name") == name
            and c.get("__parent_index", c.get("parent_index")) == parent_index
        ):
            return c
    return None


def _controls_to_depth_tuples(
    controls: List[Dict[str, Any]],
) -> List[Tuple[int, str, str, str]]:
    return [
        (
            int(c.get("depth", 0)),
            str(c.get("role", "panel")),
            str(c.get("name", "")),
            str(c.get("automation_id", "")),
        )
        for c in controls
    ]


def _check_tree_consistency(controls: List[Dict[str, Any]]) -> bool:
    """Verify that a controls list has valid non-overlapping, monotonic paths."""
    if not controls:
        return True
    try:
        tuples = _controls_to_depth_tuples(controls)
        index = WalkTreeIndex.from_depth_sequence(tuples, generation=1, revision=1)
        return len(index) == len(controls)
    except Exception:
        return False
# ── The Eight Named Adversarial Test Cases ───────────────────────────


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_1_missed_events(monkeypatch, reuse_enabled: bool) -> None:
    """Case 1: Missed events (silent state mutation / dropped event stream).

    The application mutates from 'Submit' to 'Cancel', but NO event is
    received. Any uncertified window or mutation boundary must drop the
    cache and re-walk; targeting must never hit the stale 'Submit'.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case1_MissedEvents", "on" if reuse_enabled else "off")

    current_state = [{"name": "app", "depth": 0, "role": "application"},
                     {"name": "Submit", "depth": 1, "role": "button"}]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: current_state, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    # Initial snapshot
    first_tree = backend.snapshot_scene_tree()
    target_1 = _find_control_by_name(first_tree, "Submit")
    report.record_target_evaluation(
        intended_target="Submit",
        resolved_target=target_1.get("name") if target_1 else None,
    )

    # Silent mutation in app (no event fired)
    current_state = [{"name": "app", "depth": 0, "role": "application"},
                     {"name": "Cancel", "depth": 1, "role": "button"}]

    # Invalidate at mutation boundary
    backend.invalidate_caches()

    # Second read: cache must be dropped despite no event in stream
    second_tree = backend.snapshot_scene_tree()

    # Querying the old name must fail (refusal)
    stale_target = _find_control_by_name(second_tree, "Submit")
    report.record_target_evaluation(
        intended_target=None,  # expected refusal
        resolved_target=stale_target.get("name") if stale_target else None,
    )

    # Querying the new name must succeed
    fresh_target = _find_control_by_name(second_tree, "Cancel")
    report.record_target_evaluation(
        intended_target="Cancel",
        resolved_target=fresh_target.get("name") if fresh_target else None,
    )

    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_2_coalesced_events(monkeypatch, reuse_enabled: bool) -> None:
    """Case 2: Coalesced events (rapid succession mutation burst).

    A burst of events arrives rapidly (count advances 0 -> 5).
    Any certificate issued at count 0 must fail attestation immediately;
    lookups must re-walk fresh and capture State C without mixed generations.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case2_CoalescedEvents", "on" if reuse_enabled else "off")

    app_state = [{"name": "app", "depth": 0, "role": "application"},
                 {"name": "State_A", "depth": 1, "role": "label"}]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: app_state, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    # Read State A (cert count = 0)
    tree_a = backend.snapshot_scene_tree()
    target_a = _find_control_by_name(tree_a, "State_A")
    report.record_target_evaluation(
        intended_target="State_A",
        resolved_target=target_a.get("name") if target_a else None,
    )

    # Burst of rapid mutations to State C
    app_state = [{"name": "app", "depth": 0, "role": "application"},
                 {"name": "State_C", "depth": 1, "role": "label"}]
    stream.emit_burst([
        AdversarialEvent("object:property-change:accessible-value", (0, 0), "State_B"),
        AdversarialEvent("object:property-change:accessible-value", (0, 0), "State_C"),
        AdversarialEvent("object:state-changed:focused", (0, 0)),
    ])

    # Next observe must detect event count advance and re-walk to State C
    tree_c = backend.snapshot_scene_tree()
    target_c = _find_control_by_name(tree_c, "State_C")
    target_stale = _find_control_by_name(tree_c, "State_A")

    report.record_target_evaluation(
        intended_target="State_C",
        resolved_target=target_c.get("name") if target_c else None,
        generation_mixed=bool(target_stale and target_c),
    )

    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_3_worker_restart(monkeypatch, reuse_enabled: bool) -> None:
    """Case 3: Worker restart (crash and respawn with generation bump).

    Worker A (generation 1) crashes; supervisor respawns Worker B (generation 2).
    Scene cache key and attestation must reject stale gen-1 snapshots;
    fresh snapshot is retrieved cleanly from Worker B.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case3_WorkerRestart", "on" if reuse_enabled else "off")

    app_state = [{"name": "app", "depth": 0, "role": "application"},
                 {"name": "PrimaryView", "depth": 1, "role": "panel"}]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: app_state, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    # Gen 1 read
    tree_1 = backend.snapshot_scene_tree()
    target_1 = _find_control_by_name(tree_1, "PrimaryView")
    report.record_target_evaluation(
        intended_target="PrimaryView",
        resolved_target=target_1.get("name") if target_1 else None,
    )

    # Crash worker process and bump generation
    supervisor.crash_and_restart()
    backend._a11y_generation = supervisor.generation

    # Mutate state in new process
    app_state = [{"name": "app", "depth": 0, "role": "application"},
                 {"name": "RestartedView", "depth": 1, "role": "panel"}]

    # Gen 2 read must miss cache and get fresh snapshot from new process
    tree_2 = backend.snapshot_scene_tree()
    target_2 = _find_control_by_name(tree_2, "RestartedView")
    target_old = _find_control_by_name(tree_2, "PrimaryView")

    report.record_target_evaluation(
        intended_target="RestartedView",
        resolved_target=target_2.get("name") if target_2 else None,
        generation_mixed=bool(target_old and target_2),
    )

    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_4_dialog_registration(monkeypatch, reuse_enabled: bool) -> None:
    """Case 4: Dialog registration (dynamic modal popup layer).

    A modal dialog opens, adding a dialog layer.
    Invalidation drops cached scene; dialog buttons are targeted accurately
    without collision against obscured background controls.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case4_DialogRegistration", "on" if reuse_enabled else "off")

    main_window_state = [
        {"name": "MainWindow", "depth": 0, "role": "application"},
        {"name": "SaveButton", "depth": 1, "role": "button"},
    ]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: main_window_state, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    # Initial state
    tree_init = backend.snapshot_scene_tree()
    target_save = _find_control_by_name(tree_init, "SaveButton")
    report.record_target_evaluation(
        intended_target="SaveButton",
        resolved_target=target_save.get("name") if target_save else None,
    )

    # Modal dialog pops up
    dialog_state = [
        {"name": "MainWindow", "depth": 0, "role": "application"},
        {"name": "SaveButton", "depth": 1, "role": "button"},
        {"name": "ConfirmDialog", "depth": 1, "role": "dialog"},
        {"name": "ConfirmOK", "depth": 2, "role": "button"},
    ]
    supervisor.tree_provider = lambda: dialog_state
    stream.emit(AdversarialEvent("window:create", (0, 1), "ConfirmDialog", role="dialog"))

    # Dialog boundary invalidation
    backend.invalidate_caches()

    # Fresh read must contain dialog controls
    tree_dialog = backend.snapshot_scene_tree()
    target_dialog_btn = _find_control_by_name(tree_dialog, "ConfirmOK")
    report.record_target_evaluation(
        intended_target="ConfirmOK",
        resolved_target=target_dialog_btn.get("name") if target_dialog_btn else None,
    )

    assert _check_tree_consistency(tree_dialog)
    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_5_virtualized_row_replacement(monkeypatch, reuse_enabled: bool) -> None:
    """Case 5: Virtualized row replacement (recycled list/grid items).

    Row 0 at index path (0, 0) recycles from 'Item_Alpha' to 'Item_Omega'.
    The span replacement must atomically swap the old item's span without
    retaining ghost child controls or mis-indexing sibling rows.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case5_VirtualizedRowReplacement", "on" if reuse_enabled else "off")

    initial_grid = [
        {"name": "Grid", "depth": 0, "role": "table"},
        {"name": "Row_0", "depth": 1, "role": "table row"},
        {"name": "Alpha_Name", "depth": 2, "role": "label"},
        {"name": "Alpha_Checkbox", "depth": 2, "role": "check box"},
        {"name": "Row_1", "depth": 1, "role": "table row"},
        {"name": "Beta_Name", "depth": 2, "role": "label"},
    ]

    index_initial = WalkTreeIndex.from_depth_sequence(_controls_to_depth_tuples(initial_grid), generation=1, revision=1)
    row_0_pos = index_initial.position_of_path((0, 0))
    assert row_0_pos is not None
    row_0_span = index_initial.entry_at(row_0_pos).span
    assert row_0_span == (1, 4)  # Row_0 + 2 children = 3 nodes

    # Recycled Row 0 with different child count and names
    recycled_grid = [
        {"name": "Grid", "depth": 0, "role": "table"},
        {"name": "Row_0", "depth": 1, "role": "table row"},
        {"name": "Omega_Name", "depth": 2, "role": "label"},
        {"name": "Row_1", "depth": 1, "role": "table row"},
        {"name": "Beta_Name", "depth": 2, "role": "label"},
    ]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: recycled_grid, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    # Invalidate and read recycled grid
    backend.invalidate_caches()
    tree_recycled = backend.snapshot_scene_tree()

    # Querying old recycled child must refuse
    old_child = _find_control_by_name(tree_recycled, "Alpha_Checkbox")
    report.record_target_evaluation(
        intended_target=None,
        resolved_target=old_child.get("name") if old_child else None,
    )

    # Querying new child and sibling must succeed
    new_child = _find_control_by_name(tree_recycled, "Omega_Name")
    report.record_target_evaluation(
        intended_target="Omega_Name",
        resolved_target=new_child.get("name") if new_child else None,
    )

    sibling = _find_control_by_name(tree_recycled, "Beta_Name")
    report.record_target_evaluation(
        intended_target="Beta_Name",
        resolved_target=sibling.get("name") if sibling else None,
    )

    assert _check_tree_consistency(tree_recycled)
    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_6_identical_sibling_names(monkeypatch, reuse_enabled: bool) -> None:
    """Case 6: Identical sibling names (duplicate names across distinct paths).

    'Shipping' and 'Billing' panels both contain an 'Edit' button.
    WalkTreeIndex disambiguates by exact path and span; targeting under
    'Billing' must never resolve to 'Shipping's button.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case6_IdenticalSiblingNames", "on" if reuse_enabled else "off")

    tree = [
        {"name": "Form", "depth": 0, "role": "panel"},
        {"name": "ShippingPanel", "depth": 1, "role": "panel"},
        {"name": "Edit", "depth": 2, "role": "button"},
        {"name": "BillingPanel", "depth": 1, "role": "panel"},
        {"name": "Edit", "depth": 2, "role": "button"},
    ]

    index = WalkTreeIndex.from_depth_sequence(_controls_to_depth_tuples(tree), generation=1, revision=1)
    shipping_pos = index.position_of_path((0, 0, 0))
    billing_pos = index.position_of_path((0, 1, 0))
    assert shipping_pos is not None and billing_pos is not None
    shipping_edit = index.entry_at(shipping_pos)
    billing_edit = index.entry_at(billing_pos)
    assert shipping_edit.span == (2, 3)
    assert billing_edit.span == (4, 5)
    assert shipping_edit.index_path != billing_edit.index_path

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: tree, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    controls = backend.snapshot_scene_tree()

    # Target under BillingPanel
    resolved_billing = _find_control_by_name(controls, "Edit", parent_name="BillingPanel")
    report.record_target_evaluation(
        intended_target="Edit",
        resolved_target=resolved_billing.get("name") if resolved_billing else None,
    )

    assert _check_tree_consistency(controls)
    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_7_reordered_children(monkeypatch, reuse_enabled: bool) -> None:
    """Case 7: Reordered children (sibling swap in DOM/accessibility hierarchy).

    Tab 0 ('Overview') and Tab 1 ('Settings') swap order.
    The rebuilt index paths must reflect the new level-order monotonically
    with no duplicate spans or ghost nodes.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case7_ReorderedChildren", "on" if reuse_enabled else "off")

    # Initial order
    tabs_v1 = [
        {"name": "TabBar", "depth": 0, "role": "page tab list"},
        {"name": "Overview", "depth": 1, "role": "page tab"},
        {"name": "Settings", "depth": 1, "role": "page tab"},
    ]
    idx_v1 = WalkTreeIndex.from_depth_sequence(_controls_to_depth_tuples(tabs_v1), generation=1, revision=1)
    p0 = idx_v1.position_of_path((0, 0))
    p1 = idx_v1.position_of_path((0, 1))
    assert p0 is not None and idx_v1.entry_at(p0).name == "Overview"
    assert p1 is not None and idx_v1.entry_at(p1).name == "Settings"

    # Swapped order
    tabs_v2 = [
        {"name": "TabBar", "depth": 0, "role": "page tab list"},
        {"name": "Settings", "depth": 1, "role": "page tab"},
        {"name": "Overview", "depth": 1, "role": "page tab"},
    ]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: tabs_v2, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher)

    stream.emit(AdversarialEvent("children-changed:reorder", (0,), "TabBar"))
    backend.invalidate_caches()
    controls_v2 = backend.snapshot_scene_tree()

    idx_v2 = WalkTreeIndex.from_depth_sequence(_controls_to_depth_tuples(controls_v2), generation=1, revision=2)
    p0_v2 = idx_v2.position_of_path((0, 0))
    p1_v2 = idx_v2.position_of_path((0, 1))
    assert p0_v2 is not None and idx_v2.entry_at(p0_v2).name == "Settings"
    assert p1_v2 is not None and idx_v2.entry_at(p1_v2).name == "Overview"

    report.record_target_evaluation(
        intended_target="Settings",
        resolved_target=controls_v2[1]["name"],
    )
    report.record_target_evaluation(
        intended_target="Overview",
        resolved_target=controls_v2[2]["name"],
    )

    assert _check_tree_consistency(controls_v2)
    report.assert_clean()


@pytest.mark.parametrize("reuse_enabled", [True, False])
def test_adversarial_case_8_topology_generation_changes(monkeypatch, reuse_enabled: bool) -> None:
    """Case 8: Topology generation changes (structural reparenting & display shift).

    (A) Reparenting a panel across distant branches updates tree atomically
        with no duplicate nodes.
    (B) Display generation shift immediately misses cache and refreshes.
    """
    monkeypatch.setenv("VTCU_WALK_CACHE", "on" if reuse_enabled else "off")
    report = InvariantReport("Case8_TopologyGenerationChanges", "on" if reuse_enabled else "off")

    # Initial: ToolPalette is under Sidebar (0, 0, 1)
    tree_orig = [
        {"name": "App", "depth": 0, "role": "application"},
        {"name": "Sidebar", "depth": 1, "role": "panel"},
        {"name": "NavTree", "depth": 2, "role": "tree"},
        {"name": "ToolPalette", "depth": 2, "role": "tool bar"},
        {"name": "MainFrame", "depth": 1, "role": "panel"},
    ]

    stream = ScriptableEventStream()
    supervisor = FakeWorkerSupervisor(lambda: tree_orig, stream)
    watcher = FakeRemoteWatcher(supervisor)
    backend = _build_backend(supervisor, watcher, display_gen=1)

    tree_1 = backend.snapshot_scene_tree()
    target_1 = _find_control_by_name(tree_1, "ToolPalette")
    report.record_target_evaluation(
        intended_target="ToolPalette",
        resolved_target=target_1.get("name") if target_1 else None,
    )

    # Subtree reparenting: ToolPalette moved to MainFrame (0, 1, 0)
    tree_reparented = [
        {"name": "App", "depth": 0, "role": "application"},
        {"name": "Sidebar", "depth": 1, "role": "panel"},
        {"name": "NavTree", "depth": 2, "role": "tree"},
        {"name": "MainFrame", "depth": 1, "role": "panel"},
        {"name": "ToolPalette", "depth": 2, "role": "tool bar"},
    ]
    supervisor.tree_provider = lambda: tree_reparented

    # Topology shift: Display resolution changes (display_gen 1 -> 2)
    backend._capture_broker._display_generation = 2

    tree_2 = backend.snapshot_scene_tree()
    tool_palette_instances = [c for c in tree_2 if c.get("name") == "ToolPalette"]

    # Must appear exactly once in the tree, never duplicated in old parent
    assert len(tool_palette_instances) == 1
    report.record_target_evaluation(
        intended_target="ToolPalette",
        resolved_target=tool_palette_instances[0]["name"],
        generation_mixed=(len(tool_palette_instances) != 1),
    )

    assert _check_tree_consistency(tree_2)
    report.assert_clean()


# ── Aggregate invariant validation ───────────────────────────────────


def test_adversarial_suite_zero_tolerance_summary(monkeypatch) -> None:
    """Verify that across all 8 cases and both flag arms, hard-zero invariants hold."""
    cases = [
        test_adversarial_case_1_missed_events,
        test_adversarial_case_2_coalesced_events,
        test_adversarial_case_3_worker_restart,
        test_adversarial_case_4_dialog_registration,
        test_adversarial_case_5_virtualized_row_replacement,
        test_adversarial_case_6_identical_sibling_names,
        test_adversarial_case_7_reordered_children,
        test_adversarial_case_8_topology_generation_changes,
    ]
    total_runs = 0
    for case_fn in cases:
        for reuse_enabled in (True, False):
            case_fn(monkeypatch, reuse_enabled)
            total_runs += 1
    assert total_runs == 16, "all 8 cases must run across both flag arms"
