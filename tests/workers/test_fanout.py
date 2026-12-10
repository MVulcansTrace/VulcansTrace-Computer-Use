"""L6 — Fan-out coordinator unit tests.

Wave planning (one mutating session per slot, L6.D), concurrent wave
execution, crash isolation between slots, and the two strictly-separated
report shapes (merged campaign report + parallel_scenario_throughput).
Driven by a fake supervisor; live evidence is the proof driver.
"""

from __future__ import annotations

import subprocess
import time
from typing import Dict, List, Optional, Sequence

import pytest

from src.workers.contracts import WorkerLease, WorkerRefusal, WorkerRefusalReason
from src.workers.fanout import (
    THROUGHPUT_SCHEMA,
    Assignment,
    FanoutCoordinator,
    FanoutResult,
    RunRecord,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSupervisor:
    """Minimal supervisor stand-in for coordinator tests."""

    def __init__(self, slots: Sequence[str], *, fail_slots: Optional[set] = None):
        self._slots = list(slots)
        self._fail_slots = fail_slots or set()
        self.active: Dict[str, int] = {}
        self.max_concurrent_per_slot: Dict[str, int] = {s: 0 for s in slots}
        self.overlap_observed = False
        self.run_delay = 0.0

    def slot_states(self) -> List[Dict[str, object]]:
        return [{"slot_id": s} for s in self._slots]

    def claim(self, slot_id: str, *, ttl: float = 300.0, wall_limit: float = 1800.0):
        if slot_id in self._fail_slots:
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail="fake refusal",
            )
        self.active[slot_id] = self.active.get(slot_id, 0) + 1
        if self.active[slot_id] > 1:
            self.overlap_observed = True
        self.max_concurrent_per_slot[slot_id] = max(
            self.max_concurrent_per_slot[slot_id], self.active[slot_id]
        )
        return WorkerLease(
            lease_id="ab" * 16,
            slot_id=slot_id,
            generation=0,
            issued_at=0.0,
            renewed_at=0.0,
            expires_at=1e9,
        )

    def run_payload(self, lease, argv, *, timeout, extra_env=None):
        if self.run_delay:
            time.sleep(self.run_delay)
        argv = list(argv)
        if argv and argv[0] == "exit-1":
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        if argv and argv[0] == "boom":
            raise RuntimeError("payload exploded")
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

    def release(self, lease) -> bool:
        if lease.slot_id in self.active:
            self.active[lease.slot_id] = max(0, self.active[lease.slot_id] - 1)
        return True


def _assignment(scenario: str, slot: str, cmd: str = "ok") -> Assignment:
    return Assignment(scenario=scenario, slot_id=slot, argv=[cmd])


def _coordinator(sup: FakeSupervisor) -> tuple:
    clock = FakeClock()
    wall = FakeClock()
    return FanoutCoordinator(sup, clock=clock, wall_clock=wall), clock, wall


# ── Wave planning ──────────────────────────────────────────────────────────

class TestPlanWaves:
    def test_distinct_slots_one_wave(self):
        waves = FanoutCoordinator.plan_waves([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-2"),
            _assignment("c", "slot-3"),
        ])
        assert len(waves) == 1
        assert [a.scenario for a in waves[0]] == ["a", "b", "c"]

    def test_same_slot_serializes_across_waves(self):
        waves = FanoutCoordinator.plan_waves([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-1"),
            _assignment("c", "slot-1"),
        ])
        assert len(waves) == 3
        assert all(len(wave) == 1 for wave in waves)

    def test_mixed_placement_preserves_order(self):
        waves = FanoutCoordinator.plan_waves([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-1"),
            _assignment("c", "slot-2"),
            _assignment("d", "slot-1"),
        ])
        # a+c share wave 1; b joins wave 2; d joins wave 3.
        assert [[a.scenario for a in wave] for wave in waves] == [
            ["a", "c"], ["b"], ["d"]
        ]

    def test_no_wave_doubles_up_a_slot(self):
        assignments = [_assignment(f"s{i}", f"slot-{i % 3}") for i in range(9)]
        for wave in FanoutCoordinator.plan_waves(assignments):
            slots = [a.slot_id for a in wave]
            assert len(slots) == len(set(slots))


# ── Batch execution ────────────────────────────────────────────────────────

class TestRunBatch:
    def test_all_pass(self):
        sup = FakeSupervisor(["slot-1", "slot-2"])
        coord, clock, _ = _coordinator(sup)
        result = coord.run_batch([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-2"),
        ])
        assert result.passed == 2
        assert result.failed == 0
        assert result.waves == 1

    def test_rows_carry_worker_provenance(self):
        sup = FakeSupervisor(["slot-1"])
        coord, *_ = _coordinator(sup)
        result = coord.run_batch([_assignment("a", "slot-1")])
        row = result.rows[0]
        assert row.slot_id == "slot-1"
        assert row.outcome == "passed"
        assert row.to_dict()["worker"] == "slot-1"

    def test_failing_payload_recorded_not_raised(self):
        sup = FakeSupervisor(["slot-1"])
        coord, *_ = _coordinator(sup)
        result = coord.run_batch([_assignment("a", "slot-1", cmd="exit-1")])
        assert result.rows[0].outcome == "failed"
        assert result.rows[0].returncode == 1

    def test_crash_isolated_from_siblings(self):
        sup = FakeSupervisor(["slot-1", "slot-2"])
        coord, *_ = _coordinator(sup)
        result = coord.run_batch([
            _assignment("boom", "slot-1", cmd="boom"),
            _assignment("fine", "slot-2"),
        ])
        by_scenario = {r.scenario: r for r in result.rows}
        assert by_scenario["boom"].outcome == "crashed"
        assert "RuntimeError" in by_scenario["boom"].note
        assert by_scenario["fine"].outcome == "passed"

    def test_claim_refusal_recorded(self):
        sup = FakeSupervisor(["slot-1", "slot-2"], fail_slots={"slot-1"})
        coord, *_ = _coordinator(sup)
        result = coord.run_batch([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-2"),
        ])
        by_scenario = {r.scenario: r for r in result.rows}
        assert by_scenario["a"].outcome == "refused"
        assert by_scenario["a"].refusal["reason"] == "isolation_unproven"
        assert by_scenario["b"].outcome == "passed"

    def test_waves_serialized_slots_run_in_order(self):
        sup = FakeSupervisor(["slot-1", "slot-2"])
        sup.run_delay = 0.05
        coord, *_ = _coordinator(sup)
        result = coord.run_batch([
            _assignment("a", "slot-1"),
            _assignment("b", "slot-2"),
            _assignment("c", "slot-1"),
        ])
        assert result.waves == 2
        assert result.passed == 3
        # No slot ever held two concurrent leases.
        assert all(v <= 1 for v in sup.max_concurrent_per_slot.values())
        assert sup.overlap_observed is False

    def test_unknown_slot_refused_upfront(self):
        sup = FakeSupervisor(["slot-1"])
        coord, *_ = _coordinator(sup)
        with pytest.raises(ValueError, match="unknown slots"):
            coord.run_batch([_assignment("a", "slot-9")])

    def test_empty_batch_refused(self):
        sup = FakeSupervisor(["slot-1"])
        coord, *_ = _coordinator(sup)
        with pytest.raises(ValueError, match="at least one"):
            coord.run_batch([])


def test_dispatch_finishing_failure_is_not_counted_as_a_completed_scenario(monkeypatch):
    sup = FakeSupervisor(["slot-1"])
    entry = {"step": "command_close", "outcome": "may_have_applied", "error": "RuntimeError", "errno": None}
    refusal = WorkerRefusal("isolation_unproven", "slot-1", finalization=[entry])
    monkeypatch.setattr(sup, "run_payload", lambda *args, **kwargs: refusal)
    coord, *_ = _coordinator(sup)
    result = coord.run_batch([_assignment("a", "slot-1")])
    [row] = result.merged_report(started_wall=0)["runs"]
    assert row["outcome"] == "refused" and row["refusal"]["finalization"] == [entry]
    assert "command_close" in row["note"] and row["returncode"] is None
    assert result.throughput_report(started_wall=0)["scenarios_completed"] == 0


# ── Reports ────────────────────────────────────────────────────────────────

class TestReports:
    def _result(self) -> FanoutResult:
        return FanoutResult(
            rows=[
                RunRecord(scenario="a", slot_id="slot-1", outcome="passed", duration_s=40.0),
                RunRecord(scenario="b", slot_id="slot-2", outcome="passed", duration_s=38.0),
                RunRecord(scenario="c", slot_id="slot-1", outcome="failed", duration_s=10.0),
            ],
            batch_wall_s=80.0,
            waves=2,
        )

    def test_throughput_report_shape(self):
        report = self._result().throughput_report(started_wall=1000.0)
        assert report["schema"] == THROUGHPUT_SCHEMA
        assert report["assignments"] == 3
        assert report["scenarios_completed"] == 3
        # 3 scenarios / (80/60 min) = 2.25 per minute
        assert report["scenarios_per_min"] == 2.25
        assert report["waves"] == 2
        assert report["per_slot"]["slot-1"]["runs"] == 2
        assert report["per_slot"]["slot-1"]["passed"] == 1
        assert report["per_slot"]["slot-2"]["passed"] == 1

    def test_merged_report_shape(self):
        report = self._result().merged_report(started_wall=1000.0, host="test-host")
        assert report["executor"] == "fanout"
        assert report["summary"]["passed_runs"] == 2
        assert report["summary"]["failed_runs"] == 1
        assert report["summary"]["waves"] == 2
        for row in report["runs"]:
            assert "worker" in row
            assert row["worker"] in ("slot-1", "slot-2")

    def test_reports_strictly_separate(self):
        result = self._result()
        throughput = result.throughput_report(started_wall=1000.0)
        merged = result.merged_report(started_wall=1000.0)
        # Throughput never carries per-scenario outcomes; merged never
        # carries the throughput headline.
        assert "scenarios_per_min" not in merged["summary"]
        assert "runs" not in throughput

    def test_empty_batch_wall_avoids_division_by_zero(self):
        result = FanoutResult(rows=[], batch_wall_s=0.0, waves=0)
        report = result.throughput_report(started_wall=0.0)
        assert report["scenarios_per_min"] == 0.0
