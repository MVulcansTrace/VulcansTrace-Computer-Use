"""Session fan-out — concurrent scenario runs over supervisor slots (L6).

The coordinator exposes multiple logical sessions, but each mutating
session maps to exactly one isolated worker slot (L6.D): assignments are
batched into **waves**, and a wave never places two assignments on one
slot — exclusive ownership is enforced by assignment, not by locking.
Multiple identities on one physical desktop are never advertised as
isolation (L6.D).

Two artifacts, kept strictly separate:

* **Merged campaign report** — one campaign-style report whose rows carry
  ``worker`` provenance (the slot that ran them) plus per-row timing.
  Per-scenario outcomes are identical in shape to serial campaign rows.
* **``parallel_scenario_throughput``** — a separate report (scenarios/min
  for the batch and per slot); it never perturbs the seven core
  navigation metrics.

The coordinator drives payloads through ``Supervisor.run_payload`` (the
fail-closed path), so every run passes the lease gate before
dispatch.  The campaign runner itself stays sequential per subprocess —
the pinned serial baselines are untouched.
"""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

from .contracts import WorkerLease, WorkerRefusal
from .supervisor import Supervisor

#: Schema id for the throughput report (registry §6.9).
THROUGHPUT_SCHEMA = "vt.l6.parallel_scenario_throughput/1"


@dataclass
class Assignment:
    """One scenario run mapped to one worker slot."""

    scenario: str
    slot_id: str
    argv: Sequence[str]
    extra_env: Dict[str, str] = field(default_factory=dict)
    timeout: float = 300.0
    ttl: float = 600.0
    wall_limit: float = 900.0


@dataclass
class RunRecord:
    """One assignment's outcome, with worker provenance."""

    scenario: str
    slot_id: str
    outcome: str = "failed"  # passed | failed | refused | crashed
    returncode: Optional[int] = None
    duration_s: float = 0.0
    note: str = ""
    refusal: Optional[Dict[str, object]] = None

    def _refused(self, stage: str, refusal: WorkerRefusal) -> None:
        self.outcome = "refused"
        self.refusal = refusal.to_dict()
        self.note = f"{stage} refused: {refusal.reason}"
        if refusal.finalization is None:
            self.note += "; finalization not recorded"
        elif refusal.finalization:
            self.note += "; finishing failed: " + ", ".join(f["step"] for f in refusal.finalization)

    def to_dict(self) -> Dict[str, object]:
        return {
            "scenario": self.scenario,
            "worker": self.slot_id,
            "outcome": self.outcome,
            "returncode": self.returncode,
            "duration_s": round(self.duration_s, 2),
            "note": self.note,
            "refusal": self.refusal,
        }


@dataclass
class FanoutResult:
    """The batch outcome: merged rows + throughput accounting."""

    rows: List[RunRecord] = field(default_factory=list)
    batch_wall_s: float = 0.0
    waves: int = 0

    @property
    def passed(self) -> int:
        return sum(1 for r in self.rows if r.outcome == "passed")

    @property
    def failed(self) -> int:
        return sum(1 for r in self.rows if r.outcome in ("failed", "crashed", "refused"))

    def throughput_report(self, *, started_wall: float) -> Dict[str, object]:
        """The separate throughput report (never the core metrics)."""
        completed = sum(1 for r in self.rows if r.outcome in ("passed", "failed", "crashed"))
        minutes = self.batch_wall_s / 60.0 if self.batch_wall_s > 0 else 0.0
        per_slot: Dict[str, Dict[str, object]] = {}
        for row in self.rows:
            slot = per_slot.setdefault(
                row.slot_id,
                {"runs": 0, "passed": 0, "scenario_seconds": 0.0},
            )
            slot["runs"] += 1
            if row.outcome == "passed":
                slot["passed"] += 1
            slot["scenario_seconds"] = round(
                float(slot["scenario_seconds"]) + row.duration_s, 2
            )
        return {
            "schema": THROUGHPUT_SCHEMA,
            "started_wall": started_wall,
            "batch_wall_s": round(self.batch_wall_s, 2),
            "waves": self.waves,
            "assignments": len(self.rows),
            "scenarios_completed": completed,
            "scenarios_per_min": round(completed / minutes, 3) if minutes else 0.0,
            "per_slot": per_slot,
        }

    def merged_report(self, *, started_wall: float, host: str = "") -> Dict[str, object]:
        """Campaign-style report with per-row worker provenance."""
        return {
            "campaign_id": "l6_fanout",
            "version": 1,
            "executor": "fanout",
            "host": host,
            "started_at": started_wall,
            "scenarios_total": len(self.rows),
            "runs": [row.to_dict() for row in self.rows],
            "summary": {
                "total_runs": len(self.rows),
                "passed_runs": self.passed,
                "failed_runs": self.failed,
                "waves": self.waves,
                "batch_wall_s": round(self.batch_wall_s, 2),
            },
        }


class FanoutCoordinator:
    """Runs assignments in waves over a supervisor's worker slots."""

    def __init__(
        self,
        supervisor: Supervisor,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._supervisor = supervisor
        self._clock = clock
        self._wall_clock = wall_clock

    @staticmethod
    def plan_waves(assignments: Sequence[Assignment]) -> List[List[Assignment]]:
        """Split assignments into waves; a wave never doubles up a slot.

        Order is preserved: each assignment lands in the earliest wave
        where its slot is free.  This is the L6.D guarantee — at most one
        mutating session per physical desktop at any moment.
        """
        waves: List[List[Assignment]] = []
        for assignment in assignments:
            placed = False
            for wave in waves:
                if all(existing.slot_id != assignment.slot_id for existing in wave):
                    wave.append(assignment)
                    placed = True
                    break
            if not placed:
                waves.append([assignment])
        return waves

    def run_batch(self, assignments: Sequence[Assignment]) -> FanoutResult:
        """Run every assignment, wave by wave, concurrently within a wave."""
        if not assignments:
            raise ValueError("fan-out batch needs at least one assignment")
        slot_ids = {a.slot_id for a in assignments}
        known = {s["slot_id"] for s in self._supervisor.slot_states()}
        unknown = slot_ids - known
        if unknown:
            raise ValueError(f"assignments name unknown slots: {sorted(unknown)}")

        result = FanoutResult()
        batch_start = self._clock()
        for wave in self.plan_waves(assignments):
            result.waves += 1
            threads = [
                threading.Thread(target=self._run_one, args=(assignment, result))
                for assignment in wave
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        result.batch_wall_s = self._clock() - batch_start
        return result

    def _run_one(self, assignment: Assignment, result: FanoutResult) -> None:
        """Claim the slot, run the payload through the gate, release."""
        record = RunRecord(scenario=assignment.scenario, slot_id=assignment.slot_id)
        started = self._clock()
        try:
            lease = self._supervisor.claim(
                assignment.slot_id, ttl=assignment.ttl, wall_limit=assignment.wall_limit
            )
            if isinstance(lease, WorkerRefusal):
                record._refused("claim", lease)
                return
            try:
                payload = self._supervisor.run_payload(
                    lease,
                    assignment.argv,
                    timeout=assignment.timeout,
                    extra_env=dict(assignment.extra_env),
                )
            finally:
                self._supervisor.release(lease)
            if isinstance(payload, WorkerRefusal):
                record._refused("dispatch", payload)
                return
            if isinstance(payload, subprocess.TimeoutExpired):
                record.outcome = "crashed"
                record.note = "payload timed out"
                return
            record.returncode = payload.returncode
            record.outcome = "passed" if payload.returncode == 0 else "failed"
            if payload.returncode != 0:
                record.note = f"payload exited {payload.returncode}"
        except Exception as exc:  # coordinator must never take a sibling down
            record.outcome = "crashed"
            record.note = f"{type(exc).__name__}: {exc}"
        finally:
            record.duration_s = self._clock() - started
            result.rows.append(record)
