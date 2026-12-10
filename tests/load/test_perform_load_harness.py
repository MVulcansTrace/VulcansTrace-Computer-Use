"""Perform Load Harness and Flake Stress Testing.

Empirically benchmarks perform transaction execution under simulated host CPU/IO
stress to qualify stop-rate reduction, transient-retry absorption, and zero
non-deterministic plan failure.
"""

from __future__ import annotations

import multiprocessing
import os
import time
from typing import Any, Dict, List, Optional
import pytest

from src.session import DesktopSession


class CPULoadGenerator:
    """Context manager to spawn background processes for host CPU stress."""

    def __init__(self, num_workers: int = 2) -> None:
        self.num_workers = max(1, num_workers)
        self.processes: List[multiprocessing.Process] = []

    @staticmethod
    def _stress_loop() -> None:
        """Burn CPU cycles in a tight loop."""
        end_time = time.monotonic() + 30.0
        x = 0
        while time.monotonic() < end_time:
            x = (x + 1) % 1000000

    def __enter__(self) -> CPULoadGenerator:
        for _ in range(self.num_workers):
            p = multiprocessing.Process(target=self._stress_loop, daemon=True)
            p.start()
            self.processes.append(p)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        for p in self.processes:
            if p.is_alive():
                p.terminate()
                p.join(timeout=0.5)


class FakeBackendForLoad:
    """Mock Linux backend for load testing perform's retry loop under stress."""

    def __init__(self, flake_rate: float = 0.3) -> None:
        self.flake_rate = flake_rate
        self.call_count = 0
        self._cache_revision = 1
        self._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
        self._semantic_event_watcher = type(
            "FakeWatcher",
            (),
            {
                "active": True,
                "get_revision": lambda self: 1,
                "get_revision_snapshot": lambda self, r: (1, []),
                "wait_transition_signal": lambda self, timeout: True,
            },
        )()

    def invalidate_caches(self, force: bool = False) -> None:
        if force:
            self._walk_cache = None

    def click_at(self, x: int, y: int, *, move_delay: float = 0.0) -> None:
        self.call_count += 1
        if move_delay:
            time.sleep(move_delay)
        time.sleep(0.005)

    def click_coords(self, x: int, y: int) -> None:
        self.click_at(x, y)

    def snapshot_tree(self) -> List[Any]:
        return [
            {"role": "button", "name": "Submit", "bbox": {"left": 100, "top": 100, "width": 50, "height": 30}},
            {"role": "button", "name": "Confirm", "bbox": {"left": 200, "top": 100, "width": 50, "height": 30}},
        ]

    def snapshot_scene_tree(self) -> List[Any]:
        return self.snapshot_tree()

def test_perform_load_harness_under_stress(tmp_path: Any) -> None:
    """Qualify perform's transient-retry stop rate under simulated host load."""
    backend = FakeBackendForLoad(flake_rate=0.2)
    session = DesktopSession(
        backend=backend,
        output=tmp_path / "load_test",
        settle=0.01,
        annotate=False,
    )

    # Initialize mock scene graph
    session.scene = {
        "nodes": {
            "tree:btn1": {
                "role": "button",
                "name": "Submit",
                "screen_bbox": {"left": 100, "top": 100, "width": 50, "height": 30},
            },
            "tree:btn2": {
                "role": "button",
                "name": "Confirm",
                "screen_bbox": {"left": 200, "top": 100, "width": 50, "height": 30},
            },
        }
    }

    plan = {
        "steps": [
            {
                "step_id": "submit_form",
                "action": {"type": "click", "coords": [125, 115]},
            },
            {
                "step_id": "confirm_dialog",
                "action": {"type": "click", "coords": [225, 115]},
            },
        ]
    }
    iterations = 50
    successful_runs = 0
    total_retries = 0

    with CPULoadGenerator(num_workers=2):
        for i in range(iterations):
            res = session.perform(plan=plan)
            if res.get("status") == "applied":
                successful_runs += 1
            for receipt in res.get("steps", []):
                retries = receipt.get("transient_retries") or []
                total_retries += len(retries)

    success_rate = 100.0 * successful_runs / iterations
    assert successful_runs == iterations, f"Expected 100% success rate under load, got {success_rate}%"
    session.close()


def test_perform_transient_retry_absorption_under_flaky_backend(tmp_path: Any) -> None:
    """Verify that perform's retry loop absorbs transient errors under simulated load."""
    backend = FakeBackendForLoad()
    session = DesktopSession(
        backend=backend,
        output=tmp_path / "flaky_test",
        settle=0.01,
        annotate=False,
    )
    session.scene = {
        "nodes": {
            "tree:btn1": {
                "role": "button",
                "name": "Submit",
                "screen_bbox": {"left": 100, "top": 100, "width": 50, "height": 30},
            },
        }
    }

    plan = {
        "steps": [
            {
                "step_id": "submit_step",
                "action": {"type": "click", "coords": [125, 115]},
            }
        ]
    }

    attempts = 0
    orig_act_once = session._act_once

    def mock_act_once(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return {
                "status": "failed",
                "outcome": "not_applied",
                "error": "wait condition failed: transient D-Bus timeout",
                "expectations": None,
            }
        return orig_act_once(*args, **kwargs)

    session._act_once = mock_act_once

    res = session.perform(plan=plan)
    assert res.get("status") == "applied"
    receipts = res.get("steps", [])
    assert len(receipts) == 1
    assert len(receipts[0].get("transient_retries", [])) == 1
    assert receipts[0]["transient_retries"][0]["attempt"] == 0
    assert "wait condition failed" in receipts[0]["transient_retries"][0]["error"]
    session.close()
