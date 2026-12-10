"""Benchmark runner: execute tasks, evaluate outcomes, score results."""

from __future__ import annotations

import copy
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .task_schema import BenchmarkTask
from .evaluators import EvaluationResult, run_evaluator
from ..platform.authority import requires_mode


@dataclass(frozen=True)
class BenchmarkResult:
    """Scored outcome of one benchmark task execution."""

    task_id: str
    task_version: int
    status: str  # "passed" | "failed" | "error" | "timeout"
    score: float
    elapsed: float
    evaluator_verdict: Dict[str, Any]
    perform_result: Optional[Dict[str, Any]] = None
    revision_before: int = 0
    revision_after: int = 0
    setup_results: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_version": self.task_version,
            "status": self.status,
            "score": self.score,
            "elapsed": round(self.elapsed, 3),
            "evaluator_verdict": self.evaluator_verdict,
            "perform_result": self.perform_result,
            "revision_before": self.revision_before,
            "revision_after": self.revision_after,
            "setup_results": self.setup_results,
            "error": self.error,
            "timestamp": self.timestamp,
        }


def run_benchmark(
    task: BenchmarkTask,
    session: Any,
    *,
    output_dir: Optional[Path] = None,
) -> BenchmarkResult:
    """Execute one benchmark task against a live DesktopSession.

    Orchestrates: observe → execute plan → evaluate → score.
    The evaluator reads the live scene (not agent claims).

    Args:
        task: The benchmark task definition.
        session: A DesktopSession (or compatible) with observe() and
            process(). Effects go through process(): a direct act() or
            perform() call runs with no operation grant and is refused.
        output_dir: Optional directory to write the result JSON.

    Returns:
        BenchmarkResult with status, score, evaluator verdict, and trajectory.
    """
    started = time.monotonic()
    deadline = started + float(task.timeout)
    revision_before = 0
    revision_after = 0
    perform_result: Optional[Dict[str, Any]] = None
    setup_results: List[Dict[str, Any]] = []

    try:
        # 1. Validate declared environment preconditions.
        mismatches = {
            key: {"expected": str(expected), "actual": os.environ.get(key)}
            for key, expected in task.environment.items()
            if os.environ.get(key) != str(expected)
        }
        if mismatches:
            raise RuntimeError(
                f"benchmark environment preconditions not met: {mismatches}"
            )

        # 2. Execute deterministic setup before taking the scoring baseline.
        for index, setup in enumerate(task.setup):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timeout before setup step {index}")
            if "command" in setup:
                setup_result = _admitted(session, dict(setup))
            elif "type" in setup:
                setup_result = _admitted(
                    session, {"command": "act", "action": dict(setup)}
                )
            else:
                raise ValueError(
                    f"setup step {index} requires a session command or action type"
                )
            if not isinstance(setup_result, dict):
                raise RuntimeError(f"setup step {index} returned no receipt")
            if setup_result.get("outcome") in {"unknown", "indeterminate"}:
                raise RuntimeError(
                    f"setup step {index} has uncertain mutation outcome"
                )
            setup_results.append(setup_result)
            if setup_result.get("status") not in {
                "ok", "noop", "verified", "applied",
            }:
                raise RuntimeError(
                    f"setup step {index} failed: {setup_result.get('error') or setup_result}"
                )

        if time.monotonic() >= deadline:
            raise TimeoutError("timeout during benchmark setup")

        # 3. Establish the baseline after setup. A DesktopSession may reuse
        # its retained scene only when latest_state explicitly certifies that
        # the full snapshot belongs to this process and is still current.
        # Otherwise capture afresh. This removes redundant multi-second Linux
        # tree walks without weakening the transition proof.
        before_scene = _current_scene(session)
        if before_scene is None:
            pre_obs = session.observe(label="bench_pre_task")
            before_scene = copy.deepcopy(_load_scene(pre_obs))
        if not isinstance(before_scene, dict):
            raise RuntimeError("benchmark baseline observation has no readable scene")
        revision_before = getattr(session, "_scene_revision", 0)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timeout before perform dispatch")

        # 4. Execute under perform's cooperative deadline. A session that
        # lacks budget support is not benchmark-compatible and fails closed.
        perform_result = _admitted(session, {
            "command": "perform",
            "plan": task.plan,
            "budget": {"deadline_seconds": remaining},
        })
        if time.monotonic() >= deadline or perform_result.get("status") == "budget_exhausted":
            raise TimeoutError("benchmark task deadline exhausted")

        # 5. A verified perform normally ends in an authoritative post-action
        # observation. Reuse it only under the same explicit freshness gate;
        # otherwise capture a new final scene.
        scene = _current_scene(session)
        if scene is None:
            post_obs = session.observe(label="bench_post_task")
            scene = _load_scene(post_obs)
        if not isinstance(scene, dict):
            raise RuntimeError("benchmark final observation has no readable scene")

        revision_after = getattr(session, "_scene_revision", revision_before)
        if time.monotonic() >= deadline:
            raise TimeoutError("benchmark deadline exhausted during evaluation capture")

        # 6. A benchmark cannot pass unless the plan proved its postconditions.
        if perform_result.get("status") != "verified":
            result = BenchmarkResult(
                task_id=task.id,
                task_version=task.version,
                status="failed",
                score=0.0,
                elapsed=time.monotonic() - started,
                evaluator_verdict={"passed": False, "reason": "perform plan did not verify"},
                perform_result=perform_result,
                revision_before=revision_before,
                revision_after=revision_after,
                setup_results=setup_results,
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
        else:
            # 7. Run the evaluator against desktop-owned before/after state.
            eval_kwargs = dict(task.evaluator_args)
            eval_kwargs["before_scene"] = before_scene
            if task.evaluator == "tree_changed":
                eval_kwargs["revision_before"] = revision_before
                eval_kwargs["revision_after"] = revision_after

            verdict = run_evaluator(task.evaluator, scene, **eval_kwargs)
            if time.monotonic() >= deadline:
                raise TimeoutError("benchmark deadline exhausted during evaluator")
            elapsed = time.monotonic() - started
            status = "passed" if verdict.passed else "failed"

            result = BenchmarkResult(
                task_id=task.id,
                task_version=task.version,
                status=status,
                score=verdict.score,
                elapsed=elapsed,
                evaluator_verdict=verdict.to_dict(),
                perform_result=perform_result,
                revision_before=revision_before,
                revision_after=revision_after,
                setup_results=setup_results,
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )

    except Exception as exc:
        elapsed = time.monotonic() - started
        is_timeout = isinstance(exc, TimeoutError)
        result = BenchmarkResult(
            task_id=task.id,
            task_version=task.version,
            status="timeout" if is_timeout else "error",
            score=0.0,
            elapsed=elapsed,
            evaluator_verdict={"passed": False, "error": str(exc)},
            perform_result=perform_result,
            revision_before=revision_before,
            revision_after=revision_after,
            setup_results=setup_results,
            error=f"{type(exc).__name__}: {exc}",
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    # 6. Optionally write result to disk
    if output_dir is not None:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        result_path = output_dir / f"{task.id}.json"
        result_path.write_text(json.dumps(result.to_dict(), indent=2, default=str))

    return result


def _admitted(session: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """Send one request through the session's admitted entry point.

    The benchmark runner is the caller: an effectful command carries the
    explicit best_effort mode, a read carries none.
    """
    if requires_mode(str(request.get("command") or ""), request):
        request.setdefault("mode", "best_effort")
    return session.process(request)


def run_benchmark_suite(
    tasks: List[BenchmarkTask],
    session: Any,
    *,
    output_dir: Optional[Path] = None,
    reset: Optional[Callable[[Any, BenchmarkTask], None]] = None,
) -> List[BenchmarkResult]:
    """Execute a suite of benchmark tasks sequentially.

    Returns a list of BenchmarkResult, one per task.
    """
    if len(tasks) > 1 and reset is None:
        raise ValueError(
            "multi-task benchmark suites require a reset(session, task) "
            "callback so tasks cannot inherit desktop state"
        )
    results: List[BenchmarkResult] = []
    for task in tasks:
        if reset is not None:
            reset(session, task)
        result = run_benchmark(task, session, output_dir=output_dir)
        results.append(result)
    return results


def _load_scene(observation: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Load the scene graph from an observation result.

    The observation may carry scene as a dict (inline) or a file path.
    """
    scene = observation.get("scene")
    if scene is None:
        return None
    if isinstance(scene, dict):
        return scene
    if isinstance(scene, str):
        try:
            return json.loads(Path(scene).read_text())
        except Exception:
            return None
    return None


def _current_scene(session: Any) -> Optional[Dict[str, Any]]:
    """Return a copy of a provider-certified current retained scene."""
    latest_state = getattr(session, "latest_state", None)
    scene = getattr(session, "scene", None)
    if not callable(latest_state) or not isinstance(scene, dict):
        return None
    try:
        status = latest_state()
    except Exception:
        return None
    if not isinstance(status, dict) or status.get("snapshot_current") is not True:
        return None
    return copy.deepcopy(scene)
