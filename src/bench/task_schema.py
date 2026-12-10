"""Benchmark task schema and registry for VulcansTrace Bench."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


_SUPPORTED_EXPECTATIONS = frozenset({
    "focus",
    "window_opened",
    "window_closed",
    "dialog_opened",
    "popup_opened",
    "popup_closed",
    "control_added",
    "control_removed",
    "text_added",
    "text_removed",
    "state",
})


@dataclass(frozen=True)
class BenchmarkTask:
    """One versioned, deterministic desktop evaluation unit.

    Each task defines a perform plan to execute and an evaluator function
    that reads application/desktop-owned state to determine success.
    """

    id: str
    version: int
    description: str
    plan: Dict[str, Any]
    evaluator: str
    timeout: float = 30.0
    risk: str = "low"
    environment: Dict[str, Any] = field(default_factory=dict)
    setup: List[Dict[str, Any]] = field(default_factory=list)
    evaluator_args: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.id or not isinstance(self.id, str):
            raise ValueError("task id must be a non-empty string")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("task version must be a positive int")
        if not isinstance(self.plan, dict) or not self.plan.get("steps"):
            raise ValueError("task plan must have non-empty 'steps'")
        from ..session_perform import _validate_plan
        _validate_plan(self.plan)
        if not self.evaluator or not isinstance(self.evaluator, str):
            raise ValueError("task evaluator must be a non-empty string")
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (int, float))
            or not math.isfinite(float(self.timeout))
            or self.timeout <= 0
        ):
            raise ValueError("task timeout must be a finite positive number")
        if not isinstance(self.setup, list) or any(
            not isinstance(step, dict) or not step for step in self.setup
        ):
            raise ValueError("task setup must be a list of non-empty objects")
        if not isinstance(self.environment, dict):
            raise ValueError("task environment must be an object")
        if not isinstance(self.evaluator_args, dict):
            raise ValueError("task evaluator_args must be an object")
        if self.risk not in ("low", "medium", "high"):
            raise ValueError(f"task risk must be low/medium/high, got {self.risk!r}")
        from .evaluators import EVALUATORS
        if self.evaluator not in EVALUATORS:
            raise ValueError(
                f"unknown task evaluator {self.evaluator!r}; "
                f"available: {sorted(EVALUATORS)}"
            )
        if self.evaluator == "data_grid_populated":
            min_children = self.evaluator_args.get("min_children", 1)
            if (
                isinstance(min_children, bool)
                or not isinstance(min_children, int)
                or min_children < 1
            ):
                raise ValueError(
                    "data_grid_populated requires evaluator_args.min_children >= 1"
                )
        expectations = [
            step.get("expect")
            for step in self.plan.get("steps", [])
            if isinstance(step, dict) and isinstance(step.get("expect"), dict)
        ]
        if isinstance(self.plan.get("final_expect"), dict):
            expectations.append(self.plan["final_expect"])
        unsupported = sorted({
            key
            for expectation in expectations
            for key in expectation
            if key not in _SUPPORTED_EXPECTATIONS
        })
        if unsupported:
            raise ValueError(
                f"task plan contains unsupported expectation keys: {unsupported}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "description": self.description,
            "plan": self.plan,
            "evaluator": self.evaluator,
            "timeout": self.timeout,
            "risk": self.risk,
            "environment": self.environment,
            "setup": self.setup,
            "evaluator_args": self.evaluator_args,
        }


# ── Seed benchmark tasks (derived from canonical scenarios) ────────────

_SEED_TASKS: List[Dict[str, Any]] = [
    {
        "id": "vt-bench-nav-investigations",
        "version": 1,
        "description": "Navigate to the Investigations hub tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_investigations",
                    "action": {"type": "click", "query": {"name": "Investigations", "index": 0}},
                    "expect": {"control_added": "Findings"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Findings", "role": "tab item"},
            "require_new": True,
        },
        "timeout": 30.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-select-finding",
        "version": 1,
        "description": "Navigate to Investigations and verify Search findings control is accessible",
        "plan": {
            "steps": [
                {
                    "step_id": "click_investigations",
                    "action": {"type": "click", "query": {"name": "Investigations", "index": 0}},
                    "expect": {"control_added": "Findings"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Search findings", "role": "edit"},
            "require_new": True,
        },
        "timeout": 30.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-verify-finding",
        "version": 1,
        "description": "Navigate to Investigations and switch to Timeline tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_investigations",
                    "action": {"type": "click", "query": {"name": "Investigations", "index": 0}},
                    "expect": {"control_added": "Findings"},
                },
                {
                    "step_id": "click_timeline_tab",
                    "action": {"type": "click", "query": {"name": "Timeline", "role": "tab item"}},
                    "expect": {"control_added": "Timeline"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Timeline", "role": "tab item"},
            "require_new": True,
        },
        "timeout": 50.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-nav-operations",
        "version": 1,
        "description": "Navigate to the Operations hub tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_operations",
                    "action": {"type": "click", "query": {"name": "Operations"}},
                    "expect": {"control_added": "Schedules empty state"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Schedules empty state"},
            "require_new": True,
        },
        "timeout": 30.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-nav-policy-intelligence",
        "version": 1,
        "description": "Navigate to the Policy & Intelligence hub tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_policy",
                    "action": {
                        "type": "click",
                        "query": {"name": "Policy & Intelligence"},
                    },
                    "expect": {"control_added": "Rules Catalog Table"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Rules Catalog Table", "role": "data grid"},
            "require_new": True,
        },
        "timeout": 45.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-policy-rules-catalog",
        "version": 1,
        "description": "Navigate to Policy & Intelligence and verify Rules Catalog DataGrid is populated",
        "plan": {
            "steps": [
                {
                    "step_id": "click_policy_tab",
                    "action": {"type": "click", "query": {"name": "Policy & Intelligence"}},
                    "expect": {"control_added": "Rules Catalog Table"},
                },
            ]
        },
        "evaluator": "data_grid_populated",
        "evaluator_args": {
            "query": {"name": "Rules Catalog Table", "role": "data grid"},
            "min_children": 1,
        },
        "timeout": 45.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-agent-composer-access",
        "version": 1,
        "description": "Navigate away and back to Agent view to verify Agent workspace controls",
        "plan": {
            "steps": [
                {
                    "step_id": "click_investigations_nav",
                    "action": {"type": "click", "query": {"name": "Investigations", "index": 0}},
                    "expect": {"control_added": "Findings"},
                },
                {
                    "step_id": "click_agent_nav",
                    "action": {"type": "click", "query": {"name": "Agent"}},
                    "expect": {"control_added": "Agent workspace input"},
                },
            ]
        },
        "evaluator": "multi_control_present",
        "evaluator_args": {
            "queries": [
                {"name": "Agent workspace input", "role": "edit"},
                {"name": "Run Agent input", "role": "button"},
            ],
            "require_new": False,
        },
        "timeout": 50.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-nav-system-logs",
        "version": 1,
        "description": "Navigate to System view and verify System Logs view is accessible",
        "plan": {
            "steps": [
                {
                    "step_id": "click_system_nav",
                    "action": {"type": "click", "query": {"name": "System"}},
                    "expect": {"control_added": "Logs"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Logs", "role": "tab item"},
            "require_new": True,
        },
        "timeout": 35.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-system-doctor-view",
        "version": 1,
        "description": "Navigate to System view and switch to Doctor diagnostics tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_system_nav",
                    "action": {"type": "click", "query": {"name": "System"}},
                    "expect": {"control_added": "Logs"},
                },
                {
                    "step_id": "click_doctor_tab",
                    "action": {"type": "click", "query": {"name": "Doctor", "role": "tab item"}},
                    "expect": {"control_added": "Run Diagnostics"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Run Diagnostics", "role": "button"},
            "require_new": True,
        },
        "timeout": 50.0,
        "risk": "low",
    },
    {
        "id": "vt-bench-system-analyst-log",
        "version": 1,
        "description": "Navigate to System view and switch to Analyst Action Log tab",
        "plan": {
            "steps": [
                {
                    "step_id": "click_system_nav",
                    "action": {"type": "click", "query": {"name": "System"}},
                    "expect": {"control_added": "Logs"},
                },
                {
                    "step_id": "click_analyst_log_tab",
                    "action": {"type": "click", "query": {"name": "Analyst Action Log", "role": "tab item"}},
                    "expect": {"control_added": "Refresh analyst action log"},
                },
            ]
        },
        "evaluator": "control_appeared",
        "evaluator_args": {
            "query": {"name": "Refresh analyst action log", "role": "button"},
            "require_new": True,
        },
        "timeout": 50.0,
        "risk": "low",
    },
]


class TaskRegistry:
    """Registry of available benchmark tasks."""

    def __init__(self) -> None:
        self._tasks: Dict[str, BenchmarkTask] = {}

    def register(self, task: BenchmarkTask) -> None:
        if task.id in self._tasks:
            raise ValueError(f"duplicate benchmark task id: {task.id}")
        self._tasks[task.id] = task

    def get(self, task_id: str) -> BenchmarkTask:
        if task_id not in self._tasks:
            raise KeyError(f"unknown benchmark task: {task_id}")
        return self._tasks[task_id]

    def list(self) -> List[str]:
        return sorted(self._tasks.keys())

    def all(self) -> List[BenchmarkTask]:
        return [self._tasks[k] for k in sorted(self._tasks.keys())]


def default_registry() -> TaskRegistry:
    """Build and return the default task registry with seed tasks."""
    reg = TaskRegistry()
    for task_def in _SEED_TASKS:
        reg.register(BenchmarkTask(**task_def))
    return reg
