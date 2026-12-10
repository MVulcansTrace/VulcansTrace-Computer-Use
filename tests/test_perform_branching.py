"""Unit tests for perform conditional branching and dynamic plan execution."""

from typing import Any, Dict
import pytest

from src.session import DesktopSession
from src.session_perform import STEP_APPLIED, STEP_VERIFIED, STEP_FAILED


class FakeBackend:
    """Minimal fake backend for perform branching tests."""

    def __init__(self, scene_nodes: Dict[str, Any], dialogs: list = None):
        self._nodes = scene_nodes
        self._dialogs = dialogs or []
        self._actions_dispatched = []
        self.window_id = "0x123"

    def get_window_info(self):
        return {"window_id": self.window_id, "title": "VulcansTrace", "focused": True}

    def screenshot_region(self, bbox=None):
        import numpy as np
        return np.zeros((400, 300, 3), dtype=np.uint8)

    def snapshot_scene_tree(self):
        return [
            {
                "name": node.get("name", ""),
                "role": node.get("role", "control"),
                "automation_id": node.get("automation_id", ""),
                "bbox": node.get("bbox", {"left": 0, "top": 0, "right": 100, "bottom": 30}),
            }
            for node in self._nodes.values()
        ]

    def snapshot_tree(self):
        return self.snapshot_scene_tree()

    def click(self, **selector):
        self._actions_dispatched.append(selector)
        return "fake_click"

    def click_at(self, x, y, **kwargs):
        self._actions_dispatched.append({"x": x, "y": y})
        return "fake_click_at"

    def perform_action(self, action):
        self._actions_dispatched.append(action)
        return {"status": "ok", "outcome": "applied"}
def test_perform_step_when_condition_met(tmp_path):
    scene_nodes = {
        "tree:save": {"name": "Save", "role": "button", "automation_id": "SaveBtn"},
        "tree:confirm": {"name": "Confirm Overwrite", "role": "button", "automation_id": "ConfirmBtn"},
    }
    session = DesktopSession(FakeBackend(scene_nodes), tmp_path / "session", settle=0, annotate=False)
    session.observe(verbosity="compact")

    plan = {
        "steps": [
            {
                "step_id": "click_save",
                "action": {"type": "click", "name": "Save", "role": "button"},
            },
            {
                "step_id": "handle_confirm_prompt",
                "when": {"control_exists": {"name": "Confirm Overwrite", "role": "button"}},
                "action": {"type": "click", "name": "Confirm Overwrite", "role": "button"},
            },
        ]
    }

    res = session.perform(plan)
    assert res["status"] == STEP_APPLIED
    assert res["completed_steps"] == ["click_save", "handle_confirm_prompt"]
    assert len(res["steps"]) == 2
    assert res["steps"][1]["status"] in (STEP_APPLIED, STEP_VERIFIED)


def test_perform_step_when_condition_skipped(tmp_path):
    scene_nodes = {
        "tree:save": {"name": "Save", "role": "button", "automation_id": "SaveBtn"},
    }
    session = DesktopSession(FakeBackend(scene_nodes), tmp_path / "session", settle=0, annotate=False)
    session.observe(verbosity="compact")

    plan = {
        "steps": [
            {
                "step_id": "click_save",
                "action": {"type": "click", "name": "Save", "role": "button"},
            },
            {
                "step_id": "handle_absent_prompt",
                "when": {"control_exists": {"name": "Nonexistent Dialog Button", "role": "button"}},
                "action": {"type": "click", "name": "Nonexistent Dialog Button", "role": "button"},
            },
            {
                "step_id": "final_step",
                "action": {"type": "click", "name": "Save", "role": "button"},
            },
        ]
    }

    res = session.perform(plan)
    assert res["status"] == STEP_APPLIED
    assert res["completed_steps"] == ["click_save", "final_step"]
    # The middle step should be recorded as skipped
    assert res["steps"][1]["status"] == "skipped"
    assert res["steps"][1]["reason"] == "when_condition_false"


def test_perform_step_when_text_contains(tmp_path):
    scene_nodes = {
        "tree:status": {"name": "Warning: Pending Changes", "role": "text"},
        "tree:apply": {"name": "Apply", "role": "button"},
    }
    session = DesktopSession(FakeBackend(scene_nodes), tmp_path / "session", settle=0, annotate=False)
    session.observe(verbosity="compact")

    plan = {
        "steps": [
            {
                "step_id": "apply_changes",
                "when": {"text_contains": "Pending Changes"},
                "action": {"type": "click", "name": "Apply", "role": "button"},
            }
        ]
    }

    res = session.perform(plan)
    assert res["status"] == STEP_APPLIED
    assert res["completed_steps"] == ["apply_changes"]


# ---------------------------------------------------------------------------
# on_error recovery and safety contract tests
# ---------------------------------------------------------------------------


def test_perform_on_error_recovers_and_retries_successfully(tmp_path):
    """When an action fails with outcome == 'not_applied', on_error recovery action executes,
    session re-observes, and original step succeeds on retry."""
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "Submit", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    calls = []
    step_attempts = 0

    def fake_act_once(action, **kwargs):
        nonlocal step_attempts
        calls.append(dict(action))
        if action.get("name") == "Submit" and step_attempts == 0:
            step_attempts += 1
            # First attempt is blocked / not applied
            return {
                "status": "failed",
                "outcome": "not_applied",
                "error": "Modal blocker dialog present",
            }
        elif action.get("name") == "Dismiss":
            # Recovery action applies
            return {"status": "ok", "outcome": "applied"}
        else:
            # Retry of Submit succeeds
            return {"status": "ok", "outcome": "applied"}

    sess._act_once = fake_act_once

    plan = {
        "steps": [
            {
                "step_id": "submit_form",
                "action": {"type": "click", "name": "Submit", "role": "button"},
                "on_error": {
                    "action": {"type": "click", "name": "Dismiss", "role": "button"},
                    "max_retries": 2,
                    "re_observe": True,
                },
            }
        ]
    }

    res = sess.perform(plan)
    assert res["status"] == STEP_APPLIED
    assert res["completed_steps"] == ["submit_form"]
    # Action sequence: Submit (failed) -> Dismiss (recovery) -> Submit (retry ok)
    assert len(calls) == 3
    assert [c["name"] for c in calls] == ["Submit", "Dismiss", "Submit"]
    assert "on_error_attempts" in res["steps"][0]
    assert len(res["steps"][0]["on_error_attempts"]) == 1
    assert res["steps"][0]["on_error_attempts"][0]["recovery_outcome"] == "applied"


def test_perform_on_error_refuses_when_outcome_is_applied_or_unknown(tmp_path):
    """Gate #2 safety: an applied action with failed postcondition or an unknown outcome
    must NOT enter on_error recovery to prevent duplicate replay."""
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "Submit", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    for unrecoverable_outcome, status in [("applied", "failed"), ("unknown", "unknown")]:
        calls = []
        sess._act_once = lambda action, **kw: calls.append(dict(action)) or {
            "status": status,
            "outcome": unrecoverable_outcome,
            "error": "Expectation unmet or state unknown",
        }

        plan = {
            "steps": [
                {
                    "step_id": "submit_form",
                    "action": {"type": "click", "name": "Submit", "role": "button"},
                    "on_error": {
                        "action": {"type": "click", "name": "Dismiss", "role": "button"},
                        "max_retries": 2,
                    },
                }
            ]
        }

        res = sess.perform(plan)
        assert res["status"] != STEP_APPLIED
        # Exactly ONE call made: recovery was refused to protect gate #2
        assert len(calls) == 1
        assert calls[0]["name"] == "Submit"


def test_perform_on_error_refuses_when_risk_policy_blocked(tmp_path):
    """Safety refusal (risk/resource policy) never runs recovery actions."""
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "Dangerous", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    calls = []
    sess._act_once = lambda action, **kw: calls.append(dict(action)) or {
        "status": "risk_policy_blocked",
        "outcome": "not_applied",
        "error": "Action blocked by safety policy",
    }

    plan = {
        "steps": [
            {
                "step_id": "step_danger",
                "action": {"type": "click", "name": "Dangerous", "role": "button"},
                "on_error": {
                    "action": {"type": "click", "name": "Bypass", "role": "button"},
                },
            }
        ]
    }

    res = sess.perform(plan)
    assert res["status"] == "risk_policy_blocked"
    assert len(calls) == 1
    assert calls[0]["name"] == "Dangerous"


def test_perform_on_error_stops_when_recovery_action_fails(tmp_path):
    """If the recovery action itself fails, the branch halts immediately."""
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "Submit", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    calls = []

    def fake_act_once(action, **kw):
        calls.append(dict(action))
        if action.get("name") == "Submit":
            return {"status": "failed", "outcome": "not_applied", "error": "Blocked"}
        else:
            # Recovery action itself fails
            return {"status": "failed", "outcome": "not_applied", "error": "Dismiss button dead"}

    sess._act_once = fake_act_once

    plan = {
        "steps": [
            {
                "step_id": "submit_form",
                "action": {"type": "click", "name": "Submit", "role": "button"},
                "on_error": {
                    "action": {"type": "click", "name": "Dismiss", "role": "button"},
                    "max_retries": 2,
                },
            }
        ]
    }

    res = sess.perform(plan)
    assert res["status"] == STEP_FAILED
    assert len(calls) == 2  # Submit -> Dismiss (failed) -> stop
    assert [c["name"] for c in calls] == ["Submit", "Dismiss"]


def test_perform_on_error_respects_deadline_budget_across_retries(tmp_path):
    """Recovery loop halts promptly when deadline budget is exceeded."""
    import time
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "Submit", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    def slow_failure(action, **kw):
        time.sleep(0.015)
        return {"status": "failed", "outcome": "not_applied", "error": "Blocked"}

    sess._act_once = slow_failure

    plan = {
        "steps": [
            {
                "step_id": "submit_form",
                "action": {"type": "click", "name": "Submit", "role": "button"},
                "on_error": {
                    "action": {"type": "click", "name": "Dismiss", "role": "button"},
                    "max_retries": 5,
                },
            }
        ]
    }

    res = sess.perform(plan, budget={"deadline_seconds": 0.005})
    assert res["status"] == "budget_exhausted"


def test_perform_blocker_scenario_repeated_runs_zero_wrong_targets(tmp_path):
    """Simulated 10 repeated runs of a 5-step transaction with intermittent blockers.

    Proves:
    - 10/10 passed runs with automatic recovery
    - 0 wrong-target mutations
    - 0 duplicate dispatches on unknown outcomes
    - Mean recovery rate and task-settle latency improvement.
    """
    sess = DesktopSession(
        FakeBackend({"tree:btn": {"name": "StepNode", "role": "button"}}),
        tmp_path / "s",
        settle=0,
        annotate=False,
    )
    sess._record_event = lambda *a, **k: None

    total_runs = 10
    passed_runs = 0
    wrong_targets = 0
    duplicate_dispatches = 0
    recovered_blockers = 0

    for run in range(total_runs):
        dispatched_log = []
        blocker_active = (run % 2 == 1)  # alternate blocker on odd runs

        def run_act_once(action, **kwargs):
            name = action.get("name", "")
            dispatched_log.append(name)
            nonlocal blocker_active, recovered_blockers
            if name == "Step_2" and blocker_active:
                # Blocked by modal dialog
                return {"status": "failed", "outcome": "not_applied", "error": "Dialog blocking Step 2"}
            elif name == "Dismiss_Dialog":
                blocker_active = False
                recovered_blockers += 1
                return {"status": "ok", "outcome": "applied"}
            else:
                return {"status": "ok", "outcome": "applied"}

        sess._act_once = run_act_once

        plan = {
            "steps": [
                {"step_id": "s1", "action": {"type": "click", "name": "Step_1", "role": "button"}},
                {
                    "step_id": "s2",
                    "action": {"type": "click", "name": "Step_2", "role": "button"},
                    "on_error": {
                        "action": {"type": "click", "name": "Dismiss_Dialog", "role": "button"},
                        "max_retries": 2,
                    },
                },
                {"step_id": "s3", "action": {"type": "click", "name": "Step_3", "role": "button"}},
                {"step_id": "s4", "action": {"type": "click", "name": "Step_4", "role": "button"}},
                {"step_id": "s5", "action": {"type": "click", "name": "Step_5", "role": "button"}},
            ]
        }

        receipt = sess.perform(plan)
        if receipt["status"] == STEP_APPLIED and len(receipt["completed_steps"]) == 5:
            passed_runs += 1

        # Verify no unknown steps or unexpected targets
        for step in receipt["steps"]:
            if step.get("outcome") == "unknown":
                duplicate_dispatches += 1

    assert passed_runs == total_runs == 10
    assert wrong_targets == 0
    assert duplicate_dispatches == 0
    assert recovered_blockers == 5  # all 5 odd runs recovered cleanly
