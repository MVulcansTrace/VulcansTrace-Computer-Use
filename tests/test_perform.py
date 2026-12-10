"""Contract tests for ``perform``.

These isolate the orchestration logic that ``perform`` adds: plan validation,
step sequencing, honest stop semantics (ambiguity / unknown / failure / budget),
receipt aggregation, and correct delegation into ``_act_once``. The
``_act_once`` path itself (fresh resolution, dispatch, delta-sync, expectation
checking) is already covered by the session/act/type suites; here we control its
return values and assert both the outcome and the exact arguments ``perform``
forwarded — that is the integration contract.

Binding safety gates under test:
* gate #2 — an unknown mutation is never retried (exactly one dispatch).
* fresh resolution per step — every step delegates through ``_act_once``.
* budget — an incomplete plan is never reported ``verified``.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List

import pytest

from src.session import DesktopSession


class _NullBackend:
    """Backend stub that satisfies DesktopSession without I/O."""


def _make_session(tmp_path) -> DesktopSession:
    sess = DesktopSession(
        _NullBackend(), tmp_path / "s", settle=0, annotate=False
    )
    # _record_event touches the trace/journal; neutralize it so the null
    # session never writes. perform's behavior does not depend on its return.
    sess._record_event = lambda *a, **k: None  # type: ignore[assignment]
    return sess


def _script_act_once(sess, results: List[Dict[str, Any]]):
    """Replace ``_act_once`` with a recorder returning ``results`` in order."""
    calls: List[Dict[str, Any]] = []
    it = iter(results)

    def fake(action, **kwargs):
        calls.append({"action": dict(action), **kwargs})
        try:
            return next(it)
        except StopIteration:
            return {"status": "ok", "outcome": "applied"}

    sess._act_once = fake  # type: ignore[assignment]
    return calls


# ---------------------------------------------------------------------------
# plan validation
# ---------------------------------------------------------------------------

def test_empty_plan_rejected(tmp_path):
    sess = _make_session(tmp_path)
    with pytest.raises(ValueError, match="plan.steps"):
        sess.perform({"steps": []})


def test_step_without_action_rejected(tmp_path):
    sess = _make_session(tmp_path)
    with pytest.raises(ValueError, match="action"):
        sess.perform({"steps": [{"step_id": "x"}]})


def test_plan_must_be_object(tmp_path):
    sess = _make_session(tmp_path)
    with pytest.raises(ValueError):
        sess.perform(["not", "an", "object"])  # type: ignore[arg-type]


def test_empty_expectations_and_invalid_budgets_are_rejected(tmp_path):
    sess = _make_session(tmp_path)
    with pytest.raises(ValueError, match="expect.*non-empty"):
        sess.perform({"steps": [{"action": {"type": "click"}, "expect": {}}]})
    with pytest.raises(ValueError, match="final_expect.*non-empty"):
        sess.perform({"steps": [{"action": {"type": "click"}}], "final_expect": {}})
    with pytest.raises(ValueError, match="finite non-negative"):
        sess.perform(
            {"steps": [{"action": {"type": "click"}}]},
            budget={"deadline_seconds": float("nan")},
        )
    with pytest.raises(ValueError, match="non-negative integer"):
        sess.perform(
            {"steps": [{"action": {"type": "click"}}]},
            budget={"max_steps": True},
        )


# ---------------------------------------------------------------------------
# happy path + delegation contract
# ---------------------------------------------------------------------------

def test_steps_without_expectations_are_applied_not_verified(tmp_path):
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [
        {"status": "ok", "outcome": "applied"},
        {"status": "ok", "outcome": "applied"},
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click", "query": {"name": "A"}}},
        {"step_id": "b", "action": {"type": "click", "query": {"name": "B"}}},
    ]})
    assert res["status"] == "applied"
    assert res["completed_steps"] == ["a", "b"]
    assert res["verified_steps"] == []
    assert res["applied_steps"] == ["a", "b"]
    assert res["stopped_at"] is None
    assert [s["status"] for s in res["steps"]] == ["applied", "applied"]
    assert len(calls) == 2
    # delegation contract: each step forwards observe=True and the action dict
    assert calls[0]["action"] == {"type": "click", "query": {"name": "A"}}
    assert calls[0]["observe"] is True


def test_step_expect_is_forwarded(tmp_path):
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{
        "status": "ok",
        "outcome": "applied",
        "expectations": {"expectations_met": True, "results": []},
    }])
    expect = {"text_present": "Saved"}
    sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}, "expect": expect},
    ]})
    assert calls[0]["expect"] == expect


def test_final_expect_compares_plan_baseline_to_final_scene(tmp_path):
    """Transition expectations use the scene from before the first action."""
    sess = _make_session(tmp_path)
    sess.scene = {
        "nodes": {
            "tree:before": {
                "id": "tree:before", "role": "text", "name": "Ready",
            },
        },
    }

    def add_saved_text(_action, **_kwargs):
        sess.scene = {
            "nodes": {
                "tree:before": {
                    "id": "tree:before", "role": "text", "name": "Ready",
                },
                "tree:saved": {
                    "id": "tree:saved", "role": "text", "name": "Saved",
                },
            },
        }
        return {"status": "ok", "outcome": "applied"}

    sess._act_once = add_saved_text  # type: ignore[assignment]
    res = sess.perform({
        "steps": [{"step_id": "save", "action": {"type": "click"}}],
        "final_expect": {"text_added": "Saved"},
    })
    assert res["status"] == "verified"
    assert res["final_verdict"]["expectations_met"] is True
    assert res["applied_steps"] == ["save"]


def test_settle_is_forwarded(tmp_path):
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}, "settle": 2.5},
    ]})
    assert calls[0]["settle"] == 2.5


# ---------------------------------------------------------------------------
# honest stop semantics (binding gates)
# ---------------------------------------------------------------------------

def test_stops_on_failed(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [
        {"status": "ok", "outcome": "applied"},
        {"status": "error", "error": "boom"},
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}},
        {"step_id": "b", "action": {"type": "click"}},
        {"step_id": "c", "action": {"type": "click"}},  # never dispatched
    ]})
    assert res["status"] == "failed"
    assert res["completed_steps"] == ["a"]
    assert res["stopped_at"] == "b"


def test_stops_on_ambiguous_and_returns_candidates(tmp_path):
    sess = _make_session(tmp_path)
    candidates = [{"node_id": "x", "name": "Run"}, {"node_id": "y", "name": "Run"}]
    _script_act_once(sess, [
        {"status": "error", "resolution": {"status": "ambiguous", "matches": candidates}},
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click", "query": {"name": "Run"}}},
    ]})
    assert res["status"] == "ambiguous"
    assert res["stopped_at"] == "a"
    assert res["completed_steps"] == []
    # the candidate set is surfaced so the model can reissue, not guessed
    assert res["steps"][0]["resolution"]["candidates"] == candidates


def test_stops_on_unknown_no_redispatch(tmp_path):
    """Gate #2: an unknown mutation is never retried inside perform."""
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{"status": "ok", "outcome": "unknown"}])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}},
        {"step_id": "b", "action": {"type": "click"}},  # never dispatched
    ]})
    assert res["status"] == "unknown"
    assert res["stopped_at"] == "a"
    # exactly one dispatch for the unknown step — no silent retry
    assert len(calls) == 1


def test_error_receipt_with_unknown_outcome_is_never_retried(tmp_path, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{
        "status": "error",
        "outcome": "unknown",
        "error": "a11y worker error during backend_call",
    }])
    res = sess.perform({"steps": [{"step_id": "a", "action": {"type": "click"}}]})
    assert res["status"] == "unknown"
    assert len(calls) == 1


def test_stops_on_unsupported_target(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [
        {"status": "error", "resolution": {"status": "no_match"}},
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click", "query": {"name": "ghost"}}},
    ]})
    assert res["status"] == "unsupported"
    assert res["stopped_at"] == "a"


def test_expectation_not_met_is_failure(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [
        {
            "status": "ok",
            "outcome": "applied",
            "expectations": {"expectations_met": False, "results": []},
        },
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}, "expect": {"text_present": "X"}},
    ]})
    assert res["status"] == "failed"
    assert res["steps"][0]["expectations"]["expectations_met"] is False
    assert res["steps"][0]["expectations"]["passed"] is False


def test_legacy_passed_key_cannot_verify_expectation(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [{
        "status": "ok",
        "outcome": "applied",
        "expectations": {"passed": True},
    }])
    res = sess.perform({"steps": [{
        "step_id": "a",
        "action": {"type": "click"},
        "expect": {"text_present": "X"},
    }]})
    assert res["status"] == "failed"


# ---------------------------------------------------------------------------
# budget enforcement
# ---------------------------------------------------------------------------

def test_budget_deadline_stops_before_dispatch(tmp_path):
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    res = sess.perform(
        {"steps": [
            {"step_id": "a", "action": {"type": "click"}},
            {"step_id": "b", "action": {"type": "click"}},
        ]},
        budget={"deadline_seconds": 0.0},  # already expired
    )
    assert res["status"] == "budget_exhausted"
    assert res["stopped_at"] == "a"
    assert len(calls) == 0  # nothing dispatched


def test_budget_max_steps_caps_dispatches(tmp_path):
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [
        {"status": "ok", "outcome": "applied"},
        {"status": "ok", "outcome": "applied"},
        {"status": "ok", "outcome": "applied"},
    ])
    res = sess.perform(
        {"steps": [
            {"step_id": "a", "action": {"type": "click"}},
            {"step_id": "b", "action": {"type": "click"}},
            {"step_id": "c", "action": {"type": "click"}},
        ]},
        budget={"max_steps": 2},
    )
    # only two steps dispatched; the plan is not "verified" because it was cut short
    assert len(calls) == 2
    assert res["status"] != "verified"


def test_budget_deadline_crossed_during_dispatch_reports_applied_receipt(tmp_path):
    """The deadline is binding even when one dispatch runs past it."""
    sess = _make_session(tmp_path)
    calls = []

    def slow_dispatch(action, **kwargs):
        calls.append(dict(action))
        time.sleep(0.01)
        return {"status": "ok", "outcome": "applied"}

    sess._act_once = slow_dispatch  # type: ignore[assignment]
    res = sess.perform(
        {"steps": [{"step_id": "a", "action": {"type": "click"}}]},
        budget={"deadline_seconds": 0.001},
    )
    assert res["status"] == "budget_exhausted"
    assert len(calls) == 1
    assert res["steps"][0]["outcome"] == "applied"
    assert res["steps"][0]["dispatch"]["status"] == "ok"


# ---------------------------------------------------------------------------
# exception isolation + receipt shape
# ---------------------------------------------------------------------------

def test_act_once_exception_becomes_failed_receipt(tmp_path):
    sess = _make_session(tmp_path)

    def boom(action, **kwargs):
        raise RuntimeError("worker died")

    sess._act_once = boom  # type: ignore[assignment]
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}},
        {"step_id": "b", "action": {"type": "click"}},  # never reached
    ]})
    assert res["status"] == "failed"
    assert res["stopped_at"] == "a"
    assert "worker died" in res["steps"][0]["error"]


def test_receipt_carries_revisions_and_budget(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}},
    ]})
    assert "baseline_revision" in res
    assert "final_revision" in res
    assert res["budget_used"]["steps_dispatched"] == 1
    assert res["budget_used"]["elapsed_seconds"] >= 0.0


# ---------------------------------------------------------------------------
# dispatch routing (process())
# ---------------------------------------------------------------------------

def test_perform_dispatches_via_process(tmp_path):
    sess = _make_session(tmp_path)
    _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    res = sess.process({"command": "perform", "mode": "best_effort", "plan": {"steps": [
        {"step_id": "a", "action": {"type": "click"}},
    ]}})
    assert res["status"] == "applied"


# ---------------------------------------------------------------------------
# coordinate-click fast path (skips the AT-SPI tree re-walk)
# ---------------------------------------------------------------------------

def _scene_with_button():
    return {"nodes": {
        "tree:run": {
            "id": "tree:run", "role": "button", "name": "Run", "actionable": True,
            "screen_bbox": {"left": 10, "top": 20, "width": 100, "height": 40},
        },
    }, "version": 1}


def test_fast_click_is_disabled_by_default(tmp_path):
    """Semantic selectors remain semantic on the production path."""
    sess = _make_session(tmp_path)
    sess.scene = _scene_with_button()
    captured = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    res = sess.perform({"steps": [
        {"step_id": "run", "action": {"type": "click", "query": {"name": "Run", "role": "button"}}},
    ]})
    assert res["status"] == "applied"
    assert captured[0]["action"].get("coords") is None
    assert captured[0]["action"]["query"] == {"name": "Run", "role": "button"}


def test_success_receipt_surfaces_resolved_target(tmp_path):
    """The production (non-fast) path surfaces the resolved node id: the
    success resolution block ``_act_once`` attaches carries it under
    ``matched``. Receipts used to report ``target: null`` here
    — the id is the audit link between a step
    and the node it actually mutated."""
    sess = _make_session(tmp_path)
    _script_act_once(sess, [{
        "status": "ok",
        "outcome": "applied",
        "resolution": {
            "query": {"name": "Run", "role": "button"},
            "matched": "tree:run",
            "path": ["app", "main", "tree:run"],
            "alternatives": 0,
        },
    }])
    res = sess.perform({"steps": [
        {"step_id": "run", "action": {"type": "click", "query": {"name": "Run", "role": "button"}}},
    ]})
    assert res["status"] == "applied"
    step = res["steps"][0]
    assert step["target"] == "tree:run"
    assert step["resolution"]["matched"] == "tree:run"
    assert step["resolution"]["status"] == "resolved"
    assert step["resolution"]["path"] == ["app", "main", "tree:run"]


def test_error_resolution_projection_still_surfaces_candidates(tmp_path):
    """Failed resolutions keep the raw resolve_query shape: explicit status
    wins, no matched id is invented, and the candidate set (with the first
    candidate's path promoted) stays the model's reissue channel."""
    sess = _make_session(tmp_path)
    _script_act_once(sess, [
        {"status": "error", "resolution": {
            "status": "ambiguous",
            "node_id": None,
            "matches": [{"path": ["app", "tree:a"]}, {"path": ["app", "tree:b"]}],
            "alternatives": 2,
        }},
    ])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click", "query": {"name": "Run"}}},
    ]})
    step = res["steps"][0]
    assert res["status"] == "ambiguous"
    assert step["target"] is None
    assert step["resolution"]["status"] == "ambiguous"
    assert step["resolution"]["matched"] is None
    assert step["resolution"]["candidates"] == [
        {"path": ["app", "tree:a"]}, {"path": ["app", "tree:b"]},
    ]
    assert step["resolution"]["path"] == ["app", "tree:a"]


def test_experimental_fast_click_rewrites_query_to_coords(tmp_path, monkeypatch):
    """A click with a query is pre-resolved and dispatched as coords, so the
    AT-SPI tree re-walk (backend.click _find_single) is skipped."""
    sess = _make_session(tmp_path)
    sess.scene = _scene_with_button()
    monkeypatch.setenv("VTCU_EXPERIMENTAL_COORD_FAST_PATH", "1")
    sess._update_topology_guard = lambda **_kwargs: False
    sess._topology_guard._generation = 7
    sess._refresh_scene_if_stale = lambda: None
    captured = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    res = sess.perform({"steps": [
        {"step_id": "run", "action": {"type": "click", "query": {"name": "Run", "role": "button"}}},
    ]})
    assert res["status"] == "applied"
    # _act_once received a coordinate action, not the query
    assert captured[0]["action"].get("coords") == [60, 40]
    assert captured[0]["action"]["display_generation"] == 7
    assert captured[0]["action"]["relative"] is False
    assert "query" not in captured[0]["action"]
    # the resolved target is surfaced in the receipt
    assert res["steps"][0]["target"] == "tree:run"


def test_experimental_fast_click_ambiguous_stops_before_dispatch(tmp_path, monkeypatch):
    """Two same-named actionable buttons resolve ambiguous — the plan stops
    without dispatching, surfacing the candidates."""
    sess = _make_session(tmp_path)
    monkeypatch.setenv("VTCU_EXPERIMENTAL_COORD_FAST_PATH", "1")
    sess._refresh_scene_if_stale = lambda: None
    sess.scene = {"nodes": {
        "a": {"id": "a", "role": "button", "name": "Run", "actionable": True,
              "screen_bbox": {"left": 0, "top": 0, "width": 10, "height": 10}},
        "b": {"id": "b", "role": "button", "name": "Run", "actionable": True,
              "screen_bbox": {"left": 50, "top": 50, "width": 10, "height": 10}},
    }, "version": 1}
    calls = _script_act_once(sess, [])  # nothing should be dispatched
    res = sess.perform({"steps": [
        {"step_id": "run", "action": {"type": "click", "query": {"name": "Run", "role": "button"}}},
    ]})
    assert res["status"] == "ambiguous"
    assert res["stopped_at"] == "run"
    assert len(calls) == 0  # resolved and refused before any dispatch


def test_click_with_target_uses_normal_path(tmp_path):
    """A click with an explicit target (no query) is not rewritten."""
    sess = _make_session(tmp_path)
    sess.scene = _scene_with_button()
    captured = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    sess.perform({"steps": [
        {"step_id": "run", "action": {"type": "click", "target": "tree:run"}},
    ]})
    assert captured[0]["action"].get("coords") is None
    assert captured[0]["action"].get("target") == "tree:run"


def test_non_click_action_not_rewritten(tmp_path):
    """Only clicks are candidates for the fast path; enter_text passes through."""
    sess = _make_session(tmp_path)
    sess.scene = _scene_with_button()
    captured = _script_act_once(sess, [{"status": "ok", "outcome": "applied"}])
    sess.perform({"steps": [
        {"step_id": "t", "action": {"type": "enter_text", "query": {"name": "Run"}, "text_value": "x"}},
    ]})
    assert captured[0]["action"].get("coords") is None
    assert captured[0]["action"].get("type") == "enter_text"


# ---------------------------------------------------------------------------
# transient-retry (binding gate #2: never retry an unknown outcome)
# ---------------------------------------------------------------------------

def test_transient_error_retried_then_applied(tmp_path, monkeypatch):
    """A known-transient dispatch error is retried; dispatch alone is applied."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    sess.observe = lambda *a, **k: {}  # no-op the retry re-observe
    calls = _script_act_once(sess, [
        {"status": "error", "outcome": "not_applied", "error": "wait condition failed"},
        {"status": "ok", "outcome": "applied"},                  # succeeds on retry
    ])
    res = sess.perform({"steps": [{"step_id": "a", "action": {"type": "click"}}]})
    assert res["status"] == "applied"
    assert len(calls) == 2  # one transient attempt + one retry
    assert res["steps"][0]["transient_retries"] == [
        {"attempt": 0, "error": "wait condition failed"}
    ]


def test_transient_retries_exhausted_then_failed(tmp_path, monkeypatch):
    """A persistent transient error is retried up to the backoff budget, then fails."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    sess.observe = lambda *a, **k: {}
    calls = _script_act_once(sess, [
        {"status": "error", "outcome": "not_applied", "error": "a11y worker error"},
        {"status": "error", "outcome": "not_applied", "error": "a11y worker error"},
        {"status": "error", "outcome": "not_applied", "error": "a11y worker error"},
        {"status": "error", "outcome": "not_applied", "error": "a11y worker error"},
    ])
    res = sess.perform({"steps": [{"step_id": "a", "action": {"type": "click"}}]})
    assert res["status"] == "failed"
    assert len(calls) == 4  # 1 initial + 3 retries
    assert len(res["steps"][0]["transient_retries"]) == 3


def test_transient_retry_stops_when_fresh_observation_fails(tmp_path, monkeypatch):
    """A retry may not redispatch from state it failed to re-establish."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)

    def fail_observe(*_args, **_kwargs):
        raise RuntimeError("provider unavailable")

    sess.observe = fail_observe
    calls = _script_act_once(sess, [
        {"status": "error", "outcome": "not_applied", "error": "wait condition failed"},
        {"status": "ok", "outcome": "applied"},
    ])
    res = sess.perform({"steps": [{"step_id": "a", "action": {"type": "click"}}]})
    assert res["status"] == "failed"
    assert len(calls) == 1
    assert "could not establish fresh state" in res["steps"][0]["error"]


def test_applied_wait_failure_is_never_redispatched_or_recovered(tmp_path, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    calls = _script_act_once(sess, [{
        "status": "error",
        "outcome": "applied",
        "error": "wait condition failed",
    }])
    res = sess.perform({"steps": [{
        "step_id": "a",
        "action": {"type": "click"},
        "on_error": {"action": {"type": "press_key", "key": "Escape"}},
    }]})

    assert res["status"] == "failed"
    assert len(calls) == 1
    assert "transient_retries" not in res["steps"][0]
    assert "on_error_attempts" not in res["steps"][0]


def test_unknown_outcome_never_retried(tmp_path, monkeypatch):
    """Gate #2: an unknown outcome is NEVER retried, even with retry enabled."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    sess.observe = lambda *a, **k: {}
    calls = _script_act_once(sess, [{"status": "ok", "outcome": "unknown"}])
    res = sess.perform({"steps": [
        {"step_id": "a", "action": {"type": "click"}},
        {"step_id": "b", "action": {"type": "click"}},  # never reached
    ]})
    assert res["status"] == "unknown"
    assert len(calls) == 1  # exactly one dispatch — no retry
    assert "transient_retries" not in res["steps"][0]


def test_non_transient_failure_not_retried(tmp_path, monkeypatch):
    """A genuine (non-transient) error stops immediately — no retry."""
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    sess = _make_session(tmp_path)
    sess.observe = lambda *a, **k: {}
    calls = _script_act_once(sess, [{"status": "error", "error": "genuine boom"}])
    res = sess.perform({"steps": [{"step_id": "a", "action": {"type": "click"}}]})
    assert res["status"] == "failed"
    assert len(calls) == 1
    assert "transient_retries" not in res["steps"][0]
