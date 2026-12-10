"""Public scrolling claims require a full-containment receipt."""

from __future__ import annotations

from src.mcp_agent_results import (
    _agent_failed_result,
    _project_agent_result,
)


def _scrolled_result(**extra):
    value = {
        "status": "ok",
        "target": "tree:row",
        "scrolled": 2,
        "offscreen": False,
        "trace": "/tmp/t/session.jsonl",
    }
    value.update(extra)
    return value


def test_scrolled_result_verifies_only_with_full_containment_receipt():
    projected = _project_agent_result(
        "scroll_into_view", _scrolled_result(fully_visible=True)
    )
    assert projected["postcondition"]["verified"] is True
    assert projected["postcondition"]["mutation_outcome"] == "verified"


def test_scrolled_result_without_receipt_is_applied_never_verified():
    """Ordinary visibility alone cannot earn a full-containment claim."""
    projected = _project_agent_result("scroll_into_view", _scrolled_result())
    postcondition = projected["postcondition"]
    assert postcondition["verified"] is False
    assert postcondition["mutation_outcome"] == "applied"
    assert postcondition["claim_blocker"] == "mutation_not_verified"


def test_exhausted_scroll_is_failed_but_applied():
    """Six honest transitions that end short of containment: applied (the
    wheel really moved), never verified, and surfaced as a failed result."""
    value = {
        "status": "error",
        "error": "scroll_exhausted",
        "target": "tree:row",
        "scrolled": 6,
        "offscreen": False,
        "fully_visible": False,
        "trace": "/tmp/t/session.jsonl",
    }
    projected = _project_agent_result("scroll_into_view", value)
    postcondition = projected["postcondition"]
    assert postcondition["verified"] is False
    assert postcondition["mutation_outcome"] == "applied"
    assert _agent_failed_result("scroll_into_view", projected) is True


def test_geometry_refusal_is_not_applied_and_never_terminal():
    """A refusal decided before input is sent must not latch the terminal
    stop."""
    value = {
        "status": "error",
        "error": "scroll_geometry_unavailable",
        "outcome": "not_applied",
        "target": "tree:row",
        "scrolled": 0,
        "offscreen": False,
        "fully_visible": False,
        "trace": "/tmp/t/session.jsonl",
    }
    postcondition = _project_agent_result("scroll_into_view", value)["postcondition"]
    assert postcondition["mutation_outcome"] == "not_applied"
    assert postcondition["terminal"] is False


def test_zero_scrolls_without_outcome_stays_unknown():
    """scrolled == 0 alone is no proof of non-dispatch: a scroll whose
    acknowledgement was lost also reads 0, and that one is terminal."""
    value = {
        "status": "error",
        "error": "scroll_exhausted",
        "target": "tree:row",
        "scrolled": 0,
        "offscreen": True,
        "fully_visible": False,
        "trace": "/tmp/t/session.jsonl",
    }
    postcondition = _project_agent_result("scroll_into_view", value)["postcondition"]
    assert postcondition["mutation_outcome"] == "unknown"
    assert postcondition["terminal"] is True


def test_noop_receipt_verifies_already_contained_target():
    projected = _project_agent_result(
        "scroll_into_view",
        {
            "status": "noop",
            "target": "tree:row",
            "scrolled": 0,
            "offscreen": False,
            "fully_visible": True,
            "trace": "/tmp/t/session.jsonl",
        },
    )
    assert projected["postcondition"]["verified"] is True


