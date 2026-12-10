"""The reason-provenance contract: say the reason you have.

Four defects in two days shared one shape - a boundary held a typed reason
and published a generic one, after which a downstream message invented a
cause. Each was fixed where it happened. This file pins the rule itself, so
a fifth mechanism cannot reach a fifth wrong answer.
"""

from __future__ import annotations

import pytest

from src.sdk.deep_find import FindBudget, make_payload
from src.sdk.navigation_contract import (
    LANE_DECISION_CODES,
    LANE_OUTAGE_CODES,
    NAVIGATION_PARTIAL_CODES,
    NAVIGATION_REFUSAL_CODES,
    NavigationContractError,
    reason_provenance_violations,
)


def _lane(status: str) -> dict[str, object]:
    return {
        "platform": "windows",
        "identity": "",
        "generation": 0,
        "current": False,
        "provider_revision": None,
        "provider_reads": 0,
        "freshness": "unknown",
        "complete": False,
        "status": status,
        "match_count": 0,
        "realization": None,
    }


def test_the_outage_vocabulary_is_derived_not_listed():
    """The two dual-purpose codes are exactly the contract's own overlap.

    A hand-maintained list would drift from the vocabulary it describes, and
    the drift is the bug: a first version of the federated fix read every
    outage as a decision because the overlap was invisible.
    """
    assert LANE_OUTAGE_CODES == frozenset(NAVIGATION_REFUSAL_CODES) & frozenset(
        NAVIGATION_PARTIAL_CODES
    )
    assert LANE_OUTAGE_CODES == {"child_unavailable", "provider_unavailable"}


def test_a_progress_state_is_not_a_decision():
    """Decisions are identified positively, never by exclusion.

    The first version derived "decision" as *any lane status outside the
    search vocabulary*, which read ordinary progress states as refusals:
    the full suite caught `provider_read_required` being treated as a
    privacy-style decision, refusing a legitimate observe continuation
    (`tests/test_session.py::test_session_find_without_scene_returns_observe_continuation`).
    Inferring a reason nobody stated is the very overreach this rule exists
    to prevent, so the check may only recognise codes the contract lists.
    """
    assert "provider_read_required" not in LANE_DECISION_CODES
    assert "privacy_boundary" in LANE_DECISION_CODES
    assert LANE_DECISION_CODES.isdisjoint(LANE_OUTAGE_CODES)

    benign = {
        "partial": "provider_unavailable",
        "searched_windows": [_lane("provider_read_required")],
        "next": {"command": "observe"},
    }
    assert reason_provenance_violations(benign) == []


def test_a_refusal_and_a_partial_are_different_claims():
    violations = reason_provenance_violations(
        {"refusal": {"code": "privacy_boundary"}, "partial": "deadline_reached"}
    )
    assert len(violations) == 1
    assert "a refusal is an answer" in violations[0]


def test_an_outage_partial_may_not_speak_over_a_lane_decision():
    violations = reason_provenance_violations(
        {
            "partial": "child_unavailable",
            "searched_windows": [_lane("privacy_boundary")],
        }
    )
    assert any("say the reason you have" in item for item in violations)


def test_replay_is_never_advised_after_a_decision():
    """The mislabel was the symptom; this was the harm.

    The row-26 surface told the caller "Provider loss is transient: replay
    this exact fresh query once more", spending budget on an answer that
    could not change and reading as permission to retry past a privacy
    control.
    """
    violations = reason_provenance_violations(
        {
            "searched_windows": [_lane("privacy_boundary")],
            "next": {"command": "find"},
        }
    )
    assert any("not retried into an answer" in item for item in violations)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(
            {
                "refusal": {"code": "privacy_boundary"},
                "searched_windows": [_lane("privacy_boundary")],
            },
            id="a named refusal with no competing partial",
        ),
        pytest.param(
            {
                "partial": "child_unavailable",
                "searched_windows": [_lane("child_unavailable")],
                "next": {"command": "find"},
            },
            id="a genuine outage keeps its retry advice",
        ),
        pytest.param(
            {"partial": "ambiguity_cap_reached", "searched_windows": [_lane("searched")]},
            id="an ordinary interruption over a completed lane",
        ),
        pytest.param({}, id="a payload with nothing to contradict"),
    ],
)
def test_honest_payloads_report_nothing(payload: dict[str, object]):
    """The check must not flag everything; that would make it useless."""
    assert reason_provenance_violations(payload) == []


def test_the_find_boundary_refuses_to_publish_a_contradiction():
    """A builder that presets a reason the finalizer would not have chosen
    gets an error, not a shipped contradiction."""
    budget = FindBudget.parse(
        {
            "max_results": 5,
            "max_windows": 4,
            "max_provider_reads": 4,
            "max_view_transitions": 0,
            "deadline_ms": 1000,
        }
    )
    with pytest.raises(NavigationContractError) as error:
        make_payload(
            status="inconclusive",
            scope="workspace",
            query={"name": "Anything"},
            searched_windows=[_lane("privacy_boundary")],
            matches=[],
            budget=budget,
            freshness="unknown",
            partial="child_unavailable",
        )
    assert error.value.code == "contract_self_violation"
