"""What `dispatched` is allowed to say, and what it may never say.

Three facts are independent: whether the request was admitted, whether an
action-directed platform primitive was invoked, and whether the world changed.
Collapsing the middle one into either of the others is what these tests exist
to catch, because both collapses have already shipped once:

* "we could not read whether it crossed" published as "it did not cross",
  which invites a replay over a desktop that may already have been mutated;
* a real handoff published as a pre-dispatch refusal, which asserts an
  untouched desktop the tool cannot certify.

The published vocabulary is tri-state: absent/False = NO, True = YES,
None = UNKNOWN.
"""

from __future__ import annotations

import pytest

from src.mcp_agent_results import (
    _finalize_agent_mutation_result,
    terminality_violations,
)
from src.platform.dispatch_scope import (
    DispatchLeg,
    DispatchScope,
    current_scope,
    mark,
    mark_unknown,
    request_scope,
)
from src.sdk.navigation_contract import NavigationContractError


def _act(**fields: object) -> dict[str, object]:
    """An act payload whose world evidence says nothing changed.

    The act route always emits these three fields - they are written after the
    `finally` in `_act_once` - so every real transport-loss payload carries
    them. A test that omitted them would be exercising a shape this route
    cannot produce.
    """
    base: dict[str, object] = {
        "status": "error",
        "error_type": "ActionFailed",
        "error": "boom",
        "outcome": "unknown",
        "revision_before": 42,
        "revision_after": 42,
        "causal_event_count": 0,
    }
    base.update(fields)
    return base


# ── the three states over an unchanged world ──────────────────────────


def test_a_known_undispatched_stop_over_an_untouched_desktop_is_still_refused() -> None:
    """The existing guard, unweakened: this is the one that must keep firing.

    A payload that knows nothing was dispatched and also shows the world
    unchanged has nothing to be terminal about.
    """
    with pytest.raises(NavigationContractError) as error:
        _finalize_agent_mutation_result("act", _act())
    assert error.value.code == "contract_self_violation"
    assert "an unknown label is not uncertainty" in error.value.message


def test_an_unconfirmed_dispatch_over_an_unchanged_world_is_publishable() -> None:
    """UNKNOWN is uncertainty about the world, not a claim about the request.

    A worker that died after the write may well have run the primitive, so a
    steady revision and zero causal events are exactly what this state looks
    like from here. Before the tri-state contract the producer's only options
    were to raise or to assert a handoff it could not prove.
    """
    projected = _finalize_agent_mutation_result("act", _act(dispatched=None))
    assert projected["postcondition"]["terminal"] is True
    assert projected["postcondition"]["mutation_outcome"] == "unknown"
    assert projected["postcondition"]["retry_allowed"] is False
    assert projected["dispatched"] is None


def test_a_confirmed_dispatch_with_no_observed_mutation_is_publishable() -> None:
    projected = _finalize_agent_mutation_result("act", _act(dispatched=True))
    assert projected["postcondition"]["terminal"] is True
    assert projected["postcondition"]["mutation_outcome"] == "unknown"


def test_a_dispatch_with_observed_mutation_takes_the_ordinary_path() -> None:
    projected = _finalize_agent_mutation_result(
        "act",
        _act(
            status="ok",
            outcome="applied",
            revision_after=43,
            causal_event_count=4,
            dispatched=True,
        ),
    )
    assert projected["postcondition"]["mutation_outcome"] == "applied"
    assert projected["postcondition"]["terminal"] is False
    assert projected["postcondition"]["retry_allowed"] is False


# ── the pre-dispatch label may not outlive the boundary ───────────────


@pytest.mark.parametrize("fact", [True, None])
def test_a_post_dispatch_result_may_not_wear_a_pre_dispatch_refusal_label(
    fact: bool | None,
) -> None:
    """`not_applied` asserts an untouched desktop and invites a retry.

    Once a primitive was invoked - or may have been - that claim is false. The
    repair belongs at the raise site's status, never in the dispatch receipt,
    so this is a rejection rather than a quiet rewrite.
    """
    violations = terminality_violations(
        {"status": "refused", "dispatched": fact},
        {"mutation_outcome": "not_applied", "terminal": False, "retry_allowed": True},
    )
    assert any("pre-dispatch refusal label" in v for v in violations)

@pytest.mark.parametrize("fact", [True, None])
def test_a_refusal_status_is_itself_a_pre_dispatch_claim(fact: bool | None) -> None:
    """`refused` is the ADMISSION half of the same claim.

    An agent reads a refusal as "the desktop is as you left it" whatever the
    outcome label says, so a refusal beside a dispatch fact that contradicts
    it is false reassurance even when the outcome is honestly `unknown`. A
    narrower version of this invariant keyed only on `not_applied`, and this
    payload went straight through it.
    """
    with pytest.raises(NavigationContractError) as error:
        _finalize_agent_mutation_result(
            "act",
            {
                "status": "refused",
                "outcome": "unknown",
                "refusal": {"code": "handle_authority_unavailable"},
                "dispatched": fact,
            },
        )
    assert error.value.code == "contract_self_violation"
    assert "pre-dispatch refusal label" in error.value.message



def test_a_genuine_pre_dispatch_refusal_is_unchanged() -> None:
    """The common case must not become noisier: absent key, no violation."""
    projected = _finalize_agent_mutation_result(
        "act",
        {
            "status": "refused",
            "outcome": "not_applied",
            "refusal": {"code": "handle_authority_unavailable"},
        },
    )
    assert "dispatched" not in projected
    assert projected["postcondition"]["terminal"] is False
    assert not terminality_violations(projected, projected["postcondition"])


# ── aggregation: no leg can erase an earlier one ──────────────────────


def test_a_later_failing_leg_cannot_erase_an_earlier_dispatch() -> None:
    """The single-slot receipt lost exactly this, publishing a dispatched
    action as never-dispatched."""
    scope = DispatchScope()
    scope.record(DispatchLeg("press_key", True))
    scope.record(DispatchLeg("type_text", False))
    assert scope.verdict() is True


def test_unknown_survives_a_later_known_no() -> None:
    scope = DispatchScope()
    scope.record(DispatchLeg("backend_call", None))
    scope.record(DispatchLeg("click_at", False))
    assert scope.verdict() is None


def test_a_confirmed_leg_outranks_an_unconfirmed_one() -> None:
    scope = DispatchScope()
    scope.record(DispatchLeg("backend_call", None))
    scope.record(DispatchLeg("click_at", True))
    assert scope.verdict() is True


def test_all_known_no_legs_stay_no() -> None:
    scope = DispatchScope()
    scope.record(DispatchLeg("click", False))
    scope.record(DispatchLeg("focus", False))
    assert scope.verdict() is False


def test_an_attempt_reads_only_its_own_legs() -> None:
    """Retries share one scope so the request answer stays honest, while each
    attempt still reports what it alone did."""
    scope = DispatchScope()
    scope.record(DispatchLeg("click", True))
    second_attempt = len(scope)
    scope.record(DispatchLeg("click", False))
    assert scope.verdict(since=second_attempt) is False
    assert scope.verdict() is True


# ── scope lifecycle ───────────────────────────────────────────────────


def test_marks_outside_a_request_record_nothing() -> None:
    """A bare backend call or a diagnostic must not invent a request."""
    mark()
    mark_unknown()
    assert current_scope() is None


def test_a_nested_command_joins_rather_than_replaces_the_scope() -> None:
    """`act` -> `recover` is one MCP request and must be one answer; a joiner
    that reset the token would tear the scope down under its own caller."""
    with request_scope() as outer:
        mark()
        with request_scope() as inner:
            assert inner is outer
        assert current_scope() is outer
        sure, _ = outer.take_marks()
        assert sure == 1
    assert current_scope() is None


def test_an_exception_still_clears_the_scope() -> None:
    """Evidence from a torn-down request may never leak into the next one."""
    with pytest.raises(RuntimeError):
        with request_scope():
            raise RuntimeError("cancelled mid-leg")
    assert current_scope() is None
