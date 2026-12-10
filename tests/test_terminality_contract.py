"""
The terminality contract, enforced in one place at publish time.

One principle — **terminality is about the world, not the request** — reached
the wrong answer through three separate mechanisms, each fixed in isolation:

  1. The correctable-request set, which let a refusal *code* decide whether
     an untouched desktop was terminal.
  2. ``_target_reference_refusal``, which hardcoded ``terminal: True`` and
     survived two rounds because the finalizer deferred to a pre-set value.
  3. The finalizer's omitted-``dispatched`` default, which demanded a literal
     ``dispatched: False`` and so left handle-authority refusals terminal. A
     fresh agent, told correctly which addressing to use instead, obeyed the
     stop sign and spent its last 13 calls on empty waits.

Each cost a live agent round, and unit green never showed any of them,
because every test asserted the branch it was written for. These tests
assert the *published payload* instead: whatever branch ran, the certainty
fields an agent reads must not contradict each other.
"""
from __future__ import annotations

import itertools
from typing import Any

import pytest

from src.mcp_agent_results import (
    _finalize_agent_mutation_result,
    terminality_violations,
)
from src.sdk.navigation_contract import NavigationContractError


def test_a_stop_sign_over_an_untouched_desktop_is_a_violation():
    """Mechanism 3, stated as the rule rather than as a branch."""
    violations = terminality_violations(
        {"status": "refused"},
        {"mutation_outcome": "not_applied", "terminal": True},
    )
    assert violations
    assert "terminality is about the world" in violations[0]


@pytest.mark.parametrize(
    "value,postcondition,expected",
    [
        pytest.param(
            {"dispatched": True},
            {"mutation_outcome": "unknown", "terminal": True, "verified": True,
             "retry_allowed": False},
            "verified",
            id="terminal_beside_verified",
        ),
        pytest.param(
            {"dispatched": True},
            {"mutation_outcome": "unknown", "terminal": True,
             "retry_allowed": True},
            "retry_allowed",
            id="stop_and_go_at_once",
        ),
        pytest.param(
            {"dispatched": True},
            {"mutation_outcome": "applied", "retry_allowed": True},
            "may have landed",
            id="replay_of_an_applied_mutation",
        ),
        pytest.param(
            {"dispatched": True},
            {"mutation_outcome": "applied", "retry_allowed": None},
            "forbids replay",
            id="no_replay_outcome_left_undecided",
        ),
    ],
)
def test_each_contradiction_is_named(
    value: dict[str, Any],
    postcondition: dict[str, Any],
    expected: str,
) -> None:
    violations = terminality_violations(value, postcondition)
    assert violations, "a contradiction shipped undetected"
    assert any(expected in violation for violation in violations)


def test_a_coherent_payload_has_nothing_to_report():
    """The detector must not flag everything; that would be as useless as
    flagging nothing."""
    assert not terminality_violations(
        {"status": "refused"},
        {"mutation_outcome": "not_applied", "terminal": False,
         "retry_allowed": True, "verified": False},
    )
    assert not terminality_violations(
        {"dispatched": True},
        {"mutation_outcome": "unknown", "terminal": True,
         "retry_allowed": False, "verified": False},
    )


def test_an_unknown_label_over_an_untouched_desktop_is_not_uncertainty():
    """Mechanism 4, found live and paid for in a lost round.

    A missing-target `enter_text` validation error was classified `unknown`
    because selector resolution runs *inside* the handler, so
    `handler_started` was already true. The `unknown`/`ambiguous` carve-out
    then let `terminal: true` ship over a desktop the same payload proved
    untouched — revision 42 -> 42, zero causal events, zero effects. The
    harness's task-stop gate latched on that terminal result and every
    later input call, `recover` and `close` included, refused
    `task_stopped`: a passing provider lost its remaining 24 calls to a
    session it was correctly told it could not escape.
    """
    live_shape = {
        "status": "error",
        "error_type": "ActionFailed",
        "error": "semantic action requires a target ID or control selector",
        "revision_before": 42,
        "revision_after": 42,
        "causal_event_count": 0,
    }
    violations = terminality_violations(
        live_shape,
        {"mutation_outcome": "unknown", "terminal": True, "retry_allowed": False,
         "verified": False},
    )
    assert violations
    assert "an unknown label is not uncertainty" in violations[0]


def test_genuine_uncertainty_stays_terminal_without_world_evidence():
    """The carve-out must survive: a dispatch whose effect nobody can read
    is exactly what terminal is for. Absent evidence is never read as proof
    that nothing happened."""
    assert not terminality_violations(
        {"status": "error", "revision_before": 42},  # no revision_after
        {"mutation_outcome": "unknown", "terminal": True, "retry_allowed": False,
         "verified": False},
    )
    assert not terminality_violations(
        {"status": "error", "revision_before": 42, "revision_after": 57,
         "causal_event_count": 3},
        {"mutation_outcome": "unknown", "terminal": True, "retry_allowed": False,
         "verified": False},
    )


def test_the_finalizer_refuses_to_publish_a_contradiction_it_did_not_author():
    """A builder that presets a field the finalizer would not have chosen
    gets an error, not a shipped contradiction."""
    with pytest.raises(NavigationContractError) as error:
        _finalize_agent_mutation_result(
            "act",
            {
                "status": "ok",
                "dispatched": True,
                "outcome": "unknown",
                "postcondition": {"terminal": True, "verified": True, "checks": []},
            },
        )
    assert error.value.code == "contract_self_violation"
    assert "verified" in error.value.message


@pytest.mark.parametrize(
    "status,dispatched,outcome",
    itertools.product(
        ("ok", "error", "refused"),
        (True, False, None),
        ("applied", "not_applied", "unknown", "ambiguous", "verified", None),
    ),
)
def test_no_reachable_combination_publishes_a_contradiction(
    status: str,
    dispatched: bool | None,
    outcome: str | None,
) -> None:
    """The invariant over the cross-product, which is what the three
    single-branch fixes could not establish between them.

    ``dispatched=None`` here means the key is OMITTED, which the tri-state
    contract reads as a known NO. The published UNKNOWN - the key present and
    null - is a different payload and is covered by its own tests below.
    Some cells are now deliberately unpublishable rather than silently
    accepted, and the set is narrower than it was. The admission half of the
    claim survives: ``refused`` says the REQUESTED mutation was turned away
    before reaching a primitive, so it cannot ride a payload whose primary
    invocation fact is YES. A producer in that state must fix its status,
    not its receipt.

    The effect half does NOT survive, and its removal is the point of the
    scoped model: a primitive can be invoked and be known to have had zero
    effect. ``dispatched: true`` beside ``not_applied`` is that result -
    the Windows keyboard batch SendInput accepts and reports zero
    insertions for - and it is legitimate, not a contradiction.
    """
    value: dict[str, object] = {"status": status, "postcondition": {"checks": []}}
    if dispatched is not None:
        value["dispatched"] = dispatched
    if outcome is not None:
        value["outcome"] = outcome
    if status == "refused":
        value["refusal"] = {"code": "handle_authority_unavailable"}

    post_dispatch_refusal_label = dispatched is True and status == "refused"
    if post_dispatch_refusal_label:
        with pytest.raises(NavigationContractError) as error:
            _finalize_agent_mutation_result("act", value)
        assert error.value.code == "contract_self_violation"
        assert "pre-dispatch refusal label" in error.value.message
        return

    projected = _finalize_agent_mutation_result("act", value)
    assert not terminality_violations(projected, projected["postcondition"])
