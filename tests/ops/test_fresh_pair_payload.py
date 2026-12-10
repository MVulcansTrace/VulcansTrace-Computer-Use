"""Size the tool output a round read, and hold it to a budget.

Tool output is the dominant cost term of a fresh-pair round: every turn
re-sends the whole prior transcript, so 45 calls at 6.4 KB each billed
roughly 200k tokens. That went unnoticed until it was measured by hand,
which is the gap these tests close.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ops.fresh_pair_round import lane_exit_code  # noqa: E402
from ops.fresh_pair_tasks import measure_payload  # noqa: E402


def _call(tool: str, response: object) -> dict:
    return {"tool": tool, "request": {}, "response": response}


def test_payload_names_the_tool_and_call_that_spent_the_round():
    """A mean hides an outlier: one 17 KB response was 19% of a measured
    round, and averaging alone would never point at it."""
    calls = [
        _call("windows", {"windows": []}),
        _call("observe", {"targets": ["x" * 400]}),
        _call("close", {"status": {"capabilities": ["y" * 4000]}}),
    ]

    payload = measure_payload(calls)

    assert payload["calls"] == 3
    assert payload["largest_call"]["tool"] == "close"
    assert payload["largest_call"]["index"] == 3
    assert payload["per_tool"]["observe"]["calls"] == 1
    assert payload["response_bytes_total"] == sum(
        payload["per_tool"][tool]["bytes"] for tool in payload["per_tool"]
    )
    assert payload["bytes_per_call"] == round(payload["response_bytes_total"] / 3)


def test_payload_budget_verdict_tracks_the_measured_mean():
    calls = [_call("observe", {"targets": ["x" * 1000]})]

    assert measure_payload(calls, budget_bytes_per_call=100)["within_budget"] is False
    assert measure_payload(calls, budget_bytes_per_call=99999)["within_budget"] is True
    # No budget asked for is not a budget met.
    assert measure_payload(calls)["within_budget"] is None


def test_a_round_with_no_calls_leaves_the_budget_verdict_open():
    """Zero calls would divide by zero, or worse, report the cheapest
    possible round - a lane that never ran must not look thrifty."""
    payload = measure_payload([], budget_bytes_per_call=10)

    assert payload["calls"] == 0
    assert payload["response_bytes_total"] == 0
    assert payload["within_budget"] is None
    assert payload["largest_call"] is None



def test_exit_code_separates_task_failure_from_payload_cost():
    """An expensive pass is still a pass: the task verdict must survive a
    blown budget, and a blown budget must not be silent."""
    assert lane_exit_code({"passed": True, "payload": {"within_budget": True}}) == 0
    # No ceiling passed: nothing was asked, so nothing went unanswered.
    assert lane_exit_code({"passed": True, "payload": {"within_budget": None}}) == 0
    assert lane_exit_code({"passed": True, "payload": {"within_budget": False}}) == 3
    # A failing task reports the failure, whatever it cost to get there.
    assert lane_exit_code({"passed": False, "payload": {"within_budget": False}}) == 1
    assert lane_exit_code({"passed": False, "payload": {"within_budget": True}}) == 1


def test_a_ceiling_that_could_not_be_measured_is_not_a_ceiling_met():
    """`within_budget: None` means two different things; only one is a pass.

    Making the field abstain on an unreadable payload fixed the fabricated
    number (4 B/call for 40 real calls) but left the cost gate unreachable:
    `lane_exit_code` returned 0 for every None, so a paid lane still passed
    the byte gate while measuring nothing - now with a visible null instead
    of a fabricated four.
    """
    asked = {"passed": True,
             "payload": {"within_budget": None, "budget_bytes_per_call": 5120}}
    not_asked = {"passed": True,
                 "payload": {"within_budget": None, "budget_bytes_per_call": None}}

    assert lane_exit_code(asked) == 4, "an unmeasured ceiling must not read as met"
    assert lane_exit_code(not_asked) == 0
    # A task failure still outranks the cost answer, whatever it cost.
    assert lane_exit_code({"passed": False, "payload": dict(asked["payload"])}) == 1


def test_an_empty_receipt_is_a_measurement_and_a_missing_one_is_not():
    """Absence in every known shape abstains; a legitimately empty one does not.

    Keying the count on falsiness conflated `{"response": {}}` - a real
    measurement of zero - with a row carrying no receipt at all, and one
    such row abstains the whole lane.
    """
    empty = [{"name": "find", "response": {}}]
    missing = [{"name": "find", "response": {}}, {"name": "act", "mystery": 1}]

    measured = measure_payload(empty, budget_bytes_per_call=5120)
    unreadable = measure_payload(missing, budget_bytes_per_call=5120)

    assert measured["unreadable_responses"] == 0
    assert measured["within_budget"] is True, "an empty receipt is cheap, not unknown"
    assert unreadable["unreadable_indexes"] == [2], "an abstention names its cause"
    assert unreadable["within_budget"] is None
