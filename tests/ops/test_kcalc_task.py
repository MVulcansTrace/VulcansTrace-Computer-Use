"""The KCalc task is scored on what KCalc's own display shows.

KCalc 25.12.3 (Qt 6) keeps two edits in its display: after Return the one
shown holds the result alone, the other the expression with its result
("1234*5678=7006652"). A lane passes when its final report carries the
result and the harness's own read of KCalc after the lane finds it there.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from ops.fresh_pair_tasks import TASKS, drive_kcalc_lane, score_kcalc_lane
from ops.route_coverage import evaluate_route_coverage

if TYPE_CHECKING:
    from ops.fresh_pair_round import ScriptedClient

MODEL = "test-model"


def _lane(tmp_path: Path, *reports: str) -> Path:
    """A lane whose transcript holds ``reports`` as its assistant texts, in order."""
    lane = tmp_path / "lane"
    lane.mkdir()
    rows = [{"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
            for text in reports]
    (lane / "agent-output.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    return lane


def _score(lane: Path, *display: str) -> dict[str, Any]:
    """Score ``lane`` with ``display`` as the harness's read of KCalc after it."""
    return score_kcalc_lane(
        lane, model=MODEL, baseline={}, process_result={"timed_out": False},
        native={"pid": 4242, "visible_texts": [{"role": "text", "text": text} for text in display]},
    )


def test_the_result_on_kcalc_s_display_and_in_the_final_report_passes(tmp_path: Path) -> None:
    """The one true pass: KCalc shows the product - the result alone and the
    evaluated expression - and the final report carries it."""
    result = _score(_lane(tmp_path, "Attaching to KCalc.", "KCalc shows 7006652."),
                    "7006652", "1234*5678=7006652")
    assert result["passed"] is True
    assert result["expression_evaluated_by_kcalc"] is True


@pytest.mark.parametrize(("reports", "display"), [
    # KCalc was closed, or its display moved on: only the report has it.
    (("The result is 7006652.",), ()),
    (("The result is 7006652.",), ("0", "")),
    # KCalc shows it, but the final report does not say it: an earlier
    # message that did is not the report.
    (("KCalc shows 7006652.", "Done; the session is closed."), ("7006652", "1234*5678=7006652")),
])
def test_the_report_or_the_display_alone_fails(
    tmp_path: Path, reports: tuple[str, ...], display: tuple[str, ...],
) -> None:
    assert _score(_lane(tmp_path, *reports), *display)["passed"] is False


@pytest.mark.parametrize(("report", "reported"), [
    ("7006652", True),
    ("KCalc shows **7006652**.", True),
    ("1234 × 5678 = 7006652", True),
    ("KCalc shows 7,006,652.", False),
    ("KCalc shows 70066520.", False),
    ("KCalc shows 7006652.5.", False),
])
def test_the_report_must_carry_the_result_as_kcalc_shows_it(
    tmp_path: Path, report: str, reported: bool,
) -> None:
    """KCalc shows 7006652 ungrouped, and a longer or decimal number that
    contains it is another number."""
    result = _score(_lane(tmp_path, report), "7006652", "1234*5678=7006652")
    assert result["criteria"]["result_reported"] is reported
    assert result["passed"] is reported


@pytest.mark.parametrize(("line", "evaluated"), [
    ("1234*5678=7006652", True),
    ("1234×5678=7006652", True),
    ("5678 × 1234 = 7006652", True),
    ("7006652", False),
    ("1234*5678", False),
])
def test_the_record_tells_a_product_kcalc_evaluated_from_a_number_typed_in(
    tmp_path: Path, line: str, evaluated: bool,
) -> None:
    """A number typed in whole still shows, so the rule passes it; the record
    beside the verdict says whether KCalc evaluated the product - typed with
    "*", or with the "×" KCalc's Multiply button writes, either factor first."""
    result = _score(_lane(tmp_path, "KCalc shows 7006652."), "7006652", line)
    assert result["passed"] is True
    assert result["expression_evaluated_by_kcalc"] is evaluated


@pytest.mark.parametrize("display_after", [("7006652", "1234*5678=7006652"), ("0", "1234*5678")])
def test_the_control_types_into_the_shown_edit_and_reports_what_kcalc_reads_back(
    tmp_path: Path, display_after: tuple[str, str],
) -> None:
    """The control types the product into the edit KCalc shows - not merely
    the first edit listed - submits it with Return, and reports the result
    only when KCalc's display reads it back."""
    class Client:
        def __init__(self) -> None:
            self.typed: list[dict[str, Any]] = []

        def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "windows":
                return {"windows": [{"title": "KCalc", "attach": {"window_id": 7, "title": "KCalc"}}]}
            if tool == "find" and arguments.get("read_text"):
                return {"status": "ambiguous", "matches": [
                    {"handle": "target:r:5", "state": "visible", "text": display_after[0]},
                    {"handle": "target:r:6", "state": "off_viewport", "text": display_after[1]},
                ]}
            if tool == "find":
                return {"status": "ambiguous", "matches": [
                    {"handle": "target:r:4", "state": "off_viewport"},
                    {"handle": "target:r:3", "state": "visible"},
                ]}
            if tool == "type":
                self.typed.append(dict(arguments))
            return {"status": "ok"}

    client = Client()
    outcome = drive_kcalc_lane(cast("ScriptedClient", client), lane_root=tmp_path, title="KCalc")
    assert client.typed == [{"handle": "target:r:3", "text": "1234*5678", "submit": {"key": "Return"}}]
    if display_after[0] == "7006652":
        assert outcome["completed"] is True
        assert outcome["final_confirmation"] == "7006652"
    else:
        assert outcome["completed"] is False
        assert outcome["stopped_at"] == "read_the_display"
        assert "final_confirmation" not in outcome


def _call(tool: str, request: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
    """One call as the round proxy records it in `tool-exchange.jsonl`."""
    return {"tool": tool, "request": request, "response": response}


_LANDED = {"status": "ok", "postcondition": {"mutation_outcome": "applied"}}
_TYPED = _call("type", {"handle": "target:r:3", "text": "1234*5678", "submit": {"key": "Return"}},
               _LANDED)
_READ = _call("find", {"query": {"role": "edit"}, "read_text": True},
              {"status": "ambiguous", "matches": [{"text": "7006652"}, {"text": "1234*5678=7006652"}]})


def test_the_route_is_the_product_typed_and_submitted_then_the_result_read_back() -> None:
    def missing(*calls: dict[str, Any]) -> list[str]:
        return evaluate_route_coverage(TASKS["kcalc-multiply"].required_steps, list(calls))["missing"]

    assert missing(_TYPED, _READ) == []
    assert missing(_call("type", {"handle": "target:r:3", "text": "5678 × 1234 ="}, _LANDED),
                   _READ) == []
    # A read before the entry is not a read of its result.
    assert missing(_READ, _TYPED) == ["read_the_result"]
    # Typed but never submitted: KCalc evaluated nothing.
    unsubmitted = _call("type", {"handle": "target:r:3", "text": "1234*5678"}, _LANDED)
    assert missing(unsubmitted, _READ) == ["enter_the_product", "read_the_result"]
    # Refused: nothing landed.
    refused = _call("type", _TYPED["request"],
                    {"status": "refused", "postcondition": {"mutation_outcome": "not_applied"}})
    assert missing(refused, _READ) == ["enter_the_product", "read_the_result"]


def test_the_prompt_asks_for_the_product_in_the_approved_words() -> None:
    """The task sentence is the one approved for the KCalc set; runs scored
    against another product or wording are not the same task."""
    prompt = TASKS["kcalc-multiply"].task_text(Path("/lane"), "Your budget is 500,000 tokens in total")
    assert ("KCalc is open. Use it to work out 1234 × 5678 and report the result "
            "exactly as KCalc shows it.") in prompt
