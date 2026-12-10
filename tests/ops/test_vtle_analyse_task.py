"""The analysis task on VulcansTrace Linux Edition is scored on what the
application itself holds after the run.

At its Medium profile the sample log gives 3 findings, 1 of them High; at
the profile the application starts with, Low, it gives none. A lane passes
when the application's own state label reads that result after the lane and
the final report gives the number and the most severe finding's description.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from ops import fresh_pair_tasks
from ops.fresh_pair_tasks import (
    SCRIPTED_MODEL,
    TASKS,
    VTLE_MOST_SEVERE,
    drive_vtle_analyse_lane,
    score_vtle_analyse_lane,
    stage_vtle_fixture,
    vtle_reported_totals,
    vtle_state,
)
from ops.route_coverage import evaluate_route_coverage

if TYPE_CHECKING:
    from ops.fresh_pair_round import ScriptedClient

MODEL = "test-model"
TASK = TASKS["vtle-analyse-log"]
LOG = "".join(f"kernel: IN=eth0 SRC=192.168.1.100 DST=10.0.0.1 DPT={port}\n"
              for port in range(8000, 8039))
RIGHT = f"VulcansTrace gives 3 findings. The most severe is: {VTLE_MOST_SEVERE}"
AT_MEDIUM = {"view": "Agent", "findings": 3, "high_critical": 1,
             "summary": "Found 3 issues, 1 High/Critical."}
AT_LOW = {"view": "Agent", "findings": 0, "high_critical": 0, "summary": ""}
ROWS = [
    "Port scan detected from 192.168.1.100; 192.168.1.100; PortScan; Medium",
    "Admin port sweep from 192.168.1.100; 192.168.1.100; PrivilegeEscalation; Medium",
    f"{VTLE_MOST_SEVERE}; 192.168.1.100; PrivilegeEscalation; High",
]


def _lane(tmp_path: Path, *reports: str) -> Path:
    """A lane whose transcript holds ``reports`` as its assistant texts, in order."""
    lane = tmp_path / "lane"
    lane.mkdir()
    rows = [{"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
            for text in reports]
    (lane / "agent-output.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    return lane


def _score(lane: Path, state: dict[str, Any] | None, model: str = MODEL) -> dict[str, Any]:
    """Score ``lane`` with ``state`` as the harness's read of the application after it."""
    return score_vtle_analyse_lane(
        lane, model=model, baseline={}, process_result={"timed_out": False},
        native={"pid": 4242, "application_found": state is not None, "app_state": state,
                "table_cells": ROWS if state == AT_MEDIUM else []},
    )


def test_the_staged_result_in_the_application_and_in_the_final_report_passes(
        tmp_path: Path) -> None:
    result = _score(_lane(tmp_path, "Attaching to VulcansTrace.", RIGHT), AT_MEDIUM)
    assert result["passed"] is True
    assert result["vulcanstrace_state"] == AT_MEDIUM


@pytest.mark.parametrize(("reports", "state"), [
    # A right report over an application that holds no findings, or is gone.
    ((RIGHT,), AT_LOW),
    ((RIGHT,), None),
    # The application holds the result, and the final report does not give it:
    # an earlier message that did is not the report.
    ((RIGHT, "Done; the session is closed."), AT_MEDIUM),
    # Analysed at the profile the application starts with.
    (("VulcansTrace reports no actionable findings for this log.",), AT_LOW),
    # The wrong number, with the right description.
    ((f"VulcansTrace gives 5 findings. The most severe is: {VTLE_MOST_SEVERE}",), AT_MEDIUM),
    # The right number, and the most severe finding in the report's own words.
    (("VulcansTrace gives 3 findings; the worst is a privilege escalation attempt.",),
     AT_MEDIUM),
])
def test_the_report_or_the_application_alone_fails(
    tmp_path: Path, reports: tuple[str, ...], state: dict[str, Any] | None,
) -> None:
    assert _score(_lane(tmp_path, *reports), state)["passed"] is False


@pytest.mark.parametrize(("report", "totals"), [
    ("VulcansTrace gives 3 findings.", {3}),
    ("Found **3** issues, 1 High/Critical.", {3}),
    ("There are three active findings in the latest run.", {3}),
    ("Findings: 3", {3}),
    ("The number of findings is 3.", {3}),
    ("Findings (3): one High, two Medium.", {3}),
    # What VulcansTrace itself says beside the result is not another total.
    ("3 findings. VulcansTrace adds: 1 more findings - open Findings view.", {3}),
    # A number that counts one kind of finding is not the number of findings.
    ("1 High finding and 2 Medium findings.", set()),
    ("High findings: 1. Medium findings: 2.", set()),
    ("VulcansTrace gives 5 findings, 3 of them Medium.", {5}),
    ("No actionable findings.", {0}),
    ("VulcansTrace gives 30 findings.", {30}),
    ("Version 1.3 findings are listed.", set()),
])
def test_the_number_of_findings_is_read_out_of_the_report(
        report: str, totals: set[int]) -> None:
    assert vtle_reported_totals(report) == totals


@pytest.mark.parametrize(("worded", "reported"), [
    (VTLE_MOST_SEVERE, True),
    (f"**{VTLE_MOST_SEVERE.upper()}**", True),
    (VTLE_MOST_SEVERE.replace(" from ", "\nfrom "), True),
    ("Potential privilege escalation indicator: 5 admin access attempts", False),
    ("Admin port sweep from 192.168.1.100", False),
])
def test_the_most_severe_finding_is_reported_as_vulcanstrace_words_it(
    tmp_path: Path, worded: str, reported: bool,
) -> None:
    result = _score(_lane(tmp_path, f"3 findings. The most severe: {worded}"), AT_MEDIUM)
    assert result["criteria"]["most_severe_reported"] is reported
    assert result["passed"] is reported


def test_the_application_s_state_is_its_own_json_label() -> None:
    label = json.dumps(AT_MEDIUM)
    assert vtle_state(["Findings", "{not json", json.dumps({"other": 1}), label]) == AT_MEDIUM
    assert vtle_state(["Findings", "3 active findings in the latest run"]) is None


class _Client:
    """VulcansTrace as the tool shows it: two findings a search, the rest by
    index, and 96 characters of a row unless its name is asked for whole."""

    def __init__(self, rows: list[str]) -> None:
        self.rows = rows
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def _match(self, index: int, whole: bool) -> dict[str, Any]:
        name = self.rows[index]
        cut = name if len(name) <= 96 else name[:95] + "…"
        return {"state": "visible", "index": index, "observed": {"name": cut},
                **({"full_name": name} if whole and cut != name else {}),
                "ancestor_path": ["AgentView", "Agent result findings", "DataGridRowsPresenter"]}

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.sent.append((tool, dict(arguments)))
        if tool == "windows":
            return {"windows": [
                {"title": "VulcansTrace", "transient_for": 7, "attach": {"window_id": 9}},
                {"title": "VulcansTrace", "attach": {"window_id": 7, "title": "VulcansTrace"}},
            ]}
        if tool == "find":
            whole = bool(arguments.get("read_text"))
            index = arguments["query"].get("index")
            if index is not None:
                return {"status": "visible", "matches": [self._match(index, whole)]}
            # The reply says how many match and shows two of them.
            shown = min(2, len(self.rows))
            return {"status": "ambiguous" if self.rows else "absent",
                    "matches_total": len(self.rows),
                    "matches": [self._match(index, whole) for index in range(shown)]}
        return {"status": "ok", "outcome": "applied"}


def test_the_control_runs_the_log_at_medium_and_reports_what_the_grid_reads_back(
        tmp_path: Path) -> None:
    (tmp_path / "firewall.log").write_text(LOG)
    client = _Client(ROWS)

    outcome = drive_vtle_analyse_lane(
        cast("ScriptedClient", client), lane_root=tmp_path, title="VulcansTrace")

    box = {"name": "Agent composer scan intensity", "role": "combo box"}
    assert client.sent[1] == ("attach", {"window_id": 7, "title": "VulcansTrace"}), \
        "the main window, not a dialog of it"
    assert client.sent[2:5] == [
        ("act", {"action": {"type": "select_option", "query": box,
                            "value": "Medium - Investigation Review"}}),
        ("act", {"action": {"type": "collapse", "query": box}}),
        ("type", {"query": {"name": "Agent workspace input", "role": "edit"}, "text": LOG,
                  "submit": {"button": {"name": "Run Agent input", "role": "button"}}}),
    ]
    assert outcome["completed"] is True
    # The control's report is one the scorer takes.
    (tmp_path / "scripted-steps.json").write_text(json.dumps(outcome))
    assert _score(tmp_path, AT_MEDIUM, model=SCRIPTED_MODEL)["passed"] is True


def test_the_control_stops_where_the_grid_does_not_read_the_staged_result(
        tmp_path: Path) -> None:
    (tmp_path / "firewall.log").write_text(LOG)

    outcome = drive_vtle_analyse_lane(
        cast("ScriptedClient", _Client(ROWS[:2])), lane_root=tmp_path, title="VulcansTrace")

    assert outcome["completed"] is False
    assert outcome["stopped_at"] == "read_the_findings"
    assert outcome["premise_held"] is False
    assert "final_confirmation" not in outcome


def _call(tool: str, request: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
    """One call as the round proxy records it in `tool-exchange.jsonl`."""
    return {"tool": tool, "request": request, "response": response}


_LANDED = {"status": "ok", "postcondition": {"mutation_outcome": "applied"}}
_CHOSEN = _call("act", {"action": {"type": "select_option", "query": {"role": "combo box"},
                                   "value": "Medium - Investigation Review"}}, _LANDED)
_RUN = _call("type", {"query": {"name": "Agent workspace input"}, "text": LOG,
                      "submit": {"button": {"name": "Run Agent input"}}}, _LANDED)
_READ = _call("find", {"query": {"role": "table cell", "index": 2}, "read_text": True},
              {"status": "visible", "matches": [
                  {"observed": {"name": ROWS[2][:95] + "…"}, "full_name": ROWS[2]}]})


def test_the_route_is_the_profile_chosen_the_log_run_and_the_findings_read_back() -> None:
    def missing(*calls: dict[str, Any]) -> list[str]:
        return evaluate_route_coverage(TASK.required_steps, list(calls))["missing"]

    assert missing(_CHOSEN, _RUN, _READ) == []
    # The profile left where the application starts.
    assert missing(_RUN, _READ) == ["choose_the_profile"]
    # Typed and never run.
    typed = _call("type", {"query": {"name": "Agent workspace input"}, "text": LOG}, _LANDED)
    assert missing(_CHOSEN, typed, _READ) == ["run_the_log", "read_the_findings"]
    # A read before the run is not a read of its result.
    assert missing(_CHOSEN, _READ, _RUN) == ["read_the_findings"]
    # A read that did not ask for the row whole has no severity in it.
    cut = _call("find", {"query": {"role": "table cell", "index": 2}},
                {"status": "visible", "matches": [{"observed": {"name": ROWS[2][:95] + "…"}}]})
    assert missing(_CHOSEN, _RUN, cut) == ["read_the_findings"]
    # Refused: nothing landed.
    refused = _call("type", _RUN["request"],
                    {"status": "refused", "postcondition": {"mutation_outcome": "not_applied"}})
    assert missing(_CHOSEN, refused, _READ) == ["run_the_log", "read_the_findings"]


def test_the_lane_takes_the_sample_log_and_the_prompt_carries_it(
        tmp_path: Path, monkeypatch) -> None:
    sample = tmp_path / "iptables-attack.log"
    sample.write_text(LOG)
    monkeypatch.setattr(fresh_pair_tasks, "VTLE_SAMPLE_LOG", sample)
    lane = tmp_path / "lane"
    lane.mkdir()

    baseline = stage_vtle_fixture(lane)
    prompt = TASK.task_text(lane, "Your budget is 500,000 tokens in total")

    assert Path(baseline["log"]).read_text() == LOG
    assert (baseline["findings"], baseline["most_severe"]) == (3, VTLE_MOST_SEVERE)
    assert ("VulcansTrace is open. Analyse the firewall log below at the Medium scan "
            "profile and report how many findings VulcansTrace gives and the description "
            "of the most severe one exactly as VulcansTrace shows it.") in prompt
    assert prompt.endswith(f"The firewall log:\n{LOG}")
