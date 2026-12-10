"""Selecting the most severe finding in VulcansTrace Linux Edition is scored
on what the application itself shows selected after the run.

The sample log's High finding and one of its Medium findings share a rule
ID, so the evidence line tells them apart. A finding is selected in either
of two places: over the Findings table, which then reads "Selected: ...",
or in the Agent's Selected Finding panel. A lane passes when one of them
shows the High finding after the lane and the final report gives its rule
ID and its evidence.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from ops.fresh_pair_tasks import (
    SCRIPTED_MODEL,
    TASKS,
    VTLE_MOST_SEVERE,
    VTLE_SELECTED_IN_FINDINGS,
    drive_vtle_open_finding_lane,
    score_vtle_open_finding_lane,
)
from ops.route_coverage import evaluate_route_coverage

if TYPE_CHECKING:
    from ops.fresh_pair_round import ScriptedClient

MODEL = "test-model"
TASK = TASKS["vtle-open-finding"]
LOG = "".join(f"kernel: IN=eth0 SRC=192.168.1.100 DST=10.0.0.1 DPT={port}\n"
              for port in range(8000, 8039))
RIGHT = "The most severe finding is ENG-PRIVESC-001. Its evidence: Admin port access spike."
TIME = "2026-01-19 10:15 - 10:16"
ROWS = [
    f"ENG-PORTSCAN-001; Medium; 1; Low; Many distinct destination ports; Port Scan; "
    f"192.168.1.100; multiple ports; {TIME}; T1046; Port scan detected from 192.168.1.100",
    f"ENG-PRIVESC-001; High; 1; Low; Admin port access spike; Privilege Escalation; "
    f"192.168.1.100; admin ports in 5min window; {TIME}; T1068, T1548; {VTLE_MOST_SEVERE}",
    f"ENG-PRIVESC-001; Medium; 1; Low; Admin port sweep; Privilege Escalation; "
    f"192.168.1.100; ports 22, 3389, 445, 3306, 5900; {TIME}; T1068, T1548; "
    f"Admin port sweep from 192.168.1.100",
]
MEDIUM_SELECTED = "Selected: ENG-PRIVESC-001 - Medium - 192.168.1.100 -> ports 22, 3389, 445, 3306, 5900"
NOTHING_SELECTED = "Select a finding to investigate, suppress, resolve, or verify"
IN_FINDINGS = ["Findings", VTLE_SELECTED_IN_FINDINGS]
IN_THE_AGENT = ["Selected Finding", "High", VTLE_MOST_SEVERE, "ENG-PRIVESC-001",
                "Admin port access spike", "T1068, T1548"]
MEDIUM_IN_THE_AGENT = ["Selected Finding", "Medium", "Admin port sweep from 192.168.1.100",
                       "ENG-PRIVESC-001", "Admin port sweep", "T1068, T1548"]


def _lane(tmp_path: Path, *reports: str) -> Path:
    """A lane whose transcript holds ``reports`` as its assistant texts, in order."""
    lane = tmp_path / "lane"
    lane.mkdir()
    rows = [{"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
            for text in reports]
    (lane / "agent-output.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    return lane


def _score(lane: Path, labels: list[str], model: str = MODEL) -> dict[str, Any]:
    """Score ``lane`` with ``labels`` as the harness's read of the application after it."""
    return score_vtle_open_finding_lane(
        lane, model=model, baseline={}, process_result={"timed_out": False},
        native={"pid": 4242, "application_found": True, "app_state": None,
                "labels": labels, "table_cells": []},
    )


@pytest.mark.parametrize("labels", [IN_FINDINGS, IN_THE_AGENT])
def test_the_finding_shown_selected_and_given_in_the_final_report_passes(
        tmp_path: Path, labels: list[str]) -> None:
    result = _score(_lane(tmp_path, "Opening Investigations.", RIGHT), labels)
    assert result["passed"] is True


@pytest.mark.parametrize(("reports", "labels"), [
    # A right report over an application that shows another finding selected,
    # none, or a view that no longer shows the selection.
    ((RIGHT,), ["Findings", MEDIUM_SELECTED]),
    ((RIGHT,), MEDIUM_IN_THE_AGENT),
    ((RIGHT,), ["Findings", NOTHING_SELECTED]),
    ((RIGHT,), ["Agent", "Select a finding to inspect its evidence and actions here."]),
    ((RIGHT,), []),
    # The finding shows selected, and the final report does not give it: an
    # earlier message that did is not the report.
    ((RIGHT, "Done; the session is closed."), IN_FINDINGS),
    # The evidence of the Medium finding that shares the rule ID.
    (("The most severe finding is ENG-PRIVESC-001. Its evidence: Admin port sweep.",),
     IN_FINDINGS),
    # The evidence without the rule ID.
    (("Its evidence: Admin port access spike.",), IN_FINDINGS),
])
def test_the_report_or_the_selection_alone_fails(
    tmp_path: Path, reports: tuple[str, ...], labels: list[str],
) -> None:
    assert _score(_lane(tmp_path, *reports), labels)["passed"] is False


def test_a_report_dressed_in_marks_still_gives_the_rule_and_the_evidence(tmp_path: Path) -> None:
    report = "- **Rule ID:** `eng-privesc-001`\n- **Evidence:** Admin port\naccess spike"
    assert _score(_lane(tmp_path, report), IN_FINDINGS)["passed"] is True


class _Client:
    """VulcansTrace as the tool shows it: the Findings table two rows a
    search, a row whole only when asked, a handle only for a row read alone,
    and what the view says is selected. Which two rows a search shows
    changes from run to run."""

    def __init__(self, presses_land: bool = True, shown: tuple[int, int] = (0, 1)) -> None:
        self.presses_land = presses_land
        self.shown = shown
        self.selected: int | None = None
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def _match(self, index: int, whole: bool, alone: bool) -> dict[str, Any]:
        name = ROWS[index]
        return {"state": "visible", "index": index,
                "handle": f"target:r:{index}" if alone else None,
                "observed": {"name": name[:95] + "…"},
                **({"full_name": name} if whole else {}),
                "ancestor_path": ["FindingsView", "Findings Table", "DataGridRowsPresenter"]}

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.sent.append((tool, dict(arguments)))
        if tool == "windows":
            return {"windows": [{"title": "VulcansTrace", "attach": {"window_id": 7}}]}
        if tool == "find" and arguments["query"].get("name") == "Selected:":
            if self.selected is None:
                return {"status": "absent", "matches": []}
            rule, severity, _, _, _, _, source, target, *_ = ROWS[self.selected].split("; ")
            return {"status": "visible", "matches": [{"state": "visible", "observed": {
                "name": f"Selected: {rule} - {severity} - {source} -> {target}"}}]}
        if tool == "find":
            whole = bool(arguments.get("read_text"))
            index = arguments["query"].get("index")
            if index is not None:
                return {"status": "visible", "matches": [self._match(index, whole, alone=True)]}
            return {"status": "ambiguous", "matches_total": len(ROWS),
                    "matches": [self._match(index, whole, alone=False) for index in self.shown]}
        handle = (arguments.get("action") or {}).get("handle")
        if tool == "act" and handle and self.presses_land:
            self.selected = int(handle.rsplit(":", 1)[1])
        return {"status": "ok", "outcome": "applied"}


@pytest.mark.parametrize(("shown", "row_reads"), [
    # The High row is one of the two a search shows, with no handle: it is
    # read once more, alone, for one.
    ((0, 1), [None, 2, 1]),
    # The High row is the one read alone, and that read carries its handle.
    ((2, 0), [None, 1]),
])
def test_the_control_presses_the_most_severe_row_and_reports_it_as_the_table_reads(
        tmp_path: Path, shown: tuple[int, int], row_reads: list[int | None]) -> None:
    (tmp_path / "firewall.log").write_text(LOG)
    client = _Client(shown=shown)

    outcome = drive_vtle_open_finding_lane(
        cast("ScriptedClient", client), lane_root=tmp_path, title="VulcansTrace")

    assert [tool for tool, _ in client.sent[:5]] == ["windows", "attach", "act", "act", "type"]
    assert client.sent[5] == ("act", {"action": {
        "type": "click", "query": {"name": "Investigations", "role": "list item"}}})
    assert [arguments["query"].get("index") for tool, arguments in client.sent[6:]
            if tool == "find" and arguments["query"].get("role") == "table cell"] == row_reads
    presses = [arguments["action"] for tool, arguments in client.sent[6:] if tool == "act"]
    assert presses == [{"type": "click", "handle": "target:r:1"}], \
        "the High row, by the handle the tool gave for it"
    assert outcome["completed"] is True
    # The control's report is one the scorer takes.
    (tmp_path / "scripted-steps.json").write_text(json.dumps(outcome))
    assert _score(tmp_path, IN_FINDINGS, model=SCRIPTED_MODEL)["passed"] is True


def test_the_control_stops_where_the_view_does_not_read_the_finding_selected(
        tmp_path: Path) -> None:
    (tmp_path / "firewall.log").write_text(LOG)

    outcome = drive_vtle_open_finding_lane(
        cast("ScriptedClient", _Client(presses_land=False)), lane_root=tmp_path,
        title="VulcansTrace")

    assert outcome["completed"] is False
    assert outcome["stopped_at"] == "read_the_selection"
    assert "final_confirmation" not in outcome


def _call(tool: str, request: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
    """One call as the round proxy records it in `tool-exchange.jsonl`."""
    return {"tool": tool, "request": request, "response": response}


_LANDED = {"status": "ok", "postcondition": {"mutation_outcome": "applied"}}
_CHOSEN = _call("act", {"action": {"type": "select_option", "query": {"role": "combo box"},
                                   "value": "Medium - Investigation Review"}}, _LANDED)
_RUN = _call("type", {"query": {"name": "Agent workspace input"}, "text": LOG,
                      "submit": {"button": {"name": "Run Agent input"}}}, _LANDED)
_ROW = _call("find", {"query": {"role": "table cell", "index": 1}, "read_text": True},
             {"status": "visible", "matches": [
                 {"observed": {"name": ROWS[1][:95] + "…"}, "full_name": ROWS[1]}]})
_PRESSED = _call("act", {"action": {"type": "click", "handle": "target:r:1"}}, _LANDED)
_SELECTED = _call("find", {"query": {"name": "Selected:"}},
                  {"status": "visible", "matches": [
                      {"observed": {"name": VTLE_SELECTED_IN_FINDINGS}}]})


def test_the_route_is_the_log_run_the_finding_read_and_its_selection_read_back() -> None:
    def missing(*calls: dict[str, Any]) -> list[str]:
        return evaluate_route_coverage(TASK.required_steps, list(calls))["missing"]

    assert missing(_CHOSEN, _RUN, _ROW, _PRESSED, _SELECTED) == []
    # The row of the Medium finding that shares the rule ID is not that read.
    medium = _call("find", {"query": {"role": "table cell", "index": 2}, "read_text": True},
                   {"status": "visible", "matches": [
                       {"observed": {"name": ROWS[2][:95] + "…"}, "full_name": ROWS[2]}]})
    assert missing(_CHOSEN, _RUN, medium, _PRESSED, _SELECTED) == ["read_the_finding"]
    # Pressed, and never read back as the selected one.
    assert missing(_CHOSEN, _RUN, _ROW, _PRESSED) == ["select_the_finding"]
    # Another finding reads as selected.
    other = _call("find", {"query": {"name": "Selected:"}},
                  {"status": "visible", "matches": [{"observed": {"name": MEDIUM_SELECTED}}]})
    assert missing(_CHOSEN, _RUN, _ROW, _PRESSED, other) == ["select_the_finding"]
    # Nothing counts before the log is run.
    assert missing(_CHOSEN, _ROW, _SELECTED) == [
        "run_the_log", "read_the_finding", "select_the_finding"]


def test_the_prompt_asks_for_the_selection_and_to_leave_it_showing(tmp_path: Path) -> None:
    (tmp_path / "firewall.log").write_text(LOG)

    prompt = TASK.task_text(tmp_path, "Your budget is 500,000 tokens in total")

    assert ("VulcansTrace is open. Analyse the firewall log below at the Medium scan "
            "profile, then select the most severe finding and report its rule ID and its "
            "evidence exactly as VulcansTrace shows them.") in prompt
    assert "leave VulcansTrace open, showing that finding selected." in prompt
    assert prompt.endswith(f"The firewall log:\n{LOG}")
