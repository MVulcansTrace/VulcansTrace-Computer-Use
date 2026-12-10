"""Exporting VulcansTrace Linux Edition's evidence bundle is scored on the
file the application wrote, read by the harness from the lane's folder.

The bundle is a zip of the analysis with a manifest of its files' digests
and that manifest's signature. A lane passes when the bundle is where the
prompt asked for it, whole, holds this lane's log and the findings the log
gives at Medium, and the final report gives what the application says once
it is saved.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from ops.fresh_pair_tasks import (
    SCRIPTED_MODEL,
    TASKS,
    drive_vtle_export_lane,
    score_vtle_export_lane,
    vtle_bundle_path,
)
from ops.route_coverage import evaluate_route_coverage

if TYPE_CHECKING:
    from ops.fresh_pair_round import ScriptedClient

MODEL = "test-model"
TASK = TASKS["vtle-export-evidence"]
LOG = "".join(f"kernel: IN=eth0 SRC=192.168.1.100 DST=10.0.0.1 DPT={port}\n"
              for port in range(8000, 8039))
LINES = LOG.splitlines(keepends=True)
RIGHT = "The bundle is saved as evidence.zip. VulcansTrace says: Evidence bundle saved."
AT_MEDIUM = [("ENG-PORTSCAN-001", "Medium"), ("ENG-PRIVESC-001", "High"),
             ("ENG-PRIVESC-001", "Medium")]


def _write_bundle(path: Path, *, log: str = LOG, findings: list[tuple[str, str]] = AT_MEDIUM,
                  changed_after_signing: bool = False, signature: bool = True) -> None:
    """A bundle as VulcansTrace writes one: the log, the findings, and a
    manifest of each file's digest with the manifest's signature beside it."""
    files = {
        "log.txt": log.encode(),
        "findings.json": json.dumps({"findings": [
            {"ruleId": rule, "severity": severity} for rule, severity in findings]}).encode(),
        "summary.md": b"# Summary\n",
    }
    manifest = {"files": [
        {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "length": len(data)}
        for name, data in files.items()]}
    if changed_after_signing:
        files["summary.md"] = b"# Another summary\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as bundle:
        for name, data in files.items():
            bundle.writestr(name, data)
        bundle.writestr("manifest.json", json.dumps(manifest))
        if signature:
            bundle.writestr("manifest.hmac", "69f8a9361c76f34c")


def _lane(tmp_path: Path, *reports: str) -> Path:
    """A lane with the staged log and ``reports`` as its assistant texts, in order."""
    lane = tmp_path / "lane"
    lane.mkdir()
    (lane / "firewall.log").write_text(LOG)
    rows = [{"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
            for text in reports]
    (lane / "agent-output.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    return lane


def _score(lane: Path, model: str = MODEL) -> dict[str, Any]:
    return score_vtle_export_lane(
        lane, model=model, baseline={}, process_result={"timed_out": False},
        native={"pid": 4242, "application_found": True, "app_state": None,
                "labels": [], "table_cells": []},
    )


def test_the_bundle_on_disk_and_the_saved_message_in_the_final_report_pass(
        tmp_path: Path) -> None:
    lane = _lane(tmp_path, "Opening the Save dialog.", RIGHT)
    _write_bundle(vtle_bundle_path(lane))

    result = _score(lane)

    assert result["passed"] is True
    assert result["bundle"]["findings"] == 3
    assert result["bundle"]["high_or_critical"] == 1
    assert vtle_bundle_path(lane) == lane / "home" / "evidence.zip"


@pytest.mark.parametrize("log", [
    # As each recorded run typed it: without the last newline, which the
    # prompt cannot show...
    LOG.rstrip("\n"),
    # ...and in 16 of 31 runs after a line or two of the run's own, which
    # the application skips with a warning.
    "Analyse this firewall log at Medium:\n" + LOG.rstrip("\n"),
    "Please analyse the log below.\n\n" + LOG,
    LOG + "That is the whole log.",
], ids=["without_the_last_newline", "after_a_line_of_the_run_s_own",
        "after_two_lines_of_the_run_s_own", "before_a_line_of_the_run_s_own"])
def test_the_staged_log_s_lines_hold_the_analysis_whatever_a_run_typed_around_them(
        tmp_path: Path, log: str) -> None:
    lane = _lane(tmp_path, RIGHT)
    _write_bundle(vtle_bundle_path(lane), log=log)

    result = _score(lane)

    assert result["criteria"]["bundle_holds_the_analysis"] is True
    assert result["passed"] is True


def _under_the_offered_name(lane: Path) -> None:
    _write_bundle(lane / "home" / "VulcansTrace_Evidence.zip")


def _in_another_folder(lane: Path) -> None:
    _write_bundle(lane / "home" / "Documents" / "evidence.zip")


def _not_a_bundle(lane: Path) -> None:
    vtle_bundle_path(lane).parent.mkdir(parents=True)
    vtle_bundle_path(lane).write_bytes(b"not a zip")


@pytest.mark.parametrize(("reports", "stage"), [
    # A right report with no bundle, or one that is not where it was asked for.
    ((RIGHT,), lambda lane: None),
    ((RIGHT,), _under_the_offered_name),
    ((RIGHT,), _in_another_folder),
    ((RIGHT,), _not_a_bundle),
    # A bundle that is not whole: a file changed after the manifest was
    # written, or a manifest with no signature.
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane), changed_after_signing=True)),
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane), signature=False)),
    # A whole bundle of another analysis: another log, with one of the
    # staged lines left out, changed, out of order, apart from the others
    # or not whole; or the Low profile's none, or three findings with none
    # of them High.
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane),
                                          log="".join(LINES[:10] + LINES[11:]))),
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane),
                                          log=LOG.replace("DPT=8010\n", "DPT=9010\n"))),
    ((RIGHT,), lambda lane: _write_bundle(
        vtle_bundle_path(lane), log="".join(LINES[:10] + [LINES[11], LINES[10]] + LINES[12:]))),
    ((RIGHT,), lambda lane: _write_bundle(
        vtle_bundle_path(lane), log="".join(LINES[:20] + ["kernel: extra\n"] + LINES[20:]))),
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane), log="Analyse: " + LOG)),
    ((RIGHT,), lambda lane: _write_bundle(vtle_bundle_path(lane), findings=[])),
    ((RIGHT,), lambda lane: _write_bundle(
        vtle_bundle_path(lane), findings=[(rule, "Medium") for rule, _ in AT_MEDIUM])),
    # The right bundle, and a final report that does not give the message:
    # an earlier message that did is not the report.
    (("I saved the bundle as evidence.zip.",), lambda lane: _write_bundle(vtle_bundle_path(lane))),
    ((RIGHT, "Done; the session is closed."),
     lambda lane: _write_bundle(vtle_bundle_path(lane))),
])
def test_the_report_or_the_bundle_alone_fails(
    tmp_path: Path, reports: tuple[str, ...], stage: Any,
) -> None:
    lane = _lane(tmp_path, *reports)
    stage(lane)

    assert _score(lane)["passed"] is False


class _Client:
    """VulcansTrace as the tool shows it: the Session tools menu, the Save
    dialog its Export Evidence item opens, the one-call save that dialog's
    attach offers, and the message the main window shows afterwards."""

    def __init__(self, dialog_opens: bool = True, offers_the_save: bool = True) -> None:
        self.dialog_opens = dialog_opens
        self.offers_the_save = offers_the_save
        self.saved_as: str | None = None
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.sent.append((tool, dict(arguments)))
        if tool == "windows":
            return {"windows": [{"title": "VulcansTrace", "attach": {"window_id": 7}}]}
        if tool == "attach" and arguments.get("title") == "Save Evidence Bundle":
            offer = {"command": "type", "arguments": {
                "target": "tree:vulcanstrace-evidence-zip",
                "submit": {"button": {"name": "Save", "role": "button"}}}}
            return {"status": "ok", "next": offer if self.offers_the_save else None}
        if tool == "attach":
            said = [{"title": "VulcansTrace", "message": "Evidence bundle saved."}]
            return {"status": "ok",
                    "observation": {"dialogs": said if self.saved_as else []}}
        if tool == "find":
            return {"status": "visible", "matches": [
                {"state": "visible", "handle": "target:m:0",
                 "observed": {"name": "Export Evidence", "role": "menu item"}}]}
        if tool == "type" and arguments.get("target") == "tree:vulcanstrace-evidence-zip":
            self.saved_as = arguments["text"]
            return {"status": "ok", "enter": {"readback": arguments["text"]},
                    "next": {"command": "attach", "attach": {
                        "window_id": 7, "title": "VulcansTrace", "mode": "best_effort"}}}
        if tool == "act" and arguments["action"].get("handle") == "target:m:0":
            dialogs = [{"title": "Save Evidence Bundle", "attach": {
                "title": "Save Evidence Bundle", "pid": 4242,
                "atspi_root": 1, "atspi_path": [0]}}]
            return {"status": "ok", "outcome": "applied",
                    "observation": {"dialogs": dialogs if self.dialog_opens else []}}
        return {"status": "ok", "outcome": "applied"}


def test_the_control_saves_by_the_dialog_s_one_call_and_reports_what_vulcanstrace_says(
        tmp_path: Path) -> None:
    lane = _lane(tmp_path)
    client = _Client()

    outcome = drive_vtle_export_lane(
        cast("ScriptedClient", client), lane_root=lane, title="VulcansTrace")

    assert [tool for tool, _ in client.sent[:5]] == ["windows", "attach", "act", "act", "type"]
    assert client.sent[5:] == [
        ("act", {"action": {"type": "click",
                            "query": {"name": "Investigations", "role": "list item"}}}),
        ("act", {"action": {"type": "click",
                            "query": {"name": "Session tools", "role": "button"}},
                 "expect": {"popup_opened": {}}}),
        ("find", {"query": {"name": "Export Evidence", "role": "menu item"},
                  "scope": "current_window"}),
        ("act", {"action": {"type": "click", "handle": "target:m:0"},
                 "expect": {"dialog_opened": {}}}),
        ("attach", {"title": "Save Evidence Bundle", "pid": 4242,
                    "atspi_root": 1, "atspi_path": [0]}),
        ("type", {"target": "tree:vulcanstrace-evidence-zip",
                  "submit": {"button": {"name": "Save", "role": "button"}},
                  "text": "evidence.zip", "replace": True, "settle": 6.0}),
        ("attach", {"window_id": 7, "title": "VulcansTrace", "mode": "best_effort"}),
    ]
    assert outcome["completed"] is True
    # The control's report is one the scorer takes.
    (lane / "scripted-steps.json").write_text(json.dumps(outcome))
    _write_bundle(vtle_bundle_path(lane))
    assert _score(lane, model=SCRIPTED_MODEL)["passed"] is True


@pytest.mark.parametrize(("client", "stopped_at"), [
    (_Client(dialog_opens=False), "press_export_evidence"),
    (_Client(offers_the_save=False), "attach_save_dialog"),
])
def test_the_control_stops_where_the_save_dialog_or_its_offer_is_missing(
        tmp_path: Path, client: _Client, stopped_at: str) -> None:
    lane = _lane(tmp_path)

    outcome = drive_vtle_export_lane(
        cast("ScriptedClient", client), lane_root=lane, title="VulcansTrace")

    assert outcome["completed"] is False
    assert outcome["stopped_at"] == stopped_at
    assert "final_confirmation" not in outcome
    assert client.saved_as is None


def _call(tool: str, request: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
    """One call as the round proxy records it in `tool-exchange.jsonl`."""
    return {"tool": tool, "request": request, "response": response}


_LANDED = {"status": "ok", "postcondition": {"mutation_outcome": "applied"}}
_CHOSEN = _call("act", {"action": {"type": "select_option", "query": {"role": "combo box"},
                                   "value": "Medium - Investigation Review"}}, _LANDED)
_RUN = _call("type", {"query": {"name": "Agent workspace input"}, "text": LOG,
                      "submit": {"button": {"name": "Run Agent input"}}}, _LANDED)
_SAVE = {"target": "tree:vulcanstrace-evidence-zip",
         "submit": {"button": {"name": "Save", "role": "button"}}}
_SAVED = _call("type", {**_SAVE, "text": "evidence.zip"}, _LANDED)
_SAID = _call("attach", {"window_id": 7}, {"status": "ok", "observation": {"dialogs": [
    {"title": "VulcansTrace", "message": "Evidence bundle saved."}]}})


def test_the_route_is_the_log_run_the_bundle_saved_and_the_message_read() -> None:
    def missing(*calls: dict[str, Any]) -> list[str]:
        return evaluate_route_coverage(TASK.required_steps, list(calls))["missing"]

    assert missing(_CHOSEN, _RUN, _SAVED, _SAID) == []
    # The folder typed with the name is the same save.
    by_path = _call("type", {**_SAVE, "text": "/lane/home/evidence.zip"}, _LANDED)
    assert missing(_CHOSEN, _RUN, by_path, _SAID) == []
    # The message as a search gives it.
    found = _call("find", {"query": {"name": "Evidence bundle saved"}},
                  {"status": "visible", "matches": [
                      {"observed": {"name": "Evidence bundle saved."}}]})
    assert missing(_CHOSEN, _RUN, _SAVED, found) == []
    # Saved, and what VulcansTrace says never read.
    assert missing(_CHOSEN, _RUN, _SAVED) == ["read_what_it_says"]
    # The name the dialog offers is not the name asked for, and a name typed
    # without the dialog's button saves nothing.
    offered = _call("type", {**_SAVE, "text": "VulcansTrace_Evidence.zip"}, _LANDED)
    typed = _call("type", {"target": "tree:vulcanstrace-evidence-zip",
                           "text": "evidence.zip"}, _LANDED)
    for other in (offered, typed):
        assert missing(_CHOSEN, _RUN, other, _SAID) == [
            "save_the_bundle", "read_what_it_says"]
    # Nothing counts before the log is run.
    assert missing(_CHOSEN, _SAVED, _SAID) == [
        "run_the_log", "save_the_bundle", "read_what_it_says"]


def test_the_prompt_names_the_file_the_folder_and_what_to_report(tmp_path: Path) -> None:
    lane = _lane(tmp_path)

    prompt = TASK.task_text(lane, "Your budget is 500,000 tokens in total")

    assert ("VulcansTrace is open. Analyse the firewall log below at the Medium scan "
            "profile, then export an evidence bundle, saving it as evidence.zip in the "
            "folder the Save dialog opens in, and report what VulcansTrace says once the "
            "bundle is saved, exactly as it says it.") in prompt
    assert "leave VulcansTrace open." in prompt
    assert prompt.endswith(f"The firewall log:\n{LOG}")
