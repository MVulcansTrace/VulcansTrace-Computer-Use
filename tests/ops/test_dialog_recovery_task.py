"""Dialog-recovery scoring: a model run is judged on what its task asks."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ops.fresh_pair_tasks import (SCRIPTED_MODEL, SOURCE_NOTE, digest,  # noqa: E402
                                  expected_copy_bytes, score_dialog_recovery_lane)

MODEL = "test-model"
EDITOR = 4242
CHAIN = ["source-note.txt (/tmp/lane/a/files) - Text Editor", "panel", "group", "panel",
         "source-note.txt", "panel", "pane"]
REPORT = (
    "Ancestor chain of the text area, root to parent:\n"
    "1. `source-note.txt (…/a/files) - Text Editor` (window)\n2. panel\n3. group\n"
    "4. panel (2)\n5. source-note.txt (tab)\n6. panel (3)\n7. pane <- direct parent\n"
    "Save As opened and recover dismissed it; the line was replaced; recover "
    "dismissed Save Changes? and the document is open and unsaved."
)
EDITED = expected_copy_bytes().decode().rstrip("\n")


def _seen(*titles: str) -> dict[str, Any]:
    return {"status": "ok", "dialogs": [{"title": title} for title in titles]}


def _call(tool: str, request: dict[str, Any] | None = None, **response: Any) -> dict[str, Any]:
    return {"tool": tool, "request": request or {}, "response": response}


def _press(chord: str, *dialogs: str) -> dict[str, Any]:
    return _call("act", {"action": {"type": "press_key", "key": chord}, "mode": "best_effort"},
                 observation=_seen(*dialogs))


def _chain(max_depth: int, node: str = "tree:document") -> dict[str, Any]:
    path = [{"id": f"tree:{index}", "label": label} for index, label in enumerate(CHAIN)]
    path = path if max_depth == 0 else path[-max_depth:]
    return _call("ancestor_path", {"node_id": node, "max_depth": max_depth},
                 status="ok", node_id=node, max_depth=max_depth, count=len(path), path=path)


def _faithful_run() -> list[dict[str, Any]]:
    """Every step the task asks, the way the five DeepSeek runs took them."""
    return [
        _call("windows", windows=[{"window_id": EDITOR, "title": "source-note.txt - Text Editor"}]),
        _call("attach", {"window_id": EDITOR}, observation=_seen()),
        _chain(0),
        _press("ctrl+shift+s", "Save a File"),
        # From the editor's binding recover declines another process's dialog.
        _call("recover", dismissed=0, observation=_seen("Save a File")),
        _call("attach", {"title": "Save a File"}, observation=_seen("File Chooser Widget", "Save a File")),
        _call("recover", dismissed=2, observation=_seen()),
        _call("attach", {"window_id": EDITOR}, observation=_seen()),
        # The reply names the node the text went into: the document's text area.
        _call("type", {"replace": {"match": "09:00"}, "text": "11:30"}, status="ok",
              target="tree:document", observation=_seen()),
        _press("ctrl+w", "Save Changes?"),
        _call("recover", dismissed=1, observation=_seen()),
        _call("close"),
    ]


def _with_control_evidence(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The scripted control's extra checks, none of which the task asks for:
    a capped chain, an observe after each recover, a last inventory and observe."""
    out: list[dict[str, Any]] = []
    for call in calls:
        if call["tool"] == "close":
            out.append(_call("windows", windows=[{"window_id": EDITOR}]))
            out.append(_call("observe", **_seen()))
        out.append(call)
        if call["tool"] == "ancestor_path":
            out.append(_chain(2))
        if call["tool"] == "recover" and call["response"]["dismissed"]:
            out.append(_call("observe", **_seen()))
    return out


def _score(tmp_path: Path, calls: list[dict[str, Any]], *, report: str = REPORT,
           document: str = EDITED, model: str = MODEL) -> dict[str, Any]:
    files = tmp_path / "files"
    files.mkdir()
    (files / "source-note.txt").write_text(SOURCE_NOTE)
    (tmp_path / "fixture-start.json").write_text(json.dumps({"x11_window_id": EDITOR}))
    (tmp_path / "tool-exchange.jsonl").write_text("".join(json.dumps(call) + "\n" for call in calls))
    (tmp_path / "agent-output.jsonl").write_text(json.dumps(
        {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": report}]}}) + "\n")
    (tmp_path / "scripted-steps.json").write_text(json.dumps(
        {"completed": True, "facts": {"ancestor_path": {"labels": CHAIN}}}))
    return score_dialog_recovery_lane(
        tmp_path, model=model, baseline={"source_sha256": digest(files / "source-note.txt")},
        process_result={}, native={"visible_texts": [{"role": "text", "text": document}]}, write=False)


def test_a_model_run_that_does_every_step_passes_without_the_controls_extra_calls(tmp_path: Path):
    """The five DeepSeek runs on 46c3ce2e did every step and scored 0 of 5."""
    result = _score(tmp_path, _faithful_run())

    assert (result["ancestor_cap_ok"], result["final_no_dialogs"]) == (False, False)
    assert result["passed"] is True


@pytest.mark.parametrize("missing", ["edit", "chain_in_report", "chain_of_the_text_area",
                                     "recover_on_save_as", "close_prompt_dismissal"])
def test_a_model_run_missing_a_step_fails_whatever_else_it_proved(tmp_path: Path, missing: str):
    calls = _faithful_run()
    report, document = REPORT, EDITED
    if missing == "edit":
        document = SOURCE_NOTE.rstrip("\n")
    elif missing == "chain_in_report":
        report = "Done: both dialogs were dismissed with recover and the line was replaced."
    elif missing == "chain_of_the_text_area":
        # One run on fd733c06 reported the chain of the header bar's
        # "source-note.txt" label, which find had matched as role text.
        calls[2] = _chain(0, node="tree:title")
    elif missing == "recover_on_save_as":
        calls[6] = _call("act", {"action": {"type": "click_target", "query": {"name": "Cancel"}}},
                         observation=_seen())
    else:
        calls[10] = _call("act", {"action": {"type": "press_key", "key": "Escape"}}, observation=_seen())

    result = _score(tmp_path, _with_control_evidence(calls), report=report, document=document)

    assert result["passed"] is False


@pytest.mark.parametrize(("report", "reported"), [
    (REPORT, True),
    ("The nearest ancestors, root to parent: panel, source-note.txt, panel, pane.", False),
])
def test_the_report_must_list_the_whole_chain_in_order(tmp_path: Path, report: str, reported: bool):
    result = _score(tmp_path, _faithful_run(), report=report)

    assert result["chain_reported"] is reported


@pytest.mark.parametrize(("extra_checks", "passes"), [(False, False), (True, True)])
def test_the_scripted_control_must_still_prove_the_contract_checks(tmp_path: Path, extra_checks: bool, passes: bool):
    calls = _with_control_evidence(_faithful_run()) if extra_checks else _faithful_run()

    result = _score(tmp_path, calls, report="", model=SCRIPTED_MODEL)

    assert result["chain_reported"] is True
    assert result["passed"] is passes
