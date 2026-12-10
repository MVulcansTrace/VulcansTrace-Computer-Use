"""The control lane must walk the route its task's prompt demands.

`control_lane_clears` is computed from the control driver's own verdict and
never reads the prompt, so a control that skips a demanded step certifies a
route it never drove. windows-native did that for seven rounds; save-copy
still does. These tests pin the mechanism that catches it.
"""

from __future__ import annotations

import argparse
from types import SimpleNamespace
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ops.fresh_pair_round import evaluate_task_exit
from ops.fresh_pair_tasks import SAVE_COPY_ROUTE
from ops.route_coverage import RouteStep, evaluate_route_coverage

_CLEAR = {"verdict": "tool_prerequisites_present"}


def _call(name, outcome="applied", **request):
    """Markers go in the REQUEST: what the lane asked for is what it did.
    Response text is deliberately unmatched - see the ledger-echo test."""
    return {"name": name, "request": request, "response": {"outcome": outcome}}


def test_ledger_echo_in_a_response_is_not_coverage():
    """The bug that made the first version of this gate worthless.

    An armed lane's every response carries the session ledger, whose `goal`
    repeats the prompt and whose `established` list replays prior actions.
    Blobbing the whole call made "save", "open" and "reopen" true for 38 of
    38 calls, so coverage read 3/3 on echo alone.
    A lane that only observed must cover nothing, however loudly its ledger
    quotes the task.
    """
    ledger = {
        "goal": "save copy as revised-note.txt, then reopen and report contents",
        "established": ["act press_key 'ctrl+w': applied", "Save As: applied"],
    }
    calls = [
        {"name": "observe", "request": {}, "response": {"status": "ok", "ledger": ledger}},
        {"name": "find", "request": {"query": {"role": "edit"}},
         "response": {"status": "visible", "ledger": ledger}},
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert coverage["covered"] == 0
    assert coverage["missing"] == ["save_a_copy", "close_the_buffer", "reopen_the_copy"]


def test_a_read_only_call_is_not_an_applied_mutation():
    """`status: visible` is a successful read, not a step performed."""
    calls = [{"name": "find", "request": {"query": {"name": "Save"}},
              "response": {"status": "visible"}}]

    assert evaluate_route_coverage(SAVE_COPY_ROUTE, calls)["covered"] == 0


def test_a_lane_that_never_closes_does_not_cover_the_reopen():
    """The live save-copy defect, in miniature.

    Save As retargets the same buffer, so a lane that saves and then observes
    has not reopened anything - the observation reads text the lane itself
    typed. Both missing steps must be named, not just the count.
    """
    calls = [
        _call("type", text="revised-note.txt"),
        _call("act", detail="click Save button"),
        _call("observe"),
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert coverage["complete"] is False
    assert coverage["missing"] == ["close_the_buffer", "reopen_the_copy"]
    # The row must say which prompt sentence demanded the missing step, or a
    # reader cannot tell whether the prompt or the driver is wrong.
    missing_row = next(r for r in coverage["steps"] if r["id"] == "reopen_the_copy")
    assert "Reopen the saved copy" in missing_row["demanded_by"]


def test_a_full_route_covers_every_step():
    calls = [
        _call("type", text="revised-note.txt"),
        _call("act", detail="click Save button"),
        _call("act", detail="Close Tab"),
        _call("act", detail="win.open", target="revised-note.txt"),
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert coverage["complete"] is True
    assert coverage["missing"] == []


def test_an_open_before_the_close_is_not_a_reopen():
    """Order is load-bearing: the original Open is not the reopen."""
    calls = [
        _call("act", detail="win.open", target="revised-note.txt"),
        _call("type", text="revised-note.txt"),
        _call("act", detail="click Save button"),
        _call("act", detail="Close Tab"),
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert "reopen_the_copy" in coverage["missing"]


def test_a_refused_step_is_not_a_performed_step():
    """Attempting a close is not closing. A control scored on attempts is
    exactly how a route gets certified without being walked."""
    calls = [
        _call("type", text="revised-note.txt"),
        _call("act", detail="click Save button"),
        _call("act", outcome="not_applied", detail="Close Tab"),
        _call("act", detail="win.open", target="revised-note.txt"),
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert "close_the_buffer" in coverage["missing"]


def test_a_broken_matcher_reads_as_uncovered_not_covered():
    """A matcher that raises must never be credited as coverage."""

    def explode(_calls):
        raise RuntimeError("boom")

    step = RouteStep(id="x", demanded_by="prompt", matches=explode)

    coverage = evaluate_route_coverage((step,), [])

    assert coverage["complete"] is False
    assert "RuntimeError" in coverage["steps"][0]["matcher_error"]


def test_an_undeclared_route_is_unknown_and_does_not_block():
    """Adding the field must not retroactively accuse tasks nobody analysed."""
    coverage = evaluate_route_coverage((), [])
    assert coverage["complete"] is None

    bar = evaluate_task_exit(control=_CLEAR, runs=[], route_coverage=coverage)
    assert bar["gates"]["control_covers_required_route"] is True
    assert bar["route_coverage_declared"] is False


def test_a_short_control_now_blocks_and_stays_visible():
    """Gate 7 ships BLOCKING (bar /5).

    Its stated precondition - the save-copy scorer can tell a genuine
    reopen from a Save-As retarget - is met: `_saved_a_copy` requires a
    named AND committed save, `_opened_the_copy` a close then an open
    route then the copy named then a confirm on an Open affordance, and
    the extended control walks all three steps live (26/26, coverage 3/3).
    A control that skips a prompt-demanded step certifies a route it never
    drove; windows-native did that for seven rounds and only a human
    reading the driver caught it. The shortfall must also stay VISIBLE -
    a gate that blocks without saying what is missing is just a refusal.
    """
    coverage = evaluate_route_coverage(
        SAVE_COPY_ROUTE,
        [_call("type", text="revised-note.txt"), _call("act", detail="click Save button")],
    )

    bar = evaluate_task_exit(control=_CLEAR, runs=[], route_coverage=coverage)

    assert bar["gates"]["control_covers_required_route"] is False
    assert bar["control_route_short"] is True
    assert bar["route_coverage_blocking"] is True
    assert "control_covers_required_route" in bar["blocked_on"]
    assert bar["route_coverage"]["missing"] == ["close_the_buffer", "reopen_the_copy"]


def test_promoting_the_gate_blocks_a_short_control():
    """And when promoted it must actually block, or it is documentation."""
    coverage = evaluate_route_coverage(
        SAVE_COPY_ROUTE,
        [_call("type", text="revised-note.txt"), _call("act", detail="click Save button")],
    )

    bar = evaluate_task_exit(
        control=_CLEAR, runs=[], route_coverage=coverage, route_coverage_blocking=True
    )

    assert bar["gates"]["control_covers_required_route"] is False
    assert "control_covers_required_route" in bar["blocked_on"]
    assert bar["qualified"] is False
    # control_lane_clears is still True - that is the whole point: the old
    # bar would have called this control sound.
    assert bar["gates"]["control_lane_clears"] is True


def test_an_undeclared_task_exits_distinctly_from_a_covered_one(tmp_path: Path):
    """A vacuous green must not read as verification.

    `work-order` and `dialog-recovery` declare no steps, so a CLI that
    returned 0 for "not False" told a CI consumer the route was checked when
    nothing was. Three outcomes, three codes: 0 covered, 1 short, 2 nothing
    declared.

    Both lanes are written here, in the call shapes a driver records, so the
    test reads `(1, 1, 2)` in any fresh worktree. The mechanism under
    test is `_main`'s three-way exit, not a campaign's own artifacts.
    """
    from ops.route_coverage import _main

    def lane(name: str, calls: list[dict]) -> Path:
        root = tmp_path / name
        root.mkdir()
        (root / "tool-exchange.jsonl").write_text(
            "\n".join(json.dumps(call) for call in calls) + "\n", encoding="utf-8"
        )
        return root

    covered_lane = lane(
        "covered",
        [
            _call("type", text="revised-note.txt"),
            _call("act", detail="click Save button"),
            _call("act", detail="press_key ctrl+w"),
            _call("act", detail="press_key ctrl+o", key="enter", text="revised-note.txt"),
        ],
    )
    # The control that made the gate worthwhile: it saved the copy and
    # observed a buffer, but never closed it, so its "reopen" was the
    # original document still open.
    short_lane = lane(
        "short",
        [
            _call("type", text="revised-note.txt"),
            _call("act", detail="click Save button"),
            _call("act", detail="read the visible text"),
        ],
    )

    covered = _main([str(covered_lane), "--task", "save-copy"])
    short = _main([str(short_lane), "--task", "save-copy"])
    undeclared = _main([str(short_lane), "--task", "work-order"])

    assert (covered, short, undeclared) == (0, 1, 2)


def test_the_scorer_and_gate_7_cannot_disagree_about_a_lane():
    """One definition of "closed and reopened", not two.

    `score_save_copy_lane` used to decide `genuine_reopen` from text
    presence alone - and Save As RETARGETS the same buffer, so a lane that
    saved and observed read back text it had typed itself and scored
    identical to one that truly closed and reopened. That is the instrument
    defect, and it is why the control scored
    `genuine_reopen: true` for a route it never walked. The scorer now
    consumes SAVE_COPY_ROUTE's own matchers, so the two verdicts move
    together by construction.
    """
    from ops.fresh_pair_tasks import _closed_the_buffer, _opened_the_copy

    retarget_only = [
        _call("type", text="revised-note.txt"),
        _call("act", detail="click Save button"),
        _call("observe"),
    ]

    assert _closed_the_buffer(retarget_only) is False
    assert _opened_the_copy(retarget_only) is False
    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, retarget_only)
    assert coverage["missing"] == ["close_the_buffer", "reopen_the_copy"]


def test_naming_the_copy_without_committing_is_not_a_save():
    """Typing `revised-note.txt` into the Save As dialog and then escaping
    saved nothing, but the filename alone used to satisfy the step - so it
    called itself "a Save As that landed" on a lane that saved nothing."""
    calls = [
        _call("type", text="revised-note.txt"),
        _call("act", key="Escape"),
    ]

    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, calls)

    assert "save_a_copy" in coverage["missing"]


def test_a_dialog_click_after_a_close_is_not_a_reopen():
    """`"open"` as a bare substring matched far too much.

    `call_blob` serialises the whole request, so the repo's own
    `expect: {"window_opened": ...}` vocabulary matched it, and a GTK
    chooser's confirm button is literally named `Open` - so any applied
    dialog click after a ctrl+w scored as "reopened the copy". This matcher
    feeds `genuine_reopen` -> `passed` -> `classify_lane` -> gates 1 and 5,
    so a loose branch here manufactures a false `tool_prerequisites_present`
    on a live control run.
    """
    from ops.fresh_pair_tasks import _opened_the_copy

    window_opened_vocabulary = [
        _call("act", key="ctrl+w"),
        _call("act", action={"type": "click"}, expect={"window_opened": "Open"}),
    ]
    chooser_without_the_copy = [
        _call("act", key="ctrl+w"),
        _call("act", key="ctrl+o"),
        _call("act", query={"name": "Open", "role": "button"}),
    ]

    assert _opened_the_copy(window_opened_vocabulary) is False
    assert _opened_the_copy(chooser_without_the_copy) is False


def _chooser_reopen(*, row_label: str, label_in_earlier_reply: bool = True,
                    open_outcome: str = "applied") -> list:
    """The shape of the 22:47:31 lane: close, Ctrl+O, a find whose reply
    lists the chooser row, the row selected by its scene id, then Open."""
    listing = {"status": "ambiguous", "observation": {"changed_targets": {
        "tree:192:101": {"label": row_label, "role": "table cell"},
    }}}
    select = _call("act", action={"type": "click_target", "target": "tree:192:101"})
    if not label_in_earlier_reply:
        listing = {"status": "ambiguous"}
        select["response"] = {"outcome": "applied", **{"observation": {"changed_targets": {
            "tree:192:101": {"label": row_label, "role": "table cell"}}}}}
    return [
        _call("act", key="ctrl+w"),
        _call("act", key="ctrl+o"),
        {"name": "find", "request": {"query": {"role": "table cell"}}, "response": listing},
        select,
        _call("act", open_outcome, action={"type": "click_target", "target": "tree:open:3"}),
    ]


def test_a_copy_selected_by_its_scene_id_is_a_reopen():
    """22:47:31 closed the buffer, opened the chooser, selected the row the
    find reply had listed as revised-note.txt by its id, and Open landed; the
    editor showed revised-note.txt. The matcher looked for the file name in
    the request and scored no reopen."""
    from ops.fresh_pair_tasks import _opened_the_copy

    assert _opened_the_copy(_chooser_reopen(row_label="revised-note.txt")) is True


@pytest.mark.parametrize("case", ["another_file", "label_only_in_own_reply", "open_not_applied"])
def test_an_id_selection_counts_only_for_the_copy_shown_earlier_and_a_landed_open(case):
    from ops.fresh_pair_tasks import _opened_the_copy

    calls = {
        "another_file": _chooser_reopen(row_label="source-note.txt"),
        "label_only_in_own_reply": _chooser_reopen(row_label="revised-note.txt",
                                                   label_in_earlier_reply=False),
        "open_not_applied": _chooser_reopen(row_label="revised-note.txt",
                                            open_outcome="not_applied"),
    }[case]
    assert _opened_the_copy(calls) is False


def test_a_copy_selected_by_the_node_id_its_find_match_named_is_a_reopen():
    """A GNOME run on 6a2547f6 closed the buffer, opened the chooser, found
    revised-note.txt, clicked it by the `node_id` that find match carried
    and pressed Open; the editor showed the copy. A find match was read for
    its `handle` only, so the run was scored as never reopening it."""
    from ops.fresh_pair_tasks import _opened_the_copy

    def lane(name):
        match = {"node_id": "tree:818:119", "observed": {"name": name, "role": "table cell"}}
        return [
            _call("act", key="ctrl+w"),
            _call("act", key="ctrl+o"),
            {"name": "find", "request": {"query": {"name": name}},
             "response": {"status": "visible", "matches": [match]}},
            _call("act", action={"type": "click_target", "target": "tree:818:119"}),
            _call("act", action={"type": "click_target", "target": "tree:open:3"}),
        ]

    assert _opened_the_copy(lane("revised-note.txt")) is True
    assert _opened_the_copy(lane("source-note.txt")) is False


def test_a_close_and_open_spelled_control_reopen_the_copy():
    """13:36:42 pressed `Control+w` and the window's title fell to "Text
    Editor", then `Control+o`, picked revised-note.txt, and Open landed.
    xdotool reads `control` as `ctrl`, but the matchers looked for `ctrl+w`
    and `ctrl+o` only, so the run was scored as never closing the buffer."""
    from ops.fresh_pair_tasks import _opened_the_copy

    calls = [
        _call("act", action={"type": "press_key", "key": "Control+w"}),
        _call("act", action={"type": "press_key", "key": "Control+o"}),
        _call("act", action={"type": "click", "name": "revised-note.txt", "role": "table cell"}),
        _call("act", action={"type": "click", "name": "Open", "role": "button"}),
    ]

    assert _opened_the_copy(calls) is True


_DIR = "/state/run/a/files"


def _copy_as_shown() -> str:
    from ops.fresh_pair_tasks import expected_copy_bytes
    return expected_copy_bytes().decode().removesuffix("\n")


def _reply(name: str, request: dict, response: dict) -> dict:
    return {"name": name, "request": request, "response": response}


def _inventory(*rows: tuple[str, int], desktop: bool = True) -> dict:
    return _reply("windows", {"desktop": True} if desktop else {},
                  {"windows": [{"title": title, "pid": pid} for title, pid in rows]})


def _bound_to(title: str, pid: int) -> dict:
    return _reply("attach", {"title": title}, {"status": "ok", "window": {"title": f"{title} ({_DIR}) - Text Editor", "pid": pid}})


def _read(text: str) -> dict:
    return _reply("find", {"query": {"role": "edit"}, "read_text": True},
                  {"status": "visible", "matches": [{"text": text}]})


def _relaunch_in_a_new_process(*, old_editor_gone: bool = True) -> list:
    """01:04:06: the window's close button (its own `window_closed` check
    unmet), an inventory without the old editor, a refused launch-attach
    that still launched the editor on the copy, then that window read."""
    return [
        _inventory(("source-note.txt (~/state) - Text Editor", 1710270), desktop=False),
        _reply("act", {"action": {"type": "click", "target": "tree:close"}},
               {"status": "error", "outcome": "applied"}),
        _inventory(*([] if old_editor_gone else [("", 1710270)])),
        _reply("attach", {"arguments": [f"{_DIR}/revised-note.txt"], "exe": "gnome-text-editor"},
               {"status": "refused", "error": "attach_observation_refused", "launched_pid": 1710857}),
        _inventory(("revised-note.txt (~/state) - Text Editor", 1710857)),
        _bound_to("revised-note.txt", 1710857),
        _read(_copy_as_shown()),
    ]


def test_the_open_menu_reaches_the_chooser_as_ctrl_o_does():
    """00:34:43 opened the chooser from the header Open menu's "Open New
    Document", picked the copy and pressed Open: a reopen the scorer missed."""
    from ops.fresh_pair_tasks import _opened_the_copy

    def lane(*menu: dict) -> list:
        return [
            _call("act", key="ctrl+w"),
            _call("act", action={"type": "click_target", "target": "tree:open:2"}),
            *menu,
            _call("act", action={"type": "click_target", "query": {"name": "revised-note.txt", "role": "table cell"}}),
            _call("act", action={"type": "click_target", "target": "tree:open:3"}),
        ]

    assert _opened_the_copy(lane(_call("act", action={"type": "click_target", "target": "tree:open-new-document"})))
    assert _opened_the_copy(lane()) is False, "the Open toggle alone opens a menu, not the chooser"


def test_relaunching_the_editor_on_the_copy_after_it_closed_is_a_reopen():
    from ops.fresh_pair_tasks import _closed_the_buffer, _read_the_copy_after, _reopen_index

    calls = _relaunch_in_a_new_process()

    assert _closed_the_buffer(calls)
    assert _reopen_index(calls) == 3
    assert _read_the_copy_after(calls, 3)


def test_a_launch_handed_to_the_running_editor_after_ctrl_w_is_a_reopen():
    """23:35:21: GNOME Text Editor gave the file to the instance already
    running - same pid - after the buffer was closed with Ctrl+W."""
    from ops.fresh_pair_tasks import _read_the_copy_after, _reopen_index

    calls = [
        _call("act", key="ctrl+w"),
        _reply("attach", {"arguments": [f"{_DIR}/revised-note.txt"]},
               {"status": "refused", "error": "launch_window_identity_unavailable", "launched_pid": 1653251}),
        _bound_to("revised-note.txt", 1652319),
        _read(_copy_as_shown()),
    ]

    assert _reopen_index(calls) == 1 and _read_the_copy_after(calls, 1)


@pytest.mark.parametrize("case", ["old_editor_still_listed", "launch_without_a_close", "read_the_original",
                                  "bound_to_the_original"])
def test_a_relaunch_counts_only_after_a_close_and_for_a_read_of_the_copy(case):
    from ops.fresh_pair_tasks import SOURCE_NOTE, _read_the_copy_after, _reopen_index

    calls = _relaunch_in_a_new_process(old_editor_gone=case != "old_editor_still_listed")
    if case == "launch_without_a_close":
        calls = calls[3:]
    elif case == "read_the_original":
        calls[-1] = _read(SOURCE_NOTE.removesuffix("\n"))
    elif case == "bound_to_the_original":
        calls[-2] = _bound_to("source-note.txt", 1710857)
    reopened_at = _reopen_index(calls)

    assert reopened_at is None or not _read_the_copy_after(calls, reopened_at)


def _scored_lane(tmp_path: Path, calls: list, *, report: str, native_text: str) -> dict:
    from ops.fresh_pair_tasks import SOURCE_NOTE, digest, expected_copy_bytes, score_save_copy_lane

    files = tmp_path / "files"
    files.mkdir()
    (files / "source-note.txt").write_text(SOURCE_NOTE)
    (files / "revised-note.txt").write_bytes(expected_copy_bytes())
    (tmp_path / "tool-exchange.jsonl").write_text("".join(
        json.dumps({"tool": call["name"], "request": call["request"], "response": call["response"]}) + "\n"
        for call in calls))
    (tmp_path / "agent-output.jsonl").write_text(json.dumps(
        {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": report}]}}) + "\n")
    return score_save_copy_lane(
        tmp_path, model="deepseek/deepseek-v4-flash",
        baseline={"source_sha256": digest(files / "source-note.txt")},
        process_result={}, native={"visible_texts": [{"text": native_text}]}, write=False)


def test_a_read_of_the_copy_counts_though_the_original_is_open_at_the_end(tmp_path: Path):
    """23:39:07 and 00:04:53 reopened and read the copy, then opened the
    original; the end-of-run native read saw only the original."""
    from ops.fresh_pair_tasks import SOURCE_NOTE

    calls = [
        _call("act", key="ctrl+w"),
        _call("act", key="ctrl+o"),
        _call("act", action={"type": "click_target", "query": {"name": "revised-note.txt", "role": "table cell"}}),
        _call("act", action={"type": "click_target", "query": {"name": "Open", "role": "button"}}),
        _bound_to("revised-note.txt", 4242),
        _read(_copy_as_shown()),
        _call("act", key="ctrl+o"),
        _call("act", action={"type": "click_target", "query": {"name": "source-note.txt", "role": "table cell"}}),
        _call("act", action={"type": "click_target", "query": {"name": "Open", "role": "button"}}),
    ]

    result = _scored_lane(tmp_path, calls, report=_copy_as_shown(), native_text=SOURCE_NOTE)

    assert (result["copy_presented_natively"], result["copy_read_after_reopen"]) == (False, True)
    assert result["genuine_reopen"] and result["passed"]


@pytest.mark.parametrize(("report", "passes"), [("full", True), ("revised_line_only", False)])
def test_a_pass_needs_the_full_contents_in_the_report(tmp_path: Path, report, passes):
    from ops.fresh_pair_tasks import REVISED_LINE

    text = {"full": f"The copy reads:\n{_copy_as_shown()}", "revised_line_only": f"It now says: {REVISED_LINE}"}[report]
    result = _scored_lane(tmp_path, _relaunch_in_a_new_process(), report=text, native_text=_copy_as_shown())

    assert result["genuine_reopen"] is True
    assert result["passed"] is passes


def test_a_re_derived_receipt_declares_itself_in_the_run_record(tmp_path: Path):
    """`collect_runs` is the whole run record, so provenance rides in it.

    Stamping `rescore_provenance` into a lane's verification.json reached
    nobody: the whitelist dropped it, and the round assessment cited a
    re-derived file as a run receipt. A lane that wrote its own receipt
    carries None, so the field marks the exception and never the rule.
    """
    from ops.fresh_pair_round import collect_runs

    for lane, extra in (("a", {"rescore_provenance": {"supersedes": "4 B/call"}}),
                        ("b", {})):
        root = tmp_path / "round" / lane
        root.mkdir(parents=True)
        (root / "verification.json").write_text(json.dumps({"model": "m", "passed": False} | extra))
        (root / "admission.json").write_text(json.dumps({"wheel_sha256": "d" * 64}))

    runs = {run["lane"]: run for run in collect_runs([tmp_path / "round"])}

    assert runs["a"]["rescore_provenance"] == {"supersedes": "4 B/call"}
    assert runs["b"]["rescore_provenance"] is None, "a lane that wrote its own receipt is not re-derived"


def test_the_dependency_probe_asks_the_lanes_interpreter(tmp_path: Path):
    """A round must refuse an interpreter that cannot read a popup.

    `src/selftest.py` and `src/cli.py` already probe numpy/cv2 - against
    whichever Python runs them, which during a round is the repo venv and
    never `--installed-python`. The requal5 round scored two paid lanes on
    a verify venv built `--no-deps`: numpy absent, capture providers import
    it lazily, SIX `popup_capture_provider_failed` refusals, both agents
    blind in the Main Menu. Asking the RIGHT interpreter is the fix.
    """
    from ops.fresh_pair_round import missing_capture_dependencies

    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True,
                   capture_output=True)

    bare_verdict = missing_capture_dependencies(bare / "bin" / "python")
    assert bare_verdict == {"missing": ["numpy", "gi"], "unreachable": None}
    assert missing_capture_dependencies(Path(sys.executable)) == {
        "missing": [], "unreachable": None}

    # An interpreter that cannot be asked is not one that passed - and it
    # must be DISTINGUISHABLE from one that answered and lacks the imports.
    # `--mcp-python` defaults to a path that does not exist on this host,
    # so a default invocation produces the fail-closed shape; when the two
    # printed identically, a refusal on a never-created venv was announced
    # as a bare-venv proof.
    absent = missing_capture_dependencies(tmp_path / "no-such-python")
    assert absent["missing"] == ["numpy", "gi"]
    assert absent["unreachable"], "an unaskable interpreter must say so"


def test_a_failing_lane_with_no_classification_is_untriaged():
    """`no_untriaged_stop` must be able to fail on an unowned stop.

    requal5's two lanes both failed and both carried `classification: null`.
    A membership test alone said `None in _UNTRIAGED_VERDICTS` is False, so
    two never-classified stops read as fully triaged and the gate passed
    vacuously - the same shape as a byte ceiling that measures nothing.
    AGENTS.md: a stop with no owner in the evidence blocks the bar without
    accusing the tool, and no owner is what an absent classification means.
    """
    from ops.fresh_pair_round import evaluate_task_exit

    unowned = {"round": "r", "lane": "a", "model": "vendor/m", "passed": False,
               "served_models": ["m"], "build": "b" * 64, "owner": None,
               "classification": None, "rescore_provenance": None}
    passing = dict(unowned, lane="b", passed=True)

    blocked = evaluate_task_exit(control=_CLEAR, runs=[unowned])
    assert blocked["gates"]["no_untriaged_stop"] is False
    assert {"model": "vendor/m", "lane": "a"} in blocked["untriaged_runs"]

    # A lane that PASSED has no stop, so it needs no owner for one.
    clean = evaluate_task_exit(control=_CLEAR, runs=[passing])
    assert clean["gates"]["no_untriaged_stop"] is True

    # A failing lane whose stop HAS an owner is triaged - that is the whole
    # "agent-owned failures never block" rule, and naming the owner is the
    # act of triage even when no classification verdict was written.
    owned = evaluate_task_exit(control=_CLEAR, runs=[dict(unowned, owner="agent")])
    assert owned["gates"]["no_untriaged_stop"] is True


def test_a_bare_owner_token_cannot_clear_the_untriaged_gate(tmp_path: Path):
    """`owner` has no producer, so the gate it clears needs a shape check.

    No scorer emits `owner`; it is hand-written into verification.json, and
    `no_untriaged_stop` keys on it. Without this, the gate made failable
    today is clearable by typing a string into a JSON file - which is
    exactly how it got cleared, an hour before the claim was withdrawn as
    contradicted by the same round's own recorded fact.
    """
    from ops.fresh_pair_round import collect_runs

    for lane, extra in (("a", {"owner": "agent"}),
                        ("b", {"owner": "agent",
                               "owner_evidence": {"why": "ctrl+w never pressed"}})):
        root = tmp_path / "round" / lane
        root.mkdir(parents=True)
        (root / "verification.json").write_text(json.dumps({"passed": False} | extra))
        (root / "admission.json").write_text(json.dumps({"wheel_sha256": "d" * 64}))

    runs = {run["lane"]: run for run in collect_runs([tmp_path / "round"])}

    assert runs["a"]["owner"] is None, "a bare token is not triage"
    assert runs["b"]["owner"] == "agent", "an evidenced claim still counts"


def test_admission_records_the_interpreter_that_served_the_tools(tmp_path: Path):
    """A wheel digest answers "which files", never "could it screenshot".

    70 recorded `vtcu.fresh_pair_round/1` admissions name no interpreter, so
    bounding the requal5 blackout meant grepping error strings out of raw
    tool results.

    This pins the DERIVATION, not a live runtime. An earlier version drove a
    real lane against `/tmp/vtcu-verify`, which meant one reboot turned it
    into a silent skip - green on absence, exactly the regression it exists
    to prevent - and there is no in-repo substitute, because the repo venv
    has `numpy` and `cv2` but no `gi`.
    """
    from ops.fresh_pair_round import missing_capture_dependencies

    # An interpreter that cannot be asked, versus one that answers and
    # lacks the imports. These produced IDENTICAL payloads until today, and
    # `--mcp-python` defaults to a path that does not exist on this host,
    # so the ambiguous shape was the one a default invocation hit.
    absent = missing_capture_dependencies(tmp_path / "no-such-python")
    assert absent["missing"] == ["numpy", "gi"]
    assert absent["unreachable"], "an unaskable interpreter must say so"

    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True,
                   capture_output=True)
    lacking = missing_capture_dependencies(bare / "bin" / "python")
    assert lacking == {"missing": ["numpy", "gi"], "unreachable": None}
    assert absent["unreachable"] != lacking["unreachable"]

    # THE FIELD WRITE ITSELF, driven without a desktop. An earlier version
    # asserted `(not probed["missing"]) is expected` over two literals -
    # which tests Python's `not`, not this repo: deleting `mcp_python` from
    # the admission block passed it. `build_admission` is pure for exactly
    # this reason.
    from ops.fresh_pair_round import build_admission

    arguments = argparse.Namespace(
        lane="control", model="scripted/deterministic", max_calls=45,
        deadline=1200, mcp_python="/somewhere/bin/python", wheel=None,
        companion=None, windows_python=None, windows_repo=None)
    task_definition = SimpleNamespace(name="save-copy")

    admitted = build_admission(arguments, task_definition, True,
                               {"missing": [], "unreachable": None}, True)
    assert admitted["mcp_python"] == "/somewhere/bin/python"
    assert admitted["capture_ready"] is True
    assert admitted["capture_missing"] == []

    # `capture_ready` must be DERIVED, never hardcoded true.
    degraded = build_admission(arguments, task_definition, True,
                               {"missing": ["gi"], "unreachable": None}, True)
    assert degraded["capture_ready"] is False
    assert degraded["capture_missing"] == ["gi"]
