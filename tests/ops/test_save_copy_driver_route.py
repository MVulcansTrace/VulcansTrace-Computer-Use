"""The control driver must emit calls that its own route matchers cover.

Every other test here feeds `evaluate_route_coverage` HAND-WRITTEN call
shapes. That proves the matchers and proves nothing about the driver: the
fixtures use invented request fields, so a driver whose real wire shape
misses a step would still show 3/3 in them. The claim recorded in
`score_save_copy_lane` - that gate 7 and `passed` cannot disagree about a
lane - is a claim about the DRIVER's output, and only this test checks it.

`drive_save_copy_lane` talks to exactly one surface, `client.call(tool,
arguments)`, so a fake client is enough to capture the real request shapes
with no GUI, no cell and no provider spend. This is not a substitute for
the live run: it pins the addressing the driver emits, not whether the
desktop answers it.
"""
from __future__ import annotations

import json
from pathlib import Path
from collections.abc import Mapping
from typing import Any

import pytest

from ops.fresh_pair_tasks import (_lane_report, measure_payload, score_save_copy_lane, REVISED_LINE, SAVE_COPY_ROUTE,
                                  drive_save_copy_lane, expected_copy_bytes)
from ops.route_coverage import evaluate_route_coverage

# What a real match row carries: `observed_identity` caps the label at 96
# chars, and in this fixture the edit node's name is the WHOLE document, so
# the revised line (offset 96, length 43) is cut off. A fake that puts the
# line in `observed.name` models a response the tool cannot produce, and
# would hide a control that scores `reported: false` having reported.
_CAPPED_LABEL = expected_copy_bytes().decode()[:96]


class _FakeClient:
    """Answers every call successfully, recording the request verbatim."""

    copy_name: str
    answers_find: bool

    def __init__(self, copy_name: str, *, answers_find: bool = True,
                 answers_readback: bool = True) -> None:
        self.copy_name = copy_name
        # TWO switches, not one. A single boolean gated both `find` calls,
        # so the readback-refused branch was unreachable - and that is the
        # branch deciding `post_reopen_contents_verified`, hence gate 1.
        # It is live-reachable too: the chooser lists the copy, the reopen
        # happens, and the buffer does not present the line.
        self.answers_find = answers_find
        self.answers_readback = answers_readback
        self.calls: list[dict[str, Any]] = []

    def _answers(self, arguments: Mapping[str, Any]) -> bool:
        """Presence proof and readback are different questions.

        The presence proof asks for the copy's FILENAME; the readback asks
        for the revised line with role `edit`. Keying on the query lets a
        lane list the copy, reopen it, and still fail to read the line
        back - which is the only way to reach the negative
        `final_confirmation_evidence` branch on a COMPLETED lane.
        """
        name = str((arguments.get("query") or {}).get("name") or "")
        if name == self.copy_name:
            return self.answers_find
        return self.answers_readback

    def call(self, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        # Only mutating tools get an applied receipt. Stamping every
        # response `applied` - including windows/observe/brief/attach -
        # would defeat `route_coverage.applied`, which exists precisely to
        # stop a route being certified by reads. With a blanket receipt this
        # fake would show 3/3 for a driver that swapped `select_the_copy`
        # for a `find` naming the copy, while live scoring on real receipts
        # showed `reopen_the_copy` missing.
        mutating = tool in {"act", "type"}
        self.calls.append({
            "name": tool, "request": dict(arguments),
            "response": ({"status": "ok", "outcome": "applied"} if mutating
                         else {"status": "ok"}),
        })
        window = {"window_id": "4242", "platform": "wslg",
                  "title": "source-note.txt", "attach": {"platform": "wslg",
                                                         "window_id": "4242"}}
        dialog = {"attach": {"platform": "wslg", "dialog": "portal"}}
        landmarks = [
            {"id": "tree:edit:1", "role": "edit", "label": "source-note.txt"},
            {"id": "tree:cell:2", "role": "table cell", "label": self.copy_name},
        ]
        # The AGENT SURFACE's row shape (src/sdk/deep_find.py), not the
        # retained-scene diagnostic's: the label lives under `observed`.
        # An invented `{"text": ...}` row hid a real defect once - the
        # extractor read top-level keys `find` never emits, so a successful
        # live read would have reported "".
        matches = ([{"handle": {"id": "tree:edit:1"}, "state": "visible",
                     "ancestor_path": [], "rank": 1, "index": 0,
                     "observed": {"name": _CAPPED_LABEL, "role": "edit"}}]
                   if tool == "find" and self._answers(arguments) else [])
        # `find` answers with its own verdict vocabulary, not "ok": the
        # readback's evidence IS that status.
        status = ("visible" if tool == "find" and self._answers(arguments)
                  else "absent" if tool == "find" else "ok")
        # The Save dialog's attach proposes its one-call save, as the tool's
        # does: the name field the brief lists, submitted through Save.
        proposal = ({"next": {"command": "type", "arguments": {
            "target": "tree:edit:1", "submit": {"button": {"name": "Save", "role": "button"}}}}}
            if tool == "attach" and arguments.get("dialog") == "portal" else {})
        return {"status": status,
                "outcome": "applied" if mutating else "observed",
                "matches": matches,
                "windows": [window], "dialogs": [dialog],
                "landmarks": landmarks, "scene_summary": "reopened",
                "window": window, "attached": True, **proposal}


def _drive(tmp_path: Path) -> list[dict[str, Any]]:
    client = _FakeClient("revised-note.txt")
    outcome = drive_save_copy_lane(client, lane_root=tmp_path,
                                   title="source-note.txt")
    # An early stop must never read as coverage: a lane that stopped at
    # call 3 could still "cover" a step it happened to emit first.
    assert outcome["completed"] is True, outcome
    assert outcome.get("stopped_at") is None, outcome
    return client.calls


def test_the_driver_emits_calls_its_own_route_matchers_cover(tmp_path: Path):
    """The whole point: measure the driver, not a hand-written fixture."""
    coverage = evaluate_route_coverage(SAVE_COPY_ROUTE, _drive(tmp_path))

    assert coverage["missing"] == []
    assert coverage["complete"] is True


def test_the_copy_is_named_on_the_wire_not_only_in_a_scene_id(tmp_path: Path):
    """`reopen_the_copy` must not rest on a label-derived scene id.

    The slug scheme would satisfy the matcher - `revised-note.txt` slugs to
    `revised-note-txt`, which contains the stem - but this repo has a
    recorded fact for exactly that identifier being unstable (
    after a chooser re-layout a cell adopted a NEIGHBOUR's
    label-derived id). Gates 1 and 5 must not depend on it silently.
    """
    selects = [
        call for call in _drive(tmp_path)
        if "table cell" in repr(call["request"])
    ]

    assert selects, "the driver never addressed a chooser row"
    assert any("revised-note.txt" in repr(call["request"]) for call in selects)


def test_selecting_the_copy_without_confirming_is_not_a_reopen():
    """Naming the copy is not opening it.

    A lane that ctrl+o'd, clicked `revised-note.txt` in the chooser and
    then cancelled - or ran out of budget - was credited `genuine_reopen`,
    and so gates 1 and 5. That is the exact split `_saved_a_copy` already
    refuses for the save chord: opening a dialog is not committing.
    """
    from ops.fresh_pair_tasks import _opened_the_copy

    def act(**request):
        return {"name": "act", "request": request,
                "response": {"status": "ok", "outcome": "applied"}}

    cancelled = [
        act(key="ctrl+w"),
        act(key="ctrl+o"),
        act(query={"name": "revised-note.txt", "role": "table cell"}),
        act(query={"name": "Cancel", "role": "button"}),
    ]
    confirmed = cancelled[:3] + [act(query={"name": "Open", "role": "button"})]

    assert _opened_the_copy(cancelled) is False
    assert _opened_the_copy(confirmed) is True


def test_a_transcript_echo_is_not_a_report(tmp_path: Path):
    """`reported` must read what the lane SAID, not what crossed the wire.

    `agent-output.jsonl` carries the lane's own requests as well as its
    prose, and the `type` request holds the revised line verbatim - so
    reading the transcript whole made `reported` true before anything was
    reopened, collapsing `post_reopen_contents_verified` to `reopened`.
    Third echo scored as evidence in this program.
    """
    import json as _json

    from ops.fresh_pair_tasks import REVISED_LINE, _lane_report

    transcript = tmp_path / "agent-output.jsonl"
    transcript.write_text(_json.dumps({
        "type": "assistant",
        "message": {"content": [{"type": "tool_use", "id": "c1", "name": "type",
                                 "input": _json.dumps({"text": REVISED_LINE})}]},
    }) + "\n" + _json.dumps({
        "type": "assistant",
        "message": {"content": [{"type": "text", "text": "I opened the copy."}]},
    }) + "\n")

    report = _lane_report(tmp_path, transcript, "some/model")

    assert REVISED_LINE not in report
    assert report == "I opened the copy."


def test_the_control_reports_what_it_read_back_through_the_tool(tmp_path: Path):
    """Gate 1 depends on a path no other test touches.

    `score_save_copy_lane` reads the control's report from
    `scripted-steps.json`'s `final_confirmation`. The driver never wrote
    that key - it recorded only `final_observation`, which is a COUNTS dict
    (nodes/controls/text) with no document text in it. So tightening
    `reported` to real reports would have scored the control
    `post_reopen_contents_verified: false` -> `passed: false` ->
    `control_lane_clears` FAILS, on a lane that drove the route correctly.
    Nothing caught that: route coverage never touches `reported`.

    The report must also be evidence, not a constant: writing REVISED_LINE
    into the outcome would "report" a string the lane never read. It comes
    from a `find` readback through the tool.
    """
    import json as _json

    from ops.fresh_pair_tasks import SCRIPTED_MODEL, _lane_report

    client = _FakeClient("revised-note.txt")
    outcome = drive_save_copy_lane(client, lane_root=tmp_path,
                                   title="source-note.txt")

    assert outcome["completed"] is True
    # The readback went through the tool, not around it.
    assert any(call["name"] == "find" and REVISED_LINE in repr(call["request"])
               for call in client.calls)
    # And the scorer's own path actually yields that report.
    (tmp_path / "scripted-steps.json").write_text(_json.dumps(outcome))
    report = _lane_report(tmp_path, tmp_path / "agent-output.jsonl",
                          SCRIPTED_MODEL)
    assert REVISED_LINE in report

    # And it is EVIDENCE, not a constant. A tool that finds nothing now
    # stops EARLIER than the readback, at the presence proof, because an
    # unlisted copy is a staged-premise failure and must be scored as one
    # rather than as a mystery: `find` returning `absent` is not a
    # refusal, so without this the lane sailed on and died at
    # `select_the_copy` with a query-resolution refusal that reads as the
    # TOOL's fault. So the silent lane proves two things at once - it
    # reports nothing, and it says whose fault that is.
    silent = _FakeClient("revised-note.txt", answers_find=False)
    quiet = drive_save_copy_lane(silent, lane_root=tmp_path,
                                 title="source-note.txt")
    assert quiet.get("final_confirmation", "") == ""
    assert quiet["completed"] is False
    assert quiet["premise_held"] is False
    assert quiet["stopped_at"] == "prove_the_copy_is_listed"
    assert "did not list revised-note.txt" in quiet["refusal"]

    # The confirmation string is byte-identical to the echo that was
    # removed, so the artifact must carry the verdict that licensed it -
    # otherwise the next reader cannot tell an evidence-gated report from a
    # constant, and this program has already mistaken one for the other.
    assert outcome["final_confirmation_evidence"] == {
        "tool": "find", "status": "visible",
        "query_outcome": None, "match_count": 1,
    }

    # The NEGATIVE direction, on a lane that COMPLETED: the chooser lists
    # the copy and the reopen happens, but the reopened buffer does not
    # present the line. This is the branch that decides
    # `post_reopen_contents_verified` and therefore gate 1, and it is the
    # one a false-positive scorer would wave through.
    unread = _FakeClient("revised-note.txt", answers_readback=False)
    blind = drive_save_copy_lane(unread, lane_root=tmp_path,
                                 title="source-note.txt")
    assert blind["completed"] is True
    assert blind["final_confirmation"] == ""
    assert blind["final_confirmation_evidence"] == {
        "tool": "find", "status": "absent",
        "query_outcome": None, "match_count": 0,
    }


def test_only_the_tools_own_verdict_counts_as_a_readback():
    """The report is the tool's assertion, not the driver's words.

    Two earlier sources were tried here and both were wrong. The whole
    transcript echoed the driver's own typing. The match row's
    `observed.name` cannot work either: `observed_identity` caps labels at
    96 chars and this fixture's edit node name is the WHOLE document, with
    the revised line at offset 96 running 43 chars - so a SUCCESSFUL read
    returns a label that provably excludes the line, and the control would
    score `reported: false` having reported correctly.

    What remains is the tool's verdict: a query naming the line answered
    `visible` against the reopened buffer. Every other answer reports
    nothing, which is what keeps this an observation and not a constant.
    """
    from ops.fresh_pair_tasks import REVISED_LINE, _find_confirmed_text

    row = {"handle": {"id": "tree:edit:1"}, "state": "visible",
           "observed": {"name": _CAPPED_LABEL, "role": "edit"}}

    assert REVISED_LINE not in _CAPPED_LABEL, "the cap is the whole point"
    assert _find_confirmed_text(
        {"status": "visible", "matches": [row]}, REVISED_LINE) == REVISED_LINE
    assert _find_confirmed_text(
        {"status": "absent", "matches": []}, REVISED_LINE) == ""
    assert _find_confirmed_text(
        {"status": "ambiguous", "matches": [row]}, REVISED_LINE) == ""
    assert _find_confirmed_text(
        {"status": "visible", "matches": []}, REVISED_LINE) == ""
    assert _find_confirmed_text({}, REVISED_LINE) == ""


def test_the_lane_report_excludes_reasoning(tmp_path: Path):
    """A DeepSeek turn carries its reasoning as a `thinking` block that
    quotes the prompt, revised line included.

    A synthetic stream, because a real lane cannot discriminate: its final
    assistant message is usually text-only, so widening the accessor
    leaves its report unchanged and any assertion over it passes either
    way. Accepting every block type fails this one.

    The direction that matters is a false PASS: reasoning that quotes the
    task would satisfy `reported` for a lane that reopened nothing.
    """
    (tmp_path / "agent-output.jsonl").write_text(json.dumps({
        "type": "assistant",
        "message": {"role": "assistant", "content": [
            {"type": "thinking", "thinking": f"The task says to write {REVISED_LINE}"},
            {"type": "text", "text": "I opened the file."},
        ]},
    }) + "\n")

    report = _lane_report(tmp_path, tmp_path / "agent-output.jsonl",
                          "deepseek/deepseek-v4-flash")

    assert report == "I opened the file."
    assert REVISED_LINE not in report


def test_an_unreadable_receipt_shape_never_reads_as_cheap():
    """A shape `measure_payload` cannot read must abstain, not pass.

    Before `call_response` existed this sized `json.dumps(None)` and
    reported 4 B/call for 40 real calls
    (`response_bytes_total: 160` = len("null") x 40). Four is under every
    ceiling, so the byte gate would have gone green while measuring
    nothing, and `lane_exit_code`'s exit 3 - the byte failure - was
    unreachable on the transport the round now dispatches through. The
    dangerous direction is a cheap True, so that is what this pins.
    """
    unknown = [{"name": "act", "mystery": {"bytes": "x" * 9000}} for _ in range(4)]

    measured = measure_payload(unknown, budget_bytes_per_call=5120)

    assert measured["unreadable_responses"] == 4
    assert measured["within_budget"] is None, "an unreadable shape must abstain"


def test_a_rescore_cannot_overwrite_the_lanes_run_receipt(tmp_path: Path):
    """Re-deriving a scored lane must land in a sidecar, never on the record.

    Re-scoring a lane "read-only" overwrote its own
    verification.json with post-fix numbers, and the superseded figures -
    160 B total, 4 B per call - were the evidence for the very instrument
    defect being repaired. `state/*` is gitignored, so they are gone.
    """
    lane = tmp_path / "a"
    (lane / "files").mkdir(parents=True)
    (lane / "files" / "source-note.txt").write_text("x\n")
    (lane / "tool-exchange.jsonl").write_text("")
    receipt = lane / "verification.json"
    receipt.write_text('{"the": "original run"}\n')
    scored = dict(model="m", process_result={}, native={},
                  baseline={"source_sha256": "0" * 64, "confirmation": "", "order_id": ""})

    score_save_copy_lane(lane, write=False, **scored)

    assert json.loads(receipt.read_text()) == {"the": "original run"}
    score_save_copy_lane(lane, **scored)
    assert "the" not in json.loads(receipt.read_text()), "a real run still writes"
