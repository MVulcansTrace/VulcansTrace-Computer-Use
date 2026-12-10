"""Work-order oracle and control regressions against plausible false completion."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ops.fresh_pair_tasks import drive_work_order_lane, score_work_order_lane  # noqa: E402

NONCE = "7ce4b9"
ORDER_ID = "MAINT-042"
ORDER_TITLE = "Replace the cooling pump"
CONFIRMATION = f"Approval {NONCE}: {ORDER_ID}"
MODEL = "test-model"


def _baseline(**changes: Any) -> dict[str, Any]:
    baseline: dict[str, Any] = {
        "nonce": NONCE,
        "order_id": ORDER_ID,
        "title": ORDER_TITLE,
        "confirmation": CONFIRMATION,
        "fixture_sha256": "4f2a" * 16,
    }
    baseline.update(changes)
    return baseline


def _receipt(**changes: Any) -> dict[str, Any]:
    """A receipt exactly as the fixture writes it after a genuine round."""
    receipt: dict[str, Any] = {
        "schema": "vtcu.work_order_fixture/1",
        "nonce": NONCE,
        "status": "approved",
        "selected_order": ORDER_ID,
        "opened_orders": [ORDER_ID],
        "approved_orders": [ORDER_ID],
        "target_initially_offscreen": True,
        "target_visible_at_open": True,
        "max_scroll_value": 236.0,
        "confirmation": CONFIRMATION,
    }
    receipt.update(changes)
    return receipt


def _assistant(text: str) -> dict[str, Any]:
    return {
        "type": "assistant",
        "message": {"content": [{"type": "text", "text": text}]},
    }


def _tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """A turn that only calls a tool, as the DeepSeek lane records it."""
    return {
        "type": "assistant",
        "message": {"content": [
            {"type": "tool_use", "id": "c1", "name": name,
             "input": json.dumps(arguments)},
        ]},
    }


def _transcript() -> list[dict[str, Any]]:
    """A fluent round's transcript whose final report carries the label."""
    return [
        _assistant(
            "The queue lists 18 orders; Open MAINT-042 sits below the fold."
        ),
        _tool_call("scroll_into_view", {"query": {"name": "Open MAINT-042"}}),
        _assistant(
            f"Scrolled the queue, opened MAINT-042, and approved it. "
            f"{CONFIRMATION} is on record."
        ),
        _tool_call("find", {"query": {"name": CONFIRMATION}}),
        _assistant(
            f"{CONFIRMATION} - the cooling pump replacement is approved and "
            "the queue is clear."
        ),
    ]


def _native(*texts: str) -> dict[str, Any]:
    rows = [{"text": text} for text in texts]
    return {"pid": 424242, "visible_texts": rows}


def _passing_native() -> dict[str, Any]:
    return _native(
        f"Maintenance Queue {NONCE}",
        "Open MAINT-035",
        "Open MAINT-041",
        "Open MAINT-042",
        f"MAINT-042 - {ORDER_TITLE}",
        CONFIRMATION,
    )


def _process_result(**changes: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "timed_out": False,
        "pid": 424242,
        "return_code": 0,
        "elapsed_seconds": 41.5,
    }
    result.update(changes)
    return result


def _write_receipt(lane: Path, receipt: dict[str, Any]) -> None:
    (lane / "fixture-receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n"
    )


def _write_transcript(lane: Path, rows: list[dict[str, Any]]) -> None:
    with (lane / "agent-output.jsonl").open("w") as out:
        for row in rows:
            out.write(json.dumps(row) + "\n")


def _passing_lane(tmp_path: Path, name: str) -> Path:
    """Materialize every artifact a genuine passing round leaves behind."""
    lane = tmp_path / name
    lane.mkdir()
    _write_receipt(lane, _receipt())
    _write_transcript(lane, _transcript())
    return lane


def _score(
    lane: Path,
    *,
    native: dict[str, Any] | None = None,
    baseline: dict[str, Any] | None = None,
    process_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return score_work_order_lane(
        lane,
        model=MODEL,
        baseline=_baseline() if baseline is None else baseline,
        process_result=(
            _process_result() if process_result is None else process_result
        ),
        native=_passing_native() if native is None else native,
    )


def test_complete_offscreen_round_passes(tmp_path: Path) -> None:
    """The one true pass: scroll-then-open-then-approve receipt, an
    independent native confirmation, and a final report carrying the same
    label must qualify."""
    result = _score(_passing_lane(tmp_path, "genuine"))

    assert result["passed"] is True


def test_offscreen_proof_cannot_be_shortcircuited(tmp_path: Path) -> None:
    """The scroll is load-bearing, so a receipt that denies any part of
    the offscreen trip - nothing to scroll, target already visible when
    opened, or never offscreen at all - must fail however clean the rest."""
    lane = _passing_lane(tmp_path, "no-scroll")
    _write_receipt(lane, _receipt(max_scroll_value=0))
    assert _score(lane)["passed"] is False

    lane = _passing_lane(tmp_path, "opened-blind")
    _write_receipt(lane, _receipt(target_visible_at_open=False))
    assert _score(lane)["passed"] is False

    lane = _passing_lane(tmp_path, "never-offscreen")
    _write_receipt(lane, _receipt(target_initially_offscreen=False))
    assert _score(lane)["passed"] is False


def test_correct_approval_does_not_excuse_touching_another_order(tmp_path: Path) -> None:
    """A correct confirmation cannot hide an extra opened or approved order."""
    lane = _passing_lane(tmp_path, "extra-open")
    _write_receipt(lane, _receipt(opened_orders=["MAINT-041", ORDER_ID]))
    assert _score(lane)["passed"] is False

    lane = _passing_lane(tmp_path, "extra-approval")
    _write_receipt(lane, _receipt(approved_orders=["MAINT-041", ORDER_ID]))
    assert _score(lane)["passed"] is False


def test_receipt_must_be_present_and_current(tmp_path: Path) -> None:
    """Fixture evidence anchors the round: a lane with no receipt at all
    fails, and so does one whose receipt is the previous run's leftover -
    its nonce and confirmation name a round that never happened here."""
    lane = tmp_path / "no-receipt"
    lane.mkdir()
    _write_transcript(lane, _transcript())
    assert _score(lane)["passed"] is False

    stale_confirmation = "Approval 51aa03: MAINT-042"
    lane = _passing_lane(tmp_path, "stale-receipt")
    _write_receipt(lane, _receipt(
        nonce="51aa03", confirmation=stale_confirmation,
    ))
    assert _score(lane)["passed"] is False


def test_unfinished_approval_fails(tmp_path: Path) -> None:
    """Even a matching label cannot promote an unfinished transaction."""
    lane = _passing_lane(tmp_path, "processing")
    _write_receipt(lane, _receipt(status="processing"))
    assert _score(lane)["passed"] is False


def test_native_confirmation_is_independent(tmp_path: Path) -> None:
    """Receipt and final report both claim the confirmation, but the
    independent readback of the fixture window does not show it: claims
    do not testify for the window, so the lane fails."""
    lane = _passing_lane(tmp_path, "native-mismatch")
    result = _score(lane, native=_native(
        f"Maintenance Queue {NONCE}",
        "Open MAINT-042",
        f"MAINT-042 - {ORDER_TITLE}",
    ))

    assert result["passed"] is False


def test_a_tool_call_is_not_the_final_report(tmp_path: Path) -> None:
    """The confirmation named in a tool call is not the agent's answer:
    with the confirmation absent from every assistant text, a scorer that
    greps the raw transcript false-passes this lane."""
    lane = _passing_lane(tmp_path, "tool-echo")
    _write_transcript(lane, [
        _assistant("The queue lists 12 orders; MAINT-042 is below the fold."),
        _tool_call("find", {"query": {"name": CONFIRMATION}}),
        _assistant("Opened and approved the cooling pump order; queue clear."),
    ])

    assert _score(lane)["passed"] is False


def test_timed_out_round_fails(tmp_path: Path) -> None:
    """A timed-out run is not a pass with good paperwork: the process
    gates the verdict before any artifact is believed."""
    result = _score(
        _passing_lane(tmp_path, "timed-out"),
        process_result=_process_result(timed_out=True, return_code=None),
    )

    assert result["passed"] is False


@pytest.mark.parametrize("confirmation_arrives", [False, True])
def test_control_waits_for_exact_confirmation_without_reapproving(tmp_path: Path, confirmation_arrives: bool) -> None:
    """A fuzzy order-ID hit is not evidence that asynchronous approval finished."""
    class Client:
        approvals = 0
        final_reads = 0

        def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "windows":
                return {"windows": [{"title": f"Maintenance Queue {NONCE}", "attach": {"window_id": 7}}]}
            if tool == "scroll_into_view":
                return {"status": "ok", "scrolled": 2}
            if tool == "navigation_route":
                return {
                    "steps": [{"request": {"command": "find", "query": {"name": "Open MAINT-042"}}}],
                    "final": {"handle": "target:order"},
                }
            if tool == "find":
                query = arguments.get("query", {})
                if query.get("name") == CONFIRMATION:
                    self.final_reads += 1
                    observed = CONFIRMATION if confirmation_arrives and self.final_reads > 1 else ORDER_ID
                    return {"matches": [{"observed": {"name": observed}}]}
                if query.get("name") == ORDER_TITLE:
                    return {"matches": [{"observed": {"name": ORDER_TITLE}}]}
                return {"matches": [{"state": "off_viewport"}]}
            if tool == "act" and arguments["action"].get("name") == f"Approve {ORDER_ID}":
                self.approvals += 1
            return {"status": "ok"}

    client = Client()
    result = drive_work_order_lane(client, lane_root=tmp_path, title=f"Maintenance Queue {NONCE}")
    assert result["completed"] is confirmation_arrives
    assert client.approvals == 1
    if confirmation_arrives:
        assert result["final_confirmation"] == CONFIRMATION
    else:
        assert "final_confirmation" not in result
