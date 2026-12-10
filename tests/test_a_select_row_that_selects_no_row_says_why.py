"""A ``select_row`` that selects no row says why, and names the click that
selects the item.

VulcansTrace Linux Edition publishes each finding as one ``table cell`` in a
panel, in no row, so the row walk finds none: "this control is not in a row
of its parent ('panel')". ``select_row`` then falls back to an OCR route,
which an attached surface refuses, and the reply carried only that refusal,
``attached_visual_input_unavailable`` ("use a supported accessibility
action"), as if the row would be selected where pixels were allowed, with the
lookup's reason only in the input receipt's detail. The reply now leads with
the reason, as ``row_not_selected``, and for a data item addressed by itself
names the ``click_target`` that selects it; nothing is clicked, and the call is
not replayed.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from src.platform.contracts import InputError
from tests.test_session import FakeBackend, _session

ROW = "Potential privilege escalation indicator"
NOT_IN_A_ROW = (
    "AT-SPI row lookup failed: select_row needs a container plus where/row_text/"
    "row_index, or a selector that resolves to a row or a cell inside one; this "
    "control is not in a row of its parent ('panel')"
)


class _GridOfCells(FakeBackend):
    """A window whose grid publishes each row as one table cell in a panel."""

    def __init__(self) -> None:
        super().__init__()
        self.row_selections: list[dict[str, Any]] = []

    def snapshot_tree(self):
        tree: dict[str, Any] = super().snapshot_tree()
        tree["controls"].append({
            "name": "", "role": "panel",
            "bbox": {"left": 10, "top": 120, "width": 400, "height": 24},
            "children": [{
                "name": ROW, "role": "table cell",
                "bbox": {"left": 10, "top": 120, "width": 400, "height": 24},
                "states": ["enabled", "visible", "showing"],
            }],
        })
        return tree

    def select_row(self, where=None, row_text="", row_index=None, **selector):
        self.row_selections.append({"row_index": row_index, **selector})
        raise InputError(NOT_IN_A_ROW, outcome="not_applied")


def _select(session, action: dict[str, Any]) -> dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        return session.process({"command": "act", "mode": "best_effort", "action": action})


def test_a_row_its_grid_does_not_publish_is_refused_with_why_and_the_click_that_selects_it(tmp_path) -> None:
    backend = _GridOfCells()
    session = _session(tmp_path, backend)
    try:
        result = _select(session, {"type": "select_row", "query": {"name": ROW, "role": "table cell"}})
        assert (result["status"], result["outcome"], result["retry_allowed"]) == (
            "refused", "not_applied", False)
        assert result["error"] == result["refusal"]["code"] == "row_not_selected"
        assert "not in a row of its parent ('panel')" in result["refusal"]["message"]
        assert backend.row_selections and backend.click_calls == [] and backend.click_at_calls == []
        step = result["next"]
        assert step["arguments"]["action"] == {
            "type": "click_target", "query": {"name": ROW, "role": "table cell"}}

        clicked = session.process({"command": "act", "mode": "best_effort", **step["arguments"]})
    finally:
        session.close()

    assert clicked["outcome"] == "applied"
    assert [selector.get("name") for selector in backend.click_calls] == [ROW]


def test_a_row_picked_by_index_is_refused_without_naming_a_click(tmp_path) -> None:
    backend = _GridOfCells()
    session = _session(tmp_path, backend)
    try:
        result = _select(session, {
            "type": "select_row", "query": {"name": ROW, "role": "table cell"}, "row_index": 0})
    finally:
        session.close()

    assert result["error"] == "row_not_selected"
    assert not result.get("next")
    assert result["refusal"]["route"].startswith("find")
    assert backend.click_calls == [] and backend.click_at_calls == []


def test_a_plan_runs_no_recovery_for_a_row_it_cannot_select(tmp_path) -> None:
    backend = _GridOfCells()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            receipt = session.perform({"steps": [{
                "step_id": "pick",
                "action": {"type": "select_row", "query": {"name": ROW, "role": "table cell"}},
                "on_error": {"action": {"type": "press_key", "key": "Escape"}, "re_observe": False},
            }]})
    finally:
        session.close()

    (step,) = receipt["steps"]
    assert step["error"] == "row_not_selected" and step["retry_allowed"] is False
    assert backend.key_calls == []
