"""A handle's action refused while a dropdown's list is open names the call
past the list.

While a popup is open, an action by handle on a control outside it is
refused as ``target_blocked``, a fresh handle's too, and the refusal named
nothing to do. On VulcansTrace Linux Edition a run expanded the scan
profile's combo box and sent ``select_option`` by the combo box's handle
(1 call in the second round). On that combo box the reply now names the
same action by the handle's query, which reaches the combo box with its list
open; on any other control, the combo box's ``collapse``, after which the
handle's action is admitted. No call is named past a dialog in the way.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from src.mcp_agent_results import _project_agent_result
from src.mcp_target_refs import McpTargetReferences
from src.session import DesktopSession
from src.session_act import _open_list_handle_next
from tests.test_dropdown_is_chosen_in_one_call import _COMBO, _OPTIONS, _Dropdown, _scene
from tests.test_session import _session

BUS = ":1.42"
COMBO = {"name": _COMBO, "role": "combo box"}


class _OpenDropdown(_Dropdown):
    """The open dropdown, each control with the AT-SPI position and object a
    Linux walk records, so a handle is re-proven on a later scene."""

    def snapshot_tree(self):
        tree: dict[str, Any] = super().snapshot_tree()
        for index, control in enumerate(tree["controls"]):
            control["__atspi_root_index"] = 0
            control["__atspi_index_path"] = [0, index]
            control["__atspi_object"] = {
                "bus_name": BUS, "object_path": f"/org/a11y/atspi/accessible/{index + 1}"}
        return tree


def _handle(session: DesktopSession, references: McpTargetReferences, query: dict[str, Any]) -> Any:
    found = references.project_result(session.process({"command": "find", "query": query}))
    return found["matches"][0]["handle"]


def _act(session: DesktopSession, references: McpTargetReferences, action: dict[str, Any]) -> dict[str, Any]:
    return session.process(
        {"command": "act", "mode": "best_effort", **references.expand_request("act", {"action": action})})


def test_an_action_by_handle_on_the_combo_box_whose_list_is_open_is_named_by_its_query(tmp_path) -> None:
    backend = _OpenDropdown()
    session = _session(tmp_path, backend)
    references = McpTargetReferences()
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            handle = _handle(session, references, COMBO)
            refused = _act(session, references, {"type": "select_option", "handle": handle, "value": _OPTIONS[1]})
            step = _project_agent_result("act", refused)["next"]
            chosen = session.process({"command": "act", "mode": "best_effort", **step["arguments"]})
    finally:
        references.close()
        session.close()

    assert (refused["status"], refused["error"]) == ("refused", "target_blocked")
    assert step["arguments"]["action"] == {"type": "select_option", "value": _OPTIONS[1], "query": COMBO}
    assert chosen["outcome"] == "applied"
    assert (backend.selected, backend.open) == (_OPTIONS[1], False)
    assert [value for value, _ in backend.chosen_with] == [_OPTIONS[1]]


def test_an_action_by_handle_on_another_control_names_the_collapse_and_then_goes_through(tmp_path) -> None:
    backend = _OpenDropdown()
    session = _session(tmp_path, backend)
    references = McpTargetReferences()
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            click = {"type": "click", "handle": _handle(session, references, {"name": "Agent Tools", "role": "button"})}
            refused = _act(session, references, click)
            assert backend.click_calls == []
            step = _project_agent_result("act", refused)["next"]
            closed = session.process({"command": "act", "mode": "best_effort", **step["arguments"]})
            clicked = _act(session, references, click)
    finally:
        references.close()
        session.close()

    assert (refused["status"], refused["error"]) == ("refused", "target_blocked")
    assert step["arguments"]["action"] == {"type": "collapse", "query": COMBO}
    assert closed["outcome"] == "applied" and backend.open is False
    assert clicked["outcome"] == "applied"
    assert [selector.get("name") for selector in backend.click_calls] == ["Agent Tools"]


def _blocked(*rows: dict[str, Any]) -> dict[str, Any]:
    return {
        "code": "target_blocked",
        "query": {"name": "Agent Tools", "role": "button"},
        "blocker": {"classification": "inconclusive", "evidence": list(rows)},
    }


POPUP = {"source": "retained_scene_popup", "classification": "ambiguous"}


def test_no_call_is_named_past_a_dialog_in_the_way() -> None:
    dialog = {"source": "atspi_dialog", "classification": "inconclusive"}

    assert _open_list_handle_next(_blocked(POPUP), {"type": "click"}, _scene()) is not None
    assert _open_list_handle_next(_blocked(POPUP, dialog), {"type": "click"}, _scene()) is None
    assert _open_list_handle_next(_blocked(dialog), {"type": "click"}, _scene()) is None


def test_no_call_is_named_where_no_list_is_open() -> None:
    assert _open_list_handle_next(_blocked(POPUP), {"type": "click"}, _scene(open_=False)) is None
