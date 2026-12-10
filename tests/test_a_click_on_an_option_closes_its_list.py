"""A click on an option of an open dropdown is carried out as the
``select_option`` that chooses it, so its list closes in the same call.

An Avalonia option publishes only ``select``, which chooses it and leaves its
list showing, where a pointer click closes it. Closing the list is an action
on the combo box, which a click's grant does not admit: the reply named the
combo box's ``collapse`` as the next call, and every run sent it, 15 calls in
14 runs of the re-run on VulcansTrace Linux Edition, 10 of them after a click
sent with ``expect: {popup_closed: {}}`` that answered ``error`` beside
``outcome: applied``. Such a click is now admitted and dispatched as
``select_option`` on its combo box, which chooses the option and closes the
list with the combo box's own collapse under one grant, and the reply says so
in ``carried_out_as``. Any other click is the click it was
(``tests/test_dropdown_is_chosen_in_one_call.py``).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from src.scene import option_chosen_by_select_only
from src.session import DesktopSession
from tests.test_dropdown_is_chosen_in_one_call import _COMBO, _OPTIONS, _Dropdown, _ids, _scene
from tests.test_session import _session


def _click_an_option(session: DesktopSession, action: dict[str, Any], **request: Any) -> dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        return session.process({"command": "act", "mode": "best_effort", "action": action, **request})


def test_an_option_read_twice_from_one_object_is_chosen_by_its_combo_box() -> None:
    scene = _scene(labelled=True)
    for node_id in _ids(scene, _OPTIONS[1]):
        assert option_chosen_by_select_only(scene, node_id) == {
            "combo_id": "tree:agent-composer-scan-intensity",
            "combo_name": _COMBO,
            "value": _OPTIONS[1],
        }


def test_two_options_that_share_a_name_are_not_chosen_by_it() -> None:
    scene = _scene(one_object=False, labelled=True)
    assert option_chosen_by_select_only(scene, _ids(scene, _OPTIONS[1])[1]) is None


def test_a_click_on_an_option_is_carried_out_as_select_option_on_its_combo_box(tmp_path) -> None:
    backend = _Dropdown()
    session = _session(tmp_path, backend)
    try:
        result = _click_an_option(
            session, {"type": "click_target", "query": {"name": _OPTIONS[1], "role": "list item"}})
    finally:
        session.close()

    assert result["outcome"] == "applied"
    assert (backend.selected, backend.open) == (_OPTIONS[1], False)
    assert [(value, selector.get("name")) for value, selector in backend.chosen_with] == [
        (_OPTIONS[1], _COMBO)]
    assert backend.click_calls == []
    assert {key: result["carried_out_as"][key] for key in ("action", "combo_box", "value")} == {
        "action": "select_option", "combo_box": _COMBO, "value": _OPTIONS[1]}
    assert "next" not in result


def test_the_click_is_judged_once_its_list_has_closed(tmp_path) -> None:
    session = _session(tmp_path, _Dropdown())
    try:
        result = _click_an_option(
            session, {"type": "click", "query": {"name": _OPTIONS[2], "role": "list item"}},
            expect={"popup_closed": {}})
    finally:
        session.close()

    assert result["expectations"]["expectations_met"] is True
    assert [entry["type"] for entry in result["effects"]["popups_closed"]] == ["dropdown"]


def test_an_option_whose_own_click_closes_its_list_is_clicked(tmp_path) -> None:
    backend = _Dropdown(option_actions=("click",))
    session = _session(tmp_path, backend)
    try:
        result = _click_an_option(
            session, {"type": "click", "query": {"name": _OPTIONS[1], "role": "list item"}})
    finally:
        session.close()

    assert result["outcome"] == "applied" and backend.open is False
    assert [selector.get("name") for selector in backend.click_calls] == [_OPTIONS[1]]
    assert backend.chosen_with == []
    assert "carried_out_as" not in result and "next" not in result
