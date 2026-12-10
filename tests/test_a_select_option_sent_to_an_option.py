"""A ``select_option`` sent to an option of an open dropdown chooses it on its
combo box.

In the 1,000,000-token measurement on the wheel from 5e92b7b2, one selection
run sent ``select_option`` to the option "Medium - Investigation Review", a
``list item`` of the open list, rather than to its combo box. The backend took
the option for a combo box: its expansion click landed on the option and chose
it, it found no option inside the option, and the reply said ``outcome:
unknown`` with ``terminal: true``, after which the round's stop gate refused
every action. Such a request is now carried out as ``select_option`` on the
option's combo box, and the backend refuses one it is still sent, before any
input.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.platform.contracts import InputError
from tests.test_dropdown_is_chosen_in_one_call import _COMBO, _OPTIONS, _Dropdown
from tests.test_session import _session


def _select(backend: _Dropdown, tmp_path, action: dict[str, Any]) -> dict[str, Any]:
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            return session.process({"command": "act", "mode": "best_effort", "action": action})
    finally:
        session.close()


@pytest.mark.parametrize("value", [_OPTIONS[1], None], ids=["its name", "no value"])
def test_a_select_option_sent_to_an_option_chooses_it_on_its_combo_box(tmp_path, value) -> None:
    backend = _Dropdown()
    action: dict[str, Any] = {"type": "select_option", "query": {"name": _OPTIONS[1], "role": "list item"}}
    if value is not None:
        action["value"] = value

    result = _select(backend, tmp_path, action)

    assert result["outcome"] == "applied"
    assert [(chosen, selector.get("name")) for chosen, selector in backend.chosen_with] == [
        (_OPTIONS[1], _COMBO)]
    assert (backend.selected, backend.open) == (_OPTIONS[1], False)
    assert {key: result["carried_out_as"][key] for key in ("action", "combo_box", "value")} == {
        "action": "select_option", "combo_box": _COMBO, "value": _OPTIONS[1]}


def test_a_select_option_whose_value_names_another_option_is_sent_as_it_is(tmp_path) -> None:
    backend = _Dropdown()

    result = _select(backend, tmp_path, {
        "type": "select_option", "query": {"name": _OPTIONS[1], "role": "list item"},
        "value": _OPTIONS[2]})

    assert "carried_out_as" not in result
    assert [selector.get("name") for _value, selector in backend.chosen_with] == [_OPTIONS[1]]


def test_the_backend_refuses_a_select_option_sent_to_an_option_before_any_input(monkeypatch) -> None:
    from src.backends.linux import LinuxBackend

    class _Option:
        """The option the live run named, as the backend reads it: no option
        of its own inside, not expanded, and a box an expansion click lands in."""

        def get_role_name(self) -> str:
            return "list item"

        def get_name(self) -> str:
            return _OPTIONS[1]

    backend = LinuxBackend.__new__(LinuxBackend)
    clicks: list[tuple[Any, ...]] = []
    monkeypatch.setattr(backend, "_find_single", lambda **selector: _Option())
    monkeypatch.setattr(backend, "_scoped_discovery", lambda parent, role, name=None: ([], []))
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: {"expanded": False})
    monkeypatch.setattr(backend, "_authoritative_screen_bounds",
                        lambda acc: {"left": 1736, "top": 227, "width": 162, "height": 28})
    monkeypatch.setattr(backend, "invalidate_caches", lambda: None, raising=False)
    monkeypatch.setattr(backend, "click_at", lambda *point, **_kw: clicks.append(point))

    with pytest.raises(InputError) as refused:
        backend.select_option(name=_OPTIONS[1], role="list item", value=_OPTIONS[1])

    assert refused.value.outcome == "not_applied"
    assert "itself an option" in str(refused.value)
    assert clicks == [], "no expansion click lands on the option"
