"""A submit button that the call's own text entry moved is still pressed.

``type`` with ``submit: {button}`` binds the button's node when the call is
admitted, before any text is entered: its position in the tree, its name and
role, its object instance, and its bounds. Entering the text can then move
the button - a composer grows with its text and the button beside it slides -
and the click that followed presented the button's new bounds, which the
grant never fixed. The worker refused it and the reply told the agent to
click the button itself.

The button is still the object the grant bound, at the same place in the
tree. So the submit click presents the locators the grant fixed, and once an
effect of the same grant has applied the worker no longer reads the bound
node's bounds as a sign that the binding is stale.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, Optional
from unittest.mock import patch

import pytest

from src.backends.linux import _helpers
from src.platform import authority
from src.platform.contracts import InputError
from src.session_act import SessionActMixin
from tests.test_b4_repair5_authority_sources import (  # noqa: F401 - `world` is a fixture
    _admit_with,
    _dispatch,
    _executes,
    _executor_selector,
    _refused,
    world,
)
from tests.test_phase1_functional_closure import _binding, _bound_backend, _box, _Node
from tests.test_session import FakeBackend, _session

RUN = {"name": "Run", "role": "button"}
OBJECT = {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/run"}


def _button(top: int, *, name: str = "Run", instance: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    box = {"left": 400, "top": top, "width": 70, "height": 38}
    return {"name": name, "provider_name": name, "role": "button", "sources": ["tree"], "actionable": True,
            "bbox": box, "screen_bbox": box, "atspi_root_index": 0, "atspi_index_path": [0, 4], "state": {},
            "atspi_object": dict(instance or OBJECT)}


def _composer(button: Dict[str, Any]) -> Dict[str, Any]:
    box = {"left": 10, "top": 100, "width": 380, "height": 38}
    return {"nodes": {
        "tree:ask": {"name": "Ask", "provider_name": "Ask", "role": "edit", "sources": ["tree"],
                     "actionable": True, "bbox": box, "screen_bbox": box,
                     "atspi_root_index": 0, "atspi_index_path": [0, 1], "state": {},
                     "atspi_object": {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/ask"}},
        "tree:run": button,
    }}


BEFORE = _composer(_button(100))
TYPE = {"mode": "best_effort", "target": "tree:ask", "text": "a long log", "submit": {"button": dict(RUN)}}


class _SubmitStage:
    """The submit stage of a ``type`` call: the grant it was admitted with
    and the scene observed after the text was entered."""

    _submit_button_bound_to_node = SessionActMixin._submit_button_bound_to_node
    _bound_submit_button = SessionActMixin._bound_submit_button
    _moved_submit_click = SessionActMixin._moved_submit_click

    def __init__(self, grant: authority.OperationGrant, scene: Dict[str, Any]) -> None:
        self._current_operation_authority = SimpleNamespace(decision=SimpleNamespace(grant=grant))
        self.scene = scene


def _text_applied(world_: Any, grant: authority.OperationGrant, *, applied: bool = True) -> None:
    """The call's text write reaches the worker and applies (or declines)."""
    def write(*args: Any, **kwargs: Any) -> str:
        world_.entered.append(("set_text", args, kwargs))
        permit = authority.require_effect(authority.ATSPI_TEXT)
        if applied:
            permit.applied()
        else:
            permit.withheld("declined")
        return "ok"

    world_.set_text = write
    _executes(world_, _dispatch(grant, "set_text", {**_executor_selector("tree:ask", scene=BEFORE),
                                                     "text": TYPE["text"]}))


def _bound_node_at_click(world_: Any) -> Dict[str, Any]:
    """What the worker hands the backend's lookup for the next click."""
    seen: Dict[str, Any] = {}

    def click(*args: Any, **kwargs: Any) -> str:
        world_.entered.append(("click", args, kwargs))
        seen.update(authority.current_context().bound_node or {})
        return "ok"

    world_.click = click
    return seen


def test_a_submit_button_the_entry_moved_is_clicked_by_the_locators_the_grant_fixed(world):
    grant = _admit_with(BEFORE, TYPE, operation="type")
    after = _composer(_button(78))

    click = _SubmitStage(grant, after)._moved_submit_click()

    assert click is not None and click["type"] == "click"
    assert click["bbox"] == BEFORE["nodes"]["tree:run"]["bbox"]
    assert (click["name"], click["role"], click["atspi_index_path"]) == ("Run", "button", [0, 4])
    _text_applied(world, grant)
    seen = _bound_node_at_click(world)
    selector = {key: value for key, value in click.items() if key != "type"}
    assert set(_executes(world, _dispatch(grant, "click", selector)).values()) == {authority.SOURCE_GRANT}
    assert seen["own_effect_applied"] is True
    assert authority.object_identity(seen[authority.ATSPI_OBJECT_KEY]) == authority.object_identity(OBJECT)


def test_the_click_that_presents_the_new_bounds_is_refused_for_its_bounds(world):
    """Why the binding's own locators are presented: the grant fixed the
    bounds it saw, and admits no others for this button. The refusal names
    the bounds - it used to name the button's name, which the grant admits,
    because the text field's tuple was read first and carries another."""
    grant = _admit_with(BEFORE, TYPE, operation="type")
    after = _composer(_button(78))
    _text_applied(world, grant)

    refused = _refused(world, _dispatch(grant, "click", _executor_selector("tree:run", RUN, scene=after)),
                       authority.AUTHORITY_ARGUMENT_MISMATCH)

    assert refused.receipt["mismatch"]["argument"] == "bbox"
    assert "it presents bbox=" in str(refused) and "did not admit" in str(refused)


def test_a_button_that_stayed_in_place_keeps_its_resolving_click():
    grant = _admit_with(BEFORE, TYPE, operation="type")

    assert _SubmitStage(grant, _composer(_button(100)))._moved_submit_click() is None


@pytest.mark.parametrize("after", [
    _button(78, instance={"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/other"}),
    _button(78, name="Analyze"),
    {**_button(78), "atspi_index_path": [0, 7]},
], ids=["another object", "renamed", "elsewhere in the tree"])
def test_a_button_that_is_no_longer_the_bound_node_is_not_presented_as_it(after):
    grant = _admit_with(BEFORE, TYPE, operation="type")

    assert _SubmitStage(grant, _composer(after))._moved_submit_click() is None


def test_a_button_the_grant_did_not_bind_has_no_bound_locators_to_present():
    request = {**TYPE, "submit": {"button": {"name": "Analyze", "role": "button"}}}
    grant = _admit_with(BEFORE, request, operation="type")
    stage = _SubmitStage(grant, _composer(_button(78, name="Analyze")))

    assert stage._submit_button_bound_to_node() is False
    assert stage._moved_submit_click() is None


def test_bounds_still_tell_a_stale_binding_until_the_grant_s_first_effect(world):
    grant = _admit_with(BEFORE, TYPE, operation="type")
    seen = _bound_node_at_click(world)

    _executes(world, _dispatch(grant, "click", _executor_selector("tree:run", RUN, scene=BEFORE)))

    assert seen and "own_effect_applied" not in seen


def test_an_effect_that_did_not_apply_moves_nothing(world):
    grant = _admit_with(BEFORE, TYPE, operation="type")
    _text_applied(world, grant, applied=False)
    seen = _bound_node_at_click(world)

    _executes(world, _dispatch(grant, "click", _executor_selector("tree:run", RUN, scene=BEFORE)))

    assert seen and "own_effect_applied" not in seen


def test_a_node_the_grant_s_own_effect_moved_is_proven_by_its_object(monkeypatch):
    node = _Node(_box(12, 300))
    backend = _bound_backend(monkeypatch, node, window_id=None)

    assert backend._find_bound_node({**_binding(_box(12, 51)), "own_effect_applied": True}) is node


def test_another_object_at_the_bound_place_is_refused_whatever_moved_it(monkeypatch):
    node = _Node(_box(12, 300))
    backend = _bound_backend(monkeypatch, node, window_id=None)
    monkeypatch.setattr(_helpers, "_accessible_address", lambda acc: {"bus_name": ":1.5", "object_path": "/n/2"})

    with pytest.raises(InputError, match="not the object instance admitted") as refused:
        backend._find_bound_node({**_binding(_box(12, 51)), "own_effect_applied": True})
    assert refused.value.outcome == "not_applied"


class _GrowingComposer(FakeBackend):
    """A composer whose submit button slides up as its input fills."""

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        tree["controls"].extend([{
            "name": "Notes", "role": "edit",
            "bbox": {"left": 10, "top": 70, "width": 200, "height": 24},
        }, {
            "name": "Run", "role": "button",
            "bbox": {"left": 220, "top": 18 if self.text_value else 40, "width": 80, "height": 24},
            "__atspi_root_index": 0, "__atspi_index_path": [0, 4], "__atspi_object": dict(OBJECT),
        }])
        return tree


def _with_the_button_bound(session: Any) -> None:
    """Stand in for admission: this session has no worker, so no grant binds
    the button. Bind it from the scene the call was admitted against."""
    from src.session_authority import _node_selection_projections

    node = session.scene["nodes"]["tree:run"]
    bound = {"query": dict(RUN), authority.REFERENCE_BINDING_KEY: _node_selection_projections(
        session.scene, "tree:run", node, {"query": dict(RUN)})}
    session._bound_submit_button = lambda: bound
    session._submit_button_bound_to_node = lambda: True


@pytest.mark.parametrize("call", [
    lambda session: session.type(query={"name": "Notes"}, text="one\ntwo\nthree",
                                 submit={"button": dict(RUN)}, settle=0),
    lambda session: session.fill_form({"Notes": "one\ntwo\nthree"}, submit={"button": dict(RUN)}, settle=0),
], ids=["type", "fill_form"])
def test_the_submit_stage_presses_a_bound_button_its_own_text_moved(tmp_path, call):
    backend = _GrowingComposer()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        _with_the_button_bound(session)
        result = call(session)

    assert result["status"] == "ok", result.get("error")
    assert result["submit"]["result"]["status"] == "ok"
    (click,) = backend.click_calls
    assert (click["name"], click["role"], click["atspi_index_path"]) == ("Run", "button", [0, 4])
    assert click["bbox"]["top"] == 40
    assert session.scene["nodes"]["tree:run"]["bbox"]["top"] == 18
    session.close()
