"""An option of a dropdown is chosen in one call.

While an Avalonia dropdown is open its options are in the scene twice: under
the combo box, and in the popup the toolkit publishes as a top level of its
own. They are the same accessible objects read along two paths. Thirty
recorded runs on VulcansTrace Linux Edition clicked an option by its name and
role 26 times and were told ``ambiguous`` between the option and itself.
Chosen by id, or with ``select_option``, the option's only action selects it
and leaves the list showing; 26 runs then pressed a key to close it, and
where it stayed open later searches answered ``inconclusive`` and clicks
``target_blocked``.

An option read along two paths is now one match, the popup's.
``select_option`` closes the list with the combo box's own action, where it
tried Escape, which its grant does not admit. A click on an option that
would leave its list showing is carried out as ``select_option``
(``tests/test_a_click_on_an_option_closes_its_list.py``); an action that
still leaves it showing says so and names the call that closes it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.scene import build_scene_graph, collect_popups, list_left_open, resolve_query
from tests.backends.linux.test_popup_frames import (
    _MAIN,
    _MAIN_WINDOW,
    _POPUP,
    _POPUP_WINDOW,
    _admit_popup_frames,
    _control,
    _scope_native_controls,
    _sibling_frames,
)
from tests.test_session import FakeBackend, _session

_OPTIONS = ("Low - Incident Triage", "Medium - Investigation Review", "High - Threat Hunt")
_COMBO = "Agent composer scan intensity"


def _option(name: str, path: list[int], parent: int, index: int, *, object_path: str | None,
            selected: bool = False) -> dict[str, Any]:
    control = _control(
        name, "list item", path, parent,
        {"left": 1736, "top": 199 + 28 * index, "width": 162, "height": 28},
        states=("showing", "visible", "enabled") + (("selected",) if selected else ()),
    )
    control["actions"] = ["select"]
    if object_path is not None:
        control["__atspi_object"] = {"bus_name": ":1.2", "object_path": object_path}
    return control


def _label(name: str, path: list[int], parent: int, index: int) -> dict[str, Any]:
    """The text an option holds its name in: one object, read under the
    combo box and again in the popup."""
    control = _control(name, "text", path, parent,
                       {"left": 1740, "top": 203 + 28 * index, "width": 150, "height": 20},
                       states=("showing", "visible"))
    control["__atspi_object"] = {"bus_name": ":1.2", "object_path": f"/net/avaloniaui/a11y/{510 + index}"}
    return control


def _scene(*, open_: bool = True, one_object: bool = True, objects: bool = True,
           selected: str = "", labelled: bool = False) -> dict[str, Any]:
    """The window with its dropdown open, as the worker reads the whole
    application: the options under the combo box, and again in the popup.
    ``labelled``: each option holds its name in a text of its own, as
    VulcansTrace Linux Edition publishes it."""
    walk = [
        _control("Avalonia Application", "application", []),
        _control("VulcansTrace", "frame", [0], 0, _MAIN),
        _control("PopupRoot", "frame", [1], 0, _POPUP),
        _control(_COMBO, "combo box", [0, 0], 1,
                 {"left": 1735, "top": 150, "width": 164, "height": 40},
                 states=("showing", "visible", "enabled", "expanded" if open_ else "collapsed")),
        _control("ItemsPresenter", "list", [1, 0], 2, _POPUP),
    ]
    walk[3]["actions"] = ["expand or collapse"]
    if not open_:
        del walk[4], walk[2]
        return build_scene_graph(
            _scope_native_controls(walk, 0, [0]), [], window=_MAIN_WINDOW, windows=[_MAIN_WINDOW])
    for index, name in enumerate(_OPTIONS):
        under_combo = f"/net/avaloniaui/a11y/{310 + index}" if objects else None
        in_popup = under_combo if one_object or not objects else f"/net/avaloniaui/a11y/{410 + index}"
        walk.append(_option(name, [0, 0, index], 3, index, object_path=under_combo,
                            selected=name == selected))
        if labelled:
            walk.append(_label(name, [0, 0, index, 0], len(walk) - 1, index))
        walk.append(_option(name, [1, 0, index], 4, index, object_path=in_popup,
                            selected=name == selected))
        if labelled:
            walk.append(_label(name, [1, 0, index, 0], len(walk) - 1, index))
    controls = _admit_popup_frames(
        _scope_native_controls(walk, 0, [0]), _sibling_frames(walk, 0, [0]),
        [_MAIN_WINDOW, _POPUP_WINDOW])
    return build_scene_graph(controls, [], window=_MAIN_WINDOW, windows=[_MAIN_WINDOW, _POPUP_WINDOW])


def _in_the_popup(scene: dict[str, Any], node_id: str) -> bool:
    (popup,) = collect_popups(scene)
    nodes = scene["nodes"]
    current: Any = node_id
    while current:
        if current == popup["node_id"]:
            return True
        current = nodes[current].get("parent_id")
    return False


def test_the_fixture_holds_each_option_twice() -> None:
    scene = _scene()
    twice = [node_id for node_id, node in scene["nodes"].items()
             if node.get("name") == _OPTIONS[1] and node.get("role") == "list item"]
    assert len(twice) == 2
    assert sorted(_in_the_popup(scene, node_id) for node_id in twice) == [False, True]


def test_an_option_read_under_its_combo_box_and_in_its_popup_is_one_match() -> None:
    scene = _scene()

    resolution = resolve_query(scene, {"name": _OPTIONS[1], "role": "list item"})

    assert resolution["status"] == "resolved", resolution
    assert _in_the_popup(scene, resolution["node_id"])
    assert resolution["alternatives"] == 0


def test_every_option_is_listed_once() -> None:
    scene = _scene()

    resolution = resolve_query(scene, {"role": "list item"})

    assert resolution["match_count"] == 3
    assert sorted(row["label"] for row in resolution["matches"]) == sorted(_OPTIONS)
    assert all(_in_the_popup(scene, row["id"]) for row in resolution["matches"])


def test_two_options_that_only_share_a_name_stay_two() -> None:
    resolution = resolve_query(_scene(one_object=False), {"name": _OPTIONS[1], "role": "list item"})
    assert resolution["status"] == "ambiguous" and len(resolution["matches"]) == 2


def test_controls_whose_object_is_not_known_are_never_taken_for_one() -> None:
    resolution = resolve_query(_scene(objects=False), {"name": _OPTIONS[1], "role": "list item"})
    assert resolution["status"] == "ambiguous" and len(resolution["matches"]) == 2


# -- select_option closes the list it opened --------------------------------


class _Named:
    def __init__(self, name: str) -> None:
        self._name = name

    def get_name(self) -> str:
        return self._name


def _backend(monkeypatch, *, combo_actions: list[str], closes: bool):
    """A Linux backend over one combo box whose option publishes only
    ``select``, as Avalonia's do, and whose grant admits no key."""
    from src.backends.linux import LinuxBackend, atspi

    combo, option = object(), _Named("Medium - Investigation Review")
    state = {"expanded": True}
    done: list[tuple[Any, tuple[str, ...]]] = []
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: combo)
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: dict(state))
    monkeypatch.setattr(backend, "_scoped_discovery",
                        lambda parent, role, name=None: ([option] if parent is combo else [], []))
    monkeypatch.setattr(backend, "_authoritative_screen_bounds",
                        lambda acc: {"left": 0, "top": 0, "width": 100, "height": 30})
    monkeypatch.setattr(backend, "invalidate_caches", lambda: None, raising=False)
    monkeypatch.setattr(atspi._helpers, "_action_names",
                        lambda acc: list(combo_actions) if acc is combo else ["select"])

    def invoke(acc, preferred, **_kw):
        done.append((acc, tuple(preferred)))
        if acc is combo:
            if closes:
                state["expanded"] = False
            return "atspi_action:expand or collapse"
        return "atspi_action:select"

    def press_key(key):
        raise PermissionError(f"keyboard.key {key!r} is not admitted for select_option")

    monkeypatch.setattr(backend, "_invoke_accessible_action", invoke)
    monkeypatch.setattr(backend, "press_key", press_key)
    return backend, combo, option, done


def test_select_option_closes_the_list_with_the_combo_boxs_own_action(monkeypatch) -> None:
    backend, combo, option, done = _backend(
        monkeypatch, combo_actions=["expand or collapse"], closes=True)

    method = backend.select_option(name=_COMBO, value="Medium - Investigation Review")

    assert method == "atspi_action:select+collapse"
    assert [acc for acc, _ in done] == [option, combo]
    # Only an action that closes: never a click or a press, which would open
    # a list that had closed by itself.
    assert set(done[1][1]) <= {"collapse", "close", "hide"}


def test_select_option_says_so_when_the_list_stays_open(monkeypatch) -> None:
    backend, _combo, _option, _done = _backend(
        monkeypatch, combo_actions=["expand or collapse"], closes=False)
    assert backend.select_option(name=_COMBO, value="Medium - Investigation Review") == (
        "atspi_action:select+popup_open")

    backend, _combo, _option, done = _backend(monkeypatch, combo_actions=[], closes=False)
    assert backend.select_option(name=_COMBO, value="Medium - Investigation Review") == (
        "atspi_action:select+popup_open")
    assert len(done) == 1  # the option; nothing was pressed on the combo box


# -- a list left open is said, with the call that closes it ------------------


def _ids(scene: dict[str, Any], name: str) -> tuple[str, str]:
    """The option's node under the combo box, and its node in the popup."""
    pair = [node_id for node_id, node in scene["nodes"].items()
            if node.get("name") == name and node.get("role") == "list item"]
    under, popup = sorted(pair, key=lambda node_id: _in_the_popup(scene, node_id))
    return under, popup


@pytest.mark.parametrize("which", ["under the combo box", "in the popup"])
def test_an_option_chosen_with_the_list_left_showing_names_its_combo_box(which) -> None:
    before, after = _scene(), _scene(selected=_OPTIONS[1])
    target = _ids(before, _OPTIONS[1])[which == "in the popup"]

    left = list_left_open(before, after, target, "click")

    assert left == {"node_id": "tree:agent-composer-scan-intensity", "name": _COMBO}


def test_select_option_that_left_its_list_showing_names_the_combo_box() -> None:
    left = list_left_open(_scene(open_=False), _scene(selected=_OPTIONS[1]),
                          "tree:agent-composer-scan-intensity", "select_option")
    assert left == {"node_id": "tree:agent-composer-scan-intensity", "name": _COMBO}


def test_a_list_that_closed_and_a_list_that_was_opened_are_not_left_open() -> None:
    open_, closed = _scene(), _scene(open_=False)
    option = _ids(open_, _OPTIONS[1])[1]
    # Chosen, and the list closed, as a pointer click leaves it.
    assert list_left_open(open_, closed, option, "click") is None
    # A click on the combo box is how the list is opened.
    assert list_left_open(closed, open_, "tree:agent-composer-scan-intensity", "click") is None
    # A press elsewhere while a list happens to be open.
    assert list_left_open(open_, open_, "tree:vulcanstrace", "click") is None
    assert list_left_open(open_, open_, None, "press_key") is None


class _Dropdown(FakeBackend):
    """A window whose dropdown is open, its options in a popup list. A click
    on an option selects it and leaves the list showing, as an Avalonia
    option's ``select`` does, unless the option publishes a click of its own;
    ``select_option`` chooses one and closes the list, as the Linux backend
    does with the combo box's own collapse."""

    def __init__(self, *, options: tuple[str, ...] = _OPTIONS,
                 option_actions: tuple[str, ...] = ("select",)) -> None:
        super().__init__()
        self.open = True
        self.selected = ""
        self.options = options
        self.option_actions = list(option_actions)
        self.chosen_with: list[tuple[str, dict[str, Any]]] = []

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        options = [
            {"name": name, "role": "list item", "actions": list(self.option_actions),
             "bbox": {"left": 10, "top": 80 + 20 * index, "width": 200, "height": 18},
             "states": ["enabled", "visible", "showing"] + (["selected"] if name == self.selected else [])}
            for index, name in enumerate(self.options)
        ]
        popup = [{
            "name": "", "role": "popup menu",
            "bbox": {"left": 10, "top": 76, "width": 200, "height": 20 * len(self.options) + 4},
            "states": ["enabled", "visible", "showing"],
            "children": options,
        }] if self.open else []
        tree["controls"].append({
            "name": _COMBO, "role": "combo box", "actions": ["expand or collapse"],
            "bbox": {"left": 10, "top": 50, "width": 200, "height": 24},
            "states": ["enabled", "visible", "showing", "expanded" if self.open else "collapsed"],
            "children": popup,
        })
        return tree

    def click(self, **selector):
        self.click_calls.append(selector)
        if selector.get("name") in self.options:
            self.selected = selector["name"]
            if self.option_actions != ["select"]:
                self.open = False
        return "atspi_action"

    def select_option(self, value="", **selector):
        self.chosen_with.append((value, selector))
        self.selected = value
        self.open = False
        return "atspi_action:select+collapse"

    select_combo = select_option

    def get_control_state(self, **selector):
        return {"expanded": self.open, "value": self.selected}

    def set_expanded(self, expanded=False, **selector):
        before, self.open = self.open, bool(expanded)
        return {"method": "atspi_action:expand or collapse", "before": before}


def test_a_list_that_stays_open_is_said_with_the_call_that_closes_it(tmp_path) -> None:
    # Named twice in its list, the option is clicked as it is, and its list
    # stays showing.
    backend = _Dropdown(options=(_OPTIONS[0], _OPTIONS[1], _OPTIONS[1]))
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.process({
            "command": "act", "mode": "best_effort",
            "action": {"type": "click", "query": {"role": "list item", "index": 1}},
        })

        assert result["outcome"] == "applied" and backend.selected == _OPTIONS[1]
        assert backend.open is True and backend.chosen_with == []
        assert "carried_out_as" not in result
        step = result["next"]
        assert step["command"] == "act"
        assert step["arguments"]["action"] == {
            "type": "collapse", "query": {"name": _COMBO, "role": "combo box"}}
        assert "still open" in step["reason"] and _COMBO in step["reason"]

        closed = session.process({"command": "act", "mode": "best_effort", **step["arguments"]})

    assert closed["outcome"] == "applied" and backend.open is False
    assert "next" not in closed
    session.close()
