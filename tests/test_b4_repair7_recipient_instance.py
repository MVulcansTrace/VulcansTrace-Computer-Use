"""No resolution step transfers an authorized effect to another recipient.

* O1 - secondary resolution (a tab's value, a combo's option, a menu path's
  next segment) stays inside the authorized recipient's own object graph.
* O2 - a reference binds the AT-SPI object INSTANCE (D-Bus bus name + object
  path); an identical replacement at the same slot is another object.
* O3 - one role vocabulary on both sides of the REAL DoAction sink.
* O4 - a read seeds a derivation only for the object instance it read.

The effect path is real end to end: public admission, worker ingress,
``LinuxBackend`` method, lookup, ``_helpers._do_action`` with its
``require_effect`` sink, ``click_at``. Only the accessibles themselves, the
screen bounds AT-SPI would report and the ``xdotool`` boundary are faked.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.backends.linux import atspi as atspi_mod
from src.backends.roles import normalize_atspi_role
from src.platform import a11y_worker, authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.scene import build_scene_targets
from src.session_authority import SessionAuthorityMixin
from tests.authority_helpers import admission_context

RECIPIENT = {"pid": 777, "window_id": "4242"}
BUS = ":1.42"


def _addr(obj: str) -> Dict[str, str]:
    return {"bus_name": BUS, "object_path": "/org/a11y/atspi/accessible/" + obj}


def _box(x: int, y: int = 10, w: int = 40) -> Dict[str, int]:
    return {"left": x, "top": y, "width": w, "height": 20}


class _Acc:
    """A live accessible; ``obj`` is its object instance."""

    def __init__(self, effects: List[tuple], obj: str, name: str, role: str, x: Optional[int] = None,
                 y: int = 10, kids: Sequence["_Acc"] = (), actions: Sequence[str] = ("click",),
                 selection: bool = False, text: str = "") -> None:
        self.effects, self.obj, self.name, self.role = effects, obj, name, role
        self.box = _box(x, y) if x is not None else None
        self.kids, self.actions, self.selection, self.text = list(kids), list(actions), selection, text
        self.app, self.path = SimpleNamespace(bus_name=BUS), _addr(obj)["object_path"]

    def get_name(self) -> str: return self.name
    def get_role_name(self) -> str: return self.role
    def get_child_count(self) -> int: return len(self.kids)
    def get_child_at_index(self, i: int) -> Optional["_Acc"]: return self.kids[i] if 0 <= i < len(self.kids) else None
    def get_n_actions(self) -> int: return len(self.actions)
    def get_action_name(self, i: int) -> str: return self.actions[i]
    def get_state_set(self) -> None: return None

    def do_action(self, i: int) -> bool:
        self.effects.append(("do_action", self.obj))
        return True

    def get_selection(self) -> Any:
        if not self.selection:
            return None
        combo = self
        return SimpleNamespace(select_child=lambda i: combo.effects.append(
            ("select_child", combo.kids[i].obj)) or True)


def _node(name: str, path: List[int], x: int, role: str, obj: Optional[str], y: int = 10) -> Dict[str, Any]:
    node = {"name": name, "provider_name": name, "role": role, "sources": ["tree"], "actionable": True,
            "bbox": _box(x, y), "screen_bbox": _box(x, y), "atspi_root_index": 0, "atspi_index_path": path,
            "state": {}}
    if obj is not None:
        node["atspi_object"] = _addr(obj)
    return node


class _Issuer(SessionAuthorityMixin):
    def __init__(self, scene: Dict[str, Any]) -> None:
        self.scene, self._previous_targets = copy.deepcopy(scene), None
        self.backend = SimpleNamespace(_window_id=RECIPIENT["window_id"], _pid=RECIPIENT["pid"],
                                       _a11y_client=SimpleNamespace(
                                           worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, generation=1))


class _Desktop:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.effects: List[tuple] = []
        self.clock = [1_000_000.0]
        backend = LinuxBackend()
        backend._atspi = True
        monkeypatch.setattr(backend, "_refuse_xdotool_for_native_wayland", lambda *a, **k: None)
        monkeypatch.setattr(backend, "_authoritative_screen_bounds", lambda acc: dict(acc.box) if acc.box else None)
        monkeypatch.setattr(backend, "list_windows", lambda *a, **k: [], raising=False)
        monkeypatch.setattr(backend, "invalidate_caches", lambda: None)
        monkeypatch.setattr(_helpers, "_xdotool", lambda *a, **k: self.effects.append(("xdotool",) + a) or "")
        monkeypatch.setattr("src.backends.linux.input.time.sleep", lambda s: None)
        monkeypatch.setattr(atspi_mod.time, "sleep", lambda s: None)
        monkeypatch.setattr(atspi_mod.time, "time", self._tick)
        monkeypatch.setattr(a11y_worker, "_BACKEND", backend)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: backend)
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
        self.backend, self.n = backend, 0

    def _tick(self) -> float:
        self.clock[0] += 0.5
        return self.clock[0]

    def acc(self, *args: Any, **kwargs: Any) -> _Acc:
        return _Acc(self.effects, *args, **kwargs)

    def live(self, kids: Sequence[_Acc]) -> None:
        root = self.acc("root", "app", "application", kids=[self.acc("panel", "", "panel", kids=kids, actions=())],
                        actions=())
        entries: List[tuple] = []

        def walk(node: _Acc) -> None:
            for child in node.kids:
                entries.append((child, normalize_atspi_role(child.role), child.name, ""))
                walk(child)
        walk(root)
        self.backend._get_roots = lambda: [root]
        self.backend._walk_tree_entries = lambda: list(entries)
        self.backend._find_controls_at_bbox = lambda bbox, **kw: [
            a for a, _, name, _ in entries if a.box and bbox and a.box["left"] == bbox.get("left")
            and a.box["top"] == bbox.get("top") and kw.get("name") in (None, name)]

    def dispatch(self, grant: authority.OperationGrant, method: str, kwargs: Dict[str, Any], *,
                 read: bool = False, derived: Optional[List[Dict[str, Any]]] = None) -> Any:
        self.n += 1
        params = {"method": method, **RECIPIENT, "args": [], "kwargs": copy.deepcopy(kwargs),
                  "operation_grant": grant.to_wire()}
        if not read:
            params["dispatch_id"] = f"r7-{self.n}"
        if derived is not None:
            params["derived_material"] = derived
        return a11y_worker._op_backend_call(params)


@pytest.fixture()
def desktop(monkeypatch: pytest.MonkeyPatch) -> _Desktop:
    return _Desktop(monkeypatch)


def _grant(scene: Dict[str, Any], command: str, request: Dict[str, Any]) -> authority.OperationGrant:
    operation = _Issuer(scene)._admit_operation(command, request)
    assert operation.decision.grant is not None, operation.decision.denial
    return operation.decision.grant


def _act(action: Dict[str, Any]) -> Dict[str, Any]:
    return {"mode": "best_effort", "action": action}


def _selector(scene: Dict[str, Any], node_id: str) -> Dict[str, Any]:
    selector = build_scene_targets(copy.deepcopy(scene))[node_id]["selector"]
    return {k: v for k, v in selector.items() if k in authority.ELEMENT_SELECTOR_FIELDS}


def _refuses_with_no_effect(desktop: _Desktop, grant: authority.OperationGrant, method: str,
                            kwargs: Dict[str, Any]) -> Exception:
    with pytest.raises((InputError, RuntimeError, AuthorityRefusedError)) as refused:
        desktop.dispatch(grant, method, kwargs)
    assert desktop.effects == []
    return refused.value


# -- O3: one role vocabulary at the REAL DoAction sink ---------------------------

BUTTONS = {"nodes": {"tree:5": _node("Save", [0, 0], 10, "button", "save-1")}}


@pytest.mark.parametrize("request_, kwargs", [
    (_act({"type": "click", "name": "Save", "role": "button"}), {"name": "Save", "role": "button"}),
    (_act({"type": "click", "target": "tree:5"}), _selector(BUTTONS, "tree:5")),
], ids=["direct", "reference"])
def test_a_legitimate_button_executes_through_the_real_doaction_sink(desktop, request_, kwargs):
    desktop.live([desktop.acc("save-1", "Save", "push button", x=10)])
    desktop.dispatch(_grant(BUTTONS, "act", request_), "click", kwargs)
    assert desktop.effects == [("do_action", "save-1")]


@pytest.mark.parametrize("admitted, raw, executes", [
    ("button", "push button", True), ("tab item", "page tab", True),
    ("button", "check box", False), ("tab item", "push button", False),
])
def test_the_doaction_sink_compares_one_canonical_role(admitted, raw, executes):
    effects: List[tuple] = []
    grant = authority.admit("act", _act({"type": "click", "name": "Save", "role": admitted}),
                            admission_context()).grant
    context = authority.ExecutionContext(grant=grant, ledger=authority.GrantLedger("test-session"),
                                         origin="session", provider_generation=lambda: None,
                                         binding_generation=lambda: None,
                                         environment=authority.environment_identity)
    with authority.executing(context):
        if executes:
            assert _helpers._do_action(_Acc(effects, "a", "Save", raw), 0) is True
        else:
            with pytest.raises(AuthorityRefusedError) as refused:
                _helpers._do_action(_Acc(effects, "a", "Save", raw), 0)
            assert refused.value.receipt["mismatch"]["argument"] == "role"
    assert effects == ([("do_action", "a")] if executes else [])


def test_a_menu_path_compares_as_ordered_labels_frozen_or_listed():
    assert authority.canonical_material("path", ("Edit", "Open")) == authority.canonical_material(
        "path", ["Edit", "Open"])
    assert authority.canonical_material("path", ["Open", "Edit"]) != authority.canonical_material(
        "path", ["Edit", "Open"])


# -- O1: tabs ---------------------------------------------------------------------

TABS = {"nodes": {"tree:21": _node("B", [0, 1, 1], 540, "tab item", "s2-B", y=60),
                  "tree:22": _node("B", [0, 1, 2], 580, "tab item", "s2-B2", y=60)}}


def _tabs(desktop: _Desktop, actions: Sequence[str] = ("click",), strip2: Optional[List[_Acc]] = None) -> None:
    a = desktop.acc
    strip1 = a("strip1", "", "page tab list", actions=(), kids=[
        a("s1-A", "A", "page tab", x=0, actions=actions), a("s1-B", "B", "page tab", x=40, actions=actions),
        a("s1-Bee", "Bee", "page tab", x=80, actions=actions)])
    strip2 = strip2 or [a("s2-A", "A", "page tab", x=500, y=60, actions=actions),
                        a("s2-B", "B", "page tab", x=540, y=60, actions=actions),
                        a("s2-B2", "B", "page tab", x=580, y=60, actions=actions)]
    desktop.live([strip1, a("strip2", "", "page tab list", actions=(), kids=strip2)])


@pytest.mark.parametrize("node_id, obj", [("tree:21", "s2-B"), ("tree:22", "s2-B2")])
def test_a_bound_tab_is_the_tab_clicked(desktop, node_id, obj):
    _tabs(desktop)
    grant = _grant(TABS, "act", _act({"type": "click_tab", "target": node_id, "value": "B"}))
    desktop.dispatch(grant, "click_tab", {**_selector(TABS, node_id), "value": "B"})
    assert desktop.effects == [("do_action", obj)]


def test_a_zero_action_bound_tab_is_clicked_at_its_own_centre(desktop):
    _tabs(desktop, actions=())
    grant = _grant(TABS, "act", _act({"type": "click_tab", "target": "tree:21", "value": "B"}))
    desktop.dispatch(grant, "click_tab", {**_selector(TABS, "tree:21"), "value": "B"})
    assert desktop.effects == [("xdotool", "mousemove", "560", "70"), ("xdotool", "click", "1")]


@pytest.mark.parametrize("value", ["Bee", "A"], ids=["other-strip", "same-strip-sibling"])
@pytest.mark.parametrize("actions", [("click",), ()], ids=["doaction", "click-at"])
def test_a_bound_tab_is_never_exchanged_for_another_tab(desktop, value, actions):
    _tabs(desktop, actions=actions)
    grant = _grant(TABS, "act", _act({"type": "click_tab", "target": "tree:21", "value": value}))
    refused = _refuses_with_no_effect(desktop, grant, "click_tab", {**_selector(TABS, "tree:21"), "value": value})
    assert getattr(refused, "outcome", None) == "not_applied"


def test_a_same_named_replacement_tab_or_a_reordered_strip_refuses(desktop):
    grant = _grant(TABS, "act", _act({"type": "click_tab", "target": "tree:21", "value": "B"}))
    a = desktop.acc
    for strip2 in ([a("s2-A", "A", "page tab", x=500, y=60), a("s2-B-new", "B", "page tab", x=540, y=60)],
                   [a("s2-B", "B", "page tab", x=540, y=60), a("s2-A", "A", "page tab", x=500, y=60)]):
        _tabs(desktop, strip2=strip2)
        _refuses_with_no_effect(desktop, grant, "click_tab", {**_selector(TABS, "tree:21"), "value": "B"})


def test_a_direct_tab_value_matches_a_label_exactly_and_never_falls_to_an_index(desktop):
    _tabs(desktop)
    _refuses_with_no_effect(desktop, _grant(TABS, "act", _act({"type": "click_tab", "value": "Be"})),
                            "click_tab", {"value": "Be"})
    desktop.dispatch(_grant(TABS, "act", _act({"type": "click_tab", "value": "Bee"})), "click_tab", {"value": "Bee"})
    assert desktop.effects == [("do_action", "s1-Bee")]


# -- O1: combo options ------------------------------------------------------------

COMBOS = {"nodes": {"tree:31": _node("Font", [0, 0], 10, "combo box", "font", y=200)}}


def _combos(desktop: _Desktop, font_items: Sequence[str], selection: bool,
            item_actions: Sequence[str] = ("click",)) -> None:
    a = desktop.acc
    desktop.live([
        a("font", "Font", "combo box", x=10, y=200, selection=selection, actions=("press",),
          # Every option is its own object instance, even when labels repeat.
          kids=[a(f"font-{n}-{i}", n, "list item", x=10, y=230 + 20 * i, actions=item_actions)
                for i, n in enumerate(font_items)]),
        a("size", "Size", "combo box", x=300, y=200, selection=True, actions=("press",),
          kids=[a("size-Arial", "Arial", "list item", x=300, y=230, actions=item_actions)]),
        a("nav", "", "list", actions=(),
          kids=[a("nav-Arial", "Arial", "list item", x=900, y=10, actions=item_actions)]),
    ])


def test_a_bound_combo_selects_its_own_option(desktop):
    _combos(desktop, ("Times", "Arial"), selection=True)
    grant = _grant(COMBOS, "act", _act({"type": "select_combo", "target": "tree:31", "value": "Arial"}))
    desktop.dispatch(grant, "select_combo", {**_selector(COMBOS, "tree:31"), "value": "Arial"})
    # The index-addressed Selection write is withheld; the combo's
    # own option object is selected through its own action, and only it.
    assert [e for e in desktop.effects if e[0] != "xdotool"] == [("do_action", "font-Arial-1")]


BOUND_FONT = (_act({"type": "select_combo", "target": "tree:31", "value": "Arial"}),
              {**_selector(COMBOS, "tree:31"), "value": "Arial"})
DIRECT_FONT = (_act({"type": "select_combo", "name": "Font", "role": "combo box", "value": "Arial"}),
               {"name": "Font", "role": "combo box", "value": "Arial"})


@pytest.mark.parametrize("item_actions", [("click",), ()], ids=["doaction", "click-at"])
@pytest.mark.parametrize("request_, kwargs", [BOUND_FONT, DIRECT_FONT], ids=["bound", "direct"])
def test_an_option_outside_the_combo_is_never_selected(desktop, request_, kwargs, item_actions):
    """Another combo's 'Arial' (nearer than any nav entry) and a nav list's
    'Arial' exist; Font has none. Nothing outside Font is ever selected."""
    _combos(desktop, ("Times",), selection=False, item_actions=item_actions)
    with pytest.raises(InputError) as refused:
        desktop.dispatch(_grant(COMBOS, "act", request_), "select_combo", kwargs)
    # Font's own expansion click ran (options may appear only once it is open),
    # so the refusal is partial, never "not applied"; no foreign option was
    # touched. Every sink effect is asserted.
    assert refused.value.outcome == "unknown"
    assert desktop.effects == [("xdotool", "mousemove", "30", "210"), ("xdotool", "click", "1")]


@pytest.mark.parametrize("request_, kwargs", [BOUND_FONT, DIRECT_FONT], ids=["bound", "direct"])
@pytest.mark.parametrize("selection", [True, False], ids=["selection-tier", "popup-tier"])
def test_two_distinct_options_with_the_requested_label_refuse(desktop, request_, kwargs, selection):
    _combos(desktop, ("Arial", "Arial"), selection=selection)
    with pytest.raises(InputError) as refused:
        desktop.dispatch(_grant(COMBOS, "act", request_), "select_combo", kwargs)
    # Refused in preflight: nothing at all was dispatched.
    assert refused.value.outcome == "not_applied"
    assert desktop.effects == []


def test_a_direct_combo_selects_its_own_option_through_the_popup_tier(desktop):
    _combos(desktop, ("Times", "Arial"), selection=False)
    desktop.dispatch(_grant(COMBOS, "act", DIRECT_FONT[0]), "select_combo", DIRECT_FONT[1])
    assert ("do_action", "font-Arial-1") in desktop.effects
    assert not [e for e in desktop.effects if e[0] == "do_action" and e[1] != "font-Arial-1"]


# -- O1: menu paths ---------------------------------------------------------------

MENU = _act({"type": "invoke_menu_item", "path": ["Edit", "Open"]})


def test_each_menu_segment_is_looked_up_beneath_the_previous_one(desktop):
    a = desktop.acc
    desktop.live([a("bar", "", "menu bar", actions=(), kids=[
        a("file", "File", "menu", x=0, kids=[a("file-Open", "Open", "menu item", x=0, y=40)]),
        a("open-top", "Open", "menu item", x=200),
        a("edit", "Edit", "menu", x=60, kids=[a("edit-Open", "Open", "menu item", x=60, y=40)])])])
    desktop.dispatch(_grant({"nodes": {}}, "act", MENU), "invoke_menu_item", {"path": ["Edit", "Open"]})
    assert desktop.effects == [("do_action", "edit"), ("do_action", "edit-Open")]


def test_a_missing_submenu_item_is_never_found_under_another_menu(desktop):
    a = desktop.acc
    desktop.live([a("bar", "", "menu bar", actions=(), kids=[
        a("file", "File", "menu", x=0, kids=[a("file-Open", "Open", "menu item", x=0, y=40)]),
        a("edit", "Edit", "menu", x=60)])])
    with pytest.raises(InputError) as refused:
        desktop.dispatch(_grant({"nodes": {}}, "act", MENU), "invoke_menu_item", {"path": ["Edit", "Open"]})
    # Edit (the path's own first segment) was invoked: partial, not "not applied".
    assert refused.value.outcome == "unknown"
    assert desktop.effects == [("do_action", "edit")]


def test_an_ambiguous_first_menu_segment_invokes_nothing(desktop):
    a = desktop.acc
    desktop.live([a("bar", "", "menu bar", actions=(), kids=[
        a("file", "File", "menu", x=0, kids=[a("file-Edit", "Edit", "menu", x=0, y=40)]),
        a("edit", "Edit", "menu", x=60, kids=[a("edit-Open", "Open", "menu item", x=60, y=40)])])])
    refused = _refuses_with_no_effect(desktop, _grant({"nodes": {}}, "act", MENU), "invoke_menu_item",
                                      {"path": ["Edit", "Open"]})
    assert refused.outcome == "not_applied"


# -- O2: the object instance ------------------------------------------------------

SAVE = {"nodes": {"tree:5": _node("Save", [0, 0], 10, "button", "save-orig"),
                  "tree:6": _node("Save", [0, 1], 10, "button", None)}}
REF = _act({"type": "click", "target": "tree:5"})


def test_the_admitted_object_instance_executes(desktop):
    desktop.live([desktop.acc("save-orig", "Save", "push button", x=10)])
    desktop.dispatch(_grant(SAVE, "act", REF), "click", _selector(SAVE, "tree:5"))
    assert desktop.effects == [("do_action", "save-orig")]


@pytest.mark.parametrize("replacement", ["save-new", "save-recreated"])
def test_an_identical_replacement_at_the_same_slot_is_another_object(desktop, replacement):
    grant = _grant(SAVE, "act", REF)
    desktop.live([desktop.acc(replacement, "Save", "push button", x=10)])
    refused = _refuses_with_no_effect(desktop, grant, "click", _selector(SAVE, "tree:5"))
    assert "not the object instance admitted" in str(refused)


def test_a_binding_without_an_object_instance_is_unprovable(desktop):
    desktop.live([desktop.acc("x", "Save", "push button", x=10), desktop.acc("y", "Save", "push button", x=10)])
    grant = _grant(SAVE, "act", _act({"type": "click", "target": "tree:6"}))
    refused = _refuses_with_no_effect(desktop, grant, "click", _selector(SAVE, "tree:6"))
    assert refused.receipt["detail"] == "bound_node_unprovable"


def test_a_callers_object_address_is_never_authority(desktop):
    desktop.live([desktop.acc("save-new", "Save", "push button", x=10)])
    grant = _grant(SAVE, "act", _act({"type": "click", "target": "tree:5", "atspi_object": _addr("save-new")}))
    with pytest.raises((InputError, AuthorityRefusedError)):
        desktop.dispatch(grant, "click", {**_selector(SAVE, "tree:5"), "atspi_object": _addr("save-new")})
    assert desktop.effects == []


# -- O4: read provenance is bound to the instance read ----------------------------

FIELD = {"nodes": {"tree:50": _node("Field", [0, 0], 10, "edit", "field-orig")}}
TYPE = {"mode": "best_effort", "target": "tree:50", "text": " more"}


@pytest.fixture()
def rw(desktop, monkeypatch):
    def state(self, **sel):
        acc = self._find_single(**{k: v for k, v in sel.items() if k != "index"})
        return {"name": acc.name, "value": acc.text}

    def set_text(self, text="", **sel):
        acc = self._find_single(**{k: v for k, v in sel.items() if k in authority.ELEMENT_SELECTOR_FIELDS})
        with authority.effect(authority.ATSPI_TEXT, detail="set_text", material={"text": text}):
            desktop.effects.append(("set_text", acc.obj, text))
        return "atspi"
    monkeypatch.setattr(LinuxBackend, "get_control_state", state, raising=False)
    monkeypatch.setattr(LinuxBackend, "set_text", set_text)
    return desktop


def _field(desktop: _Desktop, obj: str, x: int, text: str) -> _Acc:
    return desktop.acc(obj, "Field", "text", x=x, actions=(), text=text)


def _read_then_append(desktop: _Desktop, read_live: List[_Acc], write_live: List[_Acc]) -> None:
    grant = _grant(FIELD, "type", TYPE)
    selector = _selector(FIELD, "tree:50")
    desktop.live(read_live)
    seen = desktop.dispatch(grant, "get_control_state", selector, read=True)["value"]["value"]
    desktop.live(write_live)
    desktop.dispatch(grant, "set_text", {**selector, "text": seen + " more"},
                     derived=[{"key": "text", "value": seen + " more", "basis": "append", "source": " more",
                               "before": seen}])


def test_a_read_of_the_admitted_object_seeds_its_append(rw):
    _read_then_append(rw, [_field(rw, "field-orig", 10, "abc")], [_field(rw, "field-orig", 10, "abc")])
    assert rw.effects == [("set_text", "field-orig", "abc more")]


@pytest.mark.parametrize("read_live, write_live", [
    pytest.param(lambda d: [_field(d, "field-twin", 300, "hello")],
                 lambda d: [_field(d, "field-orig", 10, "abc"), _field(d, "field-twin", 300, "hello")],
                 id="bound-absent-read-lands-on-twin"),
    pytest.param(lambda d: [_field(d, "field-repl", 10, "hello")], lambda d: [_field(d, "field-orig", 10, "abc")],
                 id="replacement-at-the-same-path"),
    pytest.param(lambda d: [_field(d, "field-twin", 300, "abc")],
                 lambda d: [_field(d, "field-orig", 10, "abc"), _field(d, "field-twin", 300, "abc")],
                 id="same-text-on-two-objects"),
])
def test_a_read_of_another_object_never_seeds_the_admitted_object(rw, read_live, write_live):
    with pytest.raises(AuthorityRefusedError) as refused:
        _read_then_append(rw, read_live(rw), write_live(rw))
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert rw.effects == []


# -- O1: a bound row selects that row object, never a same-slot replacement -------

ROWS = {"nodes": {"tree:61": _node("Report", [0, 0, 0], 10, "list item", "row-A", y=100)}}


class _Row(_Acc):
    parent: Any = None

    def get_parent(self) -> Any: return self.parent
    def get_index_in_parent(self) -> int:
        # A table's row object reports its slot; the replacement shares row-A's.
        return self.parent.kids.index(self) if self in getattr(self.parent, "kids", []) else 0


def _grid(desktop: _Desktop, table_row: str) -> Dict[str, Any]:
    """A grid whose only child is the bound row object ``row-A``; its Table
    interface reports ``table_row`` at row 0 (the row the select writes)."""
    selected: Dict[str, Any] = {}
    row_a = _Row(desktop.effects, "row-A", "Report", "list item", x=10, y=100)
    other = _Row(desktop.effects, "row-B", "Report", "list item", x=10, y=100)
    grid = _Row(desktop.effects, "grid", "", "table", kids=[row_a], actions=())
    row_a.parent = other.parent = grid
    table_rows = {"row-A": row_a, "row-B": other}

    def add_row_selection(i: int) -> bool:
        desktop.effects.append(("add_row_selection", table_rows[table_row].obj))
        selected[i] = True
        return True
    grid.get_table = lambda: SimpleNamespace(
        get_n_rows=lambda: 1, get_n_columns=lambda: 1, get_accessible_at=lambda r, c: table_rows[table_row],
        add_row_selection=add_row_selection, is_row_selected=lambda i: selected.get(i, False),
        get_n_selected_rows=lambda: len(selected), get_selected_rows=lambda: list(selected))
    desktop.live([grid])
    return selected


def test_a_bound_row_in_a_table_is_withheld_not_selected_by_index(desktop):
    """Even the bound row itself is never selected through
    ``add_row_selection(index)`` - no AT-SPI primitive binds that index to the
    bound object - so the route refuses before any effect."""
    _grid(desktop, "row-A")
    grant = _grant(ROWS, "act", _act({"type": "select_row", "target": "tree:61"}))
    refused = _refuses_with_no_effect(desktop, grant, "select_row", _selector(ROWS, "tree:61"))
    assert isinstance(refused, AuthorityRefusedError) and refused.code == authority.ROUTE_UNQUALIFIED


def test_a_same_slot_same_name_replacement_row_is_never_selected(desktop):
    _grid(desktop, "row-B")
    grant = _grant(ROWS, "act", _act({"type": "select_row", "target": "tree:61"}))
    refused = _refuses_with_no_effect(desktop, grant, "select_row", _selector(ROWS, "tree:61"))
    assert refused.outcome == "not_applied"
