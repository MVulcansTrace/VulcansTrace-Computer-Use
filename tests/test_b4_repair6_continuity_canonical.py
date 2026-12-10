"""Exact-node continuity (N1) and canonical material (N2).

* N1 - a node a reference bound at admission executes on exactly that node or
  refuses; the backend's discovery cascade (bbox hit-test, global name/role
  search, index among twins) is never an execution fallback for it.
* N2 - authority comes from the operation's canonical top-level fields; a
  material key nested anywhere else (``verify``, ``meta``, a list...) is data.

Every test drives the PUBLIC admission (``SessionAuthorityMixin._admit_operation``)
into the real worker ingress (``a11y_worker._op_backend_call``) and the REAL
``LinuxBackend`` lookup, with only the AT-SPI tree and effect helpers faked.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.backends.roles import normalize_atspi_role
from src.platform import a11y_worker, authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.scene import build_scene_targets
from src.session_authority import SessionAuthorityMixin

RECIPIENT = {"pid": 777, "window_id": "4242"}


def _box(x: int) -> Dict[str, int]:
    return {"left": x, "top": 10, "width": 40, "height": 20}


BUS = ":1.42"


def _object(label: str) -> Dict[str, str]:
    """The D-Bus instance address of the live object labelled ``label``
    (one label = one object instance in these fixtures)."""
    return {"bus_name": BUS, "object_path": "/org/a11y/atspi/accessible/" + label.replace(" ", "_")}


class _Acc:
    def __init__(self, label: str, name: str, role: str = "push button", x: Optional[int] = None,
                 kids: Optional[List["_Acc"]] = None) -> None:
        self.label, self.name, self.role = label, name, role
        self.box = _box(x) if x is not None else None
        self.kids = kids or []
        self.app = SimpleNamespace(bus_name=BUS)
        self.path = _object(label)["object_path"]

    def get_name(self) -> str:
        return self.name

    def get_role_name(self) -> str:
        return self.role

    def get_child_at_index(self, index: int) -> Optional["_Acc"]:
        return self.kids[index] if 0 <= index < len(self.kids) else None


def _node(name: str, path: Optional[List[int]], x: int, role: str = "button",
          label: Optional[str] = None) -> Dict[str, Any]:
    node = {"name": name, "provider_name": name, "role": role, "sources": ["tree"], "actionable": True,
            "bbox": _box(x), "screen_bbox": _box(x), "atspi_root_index": 0, "atspi_index_path": path, "state": {}}
    if label is not None:
        node["atspi_object"] = _object(label)
    return node


SCENE = {"nodes": {"tree:5": _node("Save", [0, 2], 10, label="bound Save"),
                   "tree:7": _node("Save", [0, 9], 200, label="twin Save"),
                   "tree:9": _node("Delete all", [0, 4], 400, label="bound Delete all"),
                   "tree:13": _node("Nopath", None, 800)}}


class _Issuer(SessionAuthorityMixin):
    def __init__(self) -> None:
        self.scene, self._previous_targets = copy.deepcopy(SCENE), None
        self.backend = SimpleNamespace(_window_id=RECIPIENT["window_id"], _pid=RECIPIENT["pid"],
                                       _a11y_client=SimpleNamespace(
                                           worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, generation=1))


class _Desktop:
    """The live AT-SPI tree under one panel, plus every effect that reached it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.effects: List[Tuple[Any, ...]] = []
        backend = LinuxBackend()
        backend._atspi = True
        monkeypatch.setattr(backend, "_refuse_xdotool_for_native_wayland", lambda *a, **k: None)
        monkeypatch.setattr(backend, "_authoritative_screen_bounds", lambda acc: dict(acc.box) if acc.box else None)
        monkeypatch.setattr(_helpers, "_xdotool", lambda *a, **k: self.effects.append(("xdotool",) + a) or "")
        monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
        monkeypatch.setattr(_helpers, "_action_count", lambda acc: 1)
        monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc, *a, **k: 0)
        monkeypatch.setattr(_helpers, "_do_action", lambda acc, i: self.effects.append(("do_action", acc.label)) or True)
        monkeypatch.setattr("src.backends.linux.input.time.sleep", lambda s: None)
        monkeypatch.setattr(a11y_worker, "_BACKEND", backend)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: backend)
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
        self.backend = backend
        self.dispatches = 0

    def live(self, slots: Dict[int, _Acc]) -> None:
        size = max(slots) + 1 if slots else 1
        panel = _Acc("panel", "", "panel", kids=[slots.get(i, _Acc(f"filler{i}", f"filler{i}", "label"))
                                                 for i in range(size)])
        root = _Acc("root", "app", "application", kids=[panel])
        entries = [(child, normalize_atspi_role(child.role), child.name, "") for child in panel.kids]
        self.backend._get_roots = lambda: [root]
        self.backend._walk_tree_entries = lambda: list(entries)
        # The discovery hit-test answers with whatever live node sits at the box.
        self.backend._find_controls_at_bbox = lambda bbox, **kw: [
            a for a, _, name, _ in entries
            if a.box and bbox and a.box["left"] == bbox.get("left") and kw.get("name") in (None, name)]

    def dispatch(self, grant: authority.OperationGrant, method: str, kwargs: Dict[str, Any],
                 plan_index: Optional[int] = None) -> List[Tuple[Any, ...]]:
        self.dispatches += 1
        before = len(self.effects)
        params = {"method": method, **RECIPIENT, "args": [], "kwargs": copy.deepcopy(kwargs),
                  "operation_grant": grant.to_wire(), "dispatch_id": f"r6-{self.dispatches}"}
        if plan_index is not None:
            params["plan_index"] = plan_index
        a11y_worker._op_backend_call(params)
        return self.effects[before:]


@pytest.fixture()
def desktop(monkeypatch: pytest.MonkeyPatch) -> _Desktop:
    return _Desktop(monkeypatch)


def _grant(command: str, request: Dict[str, Any]) -> authority.OperationGrant:
    operation = _Issuer()._admit_operation(command, request)
    assert operation.decision.grant is not None, operation.decision.denial
    return operation.decision.grant


def _act(action: Dict[str, Any]) -> Dict[str, Any]:
    return {"mode": "best_effort", "action": action}


def _selector(node_id: str) -> Dict[str, Any]:
    selector = build_scene_targets(copy.deepcopy(SCENE))[node_id]["selector"]
    return {k: v for k, v in selector.items() if k in authority.ELEMENT_SELECTOR_FIELDS}


def _save() -> _Acc:
    return _Acc("bound Save", "Save", x=10)


def _twin() -> _Acc:
    return _Acc("twin Save", "Save", x=200)


def _delete() -> _Acc:
    return _Acc("bound Delete all", "Delete all", x=400)


TARGET = _act({"type": "click", "target": "tree:5"})
QUERY = _act({"type": "click", "query": {"name": "Delete all", "role": "button"}})
HANDLE = _act({"type": "click", "handle": {"query": {"name": "Delete all", "role": "button"}}})


# -- N1: exact-node continuity -------------------------------------------------

@pytest.mark.parametrize("request_, node_id, label", [
    (TARGET, "tree:5", "bound Save"), (QUERY, "tree:9", "bound Delete all"), (HANDLE, "tree:9", "bound Delete all"),
])
def test_an_unchanged_bound_node_executes_on_exactly_that_node(desktop, request_, node_id, label):
    desktop.live({2: _save(), 4: _delete(), 9: _twin()})
    assert desktop.dispatch(_grant("act", request_), "click", _selector(node_id)) == [("do_action", label)]


@pytest.mark.parametrize("live", [
    pytest.param({4: _delete(), 9: _twin()}, id="removed-twin-elsewhere"),
    pytest.param({2: _Acc("Open", "Open", x=10), 9: _twin()}, id="same-name-twin-path-now-other-name"),
    pytest.param({2: _Acc("Cancel", "Cancel", x=10)}, id="same-role-other-name-at-path"),
    pytest.param({2: _Acc("new Save", "Save", x=300)}, id="path-reused-by-another-save"),
    pytest.param({3: _Acc("other Save", "Save", x=10)}, id="old-bbox-reused"),
    pytest.param({3: _Acc("shifted Save", "Save", x=10), 5: _delete()}, id="tree-rebuilt-indices-shift"),
    pytest.param({2: _Acc("scrolled Save", "Save", x=500)}, id="scrolled-bounds-moved"),
])
def test_a_stale_bound_node_refuses_and_never_rediscovers_a_substitute(desktop, live):
    desktop.live(live)
    grant = _grant("act", TARGET)
    with pytest.raises(InputError) as refused:
        desktop.dispatch(grant, "click", _selector("tree:5"))
    assert refused.value.outcome == "not_applied"
    assert "bound node continuity failed" in str(refused.value)
    assert desktop.effects == []


@pytest.mark.parametrize("request_", [QUERY, HANDLE], ids=["query", "handle"])
def test_a_query_or_handle_bound_node_never_follows_another_query_match(desktop, request_):
    desktop.live({2: _save(), 4: _delete()})
    grant = _grant("act", request_)
    desktop.live({2: _save(), 6: _Acc("other Delete all", "Delete all", x=450)})
    with pytest.raises(InputError):
        desktop.dispatch(grant, "click", _selector("tree:9"))
    assert desktop.effects == []


def test_a_retry_of_a_stale_grant_refuses_again_and_proceeds_only_on_the_exact_node(desktop):
    desktop.live({2: _save(), 9: _twin()})
    grant = _grant("act", TARGET)
    desktop.live({2: _Acc("Open", "Open", x=10), 9: _twin()})
    for _ in range(2):
        with pytest.raises(InputError):
            desktop.dispatch(grant, "click", _selector("tree:5"))
    assert desktop.effects == []
    desktop.live({2: _save(), 9: _twin()})
    assert desktop.dispatch(grant, "click", _selector("tree:5")) == [("do_action", "bound Save")]


def test_a_later_perform_step_whose_bound_node_went_stale_refuses(desktop):
    plan = {"mode": "best_effort", "plan": {"steps": [{"action": {"type": "click", "target": "tree:9"}},
                                                      {"action": {"type": "click", "target": "tree:5"}}]}}
    desktop.live({2: _save(), 4: _delete(), 9: _twin()})
    grant = _grant("perform", plan)
    assert desktop.dispatch(grant, "click", _selector("tree:9"), plan_index=0) == [("do_action", "bound Delete all")]
    desktop.live({4: _delete(), 9: _twin()})
    with pytest.raises(InputError):
        desktop.dispatch(grant, "click", _selector("tree:5"), plan_index=1)
    assert desktop.effects == [("do_action", "bound Delete all")]


def test_a_binding_with_no_position_to_prove_refuses_at_ingress(desktop):
    desktop.live({2: _save()})
    with pytest.raises(AuthorityRefusedError) as refused:
        desktop.dispatch(_grant("act", _act({"type": "click", "target": "tree:13"})), "click", _selector("tree:13"))
    assert refused.value.receipt["detail"] == "bound_node_unprovable"
    assert desktop.effects == []


def test_a_direct_selector_is_not_a_bound_node_and_keeps_semantic_lookup(desktop):
    desktop.live({9: _twin()})
    grant = _grant("act", _act({"type": "click", "name": "Save", "role": "button"}))
    assert desktop.dispatch(grant, "click", {"name": "Save", "role": "button"}) == [("do_action", "twin Save")]


# -- N2: canonical material ----------------------------------------------------

SAVE = {"type": "click", "name": "Save", "role": "button"}
SAVE_KW = {"name": "Save", "role": "button"}
REGION = {"left": 890, "top": 690, "width": 20, "height": 20}


@pytest.mark.parametrize("smuggled, kwargs", [
    ({"verify": {"name": "Delete all"}}, {"name": "Delete all", "role": "button"}),
    ({"meta": {"coords": [900, 700]}}, {**SAVE_KW, "coords": [900, 700]}),
    ({"expect": {"coords": [900, 700]}}, {**SAVE_KW, "coords": [900, 700]}),
    ({"verify": {"role": "edit"}}, {"name": "Save", "role": "edit"}),
    ({"x": {"bbox": _box(400)}}, {**SAVE_KW, "bbox": _box(400)}),
    ({"x": [{"region": REGION}]}, {**SAVE_KW, "region": REGION}),
    ({"a": {"b": {"c": {"atspi_root_index": 0, "atspi_index_path": [0, 4]}}}},
     {**SAVE_KW, "atspi_root_index": 0, "atspi_index_path": [0, 4]}),
])
def test_nested_request_material_never_becomes_authority(desktop, smuggled, kwargs):
    desktop.live({2: _save(), 4: _delete()})
    with pytest.raises(AuthorityRefusedError):
        desktop.dispatch(_grant("act", _act({**SAVE, **smuggled})), "click", kwargs)
    assert desktop.effects == []


def test_nested_material_does_not_disturb_the_canonical_operation(desktop):
    desktop.live({2: _save(), 4: _delete()})
    grant = _grant("act", _act({**SAVE, "verify": {"name": "Delete all"}}))
    assert desktop.dispatch(grant, "click", SAVE_KW) == [("do_action", "bound Save")]


@pytest.mark.parametrize("command, request_, method, kwargs", [
    ("act", _act({"type": "enter_text", "name": "Field", "role": "edit", "text": "hi", "verify": {"text": "EVIL"}}),
     "set_text", {"name": "Field", "role": "edit", "text": "EVIL"}),
    ("act", _act({"type": "drag", "coords": [10, 10], "to": [50, 50], "meta": {"x1": 900, "y1": 900,
                                                                               "x2": 940, "y2": 940}}),
     "drag", {"x1": 900, "y1": 900, "x2": 940, "y2": 940}),
])
def test_nested_payload_and_corners_never_become_authority(desktop, command, request_, method, kwargs):
    desktop.live({2: _save()})
    with pytest.raises(AuthorityRefusedError):
        desktop.dispatch(_grant(command, request_), method, kwargs)
    assert desktop.effects == []


def test_a_canonical_top_level_value_is_still_material():
    material = authority.effect_relevant_arguments("act", {"action": {**SAVE, "coords": [1, 2],
                                                                      "verify": {"coords": [9, 9]}}})
    assert authority.admitted_values(material, "coords") == [authority.canonical_material("coords", [1, 2])]
    assert authority.admitted_values(material, "name") == ["Save"]
