"""Index-addressed selection is withheld.

AT-SPI selection mutators address their recipient only by a container index
(``Table.add_row_selection``/``remove_row_selection``,
``Selection.select_child``/``deselect_child``); nothing binds the index to
the object the operation admitted, so proving A at index ``i`` and calling
``mutate(i)`` cannot be made atomic. Every such write is therefore refused
``route_unqualified`` BEFORE any provider read, target or deselection
alike. These cases are counterexamples that used to dispatch (and, for
B1-B3, published ``applied``), driven through the real issuer
admission, sinks, receipt and journal; only the providers are fakes.
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.platform import a11y_worker, authority
from src.platform.contracts import ActionRefusedError, AuthorityRefusedError, InputError
from src.platform.dispatch_scope import request_scope
from tests import test_b4_repair13_selection_authority as r13
from tests.test_b4_repair7_recipient_instance import _act, _Issuer, _node

FAMILIES = r13.FAMILIES
WRITES = r13.SELECTION_WRITES
#: Every provider method a withheld route must never reach, read or write.
PROVIDER_CALLS = WRITES + ("get_accessible_at", "is_row_selected", "get_child_at_index",
                           "get_selected_rows", "get_n_selected_children", "get_selected_child",
                           "is_child_selected")


class _Spy:
    """Record every provider call on a fake container (reads included)."""

    def __init__(self, provider: r13._Provider, container: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: List[str] = []
        targets = [container] + ([container.selection] if hasattr(container, "selection") else [])
        for obj in targets:
            for name in PROVIDER_CALLS:
                real = getattr(obj, name, None)
                if callable(real):
                    monkeypatch.setattr(obj, name, self._wrap(name, real))

    def _wrap(self, name: str, real: Any) -> Any:
        def call(*args: Any) -> Any:
            self.calls.append(name)
            return real(*args)
        return call


def _refused_clean(row: Dict[str, Any]) -> None:
    """A withheld route: typed route_unqualified, nothing written, nothing
    recorded, nothing latched, and every published view says so."""
    # Behaviour first (what reached the provider and what was published),
    # then the refusal's shape.
    assert [w for w in row["provider"].log if w[0] in WRITES] == []
    assert row["rows"] == []
    assert row["public"] == "not_applied"
    assert row["receipt"]["retry_safe"] is True
    assert row["restriction"] is None
    assert row["journal"] and {j["outcome_certainty"] for j in row["journal"]} == {"not_applied"}
    assert not row["scopes"]
    error = row["error"]
    assert isinstance(error, AuthorityRefusedError)
    assert error.code == authority.ROUTE_UNQUALIFIED
    assert error.outcome == "not_applied"
    assert error.receipt["reason"] == "index_addressed_recipient_unbound"


def _run(family: str, tmp_path: Any, monkeypatch: pytest.MonkeyPatch, hook: Any = None,
         **knobs: Any) -> Dict[str, Any]:
    """r13._run with a pre-operation hook and a provider-call spy."""
    spy: Dict[str, _Spy] = {}
    original = r13._desk

    def desk(fam: str, **kw: Any):
        provider, container, target = original(fam, **kw)
        if hook is not None:
            hook(provider, container, monkeypatch)
        spy["spy"] = _Spy(provider, container, monkeypatch)
        return provider, container, target

    monkeypatch.setattr(r13, "_desk", desk)
    row = r13._run(family, tmp_path, monkeypatch, after=lambda p, c: _later(), **knobs)
    row["calls"] = spy["spy"].calls
    return row


def _later() -> str:
    """Would a later selection write be admitted? A dry check: records nothing."""
    try:
        authority.check_effect(authority.ATSPI_SELECTION, detail="a later selection write")
    except (AuthorityRefusedError, InputError) as exc:
        return f"refused: {exc}"
    return "admitted"


# -- identity proof then index remap ------------------------------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_b1_an_index_remapped_to_a_lookalike_is_never_mutated(family, tmp_path, monkeypatch):
    """Earlier, deselect(0) landed on lookalike B while the ledger
    named A, and the operation published applied. No write is dispatched
    now, and the refusal reads nothing (there is no reproof to race)."""
    def hook(provider: r13._Provider, container: Any, mp: pytest.MonkeyPatch) -> None:
        b = r13._Obj(f"/{family}/B", name="row-0", role=provider.obj(0)._role, parent=container)
        real = provider.do_deselect

        def remap(verb: str, index: int) -> Any:
            provider.objects[0] = b
            return real(verb, index)
        mp.setattr(provider, "do_deselect", remap)

    row = _run(family, tmp_path, monkeypatch, hook)
    _refused_clean(row)
    assert row["calls"] == []
    assert sorted(row["provider"].selected) == [0, 2]  # the prior selection is untouched


# -- admitted table target replaced before scope creation ---------------------------------


def test_b2_a_replaced_table_target_is_never_selected(tmp_path, monkeypatch):
    def hook(provider: r13._Provider, container: Any, mp: pytest.MonkeyPatch) -> None:
        b = r13._Obj("/table/B", name="row-1", parent=container)
        b._row_index = 1
        provider.objects[1] = b  # (1, 0) is now B; the operation holds A

    row = _run("table", tmp_path, monkeypatch, hook, selected=())
    _refused_clean(row)
    assert row["calls"] == [] and row["provider"].selected == []


# -- contrary final membership can never follow a success ---------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_b3_no_selection_write_precedes_final_verification(family, tmp_path, monkeypatch):
    """Earlier this discarded a final ``selected=false`` and published
    applied. With no write there is no postcondition to contradict: the
    public result is not_applied and requested completion is not claimed."""
    row = _run(family, tmp_path, monkeypatch, selected=())
    _refused_clean(row)
    assert row["receipt"].get("requested_mutation_applied") in (None, False)


# -- outer select_row verification after a helper write -----------------------------------


def _table_backend(monkeypatch: pytest.MonkeyPatch, selected=()):
    provider, grid, _ = r13._desk("table", selected=selected)
    spy = _Spy(provider, grid, monkeypatch)
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **sel: grid)
    texts = iter(["row-1", "row-1 (changed)"] * 4)
    monkeypatch.setattr(backend, "_find_row", lambda g, **kw: (1, provider.obj(1), next(texts)))
    monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
    acted: List[Any] = []
    monkeypatch.setattr(backend, "_invoke_accessible_action", lambda *a, **k: acted.append(a) or "atspi_action")
    return provider, grid, backend, spy, acted


def _select_row_operation():
    scene = {"nodes": {"tree:40": _node("Files", [0, 0], 10, "table", "table-1", y=100)}}
    op = _Issuer(scene)._admit_operation("act", _act({"type": "select_row", "target": "tree:40", "row_index": 1}))
    assert op.decision.grant is not None, op.decision.denial
    return op


def test_b4_select_row_on_a_table_never_writes_so_no_verification_can_escape(monkeypatch):
    """Earlier the helper wrote, the outer ``_find_row`` saw other
    text and raised unknown with NO restriction, and a later selection write
    was admitted. Now the table route refuses before any write or read, the
    object-addressed action is not tried in its place, and a second attempt
    refuses identically (nothing was latched because nothing was mutated)."""
    provider, _grid, backend, spy, acted = _table_backend(monkeypatch)
    op = _select_row_operation()
    with request_scope(), authority.executing(op.context):
        for _ in range(2):
            with pytest.raises(AuthorityRefusedError) as refused:
                backend.select_row(name="Files", role="table", row_index=1)
            assert refused.value.code == authority.ROUTE_UNQUALIFIED
        assert op.context.execution.effects == []
        assert op.context.execution.restriction is None
        assert _later() == "admitted"
    assert provider.log == [] and spy.calls == [] and acted == []


def test_select_row_in_a_selection_container_refuses_without_falling_through(monkeypatch):
    provider, lst, _ = r13._desk("selection")
    spy = _Spy(provider, lst, monkeypatch)
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **sel: lst)
    monkeypatch.setattr(backend, "_find_row", lambda g, **kw: (1, provider.obj(1), "row-1"))
    monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
    acted: List[Any] = []
    monkeypatch.setattr(backend, "_invoke_accessible_action", lambda *a, **k: acted.append(a) or "atspi_action")
    op = _select_row_operation()
    with request_scope(), authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            backend.select_row(name="Files", role="table", row_index=1)
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert refused.value.receipt["detail"] == "Selection.select_child"
    assert provider.log == [] and spy.calls == [] and acted == []
    assert op.context.execution.effects == []


# -- I6: duplicate / ambiguous snapshots ------------------------------------------------------


@pytest.mark.parametrize("family, selected", [
    ("table", (0, 2, 0)),       # duplicate non-target position (frozen: dispatched 3 writes)
    ("table", (0, 1, 1)),       # target position twice (frozen: dispatched 2 writes)
    ("selection", (0, 1, 1)),   # target position twice (frozen: dispatched 2 writes)
    ("selection", (0, 2, 0)),   # duplicate non-target position
])
def test_i6_duplicate_positions_never_reach_a_write(family, selected, tmp_path, monkeypatch):
    row = _run(family, tmp_path, monkeypatch, selected=selected)
    _refused_clean(row)
    assert row["calls"] == []


# -- positive and precedence controls ---------------------------------------------------------


@pytest.mark.parametrize("family", FAMILIES)
def test_a_stable_single_target_is_withheld_too(family, tmp_path, monkeypatch):
    """The availability cost, stated as behaviour: even the stable case with
    nothing else selected is refused, because the target write is
    index-addressed like every deselection."""
    row = _run(family, tmp_path, monkeypatch, selected=())
    _refused_clean(row)
    assert row["later"] == "admitted"  # a clean refusal manufactures no uncertainty


def test_without_a_grant_the_refusal_is_authority_missing_and_reads_nothing(monkeypatch):
    provider, table, target = r13._desk("table")
    spy = _Spy(provider, table, monkeypatch)
    monkeypatch.setattr(_helpers, "_row_index_of_cell", lambda acc: getattr(acc, "_row_index", None))
    with pytest.raises(AuthorityRefusedError) as refused:
        _helpers._native_select(target)
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert spy.calls == [] and provider.log == []


def test_a_restricted_operation_refuses_by_its_restriction_first(monkeypatch):
    provider, table, target = r13._desk("table")
    monkeypatch.setattr(_helpers, "_row_index_of_cell", lambda acc: getattr(acc, "_row_index", None))
    with r13._in_operation("table") as ctx:
        authority.restrict_execution("test: an earlier write is unresolved")
        with pytest.raises(InputError) as refused:
            _helpers._native_select(target)
        assert not isinstance(refused.value, AuthorityRefusedError)
        assert "unresolved" in str(refused.value)
        assert ctx.execution.effects == []
    assert provider.log == []


def test_a_disabled_item_is_refused_as_before():
    provider, _lst, target = r13._desk("selection")
    target.get_state_set = lambda: type("S", (), {"contains": lambda self, s: False})()
    with r13._in_operation("selection"):
        with pytest.raises(ActionRefusedError):
            _helpers._native_select(target)
    assert provider.log == []


def test_an_item_with_no_selection_container_keeps_its_object_addressed_action(monkeypatch):
    """The remaining route: DoAction on the admitted object itself (an object
    path, not an index), separately accounted, with no selection authority."""
    performed: List[int] = []
    cell = r13._Obj("/lonely", name="row-1", role="table cell", parent=r13._Obj("/panel", role="panel"))
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._find_single = lambda **kw: cell
    monkeypatch.setattr(_helpers, "_row_index_of_cell", lambda acc: None)
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
    monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc: 0)
    monkeypatch.setattr(_helpers, "_action_names", lambda acc: ["activate"])
    cell.do_action = lambda i: performed.append(i) or True
    op = _Issuer(r13.SCENE)._admit_operation("act", _act({"type": "click", "target": "tree:40"}))
    with authority.executing(op.context):
        assert backend.click(name="row-1", role="table cell") == "atspi_action"
    assert performed == [0]
    assert [(e.kind, e.outcome) for e in op.context.execution.effects] == [("atspi.action", "applied")]
    assert not getattr(op.context.execution, "selection_scopes", {})


# -- the real LinuxBackend entry points on the GTK-shaped fixture ---------------------------


def test_click_on_a_gtk_table_cell_refuses_and_never_activates(monkeypatch):
    from tests.test_linux import GtkMockFilesTable, _mock_row_index_of_cell

    table = GtkMockFilesTable()
    table.selected_rows.add(0)
    writes: List[tuple] = []
    monkeypatch.setattr(table, "add_row_selection", lambda r: writes.append(("add", r)) or True)
    monkeypatch.setattr(table, "remove_row_selection", lambda r: writes.append(("remove", r)) or True)
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **kw: table.renderer_filename)
    monkeypatch.setattr(_helpers, "_row_index_of_cell", _mock_row_index_of_cell)
    op = _Issuer(r13.SCENE)._admit_operation("act", _act({"type": "click", "target": "tree:40"}))
    with authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            backend.click(name="row-1", role="table cell")
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert writes == [] and table.selected_rows == {0}
    assert table.cell_1_0.performed == []  # never activated in the refusal's place
    assert op.context.execution.effects == []


def test_the_refusal_crosses_the_worker_typed_and_unreplayed(monkeypatch):
    """Worker boundary: the refusal ships as an authority refusal (code,
    route, receipt), so the parent reports the same terminal not_applied
    denial and never replays it as a flake."""
    provider, grid, _unused, spy, _acted = _table_backend(monkeypatch)
    backend = LinuxBackend()
    backend._atspi = True
    monkeypatch.setattr(backend, "_find_single", lambda **sel: grid)
    monkeypatch.setattr(backend, "_find_row", lambda g, **kw: (1, provider.obj(1), "row-1"))
    monkeypatch.setattr(a11y_worker, "_BACKEND", backend)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: backend)
    monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
    from tests.test_b4_repair7_recipient_instance import RECIPIENT, _selector
    grant = _select_row_operation().decision.grant
    scene = {"nodes": {"tree:40": _node("Files", [0, 0], 10, "table", "table-1", y=100)}}
    params = {"method": "select_row", **RECIPIENT, "args": [],
              "kwargs": {**_selector(scene, "tree:40"), "row_index": 1},
              "operation_grant": grant.to_wire(), "dispatch_id": "r14-1"}
    with pytest.raises(AuthorityRefusedError) as refused:
        a11y_worker._op_backend_call(params)
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert provider.log == [] and spy.calls == []


# -- select_combo: the Selection tier is withheld too -------------------------------------


def _combo(option_role: str):
    from types import SimpleNamespace
    calls: List[tuple] = []
    combo = r13._Obj("/combo", name="Size", role="combo box")
    options = [r13._Obj(f"/combo/{i}", name=n, role=option_role, parent=combo, index=i)
               for i, n in enumerate(["Small", "Large"])]
    combo.get_child_count = lambda: len(options)
    combo.get_child_at_index = lambda i: options[i]
    combo.get_selection = lambda: SimpleNamespace(
        select_child=lambda i: calls.append(("select_child", i)) or True,
        deselect_child=lambda i: calls.append(("deselect_child", i)) or True,
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._find_single = lambda **kw: combo
    backend._scoped_discovery = lambda acc, role: ([o for o in options if o.get_role_name() == role], [])
    backend._authoritative_screen_bounds = lambda acc: {"left": 0, "top": 0, "width": 10, "height": 10}
    backend.click_at = lambda x, y: calls.append(("click_at", x, y))
    backend._invoke_accessible_action = lambda item, **kw: calls.append(("do_action", item.path)) or "atspi_action:click"
    scene = {"nodes": {"tree:40": _node("Size", [0, 0], 10, "combo box", "combo-1", y=100)}}
    op = _Issuer(scene)._admit_operation("act", _act({"type": "select_combo", "target": "tree:40", "value": "Large"}))
    assert op.decision.grant is not None, op.decision.denial
    return backend, op, calls


def test_a_combo_option_reachable_only_by_selection_index_is_refused_before_any_input():
    """The option exists only as a Selection child (a menu item the popup tier
    cannot address in the combo's own subtree): refused route_unqualified with
    no select_child, no expansion click, no effect row and no restriction."""
    backend, op, calls = _combo("menu item")
    with authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            backend.select_combo(value="Large", name="Size")
        assert op.context.execution.effects == []
        assert op.context.execution.restriction is None
        assert _later() == "admitted"
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert refused.value.outcome == "not_applied"
    assert refused.value.receipt == {"effect": authority.ATSPI_SELECTION, "detail": "Selection.select_child",
                                     "reason": "index_addressed_recipient_unbound"}
    assert calls == []


def test_a_combo_option_in_its_own_subtree_is_selected_by_its_object_action_not_the_index():
    backend, op, calls = _combo("list item")
    with authority.executing(op.context):
        assert backend.select_combo(value="Large", name="Size") == "atspi_action:click"
    assert ("select_child", 1) not in calls and not any(c[0] == "deselect_child" for c in calls)
    assert calls[-1] == ("do_action", "/combo/1")


def test_an_inexact_combo_value_still_refuses_from_the_selection_read():
    backend, op, calls = _combo("menu item")
    with authority.executing(op.context):
        with pytest.raises(InputError) as refused:
            backend.select_combo(value="Larg", name="Size")
    assert not isinstance(refused.value, AuthorityRefusedError)
    assert refused.value.outcome == "not_applied" and calls == []
