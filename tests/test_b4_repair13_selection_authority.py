"""Selection authority: what remains once index-addressed writes are withheld.

Every index-addressed AT-SPI selection write is withheld (no
primitive binds an index to the admitted object), so the dispatch
engine and its dispatch cases are gone; those regressions live in
``tests/test_b4_repair14_recipient_integrity.py``. What remains here is the
worker-owned selection-scope GUARD in ``authority.require_effect`` (retained
unwired: it only ever narrows an ``atspi.selection`` write) and the DoAction
fallback, plus the provider fakes and the published,
journalled one-operation harness that file reuses.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import request_scope
from src.runjournal import RunJournalWriter
from tests.test_b4_repair7_recipient_instance import _act, _Issuer, _node

#: The node each family's operation admits: the target object itself.
SCENES = {
    "table": {"nodes": {"tree:40": _node("row-1", [0, 0], 10, "table cell", "row-1", y=100)}},
    "selection": {"nodes": {"tree:40": _node("row-1", [0, 0], 10, "list item", "row-1", y=100)}},
}
SCENE = SCENES["table"]
BUS = ":1.42"
SELECTION_WRITES = ("add_row_selection", "remove_row_selection", "select_child", "deselect_child")


# -- the fake providers ---------------------------------------------------------------


class _Obj:
    """One accessible: a D-Bus object (``app.bus_name`` + ``path``)."""

    def __init__(self, path: Optional[str], name: str = "", role: str = "table cell",
                 parent: Any = None, index: int = 0) -> None:
        if path is not None:
            self.app, self.path = SimpleNamespace(bus_name=BUS), path
        self._name, self._role, self._parent, self._index = name, role, parent, index

    def get_name(self) -> str:
        return self._name

    def get_role_name(self) -> str:
        return self._role

    def get_parent(self) -> Any:
        return self._parent

    def get_index_in_parent(self) -> int:
        return self._index

    def get_child_count(self) -> int:
        return 0

    def get_state_set(self) -> Any:
        return None


class _Provider:
    """The provider state and the knobs one case turns.

    ``deselect``/``select``: ``applied`` | ``declined`` | ``lost`` (the write
    lands and its reply is lost). ``deselect`` may be a list, one mode per
    deselection in order. ``readback``: ``ok`` | ``raises`` | ``extra`` (an
    object outside the snapshot turns up selected after the target write).
    """

    def __init__(self, *, rows: int = 3, selected=(0, 2), deselect: Any = "applied",
                 select: str = "applied", readback: str = "ok", container_identity: bool = True,
                 member_identity: bool = True) -> None:
        self.rows, self.selected = rows, list(selected)
        self.deselect_modes = list(deselect) if isinstance(deselect, (list, tuple)) else None
        self.deselect_mode, self.select_mode, self.readback = deselect, select, readback
        self.container_identity, self.member_identity = container_identity, member_identity
        self.log: List[tuple] = []
        self.reads: List[tuple] = []
        #: index -> object currently at that index (a recycle swaps one)
        self.objects: Dict[int, _Obj] = {}
        self.readback_armed = False

    def obj(self, index: int) -> _Obj:
        return self.objects[index]

    def _next_deselect_mode(self) -> str:
        if self.deselect_modes is not None:
            return self.deselect_modes.pop(0)
        return self.deselect_mode

    def do_deselect(self, verb: str, index: int) -> Any:
        self.log.append((verb, index))
        mode = self._next_deselect_mode()
        if mode == "declined":
            return False
        if index in self.selected:
            self.selected.remove(index)
        if mode == "lost":
            raise RuntimeError("GLib.Error: Timeout was reached (deselect reply lost)")
        return True

    def do_select(self, verb: str, index: int) -> Any:
        self.log.append((verb, index))
        if self.select_mode == "declined":
            return False
        if index not in self.selected:
            self.selected.append(index)
        if self.readback == "extra":
            self.selected.append(self.rows)  # an object nobody snapshotted
        self.readback_armed = True
        if self.select_mode == "lost":
            raise RuntimeError("GLib.Error: Timeout was reached (select reply lost)")
        return True

    def check_readback(self) -> None:
        if self.readback_armed and self.readback == "raises":
            raise RuntimeError("GLib.Error: readback lost")


class _Table(_Obj):
    """Table-interface container (GTK3 tree view shape)."""

    def __init__(self, provider: _Provider) -> None:
        super().__init__("/table" if provider.container_identity else None, name="Files", role="table")
        self.p = provider
        for r in range(provider.rows + 1):
            cell = _Obj(f"/table/row{r}" if provider.member_identity or r == 1 else None,
                        name=f"row-{r}", parent=self)
            cell._row_index = r
            provider.objects[r] = cell

    def get_table_iface(self) -> Any:
        return self

    def get_accessible_at(self, row: int, col: int) -> Any:
        self.p.reads.append(("get_accessible_at", row))
        return self.p.objects.get(row)

    def get_selected_rows(self) -> List[int]:
        self.p.check_readback()
        return sorted(self.p.selected)

    def is_row_selected(self, row: int) -> bool:
        self.p.reads.append(("is_row_selected", row))
        self.p.check_readback()
        return row in self.p.selected

    def add_row_selection(self, row: int) -> Any:
        return self.p.do_select("add_row_selection", row)

    def remove_row_selection(self, row: int) -> Any:
        return self.p.do_deselect("remove_row_selection", row)


class _Selection:
    def __init__(self, provider: _Provider) -> None:
        self.p = provider

    def select_child(self, index: int) -> Any:
        return self.p.do_select("select_child", index)

    def deselect_child(self, index: int) -> Any:
        return self.p.do_deselect("deselect_child", index)

    def is_child_selected(self, index: int) -> bool:
        self.p.check_readback()
        return index in self.p.selected

    def get_n_selected_children(self) -> int:
        self.p.check_readback()
        return len(self.p.selected)

    def get_selected_child(self, position: int) -> Any:
        return self.p.objects[self.p.selected[position]]


class _List(_Obj):
    """Selection-interface container (GTK4 list/column view shape)."""

    def __init__(self, provider: _Provider) -> None:
        super().__init__("/list" if provider.container_identity else None, name="Files", role="list")
        self.p = provider
        self.selection = _Selection(provider)
        for i in range(provider.rows + 1):
            provider.objects[i] = _Obj(f"/list/item{i}" if provider.member_identity or i == 1 else None,
                                       name=f"row-{i}", role="list item", parent=self, index=i)

    def get_selection_iface(self) -> Any:
        return self.selection

    def get_child_at_index(self, index: int) -> Any:
        self.p.reads.append(("get_child_at_index", index))
        return self.p.objects.get(index)


FAMILIES = ("table", "selection")


def _desk(family: str, **knobs: Any):
    provider = _Provider(**knobs)
    container = _Table(provider) if family == "table" else _List(provider)
    return provider, container, provider.obj(1)


# -- one operation, published and journalled as the session does -----------------------


def _journal_rows(path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _run(family: str, tmp_path, monkeypatch, *, after=None, **knobs: Any) -> Dict[str, Any]:
    """Select row 1 exclusively through ``_native_select`` under a real issuer
    operation, then publish and journal it. ``after(provider, container)`` runs
    inside the same operation once the helper returned or raised."""
    provider, container, target = _desk(family, **knobs)
    monkeypatch.setattr(_helpers, "_row_index_of_cell", lambda acc: getattr(acc, "_row_index", None))
    op = _Issuer(SCENES[family])._admit_operation("act", _act({"type": "click", "target": "tree:40"}))
    assert op.decision.grant is not None, op.decision.denial
    error: Optional[BaseException] = None
    later: Any = None
    with request_scope():
        with authority.executing(op.context):
            try:
                _helpers._native_select(target)
            except Exception as exc:  # noqa: BLE001 - the case decides
                error = exc
            restriction = op.context.execution.restriction
            if after is not None:
                later = after(provider, container)
        worker = "applied" if error is None else getattr(error, "outcome", "unknown")
        response = op.attach({"status": "ok" if error is None else "error", "outcome": worker})
        path = tmp_path / f"journal-{family}.jsonl"
        journal = RunJournalWriter(path, provenance={})
        if error is not None:
            carried = InputError(str(error), outcome=worker)
            carried.authorization = response["authorization"]
            journal.record_error("e", "act", str(error), revision_before=0, revision_after=0, elapsed=0.0,
                                 exception=carried, request={})
        journal.record_response("r", "act", response, revision_before=0, revision_after=0, elapsed=0.0)
        journal.finish()
    receipt = response["authorization"]
    journalled = [row for row in _journal_rows(path) if "outcome_certainty" in row]
    return {"error": error, "provider": provider, "restriction": restriction, "later": later,
            "receipt": receipt, "rows": receipt["effects"], "public": response["outcome"],
            "journal": journalled, "scopes": getattr(op.context.execution, "selection_scopes", None)}


# -- the guard: the scope is the only deselect authority -----------------------------------


def _scoped(members=("A", "B")):
    return authority.open_selection_scope(container=f"{BUS}|/c", target=f"{BUS}|/t",
                                          members=[f"{BUS}|/{m}" for m in members], basis="test")


def _deselect(scope: Any, obj: str):
    return authority.require_effect(authority.ATSPI_SELECTION, detail="deselect",
                                    selection={"scope": scope, "write": "deselect", "object": f"{BUS}|/{obj}"})


def _in_operation(family: str = "table"):
    return authority.executing(
        _Issuer(SCENES[family])._admit_operation("act", _act({"type": "click", "target": "tree:40"})).context)


def test_an_object_outside_the_snapshot_is_refused_at_the_guard():
    with _in_operation() as ctx:
        scope = _scoped()
        with pytest.raises(AuthorityRefusedError) as refused:
            _deselect(scope, "X")
        assert refused.value.code == authority.AUTHORITY_TARGET_MISMATCH
        assert "was not selected in the bound container" in str(refused.value)
        assert ctx.execution.effects == []


@pytest.mark.parametrize("case", ["target", "twice", "after_select", "unknown_scope", "unbound"])
def test_the_guard_refuses_every_other_deselect(case):
    with _in_operation() as ctx:
        scope = _scoped(("A", "t"))
        if case == "target":
            obj = "t"
        elif case == "twice":
            _deselect(scope, "A").applied()
            obj = "A"
        elif case == "after_select":
            authority.require_effect(authority.ATSPI_SELECTION, detail="select",
                                     selection={"scope": scope, "write": "select", "object": f"{BUS}|/t"}).applied()
            obj = "A"
        elif case == "unknown_scope":
            scope, obj = "selection-scope-99", "A"
        else:
            scope = authority.open_selection_scope(container=None, target=f"{BUS}|/t",
                                                   members=[f"{BUS}|/A"], basis="test")
            obj = "A"
        before = len(ctx.execution.effects)
        with pytest.raises(AuthorityRefusedError):
            _deselect(scope, obj)
        assert len(ctx.execution.effects) == before


def test_the_snapshot_is_not_re_taken_after_a_write_applied():
    with _in_operation():
        scope = _scoped()
        _deselect(scope, "A").applied()
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.open_selection_scope(container=f"{BUS}|/c", target=f"{BUS}|/t",
                                           members=[f"{BUS}|/X"], basis="test")
        assert refused.value.code == authority.AUTHORITY_SEQUENCE_VIOLATION


def test_a_scope_needs_a_grant():
    with pytest.raises(AuthorityRefusedError) as refused:
        _scoped()
    assert refused.value.code == authority.AUTHORITY_MISSING


def test_selection_scope_applies_to_selection_writes_only():
    with _in_operation():
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.require_effect(authority.ATSPI_ACTION, detail="x",
                                     selection={"scope": _scoped(), "write": "deselect", "object": f"{BUS}|/A"})
        assert refused.value.code == authority.AUTHORITY_MALFORMED


# -- the related routes stay as they were ----------------------------------------------------


def test_the_action_fallback_route_is_unchanged_and_carries_no_selection_authority(monkeypatch):
    """A cell with neither Table nor Selection falls back to its advertised
    action, before any snapshot or scope: one DoAction, no selection write."""
    performed: List[int] = []
    cell = _Obj("/lonely", name="row-1", role="table cell", parent=_Obj("/panel", role="panel"))
    cell.get_action_iface = lambda: None
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._find_single = lambda **kw: cell
    monkeypatch.setattr(_helpers, "_row_index_of_cell", lambda acc: None)
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
    monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc: 0)
    monkeypatch.setattr(_helpers, "_action_names", lambda acc: ["activate"])
    cell.do_action = lambda i: performed.append(i) or True
    op = _Issuer(SCENE)._admit_operation("act", _act({"type": "click", "target": "tree:40"}))
    with authority.executing(op.context):
        assert backend.click(name="row-1", role="table cell") == "atspi_action"
    assert performed == [0]
    assert [e.kind for e in op.context.execution.effects] == ["atspi.action"]
    assert getattr(op.context.execution, "selection_scopes", {}) == {}
