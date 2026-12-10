"""An action on a grid's row reaches that row.

VulcansTrace Linux Edition publishes each finding as one ``table cell`` with
no action of its own, so the cell is not among a scene's click targets. A
query that names such a node is bound at admission from its semantic
projection alone, and that projection carried the node's AT-SPI position only
for ``click``, ``enter_text``, ``focus``, ``select_row`` and ``select_cell``:
a ``click_target`` or ``hover`` bound a node the worker cannot prove, and the
worker refused it before it ran. ``select_row`` and ``select_cell`` presented
``where={}`` when the action named none, a value no grant admits, and were
refused the same way.

Driven as ``tests/test_b4_repair6_continuity_canonical.py`` drives bound
execution: the public admission into the real worker ingress and the real
``LinuxBackend`` lookup, with only the AT-SPI tree and effect helpers faked.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Dict

import pytest

from src.platform import authority
from src.platform.contracts import AuthorityRefusedError
from src.scene import build_scene_targets
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.session_act import _bind_semantic_selector
from tests.test_b4_repair6_continuity_canonical import _Acc, _act, _box, _Issuer, _object
from tests.test_b4_repair6_continuity_canonical import desktop as desktop  # noqa: F401 - the fixture

ROW = "tree:potential-privilege-escalation"
ROW_NAME = "Potential privilege escalation indicator: 5 admin access attempts; PrivilegeEscalation; High"
QUERY = {"name": "Potential privilege escalation indicator", "role": "table cell"}

#: A finding's row as VulcansTrace's grid publishes it: a cell that holds the
#: whole line as its name and offers no action, at a known AT-SPI position.
SCENE = {"nodes": {ROW: {
    "name": ROW_NAME, "provider_name": ROW_NAME, "role": "table cell", "raw_role": "table cell",
    "sources": ["tree"], "actionable": False, "actions": [], "state": {},
    "bbox": _box(10), "screen_bbox": _box(10),
    "atspi_root_index": 0, "atspi_index_path": [0, 2], "atspi_object": _object("finding row"),
}}}

POINTER_ACTIONS = ("click", "click_target", "hover")


class _RowIssuer(_Issuer):
    def __init__(self) -> None:
        super().__init__()
        self.scene = copy.deepcopy(SCENE)


def _grant(action: Dict[str, Any]) -> authority.OperationGrant:
    operation = _RowIssuer()._admit_operation("act", _act(action))
    assert operation.decision.grant is not None, operation.decision.denial
    return operation.decision.grant


def _presented(action_type: str) -> Dict[str, Any]:
    """The selector the act path dispatches for ``action_type`` on the row."""
    resolved: Dict[str, Any] = {"type": action_type}
    _bind_semantic_selector(resolved, QUERY, SCENE["nodes"][ROW])
    return {k: v for k, v in resolved.items() if k in authority.ELEMENT_SELECTOR_FIELDS}


def _row() -> _Acc:
    return _Acc("finding row", ROW_NAME, "table cell", x=10)


def test_the_row_is_no_click_target():
    assert ROW not in build_scene_targets(copy.deepcopy(SCENE))


@pytest.mark.parametrize("action_type", POINTER_ACTIONS)
def test_every_pointer_action_binds_the_row_with_a_position_the_worker_can_prove(action_type):
    bound = _RowIssuer()._bind_references_for_admission("act", _act({"type": action_type, "query": QUERY}))
    node = authority.bound_node_identity(bound["action"])

    assert node is not None and node["provable"] is True
    assert (node["atspi_root_index"], node["atspi_index_path"]) == (0, [0, 2])


def test_a_click_target_on_the_row_clicks_that_row(desktop):
    desktop.live({2: _row()})
    grant = _grant({"type": "click_target", "query": QUERY})

    assert desktop.dispatch(grant, "click", _presented("click_target")) == [("do_action", "finding row")]


def test_a_hover_on_the_row_moves_the_pointer_to_that_row(desktop):
    desktop.live({2: _row()})
    grant = _grant({"type": "hover", "query": QUERY})
    box = _box(10)

    assert desktop.dispatch(grant, "hover", _presented("hover")) == [
        ("xdotool", "mousemove", str(box["left"] + box["width"] // 2), str(box["top"] + box["height"] // 2)),
    ]


def test_a_row_that_moved_since_admission_is_still_refused(desktop):
    desktop.live({3: _row()})
    grant = _grant({"type": "click_target", "query": QUERY})

    with pytest.raises(Exception) as refused:
        desktop.dispatch(grant, "click", _presented("click_target"))
    assert "bound node continuity failed" in str(refused.value)
    assert desktop.effects == []


class _Rows:
    """Records what ``select_row``/``select_cell`` are called with."""

    def __init__(self) -> None:
        self.calls: list = []

    def select_row(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(("select_row", kwargs))
        return {"method": "atspi_selection", "selected": True, "row_index": 0, "row_text": ROW_NAME}

    def select_cell(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(("select_cell", kwargs))
        return {"method": "atspi_selection", "selected": True, "row_index": 0, "column_index": 0}


@pytest.mark.parametrize("action_type, extra", [("select_row", {}), ("select_cell", {"column": "Finding"})])
def test_a_row_selection_presents_no_where_the_action_did_not_name(tmp_path: Path, action_type, extra):
    executor = Executor({"actions": []}, TraceLogger(output=str(tmp_path / "trace.jsonl")))
    rows = _Rows()
    executor._backend = rows
    action = {"type": action_type, **_presented(action_type), **extra}

    getattr(executor, f"_act_{action_type}")(action, rows)

    (called, kwargs), = rows.calls
    assert called == action_type and kwargs.get("where") is None


def test_a_where_the_action_names_is_still_presented(tmp_path: Path):
    executor = Executor({"actions": []}, TraceLogger(output=str(tmp_path / "trace.jsonl")))
    rows = _Rows()
    executor._backend = rows

    executor._act_select_row({"type": "select_row", "name": "Findings", "role": "data grid",
                              "where": {"Severity": "High"}}, rows)

    assert rows.calls[0][1]["where"] == {"Severity": "High"}


def test_the_worker_selects_the_bound_row_when_no_where_is_presented_and_refuses_an_empty_one(
        desktop, monkeypatch: pytest.MonkeyPatch):
    desktop.live({2: _row()})
    backend = desktop.backend
    monkeypatch.setattr(backend, "select_row", lambda **sel: desktop.effects.append(
        ("select_row", backend._find_single(**{k: v for k, v in sel.items() if k not in (
            "where", "row_text", "row_index")}).label)) or {"selected": True})
    grant = _grant({"type": "select_row", "query": QUERY})

    with pytest.raises(AuthorityRefusedError) as refused:
        desktop.dispatch(grant, "select_row", {**_presented("select_row"), "where": {}, "row_text": ""})
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert desktop.effects == []

    assert desktop.dispatch(grant, "select_row", {**_presented("select_row"), "row_text": ""}) == [
        ("select_row", "finding row"),
    ]
