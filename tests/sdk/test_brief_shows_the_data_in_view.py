"""A navigation brief names the grids a window holds.

``brief {navigation}`` lists where an agent is, where it can go, where it
can type and what it can press. A grid is none of those, so a window that
had just filled one said nothing of it: in thirty recorded runs on
VulcansTrace Linux Edition a model asked for a brief 48 times after its log
was analysed, and no brief named the grid the three findings were in. A
brief now carries a landmark of the group ``data`` for each grid: its name,
how many rows or cells it holds, and the ``find`` that reads them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from src.sdk.navigation_brief import (
    NavigationBriefHistory,
    NavigationBriefOptions,
    project_scene_landmarks,
)
from tests.sdk.test_navigation_brief import _payload
from tests.test_find_reads_a_grids_rows import _ROWS, _ResultGrid, _find, _opened

_SHOWN = {"enabled": True, "visible": True, "showing": True}


def _node(role: str, name: str, parent: str | None = None, **more: Any) -> dict[str, Any]:
    return {"role": role, "name": name, "parent_id": parent, "actionable": False,
            "actions": [], "state": dict(_SHOWN), **more}


def _scene(*, rows: int = 3, buttons: int = 0, hidden_grid: bool = False) -> dict[str, Any]:
    """A page as VulcansTrace Linux Edition publishes its Agent page: one
    grid that an analysis fills, each row one ``table cell``, and one grid
    that holds nothing yet."""
    nodes: dict[str, Any] = {
        "tree:window": _node("window", "VulcansTrace"),
        "tree:results": _node("data grid", "Agent result findings", "tree:window", actionable=True),
        "tree:results:rows": _node("panel", "DataGridRowsPresenter", "tree:results"),
        "tree:recent": _node("data grid", "Recent Agent investigations", "tree:window", actionable=True),
        "tree:input": {**_node("edit", "Agent workspace input", "tree:window", actionable=True),
                       "state": {**_SHOWN, "editable": True}},
    }
    if hidden_grid:
        nodes["tree:results"]["state"] = {**_SHOWN, "hidden": True}
    for index in range(rows):
        nodes[f"tree:results:row:{index}"] = _node(
            "table cell", f"finding {index}; High; 192.168.1.100", "tree:results:rows")
    for index in range(buttons):
        nodes[f"tree:button:{index}"] = _node(
            "button", f"Toolbar command number {index} with a long accessible name",
            "tree:window", actionable=True, actions=["click"])
    return {"nodes": nodes}


def _data(landmarks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {row["label"]: row for row in landmarks if row["group"] == "data"}


def test_a_grid_is_named_with_how_much_it_holds_and_the_call_that_reads_it() -> None:
    grids = _data(project_scene_landmarks(_scene()))

    results = grids["Agent result findings"]
    assert results["id"] == "tree:results" and results["role"] == "data grid"
    assert results["items"] == 3 and results["item_role"] == "table cell"
    assert results["read"] == {
        "command": "find",
        "query": {"role": "table cell", "within": "tree:results"},
        "read_text": True,
        "budget": {"max_results": 3},
    }
    # A grid that holds nothing says so, and offers nothing to read.
    recent = grids["Recent Agent investigations"]
    assert recent["items"] == 0 and "read" not in recent and "item_role" not in recent


def test_rows_are_counted_where_a_grid_publishes_them_and_cells_where_it_does_not() -> None:
    scene = {"nodes": {
        "tree:table": _node("table", "Files"),
        **{f"tree:row:{n}": _node("table row", f"Row {n}", "tree:table") for n in range(4)},
        **{f"tree:cell:{n}:{c}": _node("table cell", f"cell {n}.{c}", f"tree:row:{n}")
           for n in range(4) for c in range(3)},
        # GTK draws one file as a named cell holding a same-named cell.
        "tree:tree": _node("tree", "Places"),
        "tree:outer": _node("table cell", "notes.txt", "tree:tree"),
        "tree:inner": _node("table cell", "notes.txt", "tree:outer"),
        # A tree of tree items is a list of places, which a brief has already.
        "tree:plain": _node("tree", "Folders"),
        "tree:item": _node("tree item", "Home", "tree:plain"),
    }}

    grids = _data(project_scene_landmarks(scene))

    assert (grids["Files"]["items"], grids["Files"]["item_role"]) == (4, "table row")
    assert grids["Files"]["read"]["query"] == {"role": "table row", "within": "tree:table"}
    assert (grids["Places"]["items"], grids["Places"]["item_role"]) == (1, "table cell")
    assert "budget" not in grids["Places"]["read"]  # one match needs no list
    assert "Folders" not in grids


def test_a_window_with_no_grid_has_the_brief_it_had() -> None:
    scene = _scene()
    for node_id in [key for key in scene["nodes"] if "results" in key or "recent" in key]:
        del scene["nodes"][node_id]

    landmarks = project_scene_landmarks(scene)

    assert not _data(landmarks)
    assert {row["group"] for row in landmarks} == {"workspace", "action"}


def test_a_grid_shown_nowhere_is_not_data_in_view() -> None:
    assert "Agent result findings" not in _data(project_scene_landmarks(_scene(hidden_grid=True)))


def test_a_brief_cut_to_its_usual_size_keeps_the_grids() -> None:
    payload = _payload()
    payload["landmarks"] = project_scene_landmarks(_scene(buttons=40))

    brief = NavigationBriefHistory().issue(payload, NavigationBriefOptions())

    assert brief["budget"]["truncated"] is True and brief["budget"]["actual_bytes"] <= 6 * 1024
    kept = _data(brief["landmarks"])
    assert set(kept) == {"Agent result findings", "Recent Agent investigations"}
    assert kept["Agent result findings"]["read"]["query"]["within"] == "tree:results"
    left_out = next(row for row in brief["limitations"] if row["code"] == "omitted_for_budget")
    groups = next(row for row in left_out["sections"] if row["section"] == "landmarks")["groups"]
    assert set(groups) == {"action"}


def test_the_call_a_brief_names_reads_the_rows(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())
    with patch("src.vision.ocr.list_text", return_value=[]):
        brief = session.process({"command": "brief", "navigation": {}})

    grid = _data(brief["landmarks"])["Agent result findings"]
    assert grid["items"] == 3
    assert brief["workspace"]["landmark_counts"]["data"] == 1

    read = dict(grid["read"])
    assert read.pop("command") == "find"
    reply = _find(session, read.pop("query"), **read)

    names = ([row.get("full_name") or row["observed"]["name"] for row in reply["matches"]]
             + [row.get("full_name") or row["name"] for row in reply.get("more_matches") or []])
    assert sorted(names) == sorted(_ROWS)
    session.close()


def test_a_window_with_no_grid_counts_no_data(tmp_path) -> None:
    from tests.test_session import FakeBackend

    session = _opened(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        brief = session.process({"command": "brief", "navigation": {}})

    assert set(brief["workspace"]["landmark_counts"]) == {"workspace", "page", "selection", "action"}
    session.close()
