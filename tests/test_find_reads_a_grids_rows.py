"""A grid's rows are found by the names an agent has for them.

A scene names a control's role as its toolkit publishes it. VulcansTrace
Linux Edition's grids publish each row as one ``table cell`` named with its
whole line, and no ``table row``. Thirty recorded runs on it asked for the
rows as ``row``, ``table row``, ``data item`` and ``cell`` in 35 searches,
and each answered ``absent`` with no near miss and no way on, as did 11
searches that named a container in ``within`` and nothing else. A role that no
control in the window has is now read as the role the window gives such a
control, and the reply says so; ``within`` alone lists what the container
holds, its items first.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.scene import resolve_query
from tests.test_session import FakeBackend, _session

_HEADS = ["Severity", "Time", "Source", "Category", "Description"]
_ROWS = [
    "High; 2026-01-19 10:15; 192.168.1.100; PrivilegeEscalation; Potential privilege escalation indicator",
    "Medium; 2026-01-19 10:00; 192.168.1.100; PortScan; Port scan detected from 192.168.1.100",
    "Medium; 2026-01-19 10:15; 192.168.1.100; PrivilegeEscalation; Admin port sweep from 192.168.1.100",
]


def _box(top: int, left: int = 10, width: int = 280, height: int = 10) -> dict[str, int]:
    return {"left": left, "top": top, "width": width, "height": height}


def _control(name: str, role: str, bbox: dict[str, int], children: list | None = None) -> dict[str, Any]:
    """A control as a toolkit publishes one that is enabled and on screen."""
    control: dict[str, Any] = {
        "name": name, "role": role, "bbox": bbox, "states": ["enabled", "visible", "showing"]}
    if children:
        control["children"] = children
    return control


class _ResultGrid(FakeBackend):
    """A window as VulcansTrace Linux Edition publishes its result grid: a
    ``data grid`` holding a header of ``header item``s and a panel of
    ``table cell``s, one a row; beside it a label and a list of two items.
    ``row_role`` publishes real rows instead, each holding its cells."""

    def __init__(self, row_role: str = "", label_role: str = "text") -> None:
        super().__init__()
        self.row_role = row_role
        self.label_role = label_role

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        heads = [
            _control(name, "header item", _box(100, 10 + 50 * position, 48))
            for position, name in enumerate(_HEADS)
        ]
        if self.row_role:
            rows = [
                _control(f"Row {position + 1}", self.row_role, _box(112 + 12 * position), [
                    _control(line.split("; ")[0], "table cell", _box(112 + 12 * position, 10, 48))])
                for position, line in enumerate(_ROWS)
            ]
        else:
            rows = [
                _control(line, "table cell", _box(112 + 12 * position))
                for position, line in enumerate(_ROWS)
            ]
        tree["controls"] += [
            _control("Findings in the reply", self.label_role, _box(86)),
            _control("Agent result findings", "data grid", _box(100, height=60), [
                _control("DataGridColumnHeadersPresenter", "header", _box(100), heads),
                _control("DataGridRowsPresenter", "panel", _box(112, height=40), rows),
            ]),
            _control("Agent conversation", "list", _box(170, height=30), [
                _control("You at 15:13: analyze this log", "list item", _box(170)),
                _control("VulcansTrace at 15:13: Done. 3 findings", "list item", _box(182)),
            ]),
        ]
        return tree


def _find(session, query: dict[str, Any], **extra: Any) -> dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        return session.process({"command": "find", "query": query, **extra})


def _opened(tmp_path, backend: FakeBackend):
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    return session


def _shown(reply: dict[str, Any]) -> list[tuple[str, str]]:
    """The role and name of every row a reply shows, in full or listed."""
    return ([(row["observed"]["role"], row.get("full_name") or row["observed"]["name"])
             for row in reply["matches"]]
            + [(row["role"], row.get("full_name") or row["name"])
               for row in reply.get("more_matches") or []])


@pytest.mark.parametrize("asked", ["row", "table row", "data item", "cell", "Table Row"])
def test_a_grids_rows_are_found_by_a_role_a_row_might_have(tmp_path, asked) -> None:
    session = _opened(tmp_path, _ResultGrid())

    reply = _find(session, {"role": asked}, budget={"max_results": 20}, read_text=True)

    assert reply["status"] == "ambiguous", reply
    assert reply["matches_total"] == 3
    assert sorted(_shown(reply)) == sorted(("table cell", line) for line in _ROWS)
    # The reply says what it read the role as, so the next call can name it.
    said = [row for row in reply["limitations"] if row.get("code") == "role_read_as"]
    assert len(said) == 1
    assert said[0]["role"] == asked.casefold() and said[0]["read_as"] == "table cell"
    session.close()


def test_one_row_is_selected_by_its_index_under_the_role_asked_for(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())

    listed = _find(session, {"role": "row"}, budget={"max_results": 20}, read_text=True)
    by_index = {
        row["index"]: (row.get("full_name") or row["observed"]["name"])
        for row in listed["matches"]
    } | {row["index"]: (row.get("full_name") or row["name"]) for row in listed["more_matches"]}
    assert sorted(by_index) == [0, 1, 2]

    for index, line in by_index.items():
        one = _find(session, {"role": "row", "index": index}, read_text=True)
        assert one["status"] == "visible", one
        row = one["matches"][0]
        assert (row.get("full_name") or row["observed"]["name"]) == line
    session.close()


def test_a_role_the_window_has_is_matched_as_it_is(tmp_path) -> None:
    """Where real rows are published, ``row`` means them and ``table row``
    is not read as anything else."""
    session = _opened(tmp_path, _ResultGrid(row_role="table row"))

    literal = _find(session, {"role": "table row"}, budget={"max_results": 20})
    assert sorted(_shown(literal)) == [("table row", f"Row {n}") for n in (1, 2, 3)]
    assert not [row for row in literal.get("limitations") or [] if row.get("code") == "role_read_as"]

    rows = _find(session, {"role": "row"}, budget={"max_results": 20})
    assert sorted(_shown(rows)) == [("table row", f"Row {n}") for n in (1, 2, 3)]

    cells = _find(session, {"role": "table cell"}, budget={"max_results": 20})
    assert {role for role, _ in _shown(cells)} == {"table cell"}
    assert not [row for row in cells.get("limitations") or [] if row.get("code") == "role_read_as"]
    session.close()


@pytest.mark.parametrize("asked", ["table", "grid"])
def test_the_grid_is_found_by_the_names_a_table_has(tmp_path, asked) -> None:
    session = _opened(tmp_path, _ResultGrid())

    reply = _find(session, {"role": asked})

    assert reply["status"] == "visible", reply
    assert reply["matches"][0]["observed"]["name"] == "Agent result findings"
    assert reply["matches"][0]["observed"]["role"] == "data grid"
    session.close()


def test_a_label_is_found_as_the_text_it_is_published_as(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())

    reply = _find(session, {"role": "label", "name": "Findings in the reply"})

    assert reply["status"] == "visible", reply
    assert reply["matches"][0]["observed"]["role"] == "text"
    session.close()


def test_a_role_no_window_names_and_a_row_with_no_table_stay_absent(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())
    assert _find(session, {"role": "data widget"})["status"] == "absent"
    session.close()

    bare = _opened(tmp_path / "bare", FakeBackend())
    for asked in ("row", "cell", "table"):
        assert _find(bare, {"role": asked})["status"] == "absent"
    bare.close()


def test_an_action_on_a_row_resolves_the_same_way() -> None:
    """``act`` and ``find`` share one resolver: what a search finds, an action
    addressed the same way reaches."""
    scene = {"nodes": {
        "tree:grid": {"role": "data grid", "name": "Agent result findings", "parent_id": None},
        **{f"tree:row-{n}": {"role": "table cell", "name": line, "parent_id": "tree:grid"}
           for n, line in enumerate(_ROWS)},
    }}

    by_name = resolve_query(scene, {"role": "row", "name": "Port scan detected"})
    assert by_name["status"] == "resolved" and by_name["node_id"] == "tree:row-1"
    assert by_name["role_read_as"] == "table cell"

    as_published = resolve_query(scene, {"role": "table cell", "name": "Port scan detected"})
    assert as_published["node_id"] == "tree:row-1" and "role_read_as" not in as_published


def test_a_search_within_a_container_alone_lists_what_it_holds(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())

    reply = _find(session, {"within": "Agent result findings"},
                  budget={"max_results": 20}, read_text=True)

    assert reply["status"] == "ambiguous", reply
    shown = _shown(reply)
    # The rows and the column heads; neither the grid nor the panels that
    # lay it out, whose names are their classes.
    assert sorted(shown) == sorted(
        [("table cell", line) for line in _ROWS] + [("header item", name) for name in _HEADS])
    # The two shown in full are rows, and the rows have the first indexes.
    assert {row["observed"]["role"] for row in reply["matches"]} == {"table cell"}
    rows_at = sorted(
        [row["index"] for row in reply["matches"]]
        + [row["index"] for row in reply["more_matches"] if row["role"] == "table cell"])
    assert rows_at == [0, 1, 2]
    session.close()


def test_what_a_container_holds_is_selected_by_index(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())

    names = set()
    for index in range(3):
        one = _find(session, {"within": "Agent result findings", "index": index}, read_text=True)
        assert one["status"] == "visible", one
        assert one["matches"][0]["observed"]["role"] == "table cell"
        names.add(one["matches"][0].get("full_name") or one["matches"][0]["observed"]["name"])
    assert names == set(_ROWS)
    session.close()


def test_a_list_holds_its_items(tmp_path) -> None:
    session = _opened(tmp_path, _ResultGrid())

    items = _find(session, {"within": "Agent conversation"}, budget={"max_results": 20})
    assert sorted(_shown(items)) == [
        ("list item", "VulcansTrace at 15:13: Done. 3 findings"),
        ("list item", "You at 15:13: analyze this log"),
    ]
    session.close()


def test_a_container_that_is_not_there_is_not_an_empty_one(tmp_path) -> None:
    """``within`` alone used to answer ``absent`` whatever it named."""
    session = _opened(tmp_path, _ResultGrid())

    reply = _find(session, {"within": "Evidence table"})

    assert reply["status"] == "inconclusive", reply
    session.close()


def test_a_query_that_names_nothing_at_all_still_resolves_nothing() -> None:
    scene = {"nodes": {"tree:a": {"role": "button", "name": "Run", "parent_id": None}}}
    empty = resolve_query(scene, {})
    assert empty["status"] == "no_match" and "requires" in empty["error"]
