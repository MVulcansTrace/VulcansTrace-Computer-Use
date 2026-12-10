"""A finding's row is read by its column headers, and a list of matches
reads in the window's own order.

VulcansTrace Linux Edition publishes each finding of its Findings table as one
``table cell`` named by its row's values joined with "; ", and the table's
column headers as ``header item`` nodes. In the 1,000,000-token measurement on
the wheel from 5e92b7b2, every selection run that ran the log had the rule ID
and the evidence in a reply and could not tell which value was which: a
``find`` of the column headers listed them by id, so alphabetically, and
showed two of them apart from the rest. A match that is such a row now
carries ``columns``, each value under the header of its column, and matches
that rank alike are indexed, shown and listed in the window's own order.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from tests.test_session import FakeBackend, _session

_HEADERS = ("DataGridColumnHeader", "Rule ID", "Severity", "Count", "Confidence", "Evidence",
            "Category", "Source", "Target", "Time", "MITRE", "Description")
_HIGH = ("ENG-PRIVESC-001; High; 1; Low; Admin port access spike; Privilege Escalation; "
         "192.168.1.100; admin ports in 5min window; 2026-01-19 10:15 - 10:16; T1068, T1548; "
         "Potential privilege escalation indicator: 5 admin access attempts from 192.168.1.100")
_MEDIUM = ("ENG-PRIVESC-001; Medium; 1; Low; Admin port sweep; Privilege Escalation; "
           "192.168.1.100; ports 22, 3389, 445, 3306, 5900; 2026-01-19 10:15 - 10:16; T1068, T1548; "
           "Admin port sweep from 192.168.1.100")


class _FindingsTable(FakeBackend):
    """The Findings table as VulcansTrace Linux Edition publishes it: its
    column headers in the columns' order, the first one a header its toolkit
    gave no text, and each finding one table cell named by its row's values."""

    def __init__(self, rows: tuple[str, ...] = (_HIGH, _MEDIUM)) -> None:
        super().__init__()
        self.rows = rows

    def snapshot_tree(self):
        tree: dict[str, Any] = super().snapshot_tree()
        shown = ["enabled", "sensitive", "showing", "visible"]
        headers = [
            {"name": name, "role": "header item", "raw_role": "column header", "states": shown,
             "bbox": {"left": 10 + 24 * index, "top": 50, "width": 24, "height": 20}}
            for index, name in enumerate(_HEADERS)
        ]
        rows = [
            {"name": name, "role": "table cell", "states": shown,
             "bbox": {"left": 10, "top": 72 + 24 * index, "width": 288, "height": 24}}
            for index, name in enumerate(self.rows)
        ]
        tree["controls"].append({
            "name": "Findings Table", "role": "data grid", "raw_role": "tree table",
            "bbox": {"left": 10, "top": 50, "width": 288, "height": 120},
            "children": [
                {"name": "DataGridColumnHeadersPresenter", "role": "header", "children": headers},
                {"name": "DataGridRowsPresenter", "role": "panel", "children": rows},
            ],
        })
        return tree


def _find(backend: FakeBackend, tmp_path, query, *, screen_text=(), **extra):
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=list(screen_text)):
            session.observe(label="initial")
            return session.process({"command": "find", "query": query, **extra})
    finally:
        session.close()


def _line(text: str, top: int) -> dict[str, Any]:
    """A line of screen text read inside a row, as OCR reports one."""
    return {"text": text, "left": 14, "top": top, "right": 104, "bottom": top + 16, "width": 90,
            "height": 16, "center_x": 59, "center_y": top + 8, "confidence": 0.95}


def test_a_findings_row_names_each_value_by_its_column_header(tmp_path) -> None:
    result = _find(_FindingsTable(), tmp_path, {"name": "ENG-PRIVESC-001"})

    (high,) = [match["columns"] for match in result["matches"] if match["columns"]["Severity"] == "High"]
    assert list(high) == list(_HEADERS[1:]), "the header the toolkit gave no text heads no value"
    assert high["Rule ID"] == "ENG-PRIVESC-001"
    assert high["Evidence"] == "Admin port access spike"
    assert high["Description"] == (
        "Potential privilege escalation indicator: 5 admin access attempts from 192.168.1.100")


def test_the_rows_lead_the_screen_text_read_inside_them(tmp_path) -> None:
    # The rule ID read off the screen inside each row matches the query
    # exactly and outranks the rows, but has no name to read.
    result = _find(_FindingsTable(), tmp_path, {"name": "ENG-PRIVESC-001"},
                   screen_text=(_line("ENG-PRIVESC-001", 76), _line("ENG-PRIVESC-001", 100)))

    assert result["matches_total"] == 4
    assert [match["observed"]["role"] for match in result["matches"]] == ["table cell", "table cell"]
    assert all(match["columns"]["Rule ID"] == "ENG-PRIVESC-001" for match in result["matches"])


def test_a_row_whose_values_are_not_one_per_header_is_not_paired(tmp_path) -> None:
    result = _find(_FindingsTable(rows=("ENG-PRIVESC-001; High; Admin port access spike",)),
                   tmp_path, {"role": "table cell"})

    (match,) = result["matches"]
    assert "columns" not in match


def test_a_tables_headers_are_shown_and_listed_in_their_columns_order(tmp_path) -> None:
    result = _find(_FindingsTable(), tmp_path, {"role": "header item"}, budget={"max_results": 50})

    rows = result["matches"] + result["more_matches"]
    assert [row["observed"]["name"] for row in result["matches"]] + [
        row["name"] for row in result["more_matches"]] == list(_HEADERS)
    assert [row["index"] for row in rows] == list(range(len(_HEADERS)))


def test_an_index_names_the_header_at_that_place_in_the_columns_order(tmp_path) -> None:
    result = _find(_FindingsTable(), tmp_path, {"role": "header item", "index": 1})

    (match,) = result["matches"]
    assert match["observed"]["name"] == "Rule ID"
