"""A control's name that ``observed.name`` cuts can be read whole.

A match shows 96 characters of its control's name. A row of a grid can carry
its whole line as its name and no text of its own: VulcansTrace Linux
Edition's finding rows run to 245 characters, the cut fell before the
severity in one grid and before the description in the other, and
``read_text`` answered that the row holds no text. With ``read_text`` such a
match carries its name whole.
"""

from __future__ import annotations

from unittest.mock import patch

from tests.test_session import FakeBackend, _session

_ROW = ("ENG-PRIVESC-001; High; 1; Low; Admin port access spike; Privilege Escalation; "
        "192.168.1.100; admin ports in 5min window; 2026-01-19 10:15 - 10:16; T1068, T1548; "
        "Potential privilege escalation indicator: 5 admin access attempts from 192.168.1.100")


class _FindingsGrid(FakeBackend):
    """One finding row whose whole line is its name."""

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        tree["controls"].append({
            "name": _ROW, "role": "table cell",
            "bbox": {"left": 10, "top": 60, "width": 280, "height": 24},
        })
        return tree


def _find(session, query, **extra):
    return session.process({"command": "find", "query": query, **extra})


def test_a_name_that_was_cut_is_read_whole_with_read_text(tmp_path):
    session = _session(tmp_path, _FindingsGrid())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        plain = _find(session, {"role": "table cell"})
        read = _find(session, {"role": "table cell"}, read_text=True)

    (shown,) = plain["matches"]
    assert shown["observed"]["name"] == _ROW[:95] + "…"
    assert "full_name" not in shown, "a plain find stays as small as it was"

    (match,) = read["matches"]
    assert match["full_name"] == _ROW
    assert match["observed"]["name"] == _ROW[:95] + "…"
    # The row still holds no text of its own, and the reply still says so.
    assert match["text"] is None
    session.close()


def test_a_name_that_fits_is_not_given_twice(tmp_path):
    session = _session(tmp_path, _FindingsGrid())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        read = _find(session, {"name": "Agent Tools"}, read_text=True)

    (match,) = read["matches"]
    assert match["observed"]["name"] == "Agent Tools"
    assert "full_name" not in match
    session.close()
