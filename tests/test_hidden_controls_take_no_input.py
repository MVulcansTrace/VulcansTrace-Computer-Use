"""Input aimed at a control shown nowhere.

KCalc (Qt 6.10.2) lists its history edit - enabled, focusable and read-only,
with a 0x0 box and neither SHOWING nor VISIBLE - before the edit on screen.
Two DeepSeek runs typed into it by its id: ``type`` asked AT-SPI to scroll it
into view, then for focus; Qt answered the grab True, the edit never read
back focused, and the unresolved grab ended each run. A third run's ``type``
to role edit was refused ``ambiguous`` between the two edits, and it named
the one on screen in a second call.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from unittest.mock import patch

from src.scene import build_scene_graph, resolve_query
from tests.test_session import FakeBackend, _session

_NO_BOX = {"left": 0, "top": 0, "width": 0, "height": 0}
_HIDDEN_EDIT = {"name": "History", "role": "edit", "bbox": _NO_BOX,
                "states": ["enabled", "focusable", "multi_line", "sensitive", "read_only"]}
_SHOWN_EDIT = {"name": "", "role": "edit", "bbox": {"left": 10, "top": 40, "width": 200, "height": 24},
               "states": ["enabled", "focusable", "editable", "sensitive", "showing", "visible"]}
_HIDDEN_COPY = {"name": "Copy", "role": "button", "actions": ["click"], "bbox": _NO_BOX,
                "states": ["enabled", "sensitive"]}
_SHOWN_COPY = {"name": "Copy", "role": "button", "actions": ["click"],
               "bbox": {"left": 10, "top": 70, "width": 80, "height": 24},
               "states": ["enabled", "sensitive", "showing", "visible"]}


class _Calculator(FakeBackend):
    """An edit and a Copy button shown nowhere, each listed before its twin
    on screen."""

    def snapshot_tree(self) -> Dict[str, List[Dict[str, Any]]]:
        self.snapshots += 1
        return {"controls": [dict(_HIDDEN_EDIT), dict(_HIDDEN_COPY), dict(_SHOWN_EDIT), dict(_SHOWN_COPY)]}


def _ids(scene: Optional[Dict[str, Any]], role: str) -> Dict[str, str]:
    """The ids of the ``role`` node shown nowhere and of the one on screen."""
    assert scene is not None
    found = {}
    for node_id, node in scene["nodes"].items():
        if node.get("role") == role:
            found["hidden" if (node.get("state") or {}).get("hidden") else "shown"] = node_id
    assert set(found) == {"hidden", "shown"}, found
    return found


def _observed(tmp_path):
    backend = _Calculator()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    return backend, session


def _nothing_sent(backend: _Calculator) -> None:
    assert backend.focus_calls == []
    assert backend.click_calls == []
    assert backend.click_at_calls == []
    assert backend.scroll_calls == []
    assert backend.key_calls == []
    assert backend.text_value == ""


def test_a_query_resolves_to_the_match_on_screen_before_one_shown_nowhere() -> None:
    scene = build_scene_graph(
        [{"name": "KCalc", "role": "window", "bbox": [0, 0, 300, 200],
          "children": [dict(_HIDDEN_EDIT), dict(_SHOWN_EDIT)]}],
        [],
    )
    edits = _ids(scene, "edit")

    resolution = resolve_query(scene, {"role": "edit"})

    assert resolution["status"] == "resolved"
    assert resolution["node_id"] == edits["shown"]
    assert resolution["lower_ranked"] == [edits["hidden"]]


def test_two_matches_on_screen_stay_ambiguous_and_one_shown_nowhere_is_not_offered() -> None:
    second = {**_SHOWN_EDIT, "bbox": {"left": 10, "top": 80, "width": 200, "height": 24}}
    scene = build_scene_graph(
        [{"name": "KCalc", "role": "window", "bbox": [0, 0, 300, 200],
          "children": [dict(_HIDDEN_EDIT), dict(_SHOWN_EDIT), second]}],
        [],
    )
    hidden = next(
        node_id for node_id, node in scene["nodes"].items() if (node.get("state") or {}).get("hidden")
    )

    resolution = resolve_query(scene, {"role": "edit"})

    assert resolution["status"] == "ambiguous"
    offered = [row["id"] for row in resolution["matches"] if "suggested_query" in row]
    assert len(offered) == 2
    assert hidden not in offered


def test_a_type_into_a_control_shown_nowhere_is_refused_before_anything_is_sent(tmp_path) -> None:
    backend, session = _observed(tmp_path)
    edits = _ids(session.scene, "edit")

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.type(
            target=edits["hidden"], text="1234*5678", real_focus=True, replace=True,
            submit={"key": "Return"}, settle=0,
        )

    assert result["status"] == "error"
    assert result["outcome"] == "not_applied"
    assert result["reason"] == "target_hidden"
    assert result["target"] == edits["hidden"]
    assert "shown nowhere" in result["error"]
    assert [row["id"] for row in result["editable_candidates"]] == [edits["shown"]]
    _nothing_sent(backend)
    session.close()


def test_a_type_whose_query_meets_only_a_control_shown_nowhere_sends_no_scroll(tmp_path) -> None:
    backend, session = _observed(tmp_path)
    edits = _ids(session.scene, "edit")

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.type(query={"name": "History"}, text="12", settle=0)

    assert result["outcome"] == "not_applied"
    assert result["reason"] == "target_hidden"
    assert result["target"] == edits["hidden"]
    _nothing_sent(backend)
    session.close()


def test_a_type_to_role_edit_writes_the_edit_on_screen(tmp_path) -> None:
    backend, session = _observed(tmp_path)
    edits = _ids(session.scene, "edit")

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.type(query={"role": "edit"}, text="1234", settle=0)

    assert result["status"] == "ok"
    assert result["target"] == edits["shown"]
    assert backend.text_value == "1234"
    session.close()


def test_a_click_or_focus_aimed_at_a_control_shown_nowhere_is_refused(tmp_path) -> None:
    backend, session = _observed(tmp_path)
    buttons = _ids(session.scene, "button")
    edits = _ids(session.scene, "edit")

    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.act({"type": "click", "target": buttons["hidden"]}, settle=0)
        focused = session.act({"type": "focus", "target": edits["hidden"]}, settle=0)

    for result, target in ((clicked, buttons["hidden"]), (focused, edits["hidden"])):
        assert result["status"] == "error"
        assert result["outcome"] == "not_applied"
        assert result["reason"] == "target_hidden"
        assert result["target"] == target
    _nothing_sent(backend)
    session.close()


def test_a_click_by_name_presses_the_twin_on_screen(tmp_path) -> None:
    backend, session = _observed(tmp_path)
    buttons = _ids(session.scene, "button")

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act({"type": "click_target", "query": {"name": "Copy"}}, settle=0)

    assert result["status"] == "ok"
    assert result["resolution"]["matched"] == buttons["shown"]
    assert len(backend.click_calls) == 1
    session.close()
