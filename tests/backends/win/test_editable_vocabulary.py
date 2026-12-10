"""A Windows control that advertises the UIA Value pattern must read editable.

Notepad's document node carried
`actions: ["Value", "Scroll", "Text"]`, yet `type` refused
`reason: "target_not_editable"` with `editable_candidates: []` - the tool's own
observation contradicting its own editability gate.

`src/scene.py::node_capabilities` has always honoured `state.editable`, but
nothing on Windows ever populated it, so the gate fell through to a role
allowlist written for the Linux vocabulary ({edit, text box, ...}) and a UIA
Document could never take text. `IsReadOnly` is the same field the write path
already refuses on (`src/backends/win/text.py`), so consulting it makes
read-only protection stronger rather than weaker - which is why these tests
pin both directions.

The assertions are the consumer's view (`enter_text` reachable for this node),
not the shape of the walk's dict.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

import src.discover.win as discover_win  # noqa: E402
from src.scene import build_scene_graph, node_capabilities  # noqa: E402


class _ValuePattern:
    def __init__(self, read_only: bool) -> None:
        self.IsReadOnly = read_only
        self.Value = "step one"


class _Ctrl:
    """The uiautomation surface `_control_to_dict` actually reads."""

    def __init__(self, control_type: str, value: Optional[_ValuePattern]) -> None:
        self.ControlTypeName = control_type
        self.Name = "Text editor"
        self.AutomationId = "15"
        self.ClassName = ""
        self.IsEnabled = True
        self.IsOffscreen = False
        self._value = value
        rect = type("R", (), {"left": 0, "top": 0, "right": 400, "bottom": 300})
        self.BoundingRectangle = rect()

    def GetSelectionItemPattern(self) -> Any:
        return None

    def GetValuePattern(self) -> Any:
        return self._value


def _capabilities(control_type: str, value: Optional[_ValuePattern], monkeypatch):
    patterns = ["Value", "Scroll", "Text"] if value is not None else ["Scroll", "Text"]
    monkeypatch.setattr(discover_win, "_get_patterns", lambda ctrl: list(patterns))
    raw = discover_win._control_to_dict(_Ctrl(control_type, value), depth=0)
    scene = build_scene_graph({"controls": [raw]}, [])
    node = next(
        n for n in scene["nodes"].values() if n.get("kind") == "control"
    )
    return node_capabilities(node), node


def test_a_writable_value_provider_can_take_text(monkeypatch):
    """The live stop: a UIA Document is the editor in Notepad, not an Edit."""
    capabilities, node = _capabilities("DocumentControl", _ValuePattern(False), monkeypatch)

    assert node["role"] == "document"
    assert "enter_text" in capabilities


def test_a_read_only_value_provider_still_refuses_text(monkeypatch):
    """`IsReadOnly` is the whole reason a blanket 'has Value' widening is wrong:
    the qualified read-only PDF holdout depends on this staying refused."""
    capabilities, _ = _capabilities("DocumentControl", _ValuePattern(True), monkeypatch)

    assert "enter_text" not in capabilities


def test_a_control_without_the_value_pattern_is_unchanged(monkeypatch):
    """No Value provider means no claim either way, so the role gate decides."""
    capabilities, _ = _capabilities("DocumentControl", None, monkeypatch)

    assert "enter_text" not in capabilities


def test_the_walk_carries_the_text_its_provider_already_holds(monkeypatch):
    """An agent cannot report what a document says if the walk omits it.

    The Windows control lane's last stop: Notepad's reopened buffer observed as
    `value: null`, `text: ""` while `type` had just written and verified that
    same buffer through this very `ValuePattern` - the walk read only
    `IsReadOnly` from a provider that also owns the content.
    """
    _, node = _capabilities("DocumentControl", _ValuePattern(False), monkeypatch)

    assert node["value"] == "step one"


def test_a_long_document_is_bounded_in_the_scene(monkeypatch):
    """The scene is a projection, not a file reader, and the payload budget has
    no slack: a large document truncates here instead of inflating responses."""
    provider = _ValuePattern(False)
    provider.Value = "x" * (discover_win._MAX_SCENE_VALUE_CHARS + 500)
    _, node = _capabilities("DocumentControl", provider, monkeypatch)

    assert len(node["value"]) == discover_win._MAX_SCENE_VALUE_CHARS


def test_a_read_only_document_still_reports_its_text(monkeypatch):
    """Read-only protection is about writing, never about reading: the
    qualified PDF holdout needs to READ what it refuses to change."""
    _, node = _capabilities("DocumentControl", _ValuePattern(True), monkeypatch)

    assert node["value"] == "step one"
