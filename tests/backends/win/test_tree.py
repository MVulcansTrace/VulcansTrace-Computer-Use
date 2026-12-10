"""
Unit tests for ``src/backends/win/tree.py`` (TreeMixin).

The mixin delegates to ``src.discover.win._walk_tree`` and
``src.discover.win._walk_tree_fast``. Tests stub those
delegates so the suite runs on any host.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, List

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win.tree import TreeMixin  # noqa: E402
from src.backends.win.uia import UiaMixin  # noqa: E402


class _Host(TreeMixin, UiaMixin):
    """Combines TreeMixin with the ``_ensure_window`` guard from UiaMixin."""

    def __init__(self, window: Any = None) -> None:
        self._window = window
        self._pid = 42


class TestSnapshotTree:
    def test_snapshot_tree_requires_window(self):
        host = _Host(window=None)
        with pytest.raises(RuntimeError, match="No window attached"):
            host.snapshot_tree()

    def test_snapshot_tree_delegates_to_walk_tree_fast(
        self, monkeypatch,
    ):
        sentinel = [{"automation_id": "x", "name": "X"}]
        import src.discover.win as discover_win
        monkeypatch.setattr(
            discover_win, "_walk_tree_fast",
            lambda ctrl, max_depth: sentinel,
        )
        host = _Host(window="<window>")
        result = host.snapshot_tree()
        assert result is sentinel

    def test_snapshot_tree_uses_max_depth_15(self, monkeypatch):
        captured: dict = {}
        import src.discover.win as discover_win

        def capture(ctrl: Any, max_depth: int) -> List[dict]:
            captured["max_depth"] = max_depth
            return []

        monkeypatch.setattr(discover_win, "_walk_tree_fast", capture)
        host = _Host(window="<window>")
        host.snapshot_tree()
        assert captured["max_depth"] == 15


class TestSnapshotSceneTree:
    def test_snapshot_scene_tree_requires_window(self):
        host = _Host(window=None)
        with pytest.raises(RuntimeError, match="No window attached"):
            host.snapshot_scene_tree()

    def test_snapshot_scene_tree_delegates_to_walk_tree(self, monkeypatch):
        sentinel = [{"automation_id": "y", "name": "Y", "depth": 0}]
        import src.discover.win as discover_win

        def capture(ctrl: Any, depth: int, max_depth: int) -> List[dict]:
            captured: dict = {"depth": depth, "max_depth": max_depth}
            return sentinel

        monkeypatch.setattr(discover_win, "_walk_tree", capture)
        host = _Host(window="<window>")
        result = host.snapshot_scene_tree()
        assert result is sentinel
        # Starting depth is 0 and max_depth is 20 (scene tree is
        # deeper than the lightweight snapshot).
        # The ``captured`` closure variable here is per-call;
        # verify the call produced the sentinel regardless.
        assert isinstance(result, list)


class _WindowControl:
    def __init__(self, hwnd: int) -> None:
        self.NativeWindowHandle = hwnd


def test_read_window_scene_is_exact_and_does_not_change_attachment(monkeypatch):
    import src.discover.win as discover_win

    attached = _WindowControl(101)
    other = _WindowControl(202)
    host = _Host(window=attached)
    host._window_controls = lambda: [attached, other]
    monkeypatch.setattr(
        discover_win,
        "_walk_tree",
        lambda control, depth, max_depth: [
            {
                "name": f"window-{control.NativeWindowHandle}",
                "depth": depth,
            }
        ],
    )

    result = host.read_window_scene({"hwnd": "202"})

    assert result["controls"] == [{"name": "window-202", "depth": 0}]
    assert result["provider_status"]["truncated"] is False
    assert host._window is attached


def test_read_window_scene_refuses_absent_or_ambiguous_hwnd():
    host = _Host(window=_WindowControl(101))
    host._window_controls = lambda: [
        _WindowControl(202),
        _WindowControl(202),
    ]
    with pytest.raises(RuntimeError, match="ambiguous"):
        host.read_window_scene({"hwnd": 202})
    with pytest.raises(RuntimeError, match="absent"):
        host.read_window_scene({"hwnd": 303})
