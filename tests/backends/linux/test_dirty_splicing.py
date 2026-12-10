"""Unit tests for incremental subtree splicing and dirty-region tree updates."""

from typing import Any, Dict, List
import pytest

from src.discover.linux import splice_subtree_controls, _index_paths, _common_ancestor_path


def test_splice_subtree_controls_single_element():
    """Verify splicing a single node inside a flat control list."""
    controls = [
        {"name": "App", "depth": 0},
        {"name": "Win", "depth": 1},
        {"name": "OldButton", "depth": 2},
    ]
    new_subtree = [{"name": "NewButton", "depth": 2}]
    result = splice_subtree_controls(controls, [0, 0], new_subtree)
    assert len(result) == 3
    assert [c["name"] for c in result] == ["App", "Win", "NewButton"]


def test_splice_subtree_controls_container_span():
    """Verify splicing a container and its sub-children."""
    controls = [
        {"name": "App", "depth": 0},
        {"name": "Win", "depth": 1},
        {"name": "Grid", "depth": 2},
        {"name": "Row1", "depth": 3},
        {"name": "Row2", "depth": 3},
        {"name": "Footer", "depth": 1},
    ]
    new_subtree = [
        {"name": "Grid", "depth": 2},
        {"name": "Row1_Mod", "depth": 3},
        {"name": "Row2_Mod", "depth": 3},
        {"name": "Row3_Add", "depth": 3},
    ]
    result = splice_subtree_controls(controls, [0, 0], new_subtree)
    assert len(result) == 7
    assert [c["name"] for c in result] == [
        "App", "Win", "Grid", "Row1_Mod", "Row2_Mod", "Row3_Add", "Footer"
    ]


def test_splice_subtree_controls_missing_target_path_raises():
    """Verify KeyError is raised when target_path does not exist."""
    controls = [{"name": "App", "depth": 0}]
    with pytest.raises(KeyError):
        splice_subtree_controls(controls, [9, 9], [{"name": "Node", "depth": 1}])


def test_common_ancestor_path_resolution():
    """Verify computation of common ancestor for multiple dirty paths."""
    assert _common_ancestor_path([[0, 1, 2], [0, 1, 4]]) == (0, 1)
    assert _common_ancestor_path([[0, 1, 2], [0, 2, 0]]) == (0,)
    assert _common_ancestor_path([[0, 1], [0, 1]]) == (0, 1)
    assert _common_ancestor_path([[0, 1], [1, 0]]) == ()
