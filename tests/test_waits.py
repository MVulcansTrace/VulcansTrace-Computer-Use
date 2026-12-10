"""Tests for smart wait conditions.

Tests the wait logic itself — no real UI required. The backend is mocked.
"""

import pytest
from unittest.mock import MagicMock
import numpy as np

from src.script.waits import (
    parse_wait,
    run_waits,
    _trees_differ,
    _tree_diff,
    _image_diff,
    _wait_screenshot_diff,
)


# ── Fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def mock_backend():
    """A mock backend. Set .return_value on its methods per-test."""
    b = MagicMock()
    b.snapshot_tree.return_value = []
    b.get_control_state.return_value = None
    b.screenshot_region.return_value = None
    return b


@pytest.fixture
def before_tree():
    return [
        {"automation_id": "btn1", "name": "One", "role": "Button", "enabled": True},
        {"automation_id": "btn2", "name": "Two", "role": "Button", "enabled": True},
    ]


# ── parse_wait ────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw, expected", [
    (None, []),
    ("tree_change", [{"condition": "tree_change"}]),
    ({"condition": "tree_change", "timeout": 10.0}, [{"condition": "tree_change", "timeout": 10.0}]),
    (
        [
            {"condition": "tree_change"},
            {"condition": "control_appear", "automation_id": "btnOK"},
        ],
        [
            {"condition": "tree_change"},
            {"condition": "control_appear", "automation_id": "btnOK"},
        ],
    ),
])
def test_parse_wait(raw, expected):
    assert parse_wait(raw) == expected


# ── _trees_differ ─────────────────────────────────────────────────────

def test_trees_same(before_tree):
    assert not _trees_differ(before_tree, before_tree)

def test_trees_added(before_tree):
    after = before_tree + [{"automation_id": "btn3", "name": "Three", "role": "Button", "enabled": True}]
    assert _trees_differ(before_tree, after)

def test_trees_state_changed(before_tree):
    after = [
        {"automation_id": "btn1", "name": "One", "role": "Button", "enabled": False},
        {"automation_id": "btn2", "name": "Two", "role": "Button", "enabled": True},
    ]
    assert _trees_differ(before_tree, after)


# ── Regression: _trees_differ order_sensitive flag ────────────────────

def test_trees_reorder_ignored_by_default(before_tree):
    """Default: reorder with identical population does not register as a
    change. This is intentional — UI render order is noisy (focus shifts,
    async render), so set semantics avoids spurious fires."""
    after = list(reversed(before_tree))
    assert not _trees_differ(before_tree, after)


def test_trees_reorder_detected_with_order_sensitive(before_tree):
    """order_sensitive=True makes _trees_differ honor control order —
    useful for tab bars, list items, and other UIs where position
    carries meaning."""
    after = list(reversed(before_tree))
    assert _trees_differ(before_tree, after, order_sensitive=True)


def test_trees_reorder_same_order_returns_false_with_order_sensitive(before_tree):
    """Sanity: order_sensitive doesn't fire on identical order."""
    after = list(before_tree)
    assert not _trees_differ(before_tree, after, order_sensitive=True)


def test_trees_order_sensitive_still_detects_added(before_tree):
    """order_sensitive mode must still detect population changes,
    not just reorders."""
    after = before_tree + [{"automation_id": "btn3", "name": "Three", "role": "Button", "enabled": True}]
    assert _trees_differ(before_tree, after, order_sensitive=True)


def test_wait_tree_change_order_sensitive_via_run_waits(mock_backend, before_tree):
    """End-to-end: the order_sensitive flag flows from the cond dict
    through run_waits into _wait_tree_change. After a pure reorder,
    the wait should pass (was passing=False before the flag was honored)."""
    after = list(reversed(before_tree))
    mock_backend.snapshot_tree.return_value = after

    results = run_waits(
        [{"condition": "tree_change", "order_sensitive": True,
          "timeout": 0.3, "poll_interval": 0.05}],
        mock_backend,
        before_snapshot=before_tree,
    )

    assert len(results) == 1
    assert results[0].passed, (
        "order_sensitive=True should detect pure reorder; without the flag "
        "this would correctly return False"
    )
    assert results[0].evidence.get("order_sensitive") is True


def test_wait_tree_change_default_ignores_reorder_via_run_waits(mock_backend, before_tree):
    """End-to-end: default behavior (no order_sensitive) still ignores
    reorder — backward compatibility check."""
    after = list(reversed(before_tree))
    mock_backend.snapshot_tree.return_value = after

    results = run_waits(
        [{"condition": "tree_change",
          "timeout": 0.2, "poll_interval": 0.05}],
        mock_backend,
        before_snapshot=before_tree,
    )

    assert len(results) == 1
    assert not results[0].passed
    assert "order_sensitive" not in results[0].evidence


# ── _tree_diff ────────────────────────────────────────────────────────

def test_tree_diff_added(before_tree):
    after = before_tree + [{"automation_id": "btn3", "name": "Three", "role": "Button", "enabled": True}]
    added, removed = _tree_diff(before_tree, after)
    assert "Three" in added
    assert removed == []

def test_tree_diff_removed(before_tree):
    after = [before_tree[0]]
    added, removed = _tree_diff(before_tree, after)
    assert added == []
    assert "Two" in removed


# ── _image_diff ───────────────────────────────────────────────────────

def test_image_diff_identical():
    a = np.zeros((100, 100, 3), dtype=np.uint8)
    b = np.zeros((100, 100, 3), dtype=np.uint8)
    assert _image_diff(a, b) == 0.0

def test_image_diff_all_different():
    a = np.zeros((100, 100, 3), dtype=np.uint8)
    b = np.full((100, 100, 3), 255, dtype=np.uint8)
    frac = _image_diff(a, b)
    assert frac > 0.9

def test_image_diff_partial():
    a = np.zeros((100, 100, 3), dtype=np.uint8)
    b = np.zeros((100, 100, 3), dtype=np.uint8)
    b[0:10, :, :] = 255
    frac = _image_diff(a, b)
    assert 0.05 < frac < 0.15


# ── tree_change wait ──────────────────────────────────────────────────

def test_wait_tree_change_passes_when_tree_changes(mock_backend, before_tree):
    after = before_tree + [{"automation_id": "btn2b", "name": "TwoB", "role": "Button", "enabled": True}]
    mock_backend.snapshot_tree.return_value = after

    results = run_waits(
        [{"condition": "tree_change", "timeout": 0.5, "poll_interval": 0.05}],
        mock_backend,
        before_snapshot=before_tree,
    )

    assert len(results) == 1
    assert results[0].passed
    assert "added" in results[0].evidence

def test_wait_tree_change_fails_on_timeout(mock_backend, before_tree):
    mock_backend.snapshot_tree.return_value = before_tree

    results = run_waits(
        [{"condition": "tree_change", "timeout": 0.2, "poll_interval": 0.05}],
        mock_backend,
        before_snapshot=before_tree,
    )

    assert len(results) == 1
    assert not results[0].passed
    assert results[0].evidence.get("reason") == "timeout"


# ── control_appear wait ───────────────────────────────────────────────

def test_wait_control_appear_passes_when_found(mock_backend):
    mock_backend.get_control_state.return_value = {"enabled": True, "value": ""}

    results = run_waits(
        [{"condition": "control_appear", "automation_id": "btnOK", "timeout": 0.5, "poll_interval": 0.05}],
        mock_backend,
    )

    assert len(results) == 1
    assert results[0].passed

def test_wait_control_appear_fails_on_timeout(mock_backend):
    mock_backend.get_control_state.return_value = None

    results = run_waits(
        [{"condition": "control_appear", "automation_id": "btnOK", "timeout": 0.2, "poll_interval": 0.05}],
        mock_backend,
    )

    assert len(results) == 1
    assert not results[0].passed


# ── control_disappear wait ────────────────────────────────────────────

def test_wait_control_disappear_passes_when_gone(mock_backend):
    mock_backend.get_control_state.return_value = None

    results = run_waits(
        [{"condition": "control_disappear", "automation_id": "dlgLoading", "timeout": 0.5, "poll_interval": 0.05}],
        mock_backend,
    )

    assert len(results) == 1
    assert results[0].passed

def test_wait_control_disappear_fails_on_timeout(mock_backend):
    mock_backend.get_control_state.return_value = {"enabled": True}

    results = run_waits(
        [{"condition": "control_disappear", "automation_id": "dlgLoading", "timeout": 0.2, "poll_interval": 0.05}],
        mock_backend,
    )

    assert len(results) == 1
    assert not results[0].passed


# ── control_state wait ────────────────────────────────────────────────

def test_wait_control_state_passes_when_matched(mock_backend):
    mock_backend.get_control_state.return_value = {"enabled": True, "value": "hello"}

    results = run_waits(
        [{
            "condition": "control_state",
            "automation_id": "txt",
            "expected": {"enabled": True},
            "timeout": 0.5,
            "poll_interval": 0.05,
        }],
        mock_backend,
    )

    assert len(results) == 1
    assert results[0].passed

def test_wait_control_state_fails_when_not_matched(mock_backend):
    mock_backend.get_control_state.return_value = {"enabled": False}

    results = run_waits(
        [{
            "condition": "control_state",
            "automation_id": "txt",
            "expected": {"enabled": True},
            "timeout": 0.2,
            "poll_interval": 0.05,
        }],
        mock_backend,
    )

    assert len(results) == 1
    assert not results[0].passed


# ── Multiple conditions ───────────────────────────────────────────────

def test_multiple_conditions_all_pass(mock_backend, before_tree):
    after = before_tree + [{"automation_id": "b", "name": "B", "role": "Button", "enabled": True}]
    mock_backend.snapshot_tree.return_value = after
    mock_backend.get_control_state.return_value = {"enabled": True}

    results = run_waits(
        [
            {"condition": "tree_change", "timeout": 0.5, "poll_interval": 0.05},
            {"condition": "control_appear", "automation_id": "btnOK", "timeout": 0.5, "poll_interval": 0.05},
        ],
        mock_backend,
        before_snapshot=before_tree,
    )

    assert len(results) == 2
    assert all(r.passed for r in results)


# ── Regression: _wait_screenshot_diff dir() hack replaced by init ─────

def test_wait_screenshot_diff_timeout_zero_returns_diff_fraction_none(mock_backend):
    """timeout=0 means the loop body never executes — diff_frac would be
    unbound. The pre-loop `diff_frac = None` init handles this. The
    old code worked around it with `if 'diff_frac' in dir() else None`,
    a hack that scans the local namespace at runtime."""
    before = np.zeros((10, 10, 3), dtype=np.uint8)
    mock_backend.screenshot_region.return_value = before

    result = _wait_screenshot_diff(
        mock_backend,
        cond={"threshold": 0.5},
        before=before,
        timeout=0.0,
        poll=0.05,
    )

    assert not result.passed
    assert result.evidence["reason"] == "timeout"
    assert result.evidence["diff_fraction"] is None


def test_wait_screenshot_diff_timeout_includes_last_diff_fraction(mock_backend):
    """On timeout after at least one poll, diff_fraction must be the
    last observed diff (not None). This is the value the user inspects
    to decide whether to raise the threshold."""
    before = np.zeros((10, 10, 3), dtype=np.uint8)
    # Pick a value that produces a partial diff: a single pixel changed
    # by 50 units. _image_diff flags a pixel if any channel differs by >10,
    # so 1 changed pixel out of 100 → diff_fraction ~0.01.
    after = before.copy()
    after[0, 0, :] = 50

    mock_backend.screenshot_region.return_value = after

    result = _wait_screenshot_diff(
        mock_backend,
        cond={"threshold": 0.5},  # 0.01 will never exceed 0.5
        before=before,
        timeout=0.1,
        poll=0.02,
    )

    assert not result.passed
    assert result.evidence["reason"] == "timeout"
    assert result.evidence["diff_fraction"] is not None
    assert 0 < result.evidence["diff_fraction"] < 0.5


def test_wait_screenshot_diff_no_dir_hack_in_source():
    """Source-level guard: the dir() hack must not return.
    Reverting the init-pattern fix would re-introduce a runtime scan of
    the local namespace — slow, fragile, and impossible to type-check."""
    import inspect
    from src.script.waits import _wait_screenshot_diff

    src = inspect.getsource(_wait_screenshot_diff)
    assert "in dir()" not in src, (
        "_wait_screenshot_diff must not use 'in dir()'; init diff_frac=None "
        "before the loop instead"
    )


def test_waits_module_uses_monotonic_clock():
    """Source-level guard: every deadline/elapsed/stability computation in
    the wait engine must stay on time.monotonic() — a wall-clock jump (NTP,
    suspend/resume) must never hang a wait or let it pass early."""
    import inspect
    import src.script.waits as waits_module

    src = inspect.getsource(waits_module)
    assert "time.time(" not in src, (
        "waits.py must use time.monotonic() for all duration math; "
        "time.time() is vulnerable to wall-clock jumps"
    )
