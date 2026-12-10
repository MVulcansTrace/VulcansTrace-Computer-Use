"""Tests for ``src/platform/topology_guard.py`` — stale topology detection."""
from __future__ import annotations

import pytest

from src.platform.display_contracts import DisplayModel, DisplayOutput
from src.platform.topology_guard import TopologyGuard


def _model(generation: int, source: str = "xrandr") -> DisplayModel:
    return DisplayModel(
        outputs=(
            DisplayOutput(provider_id="DP-1", physical_width=1920, physical_height=1080),
        ),
        global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
        topology_generation=generation,
        source=source,
    )


class TestTopologyGuard:
    def test_initial_state(self):
        guard = TopologyGuard()
        assert guard.generation == 0
        assert not guard.stale
        assert guard.change_count == 0

    def test_first_update_sets_generation(self):
        guard = TopologyGuard()
        changed = guard.update(_model(1))
        assert changed
        assert guard.generation == 1
        assert guard.stale

    def test_same_generation_no_change(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        changed = guard.update(_model(1))
        assert not changed
        assert not guard.stale

    def test_generation_bump_detected(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        changed = guard.update(_model(2))
        assert changed
        assert guard.stale
        assert guard.change_count == 2  # initial + bump

    def test_clear_stale(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        assert guard.stale
        guard.clear_stale()
        assert not guard.stale

    def test_check_coordinate_valid(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        assert guard.check_coordinate(1)

    def test_check_coordinate_stale_generation(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        guard.update(_model(2))
        # Coordinate from generation 1 is now stale
        assert not guard.check_coordinate(1)
        # Coordinate from generation 2 is valid
        assert guard.check_coordinate(2)

    def test_check_coordinate_while_stale(self):
        """Stale flag doesn't invalidate current-generation coordinates.

        The stale flag signals 'topology changed, re-observe advisable'.
        Coordinates at the current generation are still technically valid.
        """
        guard = TopologyGuard()
        guard.update(_model(1))
        # stale is True, not cleared
        assert guard.stale
        assert guard.check_coordinate(1)  # current gen is still valid

    def test_change_reasons_recorded(self):
        guard = TopologyGuard()
        guard.update(_model(1, "xrandr"))
        guard.clear_stale()
        guard.update(_model(2, "mss"))
        assert len(guard.change_reasons) == 2
        assert "xrandr" in guard.change_reasons[0]
        assert "mss" in guard.change_reasons[1]

    def test_status_dict(self):
        guard = TopologyGuard()
        guard.update(_model(3, "xrandr"))
        status = guard.status()
        assert status["generation"] == 3
        assert status["stale"] is True
        assert status["change_count"] == 1
        assert status["last_source"] == "xrandr"

    def test_multiple_changes(self):
        guard = TopologyGuard()
        for gen in [1, 2, 3, 4]:
            guard.update(_model(gen))
            guard.clear_stale()
        assert guard.change_count == 4
        assert guard.generation == 4

    def test_future_generation_refused(self):
        """A future receipt means the guard is behind and is unsafe."""
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        assert not guard.check_coordinate(5)

    def test_geometry_change_without_provider_bump_is_detected(self):
        guard = TopologyGuard()
        guard.update(_model(1))
        guard.clear_stale()
        changed_geometry = DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="DP-1",
                    physical_x=-1920,
                    physical_width=1920,
                    physical_height=1080,
                ),
            ),
            global_bounds={"left": -1920, "top": 0, "width": 1920, "height": 1080},
            topology_generation=1,
            source="xrandr",
        )

        assert guard.update(changed_geometry)
        assert guard.generation == 2
        assert not guard.check_coordinate(1)
