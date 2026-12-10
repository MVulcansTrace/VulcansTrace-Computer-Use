"""Tests for ``src/platform/display_contracts.py`` — typed display contracts."""
from __future__ import annotations

import pytest

from src.platform.display_contracts import (
    CoordinateReceipt,
    CoordinateSpace,
    DisplayMode,
    DisplayModel,
    DisplayOutput,
    DisplayTransform,
)


# ── DisplayMode ─────────────────────────────────────────────────────────


class TestDisplayMode:
    def test_construction(self):
        m = DisplayMode(width=1920, height=1080, refresh_hz=60.0, bit_depth=24)
        assert m.width == 1920
        assert m.refresh_hz == 60.0

    def test_round_trip(self):
        m = DisplayMode(width=2560, height=1440, refresh_hz=144.0, bit_depth=10)
        d = m.to_dict()
        assert d["width"] == 2560
        m2 = DisplayMode.from_dict(d)
        assert m2 == m

    def test_defaults(self):
        m = DisplayMode()
        assert m.width == 0
        assert m.scale if False else m.refresh_hz == 0.0


# ── DisplayOutput ───────────────────────────────────────────────────────


class TestDisplayOutput:
    def _make(self, **kw):
        defaults = dict(
            provider_id="DP-1", name="DP-1",
            logical_x=0, logical_y=0, logical_width=1920, logical_height=1080,
            physical_x=0, physical_y=0, physical_width=1920, physical_height=1080,
            scale=1.0, rotation=0, primary=True, enabled=True,
            mode=DisplayMode(width=1920, height=1080, refresh_hz=60.0),
            source="xrandr", generation=1,
        )
        defaults.update(kw)
        return DisplayOutput(**defaults)

    def test_construction(self):
        out = self._make()
        assert out.provider_id == "DP-1"
        assert out.primary

    def test_contains_point(self):
        out = self._make(physical_width=1920, physical_height=1080)
        assert out.contains_point(100, 200)
        assert out.contains_point(0, 0)
        assert out.contains_point(1919, 1079)
        assert not out.contains_point(1920, 1080)
        assert not out.contains_point(-1, -1)

    def test_physical_bounds(self):
        out = self._make(physical_x=-1920, physical_y=0)
        assert out.physical_bounds["left"] == -1920

    def test_round_trip(self):
        out = self._make()
        d = out.to_dict()
        out2 = DisplayOutput.from_dict(d)
        assert out2.provider_id == out.provider_id
        assert out2.mode.width == out.mode.width

    def test_negative_origin(self):
        out = self._make(physical_x=-1920, physical_y=0)
        assert out.contains_point(-1920, 0)
        assert out.contains_point(-1, 1079)
        assert not out.contains_point(0, 0)  # right edge of this output


# ── DisplayModel ────────────────────────────────────────────────────────


class TestDisplayModel:
    def _make_single(self):
        return DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="DP-1", name="DP-1",
                    physical_width=1920, physical_height=1080,
                    primary=True, source="xrandr",
                ),
            ),
            global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
            topology_generation=1,
        )

    def _make_dual(self):
        return DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="DP-1", name="DP-1",
                    physical_x=0, physical_width=1920, physical_height=1080,
                    primary=True, source="xrandr",
                ),
                DisplayOutput(
                    provider_id="HDMI-1", name="HDMI-1",
                    physical_x=1920, physical_width=1920, physical_height=1080,
                    primary=False, source="xrandr",
                ),
            ),
            global_bounds={"left": 0, "top": 0, "width": 3840, "height": 1080},
            topology_generation=1,
        )

    def test_output_at_single(self):
        model = self._make_single()
        out = model.output_at(500, 500)
        assert out is not None
        assert out.provider_id == "DP-1"

    def test_output_at_dual(self):
        model = self._make_dual()
        assert model.output_at(500, 500).provider_id == "DP-1"
        assert model.output_at(2000, 500).provider_id == "HDMI-1"
        assert model.output_at(5000, 500) is None

    def test_output_at_negative_origin(self):
        model = DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="DP-0", name="DP-0",
                    physical_x=-1920, physical_width=1920, physical_height=1080,
                    primary=False, source="xrandr",
                ),
                DisplayOutput(
                    provider_id="DP-1", name="DP-1",
                    physical_x=0, physical_width=1920, physical_height=1080,
                    primary=True, source="xrandr",
                ),
            ),
            global_bounds={"left": -1920, "top": 0, "width": 3840, "height": 1080},
        )
        assert model.output_at(-1000, 500).provider_id == "DP-0"
        assert model.output_at(500, 500).provider_id == "DP-1"

    def test_round_trip(self):
        model = self._make_dual()
        d = model.to_dict()
        model2 = DisplayModel.from_dict(d)
        assert len(model2.outputs) == 2
        assert model2.outputs[0].provider_id == "DP-1"
        assert model2.topology_generation == 1


# ── DisplayTransform ────────────────────────────────────────────────────


class TestDisplayTransform:
    def test_identity(self):
        tf = DisplayTransform()
        x, y = tf.transform_point(100, 200)
        assert x == 100
        assert y == 200

    def test_offset(self):
        tf = DisplayTransform(offset_x=1920, offset_y=0)
        x, y = tf.transform_point(100, 200)
        assert x == 2020
        assert y == 200

    def test_negative_offset(self):
        tf = DisplayTransform(offset_x=-1920, offset_y=0)
        x, y = tf.transform_point(100, 200)
        assert x == -1820

    def test_scale(self):
        tf = DisplayTransform(scale=1.5)
        x, y = tf.transform_point(100, 200)
        assert x == 150
        assert y == 300

    def test_offset_and_scale(self):
        tf = DisplayTransform(offset_x=1920, offset_y=1080, scale=2.0)
        x, y = tf.transform_point(50, 25)
        assert x == 1920 + 100
        assert y == 1080 + 50

    def test_rotation_180(self):
        tf = DisplayTransform(rotation=180)
        x, y = tf.transform_point(100, 200)
        assert x == -100
        assert y == -200

    def test_transform_bbox(self):
        tf = DisplayTransform(offset_x=1920, offset_y=0, scale=1.0)
        bbox = {"left": 100, "top": 50, "width": 200, "height": 100}
        result = tf.transform_bbox(bbox)
        assert result["left"] == 2020
        assert result["top"] == 50
        assert result["width"] == 200

    def test_transform_bbox_rotation_90(self):
        tf = DisplayTransform(rotation=90)
        bbox = {"left": 100, "top": 200, "width": 50, "height": 80}
        result = tf.transform_bbox(bbox)
        # After 90° rotation, width and height swap
        assert result["width"] == 80
        assert result["height"] == 50

    def test_to_dict(self):
        tf = DisplayTransform(
            source_space=CoordinateSpace.WINDOW_LOCAL,
            destination_space=CoordinateSpace.DESKTOP_GLOBAL,
            offset_x=100, offset_y=200,
        )
        d = tf.to_dict()
        assert d["source_space"] == "window_local"
        assert d["destination_space"] == "desktop_global"
        assert d["offset_x"] == 100


# ── CoordinateReceipt ───────────────────────────────────────────────────


class TestCoordinateReceipt:
    def test_construction(self):
        r = CoordinateReceipt(
            source_space=CoordinateSpace.WINDOW_LOCAL,
            destination_space=CoordinateSpace.DESKTOP_GLOBAL,
            source_point={"x": 100, "y": 200},
            resolved_point={"x": 2020, "y": 200},
            display_generation=1,
            output_id="DP-1",
            transform_path=["window_local → desktop_global"],
        )
        assert r.source_space == CoordinateSpace.WINDOW_LOCAL
        assert r.resolved_point["x"] == 2020

    def test_round_trip(self):
        r = CoordinateReceipt(
            source_space=CoordinateSpace.CAPTURE_FRAME,
            destination_space=CoordinateSpace.PHYSICAL_OUTPUT,
            source_point={"x": 10, "y": 20},
            resolved_point={"x": 30, "y": 40},
            display_generation=2,
            output_id="HDMI-1",
            scale=1.5,
            rounding_rule="floor",
        )
        d = r.to_dict()
        assert d["source_space"] == "capture_frame"
        r2 = CoordinateReceipt.from_dict(d)
        assert r2.source_space == CoordinateSpace.CAPTURE_FRAME
        assert r2.scale == 1.5
        assert r2.rounding_rule == "floor"


# ── CoordinateSpace enum ────────────────────────────────────────────────


class TestCoordinateSpace:
    def test_values(self):
        assert CoordinateSpace.CAPTURE_FRAME.value == "capture_frame"
        assert CoordinateSpace.DESKTOP_GLOBAL.value == "desktop_global"
        assert CoordinateSpace.WINDOW_LOCAL.value == "window_local"

    def test_from_string(self):
        assert CoordinateSpace("capture_frame") == CoordinateSpace.CAPTURE_FRAME
