"""Tests for ``src/platform/display_transform.py`` — central transform layer.

Covers the topology matrix: single display, multi-display,
negative origins, mixed DPI, fractional scaling, rotation, round-trip exactness.
"""
from __future__ import annotations

import pytest

from src.platform.display_contracts import (
    CoordinateReceipt,
    CoordinateSpace,
    DisplayModel,
    DisplayOutput,
    DisplayTransform,
)
from src.platform.display_transform import (
    desktop_to_frame,
    desktop_to_logical,
    frame_to_desktop,
    logical_to_desktop,
    round_trip_point,
    transform_bbox,
    transform_point,
    window_point_to_desktop,
    window_to_desktop,
)


# ── Basic transform factories ──────────────────────────────────────────


class TestTransformFactories:
    def test_frame_to_desktop(self):
        tf = frame_to_desktop({"x": 100, "y": 200})
        assert tf.source_space == CoordinateSpace.CAPTURE_FRAME
        assert tf.destination_space == CoordinateSpace.DESKTOP_GLOBAL
        assert tf.offset_x == 100
        assert tf.offset_y == 200

    def test_desktop_to_frame_inverse(self):
        tf = desktop_to_frame({"x": 100, "y": 200})
        assert tf.offset_x == -100
        assert tf.offset_y == -200

    def test_window_to_desktop(self):
        tf = window_to_desktop({"x": 50, "y": 60})
        assert tf.offset_x == 50

    def test_desktop_to_logical_scale(self):
        out = DisplayOutput(provider_id="DP-1", scale=1.5)
        tf = desktop_to_logical(out)
        assert abs(tf.scale - (1.0 / 1.5)) < 0.001

    def test_logical_to_desktop_scale(self):
        out = DisplayOutput(provider_id="DP-1", scale=2.0)
        tf = logical_to_desktop(out)
        assert tf.scale == 2.0

    def test_none_frame_origin(self):
        tf = frame_to_desktop(None)
        assert tf.offset_x == 0
        assert tf.offset_y == 0


# ── transform_point ────────────────────────────────────────────────────


class TestTransformPoint:
    def test_returns_receipt(self):
        tf = frame_to_desktop({"x": 100, "y": 200})
        receipt = transform_point(tf, 50, 60, generation=1)
        assert isinstance(receipt, CoordinateReceipt)
        assert receipt.source_space == CoordinateSpace.CAPTURE_FRAME
        assert receipt.destination_space == CoordinateSpace.DESKTOP_GLOBAL
        assert receipt.resolved_point["x"] == 150
        assert receipt.resolved_point["y"] == 260
        assert receipt.display_generation == 1

    def test_receipt_has_source_point(self):
        tf = window_to_desktop({"x": 10, "y": 20})
        receipt = transform_point(tf, 5, 15)
        assert receipt.source_point == {"x": 5.0, "y": 15.0}

    def test_receipt_has_transform_path(self):
        tf = frame_to_desktop({"x": 0, "y": 0})
        receipt = transform_point(tf, 0, 0)
        assert len(receipt.transform_path) == 1
        assert "capture_frame" in receipt.transform_path[0]
        assert "desktop_global" in receipt.transform_path[0]


# ── transform_bbox ─────────────────────────────────────────────────────


class TestTransformBbox:
    def test_frame_bbox_to_desktop(self):
        tf = frame_to_desktop({"x": 100, "y": 200})
        bbox = {"left": 50, "top": 60, "width": 100, "height": 80}
        receipt = transform_bbox(tf, bbox, generation=2)
        assert receipt.resolved_region["left"] == 150
        assert receipt.resolved_region["top"] == 260
        assert receipt.resolved_region["width"] == 100
        assert receipt.display_generation == 2


# ── Convenience one-shots ──────────────────────────────────────────────


class TestOneShots:
    def test_window_point_to_desktop(self):
        receipt = window_point_to_desktop(30, 40, {"x": 500, "y": 300})
        assert receipt.resolved_point["x"] == 530
        assert receipt.resolved_point["y"] == 340


# ── Topology matrix: round-trip exactness ──────────────────────────────


class TestTopologyMatrix:
    """Pure transformation tests for every topology."""

    def test_single_display_round_trip(self):
        """Scale 1.0, origin 0,0 — the baseline."""
        origin = {"x": 0, "y": 0}
        fwd = frame_to_desktop(origin)
        rev = desktop_to_frame(origin)
        for x, y in [(0, 0), (100, 200), (1919, 1079)]:
            rx, ry = round_trip_point(x, y, fwd, rev)
            assert abs(rx - x) < 0.001
            assert abs(ry - y) < 0.001

    def test_multi_display_side_by_side(self):
        """Two outputs at x=0 and x=1920."""
        origin_left = {"x": 0, "y": 0}
        origin_right = {"x": 1920, "y": 0}
        for origin in [origin_left, origin_right]:
            fwd = frame_to_desktop(origin)
            rev = desktop_to_frame(origin)
            rx, ry = round_trip_point(500, 500, fwd, rev)
            assert abs(rx - 500) < 0.001

    def test_negative_origin_left(self):
        """Output at x=-1920 — negative origin."""
        origin = {"x": -1920, "y": 0}
        fwd = frame_to_desktop(origin)
        rev = desktop_to_frame(origin)
        # A point at frame (100, 200) should be at desktop (-1820, 200)
        receipt = transform_point(fwd, 100, 200)
        assert receipt.resolved_point["x"] == -1820
        rx, ry = round_trip_point(100, 200, fwd, rev)
        assert abs(rx - 100) < 0.001

    def test_negative_origin_top(self):
        """Output at y=-1080."""
        origin = {"x": 0, "y": -1080}
        fwd = frame_to_desktop(origin)
        receipt = transform_point(fwd, 100, 200)
        assert receipt.resolved_point["y"] == -880

    def test_mixed_dpi(self):
        """Output A scale 1.0, output B scale 1.5."""
        out_a = DisplayOutput(provider_id="A", scale=1.0)
        out_b = DisplayOutput(provider_id="B", scale=1.5)
        # Logical → desktop for each
        tf_a = logical_to_desktop(out_a)
        tf_b = logical_to_desktop(out_b)
        # 100 logical DIPs = 100 physical on A, 150 on B
        assert tf_a.transform_point(100, 100) == (100, 100)
        assert tf_b.transform_point(100, 100) == (150, 150)

    def test_fractional_scaling(self):
        """Scales 1.25, 1.5, 1.75."""
        for scale in [1.25, 1.5, 1.75]:
            out = DisplayOutput(provider_id="test", scale=scale)
            fwd = logical_to_desktop(out)
            rev = desktop_to_logical(out)
            rx, ry = round_trip_point(100, 200, fwd, rev)
            assert abs(rx - 100) < 0.01
            assert abs(ry - 200) < 0.01

    def test_mixed_dpi_uses_output_origins(self):
        """Scaling is local to the output, not global desktop zero."""
        out = DisplayOutput(
            provider_id="right",
            logical_x=1920,
            logical_y=-100,
            logical_width=1280,
            logical_height=960,
            physical_x=1920,
            physical_y=-150,
            physical_width=1920,
            physical_height=1440,
            scale=1.5,
        )
        forward = logical_to_desktop(out)
        reverse = desktop_to_logical(out)

        assert forward.transform_point(1920, -100) == (1920.0, -150.0)
        assert forward.transform_point(2020, 0) == (2070.0, 0.0)
        rx, ry = round_trip_point(2020, 0, forward, reverse)
        assert abs(rx - 2020) < 0.001
        assert abs(ry) < 0.001

    def test_negative_origin_fractional_scale(self):
        out = DisplayOutput(
            provider_id="left",
            logical_x=-1536,
            logical_y=0,
            logical_width=1536,
            logical_height=864,
            physical_x=-1920,
            physical_y=0,
            physical_width=1920,
            physical_height=1080,
            scale=1.25,
        )
        forward = logical_to_desktop(out)
        reverse = desktop_to_logical(out)

        assert forward.transform_point(-1536, 0) == (-1920.0, 0.0)
        rx, ry = round_trip_point(-1200, 400, forward, reverse)
        assert abs(rx + 1200) < 0.001
        assert abs(ry - 400) < 0.001

    def test_rotated_output_round_trip_and_bbox(self):
        out = DisplayOutput(
            provider_id="portrait",
            logical_x=0,
            logical_y=0,
            logical_width=1080,
            logical_height=1920,
            physical_x=1920,
            physical_y=0,
            physical_width=1920,
            physical_height=1080,
            scale=1.0,
            rotation=90,
        )
        forward = logical_to_desktop(out)
        reverse = desktop_to_logical(out)
        rx, ry = round_trip_point(100, 200, forward, reverse)
        assert abs(rx - 100) < 0.001
        assert abs(ry - 200) < 0.001

        region = forward.transform_bbox(
            {"left": 100, "top": 200, "width": 300, "height": 50}
        )
        assert region["width"] == 50
        assert region["height"] == 300

    def test_rotation_180(self):
        """180° rotation: (x, y) → (-x, -y)."""
        tf = DisplayTransform(rotation=180)
        x, y = tf.transform_point(100, 200)
        assert x == -100
        assert y == -200

    def test_rotation_90_270(self):
        """90° and 270° rotation."""
        tf90 = DisplayTransform(rotation=90)
        x, y = tf90.transform_point(100, 200)
        # 90° CW: (x, y) → (-y, x)
        assert x == -200
        assert y == 100

        tf270 = DisplayTransform(rotation=270)
        x, y = tf270.transform_point(100, 200)
        # 270° CW: (x, y) → (y, -x)
        assert x == 200
        assert y == -100

    def test_offset_scale_combined(self):
        """Window at (1920, 0) on a 1.5× scaled output."""
        tf = DisplayTransform(offset_x=1920, offset_y=0, scale=1.5)
        x, y = tf.transform_point(100, 200)
        assert x == 1920 + 150
        assert y == 300

    def test_window_spanning_outputs(self):
        """Window center is on output B but part is on output A."""
        # The transform doesn't care about spanning — it just applies offset.
        # The point is: the transform produces the correct desktop coord.
        origin = {"x": 1500, "y": 0}  # window starts at x=1500
        receipt = window_point_to_desktop(500, 300, origin)
        assert receipt.resolved_point["x"] == 2000  # past the 1920 boundary

    def test_partially_offscreen_window(self):
        """Window partially off-screen — negative window-local coords."""
        origin = {"x": -100, "y": 0}
        receipt = window_point_to_desktop(50, 50, origin)
        assert receipt.resolved_point["x"] == -50  # still negative = off-screen left

    def test_mirrored_outputs(self):
        """Two outputs mirroring the same source share identical bounds.

        Both outputs occupy the same desktop region; a desktop-global point
        resolves inside both, and the desktop→physical mapping is identical
        on each (same offset, same scale). ``output_at`` deterministically
        returns the first matching (primary) output.
        """
        common = dict(
            logical_x=0, logical_y=0, logical_width=1920, logical_height=1080,
            physical_x=0, physical_y=0, physical_width=1920, physical_height=1080,
            scale=1.0,
        )
        primary = DisplayOutput(provider_id="HDMI-1", primary=True, **common)
        mirror = DisplayOutput(provider_id="DP-1", primary=False, **common)
        model = DisplayModel(
            outputs=(primary, mirror),
            global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
            topology_generation=1,
            source="xrandr",
        )

        hit = model.output_at(500, 400)
        assert hit is primary  # deterministic: first match wins
        assert mirror.contains_point(500, 400)  # mirror covers the same point

        # A desktop point maps to the same physical point on both outputs.
        for out in (primary, mirror):
            tf = desktop_to_logical(out)
            x, y = tf.transform_point(500, 400)
            assert (x, y) == (500.0, 400.0)

        # Mirroring does not double the desktop's global bounds.
        assert model.global_bounds["width"] == 1920
