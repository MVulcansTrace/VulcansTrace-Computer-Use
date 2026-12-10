"""Tests for safe_click_point and UnsafeClickPointError (visual hardening)."""

from __future__ import annotations

import pytest

from src.vision.ocr import UnsafeClickPointError, safe_click_point


class TestSafeClickPoint:
    def test_default_point_is_match_center(self):
        match = {
            "left": 100,
            "top": 50,
            "right": 220,
            "bottom": 90,
            "center_x": 160,
            "center_y": 70,
        }
        assert safe_click_point(match) == (160, 70)

    def test_offset_within_interior_honored(self):
        match = {
            "left": 100,
            "top": 50,
            "right": 220,
            "bottom": 90,
        }
        # Offset y=-15 moves 70 -> 55, which is safely inside [52, 88].
        assert safe_click_point(match, {"x": 0, "y": -15}) == (160, 55)

    def test_offset_outside_interior_clamped(self):
        match = {
            "left": 100,
            "top": 50,
            "right": 220,
            "bottom": 90,
        }
        # Large offsets are clamped to the safe interior [102, 218] x [52, 88].
        assert safe_click_point(match, {"x": 500, "y": -500}) == (218, 52)
        assert safe_click_point(match, {"x": -500, "y": 500}) == (102, 88)

    def test_container_used_when_containing_match(self):
        match = {
            "left": 100,
            "top": 50,
            "right": 220,
            "bottom": 90,
        }
        # Container c has bounds 90..230 x 30..130 -> center is (160, 80).
        container = {"left": 90, "top": 30, "right": 230, "bottom": 130}
        assert safe_click_point(match, container=container) == (160, 80)

        # Offset with container is applied relative to container center and clamped inside container interior.
        assert safe_click_point(match, {"x": 0, "y": -15}, container=container) == (160, 65)

    def test_container_width_height_format(self):
        match = {"left": 100, "top": 50, "right": 220, "bottom": 90}
        container = {"left": 90, "top": 30, "width": 140, "height": 100}
        assert safe_click_point(match, container=container) == (160, 80)

    def test_non_containing_container_ignored(self):
        match = {"left": 100, "top": 50, "right": 220, "bottom": 90}
        # Container does not contain match -> falls back to match box.
        container = {"left": 0, "top": 0, "right": 50, "bottom": 50}
        assert safe_click_point(match, container=container) == (160, 70)

    def test_refuse_tiny_box(self):
        tiny = {"left": 10, "top": 10, "right": 13, "bottom": 20}  # width = 3 < min_extent(4)
        with pytest.raises(UnsafeClickPointError, match="minimum extent"):
            _ = safe_click_point(tiny)

    def test_refuse_degenerate_box(self):
        inverted = {"left": 50, "top": 50, "right": 40, "bottom": 90}
        with pytest.raises(UnsafeClickPointError, match="degenerate"):
            _ = safe_click_point(inverted)

    def test_refuse_missing_bbox(self):
        missing = {"center_x": 10, "center_y": 20}
        with pytest.raises(UnsafeClickPointError, match="bounding box"):
            _ = safe_click_point(missing)

    def test_refuse_point_outside_frame(self):
        match = {"left": 100, "top": 50, "right": 220, "bottom": 90}
        with pytest.raises(UnsafeClickPointError, match="outside"):
            _ = safe_click_point(match, frame_size=(150, 100))  # match center x=160 >= 150
