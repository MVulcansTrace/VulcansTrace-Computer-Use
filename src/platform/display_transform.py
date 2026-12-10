"""Centralized coordinate transformations.

All production coordinate arithmetic — capture-frame ↔ desktop-global,
window-local ↔ desktop-global, scale/rotation conversions — goes through
this module. No production input or visual path performs ad hoc
``+ origin`` arithmetic outside this layer.

Each transform produces a :class:`~src.platform.display_contracts.CoordinateReceipt`
that carries the source/destination space, transform path, display generation,
and rounding rule — enough metadata to audit *why* a point landed where it did.
"""
from __future__ import annotations

import math
from typing import Any, Dict, Optional

from .display_contracts import (
    CoordinateReceipt,
    CoordinateSpace,
    DisplayModel,
    DisplayOutput,
    DisplayTransform,
)


# ── Transform factories ─────────────────────────────────────────────────


def frame_to_desktop(
    frame_origin: Optional[Dict[str, int]],
    *,
    generation: int = 0,
) -> DisplayTransform:
    """Transform from capture-frame pixels to desktop-global coordinates.

    Adds the frame origin (the screen position of frame pixel 0,0).
    """
    ox = float(frame_origin.get("x", 0)) if frame_origin else 0.0
    oy = float(frame_origin.get("y", 0)) if frame_origin else 0.0
    return DisplayTransform(
        source_space=CoordinateSpace.CAPTURE_FRAME,
        destination_space=CoordinateSpace.DESKTOP_GLOBAL,
        offset_x=ox,
        offset_y=oy,
    )


def desktop_to_frame(
    frame_origin: Optional[Dict[str, int]],
    *,
    generation: int = 0,
) -> DisplayTransform:
    """Transform from desktop-global to capture-frame pixels.

    Subtracts the frame origin. This is the inverse of :func:`frame_to_desktop`.
    """
    ox = float(frame_origin.get("x", 0)) if frame_origin else 0.0
    oy = float(frame_origin.get("y", 0)) if frame_origin else 0.0
    return DisplayTransform(
        source_space=CoordinateSpace.DESKTOP_GLOBAL,
        destination_space=CoordinateSpace.CAPTURE_FRAME,
        offset_x=-ox,
        offset_y=-oy,
    )


def window_to_desktop(
    window_origin: Optional[Dict[str, int]],
) -> DisplayTransform:
    """Transform from window-local pixels to desktop-global coordinates.

    Adds the window's screen position.
    """
    ox = float(window_origin.get("x", 0)) if window_origin else 0.0
    oy = float(window_origin.get("y", 0)) if window_origin else 0.0
    return DisplayTransform(
        source_space=CoordinateSpace.WINDOW_LOCAL,
        destination_space=CoordinateSpace.DESKTOP_GLOBAL,
        offset_x=ox,
        offset_y=oy,
    )


def desktop_to_logical(
    output: Optional[DisplayOutput],
) -> DisplayTransform:
    """Transform from desktop-global physical pixels to logical (DIP) coordinates.

    Applies the exact inverse of :func:`logical_to_desktop`, including the
    output's logical and physical origins and rotation.
    """
    if output is None:
        return DisplayTransform(
            source_space=CoordinateSpace.DESKTOP_GLOBAL,
            destination_space=CoordinateSpace.LOGICAL,
        )
    forward = logical_to_desktop(output)
    inverse_rotation = (-forward.rotation) % 360
    inverse_scale = 1.0 / forward.scale
    rox, roy = _rotate_point(
        forward.offset_x,
        forward.offset_y,
        inverse_rotation,
    )
    return DisplayTransform(
        source_space=CoordinateSpace.DESKTOP_GLOBAL,
        destination_space=CoordinateSpace.LOGICAL,
        offset_x=-rox * inverse_scale,
        offset_y=-roy * inverse_scale,
        scale=inverse_scale,
        rotation=inverse_rotation,
        output_id=output.provider_id,
    )


def logical_to_desktop(
    output: Optional[DisplayOutput],
) -> DisplayTransform:
    """Transform from logical (DIP) to desktop-global physical pixels.

    Maps global compositor coordinates into the selected output's physical
    rectangle.  Scaling occurs around the output origin, not desktop (0, 0).
    """
    if output is None:
        return DisplayTransform(
            source_space=CoordinateSpace.LOGICAL,
            destination_space=CoordinateSpace.DESKTOP_GLOBAL,
        )
    scale = output.scale if output.scale > 0 else 1.0
    rotation = output.rotation % 360
    correction_x, correction_y = _rotation_correction(output, scale, rotation)
    logical_origin_x, logical_origin_y = _rotate_point(
        output.logical_x * scale,
        output.logical_y * scale,
        rotation,
    )
    return DisplayTransform(
        source_space=CoordinateSpace.LOGICAL,
        destination_space=CoordinateSpace.DESKTOP_GLOBAL,
        offset_x=output.physical_x + correction_x - logical_origin_x,
        offset_y=output.physical_y + correction_y - logical_origin_y,
        scale=scale,
        rotation=rotation,
        output_id=output.provider_id,
    )


def _rotate_point(x: float, y: float, rotation: int) -> tuple[float, float]:
    if rotation == 90:
        return -y, x
    if rotation == 180:
        return -x, -y
    if rotation == 270:
        return y, -x
    return x, y


def _rotation_correction(
    output: DisplayOutput,
    scale: float,
    rotation: int,
) -> tuple[float, float]:
    physical_width = float(output.physical_width)
    physical_height = float(output.physical_height)
    if not physical_width:
        logical_axis = output.logical_height if rotation in (90, 270) else output.logical_width
        physical_width = float(logical_axis) * scale
    if not physical_height:
        logical_axis = output.logical_width if rotation in (90, 270) else output.logical_height
        physical_height = float(logical_axis) * scale
    if rotation == 90:
        return physical_width, 0.0
    if rotation == 180:
        return physical_width, physical_height
    if rotation == 270:
        return 0.0, physical_height
    return 0.0, 0.0


# ── Transform application (returns receipts) ────────────────────────────


def transform_point(
    tf: DisplayTransform,
    x: float,
    y: float,
    *,
    generation: int = 0,
    rounding: str = "round",
) -> CoordinateReceipt:
    """Apply a transform to one point, returning a coordinate receipt."""
    rx, ry = tf.transform_point(x, y)
    return CoordinateReceipt(
        source_space=tf.source_space,
        destination_space=tf.destination_space,
        source_point={"x": float(x), "y": float(y)},
        resolved_point={"x": rx, "y": ry},
        display_generation=generation,
        output_id=tf.output_id,
        scale=tf.scale,
        rotation=tf.rotation,
        rounding_rule=rounding,
        transform_path=[f"{tf.source_space.value} → {tf.destination_space.value}"],
    )


def transform_bbox(
    tf: DisplayTransform,
    bbox: Dict[str, int],
    *,
    generation: int = 0,
    rounding: str = "round",
) -> CoordinateReceipt:
    """Apply a transform to a bbox, returning a coordinate receipt."""
    result = tf.transform_bbox(bbox)
    return CoordinateReceipt(
        source_space=tf.source_space,
        destination_space=tf.destination_space,
        source_point={
            "x": float(bbox.get("left", 0)),
            "y": float(bbox.get("top", 0)),
        },
        resolved_region=result,
        display_generation=generation,
        output_id=tf.output_id,
        scale=tf.scale,
        rotation=tf.rotation,
        rounding_rule=rounding,
        transform_path=[f"{tf.source_space.value} → {tf.destination_space.value}"],
    )


# ── Convenience: one-shot conversions ───────────────────────────────────


def window_point_to_desktop(
    x: float,
    y: float,
    window_origin: Optional[Dict[str, int]],
) -> CoordinateReceipt:
    """Convert a window-local point to desktop-global in one call."""
    return transform_point(
        window_to_desktop(window_origin),
        x, y,
    )


# ── Inverse round-trip test helper ──────────────────────────────────────


def round_trip_point(
    x: float,
    y: float,
    forward: DisplayTransform,
    reverse: DisplayTransform,
) -> tuple[float, float]:
    """Apply forward then reverse transform and return the result.

    Used by tests to verify transform pairs are exact inverses.
    """
    fx, fy = forward.transform_point(x, y)
    rx, ry = reverse.transform_point(fx, fy)
    return rx, ry
