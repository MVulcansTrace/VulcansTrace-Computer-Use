"""Overlay rendering: cursor highlight + mask regions.

Applied to each frame before encoding. Pure numpy — no external deps
beyond what mss already pulls in.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple


def draw_cursor_highlight(
    frame,
    x: int,
    y: int,
    radius: int = 12,
    color: Tuple[int, int, int] = (0, 255, 255),
    thickness: int = 2,
) -> None:
    """Draw a colored circle at (x, y) — in-place on the frame.

    Uses cv2 if available (anti-aliased, clean), falls back to numpy
    circle drawing (pixelated but functional).
    """
    try:
        import cv2
        cv2.circle(frame, (x, y), radius, color, thickness)
        # Inner dot
        cv2.circle(frame, (x, y), 2, color, -1)
    except ImportError:
        _numpy_circle(frame, x, y, radius, color)


def _numpy_circle(frame, cx: int, cy: int, radius: int, color) -> None:
    """Fallback circle drawing without OpenCV."""
    import numpy as np
    h, w = frame.shape[:2]
    yy, xx = np.ogrid[:h, :w]
    mask = (xx - cx) ** 2 + (yy - cy) ** 2 <= radius ** 2
    ring = (xx - cx) ** 2 + (yy - cy) ** 2 <= (radius - 2) ** 2
    mask = mask & ~ring  # hollow ring
    frame[mask] = color


def draw_mouse_pointer(
    frame,
    x: int,
    y: int,
    color: Tuple[int, int, int] = (0, 255, 255),
    clicking: bool = False,
) -> None:
    """Draw a classic arrow mouse pointer at (x, y) — in-place on the frame.

    The tip of the arrow is at (x, y) so it points exactly where a click
    will land. A dark shadow/outline is drawn first so the pointer remains
    visible on both light and dark backgrounds.
    """
    try:
        import cv2
    except ImportError:
        # Minimal fallback: small cross
        _numpy_line(frame, x - 6, y, x + 6, y, color)
        _numpy_line(frame, x, y - 6, x, y + 6, color)
        return

    import numpy as np

    h, w = frame.shape[:2]
    if not (0 <= x < w and 0 <= y < h):
        return

    # Larger arrow shape relative to tip (x, y)
    def _pts(ox: int, oy: int):
        return np.array(
            [
                (x + ox, y + oy),
                (x + ox + 12, y + oy + 32),
                (x + ox + 5, y + oy + 26),
                (x + ox - 10, y + oy + 40),
                (x + ox - 5, y + oy + 20),
            ],
            dtype=np.int32,
        )

    # Drop shadow / outline
    cv2.fillPoly(frame, [_pts(2, 2)], (0, 0, 0))
    # Main pointer
    cv2.fillPoly(frame, [_pts(0, 0)], color)
    # Inner highlight line for crispness
    cv2.polylines(frame, [_pts(0, 0)], True, (255, 255, 255), 1)

    if clicking:
        cv2.circle(frame, (x, y), 10, (0, 0, 255), 2)
        cv2.circle(frame, (x, y), 3, (0, 0, 255), -1)


def _numpy_line(frame, x1: int, y1: int, x2: int, y2: int, color) -> None:
    """Simple Bresenham-ish line fallback without OpenCV."""
    import numpy as np
    dx = abs(x2 - x1)
    dy = abs(y2 - y1)
    sx = 1 if x1 < x2 else -1
    sy = 1 if y1 < y2 else -1
    err = dx - dy
    h, w = frame.shape[:2]
    while True:
        if 0 <= x1 < w and 0 <= y1 < h:
            frame[y1, x1] = color
        if x1 == x2 and y1 == y2:
            break
        e2 = 2 * err
        if e2 > -dy:
            err -= dy
            x1 += sx
        if e2 < dx:
            err += dx
            y1 += sy


def apply_masks(
    frame,
    masks: List[Tuple[int, int, int, int]],
    fill: Tuple[int, int, int] = (0, 0, 0),
) -> None:
    """Black out rectangular regions on the frame. In-place.

    Each mask is (left, top, right, bottom) in pixel coords.
    Used to hide passwords, PII, etc.
    """
    for left, top, right, bottom in masks:
        if right <= left or bottom <= top:
            continue
        left = max(0, left)
        top = max(0, top)
        right = min(frame.shape[1], right)
        bottom = min(frame.shape[0], bottom)
        frame[top:bottom, left:right] = fill


def draw_segment_label(
    frame,
    label: str,
    position: str = "top-left",
    color: Tuple[int, int, int] = (255, 255, 255),
    bg: Tuple[int, int, int] = (0, 0, 128),
) -> None:
    """Draw a segment label banner on the frame."""
    try:
        import cv2
        h, w = frame.shape[:2]
        font = cv2.FONT_HERSHEY_SIMPLEX
        scale = 0.6
        thickness = 1
        (text_w, text_h), baseline = cv2.getTextSize(label, font, scale, thickness)

        margin = 10
        if position == "top-left":
            x, y = margin, margin + text_h
        elif position == "bottom-left":
            x, y = margin, h - margin
        else:
            x, y = margin, margin + text_h

        # Background rectangle
        cv2.rectangle(
            frame,
            (x - 4, y - text_h - 4),
            (x + text_w + 4, y + baseline + 4),
            bg, -1,
        )
        cv2.putText(frame, label, (x, y), font, scale, color, thickness, cv2.LINE_AA)
    except ImportError:
        pass  # without cv2, skip label


def draw_match_box(
    frame,
    bbox: Dict[str, int],
    color: Tuple[int, int, int] = (0, 255, 0),
    label: str = "",
    thickness: int = 2,
) -> None:
    """Draw a rectangle around a matched template region.

    `bbox` may be {left, top, right, bottom} or {left, top, width, height}.
    In-place on the frame.
    """
    try:
        import cv2
    except ImportError:
        _numpy_rectangle(frame, bbox, color)
        return

    if "width" in bbox and "height" in bbox:
        left = bbox["left"]
        top = bbox["top"]
        right = left + bbox["width"]
        bottom = top + bbox["height"]
    else:
        left = bbox["left"]
        top = bbox["top"]
        right = bbox["right"]
        bottom = bbox["bottom"]

    h, w = frame.shape[:2]
    left = max(0, left)
    top = max(0, top)
    right = min(w, right)
    bottom = min(h, bottom)

    cv2.rectangle(frame, (left, top), (right, bottom), color, thickness)

    if label:
        font = cv2.FONT_HERSHEY_SIMPLEX
        scale = 0.5
        txt_thickness = 1
        (text_w, text_h), baseline = cv2.getTextSize(label, font, scale, txt_thickness)
        # Draw label background above the box
        bg_y1 = max(0, top - text_h - baseline - 4)
        bg_y2 = max(text_h + baseline + 4, top)
        cv2.rectangle(frame, (left, bg_y1), (left + text_w + 8, bg_y2), color, -1)
        cv2.putText(
            frame, label, (left + 4, bg_y2 - baseline - 2),
            font, scale, (255, 255, 255), txt_thickness, cv2.LINE_AA,
        )


def draw_click_marker(
    frame,
    x: int,
    y: int,
    color: Tuple[int, int, int] = (0, 0, 255),
    label: str = "",
    radius: int = 12,
    thickness: int = 2,
) -> None:
    """Draw a crosshair + circle at a click coordinate. In-place."""
    try:
        import cv2
    except ImportError:
        _numpy_circle(frame, x, y, radius, color)
        return

    h, w = frame.shape[:2]
    if not (0 <= x < w and 0 <= y < h):
        return

    cv2.circle(frame, (x, y), radius, color, thickness)
    cv2.circle(frame, (x, y), 3, color, -1)
    # Crosshair lines
    cv2.line(frame, (max(0, x - radius - 4), y), (min(w, x + radius + 4), y), color, 1)
    cv2.line(frame, (x, max(0, y - radius - 4)), (x, min(h, y + radius + 4)), color, 1)

    if label:
        font = cv2.FONT_HERSHEY_SIMPLEX
        scale = 0.5
        txt_thickness = 1
        (text_w, text_h), baseline = cv2.getTextSize(label, font, scale, txt_thickness)
        bg_y1 = max(0, y - radius - text_h - baseline - 8)
        bg_y2 = y - radius - 4 if y - radius - 4 > text_h + baseline else y + radius + text_h + baseline + 8
        if bg_y2 <= h:
            cv2.rectangle(frame, (x, bg_y1), (x + text_w + 8, bg_y2), color, -1)
            cv2.putText(
                frame, label, (x + 4, bg_y2 - baseline - 2),
                font, scale, (255, 255, 255), txt_thickness, cv2.LINE_AA,
            )


def draw_text_marker(
    frame,
    text: str,
    position: str = "top-left",
    color: Tuple[int, int, int] = (255, 255, 255),
    bg: Tuple[int, int, int] = (0, 0, 128),
) -> None:
    """Draw a small text banner on the frame."""
    try:
        import cv2
    except ImportError:
        return

    h, w = frame.shape[:2]
    font = cv2.FONT_HERSHEY_SIMPLEX
    scale = 0.5
    thickness = 1
    (text_w, text_h), baseline = cv2.getTextSize(text, font, scale, thickness)
    margin = 10

    if position == "top-left":
        x, y = margin, margin + text_h
    elif position == "top-right":
        x, y = w - text_w - margin, margin + text_h
    elif position == "bottom-left":
        x, y = margin, h - margin
    elif position == "bottom-right":
        x, y = w - text_w - margin, h - margin
    else:
        x, y = margin, margin + text_h

    cv2.rectangle(
        frame,
        (x - 4, y - text_h - 4),
        (x + text_w + 4, y + baseline + 4),
        bg, -1,
    )
    cv2.putText(frame, text, (x, y), font, scale, color, thickness, cv2.LINE_AA)


def _numpy_rectangle(frame, bbox: Dict[str, int], color) -> None:
    """Fallback rectangle drawing without OpenCV."""
    import numpy as np

    if "width" in bbox and "height" in bbox:
        left = bbox["left"]
        top = bbox["top"]
        right = left + bbox["width"]
        bottom = top + bbox["height"]
    else:
        left = bbox["left"]
        top = bbox["top"]
        right = bbox["right"]
        bottom = bbox["bottom"]

    h, w = frame.shape[:2]
    left = max(0, left)
    top = max(0, top)
    right = min(w, right)
    bottom = min(h, bottom)

    # Top and bottom edges
    frame[top, left:right] = color
    frame[bottom - 1, left:right] = color
    # Left and right edges
    frame[top:bottom, left] = color
    frame[top:bottom, right - 1] = color


def get_cursor_pos() -> Tuple[int, int]:
    """Get current mouse cursor position.

    Tries `pyautogui` first, then falls back to `xdotool getmouselocation`
    on Linux so the overlay works without installing extra Python packages.
    """
    try:
        import pyautogui
        return pyautogui.position()
    except Exception:
        pass

    try:
        import shutil
        import subprocess
        if shutil.which("xdotool"):
            output = subprocess.check_output(
                ["xdotool", "getmouselocation", "--shell"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            x = y = 0
            for line in output.splitlines():
                if line.startswith("X="):
                    x = int(line[2:])
                elif line.startswith("Y="):
                    y = int(line[2:])
            return (x, y)
    except Exception:
        pass

    return (0, 0)
