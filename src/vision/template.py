"""Template matching engine.

Uses OpenCV's matchTemplate with TM_CCOEFF_NORMED for confidence-scored
pixel matching. Supports multi-scale search and region restriction.

This is the "locateOnScreen" tier — the last resort when the UI tree
doesn't expose controls. Not a VLM, just pixel matching.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import cv2
    import numpy as np
    _HAS_CV2 = True
except ImportError:
    _HAS_CV2 = False
    cv2 = None
    np = None


def _ensure_cv2():
    if not _HAS_CV2:
        raise RuntimeError(
            "OpenCV not installed. Run: pip install opencv-python-headless"
        )


def load_template(path: str) -> "np.ndarray":
    """Load a template image from disk. Converts to BGR if needed."""
    _ensure_cv2()
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Template not found: {path}")

    img = cv2.imread(str(p), cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError(f"Could not load image: {path}")
    return img


def find_template(
    template: "np.ndarray",
    screenshot: "np.ndarray",
    confidence: float = 0.8,
    region: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, int]]:
    """Find the best match of template in screenshot.

    Args:
        template: Template image (BGR numpy array).
        screenshot: Screenshot to search in (BGR numpy array).
        confidence: Minimum match confidence (0.0–1.0). Default 0.8.
        region: Optional dict with left/top/width/height to restrict search.

    Returns:
        Dict with left/top/right/bottom/width/height/center/confidence,
        or None if no match above threshold.
    """
    _ensure_cv2()

    search, x_offset, y_offset = _crop_to_region(screenshot, region)

    th, tw = template.shape[:2]
    sh, sw = search.shape[:2]

    # Template can't be larger than the search area
    if th > sh or tw > sw:
        return None

    # Run matchTemplate
    result = cv2.matchTemplate(search, template, cv2.TM_CCOEFF_NORMED)
    _, max_val, _, max_loc = cv2.minMaxLoc(result)

    if max_val < confidence:
        return None

    # Compute absolute coordinates
    abs_x = max_loc[0] + x_offset
    abs_y = max_loc[1] + y_offset

    return {
        "left": abs_x,
        "top": abs_y,
        "right": abs_x + tw,
        "bottom": abs_y + th,
        "width": tw,
        "height": th,
        "center_x": abs_x + tw // 2,
        "center_y": abs_y + th // 2,
        "confidence": float(max_val),
    }


def find_all_templates(
    template: "np.ndarray",
    screenshot: "np.ndarray",
    confidence: float = 0.8,
    region: Optional[Dict[str, int]] = None,
    max_results: int = 50,
) -> List[Dict[str, int]]:
    """Find all matches of template in screenshot above confidence.

    Uses non-maximum suppression to avoid overlapping matches.

    Args:
        template: Template image (BGR numpy array).
        screenshot: Screenshot to search in (BGR numpy array).
        confidence: Minimum match confidence.
        region: Optional search region.
        max_results: Maximum number of results to return.

    Returns:
        List of match dicts (see find_template), sorted by confidence descending.
    """
    _ensure_cv2()

    search, x_offset, y_offset = _crop_to_region(screenshot, region)

    th, tw = template.shape[:2]
    sh, sw = search.shape[:2]

    if th > sh or tw > sw:
        return []

    result = cv2.matchTemplate(search, template, cv2.TM_CCOEFF_NORMED)

    # Find all locations above threshold
    ys, xs = np.where(result >= confidence)
    if len(ys) == 0:
        return []

    # Build list of (x, y, confidence)
    candidates = []
    for y, x in zip(ys, xs):
        candidates.append({
            "left": int(x) + x_offset,
            "top": int(y) + y_offset,
            "right": int(x) + x_offset + tw,
            "bottom": int(y) + y_offset + th,
            "width": tw,
            "height": th,
            "center_x": int(x) + x_offset + tw // 2,
            "center_y": int(y) + y_offset + th // 2,
            "confidence": float(result[y, x]),
        })

    # Non-maximum suppression: remove overlapping matches
    # Sort by confidence descending
    candidates.sort(key=lambda c: c["confidence"], reverse=True)

    # Greedy NMS: keep the best, remove anything overlapping >50%
    kept = []
    for c in candidates:
        overlaps = False
        for k in kept:
            iou = _intersection_over_union(c, k)
            if iou > 0.3:
                overlaps = True
                break
        if not overlaps:
            kept.append(c)
            if len(kept) >= max_results:
                break

    return kept


def find_template_multiscale(
    template: "np.ndarray",
    screenshot: "np.ndarray",
    confidence: float = 0.8,
    scales: Optional[List[float]] = None,
    region: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Any]]:
    """Find a template at multiple scales.

    Useful when the app's DPI or zoom level differs from when the
    template was captured. Searches at [0.8, 0.9, 1.0, 1.1, 1.2] by default.

    Returns the best match across all scales, with an extra "scale" field.
    """
    _ensure_cv2()

    if scales is None:
        scales = [0.8, 0.9, 1.0, 1.1, 1.2]

    best_match = None
    best_conf = -1.0

    th, tw = template.shape[:2]

    for scale in scales:
        if scale == 1.0:
            scaled = template
        else:
            new_w = max(1, int(tw * scale))
            new_h = max(1, int(th * scale))
            scaled = cv2.resize(template, (new_w, new_h), interpolation=cv2.INTER_AREA)

        match = find_template(scaled, screenshot, confidence=confidence, region=region)
        if match and match["confidence"] > best_conf:
            best_conf = match["confidence"]
            best_match = match
            best_match["scale"] = scale

    return best_match


def _intersection_over_union(a: Dict, b: Dict) -> float:
    """IoU between two bbox dicts."""
    ix1 = max(a["left"], b["left"])
    iy1 = max(a["top"], b["top"])
    ix2 = min(a["right"], b["right"])
    iy2 = min(a["bottom"], b["bottom"])

    if ix2 <= ix1 or iy2 <= iy1:
        return 0.0

    intersection = (ix2 - ix1) * (iy2 - iy1)
    area_a = a["width"] * a["height"]
    area_b = b["width"] * b["height"]
    union = area_a + area_b - intersection

    if union <= 0:
        return 0.0

    return intersection / union


def _crop_to_region(
    screenshot: "np.ndarray",
    region: Optional[Dict[str, int]],
) -> Tuple["np.ndarray", int, int]:
    """Return a region crop plus x/y offsets, clamped to the screenshot."""
    if not region:
        return screenshot, 0, 0

    img_h, img_w = screenshot.shape[:2]
    left = max(0, min(int(region.get("left", 0)), max(0, img_w - 1)))
    top = max(0, min(int(region.get("top", 0)), max(0, img_h - 1)))

    if "right" in region and "bottom" in region:
        right = int(region["right"])
        bottom = int(region["bottom"])
    else:
        right = left + int(region.get("width", img_w - left))
        bottom = top + int(region.get("height", img_h - top))

    right = max(left, min(right, img_w))
    bottom = max(top, min(bottom, img_h))
    return screenshot[top:bottom, left:right], left, top
