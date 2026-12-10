"""Vision module: template matching for tree-less UIs.

When the UI tree is empty (canvas apps, games, Electron without a11y),
fall back to pixel-based template matching. Not a VLM — just OpenCV.

Usage from backends:

    from ..vision import find_visual
    match = find_visual("templates/scan_button.png", confidence=0.8)
    if match:
        click_at(match["center_x"], match["center_y"])

Script syntax:

    {
        "type": "click",
        "visual": "templates/scan_button.png",
        "confidence": 0.85,
        "region": {"left": 0, "top": 0, "width": 800, "height": 200}
    }

The "visual" field is tried after all tree-based selectors fail. It's
the last tier in the cascade: automation_id → name → role → bbox → visual.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional


def find_visual(
    template_path: str,
    confidence: float = 0.8,
    region: Optional[Dict[str, int]] = None,
    screenshot=None,
    multiscale: bool = False,
) -> Optional[Dict[str, Any]]:
    """Find a template image on screen.

    Args:
        template_path: Path to the template image file.
        confidence: Minimum match confidence (0.0–1.0).
        region: Optional search region {left, top, width, height}.
        screenshot: Optional pre-captured screenshot (numpy array).
                    If None, captures a fresh screenshot.
        multiscale: Search at multiple scales [0.8–1.2] for DPI tolerance.

    Returns:
        Match dict with left/top/right/bottom/width/height/center_x/
        center_y/confidence, or None if no match.
    """
    from .providers import proposal_to_match

    capture = None
    if screenshot is None:
        capture_result = _capture_screen_result()
        screenshot = capture_result.frame
        capture = capture_result.to_dict()
    frame_origin = (capture or {}).get("frame_origin") or {"x": 0, "y": 0}
    search_region = (
        {
            **region,
            "left": int(region["left"]) - int(frame_origin.get("x", 0)),
            "top": int(region["top"]) - int(frame_origin.get("y", 0)),
        }
        if capture and isinstance(region, dict)
        else region
    )

    provider = _legacy_template_provider(
        template_path,
        confidence=confidence,
        region=search_region,
        multiscale=multiscale,
        match_all=False,
    )
    proposals = provider.propose(screenshot, display_generation=0)
    if not proposals:
        return None
    best = max(proposals, key=lambda proposal: proposal.confidence)
    match = proposal_to_match(best)
    if capture:
        x_offset = int(frame_origin.get("x", 0))
        y_offset = int(frame_origin.get("y", 0))
        for key in ("left", "right", "center_x"):
            match[key] = int(match[key]) + x_offset
        for key in ("top", "bottom", "center_y"):
            match[key] = int(match[key]) + y_offset
    if capture:
        match["capture"] = capture
    return match


def _legacy_template_provider(
    template_path: str,
    *,
    confidence: float,
    region: Optional[Dict[str, int]],
    multiscale: bool,
    match_all: bool,
):
    """Ad-hoc one-entry registry for the legacy bare-path --visual API.

    Bare paths route through the hash-pinned registry and the
    contract provider; matching itself is unchanged (template.py).
    ``display_generation=0`` marks proposals from this legacy path as
    topology-unaware — the generation gate only trusts proposals
    from the fused pipeline.
    """
    from .providers import TemplateRegistryProvider
    from .templates import TemplateRegistry

    registry = TemplateRegistry()
    registry.add(template_path)
    return TemplateRegistryProvider(
        registry,
        confidence=confidence,
        region=region,
        multiscale=multiscale,
        match_all=match_all,
    )


def find_visual_in(
    template_path: str,
    screenshot,
    confidence: float = 0.8,
    region: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Any]]:
    """Find a template in a specific screenshot (no auto-capture)."""
    return find_visual(
        template_path, confidence=confidence, region=region, screenshot=screenshot
    )


def _capture_screen_result(window_id: Optional[str] = None):
    """Capture through the shared provider broker and retain its receipt."""
    from ..platform.capture_broker import CaptureBroker

    return CaptureBroker(window_id=window_id).capture_window(window_id=window_id)


def _capture_screen(window_id: Optional[str] = None):
    """Capture through the shared provider broker and return its frame."""
    return _capture_screen_result(window_id).frame


def _capture_screen_xwd(window_id: Optional[str] = None, retries: int = 2):
    """Capture a window via xwd + convert.

    Args:
        window_id: Optional X11 window id. If provided it is used directly;
            otherwise the active/focused VulcansTrace window is discovered.
        retries: Number of times to retry on transient X errors.

    Returns:
        A BGR numpy array suitable for OpenCV.

    Raises:
        RuntimeError if xwd or convert are unavailable or capture fails.
    """
    import io
    import re
    import subprocess
    import time

    try:
        import cv2
        import numpy as np
    except ImportError:
        raise RuntimeError("Need opencv-python + numpy for xwd fallback")

    def _find_window_id() -> str:
        """Find a usable X11 window id for capture.

        xdotool search frequently hangs or returns stale ids on WSLg,
        so prefer xwininfo -root -tree which is synchronous and reliable.
        """
        # Strategy 1: xwininfo tree, look for a titled VulcansTrace window
        try:
            tree = subprocess.check_output(
                ["xwininfo", "-root", "-tree"],
                text=True,
                timeout=5,
            )
            for line in tree.splitlines():
                if '"VulcansTrace"' in line:
                    # line format: 0x60000f "VulcansTrace": (...) ...
                    match = re.match(r"\s*(0x[0-9a-fA-F]+)", line)
                    if match:
                        return match.group(1)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # Strategy 2: xdotool active window
        try:
            return subprocess.check_output(
                ["xdotool", "getactivewindow"],
                text=True,
                timeout=5,
            ).strip()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass

        # Strategy 3: xdotool search (may hang on WSLg; use short timeout)
        try:
            return subprocess.check_output(
                ["xdotool", "search", "--name", "VulcansTrace"],
                text=True,
                timeout=5,
            ).strip().splitlines()[0]
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, IndexError):
            pass

        raise RuntimeError("xwd fallback: no usable window found")

    def _xwd_single(wid: str):
        """Capture one window and return PNG bytes or raise."""
        xwd_proc = subprocess.Popen(
            ["xwd", "-id", wid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            convert_proc = subprocess.run(
                ["convert", "xwd:-", "png:-"],
                stdin=xwd_proc.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                "xwd fallback needs xwd and ImageMagick convert: "
                "apt install x11-apps imagemagick"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("xwd fallback: convert timed out") from exc
        finally:
            try:
                xwd_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                xwd_proc.kill()
                try:
                    xwd_proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass

        if convert_proc.returncode != 0:
            err_text = (
                (xwd_proc.stderr.read() if xwd_proc.stderr else b"").decode("utf-8", errors="ignore")
                + convert_proc.stderr.decode("utf-8", errors="ignore")
            )
            raise RuntimeError(f"xwd fallback: convert failed: {err_text}")

        png_data = convert_proc.stdout
        if not png_data or png_data.startswith(b"\x00"):
            raise RuntimeError("xwd fallback: convert produced no image")
        return png_data

    wid = window_id
    last_error = None
    for attempt in range(retries + 1):
        if wid is None or attempt > 0:
            try:
                wid = _find_window_id()
            except RuntimeError as exc:
                last_error = exc
                time.sleep(0.05 * (attempt + 1))
                continue

        try:
            png_data = _xwd_single(wid)
            buf = np.frombuffer(png_data, dtype=np.uint8)
            frame = cv2.imdecode(buf, cv2.IMREAD_COLOR)
            if frame is None:
                raise RuntimeError("xwd fallback: failed to decode captured image")
            return frame
        except RuntimeError as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(0.05 * (attempt + 1))
                wid = None  # force re-discovery on next attempt

    raise last_error or RuntimeError("xwd fallback: capture failed")


def crop_template(
    screenshot,
    bbox: Dict[str, int],
    output_path: str,
    padding: int = 0,
    control_bbox: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """Crop a region from a screenshot and save it as a template image.

    Used by the discover command to auto-generate templates from
    known UI tree controls. The AI gets pre-made templates that
    it can later use as visual selectors.

    Refuses zero-variance/low-information crops (uniform color patches
    match spuriously) and returns full crop provenance — the source
    frame's content digest and size, the crop bbox, the capture scale,
    and the quality metrics — so the caller can register the template
    with lineage or audit it for staleness later.

    Args:
        screenshot: Numpy array of the full screen (BGR).
        bbox: Dict with left/top/width/height or left/top/right/bottom.
        output_path: Where to save the template PNG.
        padding: Extra pixels around the crop (for context).
        control_bbox: The UI-tree control box the crop was derived from
            (left/top/width/height). When given, the returned ``scale`` is
            crop size over control size — evidence of any resolution
            mismatch between frame and tree coordinates.

    Returns:
        Provenance dict: path, sha256, source_frame_sha256,
        source_frame_size, bbox, scale, quality.

    Raises:
        ValueError: the crop is too small or low-information.
    """
    try:
        import cv2
    except ImportError:
        raise RuntimeError("Need opencv-python for crop_template")
    from .contracts import hash_frame
    from .templates import check_template_quality
    import hashlib

    # Normalize bbox to left/top/right/bottom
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

    # Add padding, clamped to screen bounds
    h, w = screenshot.shape[:2]
    x1 = max(0, left - padding)
    y1 = max(0, top - padding)
    x2 = min(w, right + padding)
    y2 = min(h, bottom + padding)

    crop = screenshot[y1:y2, x1:x2]
    name = Path(output_path).stem
    quality = check_template_quality(crop, name=name)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    cv2.imwrite(output_path, crop)

    scale = 1.0
    if control_bbox and int(control_bbox.get("width", 0) or 0) > 0:
        scale = (x2 - x1) / float(control_bbox["width"])

    return {
        "path": str(output_path),
        "sha256": hashlib.sha256(Path(output_path).read_bytes()).hexdigest(),
        "source_frame_sha256": hash_frame(screenshot),
        "source_frame_size": {"width": int(w), "height": int(h)},
        "bbox": {"left": int(x1), "top": int(y1), "width": int(x2 - x1), "height": int(y2 - y1)},
        "scale": round(float(scale), 4),
        "quality": quality,
    }
