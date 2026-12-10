"""Fail-closed current-frame correlation for WSLg and native HWND surfaces."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, Mapping


class WindowCorrelationError(RuntimeError):
    """The two native identities could not be proven to show one surface."""


_WINDOWS_PATH = re.compile(r"^([A-Za-z]):[\\/](.*)$")


def windows_path_to_wsl(value: str) -> Path:
    """Translate an exact Windows artifact path through WSL's path authority."""
    if not isinstance(value, str) or not value:
        raise WindowCorrelationError("capture path must be a non-empty string")
    direct = Path(value)
    if direct.is_file():
        if direct.is_symlink():
            raise WindowCorrelationError("capture paths must not be symbolic links")
        return direct.resolve()
    if not _WINDOWS_PATH.match(value):
        raise WindowCorrelationError(f"capture path is not reachable from WSL: {value!r}")
    try:
        translated = subprocess.run(
            ["wslpath", "-u", value],
            check=True,
            capture_output=True,
            text=True,
            timeout=5.0,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise WindowCorrelationError(
            f"cannot translate Windows capture path: {value!r}"
        ) from exc
    path = Path(translated)
    if not path.is_file():
        raise WindowCorrelationError(
            f"translated Windows capture does not exist: {translated!r}"
        )
    if path.is_symlink():
        raise WindowCorrelationError("capture paths must not be symbolic links")
    return path.resolve()


def correlate_window_frames(
    wslg_screenshot: str,
    windows_screenshot: str,
    expected_geometry: Mapping[str, Any],
) -> Dict[str, Any]:
    """Require the WSLg frame to occur once, exactly, at its reported origin."""
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise WindowCorrelationError(
            "window correlation requires OpenCV and NumPy"
        ) from exc

    raw_wslg_path = Path(wslg_screenshot).expanduser()
    if raw_wslg_path.is_symlink():
        raise WindowCorrelationError("capture paths must not be symbolic links")
    wslg_path = raw_wslg_path.resolve(strict=True)
    windows_path = windows_path_to_wsl(windows_screenshot)
    wslg_frame = cv2.imread(str(wslg_path), cv2.IMREAD_COLOR)
    windows_frame = cv2.imread(str(windows_path), cv2.IMREAD_COLOR)
    if wslg_frame is None or windows_frame is None:
        raise WindowCorrelationError("one or both correlation captures are unreadable")
    if wslg_frame.ndim != 3 or windows_frame.ndim != 3:
        raise WindowCorrelationError("correlation captures must be color images")

    wh, ww = wslg_frame.shape[:2]
    fh, fw = windows_frame.shape[:2]
    try:
        x = int(expected_geometry["x"])
        y = int(expected_geometry["y"])
        width = int(expected_geometry["width"])
        height = int(expected_geometry["height"])
    except (KeyError, TypeError, ValueError) as exc:
        raise WindowCorrelationError("WSLg geometry is incomplete") from exc
    if (width, height) != (ww, wh):
        raise WindowCorrelationError(
            "WSLg capture dimensions disagree with its native geometry"
        )
    if x < 0 or y < 0 or x + ww > fw or y + wh > fh:
        raise WindowCorrelationError(
            "WSLg geometry falls outside the Windows capture coordinate space"
        )
    expected_crop = windows_frame[y : y + wh, x : x + ww]
    if not np.array_equal(expected_crop, wslg_frame):
        raise WindowCorrelationError(
            "the candidate HWND does not contain the exact current WSLg frame "
            "at its reported screen origin"
        )

    scores = cv2.matchTemplate(
        windows_frame, wslg_frame, cv2.TM_SQDIFF_NORMED
    )
    min_score, _, min_location, _ = cv2.minMaxLoc(scores)
    exact_count = int(np.count_nonzero(scores <= 1e-6))
    if min_location != (x, y) or min_score > 1e-6 or exact_count != 1:
        raise WindowCorrelationError(
            "the WSLg frame match is absent, displaced, or ambiguous"
        )

    wslg_bytes = wslg_path.read_bytes()
    windows_bytes = windows_path.read_bytes()
    return {
        "matched": True,
        "authority": "unique-exact-current-frame-match",
        "match_origin": {"x": x, "y": y},
        "match_size": {"width": ww, "height": wh},
        "windows_frame_size": {"width": fw, "height": fh},
        "normalized_sqdiff": float(min_score),
        "exact_match_count": exact_count,
        "wslg_frame_sha256": hashlib.sha256(wslg_bytes).hexdigest(),
        "windows_frame_sha256": hashlib.sha256(windows_bytes).hexdigest(),
        "current_frame_only": True,
    }
