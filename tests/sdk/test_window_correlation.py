from __future__ import annotations

import cv2
import numpy as np
import pytest

from src.sdk.window_correlation import (
    WindowCorrelationError,
    correlate_window_frames,
)


def _write_pair(tmp_path, *, duplicate=False):
    rng = np.random.default_rng(7)
    frame = rng.integers(0, 256, size=(18, 24, 3), dtype=np.uint8)
    desktop = np.zeros((64, 96, 3), dtype=np.uint8)
    desktop[20:38, 10:34] = frame
    if duplicate:
        desktop[40:58, 60:84] = frame
    wslg = tmp_path / "wslg.png"
    windows = tmp_path / "windows.png"
    assert cv2.imwrite(str(wslg), frame)
    assert cv2.imwrite(str(windows), desktop)
    return wslg, windows


def test_exact_current_frame_is_unique_at_reported_origin(tmp_path):
    wslg, windows = _write_pair(tmp_path)

    receipt = correlate_window_frames(
        str(wslg),
        str(windows),
        {"x": 10, "y": 20, "width": 24, "height": 18},
    )

    assert receipt["matched"] is True
    assert receipt["match_origin"] == {"x": 10, "y": 20}
    assert receipt["exact_match_count"] == 1
    assert receipt["normalized_sqdiff"] <= 1e-6


def test_frame_at_wrong_reported_origin_is_refused(tmp_path):
    wslg, windows = _write_pair(tmp_path)

    with pytest.raises(WindowCorrelationError, match="reported screen origin"):
        correlate_window_frames(
            str(wslg),
            str(windows),
            {"x": 11, "y": 20, "width": 24, "height": 18},
        )


def test_duplicate_exact_frame_is_ambiguous(tmp_path):
    wslg, windows = _write_pair(tmp_path, duplicate=True)

    with pytest.raises(WindowCorrelationError, match="ambiguous"):
        correlate_window_frames(
            str(wslg),
            str(windows),
            {"x": 10, "y": 20, "width": 24, "height": 18},
        )


def test_symlink_capture_is_refused(tmp_path):
    wslg, windows = _write_pair(tmp_path)
    link = tmp_path / "wslg-link.png"
    link.symlink_to(wslg)

    with pytest.raises(WindowCorrelationError, match="symbolic"):
        correlate_window_frames(
            str(link),
            str(windows),
            {"x": 10, "y": 20, "width": 24, "height": 18},
        )
