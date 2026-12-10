"""Tests for the recording pipeline.

Tests the encoder with synthetic frames — no mss/display required.
Validates that frames → MP4 → segments manifest works end-to-end.
"""

import os
import time
import tempfile
import queue

import pytest
import numpy as np

from src.record import EncoderThread, Recorder
from src.record.capture import CaptureThread


# ── Fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def tmp_mp4(tmp_path):
    """Provide a temporary MP4 output path."""
    return str(tmp_path / "test.mp4")


@pytest.fixture
def encoder_factory(tmp_path):
    """Factory: creates an EncoderThread, caller must .start()/.stop()."""
    def _make(name="test.mp4", **kwargs):
        path = str(tmp_path / name)
        fq = kwargs.pop("frame_queue", queue.Queue(maxsize=100))
        enc = EncoderThread(fq, path, fps=10.0, cursor_highlight=False, segment_labels=False, **kwargs)
        return enc, fq, path
    return _make


# ── Tests ─────────────────────────────────────────────────────────────

def test_encoder_writes_mp4(encoder_factory):
    """Encoder should produce a non-empty MP4 from synthetic frames."""
    encoder, frame_queue, output_path = encoder_factory("basic.mp4")

    encoder.start()

    # Push 30 synthetic frames (a red square that moves)
    for i in range(30):
        frame = np.zeros((200, 300, 3), dtype=np.uint8)
        x = i * 10
        frame[80:120, x:x+40, 2] = 255  # red square moving right
        frame_queue.put(frame)
        time.sleep(0.05)

    encoder.stop()
    encoder.join(timeout=10)

    assert os.path.exists(output_path), "MP4 file not created"
    assert os.path.getsize(output_path) > 0, "MP4 file is empty"
    assert encoder.error is None, f"Encoder error: {encoder.error}"
    assert encoder.frame_count == 30, f"Expected 30 frames, got {encoder.frame_count}"


def test_encoder_with_segments(encoder_factory):
    """Encoder should track segments as frames are written."""
    encoder, frame_queue, output_path = encoder_factory("segmented.mp4")

    encoder.start()

    # Segment 1: 10 frames
    encoder.set_segment("segment_one")
    for i in range(10):
        frame = np.zeros((100, 100, 3), dtype=np.uint8)
        frame[:, :, 0] = 255  # blue
        frame_queue.put(frame)
        time.sleep(0.02)

    # Segment 2: 10 frames
    encoder.set_segment("segment_two")
    for i in range(10):
        frame = np.zeros((100, 100, 3), dtype=np.uint8)
        frame[:, :, 1] = 255  # green
        frame_queue.put(frame)
        time.sleep(0.02)

    encoder.stop()
    encoder.join(timeout=10)

    assert len(encoder.segments) >= 2, f"Expected >= 2 segments, got {len(encoder.segments)}"
    labels = [s["label"] for s in encoder.segments]
    assert "segment_one" in labels, f"Missing segment_one in {labels}"
    assert "segment_two" in labels, f"Missing segment_two in {labels}"


def test_overlay_masks():
    """apply_masks should black out specified regions."""
    from src.record.overlay import apply_masks

    frame = np.full((100, 100, 3), 128, dtype=np.uint8)
    apply_masks(frame, [(10, 10, 50, 50)])

    assert (frame[10:50, 10:50] == 0).all(), "Masked region not blacked out"
    assert frame[0, 0, 0] == 128, "Non-masked region was modified"


def test_overlay_cursor_highlight():
    """draw_cursor_highlight should draw at the specified position."""
    from src.record.overlay import draw_cursor_highlight

    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    draw_cursor_highlight(frame, 50, 50, radius=5, color=(0, 255, 255), thickness=2)

    assert frame[50, 50].sum() > 0 or frame[48, 50].sum() > 0, "Cursor highlight not drawn"


def test_recorder_full_lifecycle(encoder_factory):
    """Recorder should start, capture frames, segment, stop cleanly.

    Since we can't use mss in headless WSL, we push synthetic frames
    directly to the queue and test the encoder + segment pipeline.
    """
    encoder, frame_queue, output_path = encoder_factory("lifecycle.mp4")
    encoder._segment_labels = True  # enable for this test

    encoder.start()
    time.sleep(0.1)

    encoder.set_segment("action_click")
    for i in range(5):
        frame = np.zeros((100, 100, 3), dtype=np.uint8)
        frame_queue.put(frame)
        time.sleep(0.05)

    encoder.set_segment("action_type")
    for i in range(5):
        frame = np.full((100, 100, 3), 255, dtype=np.uint8)
        frame_queue.put(frame)
        time.sleep(0.05)

    encoder.set_segment(None)
    encoder.stop()
    encoder.join(timeout=10)

    assert os.path.exists(output_path)
    assert os.path.getsize(output_path) > 0
    assert len(encoder.segments) >= 2


def test_recording_normalizes_numeric_x11_window_ids(tmp_path):
    """subprocess argv must receive the X11 id as text, not a Python int."""
    recorder = Recorder(output_path=str(tmp_path / "capture.mp4"), window_id=42)
    capture = CaptureThread(queue.Queue(), window_id=42)

    assert recorder.window_id == "42"
    assert capture.window_id == "42"

    recorder.set_window_id(84)
    capture.set_window_id(84)
    assert recorder.window_id == "84"
    assert capture.window_id == "84"


# ── Regression: mask JSON validation at CLI boundary ──────────────────

def test_validate_masks_accepts_valid():
    """Well-formed masks pass through unchanged."""
    from src.cli import _validate_masks

    valid = [[10, 10, 50, 50], [60, 70, 80, 90]]
    result = _validate_masks(valid)
    assert result == valid


def test_validate_masks_accepts_tuples():
    """apply_masks already accepts tuples; the validator should too."""
    from src.cli import _validate_masks

    result = _validate_masks([(1, 2, 3, 4)])
    assert result == [(1, 2, 3, 4)]


def test_validate_masks_rejects_non_list_top_level():
    from src.cli import _validate_masks

    for bad in ({"foo": 1}, "not-a-list", 42):
        with pytest.raises(ValueError, match="top-level must be a list"):
            _validate_masks(bad)


def test_validate_masks_rejects_inner_non_sequence():
    from src.cli import _validate_masks

    with pytest.raises(ValueError, match="mask #0 must be a list"):
        _validate_masks([42])


def test_validate_masks_rejects_wrong_arity():
    """The original bug: [[10, 10, 50]] has 3 elements, would crash
    apply_masks with a confusing unpack error. Now caught at the CLI
    boundary with a clear message."""
    from src.cli import _validate_masks

    with pytest.raises(ValueError, match="mask #0 must have 4 elements"):
        _validate_masks([[10, 10, 50]])

    with pytest.raises(ValueError, match="mask #1 must have 4 elements"):
        _validate_masks([[1, 2, 3, 4], [5, 5, 5, 5, 5]])


def test_validate_masks_rejects_non_int_coords():
    from src.cli import _validate_masks

    with pytest.raises(ValueError, match="coord 1 must be int"):
        _validate_masks([[10, "ten", 50, 50]])

    with pytest.raises(ValueError, match="coord 2 must be int"):
        _validate_masks([[10, 10, 3.5, 50]])


def test_validate_masks_rejects_booleans():
    """Python's bool is a subclass of int, but True/False in pixel coords
    is almost certainly a JSON mistake. Reject explicitly."""
    from src.cli import _validate_masks

    with pytest.raises(ValueError, match="coord 0 must be int"):
        _validate_masks([[True, 10, 50, 50]])


def test_cmd_run_closes_trace_logger_on_invalid_masks(monkeypatch, tmp_path):
    """Invalid --masks exits early but should still close the trace logger."""
    import argparse
    from src import cli
    from src.script.jsonl import TraceLogger

    closed = {"count": 0}
    original_close = TraceLogger.close

    def counting_close(self):
        closed["count"] += 1
        return original_close(self)

    monkeypatch.setattr(TraceLogger, "close", counting_close)

    script = tmp_path / "script.json"
    script.write_text('{"actions": [{"type": "wait", "seconds": 0}]}', encoding="utf-8")

    rc = cli.cmd_run(argparse.Namespace(
        script=str(script),
        trace=str(tmp_path / "trace.jsonl"),
        dry_run=False,
        video=str(tmp_path / "out.mp4"),
        fps=15.0,
        masks="{not json",
        no_cursor=False,
        cursor_style="pointer",
        no_labels=False,
        startup_delay=0.0,
    ))

    assert rc == 1
    assert closed["count"] == 1
