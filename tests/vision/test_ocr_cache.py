"""Tests for OCR frame-dedupe cache."""

from __future__ import annotations

from unittest.mock import MagicMock
import numpy as np
import pytest
import time

from src.vision.ocr import clear_ocr_cache, list_text


@pytest.fixture(autouse=True)
def _clean_cache():
    clear_ocr_cache()
    yield
    clear_ocr_cache()


def test_ocr_frame_dedupe_cache_reuses_result_on_identical_frame(monkeypatch):
    """Calling list_text on the exact same frame array reuses the cached result without re-invoking engine."""
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    # Draw a simple pattern
    frame[20:40, 20:80] = 255

    engine_mock = MagicMock()
    # RapidOCR returns (results, elapse)
    engine_mock.return_value = (
        [
            [[[20, 20], [80, 20], [80, 40], [20, 40]], "SampleText", 0.95]
        ],
        0.01,
    )

    monkeypatch.setattr("src.vision.ocr._load_engine", lambda: engine_mock)

    # First call - cache miss
    first_res = list_text(frame, min_confidence=0.5)
    assert len(first_res) == 1
    assert first_res[0]["text"] == "SampleText"
    assert engine_mock.call_count == 1

    # Second call with identical frame - cache hit
    second_res = list_text(frame, min_confidence=0.5)
    assert len(second_res) == 1
    assert second_res[0]["text"] == "SampleText"
    assert engine_mock.call_count == 1  # Engine was NOT called again!

    # Result should be a deepcopy so mutating it doesn't taint cache
    second_res[0]["text"] = "Mutated"
    third_res = list_text(frame, min_confidence=0.5)
    assert third_res[0]["text"] == "SampleText"


def test_ocr_frame_dedupe_cache_misses_on_different_frame(monkeypatch):
    """Different frames produce different cache keys and invoke the engine."""
    frame1 = np.zeros((50, 50, 3), dtype=np.uint8)
    frame2 = np.ones((50, 50, 3), dtype=np.uint8) * 200

    engine_mock = MagicMock()
    engine_mock.return_value = ([], 0.01)
    monkeypatch.setattr("src.vision.ocr._load_engine", lambda: engine_mock)

    list_text(frame1)
    assert engine_mock.call_count == 1

    list_text(frame2)
    assert engine_mock.call_count == 2


def test_ocr_frame_dedupe_cache_binds_identical_bytes_to_geometry(monkeypatch):
    """Equal pixel bytes with different shapes must not share box geometry."""
    wide = np.zeros((10, 20, 3), dtype=np.uint8)
    tall = wide.reshape((20, 10, 3))
    assert wide.tobytes() == tall.tobytes()

    engine_mock = MagicMock(return_value=([], 0.01))
    monkeypatch.setattr("src.vision.ocr._load_engine", lambda: engine_mock)

    list_text(wide)
    list_text(tall)

    assert engine_mock.call_count == 2


def test_ocr_frame_dedupe_cache_binds_results_to_engine(monkeypatch):
    """Replacing the OCR engine must invalidate otherwise identical frames."""
    frame = np.zeros((20, 20, 3), dtype=np.uint8)
    first_engine = MagicMock(return_value=([], 0.01))
    second_engine = MagicMock(return_value=([], 0.01))
    engines = iter((first_engine, second_engine))
    monkeypatch.setattr("src.vision.ocr._load_engine", lambda: next(engines))

    list_text(frame)
    list_text(frame)

    assert first_engine.call_count == 1
    assert second_engine.call_count == 1


def test_ocr_timing_reports_only_measured_phases_and_cache_hits(monkeypatch):
    frame = np.zeros((40, 80, 3), dtype=np.uint8)

    def recognize(_frame):
        time.sleep(0.01)
        return (
            [[[[1, 2], [20, 2], [20, 12], [1, 12]], "Timed", 0.9]],
            0.01,
        )

    engine = MagicMock(side_effect=recognize)
    monkeypatch.setattr("src.vision.ocr._load_engine", lambda: engine)

    miss_timing = {}
    hit_timing = {}
    assert list_text(frame, timing=miss_timing)[0]["text"] == "Timed"
    assert list_text(frame, timing=hit_timing)[0]["text"] == "Timed"

    assert miss_timing["cache_hit"] is False
    assert miss_timing["engine_calls"] == 1
    assert miss_timing["engine_ms"] >= 5.0
    assert miss_timing["prep_ms"] >= 0.0
    assert miss_timing["postprocess_ms"] >= 0.0
    assert "nms_ms" not in miss_timing
    assert hit_timing["cache_hit"] is True
    assert hit_timing["engine_calls"] == 0
    assert hit_timing["engine_ms"] == 0.0
    assert engine.call_count == 1
