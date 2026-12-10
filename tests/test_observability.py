"""Tests for visual observability features.

Covers overlay drawing, visual_probe action, and pixel-based wait conditions.
No real UI or backend required.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from src.record.overlay import draw_click_marker, draw_match_box, draw_text_marker
from src.observability import build_target_candidates, capture_state_bundle, render_agent_brief, suggest_from_trace
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.script.waits import run_waits


# ── Overlay helpers ────────────────────────────────────────────────────

def test_draw_click_marker_changes_pixels():
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    draw_click_marker(frame, 50, 50)
    assert frame[50, 50].any() > 0


def test_draw_match_box_changes_pixels():
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    draw_match_box(frame, {"left": 10, "top": 10, "width": 20, "height": 20})
    # Edge pixels should be non-zero
    assert frame[10, 15].any() > 0
    assert frame[15, 10].any() > 0


def test_draw_text_marker_changes_pixels():
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    draw_text_marker(frame, "hello", position="top-left")
    assert frame[10:30, 10:60].any() > 0


def test_draw_match_box_supports_ltrb_bbox():
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    draw_match_box(frame, {"left": 10, "top": 10, "right": 30, "bottom": 30})
    assert frame[10, 15].any() > 0


# ── Visual wait conditions ─────────────────────────────────────────────

@pytest.fixture
def mock_backend():
    b = MagicMock()
    b.screenshot_region.return_value = np.zeros((100, 100, 3), dtype=np.uint8)
    return b


def _make_template_match():
    return {
        "left": 10,
        "top": 10,
        "right": 30,
        "bottom": 30,
        "width": 20,
        "height": 20,
        "center_x": 20,
        "center_y": 20,
        "confidence": 0.95,
    }


def test_wait_visual_appear_passes_when_found(mock_backend):
    with patch("src.vision.find_visual", return_value=_make_template_match()):
        results = run_waits(
            [{"condition": "visual_appear", "visual": "tpl.png", "timeout": 0.5}],
            mock_backend,
        )
    assert len(results) == 1
    assert results[0].passed is True
    assert results[0].evidence.get("center_x") == 20


def test_wait_visual_appear_fails_when_missing(mock_backend):
    with patch("src.vision.find_visual", return_value=None):
        results = run_waits(
            [{"condition": "visual_appear", "visual": "tpl.png", "timeout": 0.2, "poll_interval": 0.05}],
            mock_backend,
        )
    assert len(results) == 1
    assert results[0].passed is False
    assert results[0].evidence.get("reason") == "timeout"


def test_wait_visual_disappear_passes_when_gone(mock_backend):
    with patch("src.vision.find_visual", return_value=None):
        results = run_waits(
            [{"condition": "visual_disappear", "visual": "tpl.png", "timeout": 0.2, "poll_interval": 0.05}],
            mock_backend,
        )
    assert len(results) == 1
    assert results[0].passed is True


def test_wait_visual_disappear_fails_when_still_present(mock_backend):
    with patch("src.vision.find_visual", return_value=_make_template_match()):
        results = run_waits(
            [{"condition": "visual_disappear", "visual": "tpl.png", "timeout": 0.2, "poll_interval": 0.05}],
            mock_backend,
        )
    assert len(results) == 1
    assert results[0].passed is False


def test_wait_visual_stable_passes_when_unchanged(mock_backend):
    # Two identical screenshots in a row should register as stable.
    same = np.zeros((100, 100, 3), dtype=np.uint8)
    mock_backend.screenshot_region.return_value = same
    results = run_waits(
        [{"condition": "visual_stable", "duration": 0.05, "timeout": 0.3, "poll_interval": 0.04}],
        mock_backend,
    )
    assert len(results) == 1
    assert results[0].passed is True


def test_wait_visual_stable_fails_when_always_changing(mock_backend):
    # Returning a new random frame every call means never stable.
    mock_backend.screenshot_region.side_effect = lambda **_: np.random.randint(
        0, 255, (100, 100, 3), dtype=np.uint8
    )
    results = run_waits(
        [{"condition": "visual_stable", "duration": 0.1, "timeout": 0.2, "poll_interval": 0.05}],
        mock_backend,
    )
    assert len(results) == 1
    assert results[0].passed is False


# ── visual_probe action ────────────────────────────────────────────────

def test_visual_probe_writes_probe_json_and_screenshots():
    backend = MagicMock()
    backend.get_window_info.return_value = {
        "window_id": "0x12345",
        "title": "Test",
        "geometry": {"x": 0, "y": 0, "width": 100, "height": 100},
    }
    backend.screenshot_region.return_value = np.zeros((100, 100, 3), dtype=np.uint8)

    script = {
        "actions": [
            {
                "type": "visual_probe",
                "output": "probe_out/",
                "visuals": ["templates/test.png"],
            }
        ]
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        out_dir = Path(tmpdir) / "probe_out"
        script["actions"][0]["output"] = str(out_dir)

        with patch("src.vision.find_visual_in", return_value=_make_template_match()):
            logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
            executor = Executor(script, logger)
            # Patch _get_backend to avoid platform detection
            executor._backend = backend
            ok = executor.run()

        assert ok is True
        assert (out_dir / "screenshot.png").exists()
        assert (out_dir / "screenshot_annotated.png").exists()
        assert (out_dir / "probe.json").exists()

        probe = json.loads((out_dir / "probe.json").read_text())
        assert probe["window"]["window_id"] == "0x12345"
        assert probe["visual_search"][0]["match"]["confidence"] == 0.95
        assert "screenshot.png" in probe["files"]
        assert "screenshot_annotated.png" in probe["files"]


def test_build_target_candidates_includes_ocr_suggested_action():
    targets = build_target_candidates(
        [],
        [{
            "text": "Firewall",
            "left": 100,
            "top": 50,
            "right": 160,
            "bottom": 70,
            "width": 60,
            "height": 20,
            "center_x": 130,
            "center_y": 60,
            "confidence": 0.92,
        }],
        {"width": 400, "height": 300},
    )

    target = targets["ocr:firewall"]
    assert target["kind"] == "ocr_text"
    assert target["suggested_action"]["type"] == "click_text"
    assert target["suggested_action"]["text"] == "Firewall"
    assert target["suggested_action"]["region"]["left"] < 100


def test_build_target_candidates_clamps_edge_region_inside_screen():
    targets = build_target_candidates(
        [],
        [{
            "text": "Edge",
            "left": 98,
            "top": 98,
            "right": 120,
            "bottom": 120,
            "width": 22,
            "height": 22,
            "center_x": 109,
            "center_y": 109,
            "confidence": None,
        }],
        {"width": 100, "height": 100},
    )

    region = targets["ocr:edge"]["suggested_action"]["region"]
    assert region["left"] < 100
    assert region["top"] < 100
    assert region["left"] + region["width"] <= 100
    assert region["top"] + region["height"] <= 100
    assert region["width"] > 0
    assert region["height"] > 0


def test_brief_splits_interactive_targets_from_text_landmarks():
    targets = {
        "tree:analyzebutton": {
            "id": "tree:analyzebutton",
            "kind": "tree",
            "label": "Analyze",
            "role": "button",
            "bbox": {"left": 10, "top": 10, "width": 100, "height": 30},
            "interactive": True,
            "suggested_action": {"type": "click", "automation_id": "AnalyzeButton"},
        },
        "tree:subtitle": {
            "id": "tree:subtitle",
            "kind": "tree",
            "label": "current scan",
            "role": "text",
            "bbox": {"left": 10, "top": 50, "width": 100, "height": 20},
            "interactive": False,
            "suggested_action": {"type": "click", "name": "current scan"},
        },
    }
    brief = render_agent_brief(
        {
            "window": {
                "title": "VulcansTrace",
                "window_id": 9001,
                "identity": {
                    "window_id": "9001",
                    "agent_pid": 37,
                    "window_pid": 8037,
                    "atspi_pid": 12037,
                    "warnings": ["sandbox PID values differ"],
                },
            }
        },
        targets,
    )
    assert "## Recommended Targets" in brief
    assert "## Text Landmarks" in brief
    recommended = brief.split("## Recommended Targets", 1)[1].split("## Text Landmarks", 1)[0]
    landmarks = brief.split("## Text Landmarks", 1)[1]
    assert "tree:analyzebutton" in recommended
    assert "tree:subtitle" not in recommended
    assert "tree:subtitle" in landmarks
    assert "tree:analyzebutton" not in landmarks
    assert "Native window: 9001 (authoritative attachment)" in brief
    assert "agent_pid=37" in brief
    assert "window_pid=8037" in brief
    assert "atspi_pid=12037" in brief
    assert "sandbox PID values differ" in brief
    assert 'MCP `act` arguments `{"action":' in brief


def test_capture_state_bundle_uses_window_override(monkeypatch):
    """A shared-inventory window entry replaces the get_window_info chain."""
    backend = MagicMock()
    backend.snapshot_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr(
        "src.vision.ocr.list_text", lambda *a, **k: []
    )

    entry = {
        "window_id": "0x123",
        "title": "VulcansTrace",
        "focused": True,
        "geometry": {"x": 10, "y": 20, "width": 800, "height": 600},
        "modal": False,
        "transient_for": None,
        "window_type": "normal",
        "pid": 8037,
    }
    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(
            backend, tmpdir, window_override=entry
        )
        out_dir = Path(tmpdir)

        assert bundle["window"]["title"] == "VulcansTrace"
        assert bundle["window"]["pid"] == 8037
        assert bundle["window_source"] == "session_shared"
        backend.get_window_info.assert_not_called()
        backend.application_identity.assert_called_once()
        stored = json.loads((out_dir / "window.json").read_text())
        assert stored["title"] == "VulcansTrace"

def test_capture_state_bundle_uses_windows_override(monkeypatch):
    """A session-shared inventory is used verbatim and receipted as shared."""
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr(
        "src.vision.ocr.list_text", lambda *a, **k: []
    )

    shared = [{"window_id": "0x1", "title": "Shared", "focused": True}]
    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(
            backend, tmpdir, windows_override=shared
        )
        out_dir = Path(tmpdir)

        assert bundle["windows"] is shared
        assert bundle["windows_source"] == "session_shared"
        backend.list_windows.assert_not_called()
        assert json.loads((out_dir / "windows.json").read_text()) == shared


def test_capture_state_bundle_writes_agent_files(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    backend._last_scene_tree_cache_reused = True
    backend._last_scene_tree_generation_receipt = {
        "source": "certified_cache",
        "snapshot_generation": 3,
        "current_generation": 3,
        "coherent": True,
    }
    backend._last_scene_tree_cache_authority_receipt = {
        "status": "reused",
        "provider": "event_worker_bracket",
        "reason": "certificate_attested",
    }

    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda screenshot, min_confidence=0.5: [{
            "text": "Run",
            "left": 10,
            "top": 20,
            "right": 40,
            "bottom": 34,
            "width": 30,
            "height": 14,
            "center_x": 25,
            "center_y": 27,
            "confidence": 0.9,
        }],
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)
        out_dir = Path(tmpdir)

        assert bundle["candidate_count"] == 1
        assert (out_dir / "AGENT_BRIEF.md").exists()
        assert (out_dir / "candidates.json").exists()
        assert (out_dir / "scene.json").exists()
        assert (out_dir / "state_delta.json").exists()
        assert bundle["scene_summary"]["nodes"] == 1
        assert bundle["state_delta"]["initial"] is True
        assert bundle["tree_cache"] == {
            "certified_reused": True,
            "generation": {
                "source": "certified_cache",
                "snapshot_generation": 3,
                "current_generation": 3,
                "coherent": True,
            },
            "authority": {
                "status": "reused",
                "provider": "event_worker_bracket",
                "reason": "certificate_attested",
            },
        }
        candidates = json.loads((out_dir / "candidates.json").read_text())
        assert "ocr:run" in candidates["targets"]

        timing = bundle["timing"]
        for key in (
            "window_ms", "windows_ms", "screenshot_ms", "tree_ms", "ocr_ms",
            "ocr_wait_ms", "scene_ms", "annotate_ms", "total_ms",
        ):
            assert key in timing, f"missing timing key {key}"
            assert timing[key] >= 0


def test_capture_state_bundle_fuses_template_matches_into_scene(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        "src.vision.find_visual_in",
        lambda *args, **kwargs: _make_template_match(),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(
            backend, tmpdir, visuals=["templates/firewall_chip.png"]
        )

    node = bundle["scene"]["nodes"]["vision:firewall-chip"]
    assert node["sources"] == ["vision"]
    assert bundle["candidate_count"] == 1


def test_capture_state_bundle_records_ocr_error_from_worker(monkeypatch):
    """An OCR failure in the worker thread lands in errors['ocr'] and does
    not take the tree capture down with it."""
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = [
        {"role": "button", "name": "Run", "bbox": {"left": 1, "top": 2, "width": 3, "height": 4}},
    ]
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    backend._last_tree_status = {
        "nodes": 1, "reason": "done", "truncated": False, "walk_seconds": 0.01,
    }

    def _boom(*args, **kwargs):
        raise RuntimeError("ocr blew up")

    monkeypatch.setattr("src.vision.ocr.list_text", _boom)

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)
        assert bundle["errors"]["ocr"] == "ocr blew up"
        assert bundle["control_count"] == 1
        assert json.loads((Path(tmpdir) / "ui_tree.json").read_text())
        assert json.loads((Path(tmpdir) / "ocr.json").read_text()) == {"lines": []}


def test_capture_timing_surfaces_real_ocr_phases_without_fake_nms(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((40, 80, 3), dtype=np.uint8)
    monkeypatch.setenv("VTCU_CAPTURE_TIMING", "1")

    def _timed_ocr(*_args, timing=None, **_kwargs):
        assert timing is not None
        timing.update(
            {
                "prep_ms": 1.2,
                "engine_ms": 3.4,
                "postprocess_ms": 0.6,
                "total_ms": 5.2,
                "engine_calls": 1,
                "cache_hit": False,
            }
        )
        return []

    monkeypatch.setattr("src.vision.ocr.list_text", _timed_ocr)

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)

    timing = bundle["timing"]
    assert timing["ocr_prep_ms"] == 1.2
    assert timing["ocr_engine_ms"] == 3.4
    assert timing["ocr_postprocess_ms"] == 0.6
    assert timing["ocr_profile_total_ms"] == 5.2
    assert timing["ocr_engine_calls"] == 1
    assert timing["ocr_cache_hit"] is False
    assert "ocr_nms_ms" not in timing


def test_walk_and_worker_timing_flags_have_independent_sinks(monkeypatch):
    class SpawnClient:
        def __init__(self, total):
            self.total = total

        def consume_spawn_timing(self):
            return {
                "count": 1,
                "failures": 0,
                "total_ms": self.total,
                "max_ms": self.total,
                "last_spawn_ms": self.total,
            }

    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = []
    backend.screenshot_region.return_value = None
    backend._last_scene_tree_cache_authority_receipt = {
        "timing": {"walk_full_ms": 12.3, "walk_cache_reused": False}
    }
    backend._a11y_client = SpawnClient(10.0)
    backend._a11y_event_client = SpawnClient(20.0)
    backend._scene_cache_authority_client = SpawnClient(30.0)
    backend.consume_archived_worker_spawn_timing.return_value = [
        (
            "authority",
            {
                "count": 1,
                "failures": 1,
                "total_ms": 5.0,
                "max_ms": 5.0,
                "last_spawn_ms": 5.0,
            },
        )
    ]
    monkeypatch.setenv("VTCU_WALK_TIMING", "1")
    monkeypatch.setenv("VTCU_AUTHORITY_TIMING", "1")
    monkeypatch.delenv("VTCU_CAPTURE_TIMING", raising=False)
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *_a, **_k: [])

    with tempfile.TemporaryDirectory() as tmpdir:
        timing = capture_state_bundle(backend, tmpdir)["timing"]

    assert timing["walk_full_ms"] == 12.3
    assert timing["walk_cache_reused"] is False
    assert timing["worker_spawn"] == {
        "count": 4,
        "failures": 1,
        "total_ms": 65.0,
        "max_ms": 30.0,
        "by_role": {
            "command": {
                "count": 1,
                "failures": 0,
                "total_ms": 10.0,
                "max_ms": 10.0,
                "last_spawn_ms": 10.0,
            },
            "event": {
                "count": 1,
                "failures": 0,
                "total_ms": 20.0,
                "max_ms": 20.0,
                "last_spawn_ms": 20.0,
            },
            "authority": {
                "count": 2,
                "failures": 1,
                "total_ms": 35.0,
                "max_ms": 30.0,
                "last_spawn_ms": 30.0,
            },
        },
    }


def test_stale_walk_receipt_is_not_emitted_without_its_flag(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = []
    backend.screenshot_region.return_value = None
    backend._last_scene_tree_cache_authority_receipt = {
        "timing": {"walk_full_ms": 99.0, "walk_cache_reused": True}
    }
    monkeypatch.delenv("VTCU_WALK_TIMING", raising=False)

    with tempfile.TemporaryDirectory() as tmpdir:
        timing = capture_state_bundle(backend, tmpdir)["timing"]

    assert "walk_full_ms" not in timing
    assert "walk_cache_reused" not in timing


def test_capture_state_bundle_overlaps_ocr_with_tree_walk(monkeypatch):
    """OCR runs concurrently with the tree walk: with both phases sleeping
    ~250ms, the post-walk wait for OCR should be far below the serial cost."""
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    backend._last_tree_status = {
        "nodes": 0, "reason": "done", "truncated": False, "walk_seconds": 0.25,
    }

    def _slow_tree():
        time.sleep(0.25)
        return []

    backend.snapshot_scene_tree.side_effect = _slow_tree

    def _slow_ocr(*args, **kwargs):
        time.sleep(0.25)
        return []

    monkeypatch.setattr("src.vision.ocr.list_text", _slow_ocr)

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)

    timing = bundle["timing"]
    assert timing["tree_ms"] >= 200
    # Serial capture would block here for the full ~250ms OCR duration.
    assert timing["ocr_wait_ms"] < 150


def test_capture_state_bundle_surfaces_truncation(monkeypatch):
    """A truncated tree walk surfaces as errors['ui_tree'] + tree_status."""
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = []
    backend.screenshot_region.return_value = None
    backend._last_tree_status = {
        "nodes": 40, "reason": "deadline",
        "truncated": True, "attempts": 3, "walk_seconds": 2.5,
    }

    monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)

    assert bundle["errors"]["ui_tree"].startswith("tree walk deadline")
    assert bundle["tree_status"]["truncated"] is True


def test_click_target_executes_suggested_action():
    backend = MagicMock()
    backend.click_at.return_value = "mock_click"
    script = {
        "targets": {
            "ocr:run": {
                "label": "Run",
                "suggested_action": {
                    "type": "click",
                    "coords": [10, 20],
                },
            }
        },
        "actions": [{"type": "click_target", "target": "ocr:run"}],
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
        executor = Executor(script, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

    assert ok is True
    backend.click_at.assert_called_once_with(10, 20, move_delay=0.0)


def test_click_target_executes_suggested_tab_action():
    backend = MagicMock()
    backend.click_tab.return_value = "mock_tab"
    script = {
        "targets": {
            "tree:risk": {
                "label": "Risk",
                "suggested_action": {
                    "type": "click_tab",
                    "value": "Risk",
                    "role": "tab item",
                    "index": 5,
                },
            }
        },
        "actions": [{"type": "click_target", "target": "tree:risk"}],
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
        executor = Executor(script, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

    assert ok is True
    backend.click_tab.assert_called_once_with(
        value="Risk",
        role="tab item",
        index=5,
    )


def test_set_text_accepts_text_as_backward_compatible_value():
    backend = MagicMock()
    backend.set_text.return_value = "mock_set_text"
    script = {
        "actions": [{
            "type": "set_text",
            "automation_id": "input",
            "text": "hello",
        }]
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
        executor = Executor(script, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

    assert ok is True
    backend.set_text.assert_called_once_with(text="hello", automation_id="input")


def test_assert_text_passes_when_ocr_finds_text(monkeypatch):
    backend = MagicMock()
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr(
        "src.vision.ocr.find_text",
        lambda *args, **kwargs: {"text": "FW-001", "confidence": 0.91},
    )
    script = {"actions": [{"type": "assert_text", "text": "FW-001", "timeout": 0.1}]}

    with tempfile.TemporaryDirectory() as tmpdir:
        logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
        executor = Executor(script, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

    assert ok is True


def test_screenshot_action_creates_parent_directory():
    backend = MagicMock()
    backend.screenshot_region.return_value = np.zeros((20, 30, 3), dtype=np.uint8)

    with tempfile.TemporaryDirectory() as tmpdir:
        output = Path(tmpdir) / "nested" / "shot.png"
        logger = TraceLogger(output=str(Path(tmpdir) / "trace.jsonl"))
        executor = Executor({"actions": [{"type": "screenshot", "output": str(output)}]}, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

        assert ok is True
        assert output.exists()


def test_assert_screenshot_changed_missing_baseline_reports_clear_error():
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_tree.return_value = []
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)

    with tempfile.TemporaryDirectory() as tmpdir:
        trace_path = Path(tmpdir) / "trace.jsonl"
        missing = Path(tmpdir) / "missing.png"
        script = {
            "failure_dir": str(Path(tmpdir) / "failures"),
            "actions": [{
                "type": "assert_screenshot_changed",
                "baseline": str(missing),
                "timeout": 0.1,
            }],
        }
        logger = TraceLogger(output=str(trace_path))
        executor = Executor(script, logger)
        executor._backend = backend
        ok = executor.run()
        logger.close()

        entries = [
            json.loads(line)
            for line in trace_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    assert ok is False
    error = next(e["error"] for e in entries if e.get("status") == "error")
    assert "baseline image not found or unreadable" in error


def test_suggest_from_trace_gives_ocr_repair():
    with tempfile.TemporaryDirectory() as tmpdir:
        trace = Path(tmpdir) / "trace.jsonl"
        trace.write_text(
            json.dumps({
                "seq": 1,
                "action": "click_text",
                "status": "error",
                "error": "OCR text not found: 'Firewall'",
            }) + "\n",
            encoding="utf-8",
        )

        suggestion = suggest_from_trace(trace)

    assert "OCR" in suggestion
    assert "widen" in suggestion


def test_suggest_from_trace_uses_embedded_failure_bundle():
    with tempfile.TemporaryDirectory() as tmpdir:
        failure_dir = Path(tmpdir) / "failure"
        failure_dir.mkdir()
        (failure_dir / "candidates.json").write_text('{"targets": {}}', encoding="utf-8")
        trace = Path(tmpdir) / "trace.jsonl"
        trace.write_text(
            json.dumps({
                "seq": 1,
                "action": "click",
                "status": "error",
                "error": "Visual match not found: button.png",
                "failure_bundle": str(failure_dir),
            }) + "\n",
            encoding="utf-8",
        )

        suggestion = suggest_from_trace(trace)

    assert f"Failure bundle: {failure_dir}" in suggestion
    assert f"Targets: {failure_dir / 'candidates.json'}" in suggestion


def test_capture_state_bundle_records_dialogs(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    tree = [
        {"name": "Confirm Export", "role": "dialog", "bbox": [200, 100, 700, 500], "depth": 0},
        {"name": "Export 3 findings?", "role": "text", "bbox": [220, 140, 400, 170], "depth": 1},
        {"name": "Export", "role": "button", "bbox": [400, 450, 480, 490], "depth": 1, "states": ["enabled"]},
        {"name": "Cancel", "role": "button", "bbox": [500, 450, 580, 490], "depth": 1, "states": ["enabled"]},
    ]
    # capture_state_bundle prefers snapshot_scene_tree when the backend has it.
    backend.snapshot_scene_tree.return_value = tree
    backend.snapshot_tree.return_value = tree
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *args, **kwargs: [])

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)
        brief = (Path(tmpdir) / "AGENT_BRIEF.md").read_text()

        assert [dialog["title"] for dialog in bundle["dialogs"]] == [
            "Confirm Export"
        ]
        dialog = bundle["dialogs"][0]
        assert dialog["purpose"] == "confirmation"
        assert dialog["message"] == "Export 3 findings?"
        assert [b["label"] for b in dialog["buttons"]] == ["Export", "Cancel"]

        assert "## Dialogs" in brief
        assert "Confirm Export" in brief
        assert "purpose=confirmation" in brief
        assert "Export, Cancel" in brief

        state = json.loads((Path(tmpdir) / "state.json").read_text())
        assert state["dialogs"][0]["purpose"] == "confirmation"


def test_capture_state_bundle_records_popups(monkeypatch):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    tree = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Actions", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
        {"name": "Context", "role": "popup menu", "bbox": [110, 140, 260, 250], "depth": 0},
        {"name": "Copy", "role": "menu item", "bbox": [115, 145, 250, 165], "depth": 1},
        {"name": "Paste", "role": "menu item", "bbox": [115, 170, 250, 190], "depth": 1},
    ]
    # capture_state_bundle prefers snapshot_scene_tree when the backend has it.
    backend.snapshot_scene_tree.return_value = tree
    backend.snapshot_tree.return_value = tree
    backend.screenshot_region.return_value = np.zeros((80, 120, 3), dtype=np.uint8)
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *args, **kwargs: [])

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle = capture_state_bundle(backend, tmpdir)
        brief = (Path(tmpdir) / "AGENT_BRIEF.md").read_text()

        (popup,) = bundle["popups"]
        assert popup["type"] == "menu"
        assert popup["label"] == "Context"
        assert popup["items"] == ["Copy", "Paste"]

        assert "## Popups" in brief
        assert "type=menu" in brief
        assert "Copy, Paste" in brief

        state = json.loads((Path(tmpdir) / "state.json").read_text())
        assert state["popups"][0]["type"] == "menu"


def _popup_backend(receipts):
    """Backend whose worker client yields the given receipts in order."""
    from src.backends.linux.popup_association import PopupAssociationReceipt

    template = PopupAssociationReceipt(
        parent_native_id="0x400005",
        popup_native_id="0x400017",
        relationship="gtk4_popover_of_frame",
        provenance=("parent=0x400005",),
        state="mapped",
        parent_pid=1109283,
        parent_title="Text Editor",
        provider_object_path="/org/gtk/window/0x400005",
        provider_window_index=0,
        binding_generation=7,
        atspi_menu_path=(0, 3, 1),
        atspi_menu_labels=("frame=Text Editor", "menu=Main Menu"),
        popup_geometry=(100, 100, 200, 300),
        errors=(),
    )
    dicts = [
        template.to_dict()
        if receipt is None
        else receipt
        for receipt in receipts
    ]
    backend = MagicMock()
    backend.window_id = "0x400005"
    backend.accessibility_process_pid.return_value = 4242
    backend.window_generation = 7
    backend._a11y_client.backend_call.side_effect = dicts
    return backend, template.to_dict()


def test_popup_capture_refuses_without_image_when_association_raises():
    """Worker association refusal → typed limitation, never pixels."""
    from src.session_popup_capture import capture_owned_popup

    backend, _ = _popup_backend(
        [RuntimeError("ambiguous popup candidates: 2")]
    )

    outcome = capture_owned_popup(
        backend, parent_window_id="0x400005", binding_generation=7
    )

    assert outcome.ok is False
    assert outcome.image is None
    (limitation,) = outcome.limitations
    assert limitation["code"] == "popup_capture_refused"
    assert "ambiguous" in limitation["message"]


def test_popup_capture_refuses_drifted_popup_before_reading_pixels(monkeypatch):
    """Identity drift between association and capture refuses pre-read."""
    from src.session_popup_capture import capture_owned_popup

    backend, receipt = _popup_backend([None])
    drifted = {**receipt, "popup_native_id": "0x400099"}
    backend._a11y_client.backend_call.side_effect = [receipt, drifted]

    def no_pixels(*args, **kwargs):
        raise AssertionError("pixels must not be read after identity drift")

    monkeypatch.setattr(
        "src.session_popup_capture._capture_popup_drawable", no_pixels
    )

    outcome = capture_owned_popup(
        backend, parent_window_id="0x400005", binding_generation=7
    )

    assert outcome.ok is False
    assert outcome.image is None
    assert outcome.limitations[0]["reason"] == "popup_stale"


def test_popup_capture_scopes_pixels_to_popup_receipt(monkeypatch):
    """Only the popup drawable is read; parent capture state stays untouched."""
    from src.session_popup_capture import capture_owned_popup

    backend, _ = _popup_backend([None, None, None])
    broker = backend.capture_broker
    broker._window_id = backend.window_id
    pixels = np.full((300, 200, 3), 42, dtype=np.uint8)

    def read_drawable(window_id):
        if window_id != "0x400017":
            raise AssertionError("must not capture the parent or desktop")
        return pixels

    monkeypatch.setattr(
        "src.vision.xshm_capture.capture_window_x11_fast", read_drawable
    )
    outcome = capture_owned_popup(
        backend, parent_window_id="0x400005", binding_generation=7
    )

    assert outcome.ok is True
    np.testing.assert_array_equal(outcome.image, pixels)
    assert outcome.capture["coordinate_space"] == "window_pixels"
    assert outcome.capture["frame_origin"] == {"x": 100, "y": 100}
    assert backend.window_id == broker._window_id == "0x400005"
    broker.capture_window.assert_not_called()


@pytest.mark.parametrize("change", ["unmapped", "foreign_parent", "binding_changed"])
def test_popup_capture_discards_pixels_when_authority_changes_during_read(monkeypatch, change):
    from src.session_popup_capture import capture_owned_popup

    backend, receipt = _popup_backend([None, None, None])
    post = dict(receipt)
    if change == "unmapped":
        post["state"] = "unmapped"
    elif change == "foreign_parent":
        post["parent_native_id"] = "0x400099"
    backend._a11y_client.backend_call.side_effect = [receipt, receipt, post]

    def read_drawable(window_id):
        if change == "binding_changed":
            backend.window_generation += 1
        return np.full((300, 200, 3), 42, dtype=np.uint8)

    monkeypatch.setattr(
        "src.vision.xshm_capture.capture_window_x11_fast", read_drawable
    )
    outcome = capture_owned_popup(
        backend, parent_window_id="0x400005", binding_generation=7
    )

    assert outcome.ok is False
    assert outcome.image is None
    assert outcome.limitations[0]["reason"] == "popup_stale"


def test_popup_capture_refuses_frames_disagreeing_with_associated_geometry(monkeypatch):
    """A frame sized differently from the receipt geometry is refused."""
    from src.session_popup_capture import capture_owned_popup

    backend, _ = _popup_backend([None, None, None])
    monkeypatch.setattr(
        "src.session_popup_capture._capture_popup_drawable",
        lambda backend, *, receipt: (
            np.zeros((4, 4, 3), dtype=np.uint8),
            {"provider": "xshm_ctypes"},
        ),
    )

    outcome = capture_owned_popup(
        backend, parent_window_id="0x400005", binding_generation=7
    )

    assert outcome.ok is False
    assert outcome.image is None
    assert outcome.limitations[0]["reason"] == "popup_capture_dimension_mismatch"


def test_capture_popup_evidence_refuses_multiple_popups(tmp_path):
    """Multiple semantic popups are an explicit refusal; none → no claim."""
    from types import SimpleNamespace

    from src.session_observe import SessionObserveMixin

    holder = SimpleNamespace(
        backend=MagicMock(),
        _popup_selection=None,
        _dispose_popup_selection=lambda reason: None,
    )
    projection = SessionObserveMixin._capture_popup_evidence(
        holder,
        tmp_path,
        window={"window_id": "0x400005"},
        popups=[{"node_id": "native:popup-a"}, {"node_id": "native:popup-b"}],
    )
    assert projection["status"] == "refused"
    (limitation,) = projection["limitations"]
    assert limitation["reason"] == "popup_ambiguous"
    assert "native:popup-a" in limitation["node_id"]

    assert (
        SessionObserveMixin._capture_popup_evidence(
            holder,
            tmp_path,
            window={"window_id": "0x400005"},
            popups=[],
        )
        is None
    )
