"""Tests for ``src/history/segment_reader.py`` — event segment disk reader.

Tests fixture segments (active, rotated, corrupt, missing) without needing
a live desktop session.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.history.segment_reader import (
    SegmentInfo,
    SegmentReadResult,
    list_segments,
    read_all_segments,
    read_events,
)


# --- Helpers -------------------------------------------------------------


def _write_events(path: Path, events: list[dict], *, extra_lines: list[str] | None = None) -> None:
    """Write event records as JSONL."""
    lines = [json.dumps(e) for e in events]
    if extra_lines:
        lines.extend(extra_lines)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _make_event(revision: int, etype: str = "object:state-changed:focus", **kw) -> dict:
    e = {
        "revision": revision,
        "timestamp": f"2026-01-01T00:00:{revision:02d}Z",
        "type": etype,
        "source": "atspi",
        "target": {"id": f"tree:btn-{revision}"},
        "payload": {},
        "structural": False,
        "action_id": None,
    }
    e.update(kw)
    return e


# --- read_events (single segment) ----------------------------------------


class TestReadEvents:
    def test_reads_valid_events(self, tmp_path):
        p = tmp_path / "events.jsonl"
        _write_events(p, [_make_event(1), _make_event(2), _make_event(3)])
        result = read_events(p)
        assert result.count == 3
        assert result.revision == 3
        assert result.corrupt_lines == 0

    def test_since_revision_filter(self, tmp_path):
        p = tmp_path / "events.jsonl"
        _write_events(p, [_make_event(1), _make_event(2), _make_event(3), _make_event(4)])
        result = read_events(p, since_revision=2)
        assert result.count == 2  # revisions 3, 4
        assert all(e["revision"] > 2 for e in result.events)

    def test_limit_and_offset(self, tmp_path):
        p = tmp_path / "events.jsonl"
        _write_events(p, [_make_event(i) for i in range(1, 11)])
        result = read_events(p, limit=3, offset=2)
        assert result.count == 3
        assert result.events[0]["revision"] == 3
        assert result.has_more

    def test_corrupt_json_counted(self, tmp_path):
        p = tmp_path / "events.jsonl"
        p.write_text(
            json.dumps(_make_event(1)) + "\n"
            + "{bad json line\n"
            + json.dumps(_make_event(2)) + "\n"
            + "another corrupt\n"
        )
        result = read_events(p)
        assert result.count == 2
        assert result.corrupt_lines == 2

    def test_rotation_markers_separated(self, tmp_path):
        p = tmp_path / "events.jsonl"
        marker = {"type": "journal-rotation", "rotation": 1, "rotated_to": "events.20260101-000000.0001.jsonl"}
        _write_events(p, [_make_event(1), _make_event(2)], extra_lines=[json.dumps(marker)])
        result = read_events(p)
        assert result.count == 2
        assert len(result.rotation_markers) == 1
        assert result.rotation_markers[0]["rotation"] == 1

    def test_nonexistent_file(self, tmp_path):
        result = read_events(tmp_path / "nope.jsonl")
        assert result.count == 0
        assert result.events == []

    def test_invalid_utf8_handled(self, tmp_path):
        p = tmp_path / "events.jsonl"
        p.write_bytes(
            (json.dumps(_make_event(1)) + "\n").encode("utf-8")
            + b"\xff\xfe\xfd\n"
            + (json.dumps(_make_event(2)) + "\n").encode("utf-8")
        )
        result = read_events(p)
        assert result.count == 2  # valid events still read
        assert result.corrupt_lines >= 1


# --- list_segments -------------------------------------------------------


class TestListSegments:
    def test_active_only(self, tmp_path):
        active = tmp_path / "events.jsonl"
        _write_events(active, [_make_event(i) for i in range(1, 6)])
        segments = list_segments(tmp_path)
        assert len(segments) == 1
        assert segments[0].is_active
        assert segments[0].event_count == 5
        assert segments[0].revision_min == 1
        assert segments[0].revision_max == 5

    def test_active_plus_archives(self, tmp_path):
        archive1 = tmp_path / "events.20260101-120000.0001.jsonl"
        archive2 = tmp_path / "events.20260101-130000.0002.jsonl"
        active = tmp_path / "events.jsonl"
        _write_events(archive1, [_make_event(i) for i in range(1, 6)])
        _write_events(archive2, [_make_event(i) for i in range(6, 11)])
        _write_events(active, [_make_event(i) for i in range(11, 16)])
        segments = list_segments(tmp_path)
        assert len(segments) == 3
        # Active first
        assert segments[0].is_active
        # Archives sorted by rotation
        assert segments[1].rotation == 1
        assert segments[2].rotation == 2
        assert segments[1].revision_max == 5
        assert segments[2].revision_max == 10

    def test_corrupt_archive_counted(self, tmp_path):
        archive = tmp_path / "events.20260101-120000.0001.jsonl"
        archive.write_text(json.dumps(_make_event(1)) + "\nGARBAGE\n")
        segments = list_segments(tmp_path)
        assert len(segments) == 1
        assert segments[0].corrupt_lines == 1
        assert segments[0].event_count == 1

    def test_empty_directory(self, tmp_path):
        segments = list_segments(tmp_path)
        assert segments == []


# --- read_all_segments (cross-segment) -----------------------------------


class TestReadAllSegments:
    def test_reads_across_segments(self, tmp_path):
        archive = tmp_path / "events.20260101-120000.0001.jsonl"
        active = tmp_path / "events.jsonl"
        _write_events(archive, [_make_event(i) for i in range(1, 6)])
        _write_events(active, [_make_event(i) for i in range(6, 11)])
        result = read_all_segments(tmp_path)
        assert result.count == 10
        assert result.segments_read == 2
        assert result.revision == 10
        assert result.gaps == []

    def test_detects_revision_gap(self, tmp_path):
        """A gap between archive and active (missing middle archive)."""
        archive1 = tmp_path / "events.20260101-120000.0001.jsonl"
        active = tmp_path / "events.jsonl"
        # Archive has revisions 1-5, active jumps to 11 (archive 2 was deleted)
        _write_events(archive1, [_make_event(i) for i in range(1, 6)])
        _write_events(active, [_make_event(i) for i in range(11, 16)])
        result = read_all_segments(tmp_path)
        assert len(result.gaps) == 1
        assert result.gaps[0]["missing_revisions"] == 5  # revisions 6-10
        assert result.gaps[0]["from"] == 5
        assert result.gaps[0]["to"] == 11

    def test_since_revision_across_segments(self, tmp_path):
        archive = tmp_path / "events.20260101-120000.0001.jsonl"
        active = tmp_path / "events.jsonl"
        _write_events(archive, [_make_event(i) for i in range(1, 6)])
        _write_events(active, [_make_event(i) for i in range(6, 11)])
        result = read_all_segments(tmp_path, since_revision=7)
        assert result.count == 3  # revisions 8, 9, 10
        assert all(e["revision"] > 7 for e in result.events)

    def test_limit_across_segments(self, tmp_path):
        archive = tmp_path / "events.20260101-120000.0001.jsonl"
        active = tmp_path / "events.jsonl"
        _write_events(archive, [_make_event(i) for i in range(1, 6)])
        _write_events(active, [_make_event(i) for i in range(6, 11)])
        result = read_all_segments(tmp_path, limit=3)
        assert result.count == 3

    def test_corrupt_lines_aggregated(self, tmp_path):
        active = tmp_path / "events.jsonl"
        active.write_text(json.dumps(_make_event(1)) + "\nGARBAGE\n" + json.dumps(_make_event(2)) + "\n")
        result = read_all_segments(tmp_path)
        assert result.corrupt_lines == 1
        assert result.count == 2

    def test_missing_archive_from_rotation_marker(self, tmp_path):
        """Rotation marker references an archive that was deleted."""
        active = tmp_path / "events.jsonl"
        marker = json.dumps({
            "type": "journal-rotation",
            "rotation": 1,
            "rotated_to": "events.20260101-120000.0001.jsonl",
        })
        _write_events(active, [_make_event(1), _make_event(2)], extra_lines=[marker])
        result = read_all_segments(tmp_path)
        assert "events.20260101-120000.0001.jsonl" in result.missing_archives

    def test_empty_directory(self, tmp_path):
        result = read_all_segments(tmp_path)
        assert result.count == 0
        assert result.segments_read == 0
