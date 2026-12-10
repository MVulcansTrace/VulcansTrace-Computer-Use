"""Disk reader for event journal segments (active + rotated archives).

The existing ``SemanticEventJournal`` (``src/events.py``) writes events to
``events.jsonl`` and rotates at ``max_bytes``, archiving as
``events.{timestamp}.{rotation:04d}.jsonl``. Rotation markers
(``{"type": "journal-rotation", ...}``) are written to the new active
segment after rotation.

This module reads those files back — something the journal itself never does.
It surfaces gaps, corruption, and missing archives explicitly.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

#: Regex matching rotated archive filenames: ``{stem}.{YYYYMMDD-HHMMSS}.{NNNN}.jsonl``
_ARCHIVE_RE = re.compile(r"^(.+)\.(\d{8}-\d{6})\.(\d{4})\.jsonl$")

#: Rotation marker type written by ``SemanticEventJournal._rotate_locked``.
_ROTATION_TYPE = "journal-rotation"


@dataclass
class SegmentInfo:
    """Metadata for one event journal segment (active or archive)."""

    path: Path
    is_active: bool
    byte_size: int
    event_count: int
    revision_min: Optional[int]
    revision_max: Optional[int]
    rotation: Optional[int]
    corrupt_lines: int


@dataclass
class SegmentReadResult:
    """Result of reading events from one or more segments."""

    events: List[Dict[str, Any]] = field(default_factory=list)
    count: int = 0
    revision: int = 0
    corrupt_lines: int = 0
    segments_read: int = 0
    gaps: List[Dict[str, Any]] = field(default_factory=list)
    missing_archives: List[str] = field(default_factory=list)
    rotation_markers: List[Dict[str, Any]] = field(default_factory=list)
    has_more: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "events": self.events,
            "count": self.count,
            "revision": self.revision,
            "corrupt_lines": self.corrupt_lines,
            "segments_read": self.segments_read,
            "gaps": self.gaps,
            "missing_archives": self.missing_archives,
            "rotation_markers": self.rotation_markers,
            "has_more": self.has_more,
        }


# --- Single segment ------------------------------------------------------


def read_events(
    path: str | Path,
    *,
    since_revision: int = 0,
    limit: Optional[int] = None,
    offset: int = 0,
) -> SegmentReadResult:
    """Read events from a single JSONL segment file.

    Skips rotation markers and corrupt lines (counting them). Filters by
    ``since_revision`` and supports ``limit``/``offset`` pagination.
    """
    p = Path(path)
    if not p.exists():
        return SegmentReadResult()

    events: List[Dict[str, Any]] = []
    corrupt = 0
    max_revision = 0
    rotation_markers: List[Dict[str, Any]] = []

    try:
        content = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        # Binary corruption — try line-by-line, skipping bad UTF-8.
        content = p.read_bytes().decode("utf-8", errors="replace")

    for lineno, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            corrupt += 1
            continue
        rtype = record.get("type", "")
        if rtype == _ROTATION_TYPE:
            rotation_markers.append(record)
            continue
        revision = record.get("revision", 0)
        if isinstance(revision, (int, float)):
            max_revision = max(max_revision, int(revision))
        if revision and revision > since_revision:
            events.append(record)

    # Apply offset + limit.
    has_more = False
    if offset:
        events = events[offset:]
    if limit is not None and limit > 0:
        if len(events) > limit:
            has_more = True
            events = events[:limit]

    return SegmentReadResult(
        events=events,
        count=len(events),
        revision=max_revision,
        corrupt_lines=corrupt,
        segments_read=1,
        rotation_markers=rotation_markers,
        has_more=has_more,
    )


# --- Segment inventory ---------------------------------------------------


def list_segments(
    dir_path: str | Path,
    *,
    stem: str = "events",
) -> List[SegmentInfo]:
    """Inventory available event journal segments in *dir_path*.

    Returns active segment first, then archives sorted by rotation number.
    Each entry includes byte size, event count, revision range, and corrupt
    line count.
    """
    d = Path(dir_path)
    segments: List[SegmentInfo] = []

    active = d / f"{stem}.jsonl"
    if active.exists():
        segments.append(_scan_segment(active, is_active=True, rotation=None))

    archives: List[tuple[int, Path]] = []
    for candidate in d.glob(f"{stem}.*.jsonl"):
        match = _ARCHIVE_RE.match(candidate.name)
        if match:
            rotation = int(match.group(3))
            archives.append((rotation, candidate))

    for rotation, path in sorted(archives, key=lambda x: x[0]):
        segments.append(_scan_segment(path, is_active=False, rotation=rotation))

    return segments


def _scan_segment(
    path: Path,
    *,
    is_active: bool,
    rotation: Optional[int],
) -> SegmentInfo:
    """Scan one segment file for metadata without loading all events."""
    byte_size = path.stat().st_size
    event_count = 0
    revision_min: Optional[int] = None
    revision_max: Optional[int] = None
    corrupt = 0

    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        content = path.read_bytes().decode("utf-8", errors="replace")

    for raw in content.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            corrupt += 1
            continue
        if record.get("type") == _ROTATION_TYPE:
            continue
        revision = record.get("revision")
        if isinstance(revision, (int, float)):
            rev = int(revision)
            event_count += 1
            revision_min = rev if revision_min is None else min(revision_min, rev)
            revision_max = rev if revision_max is None else max(revision_max, rev)

    return SegmentInfo(
        path=path,
        is_active=is_active,
        byte_size=byte_size,
        event_count=event_count,
        revision_min=revision_min,
        revision_max=revision_max,
        rotation=rotation,
        corrupt_lines=corrupt,
    )


# --- All segments (cross-segment reader) ---------------------------------


def read_all_segments(
    dir_path: str | Path,
    *,
    stem: str = "events",
    since_revision: int = 0,
    limit: Optional[int] = None,
) -> SegmentReadResult:
    """Read events from all segments (archives + active) in revision order.

    Returns a combined result with gap detection between non-contiguous
    segments. Missing archives referenced by rotation markers are reported
    in ``missing_archives``.
    """
    segments = list_segments(dir_path, stem=stem)
    if not segments:
        return SegmentReadResult()
    # Process in chronological order: archives (by rotation ascending)
    # before the active segment (which has the newest events).
    segments.sort(key=lambda s: (s.is_active, s.rotation or 0))

    result = SegmentReadResult()
    prev_max: Optional[int] = None
    remaining = limit

    for seg in segments:
        seg_result = read_events(
            seg.path,
            since_revision=since_revision,
            limit=remaining,
        )
        result.events.extend(seg_result.events)
        result.count += seg_result.count
        result.corrupt_lines += seg_result.corrupt_lines
        result.segments_read += 1
        result.rotation_markers.extend(seg_result.rotation_markers)
        result.revision = max(result.revision, seg_result.revision)
        result.has_more = result.has_more or seg_result.has_more

        if remaining is not None:
            remaining -= seg_result.count
            if remaining <= 0:
                break

        # Detect revision gap between segments.
        if prev_max is not None and seg.revision_min is not None:
            if seg.revision_min > prev_max + 1:
                result.gaps.append({
                    "type": "revision_gap",
                    "from": prev_max,
                    "to": seg.revision_min,
                    "missing_revisions": seg.revision_min - prev_max - 1,
                    "detail": f"revisions {prev_max + 1}–{seg.revision_min - 1} not in any segment",
                })
        if seg.revision_max is not None:
            prev_max = seg.revision_max if prev_max is None else max(prev_max, seg.revision_max)

    # Detect missing archives from rotation markers.
    result.missing_archives = _find_missing_archives(
        segments, result.rotation_markers,
    )

    return result


# --- Helpers -------------------------------------------------------------


def _find_missing_archives(
    segments: List[SegmentInfo],
    rotation_markers: List[Dict[str, Any]],
) -> List[str]:
    """Check whether rotation markers reference archives that no longer exist."""
    existing_names = {seg.path.name for seg in segments}
    missing: List[str] = []
    for marker in rotation_markers:
        rotated_to = marker.get("rotated_to")
        if rotated_to and rotated_to not in existing_names:
            missing.append(rotated_to)
    return missing
