"""Session integration, indexed-vs-linear, rebuild, high-volume.

Tests the ``history`` session command handler and the stabilization gates
from the measurement protocol.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.history.index import HistoryIndex
from src.history.segment_reader import read_all_segments
from src.history.locator import SemanticLocator
from src.history import api as history_api
from src.history.fingerprints import session_fingerprint
from src.runjournal import RunJournalWriter


# --- Helpers -------------------------------------------------------------


def _make_event(revision: int, *, name: str = "Run", role: str = "button",
                action_id: str | None = None, structural: bool = False) -> dict:
    return {
        "revision": revision,
        "timestamp": f"2026-01-01T00:00:{revision:02d}Z",
        "type": "object:state-changed:focus",
        "source": "atspi",
        "target": {"id": f"tree:{name.lower()}-{revision}", "name": name, "role": role},
        "payload": {},
        "structural": structural,
        "action_id": action_id,
    }


def _setup_output_dir(
    output: Path,
    *,
    events: list[dict] | None = None,
    commands: list[tuple[str, str]] | None = None,
) -> None:
    """Populate an output dir with events.jsonl and runjournal.jsonl."""
    if events:
        (output / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )
    if commands:
        rj = RunJournalWriter(output / "runjournal.jsonl", protocol_version=9)
        for cmd, outcome in commands:
            rid = rj.record_request(cmd, {"command": cmd})
            rj.record_response(
                rid, cmd, {"status": outcome},
                revision_before=0, revision_after=1, elapsed=0.1,
            )
        rj.finish()


# --- Session command (uses _handle_history directly) ---------------------


class TestHistoryCommand:
    """Test the _handle_history method by simulating session output."""

    def _make_session_like(self, output: Path):
        """Create a minimal object with the `output` attribute."""
        class _FakeSession:
            def __init__(self, output_dir):
                self.output = output_dir
        return _FakeSession(output)

    def test_events_since_query(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        _setup_output_dir(output, events=[_make_event(i) for i in range(1, 6)])
        # Bind _handle_history to a fake session-like object.
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(session, {
            "query": "events_since", "since_revision": 2,
        })
        assert result["status"] == "ok"
        assert result["count"] == 3

    def test_request_status_reconciles_stable_external_id(self, tmp_path):
        from src.session import DesktopSession

        output = tmp_path / "state"
        output.mkdir()
        writer = RunJournalWriter(output / "runjournal.jsonl", protocol_version=11)
        request_id = writer.record_request(
            "act",
            {
                "command": "act",
                "id": "mission-request:history",
                "action": {"type": "click", "name": "Run"},
            },
        )
        writer.record_response(
            request_id,
            "act",
            {"status": "action_failed", "outcome": "not_applied"},
            revision_before=1,
            revision_after=1,
            elapsed=0.1,
        )
        writer.finish()
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(
            session,
            {
                "query": "request_status",
                "request_id": "mission-request:history",
            },
        )
        assert result["status"] == "ok"
        assert result["request"]["request_id"] == "mission-request:history"
        assert result["request"]["certainty"] == "not_applied"
        assert result["request"]["attempt_count"] == 1

    def test_events_for_query(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        events = [_make_event(1, name="Run"), _make_event(2, name="Stop")]
        _setup_output_dir(output, events=events)
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(session, {
            "query": "events_for", "locator": {"name": "Run", "role": "button"},
        })
        assert result["status"] == "ok"
        assert result["count"] == 1

    def test_actions_for_and_explain_state_are_public(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        _setup_output_dir(
            output,
            events=[_make_event(1, name="Run")],
            commands=[("act", "ok")],
        )
        session = self._make_session_like(output)

        actions = DesktopSession._handle_history(session, {
            "query": "actions_for",
            "locator": {"name": "Run", "role": "button"},
        })
        explanation = DesktopSession._handle_history(session, {
            "query": "explain_state",
            "locator": {"name": "Run", "role": "button"},
        })

        assert actions["status"] == "ok"
        assert actions["count"] == 1
        assert explanation["status"] == "ok"
        assert explanation["triggering_request"]["command"] == "act"

    def test_locator_source_is_honored(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        events = [
            _make_event(1, name="Run"),
            {
                **_make_event(2, name="Run"),
                "target": {"id": "ocr:run", "name": "Run", "role": "button"},
            },
        ]
        _setup_output_dir(output, events=events)
        session = self._make_session_like(output)

        result = DesktopSession._handle_history(session, {
            "query": "events_for",
            "locator": {"name": "Run", "role": "button", "source": "ocr"},
        })

        assert result["count"] == 1
        assert result["events"][0]["revision"] == 2

    def test_fingerprint_query(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        _setup_output_dir(output, commands=[("observe", "ok"), ("status", "ok")])
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(session, {"query": "fingerprint"})
        assert result["status"] == "ok"
        assert "digest" in result

    def test_unknown_query(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(session, {"query": "nonexistent"})
        assert result["status"] == "error"

    def test_empty_output_dir(self, tmp_path):
        from src.session import DesktopSession
        output = tmp_path / "state"
        output.mkdir()
        session = self._make_session_like(output)
        result = DesktopSession._handle_history(session, {"query": "events_since"})
        assert result["status"] == "ok"
        assert result["count"] == 0


# --- Indexed vs. linear agreement ----------------------------------------


class TestIndexedVsLinear:
    """Every indexed query result must agree with a linear scan over JSONL."""

    def test_events_since_agrees(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [_make_event(i) for i in range(1, 101)]
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()

        # Indexed query
        indexed = history_api.events_since(idx, since_revision=50, limit=50)
        # Linear scan
        linear = read_all_segments(event_dir, since_revision=50, limit=50)

        assert indexed.count == linear.count
        idx_revs = [e["revision"] for e in indexed.events]
        lin_revs = [e["revision"] for e in linear.events]
        assert idx_revs == lin_revs
        idx.close()

    def test_events_for_agrees(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [
            _make_event(1, name="Run"), _make_event(2, name="Stop"),
            _make_event(3, name="Run"), _make_event(4, name="Search", role="edit"),
        ]
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()

        locator = SemanticLocator(name="Run", role="button")
        indexed = history_api.events_for(idx, locator)
        # Linear: read all, filter by locator
        from src.history.locator import resolve_events_by_locator
        linear_result = read_all_segments(event_dir)
        linear = resolve_events_by_locator(linear_result.events, locator)

        assert len(indexed) == len(linear)
        assert [e["revision"] for e in indexed] == [e["revision"] for e in linear]
        idx.close()


# --- Rebuild determinism -------------------------------------------------


class TestRebuildDeterminism:
    def test_delete_and_rebuild_identical(self, tmp_path):
        db_path = tmp_path / "history.db"
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [_make_event(i) for i in range(1, 51)]
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )

        idx1 = HistoryIndex(db_path, event_dir=event_dir)
        idx1.build_from_sources()
        count1 = idx1.event_count()
        rev1 = idx1.last_indexed_revision()
        idx1.close()

        # Delete and rebuild
        idx2 = HistoryIndex(db_path, event_dir=event_dir)
        idx2.build_from_sources()
        assert idx2.event_count() == count1
        assert idx2.last_indexed_revision() == rev1
        idx2.close()

    def test_rebuild_after_corruption(self, tmp_path):
        """Rebuild works even after WAL files are deleted."""
        db_path = tmp_path / "history.db"
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [_make_event(i) for i in range(1, 11)]
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )
        idx = HistoryIndex(db_path, event_dir=event_dir)
        idx.build_from_sources()
        idx.dispose(delete_file=True)

        # WAL files might linger — rebuild from scratch
        idx2 = HistoryIndex(db_path, event_dir=event_dir)
        idx2.build_from_sources()
        assert idx2.event_count() == 10
        idx2.close()


# --- High-volume ----------------------------------------------------------


class TestHighVolume:
    def test_5000_events_query_latency(self, tmp_path):
        """Verify sub-100 ms query latency on 5000 events."""
        import time as _time
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [_make_event(i) for i in range(1, 5001)]
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8",
        )
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()
        assert idx.event_count() == 5000

        start = _time.monotonic()
        page = history_api.events_since(idx, since_revision=4000, limit=500)
        elapsed = _time.monotonic() - start

        assert page.count == 500  # limited to 500; 1000 total match
        assert elapsed < 0.1, f"query took {elapsed:.3f}s (threshold 100 ms)"
        idx.close()


# --- Rotation + corruption surfacing --------------------------------------


class TestRotationAndCorruption:
    def test_gap_surfaced_in_query(self, tmp_path):
        """A revision gap is surfaced, not silently passed."""
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        archive = event_dir / "events.20260101-120000.0001.jsonl"
        active = event_dir / "events.jsonl"
        # Archive: revisions 1-10, active: revisions 21-30 (gap 11-20)
        archive.write_text(
            "\n".join(json.dumps(_make_event(i)) for i in range(1, 11)) + "\n",
            encoding="utf-8",
        )
        active.write_text(
            "\n".join(json.dumps(_make_event(i)) for i in range(21, 31)) + "\n",
            encoding="utf-8",
        )
        result = read_all_segments(event_dir)
        assert len(result.gaps) == 1
        assert result.gaps[0]["missing_revisions"] == 10

        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()
        page = history_api.events_since(idx)
        assert page.gap is True
        assert page.integrity["gaps"][0]["missing_revisions"] == 10
        assert "missing revision" in page.gap_detail
        idx.close()

    def test_corrupt_lines_in_index(self, tmp_path):
        """Corrupt lines are counted, not fatal."""
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        (event_dir / "events.jsonl").write_text(
            json.dumps(_make_event(1)) + "\n"
            + "CORRUPT LINE\n"
            + json.dumps(_make_event(2)) + "\n",
            encoding="utf-8",
        )
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        stats = idx.build_from_sources()
        assert stats.events_indexed == 2  # corrupt line skipped
        assert stats.corrupt_events_skipped == 1
        page = history_api.events_since(idx)
        assert page.gap is True
        assert page.integrity["corrupt_lines"] == 1
        idx.close()

    def test_missing_archive_surfaced_in_query(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        missing = "events.20260101-120000.0001.jsonl"
        (event_dir / "events.jsonl").write_text(
            json.dumps({"type": "journal-rotation", "rotated_to": missing}) + "\n"
            + json.dumps(_make_event(2)) + "\n",
            encoding="utf-8",
        )
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()

        page = history_api.events_since(idx)

        assert page.gap is True
        assert page.integrity["missing_archives"] == [missing]
        idx.close()
