"""Tests for ``src/history/index.py`` — disposable SQLite history index."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.history.index import HistoryIndex, IndexStats, INDEX_VERSION
from src.runjournal import RunJournalWriter


# --- Helpers -------------------------------------------------------------


def _write_events_file(dir_path: Path, events: list[dict]) -> None:
    """Write events.jsonl into a directory."""
    (dir_path / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n",
        encoding="utf-8",
    )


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


def _make_runjournal(path: Path, commands: list[tuple[str, str]]) -> None:
    """Create a simple RunJournal with (command, outcome) pairs."""
    rj = RunJournalWriter(path, protocol_version=9)
    for cmd, outcome in commands:
        rid = rj.record_request(cmd, {"command": cmd})
        rj.record_response(
            rid, cmd, {"status": outcome},
            revision_before=0, revision_after=1, elapsed=0.1,
        )
    rj.finish()


# --- Basic build ---------------------------------------------------------


class TestBuildFromSources:
    def test_empty_sources(self, tmp_path):
        idx = HistoryIndex(":memory:")
        stats = idx.build_from_sources()
        assert stats.events_indexed == 0
        assert stats.requests_indexed == 0
        assert idx.event_count() == 0
        idx.close()

    def test_events_only(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(i) for i in range(1, 11)])
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        stats = idx.build_from_sources()
        assert stats.events_indexed == 10
        assert idx.event_count() == 10
        assert idx.last_indexed_revision() == 10
        idx.close()

    def test_runjournal_only(self, tmp_path):
        rj_path = tmp_path / "rj.jsonl"
        _make_runjournal(rj_path, [("observe", "ok"), ("status", "ok")])
        idx = HistoryIndex(":memory:", runjournal_path=rj_path)
        stats = idx.build_from_sources()
        assert stats.requests_indexed == 2
        assert stats.runs_indexed == 1
        assert idx.request_count() == 2
        assert idx.run_count() == 1
        idx.close()

    def test_both_sources(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(i) for i in range(1, 6)])
        rj_path = tmp_path / "rj.jsonl"
        _make_runjournal(rj_path, [("observe", "ok")])
        idx = HistoryIndex(":memory:", event_dir=event_dir, runjournal_path=rj_path)
        stats = idx.build_from_sources()
        assert stats.events_indexed == 5
        assert stats.requests_indexed == 1
        idx.close()

    def test_idempotent_rebuild(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(i) for i in range(1, 6)])
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()
        first_count = idx.event_count()
        idx.build_from_sources()
        assert idx.event_count() == first_count
        idx.close()

    def test_meta_stored(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(1)])
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()
        assert idx.meta("index_version") == str(INDEX_VERSION)
        assert idx.meta("event_dir") == str(event_dir)
        assert idx.meta("build_seconds") is not None
        idx.close()


# --- File-based DB + dispose --------------------------------------------


class TestFileBased:
    def test_persists_and_reopens(self, tmp_path):
        db_path = tmp_path / "history.db"
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(i) for i in range(1, 6)])
        idx = HistoryIndex(db_path, event_dir=event_dir)
        idx.build_from_sources()
        idx.close()

        idx2 = HistoryIndex(db_path)
        assert idx2.event_count() == 5
        idx2.close()

    def test_dispose_deletes_file(self, tmp_path):
        db_path = tmp_path / "history.db"
        idx = HistoryIndex(db_path)
        idx.build_from_sources()
        idx.dispose(delete_file=True)
        assert not db_path.exists()

    def test_dispose_without_delete(self, tmp_path):
        db_path = tmp_path / "history.db"
        idx = HistoryIndex(db_path)
        idx.dispose(delete_file=False)
        assert db_path.exists()


# --- Query correctness ---------------------------------------------------


class TestQueryCorrectness:
    def test_query_events_by_type(self, tmp_path):
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        events = [_make_event(i, etype="focus") for i in range(1, 4)]
        events += [_make_event(i, etype="text-changed") for i in range(4, 7)]
        _write_events_file(event_dir, events)
        idx = HistoryIndex(":memory:", event_dir=event_dir)
        idx.build_from_sources()
        rows = idx.conn.execute(
            "SELECT * FROM events WHERE type=? ORDER BY revision", ("focus",)
        ).fetchall()
        assert len(rows) == 3
        idx.close()

    def test_query_requests_by_run(self, tmp_path):
        rj_path = tmp_path / "rj.jsonl"
        _make_runjournal(rj_path, [("observe", "ok"), ("status", "ok"), ("act", "error")])
        idx = HistoryIndex(":memory:", runjournal_path=rj_path)
        idx.build_from_sources()
        rows = idx.conn.execute(
            "SELECT * FROM requests ORDER BY command"
        ).fetchall()
        assert len(rows) == 3
        outcomes = {r["command"]: r["outcome"] for r in rows}
        assert outcomes["observe"] == "ok"
        assert outcomes["act"] == "error"
        idx.close()

    def test_run_status(self, tmp_path):
        rj_path = tmp_path / "rj.jsonl"
        _make_runjournal(rj_path, [("observe", "ok")])
        idx = HistoryIndex(":memory:", runjournal_path=rj_path)
        idx.build_from_sources()
        row = idx.conn.execute("SELECT * FROM runs").fetchone()
        assert row["status"] == "finished"
        assert row["command_count"] == 1
        idx.close()

    def test_events_linked_to_run_id(self, tmp_path):
        """Events get the run_id from the RunJournal if both are indexed."""
        rj_path = tmp_path / "rj.jsonl"
        _make_runjournal(rj_path, [("observe", "ok")])
        event_dir = tmp_path / "state"
        event_dir.mkdir()
        _write_events_file(event_dir, [_make_event(1), _make_event(2)])

        idx = HistoryIndex(":memory:", event_dir=event_dir, runjournal_path=rj_path)
        idx.build_from_sources()
        row = idx.conn.execute("SELECT run_id FROM events WHERE revision=1").fetchone()
        assert row["run_id"] is not None
        idx.close()
