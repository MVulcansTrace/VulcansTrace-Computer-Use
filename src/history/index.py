"""Disposable SQLite index over event journal and RunJournal records.

The JSONL files (``events.jsonl``, ``runjournal.jsonl``) remain the source of
truth. This index is a rebuildable derivative — deleting the ``.db`` file and
calling :meth:`HistoryIndex.build_from_sources` produces identical query
results.
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ..runjournal import read_runjournal
from .segment_reader import read_all_segments

INDEX_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    schema_version  INTEGER,
    protocol_version INTEGER,
    started_wall    TEXT,
    finished_wall   TEXT,
    command_count   INTEGER DEFAULT 0,
    status          TEXT DEFAULT 'unknown'
);

CREATE TABLE IF NOT EXISTS requests (
    request_id      TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    command         TEXT NOT NULL,
    outcome         TEXT DEFAULT 'unknown',
    revision_before INTEGER,
    revision_after  INTEGER,
    elapsed_ms      REAL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE TABLE IF NOT EXISTS events (
    revision    INTEGER PRIMARY KEY,
    run_id      TEXT,
    type        TEXT NOT NULL,
    source      TEXT,
    target_json TEXT,
    action_id   TEXT,
    timestamp   TEXT,
    structural  INTEGER DEFAULT 0,
    segment     TEXT
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action_id);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_requests_run ON requests(run_id);
CREATE INDEX IF NOT EXISTS idx_requests_command ON requests(command);
"""


@dataclass
class IndexStats:
    """Summary statistics after a build or append."""

    events_indexed: int = 0
    requests_indexed: int = 0
    runs_indexed: int = 0
    corrupt_events_skipped: int = 0
    build_seconds: float = 0.0


class HistoryIndex:
    """SQLite index over event journal and RunJournal records.

    Parameters
    ----------
    db_path:
        Path to the SQLite database file. Use ``:memory:`` for ephemeral.
    event_dir:
        Directory containing ``events.jsonl`` and rotated archives.
    runjournal_path:
        Path to a ``runjournal.jsonl`` file.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        event_dir: Optional[str | Path] = None,
        runjournal_path: Optional[str | Path] = None,
    ) -> None:
        self._db_path = str(db_path)
        self._event_dir = Path(event_dir) if event_dir else None
        self._runjournal_path = Path(runjournal_path) if runjournal_path else None
        self._conn: Optional[sqlite3.Connection] = None
        self._connect()

    # --- Connection management -------------------------------------------

    def _connect(self) -> None:
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("index is disposed")
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def dispose(self, *, delete_file: bool = False) -> None:
        """Close the connection and optionally delete the DB file."""
        self.close()
        if delete_file and self._db_path != ":memory:":
            p = Path(self._db_path)
            if p.exists():
                p.unlink()
            for suffix in ("-wal", "-shm"):
                sidecar = p.with_suffix(p.suffix + suffix)
                if sidecar.exists():
                    sidecar.unlink()

    # --- Full rebuild ----------------------------------------------------

    def build_from_sources(self) -> IndexStats:
        """Drop and rebuild the entire index from JSONL sources.

        Idempotent: truncates all tables, then repopulates from the
        configured ``event_dir`` and ``runjournal_path``.
        """
        start = time.monotonic()
        c = self.conn
        c.executescript(
            "DELETE FROM events; DELETE FROM requests; DELETE FROM runs; DELETE FROM meta;"
        )
        stats = IndexStats()

        # --- RunJournal ---
        if self._runjournal_path and self._runjournal_path.exists():
            records = read_runjournal(self._runjournal_path)
            stats = self._index_runjournal(records, stats)

        # --- Event journal ---
        if self._event_dir and self._event_dir.exists():
            segment_result = read_all_segments(self._event_dir)
            stats.corrupt_events_skipped += segment_result.corrupt_lines
            stats = self._index_events(segment_result.events, [], stats)
            integrity_meta = {
                "gaps": segment_result.gaps,
                "missing_archives": segment_result.missing_archives,
                "corrupt_lines": segment_result.corrupt_lines,
                "segments_read": segment_result.segments_read,
            }
            c.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                ("event_integrity", json.dumps(integrity_meta, sort_keys=True)),
            )

        # --- Meta ---
        c.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            ("index_version", str(INDEX_VERSION)),
        )
        c.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            ("build_timestamp", str(time.time())),
        )
        if self._event_dir:
            c.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                ("event_dir", str(self._event_dir)),
            )
        if self._runjournal_path:
            c.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                ("runjournal_path", str(self._runjournal_path)),
            )
        stats.build_seconds = round(time.monotonic() - start, 3)
        c.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            ("build_seconds", str(stats.build_seconds)),
        )
        c.commit()
        return stats

    def _index_runjournal(
        self,
        records: List[Dict[str, Any]],
        stats: IndexStats,
    ) -> IndexStats:
        c = self.conn
        for r in records:
            rtype = r.get("type", "")
            if rtype == "run_started":
                c.execute(
                    "INSERT OR REPLACE INTO runs(run_id, schema_version, protocol_version, started_wall, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        r.get("run_id"),
                        r.get("schema_version"),
                        r.get("protocol_version"),
                        r.get("ts_wall"),
                        "running",
                    ),
                )
                stats.runs_indexed += 1
            elif rtype == "run_finished":
                c.execute(
                    "UPDATE runs SET finished_wall=?, command_count=?, status='finished' WHERE run_id=?",
                    (r.get("ts_wall"), r.get("command_count", 0), r.get("run_id")),
                )
            elif rtype == "run_aborted":
                c.execute(
                    "UPDATE runs SET status='aborted' WHERE run_id=?",
                    (r.get("run_id"),),
                )
            elif rtype == "request_received":
                c.execute(
                    "INSERT OR REPLACE INTO requests(request_id, run_id, command) VALUES (?, ?, ?)",
                    (r.get("request_id"), r.get("run_id"), r.get("command")),
                )
            elif rtype == "dispatch_finished":
                c.execute(
                    "UPDATE requests SET outcome=?, revision_before=?, revision_after=?, elapsed_ms=? "
                    "WHERE request_id=?",
                    (
                        r.get("outcome"),
                        r.get("revision_before"),
                        r.get("revision_after"),
                        r.get("elapsed_ms"),
                        r.get("request_id"),
                    ),
                )
                stats.requests_indexed += 1
        c.commit()
        return stats

    def _index_events(
        self,
        events: Iterable[Dict[str, Any]],
        segment_names: List[str],
        stats: IndexStats,
    ) -> IndexStats:
        c = self.conn
        # Assign run_id from the most recent run_started (if any).
        row = c.execute("SELECT run_id FROM runs ORDER BY started_wall DESC LIMIT 1").fetchone()
        default_run_id = row[0] if row else None

        for event in events:
            revision = event.get("revision")
            if not isinstance(revision, (int, float)):
                stats.corrupt_events_skipped += 1
                continue
            c.execute(
                "INSERT OR REPLACE INTO events(revision, run_id, type, source, target_json, "
                "action_id, timestamp, structural, segment) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    int(revision),
                    event.get("run_id") or default_run_id,
                    event.get("type", ""),
                    event.get("source"),
                    json.dumps(event.get("target"), ensure_ascii=False) if event.get("target") else None,
                    event.get("action_id"),
                    event.get("timestamp"),
                    1 if event.get("structural") else 0,
                    segment_names[0] if segment_names else None,
                ),
            )
            stats.events_indexed += 1
        c.commit()
        return stats

    # --- Query helpers ---------------------------------------------------

    def last_indexed_revision(self) -> int:
        """Highest event revision currently in the index."""
        c = self.conn
        row = c.execute("SELECT MAX(revision) FROM events").fetchone()
        return row[0] if row and row[0] is not None else 0

    def event_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()
        return row[0] if row else 0

    def request_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM requests").fetchone()
        return row[0] if row else 0

    def run_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()
        return row[0] if row else 0

    def meta(self, key: str) -> Optional[str]:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None
