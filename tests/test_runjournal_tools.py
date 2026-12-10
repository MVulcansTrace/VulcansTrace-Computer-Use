"""Tests for ``src/runjournal_tools.py`` — offline RunJournal tooling.

All tests read/write JSONL files only — no desktop connection needed.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.runjournal import RunJournalWriter
from src.runjournal_tools import (
    diff_journals,
    inspect_journal,
    summarize_journal,
    validate_journal,
)


# --- Fixtures ------------------------------------------------------------

def _make_journal(
    path: Path,
    *,
    commands: list[tuple[str, str]] | None = None,
    finish: bool = True,
) -> None:
    """Create a clean journal with the given (command, outcome) pairs."""
    rj = RunJournalWriter(path, protocol_version=9)
    for cmd, outcome in (commands or []):
        rid = rj.record_request(cmd, {"command": cmd})
        rj.record_response(
            rid, cmd, {"status": outcome},
            revision_before=0, revision_after=1, elapsed=0.1,
        )
    if finish:
        rj.finish()


# --- inspect -------------------------------------------------------------

class TestInspect:
    def test_includes_record_types(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("status", "ok"), ("observe", "ok")])
        text = inspect_journal(p)
        assert "run_started" in text
        assert "request_received" in text
        assert "dispatch_finished" in text
        assert "run_finished" in text

    def test_shows_commands(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("observe", "ok")])
        text = inspect_journal(p)
        assert "observe" in text

    def test_empty_file(self, tmp_path):
        assert "empty" in inspect_journal(tmp_path / "nope.jsonl")


# --- validate ------------------------------------------------------------

class TestValidate:
    def test_clean_journal_no_problems(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("status", "ok")])
        assert validate_journal(p) == []

    def test_truncated_json_flagged(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"a","schema_version":1}\n'
            '{"seq":2,"type":"request_receiv'
        )
        problems = validate_journal(p)
        assert any("invalid JSON" in prob for prob in problems)

    def test_missing_run_finished_flagged(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("status", "ok")], finish=False)
        problems = validate_journal(p)
        assert any("missing run_finished" in prob for prob in problems)

    def test_stale_schema_flagged(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"a","schema_version":99}\n'
            '{"seq":2,"type":"run_finished","run_id":"a"}\n'
        )
        problems = validate_journal(p)
        assert any("schema version mismatch" in prob for prob in problems)


# --- summarize -----------------------------------------------------------

class TestSummarize:
    def test_basic_summary(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("status", "ok"), ("observe", "ok"), ("act", "error")])
        text = summarize_journal(p)
        assert "commands=3" in text
        assert "ok:2" in text
        assert "error:1" in text
        assert "status=finished" in text

    def test_incomplete_status(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        _make_journal(p, commands=[("status", "ok")], finish=False)
        text = summarize_journal(p)
        assert "status=incomplete" in text

    def test_empty_file(self, tmp_path):
        assert "empty" in summarize_journal(tmp_path / "nope.jsonl")


# --- diff ----------------------------------------------------------------

class TestDiff:
    def test_identical_journals_no_divergence(self, tmp_path):
        a = tmp_path / "a.jsonl"
        b = tmp_path / "b.jsonl"
        cmds = [("status", "ok"), ("observe", "ok")]
        _make_journal(a, commands=cmds)
        _make_journal(b, commands=cmds)
        text = diff_journals(a, b)
        assert "No divergence" in text

    def test_outcome_divergence_detected(self, tmp_path):
        a = tmp_path / "a.jsonl"
        b = tmp_path / "b.jsonl"
        _make_journal(a, commands=[("status", "ok"), ("observe", "ok"), ("act", "ok")])
        _make_journal(b, commands=[("status", "ok"), ("observe", "error"), ("act", "ok")])
        text = diff_journals(a, b)
        assert "First divergence" in text
        assert "command #2" in text
        assert "outcome mismatch" in text
        assert "A=ok" in text
        assert "B=error" in text

    def test_command_divergence_detected(self, tmp_path):
        a = tmp_path / "a.jsonl"
        b = tmp_path / "b.jsonl"
        _make_journal(a, commands=[("status", "ok"), ("observe", "ok")])
        _make_journal(b, commands=[("status", "ok"), ("act", "ok")])
        text = diff_journals(a, b)
        assert "command mismatch" in text
        assert "observe" in text
        assert "act" in text

    def test_length_divergence_detected(self, tmp_path):
        a = tmp_path / "a.jsonl"
        b = tmp_path / "b.jsonl"
        _make_journal(a, commands=[("status", "ok"), ("observe", "ok")])
        _make_journal(b, commands=[("status", "ok")])
        text = diff_journals(a, b)
        assert "ended early" in text

    def test_outcome_deltas_listed(self, tmp_path):
        a = tmp_path / "a.jsonl"
        b = tmp_path / "b.jsonl"
        _make_journal(a, commands=[("status", "ok"), ("observe", "ok"), ("act", "ok")])
        _make_journal(b, commands=[("status", "ok"), ("observe", "error"), ("act", "error")])
        text = diff_journals(a, b)
        assert "Outcome deltas" in text
        assert "#2" in text
        assert "#3" in text
