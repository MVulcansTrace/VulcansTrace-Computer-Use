"""Tests for ``src/history/fingerprints.py`` — session fingerprints."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.history.fingerprints import (
    FINGERPRINT_VERSION,
    SessionFingerprint,
    session_fingerprint,
)
from src.history.index import HistoryIndex
from src.runjournal import RunJournalWriter


# --- Helpers -------------------------------------------------------------

def _build_index_with_commands(
    tmp_path: Path,
    commands: list[tuple[str, str, float]],
) -> HistoryIndex:
    """Build an index from a RunJournal with (command, outcome, elapsed) tuples."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    rj_path = tmp_path / "rj.jsonl"
    rj = RunJournalWriter(rj_path, protocol_version=9)
    for cmd, outcome, elapsed in commands:
        rid = rj.record_request(cmd, {"command": cmd})
        rj.record_response(
            rid, cmd, {"status": outcome},
            revision_before=0, revision_after=1, elapsed=elapsed,
        )
    rj.finish()
    idx = HistoryIndex(":memory:", runjournal_path=rj_path)
    idx.build_from_sources()
    return idx


# --- Digest determinism --------------------------------------------------


class TestDigestDeterminism:
    def test_equivalent_runs_same_digest(self, tmp_path):
        cmds = [("observe", "ok", 0.1), ("status", "ok", 0.05), ("act", "ok", 0.3)]
        idx1 = _build_index_with_commands(tmp_path / "a", cmds)
        idx2 = _build_index_with_commands(tmp_path / "b", cmds)
        fp1 = session_fingerprint(idx1)
        fp2 = session_fingerprint(idx2)
        assert fp1.digest() == fp2.digest()
        idx1.close()
        idx2.close()

    def test_different_outcomes_different_digest(self, tmp_path):
        cmds_a = [("observe", "ok", 0.1), ("act", "ok", 0.3)]
        cmds_b = [("observe", "ok", 0.1), ("act", "error", 0.3)]
        idx1 = _build_index_with_commands(tmp_path / "a", cmds_a)
        idx2 = _build_index_with_commands(tmp_path / "b", cmds_b)
        fp1 = session_fingerprint(idx1)
        fp2 = session_fingerprint(idx2)
        assert fp1.digest() != fp2.digest()
        idx1.close()
        idx2.close()

    def test_different_commands_different_digest(self, tmp_path):
        cmds_a = [("observe", "ok", 0.1)]
        cmds_b = [("status", "ok", 0.1)]
        idx1 = _build_index_with_commands(tmp_path / "a", cmds_a)
        idx2 = _build_index_with_commands(tmp_path / "b", cmds_b)
        fp1 = session_fingerprint(idx1)
        fp2 = session_fingerprint(idx2)
        assert fp1.digest() != fp2.digest()
        idx1.close()
        idx2.close()


# --- Fingerprint sections ------------------------------------------------


class TestFingerprintSections:
    def test_environment(self, tmp_path):
        idx = _build_index_with_commands(tmp_path, [("observe", "ok", 0.1)])
        fp = session_fingerprint(idx)
        assert fp.environment["protocol_version"] == 9
        assert fp.environment["status"] == "finished"
        idx.close()

    def test_selector_distribution(self, tmp_path):
        idx = _build_index_with_commands(tmp_path, [
            ("observe", "ok", 0.1), ("observe", "ok", 0.1), ("act", "error", 0.3),
        ])
        fp = session_fingerprint(idx)
        assert fp.selector_distribution["command_count"] == 3
        assert fp.selector_distribution["commands"]["observe"]["ok"] == 2
        assert fp.selector_distribution["commands"]["act"]["error"] == 1
        idx.close()

    def test_outcome_recovery(self, tmp_path):
        idx = _build_index_with_commands(tmp_path, [
            ("observe", "ok", 0.1), ("act", "error", 0.3), ("recover", "ok", 0.2),
        ])
        fp = session_fingerprint(idx)
        assert fp.outcome_recovery["outcomes"]["ok"] == 2
        assert fp.outcome_recovery["outcomes"]["error"] == 1
        assert fp.outcome_recovery["recovery_invocations"] == 1
        idx.close()

    def test_performance(self, tmp_path):
        idx = _build_index_with_commands(tmp_path, [
            ("observe", "ok", 0.1), ("act", "ok", 0.5), ("status", "ok", 0.05),
        ])
        fp = session_fingerprint(idx)
        assert "p50_ms" in fp.performance
        assert "p95_ms" in fp.performance
        assert fp.performance["min_ms"] == 50.0
        assert fp.performance["max_ms"] == 500.0
        idx.close()

    def test_version(self, tmp_path):
        idx = _build_index_with_commands(tmp_path, [("observe", "ok", 0.1)])
        fp = session_fingerprint(idx)
        assert fp.version == FINGERPRINT_VERSION
        idx.close()

    def test_empty_index_fingerprint(self, tmp_path):
        idx = HistoryIndex(":memory:")
        idx.build_from_sources()
        fp = session_fingerprint(idx)
        assert fp.run_id == ""
        assert fp.digest()  # still produces a digest
        idx.close()
