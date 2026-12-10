"""Private staged passive-commit primitives of ``RunJournalWriter``.

These are the commit-evidence seams behind the passive attach's mandatory
commit-on-complete-record rule: the exact newline-terminated bytes, their
append boundary and the file identity are frozen BEFORE anything becomes
visible; one unbuffered append lands them on the writer fd; and the
decision is a strict ``complete``/``absent``/``unavailable`` trichotomy
read back through a private read-only descriptor on the same actual file.

Isolated unit tests on tmp files only: deterministic byte operations, no
fault drivers, no product sessions, no shared state. The writer's ordinary
row path is asserted unchanged alongside.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from src.runjournal import (
    RunJournalWriter,
    read_runjournal,
    reconcile_runjournal_request,
    scan_runjournal,
)

RID = "attach-req-1"


def _writer(tmp_path: Path) -> RunJournalWriter:
    return RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})


def _stage(writer: RunJournalWriter, request_id: str = RID):
    writer.record_request(
        "x11_passive_attach",
        {"command": "x11_passive_attach", "id": request_id},
    )
    return writer._stage_passive_success(
        request_id,
        "x11_passive_attach",
        {
            "status": "ok",
            "outcome": "applied",
            "dispatched": False,
            "binding_id": "b" * 16,
        },
        revision_before=0,
        revision_after=1,
        elapsed=0.001,
    )


class TestStagedPayload:
    def test_payload_frozen_before_any_byte_is_visible(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        assert staged is not None
        assert staged.payload.endswith(b"\n")
        assert staged.start == (tmp_path / "runjournal.jsonl").stat().st_size
        assert staged.attempt == 1
        assert staged.run_id == writer.run_id
        record = json.loads(staged.payload.decode("utf-8"))
        assert record["seq"] == staged.seq
        assert record["run_id"] == staged.run_id
        assert record["type"] == "dispatch_finished"
        assert record["request_id"] == RID
        assert record["response_status"] == "ok"
        assert record["outcome_certainty"] == "applied"
        writer.finish()

    def test_resolve_before_append_proves_absence(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "absent"
        writer.finish()

    def test_stage_returns_none_on_closed_writer(self, tmp_path):
        writer = _writer(tmp_path)
        writer.finish()
        assert writer._stage_passive_success(
            RID,
            "x11_passive_attach",
            {"status": "ok", "outcome": "applied"},
            revision_before=0,
            revision_after=0,
            elapsed=0.0,
        ) is None

    def test_stage_refuses_entry_that_is_not_terminal_success(self, tmp_path):
        writer = _writer(tmp_path)
        writer.record_request(
            "x11_passive_attach",
            {"command": "x11_passive_attach", "id": RID},
        )
        path = tmp_path / "runjournal.jsonl"
        size_before = path.stat().st_size
        seq_before = writer._seq
        refused = writer._stage_passive_success(
            RID,
            "x11_passive_attach",
            {"status": "error", "outcome": "not_applied", "dispatched": False},
            revision_before=0,
            revision_after=0,
            elapsed=0.0,
        )
        assert refused is None
        assert writer._seq == seq_before  # no sequence burned on refusal
        assert path.stat().st_size == size_before  # nothing became visible
        writer.finish()

    def test_stage_refuses_unrecorded_ingress_attempt(self, tmp_path):
        writer = _writer(tmp_path)
        assert writer._stage_passive_success(
            "never-recorded",
            "x11_passive_attach",
            {"status": "ok", "outcome": "applied"},
            revision_before=0,
            revision_after=0,
            elapsed=0.0,
        ) is None
        writer.finish()


class TestAppendAndResolve:
    def test_append_lands_exact_bytes_and_resolves_complete(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        written = writer._append_staged_passive_success(staged)
        assert written == len(staged.payload)
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "complete"
        assert verdict["seq"] == staged.seq
        assert verdict["attempt"] == staged.attempt
        assert verdict["start"] == staged.start
        assert verdict["length"] == len(staged.payload)
        data = (tmp_path / "runjournal.jsonl").read_bytes()
        assert data[staged.start:] == staged.payload
        writer.finish()
        assert scan_runjournal(tmp_path / "runjournal.jsonl") == []
        recon = reconcile_runjournal_request(tmp_path / "runjournal.jsonl", RID)
        assert recon["status"] == "complete"
        assert recon["certainty"] == "applied"
        assert recon["attempt_count"] == 1

    def test_append_refused_when_boundary_moved(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        with open(tmp_path / "runjournal.jsonl", "ab") as intruder:
            intruder.write(b'{"foreign":"row"}\n')
        with pytest.raises(OSError):
            writer._append_staged_passive_success(staged)
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        writer.finish()

    def test_intervening_finish_is_not_a_selection_receipt(
        self, tmp_path,
    ):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer.finish()
        with pytest.raises(OSError):
            writer._append_staged_passive_success(staged)
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        assert reconcile_runjournal_request(writer.path, RID)["certainty"] == "unknown"

    def test_short_write_is_unavailable_not_success(self, tmp_path, monkeypatch):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        real_write = os.write

        def half_write(fd, data):
            return real_write(fd, data[: len(data) // 2])

        monkeypatch.setattr(os, "write", half_write)
        with pytest.raises(OSError):
            writer._append_staged_passive_success(staged)
        monkeypatch.undo()
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        assert verdict["reason"] == "partial_record"
        writer.finish()


class TestEvidenceNeverRounded:
    def test_partial_body_is_unavailable_and_invisible_to_readers(
        self, tmp_path,
    ):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        path = tmp_path / "runjournal.jsonl"
        data = path.read_bytes()
        with open(path, "r+b") as cut:
            cut.truncate(len(data) - 1)  # everything but the newline
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        public = read_runjournal(path)
        assert not any(
            r.get("type") == "dispatch_finished" and r.get("request_id") == RID
            for r in public
        )
        writer.finish()

    def test_later_row_never_legitimizes_a_partial_body(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        path = tmp_path / "runjournal.jsonl"
        data = path.read_bytes()
        with open(path, "r+b") as cut:
            cut.truncate(len(data) - 1)
        writer.record_request(
            "x11_passive_attach", {"command": "x11_passive_attach", "id": "replay"}
        )
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        public = read_runjournal(path)
        assert not any(
            r.get("type") == "dispatch_finished" and r.get("request_id") == RID
            for r in public
        )
        writer.finish()

    def test_overwritten_region_is_unavailable(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        path = tmp_path / "runjournal.jsonl"
        with open(path, "r+b") as fh:
            fh.seek(staged.start + 10)
            fh.write(b"X")
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        assert verdict["reason"] == "bytes_differ"
        writer.finish()

    def test_replaced_path_is_unavailable(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        path = tmp_path / "runjournal.jsonl"
        replacement = tmp_path / "elsewhere.jsonl"
        replacement.write_bytes(path.read_bytes())
        os.replace(replacement, path)
        writer._append_staged_passive_success(staged)
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        writer.finish()

    def test_moved_path_loses_named_path_identity(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        (tmp_path / "runjournal.jsonl").rename(tmp_path / "moved.jsonl")
        # The bytes are complete in the very same inode, but the NAMED path
        # no longer identifies that file, which is part of the consumer
        # contract: disclosed as unavailable, never claimed as success.
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        writer.finish()

    def test_nonnewline_predecessor_byte_blocks_the_commit(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        path = tmp_path / "runjournal.jsonl"
        with open(path, "r+b") as fh:
            fh.seek(staged.start - 1)
            fh.write(b"X")  # destroys the previous row's newline
        verdict = writer._resolve_staged_passive_success(staged)
        assert verdict["verdict"] == "unavailable"
        assert verdict["reason"] == "boundary_not_newline"
        # With the boundary broken, no consumer can read either row as a
        # whole JSONL line any more — the exact bytes never count.
        public = read_runjournal(path)
        assert not any(r.get("request_id") == RID for r in public)
        writer.finish()

    def test_generic_reader_skips_valid_json_without_newline(self, tmp_path):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)
        path = tmp_path / "runjournal.jsonl"
        data = path.read_bytes()
        assert data.endswith(b"\n")
        with open(path, "r+b") as fh:
            fh.truncate(len(data) - 1)
        # The trailing fragment parses as JSON yet is never a record; the
        # valid preceding file content is untouched.
        records = read_runjournal(path)
        assert [(r["type"], r.get("request_id")) for r in records] == [
            ("run_started", None), ("request_received", RID),
        ]
        assert reconcile_runjournal_request(path, RID)["certainty"] == "unknown"
        writer.finish()

    def test_resolve_failure_falls_to_unavailable(self, tmp_path, monkeypatch):
        writer = _writer(tmp_path)
        staged = _stage(writer)
        writer._append_staged_passive_success(staged)

        def broken_open(*args, **kwargs):
            raise OSError("blocked")

        monkeypatch.setattr(os, "open", broken_open)
        verdict = writer._resolve_staged_passive_success(staged)
        monkeypatch.undo()
        assert verdict["verdict"] == "unavailable"
        writer.finish()

    def test_none_attempt_is_absent(self, tmp_path):
        writer = _writer(tmp_path)
        assert writer._resolve_staged_passive_success(None) == {
            "verdict": "absent",
            "reason": "nothing_staged",
        }
        writer.finish()


class TestOrdinaryRowsUnchanged:
    def test_ordinary_path_shapes_and_gap_tolerance(self, tmp_path):
        writer = _writer(tmp_path)
        rid = writer.record_request(
            "observe", {"command": "observe", "id": "obs-1"},
        )
        assert writer.record_response(
            rid, "observe", {"status": "ok"},
            revision_before=0, revision_after=0, elapsed=0.0,
        ) is None
        staged = _stage(writer)  # ingress is written; its terminal row is not
        assert staged is not None
        rid2 = writer.record_request(
            "observe", {"command": "observe", "id": "obs-2"},
        )
        writer.record_response(
            rid2, "observe", {"status": "ok"},
            revision_before=0, revision_after=0, elapsed=0.0,
        )
        records = read_runjournal(tmp_path / "runjournal.jsonl")
        assert [(r["type"], r.get("request_id")) for r in records] == [
            ("run_started", None), ("request_received", rid),
            ("dispatch_finished", rid), ("request_received", RID),
            ("request_received", rid2), ("dispatch_finished", rid2),
        ]
        seqs = [r["seq"] for r in records]
        assert seqs == sorted(seqs)
        writer.finish()
        # A staged-but-unwritten sequence number leaves a gap, which the
        # structural scan tolerates (monotonic, not contiguous).
        assert scan_runjournal(tmp_path / "runjournal.jsonl") == []
