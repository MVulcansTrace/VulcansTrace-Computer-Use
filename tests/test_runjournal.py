"""Tests for ``src/runjournal.py`` — RunJournal writer + session integration.

Unit tests exercise the writer directly (no desktop needed). Integration tests
use the ``FakeBackend`` from ``tests.test_session`` to verify that every command
flowing through ``DesktopSession.process()`` is recorded in ``runjournal.jsonl``.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.runjournal import (
    RUNJOURNAL_SCHEMA_VERSION,
    RunJournalWriter,
    canonical_request_digest,
    reconcile_runjournal_request,
    read_runjournal,
)


# --- Unit tests: RunJournalWriter ----------------------------------------

class TestRunJournalWriter:
    def test_run_started_written_on_open(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl", protocol_version=9)
        records = read_runjournal(tmp_path / "rj.jsonl")
        assert records[0]["type"] == "run_started"
        assert records[0]["protocol_version"] == 9
        assert records[0]["schema_version"] == RUNJOURNAL_SCHEMA_VERSION
        assert records[0]["provenance"]["protocol_version"] == 9
        assert "tool_commit" in records[0]["provenance"]
        assert "pin_manifest_hash" in records[0]["provenance"]
        assert len(records[0]["run_id"]) >= 16
        rj.finish()

    def test_request_response_cycle(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("observe", {"command": "observe"})
        rj.record_response(
            rid, "observe", {"status": "ok"},
            revision_before=0, revision_after=1, elapsed=0.5,
        )
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        types = [r["type"] for r in records]
        assert types == [
            "run_started", "request_received", "dispatch_finished", "run_finished",
        ]
        assert records[1]["request_id"] == rid
        assert records[1]["command"] == "observe"
        assert records[2]["outcome"] == "ok"
        assert records[2]["response_status"] == "ok"
        assert records[2]["outcome_certainty"] == "applied"
        assert records[2]["revision_before"] == 0
        assert records[2]["revision_after"] == 1
        assert records[2]["elapsed_ms"] == 500.0

    def test_sensitive_fields_redacted(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rj.record_request("act", {
            "command": "act",
            "password": "supersecret_xyz",
            "token": "bearer_abc123",
            "action": {"type": "click", "name": "OK"},
        })
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        text = json.dumps(records)
        assert "supersecret_xyz" not in text
        assert "bearer_abc123" not in text
        assert records[1]["args"]["password"] == "***REDACTED***"
        assert records[1]["args"]["token"] == "***REDACTED***"
        # Non-sensitive fields pass through.
        assert records[1]["args"]["action"]["name"] == "OK"

    def test_long_text_truncated(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rj.record_request("type", {
            "command": "type",
            "text": "x" * 1000,
        })
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        text_val = records[1]["args"]["text"]
        assert "sha256:" in text_val  # redacted with hash (no raw preview)
        assert "x" * 1000 not in text_val  # raw text not present
        assert len(text_val) < 100  # compact redaction marker

    def test_response_projection_drops_heavy_fields(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("observe", {})
        rj.record_response(
            rid, "observe",
            {"status": "ok", "scene": {"huge": "data"}, "controls": [1, 2, 3], "revision": 42},
            revision_before=0, revision_after=42, elapsed=0.1,
        )
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        proj = records[2]["response_projection"]
        assert "scene" not in proj
        assert "controls" not in proj
        assert proj["status"] == "ok"
        assert proj["revision"] == 42

    def test_error_recorded(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("act", {})
        rj.record_error(
            rid, "act", "ValueError: bad action",
            revision_before=0, revision_after=0, elapsed=0.1,
        )
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        assert records[2]["outcome"] == "error"
        assert records[2]["response_status"] == "error"
        assert records[2]["outcome_certainty"] == "unknown"
        assert "ValueError" in records[2]["error"]

    def test_transport_reconciliation_is_append_only_and_redacted(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rj.record_transport_reconciliation(
            request_id="wire-7",
            command="act",
            transport="unix_socket",
            refusal_reason="cancelled",
            receipt={
                "outcome": "indeterminate",
                "reason": "x" * 1000,
                "detail": "mutation may have completed",
            },
        )
        rj.finish()
        record = read_runjournal(tmp_path / "rj.jsonl")[1]
        assert record["type"] == "transport_reconciled"
        assert record["request_id"] == "wire-7"
        assert record["receipt"]["outcome"] == "indeterminate"
        assert "sha256:" in record["receipt"]["reason"]

    def test_response_can_report_unknown_dispatch_certainty(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("act", {"command": "act"})
        rj.record_response(
            rid,
            "act",
            {"status": "error", "outcome": "unknown"},
            revision_before=1,
            revision_after=1,
            elapsed=0.1,
        )
        rj.finish()

        record = read_runjournal(tmp_path / "rj.jsonl")[2]
        assert record["response_status"] == "error"
        assert record["outcome_certainty"] == "unknown"

    def test_run_finished_has_command_count(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rj.record_request("status", {})
        rj.record_request("observe", {})
        rj.record_request("act", {})
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        finished = [r for r in records if r["type"] == "run_finished"]
        assert len(finished) == 1
        assert finished[0]["command_count"] == 3

    def test_finish_is_idempotent(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rj.finish()
        rj.finish()  # second call is a no-op
        records = read_runjournal(tmp_path / "rj.jsonl")
        finished = [r for r in records if r["type"] == "run_finished"]
        assert len(finished) == 1

    def test_crash_readability_skips_truncated_line(self, tmp_path):
        """A partial final line (from a crash) is silently skipped."""
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"abc"}\n'
            '{"seq":2,"type":"request_received","comman'  # truncated
        )
        records = read_runjournal(p)
        assert len(records) == 1
        assert records[0]["type"] == "run_started"

    def test_empty_file_returns_empty_list(self, tmp_path):
        assert read_runjournal(tmp_path / "nonexistent.jsonl") == []

    def test_seq_is_monotonic(self, tmp_path):
        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        for i in range(5):
            rid = rj.record_request("status", {})
            rj.record_response(rid, "status", {"status": "ok"},
                               revision_before=0, revision_after=0, elapsed=0.0)
        rj.finish()
        records = read_runjournal(tmp_path / "rj.jsonl")
        seqs = [r["seq"] for r in records]
        assert seqs == sorted(seqs)
        assert seqs[0] == 1
        assert seqs[-1] == len(records)


# --- Integration tests: session.process() → runjournal.jsonl --------------

class TestSessionRunJournalIntegration:
    """Verify that process() records every command to runjournal.jsonl."""

    def test_status_command_recorded(self, tmp_path):
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        result = session.process({"command": "status"})
        assert isinstance(result, dict)
        session.close()

        records = read_runjournal(tmp_path / "session" / "runjournal.jsonl")
        types = [r["type"] for r in records]
        assert "run_started" in types
        assert "request_received" in types
        assert "dispatch_finished" in types
        assert "run_finished" in types
        # The status command was recorded.
        reqs = [r for r in records if r["type"] == "request_received"]
        assert any(r["command"] == "status" for r in reqs)

    def test_multiple_commands_recorded(self, tmp_path):
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        session.process({"command": "hello"})
        session.process({"command": "status"})
        session.close()

        records = read_runjournal(tmp_path / "session" / "runjournal.jsonl")
        commands = [
            r["command"] for r in records if r["type"] == "request_received"
        ]
        assert "hello" in commands
        assert "status" in commands
        finished = [r for r in records if r["type"] == "run_finished"]
        assert finished[0]["command_count"] == 2

    def test_unknown_command_error_recorded(self, tmp_path):
        from src.script.schema import ScriptError
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        with pytest.raises(ScriptError):
            session.process({"command": "nonexistent_command"})
        session.close()

        records = read_runjournal(tmp_path / "session" / "runjournal.jsonl")
        errors = [r for r in records if r.get("outcome") == "error"]
        assert len(errors) >= 1
        assert "nonexistent_command" in errors[0].get("error", "")

    def test_validation_error_journals_not_applied(self, tmp_path):
        """A never-dispatched validation error is certainly not applied.

        The journal is what rounds are scored from, so recording ``unknown``
        for a request that never reached the desktop let artifact triage read
        a malformed call as a real post-dispatch uncertainty.
        """
        from src.script.schema import ScriptError
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        for request in (
            {"command": "type", "text": "", "mode": "best_effort"},
            {"command": "type", "query": {"name": "x"}, "text": "y",
             "submit": {"neither": True}, "mode": "best_effort"},
            {"command": "fill_form", "fields": {"a": "b"},
             "submit": {"neither": True}, "mode": "best_effort"},
        ):
            with pytest.raises(ScriptError):
                session.process(request)
        session.close()

        records = read_runjournal(tmp_path / "session" / "runjournal.jsonl")
        errors = [r for r in records if r.get("outcome") == "error"]
        assert len(errors) == 3
        assert [r["outcome_certainty"] for r in errors] == ["not_applied"] * 3
        # Nothing was dispatched, so no scene revision moved.
        assert all(r["revision_before"] == r["revision_after"] for r in errors)

    def test_runjournal_alongside_session_jsonl(self, tmp_path):
        """Both journals coexist; session.jsonl is unchanged."""
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        session.process({"command": "status"})
        session.close()

        assert (tmp_path / "session" / "session.jsonl").exists()
        assert (tmp_path / "session" / "runjournal.jsonl").exists()

    def test_password_redacted_in_journal(self, tmp_path):
        """A sensitive field in a request never reaches the journal."""
        from tests.test_session import FakeBackend, _session

        session = _session(tmp_path, FakeBackend())
        session.process({
            "command": "act",
            "password": "leaked_secret_xyz",
            "action": {"type": "click", "name": "Test"},
            "mode": "best_effort",
        })
        session.close()

        text = (tmp_path / "session" / "runjournal.jsonl").read_text()
        assert "leaked_secret_xyz" not in text


class TestDurabilityAndCrashRecovery:
    """Crash-readable prefix, incomplete-run detection, corruption scan."""

    def test_incomplete_previous_run_marked_aborted(self, tmp_path):
        """A crashed (unfinished) run is marked run_aborted by the next writer."""
        p = tmp_path / "rj.jsonl"
        rj1 = RunJournalWriter(p, protocol_version=9)
        rj1.record_request("status", {"command": "status"})
        rj1._file.close()  # simulate crash — no finish() called

        rj2 = RunJournalWriter(p, protocol_version=9)
        rj2.finish()

        records = read_runjournal(p)
        types = [r["type"] for r in records]
        assert "run_aborted" in types
        aborted = [r for r in records if r["type"] == "run_aborted"][0]
        assert "did not finish" in aborted["reason"]
        # The run_aborted carries the FIRST run's run_id.
        assert aborted["run_id"] == records[0]["run_id"]

    def test_completed_previous_run_not_marked(self, tmp_path):
        """A properly finished run is NOT marked as incomplete."""
        p = tmp_path / "rj.jsonl"
        rj1 = RunJournalWriter(p)
        rj1.finish()

        rj2 = RunJournalWriter(p)
        rj2.finish()

        records = read_runjournal(p)
        aborted = [r for r in records if r["type"] == "run_aborted"]
        assert len(aborted) == 0

    def test_stable_external_request_id_reconciles_exact_not_applied_retry(
        self, tmp_path
    ):
        p = tmp_path / "rj.jsonl"
        request = {
            "command": "act",
            "id": "mission-request:stable",
            "transport": "stdio",
            "action": {"type": "click", "name": "Run"},
        }
        first = RunJournalWriter(p)
        request_id = first.record_request("act", request)
        first.record_response(
            request_id,
            "act",
            {"status": "action_failed", "outcome": "not_applied"},
            revision_before=1,
            revision_after=1,
            elapsed=0.1,
        )
        first.finish()

        second = RunJournalWriter(p)
        retried_id = second.record_request("act", request)
        second.record_response(
            retried_id,
            "act",
            {"status": "ok", "outcome": "applied"},
            revision_before=1,
            revision_after=2,
            elapsed=0.1,
        )
        second.finish()

        assert request_id == retried_id == "mission-request:stable"
        reconciled = reconcile_runjournal_request(p, request_id)
        assert reconciled["certainty"] == "applied"
        assert reconciled["attempt_count"] == 2
        assert reconciled["request_sha256"] == canonical_request_digest(request)
        from src.runjournal import scan_runjournal

        assert scan_runjournal(p) == []

    def test_request_digest_drift_makes_stable_id_unknown(self, tmp_path):
        p = tmp_path / "rj.jsonl"
        first = RunJournalWriter(p)
        request_id = first.record_request(
            "act",
            {"command": "act", "id": "mission-request:drift", "value": 1},
        )
        first.record_response(
            request_id,
            "act",
            {"status": "action_failed", "outcome": "not_applied"},
            revision_before=0,
            revision_after=0,
            elapsed=0.1,
        )
        first.finish()
        second = RunJournalWriter(p)
        second.record_request(
            "act",
            {"command": "act", "id": "mission-request:drift", "value": 2},
        )
        second.finish()

        reconciled = reconcile_runjournal_request(p, request_id)
        assert reconciled["certainty"] == "unknown"
        assert reconciled["drift"] == [
            "request digest changed across stable request ID attempts"
        ]

    @pytest.mark.parametrize("status", ["risk_policy_blocked", "resource_policy_blocked"])
    def test_a_policy_refusal_with_nothing_measured_is_not_applied(self, tmp_path, status):
        """A refused `type` must not read back from history as applied."""
        p = tmp_path / "rj.jsonl"
        writer = RunJournalWriter(p)
        request_id = writer.record_request(
            "type", {"command": "type", "id": "r3", "text": "sudo rm -rf /tmp/x"}
        )
        writer.record_response(
            request_id,
            "type",
            {"status": status, "error": "Risk policy blocked: prohibited pattern"},
            revision_before=2,
            revision_after=2,
            elapsed=0.1,
        )
        writer.finish()

        finished = [r for r in read_runjournal(p) if r["type"] == "dispatch_finished"]
        assert finished[-1]["outcome_certainty"] == "not_applied"
        reconciled = reconcile_runjournal_request(p, request_id)
        assert (reconciled["status"], reconciled["certainty"]) == ("complete", "not_applied")

    @pytest.mark.parametrize("measured", [True, False], ids=["measured", "nothing-measured"])
    def test_an_error_rows_own_execution_survives_reconciliation(self, tmp_path, measured):
        """An error row journals its scoped execution on the row
        itself, beside no response projection. The reconciled attempt
        carries it exactly as journalled - an unresolved auxiliary leg
        included - and reports the row's own certainty; a row that recorded
        no evidence carries none."""
        from src.platform.dispatch_scope import (
            AUXILIARY,
            mark,
            record_effect,
            record_unresolved,
            request_scope,
        )

        p = tmp_path / "rj.jsonl"
        rj = RunJournalWriter(p)
        request = {
            "command": "act",
            "id": "mission-request:error-row",
            "action": {"type": "click", "name": "Run"},
        }
        request_id = rj.record_request("act", request)
        with request_scope():
            if measured:
                mark("preparation", ownership=AUXILIARY)
                record_unresolved("preparation_left_unresolved")
                mark()
                record_effect("not_applied")
            rj.record_error(
                request_id, "act", "KeyboardInterrupt: interrupted",
                revision_before=0, revision_after=0, elapsed=0.1,
                exception=KeyboardInterrupt("interrupted"), request=request,
            )
        rj.finish()

        [row] = [r for r in read_runjournal(p) if r["type"] == "dispatch_finished"]
        reconciled = reconcile_runjournal_request(p, request_id)
        [attempt] = reconciled["attempts"]
        assert attempt["finished"]["outcome_certainty"] == row["outcome_certainty"]
        assert reconciled["certainty"] == row["outcome_certainty"]
        if measured:
            assert row["execution"]["unresolved_effects"] is True
            assert attempt["finished"]["execution"] == row["execution"]
        else:
            assert "execution" not in row
            assert "execution" not in attempt["finished"]

    def test_scan_clean_journal(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        rj = RunJournalWriter(p)
        rid = rj.record_request("status", {})
        rj.record_response(rid, "status", {"status": "ok"},
                           revision_before=0, revision_after=0, elapsed=0.1)
        rj.finish()
        assert scan_runjournal(p) == []

    def test_scan_truncated_json(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"a"}\n'
            '{"seq":2,"type":"request_receiv'  # truncated
        )
        problems = scan_runjournal(p)
        assert any("invalid JSON" in prob for prob in problems)

    def test_scan_missing_run_finished(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        p.write_text('{"seq":1,"type":"run_started","run_id":"a"}\n')
        problems = scan_runjournal(p)
        assert any("missing run_finished" in prob for prob in problems)

    def test_scan_duplicate_request_id(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"a"}\n'
            '{"seq":2,"type":"request_received","run_id":"a","request_id":"dup1"}\n'
            '{"seq":3,"type":"request_received","run_id":"a","request_id":"dup1"}\n'
            '{"seq":4,"type":"run_finished","run_id":"a"}\n'
        )
        problems = scan_runjournal(p)
        assert any("duplicate request_id" in prob for prob in problems)

    def test_scan_nonexistent_file(self, tmp_path):
        from src.runjournal import scan_runjournal
        assert scan_runjournal(tmp_path / "nope.jsonl") == ["file does not exist"]

    def test_scan_invalid_utf8(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        p.write_bytes(b'{"seq":1,"type":"run_started","run_id":"a"}\n\xff\xfe\xfd\n')
        problems = scan_runjournal(p)
        assert any("UTF-8" in prob for prob in problems)

    def test_scan_non_monotonic_seq(self, tmp_path):
        from src.runjournal import scan_runjournal
        p = tmp_path / "rj.jsonl"
        p.write_text(
            '{"seq":1,"type":"run_started","run_id":"a"}\n'
            '{"seq":5,"type":"request_received","run_id":"a","request_id":"x"}\n'
            '{"seq":3,"type":"dispatch_finished","run_id":"a","request_id":"x"}\n'
            '{"seq":4,"type":"run_finished","run_id":"a"}\n'
        )
        problems = scan_runjournal(p)
        assert any("non-monotonic" in prob for prob in problems)
