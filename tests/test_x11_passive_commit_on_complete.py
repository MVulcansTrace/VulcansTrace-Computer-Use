"""Passive attach commit-on-complete-record: transaction edge unit tests.

The rule is mandatory for every ``x11_passive_attach`` of
the opt-in proof: the commit point is the attempt's own complete, verified
terminal success record. These tests pin the edge handling around that
point with a real ``RunJournalWriter`` on tmp files, fake witness/backend
stand-ins, and one-shot instance-scoped typed seams on the writer's
private append — the same seam family the review probes arm. No fault
drivers, no signals, no desktop, no product sessions.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

import pytest

from src.runjournal import (
    RunJournalWriter,
    read_runjournal,
    reconcile_runjournal_request,
)
from src.runjournal_redaction import content_hash
from src.x11_passive_context import PassiveContext

XID = 424242
GENERATION = 1
OFFER = "offer-secret"
BINDING_A = "aaaaaaaaaaaaaaaa"


class _FakeWatch:
    """The old anchor watch: the commit barrier reads continuity only."""

    def status(self, xid: int) -> str:
        return "destroyed"


class _FakeWitness:
    """The dedicated witness: a constant, positively live sample."""

    def __init__(self, xid: int, generation: int) -> None:
        self._read = {
            "state": "live",
            "window_id": xid,
            "title": "PFR B",
            "generation": generation,
        }

    def read(self) -> Dict[str, Any]:
        return dict(self._read)

    def close(self) -> None:
        pass


class _FakeBackend:
    def __init__(self, xid: int) -> None:
        self._anchor_watch = _FakeWatch()
        self._anchor_watch_requested = {xid}
        self._exact_native_anchor = xid
        self._window_id = xid
        # Pristine-then-pinned close custody: no A1 record, sweep available.
        self._pending_native_closes: Dict[str, Any] = {}
        self._pending_close_store = object()

    def pending_close_records(self):
        return []


class _FakeSession:
    def __init__(self, journal: Optional[RunJournalWriter], xid: int) -> None:
        self._runjournal = journal
        self._scene_revision = 3
        self.backend = _FakeBackend(xid)
        self._exact_native_binding: Dict[str, Any] = {
            "native_id": xid,
            "attachment_epoch": 1,
            "status": "stale",
        }
        self._attachment_epoch = 1
        self.closed = False


def _armed_context(journal: Optional[RunJournalWriter]):
    session = _FakeSession(journal, XID)
    context = PassiveContext(session)
    context._tracking = True
    context._locked = True
    context._xid = XID
    context._witness = _FakeWitness(XID, GENERATION)
    context._binding_id_a = BINDING_A
    context._original_binding = dict(session._exact_native_binding)
    context._original_epoch = 1
    context._track_generation = GENERATION
    context._original_death_witnessed = True
    context._candidate = {
        "offer_id": "offer-1",
        "token_hash": content_hash(OFFER),
        "expires_mono": time.monotonic() + 60.0,
        "used": False,
        "title": "PFR B",
        "window_id": XID,
        "generation": GENERATION,
    }
    context._candidate_generation = GENERATION
    return session, context


def _attach_request(request_id: str) -> Dict[str, Any]:
    # Ordinary shape only: the commit rule is mandatory, there is no flag.
    return {
        "command": "x11_passive_attach",
        "mode": "best_effort",
        "offer": OFFER,
        "id": request_id,
    }


class _AppendSeam:
    """Instance-scoped, one-shot typed seam on the writer's private append.

    Modes: ``pre`` raises before the real append (nothing becomes visible);
    ``post`` lets the real append complete then raises; ``silent`` returns
    without appending; ``partial`` actually appends only the body, without
    its final newline. No previous bytes are truncated or rewritten.
    """

    def __init__(
        self,
        writer: RunJournalWriter,
        mode: str,
        exc: Optional[BaseException] = None,
        context: Optional[PassiveContext] = None,
    ) -> None:
        self.writer = writer
        self.mode = mode
        self.exc = exc if exc is not None else asyncio.CancelledError()
        self.context = context
        self.fired: Optional[str] = None
        self.nested_reply: Optional[Dict[str, Any]] = None
        self._armed = True
        self._saved = writer._append_staged_passive_success

    def __enter__(self) -> "_AppendSeam":
        def append(staged, _orig=self._saved, _seam=self):
            if not _seam._armed or staged is None:
                return _orig(staged)
            _seam._armed = False
            if _seam.mode == "pre":
                if _seam.context is not None:
                    assert _seam.context.handles("hello")
                    _seam.nested_reply = _seam.context.process(
                        {"command": "x11_passive_status"})
                _seam.fired = "pre"
                raise _seam.exc
            if _seam.mode == "silent":
                _seam.fired = "silent"
                return len(staged.payload)
            if _seam.mode == "partial":
                with _seam.writer.path.open("ab", buffering=0) as cut:
                    assert cut.write(staged.payload[:-1]) == len(staged.payload) - 1
                _seam.fired = "partial"
            else:
                _orig(staged)
                _seam.fired = "post"
            raise _seam.exc

        self.writer._append_staged_passive_success = append
        return self

    def __exit__(self, *exc_info) -> bool:
        self.writer._append_staged_passive_success = self._saved
        return False


def _rows_for(path, request_id: str):
    return [
        row
        for row in read_runjournal(path)
        if row.get("request_id") == request_id
    ]


def _assert_original_restored(session: _FakeSession) -> None:
    stored = session._exact_native_binding
    assert stored == {
        "native_id": XID,
        "attachment_epoch": 1,
        "status": "stale",
    }
    assert session._attachment_epoch == 1


class TestHealthyCommit:
    def test_ordinary_attach_commits_one_terminal_success_row(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        reply = context.process(_attach_request("attach-1"))
        assert reply["status"] == "ok"
        assert reply["outcome"] == "applied"
        assert "_x11_passive_journaled" not in reply
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        terminal = rows[-1]
        assert terminal["response_status"] == "ok"
        assert terminal["outcome_certainty"] == "applied"
        # B is the committed passive selection at a distinct epoch.
        stored = session._exact_native_binding
        assert stored["binding_id"] == reply["binding_id"]
        assert stored["selection"] == "x11_passive"
        assert stored["passive_only"] is True
        assert stored["status"] == "live"
        assert stored["attachment_epoch"] == 2
        assert context._generation == 1
        assert context._candidate["used"] is True
        # Status reports B live and the revoked original stale.
        fresh = context.process({
            "command": "x11_passive_status", "binding_id": reply["binding_id"],
        })
        assert fresh["state"] == "live"
        old = context.process({
            "command": "x11_passive_status", "binding_id": BINDING_A,
        })
        assert old["state"] == "stale"
        writer.finish()
        recon = reconcile_runjournal_request(
            tmp_path / "runjournal.jsonl", "attach-1")
        assert recon["status"] == "complete"
        assert recon["certainty"] == "applied"


class TestCancellationEdges:
    def test_cancellation_before_bytes_rolls_back_exactly(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with pytest.raises(asyncio.CancelledError):
            with _AppendSeam(writer, "pre"):
                context.process(_attach_request("attach-1"))
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        terminal = rows[-1]
        assert terminal["response_status"] == "error"
        assert terminal["outcome_certainty"] == "unknown"
        _assert_original_restored(session)
        assert context._generation == 0
        assert context._candidate["used"] is True
        writer.finish()
        recon = reconcile_runjournal_request(
            tmp_path / "runjournal.jsonl", "attach-1")
        assert recon["status"] == "uncertain"
        assert recon["certainty"] == "unknown"

    def test_cancellation_after_commit_record_keeps_selection(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with pytest.raises(asyncio.CancelledError):
            with _AppendSeam(writer, "post"):
                context.process(_attach_request("attach-1"))
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        # Exactly one terminal row for the attempt: the applied success.
        # No compensating error row beside it.
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        assert rows[-1]["response_status"] == "ok"
        assert rows[-1]["outcome_certainty"] == "applied"
        stored = session._exact_native_binding
        assert stored["status"] == "live"
        assert stored["binding_id"] is not None
        assert stored["binding_id"] != BINDING_A
        assert session._attachment_epoch == 2
        assert context._generation == 1
        assert context._candidate["used"] is True
        fresh = context.process({
            "command": "x11_passive_status",
            "binding_id": stored["binding_id"],
        })
        assert fresh["state"] == "live"
        old = context.process({
            "command": "x11_passive_status", "binding_id": BINDING_A,
        })
        assert old["state"] == "stale"
        # The spent offer can never be reused (same request id: replay).
        replay = context.process(_attach_request("attach-1"))
        assert replay["status"] == "refused"
        assert replay["error"] == "offer_replayed"
        writer.finish()
        recon = reconcile_runjournal_request(
            tmp_path / "runjournal.jsonl", "attach-1")
        # Existing same-ID aggregate policy: applied attempt then a refused
        # replay reads uncertain; the original completed attempt above is
        # scored separately from its own rows.
        assert recon["attempt_count"] == 2
        assert recon["status"] == "uncertain"

    def test_io_error_after_commit_record_is_not_a_veto(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with _AppendSeam(writer, "post", exc=OSError("ack lost")):
            reply = context.process(_attach_request("attach-1"))
        assert reply["status"] == "error"
        assert reply["error"] == "acknowledgement_lost"
        assert reply["outcome"] == "applied"
        assert reply["binding_id"] == session._exact_native_binding.get(
            "binding_id")
        assert "_x11_passive_journaled" not in reply
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        assert rows[-1]["outcome_certainty"] == "applied"
        assert session._exact_native_binding["status"] == "live"
        assert context._generation == 1
        writer.finish()


class TestMissingAndAmbiguousEvidence:
    def test_silently_missing_row_cannot_publish(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with _AppendSeam(writer, "silent"):
            reply = context.process(_attach_request("attach-1"))
        # Proven absence on the ordinary return: exact legacy projection.
        assert reply["status"] == "error"
        assert reply["error"] == "journal_unavailable"
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        assert rows[-1]["response_status"] == "error"
        assert rows[-1]["outcome_certainty"] == "not_applied"
        _assert_original_restored(session)
        assert context._generation == 0
        assert context._candidate["used"] is True
        writer.finish()

    def test_partial_body_is_disclosed_uncertain_never_not_applied(
        self, tmp_path,
    ):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with _AppendSeam(writer, "partial", exc=OSError("cut")):
            reply = context.process(_attach_request("attach-1"))
        assert reply["status"] == "error"
        assert reply["error"] == "commit_evidence_unavailable"
        assert reply["outcome"] == "unknown"
        assert "_x11_passive_journaled" not in reply
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        # No terminal row at all beside the possible success: the additive
        # reconciliation row carries the uncertainty instead.
        assert [row["type"] for row in rows] == [
            "request_received", "transport_reconciled",
        ]
        assert rows[-1]["receipt"]["outcome"] == "unknown"
        _assert_original_restored(session)
        assert context._generation == 0
        assert context._candidate["used"] is True
        writer.finish()
        recon = reconcile_runjournal_request(
            tmp_path / "runjournal.jsonl", "attach-1")
        assert recon["status"] == "uncertain"
        assert recon["certainty"] == "unknown"

    def test_cancellation_with_ambiguous_evidence_discloses_and_propagates(
        self, tmp_path,
    ):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        with pytest.raises(asyncio.CancelledError):
            with _AppendSeam(writer, "partial"):
                context.process(_attach_request("attach-1"))
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "transport_reconciled",
        ]
        _assert_original_restored(session)
        assert context._generation == 0
        writer.finish()


class TestReentrancyAndAdmission:
    def test_nested_status_is_refused_without_disclosure_while_provisional(
        self, tmp_path,
    ):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        seam = _AppendSeam(writer, "pre", context=context)
        with pytest.raises(asyncio.CancelledError):
            with seam:
                context.process(_attach_request("attach-1"))
        nested = seam.nested_reply
        assert isinstance(nested, dict)
        # Deterministic reentrant refusal: no state read, nothing disclosed.
        assert nested["status"] == "refused"
        assert nested["error"] == "commit_in_progress"
        assert "state" not in nested
        assert "session_generation" not in nested
        assert "binding_id" not in nested
        # The refused probe journalled nothing: the attempt's own rows only.
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        _assert_original_restored(session)
        # After the barrier settles, public observation works again.
        status = context.process({"command": "x11_passive_status"})
        assert status["status"] == "ok"
        writer.finish()

    def test_journal_unavailable_spends_offer_and_vetoes(self, tmp_path):
        # Exact legacy unavailable-journal behavior: the validated offer is
        # spent, nothing of the record can become visible, and the ordinary
        # veto projection follows.
        session, context = _armed_context(None)
        reply = context.process(_attach_request("attach-1"))
        assert reply["status"] == "error"
        assert reply["error"] == "journal_unavailable"
        assert context._candidate["used"] is True
        _assert_original_restored(session)
        assert context._generation == 0

    def test_lost_request_row_spends_offer_and_vetoes(self, tmp_path):
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)

        def lost(*args, **kwargs):
            raise RuntimeError("request row lost")

        writer.record_request = lost
        try:
            reply = context.process(_attach_request("attach-1"))
        finally:
            del writer.__dict__["record_request"]
        assert reply["status"] == "error"
        assert reply["error"] == "journal_unavailable"
        assert context._candidate["used"] is True
        _assert_original_restored(session)
        assert context._generation == 0

    def test_cancelled_decision_readback_without_bytes_rolls_back(
        self, tmp_path,
    ):
        # Typed interruption of the decision readback itself, with no bytes
        # on disk: one bounded re-read answers absent, B is rolled back,
        # the legacy failure projection follows, the typed cancellation
        # still reaches the caller, and the append is never retried.
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        real_resolve = writer._resolve_staged_passive_success
        resolves = {"n": 0}
        appends = {"n": 0}

        def counting_append(staged):
            appends["n"] += 1
            raise asyncio.CancelledError()

        def interrupted_once(attempt):
            resolves["n"] += 1
            if resolves["n"] == 1:
                raise asyncio.CancelledError()
            return real_resolve(attempt)

        writer._append_staged_passive_success = counting_append
        writer._resolve_staged_passive_success = interrupted_once
        with pytest.raises(asyncio.CancelledError):
            context.process(_attach_request("attach-1"))
        del writer.__dict__["_append_staged_passive_success"]
        del writer.__dict__["_resolve_staged_passive_success"]
        assert appends["n"] == 1
        assert resolves["n"] == 2
        _assert_original_restored(session)
        assert context._generation == 0
        assert context._candidate["used"] is True
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        assert rows[-1]["response_status"] == "error"
        assert not any(
            row.get("response_status") == "ok" for row in rows)
        writer.finish()

    def test_cancelled_readback_that_proves_complete_keeps_commit(
        self, tmp_path,
    ):
        # The append completed; the first decision read is interrupted but
        # the bounded re-read proves the exact record: the commit stands
        # and the typed cancellation still reaches the caller — no second
        # terminal row, no rollback.
        writer = RunJournalWriter(tmp_path / "runjournal.jsonl", provenance={})
        session, context = _armed_context(writer)
        real_resolve = writer._resolve_staged_passive_success
        resolves = {"n": 0}

        def interrupted_once(attempt):
            resolves["n"] += 1
            if resolves["n"] == 1:
                raise asyncio.CancelledError()
            return real_resolve(attempt)

        writer._resolve_staged_passive_success = interrupted_once
        with pytest.raises(asyncio.CancelledError):
            context.process(_attach_request("attach-1"))
        del writer.__dict__["_resolve_staged_passive_success"]
        assert resolves["n"] == 2
        stored = session._exact_native_binding
        assert stored["status"] == "live"
        assert stored["selection"] == "x11_passive"
        assert session._attachment_epoch == 2
        assert context._generation == 1
        assert context._candidate["used"] is True
        rows = _rows_for(tmp_path / "runjournal.jsonl", "attach-1")
        assert [row["type"] for row in rows] == [
            "request_received", "dispatch_finished",
        ]
        assert rows[-1]["response_status"] == "ok"
        assert rows[-1]["outcome_certainty"] == "applied"
        writer.finish()
        recon = reconcile_runjournal_request(
            tmp_path / "runjournal.jsonl", "attach-1")
        assert recon["status"] == "complete"
        assert recon["certainty"] == "applied"
