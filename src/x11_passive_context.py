"""Passive X11 selection proof: experiment state and public command interception.

An isolated *experiment* only — Linux/X11, raw local JSONL,
private cell. It is enabled solely by the explicit CLI opt-in
(``session --x11-passive-proof``); the unflagged server, every ordinary
``DesktopSession`` and every other transport never advertise, enable or
serve it. This module is trial scaffolding, not a production facility, and
nothing here relaxes any guard of the exact-binding or A1 (pending-close
custody) lines.

The experiment, in one paragraph: an ordinary ``attach`` names window A and
the session's own exact-binding machinery holds and positively verifies it
(:mod:`src.session_exact_binding`). ``x11_passive_track`` then validates the
old anchor through the session's *own* watch (``backend._anchor_watch``:
same old epoch and XID, continuity ``continuous``, never relinquished,
latches never cleared), takes the kernel ``SO_PEERCRED`` identity of that
anchor connection via :func:`src.backends.linux.x11_passive_witness.anchor_peer`
and arms ONE dedicated, continuously held :class:`LifetimeWitness` — a
second auxiliary X connection on the same verified server, compared
unconditionally against the constructor-required
``session._x11_proof_server_peer`` (exactly four integers: pid, uid, gid,
/proc start ticks; absent, malformed or mismatching refuses, and there is
no ``None`` bypass even for typed instrumentation). From a published
successful track this controller is irreversibly restricted to the four
``x11_passive_*`` commands, ``hello`` and a safe ``close`` acknowledgement.
The witness reports the tracked lifetime through its generation model:
``read()`` is ``{'state': 'live'|'destroyed'|'unknown', 'window_id',
'title', 'generation'}`` where ``destroyed`` is the genuine direct
``DestroyNotify`` latch (never cleared, generation never decreases) and
``advance()`` is the only path from destroyed back to live (it re-arms on
the verified new same-number occupant). ``x11_passive_inspect`` requires
exactly that latched genuine death of the tracked lifetime, enrolls the
new occupant with one ``advance()`` and issues a single one-use offer
valid for 10 seconds. ``x11_passive_attach`` consumes such an offer and —
only when the witness still reports the *same* enrolled generation
``live`` — replaces the session's exact binding with one describing that
occupant at a distinct epoch, carrying an explicit passive-only identity.
No input, no focus, no map/raise, no PID inference and no active
observation runs at any point; the replacement is pure state plus the
session's own caches being invalidated.

Bounds (trial stop conditions, not owner production SLOs, and disclosed
rather than demonstrated): one XID per proof, one continuously held
auxiliary X connection, one outstanding offer, 10-second offer validity,
at most :data:`MAX_ENROLLMENTS` enrollments per proof lifetime — exported
by the native module (``MAX_ENROLLED_OCCUPANTS``) and gating NEW
enrollment only, never the budget-free re-offer of an already-watched
live generation nor the attachment of an outstanding offer — and the
native checkpoint examines at most 128 queued events before uncertainty
becomes permanent. The
witness's own server/resource bounds are *not* demonstrated here; the
native module discloses them separately. The regular A1 pending-close
table keeps its own, older resource limits (one X connection per record,
:data:`src.backends.linux.pending_close.MAX_RECORDS`) — this module runs
that table's existing passive sweep unchanged and discloses it separately
from the new witness's bounds.

A1 discipline (never weakened, never changed by the proof):

* No proof path retires, drops, re-arms or reads-into-evidence an A1
  record with the *proof* witness. Retirement stays exactly where it was:
  the record's own watch, drained by the regular
  ``backend.pending_close_records()`` sweep, which the read-only
  ``x11_passive_status`` and the inspect/attach fence checks keep running
  so a locked proof cannot starve a record of its normal passive
  retirement. A missing, replaced or erased close-custody source is never
  read as "no records": the sweep reports ``unavailable`` and every fence
  fails closed. A pristine backend (neither close-table field ever
  created) initializes its real empty store once, through the backend's
  own lazy creator, and the proof pins it; drift after pinning refuses.
* An unresolved record naming the proof XID as origin or recipient fences
  both offer issue and commit (original semantics and ``record_id`` are
  kept verbatim; non-matching and unarmed/gapped records are untouched).
* The session's *old* anchor watch (``backend._anchor_watch``) is never
  relinquished and its latches are never cleared; track validates through
  it before and after arming the witness, at the same old epoch and XID,
  and the commit barrier revalidates it again.

Failure honesty: every handled request produces exactly one durable
runjournal row — the request row at entry, then either the response row
(refusals, status, the safe close) or the success row written *before*
publication (track/inspect/attach), with the offer secret redacted on
both the request and the response side. Track and inspect are published under
one barrier. For replacement attachment, a cancellation before the complete
success record rolls back the provisional binding, never the spent offer or
any revocation. After that record, cancellation cannot undo the selection
(see the commit rule below). The committed binding's liveness observation
instant is the fresh witness read inside the commit barrier immediately
before its durable journal write; a death
after that instant is reported stale by ``x11_passive_status`` and can
never be silently re-issued as another window's binding (the generation
model: the old occupant B never becomes C). Responses carry the shared
field names exactly: ``status``, ``state``, ``binding_id``, ``window``
(``window_id``/``title``), ``session_generation``, ``offer``.

Commit rule (``commit_on_complete_record``,
mandatory for every ``x11_passive_attach`` of this opt-in proof; the CLI
``--x11-passive-proof`` opt-in is the only opt-in, and there is no
per-request flag): the commit point of a replacement is that attempt's own
complete, verified terminal success record in the session's durable
runjournal. The row is written by one unbuffered append of bytes that were
fully composed — identity, append boundary and exact newline-terminated
payload — BEFORE any of them could become visible. The decision re-reads
exactly those bytes through a private read-only descriptor on the same
actual file (device/inode of the writer's own descriptor, plus the named
path identity) and is a strict trichotomy: ``complete`` only when the
frozen bytes, whole and newline terminated, sit exactly at the staged
offset; ``absent`` only when it is proven nothing of the row ever became
visible; everything else (partial body without newline, unreadable,
replaced, byte-different) is ``unavailable`` and is never rounded to
success or to a clean failure. ``complete`` before a raised exception or
on the ordinary return keeps the selection committed: B stays the
session's passive binding subject to the native watch and
``x11_passive_status``, the offer stays spent, no second terminal or error
row contradicts the applied record, and a typed cancellation or local
error still reaches the caller. A non-cancel error after ``complete`` is
never reclassified as a veto; it is answered with a typed
``acknowledgement_lost`` failure without a second row. ``absent`` on the
ordinary return or under an exception (a silently missing row cannot
publish) takes the exact legacy rollback and failure projection.
``unavailable`` leaves B unselected and discloses uncertainty in the
current protocol shape — a ``transport_reconciled`` row and a typed
``commit_evidence_unavailable`` envelope, never a fabricated
``not_applied`` terminal beside a possible success; a typed interruption
of the decision readback itself falls back to one bounded re-read of the
same frozen bytes and, failing that, rolls B back with the disclosed
uncertainty while the interruption still reaches the caller. A journal
that cannot stage a record — absent writer, or a request row that never
landed — follows the exact legacy path: the validated offer stays spent
exactly as the parked build spent it, the selection rolls back, and the
ordinary veto projection is written, because nothing of the record can
become visible. The decision additionally verifies the staged entry is
the terminal success (``ok``/``applied``) of a real ingress attempt of
this run before anything becomes visible, and requires the byte before
the staged boundary to be the previous row's newline, so a preceding
partial row can never make the commit bytes read as a whole record to any
consumer. A partial body can never
appear as success to any public reader even momentarily (the generic
reader skips any line without its trailing newline, even when the JSON
itself parses) and later rows never legitimize one (the verdict is
fixed-offset, byte-exact, and decided before anything else is written).
While the barrier holds a provisional binding, same-thread reentrant
public requests are refused without reading any state, so the provisional
binding is never observable; the recorded fact is the selection at the
commit barrier's revalidation instant, never a guarantee about B's future
life. Ordinary attach, track/inspect semantics, A1 fences and every guard
are unchanged.
"""

from __future__ import annotations

import copy
import hmac
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from .backends.linux.x11_passive_witness import MAX_ENROLLED_OCCUPANTS, LifetimeWitness, anchor_peer
from .runjournal_redaction import content_hash
from .session_exact_binding import _native_int


#: The four proof command names, exactly as advertised by the opt-in CLI
#: surface (``PassiveProofSession.advertised_commands``).
COMMANDS: Tuple[str, ...] = (
    "x11_passive_track",
    "x11_passive_inspect",
    "x11_passive_attach",
    "x11_passive_status",
)

#: Never intercepted, in any state: ``hello`` reaches the ordinary handler
#: before and after the lock. ``close`` is ordinary before the lock and is
#: acknowledged safely *by this context* once locked (no legacy status
#: read); the public serve loop still performs the real close for owned
#: cleanup afterwards.
PASSTHROUGH_COMMANDS = frozenset({"hello"})

#: One-use offer validity. Expiry uses ``time.monotonic()``; an offer is
#: expired when ``now >= expires_mono``.
OFFER_TTL_SECONDS = 10.0

# Only a newly enrolled occupant spends a slot, never an offer or its consumption.
MAX_ENROLLMENTS = MAX_ENROLLED_OCCUPANTS

#: Internal response marker: the dict already carries its durable journal
#: row (a published success, or an error row for an internal failure), so
#: the uniform response-row writer in :meth:`PassiveContext._journaled`
#: must not add a second one. Popped before the response is returned.
_JOURNALED = "_x11_passive_journaled"

#: Sentinel: a backend attribute is genuinely absent (never created).
_ABSENT = object()


class _JournalUnavailable(Exception):
    """The runjournal could not durably record a success before publication."""


class _WitnessError(Exception):
    """A witness ``advance()`` the native contract refused; fail closed."""


def _int_or_none(value: Any) -> Optional[int]:
    return _native_int(value)


class PassiveContext:
    """Experiment state and public command interception for one session.

    Constructed by the opt-in ``PassiveProofSession`` only; construction
    performs no I/O — no file is read, no X connection is opened, nothing
    is probed. The parent wires :meth:`handles` into its ``_process_owned``
    delegation, :meth:`process` for every handled request and :meth:`close`
    at session teardown. Ordinary sessions never construct this class.
    """

    def __init__(self, session: Any) -> None:
        self._session = session
        self._lock = threading.RLock()
        #: Terminal-first teardown mark (AnchorWatch discipline): from the
        #: moment this is set, every locked guard stays up and
        #: :meth:`process` refuses; :meth:`close` only finishes the
        #: witness release.
        self._closed = False
        self._closed_reason: Optional[str] = None
        #: Irreversible: set once a *published* successful track has been
        #: durably journalled. Never reset, not by failure, not by close.
        self._locked = False
        self._tracking = False
        self._witness: Optional[LifetimeWitness] = None
        self._xid: Optional[int] = None
        # -- the tracked original (A) --------------------------------------
        self._binding_id_a: Optional[str] = None
        self._original_binding: Optional[Dict[str, Any]] = None
        self._original_epoch: Optional[int] = None
        self._track_generation: Optional[int] = None
        self._original_death_witnessed = False
        # -- the current candidate / committed passive binding --------------
        self._candidate: Optional[Dict[str, Any]] = None
        self._candidate_generation: Optional[int] = None
        self._bound_binding_id: Optional[str] = None
        self._bound_generation: Optional[int] = None
        self._bound_stored_epoch: Optional[int] = None
        self._retired_bindings: List[str] = []
        #: ``session_generation``: 0 until the passive replacement commits,
        #: +1 per committed replacement, unchanged by any veto.
        self._generation = 0
        self._enrollments = 0
        #: Sticky terminal refusal reason (permanent witness uncertainty).
        self._failure: Optional[str] = None
        #: Set while the replacement barrier holds a PROVISIONAL binding.
        #: ``_lock`` is an RLock: a same-thread nested public request can
        #: re-enter ``process`` while the provisional replacement is staged
        #: but undecided. While this flag is up, every nested request is
        #: refused without reading or disclosing any state and without
        #: journalling a row, so the provisional binding is never observable
        #: through reentry. Guards and close evidence are untouched.
        self._committing = False
        #: The pinned close-custody source (mapping, store) — resolved once,
        #: then identity-checked on every use. Drift after pinning refuses.
        self._pinned_source: Optional[Tuple[Dict[str, Any], Any]] = None

    # -- routing surface ---------------------------------------------------

    @property
    def locked(self) -> bool:
        """True once a successful track restricted this controller to the
        proof commands, ``hello`` and the safe ``close`` acknowledgement.
        Never false again — after close and under terminal uncertainty the
        guards stay up exactly the same."""
        return self._locked

    def handles(self, command: Any) -> bool:
        """The parent's routing predicate inside ``_process_owned``.

        All four proof commands are always handled here — closed or not.
        Once locked, EVERY further command is handled too — and refused
        before dispatch by :meth:`process` — except ``hello`` (served by
        the ordinary handler), so no malformed, missing, bare or queued
        request can fall through to the ordinary path: a non-string
        command is intercepted as well. This holds after :meth:`close` and
        under terminal witness uncertainty: a locked controller's guards
        never reopen. Before the lock nothing else is handled, so an
        ordinary session keeps its whole normal surface.
        """
        if self._committing or command in COMMANDS:
            return True
        if self._locked:
            if not isinstance(command, str):
                return True  # malformed/missing command: intercepted, refused
            return command not in PASSTHROUGH_COMMANDS
        return False

    def process(self, request: Any) -> Dict[str, Any]:
        """Serve one handled request. Every path here is pre-dispatch: the
        proof sends no input, takes no focus and performs no active
        observation, so each refusal truthfully reports ``not_applied``."""
        if not isinstance(request, dict):
            return self._refusal(
                "request_invalid",
                "The proof serves JSON object requests only; nothing was dispatched.",
            )
        command = request.get("command")
        if not isinstance(command, str) or not command:
            return self._refusal(
                "request_invalid",
                "The proof requires a string 'command'; nothing was dispatched.",
            )
        with self._lock:
            if self._closed:
                return self._refusal(
                    "session_closed",
                    "The proof context is closed; its guards stay up and no "
                    "command runs after close.",
                    next_={"command": None, "reason": "Start a new session."},
                )
            if self._committing:
                # Same-thread reentry (the RLock cannot stop it) is refused
                # WITHOUT reading or disclosing any state: a provisional
                # replacement inside its commit barrier is never observable
                # through a nested public request, and the refused probe
                # journalls nothing.
                return self._refusal(
                    "commit_in_progress",
                    "A replacement selection is being decided inside this "
                    "controller; no state is read or disclosed until the "
                    "attempt settles. Nothing was dispatched.",
                )
            return self._journaled(request, command)

    def close(self) -> None:
        """Release the proof's own dedicated witness connection.

        Terminal mark first, then the close, repeatable, never raising.
        This deliberately touches nothing else: the session's old anchor
        watch, the A1 pending-close table and every backend resource are
        owned by the ordinary ``DesktopSession.close`` teardown, which the
        caller runs separately. Closing the proof never clears a latch and
        never unguards the session: a locked controller keeps refusing
        everything but ``hello`` and the safe ``close`` acknowledgement.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._closed_reason = "closed"
            witness = self._witness
            self._witness = None
        if witness is not None:
            try:
                witness.close()
            except Exception:
                pass

    # -- journal discipline --------------------------------------------------

    def _journaled(self, request: Dict[str, Any], command: str) -> Dict[str, Any]:
        """One request row at entry; exactly one durable row per request.

        Handlers either publish their own success row inside their commit
        barrier (marked ``_JOURNALED``) or return a response that this
        wrapper records once. An internal failure writes its error row
        itself and the returned envelope is likewise not double-recorded.
        """
        session = self._session
        journal = getattr(session, "_runjournal", None)
        revision_before = self._revision()
        started = time.monotonic()
        record = {
            "rj_id": None,
            "command": command,
            "revision_before": revision_before,
            "started": started,
        }
        if journal is not None:
            try:
                record["rj_id"] = journal.record_request(
                    command, self._redacted_request(request)
                )
            except Exception:
                # The request row is lost; a success publication below then
                # refuses instead of publishing (durable-before-publication).
                record["rj_id"] = None
        try:
            if command == "x11_passive_track":
                response = self._track(request, record)
            elif command == "x11_passive_inspect":
                response = self._inspect(request, record)
            elif command == "x11_passive_attach":
                response = self._attach(request, record)
            elif command == "x11_passive_status":
                response = self._status(request)
            elif command == "close" and self._locked:
                response = self._proof_close()
            elif self._locked:
                response = self._refuse_legacy(command)
            else:
                response = self._refusal(
                    "passive_context_unrouted",
                    "This request was routed to the passive proof context "
                    "before the proof was armed; it is refused without "
                    "dispatch.",
                )
        except Exception as exc:
            self._record_error(record, exc, request)
            response = {
                "status": "error",
                "outcome": "not_applied",
                "dispatched": False,
                "error": "x11_passive_internal",
                _JOURNALED: True,  # the error row above is its durable row
                "refusal": {
                    "code": "x11_passive_internal",
                    "message": (
                        f"The proof command failed before any dispatch "
                        f"({type(exc).__name__}). No input was sent; query "
                        "'x11_passive_status' before relying on any state."
                    ),
                    "retryable": False,
                },
                "next": {"command": "x11_passive_status",
                         "reason": "Status reports the current proof state."},
            }
        if isinstance(response, dict):
            already_journaled = bool(response.pop(_JOURNALED, False))
            if not already_journaled:
                self._record_response_row(record, response)
        return response

    def _record_response_row(
        self, record: Dict[str, Any], response: Dict[str, Any]
    ) -> None:
        journal = getattr(self._session, "_runjournal", None)
        rj_id = record.get("rj_id")
        if journal is None or not rj_id:
            return
        try:
            journal.record_response(
                rj_id,
                record["command"],
                response,
                revision_before=record["revision_before"],
                revision_after=self._revision(),
                elapsed=time.monotonic() - record["started"],
            )
        except Exception:
            pass

    def _publish(self, record: Dict[str, Any], response: Dict[str, Any]) -> None:
        """Durably record a success BEFORE the caller publishes it.

        Marks the response as already journalled and writes its row. Raises
        (any exception, cancellation included) when the durable record
        cannot be written; the caller then vetoes and rolls back rather
        than publishing a success the journal cannot prove. The response
        projection drops the offer secret by whitelist; the request row was
        already redacted at entry.
        """
        journal = getattr(self._session, "_runjournal", None)
        rj_id = record.get("rj_id")
        if journal is None or not rj_id:
            raise _JournalUnavailable("runjournal writer unavailable")
        response[_JOURNALED] = True
        journal.record_response(
            rj_id,
            record["command"],
            response,
            revision_before=record["revision_before"],
            revision_after=self._revision(),
            elapsed=time.monotonic() - record["started"],
        )

    def _stage_attach_commit(
        self, record: Dict[str, Any], response: Dict[str, Any],
    ) -> Optional[Any]:
        """Stage this attach attempt's private commit record.

        Marks the response as already journalled (the staged row IS the
        attempt's only response row) and freezes, inside the writer, the
        exact newline-terminated bytes plus their append boundary and file
        identity BEFORE anything becomes visible. Returns the staged
        attempt, or ``None`` when the writer could not stage — in which
        case nothing of the row can become visible and the caller resolves
        ``absent``. The attempt is scoped to this one barrier: no per-row
        writer state, no history, no public API.
        """
        journal = getattr(self._session, "_runjournal", None)
        rj_id = record.get("rj_id")
        stager = getattr(journal, "_stage_passive_success", None)
        if journal is None or not isinstance(rj_id, str) or not rj_id \
                or not callable(stager):
            # Mirror the legacy publication guard exactly: without a real
            # request row nothing can stage, nothing of this record becomes
            # visible, and the caller resolves ``absent`` — the ordinary
            # veto path, with the validated offer already spent exactly as
            # the parked build spent it.
            return None
        response[_JOURNALED] = True
        return stager(
            rj_id,
            record["command"],
            response,
            revision_before=record["revision_before"],
            revision_after=self._revision(),
            elapsed=time.monotonic() - record["started"],
        )

    def _resolve_attach_commit(self, staged_commit: Any) -> str:
        """The strict trichotomy for one staged attempt: ``complete``,
        ``absent`` (proven: nothing ever became visible) or ``unavailable``
        (ambiguous — never rounded either way). Anything the resolver
        cannot positively answer, including a resolver failure, is
        ``unavailable``: evidence here can only be trusted when it is exact.
        """
        if staged_commit is None:
            return "absent"
        journal = getattr(self._session, "_runjournal", None)
        resolver = getattr(journal, "_resolve_staged_passive_success", None)
        if not callable(resolver):
            return "unavailable"
        try:
            verdict = resolver(staged_commit)
        except Exception:
            return "unavailable"
        if not isinstance(verdict, dict):
            return "unavailable"
        verdict_value = verdict.get("verdict")
        return (
            verdict_value
            if verdict_value in {"complete", "absent", "unavailable"}
            else "unavailable"
        )

    def _decide_attach_commit(
        self,
        staged_commit: Any,
        snapshot: Dict[str, Any],
        record: Dict[str, Any],
        consumed_extra: Dict[str, Any],
    ) -> Any:
        """Resolve the staged attempt for one barrier, interruption-safe.

        Returns ``(disposition, interruption)``. A typed exception (a
        cancellation) hitting the DECISION readback itself proves nothing:
        the fallback is ONE bounded re-read of the same frozen bytes — an
        exact answer wins, and the interruption is reported to the caller
        so it can decide propagation. If that re-read is also interrupted,
        B is rolled back, the uncertainty is disclosed, and the typed
        exception propagates: never a silent commit, never a provisional
        leak, and no retry of the append or of any effect.
        """
        try:
            return self._resolve_attach_commit(staged_commit), None
        except BaseException as interrupted:
            try:
                disposition = self._resolve_attach_commit(staged_commit)
            except BaseException:
                self._rollback_attach(snapshot)
                self._disclose_commit_uncertainty(record, consumed_extra)
                raise
            if disposition != "complete":
                self._rollback_attach(snapshot)
            return disposition, interrupted

    def _disclose_commit_uncertainty(
        self, record: Dict[str, Any], consumed_extra: Dict[str, Any],
    ) -> None:
        """Disclose an unavailable commit decision in the current protocol
        shape: one additive ``transport_reconciled`` row that claims
        nothing about the effect, beside no second terminal. Never raises;
        never fabricated certainty either way."""
        journal = getattr(self._session, "_runjournal", None)
        disclose = getattr(journal, "_record_passive_commit_uncertainty", None)
        if journal is None or not callable(disclose):
            return
        try:
            disclose(
                request_id=record["rj_id"],
                command=record["command"],
                receipt={
                    "outcome": "unknown",
                    "publication": "unverified",
                    "window_id": self._xid,
                    "offer_id": consumed_extra.get("offer_id"),
                },
            )
        except Exception:
            pass

    def _uncertain_commit_envelope(
        self, consumed_extra: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Envelope returned when a NON-cancellation failure met an
        unavailable commit decision: B unselected, no fabricated terminal
        row (the marker keeps the uniform writer from adding one), and the
        uncertainty stated as ``unknown`` — never ``not_applied`` beside a
        possible success."""
        return {
            "status": "error",
            "error": "commit_evidence_unavailable",
            "outcome": "unknown",
            "dispatched": False,
            "refusal": {
                "code": "commit_evidence_unavailable",
                "message": (
                    "The replacement was rolled back because the commit "
                    "record could not be verified against the durable "
                    "journal, and the journal itself could not prove or "
                    "refute that a success row became visible. No "
                    "replacement is selected; the offer stays consumed; "
                    "query 'x11_passive_status' and inspect the journal "
                    "before relying on either binding."
                ),
                "retryable": False,
                **consumed_extra,
            },
            "next": {"command": "x11_passive_status",
                     "reason": "Status reports the guarded state."},
            _JOURNALED: True,  # uncertainty is disclosed, never asserted
        }

    def _lost_ack_commit(
        self,
        response: Dict[str, Any],
        consumed_extra: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Envelope returned when a NON-cancellation exception arrived after
        this attempt's complete verified success record.

        The commit stands (never reclassified as a veto), the reply itself
        was lost to a local error, and the marker keeps the uniform writer
        from adding a second terminal row beside the applied one.
        """
        return {
            "status": "error",
            "error": "acknowledgement_lost",
            "outcome": "applied",
            "dispatched": False,
            "binding_id": response.get("binding_id"),
            "window": response.get("window"),
            "refusal": {
                "code": "acknowledgement_lost",
                "message": (
                    "This attempt's complete verified success record is in "
                    "the durable runjournal, so the replacement stays "
                    "committed; the reply was lost to a local error before "
                    "it could be delivered. The offer stays consumed and no "
                    "retry is authorized."
                ),
                "retryable": False,
                **consumed_extra,
            },
            "next": {"command": "x11_passive_status",
                     "reason": "Status reports the committed selection."},
            _JOURNALED: True,  # the success row is this attempt's only row
        }

    def _record_error(
        self, record: Dict[str, Any], exc: BaseException, request: Any
    ) -> None:
        journal = getattr(self._session, "_runjournal", None)
        rj_id = record.get("rj_id")
        if journal is None or not rj_id:
            return
        try:
            journal.record_error(
                rj_id,
                record["command"],
                f"{type(exc).__name__}: {exc}",
                revision_before=record["revision_before"],
                revision_after=self._revision(),
                elapsed=time.monotonic() - record["started"],
                exception=exc,
                request=self._redacted_request(request)
                if isinstance(request, dict) else None,
            )
        except Exception:
            pass

    def _journal_vetoed(
        self, record: Dict[str, Any], exc: Exception
    ) -> Dict[str, Any]:
        """The envelope returned when a success publication was vetoed.

        It carries no ``_JOURNALED`` marker, so the uniform response-row
        writer records exactly this one row for the vetoed request.
        """
        return {
            "status": "error",
            "outcome": "not_applied",
            "dispatched": False,
            "error": "journal_unavailable",
            "refusal": {
                "code": "journal_unavailable",
                "message": (
                    "The durable runjournal could not record this proof "
                    f"success ({type(exc).__name__}), so it was not "
                    "published: any provisional state was rolled back, the "
                    "original stale binding persists, the witness, lock and "
                    "enrollment guard stay in force, and the offer, if any, "
                    "stays consumed. The journal may carry a partial prefix "
                    "of this request."
                ),
                "retryable": False,
            },
            "next": {"command": "x11_passive_status",
                     "reason": "Status reports the guarded state."},
        }

    @staticmethod
    def _redacted_request(request: Dict[str, Any]) -> Dict[str, Any]:
        """Copy of the request with the offer secret replaced by a hash.

        The offer is a one-use secret; ``redact_request``'s sensitive-key
        list does not name it, so the proof redacts it explicitly before the
        request row is written ("redact secret both ways": the response side
        is covered by the journal's response-projection whitelist, which
        carries no ``offer`` key).
        """
        out = dict(request)
        offer = out.get("offer")
        if isinstance(offer, str) and offer:
            out["offer"] = f"[redacted:offer sha256:{content_hash(offer)}]"
        return out

    def _revision(self) -> int:
        try:
            return int(getattr(self._session, "_scene_revision", 0) or 0)
        except Exception:
            return 0

    # -- refusal builders ----------------------------------------------------

    def _refusal(
        self,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        extra: Optional[Dict[str, Any]] = None,
        next_: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        refusal: Dict[str, Any] = {"code": code, "message": message,
                                   "retryable": retryable}
        if extra:
            refusal.update(extra)
        return {
            "status": "refused",
            "outcome": "not_applied",
            "dispatched": False,
            "error": code,
            "refusal": refusal,
            "next": next_ or {
                "command": "x11_passive_status",
                "reason": "Proof status reports the tracked binding, the "
                          "pending offer and the stale original binding "
                          "without acting.",
            },
        }

    @staticmethod
    def _mode_refusal(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Proof commands name ``mode`` explicitly and only ``best_effort``.

        Omission refuses ``mode_required`` (never read as best-effort);
        any other value refuses ``mode_invalid`` — the proof dispatches no
        input and takes no desktop effects, and exact routes are unqualified
        on this lineage regardless.
        """
        mode = request.get("mode")
        if mode is None:
            return {
                "status": "refused",
                "outcome": "not_applied",
                "dispatched": False,
                "error": "mode_required",
                "refusal": {
                    "code": "mode_required",
                    "message": "Every proof command names mode explicitly; "
                               "omission is never read as best-effort. "
                               "Nothing was dispatched.",
                    "requested_mode": None,
                    "retryable": False,
                },
                "next": {"command": None,
                         "reason": "Repeat the same request with "
                                   "mode: \"best_effort\"."},
            }
        if mode != "best_effort":
            return {
                "status": "refused",
                "outcome": "not_applied",
                "dispatched": False,
                "error": "mode_invalid",
                "refusal": {
                    "code": "mode_invalid",
                    "message": "Proof commands accept only mode:\"best_effort\": "
                               "they dispatch no input and take no desktop "
                               "effects. Nothing was dispatched.",
                    "requested_mode": mode,
                    "retryable": False,
                },
                "next": {"command": None,
                         "reason": "Repeat the same request with "
                                   "mode: \"best_effort\"."},
            }
        return None

    def _refuse_legacy(self, command: str) -> Dict[str, Any]:
        return self._refusal(
            "passive_proof_locked",
            f"'{command}' is refused: this controller is irreversibly "
            "restricted to the passive X11 selection proof "
            "(x11_passive_track, x11_passive_inspect, x11_passive_attach, "
            "x11_passive_status), 'hello' and the safe 'close' "
            "acknowledgement. The request was refused before any dispatch — "
            "no input, focus, map/raise, observation or PID inference ran, "
            "and no cached scene was served.",
            next_={
                "command": "x11_passive_status",
                "reason": "Proof status reports the tracked binding and the "
                          "pending offer; only the proof commands remain.",
            },
        )

    def _pending_close_refusal(self, record: Any, xid: int) -> Dict[str, Any]:
        return self._refusal(
            "pending_close_recipient",
            f"Interaction with window {xid} is suspended after an unresolved "
            "close. The passive proof neither resumes that window nor "
            "retires the record; the fence holds until the record's own "
            "watch witnesses that window's destruction.",
            extra={
                "window_id": xid,
                "pending_close_id": getattr(record, "record_id", None),
            },
        )

    def _broken_evidence_refusal(self, xid: int) -> Dict[str, Any]:
        return self._refusal(
            "pending_close_evidence_unavailable",
            "The unresolved-close evidence source is missing, replaced, "
            "erased or failing, so the proof cannot prove that no A1 record "
            f"names window {xid}. It is never read as 'no records': the "
            "fence refuses.",
            extra={"window_id": xid},
        )

    # -- witness access (fail-closed) ---------------------------------------

    @staticmethod
    def _read_witness(witness: Any) -> Optional[Dict[str, Any]]:
        """The witness's contract read, or ``None`` on any seam drift.

        ``read()`` answers ``{'state': 'live'|'destroyed'|'unknown',
        'window_id', 'title', 'generation'}`` and reports ``unknown`` in
        band instead of raising. An out-of-band exception or a shape that
        is not that dict means the seam itself is broken: ``None``, which
        every mutation caller treats as permanent uncertainty (fail
        closed) and every status caller reports as ``unknown``.
        """
        fn = getattr(witness, "read", None)
        if not callable(fn):
            return None
        try:
            read = fn()
        except Exception:
            return None
        return read if isinstance(read, dict) else None

    @staticmethod
    def _read_generation(read: Any) -> Optional[int]:
        try:
            return int(read["generation"])
        except (KeyError, TypeError, ValueError):
            return None

    @staticmethod
    def _read_is_for(read: Any, xid: Optional[int]) -> bool:
        """True when a witness sample names exactly the tracked native ID.

        ``None`` never stands for the named ID: a usable sample carries the
        exact positive plain-int ``window_id``. Exact-XID, valid
        state/generation and a readable descriptive title are required
        before any offer is created.
        """
        if not isinstance(read, dict) or xid is None:
            return False
        window_id = read.get("window_id")
        return type(window_id) is int and window_id == xid

    def _witness_advance(self) -> Any:
        """``advance()``: the only enroll path, precondition-gated native-side.

        Raises :class:`_WitnessError` (fail-closed refusal at the caller)
        when the witness refuses — no genuine direct death witnessed at the
        current generation, ambiguous occupant probe, or the lifetime
        advance budget met.
        """
        witness = self._witness
        fn = getattr(witness, "advance", None)
        if not callable(fn):
            raise _WitnessError("advance unavailable")
        try:
            return fn()
        except Exception as exc:
            raise _WitnessError(f"{type(exc).__name__}: {exc}") from exc

    # -- A1 fence and the regular passive sweep ------------------------------

    def _pending_close_source(self) -> Any:
        """Resolve, pin and validate the close-custody evidence source.

        The baseline backend creates neither close-table field at
        construction — ``_pending_close_table()`` makes both lazily — so a
        pristine session with genuinely no table yet may enroll: this
        initializes the *actual* empty store exactly once, through the
        backend's own lazy creator, and pins it. Pristine is recognized by
        both names being absent from the backend's instance ``__dict__``:
        an erased table (``close_platform_services``) presents the same
        ``None`` values but leaves the names behind, and is never read as
        absence of records. From first contact on the source is
        identity-checked: a mapping or store missing, replaced or ``None``
        afterwards, a malformed mapping, or a one-sided inconsistency
        refuses as ``"broken"``. Returns the ``(mapping, store)`` pair or
        the string ``"broken"``.
        """
        backend = getattr(self._session, "backend", None)
        if backend is None:
            return "broken"
        absent = _ABSENT
        instance_names = getattr(backend, "__dict__", {})
        mapping = getattr(backend, "_pending_native_closes", absent)
        store = getattr(backend, "_pending_close_store", absent)
        mapping_absent = mapping is absent or mapping is None
        store_absent = store is absent or store is None
        if mapping_absent and store_absent:
            if self._pinned_source is not None:
                # Erased (or recreated) after this proof pinned the real
                # store: never read as an empty table.
                return "broken"
            if "_pending_native_closes" in instance_names \
                    or "_pending_close_store" in instance_names:
                # Same None values, but the names were written before: an
                # erased table, not a pristine one.
                return "broken"
            factory = getattr(backend, "_pending_close_table", None)
            if not callable(factory):
                return "broken"
            try:
                factory()
            except Exception:
                return "broken"
            mapping = getattr(backend, "_pending_native_closes", absent)
            store = getattr(backend, "_pending_close_store", absent)
            if not isinstance(mapping, dict) \
                    or store is absent or store is None:
                return "broken"
            self._pinned_source = (mapping, store)
            return self._pinned_source
        if mapping_absent != store_absent or mapping_absent:
            # One-sided preexisting inconsistency, or both None-by-value in
            # a combination the backend never writes: refuse.
            return "broken"
        if not isinstance(mapping, dict):
            return "broken"
        pinned = self._pinned_source
        if pinned is None:
            self._pinned_source = (mapping, store)
        elif pinned[0] is not mapping or pinned[1] is not store:
            return "broken"
        return self._pinned_source

    def _regular_sweep(self) -> str:
        """Run the pending-close table's own passive sweep, unchanged.

        This is the record's normal retirement path (its own watch, drained
        by ``backend.pending_close_records()``); the locked proof calls it
        from the read-only ``x11_passive_status`` and from every fence check
        so the proof never starves a record of its normal passive
        retirement. A missing, replaced, erased or failing source is
        ``unavailable`` — never an empty table — and inherited table limits
        are disclosed, not re-implemented, here.
        """
        if self._pending_close_source() == "broken":
            return "unavailable"
        backend = getattr(self._session, "backend", None)
        method = getattr(backend, "pending_close_records", None)
        if not callable(method):
            return "unavailable"
        try:
            method()
        except Exception:
            return "unavailable"
        return "ok"

    def _matching_pending_record(self, xid: int) -> Any:
        """The unresolved A1 record fencing ``xid``, ``"broken"`` or ``None``.

        Resolves and pins the evidence source first (see
        :meth:`_pending_close_source`), then runs the regular sweep —
        retirement stays the table's own. Base exceptions propagate: a
        cancellation must not be read as evidence of anything.
        """
        if self._pending_close_source() == "broken":
            return "broken"
        backend = getattr(self._session, "backend", None)
        method = getattr(backend, "pending_close_records", None)
        if not callable(method):
            return "broken"
        try:
            records = list(method())
        except Exception:
            return "broken"
        for record in records:
            try:
                origin = int(record.origin)
                recipient = int(record.recipient)
            except Exception:
                # A record this module cannot even read is never treated as
                # non-matching; original semantics and record_id are kept.
                return "broken"
            if xid in (origin, recipient):
                return record
        return None

    # -- old-anchor validation (never mutates the old watch) -----------------

    def _old_anchor_valid(
        self,
        xid: int,
        old_watch: Any,
        *,
        require_live: bool = False,
        expect_destroyed: bool = False,
        check_binding: bool = True,
    ) -> Tuple[bool, Optional[str]]:
        """Validate the session's original anchor through its own watch.

        Read-only: ``status`` drains the old watch's own connection on its
        own terms; nothing here relinquishes the watch, clears a latch or
        writes any of its fields. Same old epoch and XID throughout — the
        stored-binding check runs at track time and pre-replacement; the
        commit barrier's re-validation checks the old watch alone (the
        stored binding is then the proposed new one, whose integrity is the
        barrier's own rollback concern).
        """
        session = self._session
        backend = getattr(session, "backend", None)
        watch_now = getattr(backend, "_anchor_watch", None)
        requested = getattr(backend, "_anchor_watch_requested", None)
        if watch_now is not old_watch or not isinstance(requested, set) \
                or xid not in requested:
            return False, "post_validation_failed"
        try:
            continuity = str(old_watch.status(xid))
        except Exception:
            continuity = None
        expected = "destroyed" if expect_destroyed else "continuous"
        if continuity != expected:
            return False, "post_validation_failed"
        if check_binding:
            stored = getattr(session, "_exact_native_binding", None)
            if not isinstance(stored, dict):
                return False, "post_validation_failed"
            if _int_or_none(stored.get("native_id")) != xid:
                return False, "post_validation_failed"
            if self._binding_epoch(stored) != self._original_epoch:
                return False, "post_validation_failed"
            if require_live:
                probe = getattr(session, "_probe_exact_binding", None)
                if not callable(probe):
                    return False, "post_validation_failed"
                try:
                    if probe() != "live":
                        return False, "post_validation_failed"
                except Exception:
                    return False, "post_validation_failed"
        return True, None

    @staticmethod
    def _binding_epoch(binding: Any) -> Optional[int]:
        try:
            return int(binding.get("attachment_epoch"))
        except Exception:
            return None

    # -- cache invalidation (state only; never dispatches) -------------------

    def _invalidate_prior_contexts(self, *, bump_revision: bool = False) -> None:
        """Drop every cached context a later allowed command could serve.

        Bare and queued legacy commands, compound scripts and cached scenes
        are all blocked by :meth:`handles` once locked; this clears what
        such surfaces had already computed, so no pre-proof observation can
        be withheld-from-but-resurrected later. Pure attribute writes: no
        focus, no switch, no observation.
        """
        session = self._session
        for attr in (
            "scene",
            "_popup_selection",
            "_coordinate_action_expectation",
            "_navigation_observation",
            "_windows_inventory_cache",
            "_last_frame_sha256",
            "_last_capture_authority",
            "_topology_probe_at",
            "_last_topology_generation",
        ):
            try:
                setattr(session, attr, None)
            except Exception:
                pass
        for attr, value in (
            ("_last_controls", []),
            ("_previous_targets", {}),
            ("_emitted_compact_targets", {}),
            ("known_windows", {}),
            ("_followed_from", {}),
            ("_windows_inventory_ts", 0.0),
            ("_mutation_scene_dirty", True),
        ):
            try:
                setattr(session, attr, value)
            except Exception:
                pass
        if bump_revision:
            try:
                session._scene_revision = self._revision() + 1
            except Exception:
                pass

    # -- helpers --------------------------------------------------------------

    def _terminal_refusal(self) -> Optional[Dict[str, Any]]:
        if self._failure:
            return self._refusal(
                "witness_unknown",
                "The dedicated witness reached permanent uncertainty "
                "(interrupted or failed read, unproven notification, seam "
                "drift): the proof stops rather than assume continuity. "
                "This does not weaken the session's own guards.",
                extra={"reason": self._failure},
            )
        return None

    def _terminal_refusal_with(self, extra: Dict[str, Any]) -> Dict[str, Any]:
        refusal = self._terminal_refusal()
        if refusal is not None and isinstance(refusal.get("refusal"), dict):
            refusal["refusal"].update(extra)
        return refusal

    def _sync_session_binding_labels(self, read: Optional[Dict[str, Any]] = None) -> None:
        """Make the session's stored binding label honest, state-only.

        Genuine destruction is latched by the witness (generation model)
        and by the old anchor watch; the stored dict's ``status`` is
        refreshed to ``stale`` to match, with a reason naming the evidence.
        Nothing is dispatched and no guard is dropped.
        """
        if read is None:
            read = self._read_witness(self._witness)
        session = self._session
        stored = getattr(session, "_exact_native_binding", None)
        if not isinstance(stored, dict):
            return
        generation = self._read_generation(read) if read else None
        if read is not None and not self._read_is_for(read, self._xid):
            self._failure = "witness_window_drift"
            return
        if (read is not None and read.get("state") == "destroyed"
                and generation == self._track_generation):
            self._original_death_witnessed = True
        is_original = (
            _int_or_none(stored.get("native_id")) == self._xid
            and self._binding_epoch(stored) == self._original_epoch
            and "binding_id" not in stored
        )
        if self._original_death_witnessed and is_original:
            stored["status"] = "stale"
            stored["stale_reason"] = "x11_passive_witness_destroyed"
        if self._bound_binding_id is not None \
                and stored.get("binding_id") == self._bound_binding_id:
            bound_dead = (
                read is not None
                and str(read.get("state")) == "destroyed"
                and generation == self._bound_generation
            ) or (
                generation is not None
                and self._bound_generation is not None
                and generation > self._bound_generation
            )
            if bound_dead:
                stored["status"] = "stale"
                stored["stale_reason"] = "x11_passive_witness_occupant_destroyed"

    # -- x11_passive_track -----------------------------------------------------

    def _track(self, request: Dict[str, Any], record: Dict[str, Any]) -> Dict[str, Any]:
        mode_refusal = self._mode_refusal(request)
        if mode_refusal is not None:
            return mode_refusal
        if self._locked:
            # Never track again: the restriction is irreversible.
            return self._refusal(
                "passive_proof_locked",
                "The proof is already armed; x11_passive_track is refused. "
                "One XID, one witness, one lock per controller lifetime.",
            )
        session = self._session
        backend = getattr(session, "backend", None)
        # New proof commands name their window explicitly: a positive plain
        # int (native ID) — no string coercion, no missing or malformed XID.
        requested_xid = request.get("window_id")
        if type(requested_xid) is not int or requested_xid <= 0:
            return self._refusal(
                "window_id_required",
                "x11_passive_track names its window explicitly: a positive "
                "plain integer window_id (the native X11 ID) of the "
                "currently, positively verified native attach target A.",
                extra={"window_id": requested_xid},
            )
        xid = requested_xid
        binding = session.exact_binding_state() \
            if callable(getattr(session, "exact_binding_state", None)) else None
        if not binding:
            return self._refusal(
                "not_attached",
                "An ordinary attach precedes the proof: no exact native "
                "binding is held, so there is no positively verified A to "
                "track.",
            )
        if _int_or_none(binding.get("native_id")) != xid:
            return self._refusal(
                "window_not_bound",
                "x11_passive_track binds the window the session is exactly "
                "bound to; the named window_id is not that binding.",
                extra={"window_id": xid,
                       "bound_window_id": binding.get("native_id")},
            )
        probe = getattr(session, "_probe_exact_binding", None)
        try:
            positive = probe() if callable(probe) else None
        except Exception:
            positive = None
        if positive != "live":
            return self._refusal(
                "binding_not_live",
                f"Window {xid} is not positively verified live right now "
                f"(probe: {positive!r}); nothing was tracked.",
                extra={"window_id": xid, "probe": positive},
            )
        # Pre-validation through the OLD anchor watch: it must be the watch
        # the binding itself requested, still holding this XID continuously.
        # Never relinquished, never latched clear — only read.
        old_watch = getattr(backend, "_anchor_watch", None)
        requested = getattr(backend, "_anchor_watch_requested", None)
        if old_watch is None or not callable(getattr(old_watch, "status", None)) \
                or not isinstance(requested, set) or xid not in requested:
            return self._refusal(
                "anchor_continuity_unproven",
                f"The session's own anchor watch does not hold window {xid}, "
                "so continuity of the binding cannot be validated through "
                "it. The proof arms no witness of its own.",
                extra={"window_id": xid},
            )
        try:
            if str(old_watch.status(xid)) != "continuous":
                return self._refusal(
                    "anchor_continuity_unproven",
                    f"The session's anchor watch no longer reports "
                    f"continuous custody of window {xid}.",
                    extra={"window_id": xid},
                )
        except Exception:
            return self._refusal(
                "anchor_continuity_unproven",
                f"The session's anchor watch could not be read for window "
                f"{xid}.",
                extra={"window_id": xid},
            )
        # Kernel identity of the anchor connection (SO_PEERCRED via the
        # anchor watch's read-only connection_fd); the witness constructor
        # enforces its own connection matches before any request. The pin
        # is unconditional: the constructor always records the private
        # peer, and absent/malformed/mismatching refuses.
        expected = self._private_peer(session)
        if expected is None:
            return self._refusal(
                "proof_peer_unconfigured",
                "This proof session was constructed without its required "
                "four-integer private peer (pid, uid, gid, start ticks); "
                "track refuses — there is no None bypass even for typed "
                "instrumentation.",
                extra={"window_id": xid},
            )
        try:
            peer = anchor_peer(old_watch)
        except Exception as exc:
            return self._refusal(
                "peer_identity_unavailable",
                "The kernel peer identity of the session's anchor connection "
                f"is unavailable ({type(exc).__name__}); the proof arms no "
                "witness of its own and the old watch is untouched.",
                extra={"window_id": xid},
            )
        ok, _ = self._peer_matches(peer, expected)
        if not ok:
            return self._refusal(
                "server_peer_mismatch",
                "The anchor connection does not serve the pinned proof "
                "server (pid, uid, gid, start ticks) recorded by the "
                "constructor; nothing was tracked.",
                extra={"window_id": xid},
            )
        # The dedicated witness: one more auxiliary connection, same server,
        # enrolled on A and title-sampled at construction.
        try:
            witness = LifetimeWitness(int(xid), peer)
        except Exception as exc:
            return self._refusal(
                "witness_unavailable",
                "The dedicated passive witness could not be enrolled "
                f"({type(exc).__name__}); the proof stays disarmed and the "
                "session's own guards are unchanged.",
                extra={"window_id": xid},
            )
        ok, _ = self._peer_matches(getattr(witness, "peer", None), expected)
        if not ok:
            try:
                witness.close()
            except Exception:
                pass
            return self._refusal(
                "server_peer_mismatch",
                "The witness's verified connection identity is absent or "
                "does not match the pinned proof server; it was closed and "
                "nothing was tracked.",
                extra={"window_id": xid},
            )
        initial = self._read_witness(witness)
        initial_state = str(initial.get("state")) if initial else None
        initial_generation = self._read_generation(initial) if initial else None
        if initial is None or initial_state == "unknown" \
                or initial_generation is None \
                or not self._read_is_for(initial, xid):
            try:
                witness.close()
            except Exception:
                pass
            return self._refusal(
                "witness_continuity_unproven",
                "The dedicated witness could not prove continuous custody "
                f"of window {xid} from arming time; the proof arms nothing "
                "on unproven continuity.",
                extra={"window_id": xid},
            )
        if initial_state == "destroyed":
            try:
                witness.close()
            except Exception:
                pass
            return self._refusal(
                "binding_not_live",
                f"Window {xid} was destroyed while the witness armed; "
                "nothing was tracked.",
                extra={"window_id": xid},
            )
        if initial_state != "live":
            try:
                witness.close()
            except Exception:
                pass
            return self._refusal(
                "witness_continuity_unproven",
                f"The witness reported {initial_state!r} at arming time; "
                "the proof arms only on a positively live enroll.",
                extra={"window_id": xid, "witness": initial_state},
            )
        # Everything below the barrier is derived from validated facts; ONE
        # barrier covers provisional state, post-validation and publication,
        # so any failure or cancellation discards the whole arm and reverts
        # the never-published restriction.
        binding_id_a = secrets.token_hex(8)
        original_snapshot = copy.deepcopy(
            getattr(session, "_exact_native_binding", None))
        response = {
            "status": "ok",
            "binding_id": binding_id_a,
            "outcome": "applied",
            "dispatched": False,
        }
        try:
            self._witness = witness
            self._tracking = True
            self._xid = xid
            self._binding_id_a = binding_id_a
            self._original_binding = original_snapshot
            self._original_epoch = self._binding_epoch(binding)
            self._track_generation = initial_generation
            self._original_death_witnessed = False
            self._candidate = None
            self._candidate_generation = None
            # Provisional restriction while the durable row is written: the
            # guards close now, before anything is published, and only a
            # successful publication makes them permanent. A vetoed track
            # reverts them in ``_discard_witness`` — a never-published lock
            # is safe to revert, and the old guards were never lifted.
            self._locked = True
            ok, code = self._old_anchor_valid(xid, old_watch, require_live=True)
            if not ok:
                self._discard_witness()
                return self._refusal(
                    code,
                    "Post-validation of the old anchor failed (epoch, XID, "
                    "probe or old watch drifted while arming); the witness "
                    "was closed, nothing was tracked.",
                    extra={"window_id": xid},
                )
            self._publish(record, response)
        except Exception as exc:
            self._discard_witness()
            return self._journal_vetoed(record, exc)
        except BaseException:
            self._discard_witness()
            raise
        # Publication point passed: the restriction is permanent from here.
        self._invalidate_prior_contexts()
        return response

    @staticmethod
    def _private_peer(session: Any) -> Optional[Tuple[int, int, int, int]]:
        """The constructor-required four-integer private peer, validated.

        Exactly four plain ints (bools excluded): pid, uid, gid and the
        /proc start ticks recorded by ``PassiveProofSession``. Anything
        else — absent, wrong length, a non-int, or the historical ``None``
        seam — refuses track; there is no bypass.
        """
        peer = getattr(session, "_x11_proof_server_peer", None)
        if not isinstance(peer, (tuple, list)) or len(peer) != 4:
            return None
        for value in peer:
            if isinstance(value, bool) or not isinstance(value, int):
                return None
        return (int(peer[0]), int(peer[1]), int(peer[2]), int(peer[3]))

    @staticmethod
    def _peer_matches(peer: Any, expected: Any) -> Tuple[bool, str]:
        """Full-identity comparison: ``(pid, uid, gid, starttime)``.

        The observed identity must be present (a ``PeerIdentity`` with
        ``.identity``, or a plain tuple seam) and element-for-element equal
        to the recorded pin; an absent ``.identity``, a ``None`` field on
        either side, a wrong length or any mismatch refuses.
        """
        identity = getattr(peer, "identity", None)
        if identity is None and isinstance(peer, (tuple, list)):
            identity = peer
        if identity is None or not isinstance(identity, (tuple, list)) \
                or not isinstance(expected, (tuple, list)) \
                or len(identity) != len(tuple(expected)):
            return False, "server_peer_mismatch"
        try:
            for got, want in zip(identity, tuple(expected)):
                if got is None or want is None:
                    return False, "server_peer_mismatch"
                if int(got) != int(want):
                    return False, "server_peer_mismatch"
        except (TypeError, ValueError):
            return False, "server_peer_mismatch"
        return True, "ok"

    def _discard_witness(self) -> None:
        """Revert an unpublished arm; never raises.

        Only ever called on pre-publication paths, so clearing ``_locked``
        here reverts the provisional restriction — a *published* lock never
        passes through this method, and the irreversible restriction of a
        committed track is never reopened by any failure.
        """
        witness = self._witness
        self._witness = None
        self._tracking = False
        self._locked = False
        self._xid = None
        self._binding_id_a = None
        self._original_binding = None
        self._original_epoch = None
        self._track_generation = None
        self._original_death_witnessed = False
        self._candidate = None
        self._candidate_generation = None
        if witness is not None:
            try:
                witness.close()
            except Exception:
                pass

    # -- x11_passive_inspect ----------------------------------------------------

    def _inspect(self, request: Dict[str, Any], record: Dict[str, Any]) -> Dict[str, Any]:
        mode_refusal = self._mode_refusal(request)
        if mode_refusal is not None:
            return mode_refusal
        if not self._tracking:
            return self._refusal(
                "not_tracking",
                "x11_passive_track precedes inspect: no dedicated witness "
                "is armed, so there is no tracked lifetime.",
            )
        terminal = self._terminal_refusal()
        if terminal is not None:
            return terminal
        # New proof commands name their window explicitly: a positive plain
        # int equal to the tracked native ID — never ignored, never coerced.
        requested_xid = request.get("window_id")
        if type(requested_xid) is not int or requested_xid <= 0:
            return self._refusal(
                "window_id_required",
                "x11_passive_inspect names its window explicitly: a "
                "positive plain integer window_id equal to the tracked "
                "native X11 ID.",
                extra={"window_id": requested_xid},
            )
        if requested_xid != self._xid:
            return self._refusal(
                "window_id_mismatch",
                "The named window_id is not this proof's tracked native "
                "ID; nothing was inspected.",
                extra={"window_id": requested_xid,
                       "tracked_window_id": self._xid},
            )
        xid = self._xid
        read = self._read_witness(self._witness)
        if read is None:
            self._failure = "witness_read_failed"
            return self._terminal_refusal()
        state = str(read.get("state"))
        generation = self._read_generation(read)
        if state == "unknown":
            self._failure = "witness_state_unknown"
            return self._terminal_refusal()
        if generation is None or (
            self._track_generation is not None
            and generation < self._track_generation
        ):
            self._failure = "witness_generation_drift"
            return self._terminal_refusal()
        # Genuine death, of the tracked lifetime only, witnessed by the
        # dedicated witness's own latch — never a poll, probe or inventory.
        if not self._original_death_witnessed:
            if state != "destroyed":
                return self._refusal(
                    "death_not_witnessed",
                    f"Window {xid}'s tracked lifetime is still "
                    f"{state!r} on the witness; there is nothing to "
                    "inspect. No existence probe, poll or inventory "
                    "answers in its place.",
                    extra={"window_id": xid, "witness": state},
                )
            if generation != self._track_generation:
                self._failure = "witness_generation_drift"
                return self._terminal_refusal()
            self._original_death_witnessed = True
        self._sync_session_binding_labels(read)
        fence = self._matching_pending_record(xid)
        if isinstance(fence, str):
            if fence == "broken":
                return self._broken_evidence_refusal(xid)
        elif fence is not None:
            return self._pending_close_refusal(fence, xid)
        # One offer at a time; an outstanding unexpired offer must be
        # attached or left to expire before anything new is issued.
        now = time.monotonic()
        candidate = self._candidate
        if candidate is not None:
            if not candidate["used"] and now < candidate["expires_mono"]:
                return self._refusal(
                    "offer_outstanding",
                    "A one-use offer is already outstanding; the proof "
                    "holds one offer at a time. Attach it, or wait for its "
                    "expiry and inspect again.",
                    extra={"pending_offer_id": candidate["offer_id"],
                           "expires_in": round(
                               max(0.0, candidate["expires_mono"] - now), 3)},
                    next_={"command": "x11_passive_attach",
                           "reason": "Consume the outstanding offer with "
                                     "the offer string inspect returned."},
                )
            # Expired or consumed: the slot is free. An already-watched,
            # still-live occupant is re-offered from a fresh read below —
            # no new advance, no budget consumption; only a dead or
            # not-yet-watched occupant consumes an enrollment.
            self._candidate = None
        if self._candidate_generation is not None \
                and generation == self._candidate_generation:
            if state == "live":
                if self._bound_generation == generation:
                    return self._refusal(
                        "binding_committed",
                        "This generation is the proof's committed binding "
                        "and is still positively live; it is never "
                        "re-offered. Its death is witnessed by the latch "
                        "before any successor can be enrolled.",
                        extra={"window_id": xid},
                    )
                if not self._read_is_for(read, xid):
                    return self._refusal(
                        "occupant_unavailable",
                        "The witness's fresh read does not name the tracked "
                        "native ID exactly; no offer is created. Inspect "
                        "again for an honest sample.",
                        extra={"window_id": xid},
                    )
                title = self._witness_title_of(read)
                if not isinstance(title, str) or not title:
                    return self._refusal(
                        "occupant_unavailable",
                        "The witness cannot read a descriptive title for "
                        "the tracked occupant; no offer is created.",
                        extra={"window_id": xid},
                    )
                return self._issue_offer(
                    record, xid, title, generation, enroll=False)
            # state == "destroyed" at the already-enrolled generation: the
            # watched occupant died — advance to any successor below.
        # NEW enrollment: the lifetime bound gates only this path.
        if self._enrollments >= MAX_ENROLLMENTS:
            return self._refusal(
                "enrollments_exhausted",
                f"The proof enrolled its lifetime maximum of "
                f"{MAX_ENROLLMENTS} occupants; no further enrollment is "
                "made. Re-offering an already-watched live generation and "
                "attaching an outstanding offer remain available. The "
                "witness and lock stay in force.",
                extra={"window_id": xid, "enrollments": self._enrollments},
            )
        # Enroll the current occupant: the witness's precondition-gated
        # advance — the only path from latched destroyed back to live.
        try:
            advanced = self._witness_advance()
        except _WitnessError as exc:
            return self._refusal(
                "occupant_unavailable",
                "The witness refused to advance to the current occupant of "
                f"window {xid} ({exc}); nothing was enrolled. A later "
                "inspect may try again while enrollments remain.",
                extra={"window_id": xid},
                next_={"command": "x11_passive_inspect",
                       "reason": "Inspect again once an occupant is "
                                 "present; the witness proves any death."},
            )
        if not isinstance(advanced, dict):
            return self._refusal(
                "occupant_unavailable",
                f"The witness's advance answer for window {xid} is not "
                "readable; nothing was enrolled.",
                extra={"window_id": xid},
            )
        advanced_state = str(advanced.get("state"))
        advanced_generation = self._read_generation(advanced)
        if advanced_state == "unknown":
            self._failure = "advance_state_unknown"
            return self._terminal_refusal()
        if advanced_generation is None or (
            generation is not None and advanced_generation < generation
        ):
            self._failure = "witness_generation_drift"
            return self._terminal_refusal()
        if advanced_state == "destroyed":
            # Truthfully no successor yet (same generation, BadWindow), or
            # an armed-then-died successor: a normal between-windows
            # interval — never permanent unknown. A later real occupant
            # stays inspectable within the native attempt limits.
            if advanced_generation != generation:
                self._candidate_generation = advanced_generation
            return self._refusal(
                "occupant_unavailable",
                "No live successor occupant exists yet for window "
                f"{xid} (the witness truthfully reports the tracked number "
                "destroyed); nothing was enrolled. Inspect again once a "
                "new occupant has appeared.",
                extra={"window_id": xid, "witness": "destroyed"},
                next_={"command": "x11_passive_inspect",
                       "reason": "Inspect again once a new occupant is "
                                 "present; the witness proves any death."},
            )
        # A live successor: the sample must positively identify the named
        # occupant — exact native ID, a strictly newer generation and a
        # readable descriptive title — before any offer is created; None
        # never stands for the named native ID.
        advanced_title = advanced.get("title")
        if advanced_generation <= generation \
                or not self._read_is_for(advanced, xid) \
                or not isinstance(advanced_title, str) or not advanced_title:
            if advanced_generation is not None:
                self._candidate_generation = advanced_generation
            return self._refusal(
                "occupant_unavailable",
                "The witness's advance sample does not positively identify "
                f"the named occupant of window {xid} (exact native ID, "
                "strictly newer generation and readable descriptive title "
                "are required); no offer is created. Inspect again for a "
                "fresh sample.",
                extra={"window_id": xid},
            )
        return self._issue_offer(
            record, xid, advanced_title, advanced_generation, enroll=True)

    def _issue_offer(
        self,
        record: Dict[str, Any],
        xid: int,
        title: str,
        generation: int,
        *,
        enroll: bool,
    ) -> Dict[str, Any]:
        """Mint the proof's single one-use offer and publish it in a barrier.

        ``enroll`` counts a genuinely new ``advance()``-based enrollment
        against the lifetime bound; a re-offer of an already-watched, still
        live generation passes ``enroll=False`` and consumes no budget.
        """
        now = time.monotonic()
        if enroll:
            self._enrollments += 1
        offer = secrets.token_urlsafe(24)
        new_candidate = {
            "offer_id": secrets.token_hex(8),
            "token_hash": content_hash(offer),
            "expires_mono": now + OFFER_TTL_SECONDS,
            "used": False,
            "title": title,
            "window_id": xid,
            "generation": generation,
        }
        response = {
            "status": "ok",
            "window": {"window_id": xid, "title": title},
            "offer": offer,
            "outcome": "applied",
            "dispatched": False,
        }
        # Single barrier over the offer publication: any failure or
        # cancellation voids the unpublished offer; an enrollment stays
        # counted (the witness advanced) and the guard stays up.
        try:
            self._candidate = new_candidate
            self._candidate_generation = generation
            self._publish(record, response)
        except Exception as exc:
            self._candidate = None
            return self._journal_vetoed(record, exc)
        except BaseException:
            self._candidate = None
            raise
        return response

    # -- x11_passive_attach -----------------------------------------------------

    def _attach(self, request: Dict[str, Any], record: Dict[str, Any]) -> Dict[str, Any]:
        mode_refusal = self._mode_refusal(request)
        if mode_refusal is not None:
            return mode_refusal
        if not self._tracking:
            return self._refusal(
                "not_tracking",
                "x11_passive_track precedes attach: no dedicated witness "
                "is armed.",
            )
        terminal = self._terminal_refusal()
        if terminal is not None:
            return terminal
        xid = self._xid
        offer = request.get("offer")
        if "window_id" in request:
            return self._refusal(
                "numeric_fallback_forbidden",
                "Attachment takes the inspection offer only; omit the numeric selector.",
            )
        if not isinstance(offer, str) or not offer:
            return self._refusal(
                "offer_required",
                "Attachment requires the single-use offer returned by inspection.",
            )
        candidate = self._candidate
        if candidate is None or not hmac.compare_digest(
            content_hash(offer), candidate["token_hash"]
        ):
            return self._refusal(
                "offer_unknown",
                "The offer string does not match the single outstanding "
                "offer of this proof; nothing was consumed.",
                extra={"offer_consumed": False},
                next_={"command": "x11_passive_inspect",
                       "reason": "Inspect issues the proof's one outstanding "
                                 "offer."},
            )
        if candidate["used"]:
            return self._refusal(
                "offer_replayed",
                "This offer was already consumed; an offer is one-use and "
                "never re-accepted.",
                extra={"offer_id": candidate["offer_id"],
                       "offer_consumed": True},
            )
        now = time.monotonic()
        if now >= candidate["expires_mono"]:
            candidate["used"] = True
            return self._refusal(
                "offer_expired",
                "The offer expired after 10 seconds and is consumed; "
                "inspect again for a fresh one while enrollments remain.",
                extra={"offer_id": candidate["offer_id"],
                       "offer_consumed": True},
                next_={"command": "x11_passive_inspect",
                       "reason": "A fresh inspect arms a fresh enrollment."},
            )
        candidate["used"] = True  # consumed from here on, whatever happens
        consumed_extra = {"offer_id": candidate["offer_id"],
                          "offer_consumed": True, "window_id": xid}
        # The same, positively live offered occupant: the witness still
        # reports the enrolled generation live — never an existence probe.
        read = self._read_witness(self._witness)
        if read is None:
            self._failure = "witness_read_failed"
            return self._terminal_refusal_with(dict(consumed_extra))
        state = str(read.get("state"))
        generation = self._read_generation(read)
        if state == "unknown" or generation is None:
            self._failure = "witness_state_unknown"
            return self._terminal_refusal_with(dict(consumed_extra))
        if generation != self._candidate_generation:
            self._failure = "witness_generation_drift"
            return self._terminal_refusal_with(
                dict(consumed_extra, witness=generation))
        if not self._read_is_for(read, xid):
            self._failure = "witness_window_drift"
            return self._terminal_refusal_with(dict(consumed_extra))
        if state == "destroyed":
            return self._refusal(
                "offer_occupant_gone",
                "The offered occupant died before acceptance (the witness "
                "latched its destruction since enrollment). The offer was "
                "consumed; a later inspect may enroll the next occupant.",
                extra=consumed_extra,
                next_={"command": "x11_passive_inspect",
                       "reason": "Inspect enrolls the current occupant, if "
                                 "any, with a fresh offer."},
            )
        if state != "live":
            self._failure = "witness_state_unknown"
            return self._terminal_refusal_with(dict(consumed_extra, witness=state))
        # A1 fence before commit: the sweep runs here too, so the record's
        # own retirement keeps draining while the proof is locked.
        self._regular_sweep()
        fence = self._matching_pending_record(xid)
        if isinstance(fence, str):
            if fence == "broken":
                return self._broken_evidence_refusal(xid)
        elif fence is not None:
            return self._pending_close_refusal(fence, xid)
        session = self._session
        backend = getattr(session, "backend", None)
        old_watch = getattr(backend, "_anchor_watch", None)
        stored = getattr(session, "_exact_native_binding", None)
        if not self._expected_pre_attach_binding(stored):
            return self._refusal(
                "binding_drifted",
                "The session's binding is not the stale binding this proof "
                "expects to replace (same XID and epoch, marked stale); the "
                "replacement is refused and nothing was touched.",
                extra={"window_id": xid},
            )
        # The proposed replacement is derived entirely from validated local
        # facts — immutable until the barrier below writes it. Nothing
        # touchable has been modified so far; every refusal above left the
        # session exactly as it was.
        new_epoch = int(getattr(session, "_attachment_epoch", 0) or 0) + 1
        binding_id_b = secrets.token_hex(8)
        proposed_binding = {
            "native_id": xid,
            "attachment_epoch": new_epoch,
            "status": "live",
            "binding_id": binding_id_b,
            "selection": "x11_passive",
            "passive_only": True,
        }
        title = self._witness_title_of(read)
        if not isinstance(title, str):
            title = candidate["title"]
        response = {
            "status": "ok",
            "binding_id": binding_id_b,
            "window": {"window_id": xid, "title": title},
            "outcome": "applied",
            "dispatched": False,
        }
        snapshot = {
            "binding": copy.deepcopy(stored),
            "epoch": int(getattr(session, "_attachment_epoch", 0) or 0),
            "anchor": getattr(backend, "_exact_native_anchor", None),
            "backend": self._backend_binding_state(session),
            "revision": self._revision(),
            "bound_binding_id": self._bound_binding_id,
            "bound_generation": self._bound_generation,
            "bound_stored_epoch": self._bound_stored_epoch,
            "retired": list(self._retired_bindings),
            "proof_generation": self._generation,
        }
        # ONE barrier over apply → revalidate → stage → append → decide.
        # While it holds a PROVISIONAL binding, ``_committing`` refuses any
        # same-thread reentrant public request without reading state (the
        # RLock cannot stop nested entry), so the provisional replacement is
        # never observable; guards and close evidence are untouched.
        #
        # The commit point is this attempt's own complete, verified terminal
        # success record (mandatory here). The row's
        # bytes are fully composed — identity, boundary, payload — BEFORE
        # any of them can become visible, appended by ONE unbuffered write
        # on the writer fd, and the decision compares the exact frozen bytes
        # at the exact offset of the exact file, in a strict trichotomy:
        #
        # - complete: the record IS the commit. A raised BaseException (or
        #   a non-cancel local error) arrived after the commit point, so
        #   nothing is rolled back, no second terminal or error row is
        #   written beside the applied one, and the typed failure still
        #   reaches the caller (cancellation re-raised; a non-cancel error
        #   answered with ``acknowledgement_lost``, never reclassified as a
        #   veto). The ordinary return rechecks too — a silently missing
        #   row cannot publish.
        # - absent: proven that nothing of the row ever became visible.
        #   The exact legacy path follows: rollback plus the ordinary
        #   failure projection (error row on cancellation, veto envelope
        #   otherwise).
        # - unavailable: ambiguous (partial body without newline, unreadable,
        #   replaced or byte-different evidence). B is unselected, no
        #   fabricated ``not_applied`` terminal and no contradictory second
        #   terminal is written beside a possible success; the uncertainty
        #   is disclosed in the current protocol shape (one additive
        #   ``transport_reconciled`` row, then a typed
        #   ``commit_evidence_unavailable`` envelope to the caller).
        #
        # The decision always runs BEFORE any compensating write, so later
        # rows can never legitimize a partial body. The commit's liveness
        # observation instant remains the fresh witness read inside this
        # barrier immediately before the record stages; a death after it is
        # reported stale by status and the generation model keeps the old
        # occupant B from ever becoming C.
        self._committing = True
        try:
            staged_commit = None
            try:
                session._exact_native_binding = dict(proposed_binding)
                session._attachment_epoch = new_epoch
                backend._exact_native_anchor = xid
                if hasattr(backend, "_window_id"):
                    backend._window_id = xid
                if self._bound_binding_id is not None:
                    self._retired_bindings.append(self._bound_binding_id)
                self._bound_binding_id = binding_id_b
                self._bound_generation = self._candidate_generation
                self._bound_stored_epoch = new_epoch
                self._generation = snapshot["proof_generation"] + 1
                self._invalidate_prior_contexts(bump_revision=True)
                ok, code = self._old_anchor_valid(
                    xid, old_watch, require_live=False, expect_destroyed=True,
                    check_binding=False)
                post = self._read_witness(self._witness)
                post_state = str(post.get("state")) if post else None
                post_generation = self._read_generation(post) if post else None
                post_ok = (
                    ok
                    and post is not None
                    and post_state == "live"
                    and post_generation == self._candidate_generation
                    and self._read_is_for(post, xid)
                )
                if not post_ok:
                    self._rollback_attach(snapshot)
                    if post is None or post_state == "unknown" \
                            or post_generation is None:
                        self._failure = "witness_state_unknown"
                        refusal = self._terminal_refusal()
                        if refusal is not None:
                            refusal["refusal"]["message"] = (
                                "The witness could not be re-read inside the "
                                "commit barrier; the previous binding was "
                                "restored exactly, no guard was dropped and the "
                                "offer stays consumed."
                            )
                            if isinstance(refusal.get("refusal"), dict):
                                refusal["refusal"].update(consumed_extra)
                            return refusal
                    return self._refusal(
                        code or "post_validation_failed",
                        "Revalidation inside the commit barrier failed (old "
                        "watch latch, occupant continuity or generation "
                        "drifted during replacement); the previous binding was "
                        "restored, no guard was dropped and the offer stays "
                        "consumed.",
                        extra=dict(consumed_extra),
                    )
                staged_commit = self._stage_attach_commit(record, response)
                if staged_commit is not None:
                    journal = getattr(self._session, "_runjournal", None)
                    journal._append_staged_passive_success(staged_commit)
            except Exception as exc:
                disposition, interrupted = self._decide_attach_commit(
                    staged_commit, snapshot, record, consumed_extra)
                if disposition == "complete":
                    # Lost acknowledgement after the complete verified
                    # record: the commit stands, no second terminal row,
                    # and the typed failure is answered by the envelope.
                    return self._lost_ack_commit(response, consumed_extra)
                self._rollback_attach(snapshot)
                if disposition == "unavailable":
                    self._disclose_commit_uncertainty(record, consumed_extra)
                    if interrupted is not None:
                        # The decision readback itself was interrupted: the
                        # typed interruption reaches the caller, never an
                        # envelope beside a possible success.
                        raise interrupted
                    return self._uncertain_commit_envelope(consumed_extra)
                return self._journal_vetoed(record, exc)
            except BaseException as exc:
                disposition, interrupted = self._decide_attach_commit(
                    staged_commit, snapshot, record, consumed_extra)
                if disposition != "complete":
                    self._rollback_attach(snapshot)
                    if disposition == "unavailable":
                        # Disclose the uncertainty, then let the typed
                        # cancellation reach the caller without any
                        # fabricated terminal beside the possible success.
                        self._disclose_commit_uncertainty(
                            record, consumed_extra)
                        raise
                    self._record_error(
                        record, exc, {"command": record["command"]})
                raise
            # Ordinary return: recheck — a silently missing row cannot
            # publish, and an ambiguous one must not.
            disposition, interrupted = self._decide_attach_commit(
                staged_commit, snapshot, record, consumed_extra)
            if disposition == "complete":
                if interrupted is not None:
                    if isinstance(interrupted, Exception):
                        return self._lost_ack_commit(response, consumed_extra)
                    # Proven complete by the bounded re-read: the commit
                    # stands and the typed cancellation still reaches the
                    # caller.
                    raise interrupted
                return response
            self._rollback_attach(snapshot)
            if disposition == "unavailable":
                self._disclose_commit_uncertainty(record, consumed_extra)
                if interrupted is not None:
                    raise interrupted
                return self._uncertain_commit_envelope(consumed_extra)
            return self._journal_vetoed(record, _JournalUnavailable(
                "staged commit record did not land"))
        finally:
            self._committing = False

    def _expected_pre_attach_binding(self, stored: Any) -> bool:
        """The stored binding is exactly the stale binding this commit
        replaces: the tracked original (first replacement), or the proof's
        own currently committed passive binding (a later one). Same XID and
        epoch, and honestly marked stale."""
        if not isinstance(stored, dict) \
                or _int_or_none(stored.get("native_id")) != self._xid \
                or stored.get("status") != "stale":
            return False
        epoch = self._binding_epoch(stored)
        if self._bound_binding_id is None:
            return epoch == self._original_epoch \
                and "binding_id" not in stored
        return stored.get("binding_id") == self._bound_binding_id \
            and epoch == self._bound_stored_epoch

    @staticmethod
    def _witness_title_of(read: Optional[Dict[str, Any]]) -> Optional[str]:
        if not isinstance(read, dict):
            return None
        title = read.get("title")
        return title if isinstance(title, str) else None

    def _backend_binding_state(self, session: Any) -> Dict[str, Any]:
        snapshot_fn = getattr(session, "_backend_binding_state", None)
        if callable(snapshot_fn):
            try:
                return dict(snapshot_fn())
            except Exception:
                pass
        backend = getattr(session, "backend", None)
        return {
            key: getattr(backend, key, None)
            for key in ("_window_id", "window_id", "_pid", "_atspi_pid",
                        "_atspi_window_title", "_atspi_root", "_atspi_path")
            if hasattr(backend, key)
        }

    def _rollback_attach(self, snapshot: Dict[str, Any]) -> None:
        """Restore the pre-replacement state; never raises; guard stays.

        The previous binding, its epoch, the backend's anchor and its
        execution binding are restored exactly; caches are re-invalidated;
        the replacement's binding id, generation step and retirement record
        are withdrawn. The witness, the lock, the enrollment and the
        consumed offer all stay.
        """
        session = self._session
        backend = getattr(session, "backend", None)
        try:
            session._exact_native_binding = snapshot["binding"]
        except Exception:
            pass
        try:
            session._attachment_epoch = snapshot["epoch"]
        except Exception:
            pass
        try:
            backend._exact_native_anchor = snapshot["anchor"]
        except Exception:
            pass
        restore = getattr(session, "_restore_backend_binding", None)
        try:
            if callable(restore):
                restore(dict(snapshot["backend"]))
            elif isinstance(snapshot["backend"], dict) and backend is not None:
                for key, value in snapshot["backend"].items():
                    setattr(backend, key, value)
        except Exception:
            pass
        self._bound_binding_id = snapshot["bound_binding_id"]
        self._bound_generation = snapshot["bound_generation"]
        self._bound_stored_epoch = snapshot["bound_stored_epoch"]
        self._retired_bindings = list(snapshot["retired"])
        self._generation = snapshot["proof_generation"]
        self._invalidate_prior_contexts()
        try:
            session._scene_revision = snapshot["revision"]
        except Exception:
            pass

    # -- x11_passive_status ------------------------------------------------------

    def _status(self, request: Dict[str, Any]) -> Dict[str, Any]:
        # Read-only: no mode requirement, no dispatch, and — while tracking —
        # the regular A1 sweep runs here so a locked proof never starves a
        # record's own passive retirement.
        sweep = "idle"
        read: Optional[Dict[str, Any]] = None
        if self._tracking:
            sweep = self._regular_sweep()
            read = self._read_witness(self._witness)
            self._sync_session_binding_labels(read)
        binding_id = request.get("binding_id")
        if binding_id is not None and not isinstance(binding_id, str):
            return self._refusal(
                "binding_id_invalid",
                "binding_id, when given, is the opaque proof binding "
                "identifier string; it is not a capability and grants "
                "nothing.",
            )
        now = time.monotonic()
        response: Dict[str, Any] = {
            "status": "ok",
            "state": "unknown",
            "session_generation": self._generation,
            "tracking": self._tracking,
            "enrollments_used": self._enrollments,
        }
        if not self._tracking:
            response["a1_sweep"] = sweep
            return response
        state_value = str(read.get("state")) if read else None
        generation = self._read_generation(read) if read else None
        subject = binding_id if binding_id is not None else (
            self._bound_binding_id if self._bound_binding_id is not None
            else self._binding_id_a
        )
        state = "unknown"
        window = None
        if subject == self._bound_binding_id and self._bound_binding_id is not None:
            stored = self._session._exact_native_binding
            if (isinstance(stored, dict) and stored.get("binding_id") == subject
                    and stored.get("status") == "stale"):
                state = "stale"
            elif (not self._failure and state_value == "live" and generation == self._bound_generation
                  and self._read_is_for(read, self._xid)):
                state = "live"
                window = {"window_id": self._xid,
                          "title": self._witness_title_of(read)}
            elif state_value == "destroyed" or (
                generation is not None and self._bound_generation is not None
                and generation > self._bound_generation
            ):
                state = "stale"
        elif subject == self._binding_id_a:
            if self._original_death_witnessed:
                state = "stale"
            elif (not self._failure and state_value == "live" and generation == self._track_generation
                  and self._read_is_for(read, self._xid)):
                state = "live"
                window = {"window_id": self._xid,
                          "title": self._witness_title_of(read)}
            elif state_value == "destroyed" and generation == self._track_generation:
                state = "stale"
        elif isinstance(subject, str) and subject in self._retired_bindings:
            state = "stale"
        response["state"] = state
        if subject is not None:
            response["binding_id"] = subject
        if window is not None and state == "live":
            response["window"] = window
        if self._binding_id_a is not None:
            original_state = "unknown"
            if self._original_death_witnessed:
                original_state = "stale"
            elif (not self._failure and state_value == "live" and generation == self._track_generation
                  and self._read_is_for(read, self._xid)):
                original_state = "live"
            elif state_value == "destroyed" and generation == self._track_generation:
                original_state = "stale"
            response["original_binding"] = {
                "binding_id": self._binding_id_a,
                "window_id": self._xid,
                "state": original_state,
            }
        if self._retired_bindings:
            response["retired_bindings"] = list(self._retired_bindings)
        candidate = self._candidate
        if candidate is not None and not candidate["used"] \
                and now < candidate["expires_mono"]:
            response["pending"] = {
                "offer_id": candidate["offer_id"],
                "expires_in": round(max(0.0, candidate["expires_mono"] - now), 3),
            }
        response["a1_sweep"] = sweep
        return response

    # -- safe close -----------------------------------------------------------

    def _proof_close(self) -> Dict[str, Any]:
        """Locked-mode close acknowledgement: no legacy status read.

        The ordinary ``close`` dispatch reads ``session.status()``, which
        probes the legacy watcher and caches; in proof mode that surface is
        blocked, so this returns the safe shape directly. The transport's
        public close still performs the real, owned teardown afterwards
        (which calls :meth:`close` for the witness).
        """
        return {
            "status": "ok",
            "closing": True,
            "outcome": "not_applied",
            "dispatched": False,
        }
