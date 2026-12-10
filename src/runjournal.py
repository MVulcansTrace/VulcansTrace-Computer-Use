"""Versioned append-only RunJournal for session request/response chronology.

Records every session command (not just executor actions) as a sequence of
typed JSONL records. The journal is crash-readable: each record is one JSON
line, flushed after write, so a process crash leaves a valid prefix.

``session.jsonl`` (per-action traces) is unchanged; ``runjournal.jsonl`` is a
new, richer journal that captures the complete request/response lifecycle.

Record types (L1):

- ``run_started``    — run_id, protocol_version, provenance, start time.
- ``request_received`` — request_id, command, redacted args.
- ``dispatch_finished`` — request_id, command, outcome, revision delta,
  lightweight response projection, elapsed.
- ``run_finished``   — end time, command count.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from uuid import uuid4

def _floor_by_effects(certainty: Any, authorization: Mapping[str, Any]) -> Any:
    """The durable certainty is never weaker than the effect rows
    of the receipt it is journalled beside.

    PRIMARY/AUXILIARY is ownership, not whether an effect occurred. The
    scoped dispatch evidence reads ``not_applied`` whenever the requested
    mutation's own primitive never ran - true of the primitive, false of
    the transaction when a preparatory click or scroll really applied. The
    receipt's rows carry the effect state; the same monotonic rule the
    worker and public layers apply (``authority.monotonic_outcome``) is
    applied here, so a declined-only or withheld-only row still reads
    ``not_applied``."""
    from .platform.authority import monotonic_outcome

    effects = authorization.get("effects")
    return monotonic_outcome(certainty, effects if isinstance(effects, list) else ())


#: Schema version for the RunJournal format.
RUNJOURNAL_SCHEMA_VERSION = 1

from .runjournal_redaction import content_hash, redact_request, redact_value

#: Response keys kept in the projection (everything else is dropped — the
#: full response lives in the serve-loop output, not the journal).
_RESPONSE_PROJECTION_KEYS = frozenset({
    "status", "error", "action_id", "revision", "attached", "window_id",
    "outcome", "label", "command", "closing", "ok",
    "route",
    "method", "backend", "dispatch_outcome", "postcondition",
    # Tri-state dispatch fact. Kept because the durable trace must not
    # forget what the live response knew: NO, YES and UNKNOWN are three
    # different stories about whether the desktop was touched, and a
    # replay or an offline scorer reading only `outcome` cannot tell them
    # apart.
    "dispatched",
    # The SCOPED facts beside it, for the same reason and one more: the
    # request-wide value cannot tell a replay consumer whether the
    # REQUESTED mutation ran, whether recovery moved the desktop under it,
    # or whether anything is unresolved. Reconstructing those from
    # `outcome` is the inference this contract forbids.
    "execution",
    "reconciliation", "transport",
})

_REQUEST_DIGEST_EXCLUDED_KEYS = frozenset(
    {"id", "client_protocol", "deadline_mono", "transport"}
)


def canonical_request_digest(request: dict[str, Any]) -> str:
    """Hash the exact command payload while excluding transport envelope fields."""

    payload = {
        key: value
        for key, value in request.items()
        if key not in _REQUEST_DIGEST_EXCLUDED_KEYS
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def command_request_digest(command: str, args: Mapping[str, Any]) -> str:
    """The ``request_sha256`` a session journals for ``command`` with ``args``.

    Every transport hands ``DesktopSession.process`` the same flat dict -
    ``{"command": command, **args}`` plus envelope fields the digest
    excludes (``InProcessClient``, and ``serve_jsonl`` on the far side of a
    stdio pipe) - so this is the digest the child's ``request_received``
    record carries for that request, computed without dispatching it.
    """
    return canonical_request_digest({"command": command, **args})


def _project_response(response: dict[str, Any]) -> dict[str, Any]:
    """Project a response to its journal-safe summary.

    Heavy fields (scene graphs, control lists, screenshots) are dropped — the
    journal records *what happened*, not the full payload.
    """
    return {
        k: response[k]
        for k in _RESPONSE_PROJECTION_KEYS
        if k in response
    }


def collect_runtime_provenance(
    *, protocol_version: int | None = None,
) -> dict[str, Any]:
    """Collect the stable source/environment identity required for replay.

    This deliberately stays small and stdlib-only so every session can stamp
    its journal before a desktop connection exists.  Missing facts are
    explicit; execute replay refuses a journal whose identity cannot be
    compared with the current runtime.
    """
    repo = Path(__file__).resolve().parents[1]

    def _git(*args: str) -> str:
        try:
            result = subprocess.run(
                ["git", *args], cwd=repo, capture_output=True, text=True,
                timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return result.stdout.strip() if result.returncode == 0 else ""

    pin_path = repo / "ops" / "pin-manifest.yaml"
    pin_hash = ""
    if pin_path.exists():
        import hashlib

        pin_hash = hashlib.sha256(pin_path.read_bytes()).hexdigest()

    display_server = (
        "wayland" if os.environ.get("WAYLAND_DISPLAY")
        else "x11" if os.environ.get("DISPLAY")
        else "headless"
    )
    return {
        "tool_commit": _git("rev-parse", "HEAD") or "unavailable",
        "tool_dirty": bool(_git("status", "--porcelain")),
        "pin_manifest_hash": pin_hash or "unavailable",
        "protocol_version": protocol_version,
        "display_server": display_server,
    }


class RunJournalWriter:
    """Append-only RunJournal writer.

    Each record is one JSON line flushed immediately. Opening in append mode
    means a crash leaves a readable prefix; the last partial line (no trailing
    ``\\n``) is discarded by readers.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        run_id: str | None = None,
        protocol_version: int | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        self._path = Path(path)
        self._run_id = run_id or uuid4().hex
        self._protocol_version = protocol_version
        self._provenance = dict(
            provenance
            if provenance is not None
            else collect_runtime_provenance(protocol_version=protocol_version)
        )
        self._seq = 0
        self._command_count = 0
        self._closed = False
        #: File size when ``finish`` began; ``None`` until then.
        self._finish_offset: int | None = None
        self._lock = threading.RLock()
        self._request_attempts: dict[str, int] = _request_attempt_counts(self._path)
        self._file = open(self._path, "a", encoding="utf-8")  # noqa: SIM115
        # Detect and mark an incomplete previous run (crash recovery).
        self._mark_incomplete_previous_run()
        self._write("run_started", {
            "schema_version": RUNJOURNAL_SCHEMA_VERSION,
            "protocol_version": protocol_version,
            "provenance": self._provenance,
        })

    def _mark_incomplete_previous_run(self) -> None:
        """If the file has an unfinished previous run, append ``run_aborted``.

        A crash or improper close leaves a journal without a
        ``run_finished``/``run_aborted`` record. When a new writer opens the
        same file, it marks the previous run as aborted so readers can
        distinguish a clean finish from a crash.
        """
        if not self._path.exists() or self._path.stat().st_size == 0:
            return
        prev = read_runjournal(self._path)
        if not prev:
            return
        # Check the last few records for a terminal record.
        if any(
            r.get("type") in ("run_finished", "run_aborted") for r in prev[-5:]
        ):
            return
        # Previous run didn't finish — find the last run's id and max seq.
        last_start_idx = None
        for i, r in enumerate(prev):
            if r.get("type") == "run_started":
                last_start_idx = i
        if last_start_idx is None:
            return  # no run_started — nothing to mark
        last_run = prev[last_start_idx:]
        prev_run_id = last_run[0].get("run_id", "unknown")
        prev_max_seq = max((r.get("seq", 0) for r in last_run), default=0)
        record = {
            "seq": prev_max_seq + 1,
            "run_id": prev_run_id,
            "type": "run_aborted",
            "ts_mono": round(time.monotonic(), 6),
            "ts_wall": datetime.now(timezone.utc).isoformat(),
            "reason": "previous run did not finish (process crash or improper close)",
        }
        self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._file.flush()

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def path(self) -> Path:
        return self._path

    def record_request(
        self, command: str, request: dict[str, Any],
    ) -> str:
        """Record a ``request_received`` entry. Returns the stable request ID."""
        supplied_id = request.get("id")
        request_id = (
            supplied_id
            if isinstance(supplied_id, str) and supplied_id
            else uuid4().hex[:12]
        )
        attempt = self._request_attempts.get(request_id, 0) + 1
        self._request_attempts[request_id] = attempt
        self._command_count += 1
        self._write("request_received", {
            "request_id": request_id,
            "request_sha256": canonical_request_digest(request),
            "attempt": attempt,
            "command": command,
            "args": redact_request(request),
        })
        return request_id

    def record_response(
        self,
        request_id: str,
        command: str,
        response: dict[str, Any],
        *,
        revision_before: int,
        revision_after: int,
        elapsed: float,
    ) -> None:
        """Record a ``dispatch_finished`` entry."""
        self._write("dispatch_finished", self._response_entry(
            request_id, command, response,
            revision_before=revision_before,
            revision_after=revision_after,
            elapsed=elapsed,
        ))

    def _response_entry(
        self,
        request_id: str,
        command: str,
        response: dict[str, Any],
        *,
        revision_before: int,
        revision_after: int,
        elapsed: float,
    ) -> dict[str, Any]:
        """The ``dispatch_finished`` body :meth:`record_response` journals.

        Extracted verbatim so the passive attach's privately staged commit
        row composes a protocol-identical entry; the staged bytes are frozen
        here, before anything of them can become visible.
        """
        raw_status = response.get("status", "ok")
        # Some legacy responses (notably ``close``) embed a status object.
        # Journal outcome is a typed scalar, so treat a non-string payload as
        # a successful response while retaining the projection separately.
        response_status = raw_status if isinstance(raw_status, str) else "ok"
        # Measured execution evidence outranks both the response label and
        # the status heuristic. The live surface derives the agent-visible
        # effect from the same measurement, so reconstructing the durable
        # one from `status` let the two disagree about the same request -
        # and the replay consumer reads the durable one.
        from .platform.dispatch_scope import ExecutionEvidence, current_scope

        evidence = ExecutionEvidence.from_dict(response.get("execution"))
        scope = current_scope()
        if scope is not None:
            measured = scope.evidence()
            evidence = measured if evidence is None else evidence.merged(measured)
        outcome_certainty = response.get("outcome")
        if isinstance(evidence, ExecutionEvidence) and not evidence.is_empty():
            if evidence.effect in {"applied", "not_applied", "unknown"}:
                outcome_certainty = evidence.effect
            elif evidence.primary is None:
                outcome_certainty = "unknown"
            elif evidence.primary is False and not evidence.unresolved_effects:
                # The requested mutation's own primitive is a measured NO
                # and nothing is unresolved. Ownership is not effect state:
                # an AUXILIARY leg whose completion is uncertain leaves the
                # request uncertain, and one that applied is
                # floored below from the receipt's effect rows.
                outcome_certainty = "not_applied"
            elif evidence.primary is False:
                outcome_certainty = "unknown"
            elif evidence.unresolved_effects:
                outcome_certainty = "unknown"
            elif outcome_certainty in {"applied", "not_applied", "unknown"}:
                pass
        if not isinstance(outcome_certainty, str) or outcome_certainty not in {
            "applied", "not_applied", "unknown",
        }:
            # Legacy inference, reached only when nothing was measured. A
            # policy refusal is decided before any dispatch, so with nothing
            # measured it performed nothing.
            outcome_certainty = (
                "not_applied" if response_status in {
                    "error", "action_failed", "expectation_failed", "failed",
                    "risk_policy_blocked", "resource_policy_blocked",
                }
                else "applied"
            )
        entry: dict[str, Any] = {
            "request_id": request_id,
            "command": command,
            # ``outcome`` remains the response-status field for v1 readers.
            # Safety decisions use the separately typed certainty field.
            "outcome": response_status,
            "response_status": response_status,
            "outcome_certainty": outcome_certainty,
            "revision_before": revision_before,
            "revision_after": revision_after,
            "elapsed_ms": round(elapsed * 1000, 1),
            "response_projection": _project_response(response),
        }
        # The published authorization receipt is journalled verbatim, so the
        # durable row and the response agree on the grant, its effects and
        # its retirement (`remote_retirement`) - the same receipt the error
        # row carries off the exception (record_error).
        authorization = response.get("authorization")
        if isinstance(authorization, dict):
            entry["authorization"] = authorization
            if authorization.get("retry_safe") is False:
                entry["retry_safe"] = False
            entry["outcome_certainty"] = _floor_by_effects(
                entry["outcome_certainty"], authorization)
        return entry

    def _stage_passive_success(
        self,
        request_id: str,
        command: str,
        response: dict[str, Any],
        *,
        revision_before: int,
        revision_after: int,
        elapsed: float,
    ) -> _StagedPassiveSuccess | None:
        """Stage ONE pending passive-success commit attempt (private).

        The entry is composed and the full newline-terminated payload frozen
        HERE, before any of its bytes can become visible, together with the
        append boundary (the file's size under the writer lock, prior buffer
        flushed so the boundary is exact) and this file's real descriptor
        identity. Returns the attempt, or ``None`` when staging is refused
        — writer closed, the pending bytes cannot be prepared, or the
        composed entry is not the verified terminal success
        (``response_status`` ``"ok"``, ``outcome_certainty`` ``"applied"``)
        of a real ingress attempt (> 0) of this run. Nothing of a refused
        record can ever become visible and the caller resolves ``absent``.
        No other row is examined, hashed, copied or stored; nothing is kept
        on the writer: this is not a per-row journal feature, and there is
        no history.
        """
        entry = self._response_entry(
            request_id, command, response,
            revision_before=revision_before,
            revision_after=revision_after,
            elapsed=elapsed,
        )
        with self._lock:
            if self._closed:
                return None
            try:
                self._file.flush()
                stat = os.fstat(self._file.fileno())
            except Exception:
                return None
            self._seq += 1
            record: dict[str, Any] = {
                "seq": self._seq,
                "run_id": self._run_id,
                "type": "dispatch_finished",
                "ts_mono": round(time.monotonic(), 6),
                "ts_wall": datetime.now(timezone.utc).isoformat(),
            }
            record.update(entry)
            # The commit evidence must BE the terminal success of a real
            # ingress attempt of this run, verified on the composed entry
            # itself BEFORE anything becomes visible — certainty may have
            # been floored below the response label, so the durable row's
            # own facts are what count. Anything else refuses to stage (a
            # consumed sequence number is returned; no gap is left).
            attempt_number = self._request_attempts.get(request_id)
            if (
                record.get("response_status") != "ok"
                or record.get("outcome_certainty") != "applied"
                or record.get("run_id") != self._run_id
                or record.get("request_id") != request_id
                or not isinstance(attempt_number, int)
                or isinstance(attempt_number, bool)
                or attempt_number <= 0
            ):
                self._seq -= 1
                return None
            return _StagedPassiveSuccess(
                run_id=self._run_id,
                request_id=request_id,
                attempt=attempt_number,
                seq=self._seq,
                start=stat.st_size,
                payload=(
                    json.dumps(record, ensure_ascii=False) + "\n"
                ).encode("utf-8"),
                st_dev=stat.st_dev,
                st_ino=stat.st_ino,
                path=self._path,
            )

    def _append_staged_passive_success(
        self, attempt: _StagedPassiveSuccess,
    ) -> int:
        """ONE unbuffered append of the pre-staged bytes (private).

        No Python buffer is involved: ``os.write`` on the writer's own
        descriptor lands the exact frozen bytes at the exact staged boundary
        in one syscall, or fails — no later ordinary flush can spill
        anything into this commit, and the preceding byte boundary is
        re-checked under the lock immediately before the write. Raises on a
        moved boundary, a replaced file or a failed write; the caller then
        resolves the attempt against the file BEFORE deciding anything.
        """
        with self._lock:
            if self._closed:
                raise OSError("runjournal writer is closed")
            fileno = self._file.fileno()
            stat = os.fstat(fileno)
            if (stat.st_dev, stat.st_ino) != (attempt.st_dev, attempt.st_ino) \
                    or stat.st_size != attempt.start:
                raise OSError(
                    "journal boundary or identity moved before the staged "
                    "commit append")
            written = os.write(fileno, attempt.payload)
            if written != len(attempt.payload):
                raise OSError(
                    "staged commit short write "
                    f"({written}/{len(attempt.payload)})")
            return written

    def _resolve_staged_passive_success(
        self, attempt: _StagedPassiveSuccess | None,
    ) -> dict[str, Any]:
        """The bounded decision read for one staged attempt (private).

        Requires the named path and the writer's own descriptor (while it is
        still open) to name the exact staged file, opens one private
        read-only descriptor on it (``O_NOFOLLOW``, never the writer's
        write-only fd), and compares the fixed byte range at the staged
        offset against the exact frozen bytes. Verdicts, in a strict
        trichotomy:

        - ``complete`` — ONLY the exact frozen bytes, whole and newline
          terminated, at exactly this offset of exactly this file. Nothing
          less, and nothing about any other or later row, ever counts.
        - ``absent`` — proven: nothing of this row ever became visible
          (nothing was staged, or the file ends at or below the staged
          boundary). The caller may take the ordinary failure projection.
        - ``unavailable`` — ambiguous: a partial body without its newline,
          unreadable, replaced, or byte-different evidence. Never mistaken
          for success and never for a clean absence.

        A partial end-of-body never reads as success here, and a later row
        can never legitimize one: the comparison is fixed-offset,
        byte-exact, and decided before the caller writes anything else.
        """
        if attempt is None:
            return {"verdict": "absent", "reason": "nothing_staged"}
        with self._lock:
            if not self._closed:
                try:
                    wstat = os.fstat(self._file.fileno())
                except (OSError, ValueError):
                    return {
                        "verdict": "unavailable",
                        "reason": "writer_fd_unavailable",
                    }
                if (wstat.st_dev, wstat.st_ino) \
                        != (attempt.st_dev, attempt.st_ino):
                    return {
                        "verdict": "unavailable",
                        "reason": "writer_file_changed",
                    }
        try:
            path_stat = os.stat(attempt.path)
        except OSError:
            return {"verdict": "unavailable", "reason": "path_unavailable"}
        if (path_stat.st_dev, path_stat.st_ino) \
                != (attempt.st_dev, attempt.st_ino):
            return {"verdict": "unavailable", "reason": "path_identity_changed"}
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) \
            | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        rfd: int | None = None
        try:
            try:
                rfd = os.open(attempt.path, flags)
            except OSError:
                return {
                    "verdict": "unavailable",
                    "reason": "read_fd_unavailable",
                }
            rstat = os.fstat(rfd)
            if (rstat.st_dev, rstat.st_ino) \
                    != (attempt.st_dev, attempt.st_ino):
                return {
                    "verdict": "unavailable",
                    "reason": "file_identity_changed",
                }
            if not stat.S_ISREG(rstat.st_mode):
                return {"verdict": "unavailable", "reason": "not_regular_file"}
            if attempt.start > 0:
                # The predecessor byte must be the newline of the previous
                # whole row: otherwise these exact bytes would begin inside
                # a partial line and never read as a whole JSONL record to
                # any consumer — ambiguous, never a commit.
                try:
                    preceding = os.pread(rfd, 1, attempt.start - 1)
                except OSError:
                    return {"verdict": "unavailable", "reason": "read_failed"}
                if preceding != b"\n":
                    return {
                        "verdict": "unavailable",
                        "reason": "boundary_not_newline",
                    }
            if rstat.st_size <= attempt.start:
                return {"verdict": "absent", "reason": "nothing_appended"}
            if rstat.st_size < attempt.start + len(attempt.payload):
                return {"verdict": "unavailable", "reason": "partial_record"}
            try:
                data = os.pread(rfd, len(attempt.payload), attempt.start)
            except OSError:
                return {"verdict": "unavailable", "reason": "read_failed"}
            if len(data) != len(attempt.payload):
                return {"verdict": "unavailable", "reason": "partial_record"}
            if data != attempt.payload:
                return {"verdict": "unavailable", "reason": "bytes_differ"}
            return {
                "verdict": "complete",
                "seq": attempt.seq,
                "attempt": attempt.attempt,
                "start": attempt.start,
                "length": len(attempt.payload),
            }
        finally:
            if rfd is not None:
                try:
                    os.close(rfd)
                except OSError:
                    pass

    def record_error(
        self,
        request_id: str,
        command: str,
        error: str,
        *,
        revision_before: int,
        revision_after: int,
        elapsed: float,
        exception: BaseException | None = None,
        request: Mapping[str, Any] | None = None,
    ) -> None:
        """Record a ``dispatch_finished`` entry for a raised exception."""
        # An exception crossing the dispatch boundary generally cannot prove
        # whether a mutating backend applied its side effect, so the default
        # certainty is ``unknown``. Two exceptions have a meaning fixed by
        # construction:
        #
        # - ``ScriptError`` is raised only while validating a request, before
        #   any input reaches the desktop, and the published postcondition
        #   already says ``not_applied``. Recording ``unknown`` here
        #   contradicted that receipt in the very artifact rounds are scored
        #   from.
        # - ``NavigationContractError`` with ``contract_self_violation`` is
        #   raised while BUILDING a payload. On a mutating request that can
        #   follow a real write (`mcp_agent_results` validates the `act`/`type`
        #   postcondition), so ``unknown`` stays correct there. On a
        #   non-mutating request nothing was dispatched, and journalling
        #   ``unknown`` latched a terminal stop that ended a paid lane over an
        #   untouched desktop. The request itself decides, through the same deliberate
        #   classifier the mutation budget uses - keying on the exception type
        #   alone would be the earlier mistake again.
        from .script.schema import ScriptError
        from .sdk.mission import _request_is_mutation
        from .sdk.navigation_contract import NavigationContractError
        certainty = "unknown"
        if isinstance(exception, ScriptError):
            certainty = "not_applied"
        elif (
            isinstance(exception, NavigationContractError)
            and isinstance(request, Mapping)
            and isinstance(command, str)
            and not _request_is_mutation(command, request)
        ):
            certainty = "not_applied"
        # The dispatch fact is recorded, never derived: the contract forbids
        # inferring it from the outcome, and a missing key READS as a known
        # NO. Dropping it here let the live response know something the
        # durable trace forgot, on the one path where it matters most.
        #
        # The SCOPED facts are persisted beside it for the same reason. A
        # journal that says "something was dispatched" while the replay
        # consumer needs to know whether the REQUESTED mutation ran, and
        # whether anything is unresolved, forces that consumer to reconstruct
        # the answer from the outcome label - which is exactly the inference
        # this contract forbids.
        from .platform.dispatch_scope import current_scope, execution_evidence_of
        scope = current_scope()
        evidence = None
        if scope is not None:
            evidence = scope.evidence()
        if exception is not None:
            # An exception that carries its own snapshot outranks a scope that
            # has already unwound; the two are joined so neither can erase the
            # other's evidence.
            carried = execution_evidence_of(exception)
            if carried is not None:
                evidence = carried if evidence is None else evidence.merged(carried)
        # Measured evidence outranks the exception-name heuristic. A
        # `ValueError` raised while validating arguments reaches no
        # primitive, and calling that `unknown` made a request the scope
        # had proven untouched read as one that might have run - which the
        # reconciler then reports as uncertain and refuses to replay.
        if evidence is not None and not evidence.is_empty():
            if evidence.effect in {"applied", "not_applied", "unknown"}:
                certainty = evidence.effect
            elif evidence.primary is False and not evidence.unresolved_effects:
                # The REQUESTED mutation's own primitive is a measured NO
                # and nothing is unresolved. An auxiliary leg is ownership,
                # not effect state: an unresolved one leaves the
                # row uncertain, and an applied one is floored below from
                # the receipt. A refusal that reached no primitive at all
                # still reads not_applied.
                certainty = "not_applied"
            elif evidence.primary is None or evidence.unresolved_effects:
                certainty = "unknown"
            elif evidence.dispatched is None:
                certainty = "unknown"
        elif evidence is not None and evidence.dispatched is False:
            certainty = "not_applied"
        if certainty == "not_applied" and getattr(exception, "outcome", None) in {"unknown", "applied"}:
            # The scoped dispatch evidence never weakens what the
            # raiser - or the unwind's monotonic rule over the
            # effect ledger - published. The response to this very error
            # carries that outcome; the durable row must not be weaker.
            certainty = "unknown"
        entry: dict[str, Any] = {
            "request_id": request_id,
            "command": command,
            "outcome": "error",
            "response_status": "error",
            "outcome_certainty": certainty,
            "dispatched": evidence.dispatched if evidence is not None else False,
            "error": error[:500],
            "revision_before": revision_before,
            "revision_after": revision_after,
            "elapsed_ms": round(elapsed * 1000, 1),
        }
        if evidence is not None and not evidence.is_empty():
            entry["execution"] = evidence.to_dict()
        # The operation's finalized authorization receipt rides the
        # exception (session_authority): grant identity, route/mode, the
        # effects admitted, the applied prefix, may-have-applied state,
        # uncertainty and retry safety survive the unwind here, in the row
        # the round is scored from. Uncertainty from the evidence above is
        # never weakened by it.
        authorization = getattr(exception, "authorization", None) if exception is not None else None
        if isinstance(authorization, dict):
            entry["authorization"] = authorization
            if authorization.get("retry_safe") is False:
                entry["retry_safe"] = False
            entry["outcome_certainty"] = _floor_by_effects(
                entry["outcome_certainty"], authorization)
        self._write("dispatch_finished", entry)

    def _record_passive_commit_uncertainty(
        self, *, request_id: str, command: str, receipt: dict[str, Any],
    ) -> None:
        """Keep a short append visible as corrupt, without losing the disclosure.

        A newline alone would legitimize a complete JSON body whose final
        newline was never written. Preserve every byte and append an invalid
        suffix to that line instead, then start the normal reconciliation row.
        """
        with self._lock:
            if self._closed:
                return
            wstat = os.fstat(self._file.fileno())
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            try:
                rfd = os.open(self._path, flags)
                try:
                    rstat = os.fstat(rfd)
                    if (stat.S_ISREG(rstat.st_mode) and rstat.st_size > 0
                            and (rstat.st_dev, rstat.st_ino, rstat.st_size)
                            == (wstat.st_dev, wstat.st_ino, wstat.st_size)):
                        tail = os.pread(rfd, 1, rstat.st_size - 1)
                        if tail and tail != b"\n":
                            self._file.write("!\n")
                finally:
                    os.close(rfd)
            except OSError:
                # Cannot identify a fragment. Never guess a separator; still
                # attempt to record uncertainty on the writer's original fd.
                pass
            self.record_transport_reconciliation(
                request_id=request_id, command=command, transport="in_process",
                refusal_reason="commit_evidence_unavailable", receipt=receipt,
            )

    def record_transport_reconciliation(
        self,
        *,
        request_id: str,
        command: str,
        transport: str,
        refusal_reason: str,
        receipt: dict[str, Any],
    ) -> None:
        """Persist a transport outcome learned after session dispatch.

        A synchronous desktop mutation can finish after its daemon request is
        cancelled or its deadline expires.  The ordinary ``dispatch_finished``
        entry correctly records what the session observed; this additive
        record preserves the caller-visible reconciliation without rewriting
        history or pretending the mutation did not run.
        """
        safe_receipt = dict(receipt)
        reason = safe_receipt.get("reason")
        if isinstance(reason, str) and reason:
            safe_receipt["reason"] = (
                f"[redacted:reason sha256:{content_hash(reason)}]"
            )
        self._write(
            "transport_reconciled",
            {
                "request_id": request_id,
                "command": command,
                "transport": transport,
                "refusal_reason": refusal_reason,
                "receipt": redact_value(safe_receipt, "receipt"),
            },
        )

    def finish(self) -> None:
        """Write the one ``run_finished`` record and close the file.

        Safe to call again after it was stopped part-way (an interruption
        during ``DesktopSession.close()``): the next call does what is left.
        Whether the record is already in the journal is read back from the
        file rather than remembered - a flag set beside the write would be
        wrong on one side or the other of an interruption between the two -
        so the record is written once, and the writer counts as closed only
        after the file holds it and has been closed.
        """
        with self._lock:
            if self._closed:
                return
            resumed = self._finish_offset is not None
            if not resumed:
                self._file.flush()
                self._finish_offset = os.fstat(self._file.fileno()).st_size
            if not (resumed and self._run_finished_recorded()):
                self._write("run_finished", {
                    "command_count": self._command_count,
                })
            self._file.close()
            self._closed = True

    def _run_finished_recorded(self) -> bool:
        """Whether the file holds this run's ``run_finished``, from where its finish began."""
        if not self._file.closed:
            self._file.flush()
        with open(self._path, "rb") as journal:
            journal.seek(self._finish_offset)
            written = journal.read()
        for line in written.splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(record, dict)
                and record.get("type") == "run_finished"
                and record.get("run_id") == self._run_id
            ):
                return True
        return False

    # --- internals -------------------------------------------------------

    def _write(self, record_type: str, fields: dict[str, Any]) -> None:
        with self._lock:
            if self._closed:
                return
            self._seq += 1
            record: dict[str, Any] = {
                "seq": self._seq,
                "run_id": self._run_id,
                "type": record_type,
                "ts_mono": round(time.monotonic(), 6),
                "ts_wall": datetime.now(timezone.utc).isoformat(),
            }
            record.update(fields)
            self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._file.flush()


class _StagedPassiveSuccess:
    """One pending passive-success commit attempt: immutable identity plus
    the exact newline-terminated bytes it will write.

    Private to the writer and the passive attach's publication path — never
    a public API, never a per-row journal feature. The payload is composed
    and this object frozen BEFORE any of its bytes can become visible; the
    decision compares exactly these bytes at exactly this offset of exactly
    this file (device/inode of the writer's own descriptor, plus the named
    path identity for the consumer), so "complete" can only ever mean this
    run, this sequence, this request and attempt, whole and newline-
    terminated. Nothing else is stored anywhere; there is no history.
    """

    __slots__ = (
        "run_id", "request_id", "attempt", "seq",
        "start", "payload", "st_dev", "st_ino", "path",
    )

    def __init__(
        self, *, run_id: str, request_id: str, attempt: int | None,
        seq: int, start: int, payload: bytes,
        st_dev: int, st_ino: int, path: Path,
    ) -> None:
        self.run_id = run_id
        self.request_id = request_id
        self.attempt = attempt
        self.seq = seq
        self.start = start
        self.payload = payload
        self.st_dev = st_dev
        self.st_ino = st_ino
        self.path = path


# --- Reader (for offline tooling, tests) ------------

def read_runjournal(path: str | Path) -> list[dict[str, Any]]:
    """Read a RunJournal file, skipping malformed trailing lines.

    Returns a list of parsed records. A row is one newline-terminated JSON
    line; a line without its trailing newline is an incomplete write (a
    crash artifact) and is silently skipped — even when the JSON itself
    parses — so an end-of-body fragment can never surface as a record.
    """
    records: list[dict[str, Any]] = []
    p = Path(path)
    if not p.exists():
        return records
    for raw_line in p.read_text(encoding="utf-8").splitlines(keepends=True):
        line = raw_line.strip()
        if not line:
            continue
        if not raw_line.endswith("\n"):
            continue  # incomplete write: never a record, however valid
        try:
            records.append(json.loads(line))
        except (json.JSONDecodeError, ValueError):
            continue  # truncated/corrupt line — skip
    return records



def _request_attempt_counts(path: str | Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in read_runjournal(path):
        request_id = record.get("request_id")
        if record.get("type") != "request_received" or not isinstance(
            request_id,
            str,
        ):
            continue
        attempt = record.get("attempt")
        counts[request_id] = max(
            counts.get(request_id, 0),
            attempt if isinstance(attempt, int) and not isinstance(attempt, bool) else 1,
        )
    return counts

def reconcile_runjournal_request(
    path: str | Path,
    request_id: str,
) -> dict[str, Any]:
    """Derive one stable request boundary from an append-only child journal.

    Reusing an ID is safe only after an earlier completed ``not_applied``
    attempt.  Any unfinished, unknown, indeterminate, digest-drifted, or
    duplicate-applied attempt makes the aggregate certainty ``unknown``.
    """

    if not isinstance(request_id, str) or not request_id:
        raise ValueError("request_id must be a non-empty string")
    records = [
        record
        for record in read_runjournal(path)
        if record.get("request_id") == request_id
        and record.get("type") in {
            "request_received",
            "dispatch_finished",
            "transport_reconciled",
        }
    ]
    attempts: list[dict[str, Any]] = []
    active: dict[str, Any] | None = None
    drift: list[str] = []
    command: str | None = None
    request_sha256: str | None = None
    for record in records:
        record_type = record.get("type")
        if record_type == "request_received":
            if active is not None and active.get("finished") is None:
                drift.append("a new attempt began before the prior attempt finished")
            candidate_command = record.get("command")
            candidate_digest = record.get("request_sha256")
            if command is None and isinstance(candidate_command, str):
                command = candidate_command
            elif candidate_command != command:
                drift.append("command changed across stable request ID attempts")
            if request_sha256 is None and isinstance(candidate_digest, str):
                request_sha256 = candidate_digest
            elif candidate_digest != request_sha256:
                drift.append("request digest changed across stable request ID attempts")
            active = {
                "attempt": record.get("attempt", len(attempts) + 1),
                "command": candidate_command,
                "request_sha256": candidate_digest,
                "received": True,
                "finished": None,
                "transport_reconciliation": [],
            }
            attempts.append(active)
        elif record_type == "dispatch_finished":
            if active is None or active.get("finished") is not None:
                drift.append("dispatch_finished has no unique request_received")
                continue
            finished: dict[str, Any] = {
                "outcome_certainty": record.get("outcome_certainty", "unknown"),
                "response_status": record.get("response_status", record.get("outcome")),
                "response_projection": record.get("response_projection") or {},
                "revision_before": record.get("revision_before"),
                "revision_after": record.get("revision_after"),
            }
            # An error row (``record_error``) journals its scoped execution
            # evidence on the row itself, beside no response projection: the
            # exception unwound before any response existed. Copying only the
            # projection recovered a lost response whose child row was an
            # error without the facts that row recorded - an unresolved
            # auxiliary leg among them - so neither the recovered receipt nor
            # mission admission could read them. The row's evidence is
            # carried under its own key, exactly as journalled, and never
            # synthesized: a row that recorded none carries none. The
            # certainty above stays the row's own and is not re-derived.
            if "execution" in record:
                finished["execution"] = record["execution"]
            active["finished"] = finished
        else:
            if active is None:
                drift.append("transport_reconciled has no request attempt")
                continue
            receipt = record.get("receipt")
            active["transport_reconciliation"].append(
                receipt if isinstance(receipt, dict) else {}
            )

    certainties: list[str] = []
    for attempt in attempts:
        finished = attempt.get("finished")
        if not isinstance(finished, dict):
            certainties.append("unknown")
            continue
        certainty = finished.get("outcome_certainty")
        certainties.append(
            certainty
            if certainty in {"applied", "not_applied", "unknown"}
            else "unknown"
        )
        for receipt in attempt.get("transport_reconciliation") or []:
            if receipt.get("outcome") not in {None, "completed", "cancelled"}:
                certainties[-1] = "unknown"

    if not attempts:
        certainty = "unknown"
        status = "not_found"
    elif drift or "unknown" in certainties:
        certainty = "unknown"
        status = "uncertain"
    elif certainties and certainties[-1] == "not_applied" and all(
        item == "not_applied" for item in certainties
    ):
        certainty = "not_applied"
        status = "complete"
    elif certainties.count("applied") == 1 and all(
        item in {"not_applied", "applied"} for item in certainties
    ) and certainties[-1] == "applied":
        certainty = "applied"
        status = "complete"
    else:
        certainty = "unknown"
        status = "uncertain"
    return {
        "status": status,
        "found": bool(attempts),
        "request_id": request_id,
        "command": command,
        "request_sha256": request_sha256,
        "certainty": certainty,
        "attempt_count": len(attempts),
        "attempts": attempts,
        "drift": drift,
    }


def scan_runjournal(path: str | Path) -> list[str]:
    """Scan a RunJournal file for structural issues.

    Returns a list of human-readable problem strings. An empty list means
    the journal is structurally clean. Checks for:

    - Invalid UTF-8 or truncated/corrupt JSON lines.
    - Missing ``run_started`` or terminal (``run_finished``/``run_aborted``).
    - Non-monotonic sequence numbers within a run.
    - Unsafe duplicate request IDs (only exact retries after ``not_applied`` pass).
    """
    p = Path(path)
    if not p.exists():
        return ["file does not exist"]
    try:
        content = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return [f"invalid UTF-8: {exc}"]
    problems: list[str] = []
    request_states: dict[str, dict[str, Any]] = {}
    runs: dict[str, dict[str, Any]] = {}
    for lineno, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            problems.append(f"line {lineno}: invalid JSON (truncated or corrupt)")
            continue
        rid = record.get("run_id", "?")
        rtype = record.get("type", "")
        run = runs.setdefault(rid, {"has_start": False, "has_end": False, "prev_seq": 0})
        if rtype == "run_started":
            run["has_start"] = True
        if rtype in ("run_finished", "run_aborted"):
            run["has_end"] = True
        seq = record.get("seq", 0)
        if seq <= run["prev_seq"]:
            problems.append(f"line {lineno}: non-monotonic seq in run {rid} ({run['prev_seq']} → {seq})")
        run["prev_seq"] = seq
        req_id = record.get("request_id")
        if isinstance(req_id, str) and req_id:
            if rtype == "request_received":
                digest = record.get("request_sha256")
                attempt = record.get("attempt", 1)
                previous = request_states.get(req_id)
                if previous is not None and (
                    previous.get("certainty") != "not_applied"
                    or previous.get("digest") != digest
                    or attempt != previous.get("attempt", 0) + 1
                ):
                    problems.append(
                        f"line {lineno}: unsafe duplicate request_id {req_id}"
                    )
                request_states[req_id] = {
                    "digest": digest,
                    "attempt": attempt,
                    "certainty": None,
                }
            elif rtype == "dispatch_finished" and req_id in request_states:
                request_states[req_id]["certainty"] = record.get(
                    "outcome_certainty", "unknown"
                )
    for rid, run in runs.items():
        if not run["has_start"]:
            problems.append(f"run {rid}: missing run_started")
        if not run["has_end"]:
            problems.append(f"run {rid}: missing run_finished/run_aborted (run may be incomplete)")
    return problems
