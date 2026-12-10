"""Supervised JSONL client for the isolated AT-SPI worker.

The parent process never imports GI/libatspi.  Read-only requests may be
retried once after an automatic worker restart.  Mutating requests are never
replayed after dispatch: a crash or timeout raises :class:`WorkerError` with
``outcome="unknown"`` so callers must observe before deciding what to do.
"""

from __future__ import annotations

from collections import deque
import json
import logging
import os
import queue
import select
import socket
import subprocess
import sys
import time
import contextlib
import contextvars
import threading
from typing import Any, Callable, ContextManager, Deque, Dict, Iterator, List, Mapping, Optional, Tuple
from ..backends.visual_policy import ATTACHED_VISUAL_INPUT_CODE, AttachedVisualInputRefused
from .contracts import (
    AuthorityRefusedError,
    CoordinateAuthorityError,
    InputError,
    PlatformError,
    RouteUnavailableError,
    WorkerError,
)
from . import authority as _authority
from . import helper_domain as _helper_domain
from .dispatch_scope import (
    NO,
    UNKNOWN,
    ExecutionEvidence,
    merge_evidence,
    merge_marks,
)

log = logging.getLogger(__name__)

_DEFAULT_DEADLINE_MS = 10_000
_WORKER_MODULE = "src.platform.a11y_worker"
#: How long a revocation waits for the worker's acknowledgement before the
#: worker is contained instead (the same bound a retirement waits).
_REVOCATION_TIMEOUT_S = 3.0
#: How long containment waits for each of SIGTERM and SIGKILL to take effect.
_CONTAINMENT_WAIT_S = 1.0


class _RevocationChannel:
    """The issuer's end of one worker process's grant-revocation channel
    (``authority.REVOCATION_CHANNEL_PROTOCOL``): it writes revocations and
    reads acknowledgements on a pipe pair the worker serves from its own
    thread. Belongs to exactly one process, and to the worker instance that
    process published at init; ``live`` only when that init reply named the
    protocol."""

    __slots__ = ("proc", "write_fd", "read_fd", "instance_id", "live", "buffer", "closed")

    def __init__(self, proc: Any, write_fd: int, read_fd: int) -> None:
        self.proc = proc
        self.write_fd = write_fd
        self.read_fd = read_fd
        self.instance_id: Optional[str] = None
        self.live = False
        self.buffer = b""
        self.closed = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for fd in (self.write_fd, self.read_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class _HelperChannel:
    """The issuer's end of one worker process's helper channel
    (``helper_domain.PROTOCOL``): the worker asks here for every covered
    helper it would run, and the supervisor runs it in the operation's own
    domain. Bound to exactly one process and, once its init reply names the
    protocol, to the worker instance that process published."""

    __slots__ = ("proc", "server", "instance_id")

    def __init__(self, proc: Any, server: "_helper_domain.HelperChannelServer") -> None:
        self.proc = proc
        self.server = server
        self.instance_id: Optional[str] = None


def _merge_worker_dispatch(
    dispatched: Optional[bool], *, op: str, method: Optional[str] = None
) -> None:
    """Join one AT-SPI worker dispatch fact into the ambient request scope.

    Used only where the worker could not speak for itself - transport loss,
    an unreadable envelope, a dead child. A lost witness is UNKNOWN for a
    mutating leg and NO for a read; it is never invented from an outcome.
    """
    merge_marks(dispatched, method=f"{op}:{method}" if method else op,
                origin="atspi_worker")


def _merge_worker_evidence(
    payload: Any, *, op: str, method: Optional[str] = None, read_only: bool
) -> None:
    """Join the worker's serialized scoped evidence into the ambient scope.

    ContextVars do not cross the worker process boundary, so the worker runs
    each request inside its own recorder and serializes the four scoped facts
    into ``execution`` on BOTH the normal and the exceptional reply. Both
    ownerships cross intact: a preparation focus grab inside the worker stays
    auxiliary here, and a primary refusal that never reached a primitive stays
    a known NO instead of inheriting the grab's YES.

    A reply with no ``execution`` object is a witness we do not have: a
    mutating leg becomes UNKNOWN rather than a silent NO, and a read - which
    sits outside the dispatch boundary by construction - is a known NO.
    """
    evidence = ExecutionEvidence.from_dict(payload)
    if evidence is None:
        _merge_worker_dispatch(
            NO if read_only else UNKNOWN, op=op, method=method
        )
        return
    merge_evidence(
        evidence,
        method=f"{op}:{method}" if method else op,
        origin="atspi_worker",
    )



#: The outcome labels a worker reply may carry. A reply is untrusted input
#: from another process, so the label is type-checked BEFORE it is compared:
#: membership testing an unhashable value raised inside the check itself.
_OUTCOME_LABELS = frozenset({"applied", "not_applied", "unknown"})


def _reply_outcome(value: Any, *, read_only: bool) -> str:
    """Normalize a reply's outcome label. Anything that is not one of the
    three labels - whatever its type - becomes the pessimistic value for
    this request, never an exception."""
    if isinstance(value, str) and value in _OUTCOME_LABELS:
        return value
    return "not_applied" if read_only else "unknown"


def _authority_effects_defect(payload: Any) -> Optional[str]:
    """Why a reply's effect report cannot be trusted (``None`` when it can).

    ``authority_effects`` crosses a process boundary, so a field that is
    PRESENT but not the shape the merge requires is not silently dropped -
    dropping it would leave the issuer clean over effect rows it never saw.
    ``authority_restriction`` needs no twin:
    :func:`authority.merge_restriction` already reads a malformed payload as
    the strictest restriction, never as none."""
    if payload is None:
        return None
    if not isinstance(payload, list):
        return f"authority_effects is {type(payload).__name__}, not a list"
    for row in payload:
        if not isinstance(row, dict):
            return f"an authority_effects row is {type(row).__name__}, not an object"
    return None


def _reply_trust_defect(response: Dict[str, Any]) -> Optional[str]:
    """Why a reply cannot be trusted as an account of what a mutating request
    did (``None`` when it can). ONE rule over the fields
    that carry the reply's own verdict, computed once per reply and applied at
    the single merge point, so no branch has to remember it. It is decided by
    the fields' shape and never by an exception type: a reply that cannot
    prove what it means leaves the request remotely unresolved, not clean.

    ``status`` is not judged here. An undecidable status is not a verdict to
    distrust but an envelope that cannot be routed at all, so it is refused
    structurally before any of this is read."""
    outcome = response.get("outcome")
    if outcome is not None and not (isinstance(outcome, str) and outcome in _OUTCOME_LABELS):
        return f"outcome is {type(outcome).__name__}, not an outcome label"
    return _authority_effects_defect(response.get("authority_effects"))


def _merge_worker_authority(payload: Any, *, lost: Optional[str] = None, restriction: Any = None,
                            mutating: bool = False, defect: Optional[str] = None) -> None:
    """Join the worker's per-effect authority records into the ambient
    operation, monotonically. ``lost`` names why no reply arrived for a
    mutating leg: the operation then carries a may-have-applied effect for
    the whole dispatch, and nothing here ever replays it. ``restriction`` is
    the operation restriction the worker latched: joined here so
    this process's own sinks refuse what the worker's refuse. A lost mutating
    reply is itself an unresolved effect and latches the operation.

    ``mutating`` says whether the request this reply answers could have
    mutated, and ``defect`` is :func:`_reply_trust_defect`'s verdict on that
    reply. A mutating request whose reply cannot be
    trusted is remotely unresolved - the same latch a lost reply gets -
    rather than clean over a verdict nobody could read. A read-only reply
    keeps its own contract, because nothing crossed that a restriction would
    have to cover."""
    context = _authority.current_context()
    if context is None:
        return
    if isinstance(payload, list) and _authority_effects_defect(payload) is None:
        context.remote_effects.extend(dict(row) for row in payload)
    if mutating and lost is None and defect is not None:
        lost = f"worker_reply_untrustworthy ({defect})"
    _authority.merge_restriction(restriction)
    if lost:
        context.remote_lost = lost
        _authority.restrict_execution(f"worker reply lost after a mutating leg began ({lost})")

# Whose focus evidence the request currently in flight belongs to.
# A ContextVar and not a field on the client, because
# `ensure_backend_services` can hand a second session the first session's
# client: a single mutable field made A's next call file under B, and
# disabling the journal on conflict cost BOTH sessions their evidence.
# Entered per request, A->B->A yields A/B/A with one shared worker, never
# replaced and never redirected.
FOCUS_JOURNAL_OWNER: "contextvars.ContextVar[Optional[str]]" = (
    contextvars.ContextVar("vtcu_focus_journal_owner", default=None))


@contextlib.contextmanager
def focus_journal_owner(path: Optional[str]):
    """Claim the focus journal for the duration of one request."""
    token = FOCUS_JOURNAL_OWNER.set(path or None)
    try:
        yield
    finally:
        FOCUS_JOURNAL_OWNER.reset(token)


def _leg_method(op: str, params: Dict[str, Any]) -> Optional[str]:
    """The backend verb a leg carried, for diagnosis only."""
    if op == "backend_call":
        method = params.get("method")
        return str(method) if method else None
    return None


class _UntrustworthyReply(Exception):
    """A reply whose structural fields cannot be interpreted at all.
    Raised inside the fail-closed boundary, which turns
    it into the lost-reply treatment and a typed ``WorkerError``; it is an
    internal signal and never reaches a caller."""


class _ReplyHandling:
    """One worker reply's progress through the fail-closed boundary.

    ``handled`` is set the moment the code that read the reply has itself
    made it safe - it merged the worker's authority report, or it applied the
    lost-reply treatment. While it is clear, an exception leaving the
    boundary is an unhandled defect in reply processing, and the boundary
    makes the request safe before that exception can reach the issuer."""

    __slots__ = ("handled",)

    def __init__(self) -> None:
        self.handled = False


class A11yClient:
    """Own and supervise one isolated AT-SPI worker process."""

    def __init__(
        self,
        python_exe: Optional[str] = None,
        *,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> None:
        self._python_exe = python_exe or os.environ.get("VTCU_PYTHON") or sys.executable
        self._extra_env = dict(extra_env or {})
        self._focus_journal: Optional[str] = None
        self._proc: Optional[subprocess.Popen[str]] = None
        self._lock = threading.RLock()
        self._generation = 0
        self._worker_instance_id: Optional[str] = None
        self._request_counter = 0
        self._responses: queue.Queue[Optional[str]] = queue.Queue()
        self._stdout_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._stderr_tail: Deque[str] = deque(maxlen=80)
        self._restart_callbacks: List[Callable[[int], None]] = []
        self._closed = False
        # The out-of-band grant-revocation channel of the live worker. Swapped
        # with ``_proc`` under ``_control_lock`` only, and never guarded by
        # ``_lock``: a revocation must reach a worker whose request pipe the
        # dispatch being revoked holds (``_lock`` is held across it).
        self._control_lock = threading.Lock()
        self._revocation_channel: Optional[_RevocationChannel] = None
        self._revocation_counter = 0
        # The live worker's helper channel and the one mutating dispatch this
        # client has in flight to it. Their own lock - never ``_lock`` (held
        # across that very dispatch) or ``_control_lock`` (held across a
        # revocation exchange): the channel thread answers the worker while
        # the dispatching thread waits for it.
        self._helper_lock = threading.Lock()
        self._helper_channel: Optional[_HelperChannel] = None
        self._helper_inflight: Optional[Tuple[Any, str, str, Optional[str]]] = None
        # Instance-scoped so one desktop session cannot consume another's
        # worker costs. Aggregates retain every attempt without an unbounded
        # sample list.
        self._spawn_timing_count = 0
        self._spawn_timing_failures = 0
        self._spawn_timing_total_ms = 0.0
        self._spawn_timing_max_ms = 0.0
        self._spawn_timing_last_ms: Optional[float] = None

    @property
    def generation(self) -> int:
        """Supervisor generation; increments for every spawned worker."""
        return self._generation

    @property
    def alive(self) -> bool:
        """Whether the current child process is running."""
        return self._proc is not None and self._proc.poll() is None

    @property
    def worker_instance_id(self) -> Optional[str]:
        """Instance identity the live worker published at init; ``None``
        until a worker has answered. A grant binds this value."""
        return self._worker_instance_id if self.alive else None

    def _attach_operation_grant(self, payload: Dict[str, Any]) -> None:
        """Put the ambient operation's grant on an input-capable request.

        The grant is the one admission issued for the public operation in
        flight; it is sent as its wire record, never rebuilt from the
        attachment. Before it crosses, the client checks the facts the
        worker cannot: the grant's provider generation is this supervisor's
        and its worker instance is the worker that will answer. A grant
        for an earlier worker - one that died and was replaced - refuses
        here without a round trip; the replacement never sees it. No
        grant means no request: the worker would refuse it anyway, and
        absence is never turned into permission on the way out.
        """
        grant = _authority.current_grant()
        # A grant its request's cancellation revoked carries no
        # further request out of this process. The worker refuses one that
        # crossed before its own revocation landed; this keeps one from
        # crossing after.
        context = _authority.current_context()
        revoked = context.execution.revoked if context is not None and context.execution is not None else None
        if grant is not None and revoked is not None:
            raise _authority.revocation_refusal(
                grant, revoked, f"worker request {payload.get('method') or payload.get('op')!r}")
        # An operation latched mutation-terminal by an unresolved
        # effect sends no further input-capable request - the worker's own
        # latch covers only what the worker decided, not a terminal the issuer
        # reached (a recover dismissal it could not resolve).
        restriction = _authority.execution_restriction()
        if grant is not None and restriction is not None and restriction.get("allow") is None:
            raise _authority.restriction_refusal(
                restriction, f"worker request {payload.get('method') or payload.get('op')!r}")
        if grant is None:
            raise AuthorityRefusedError(
                _authority.AUTHORITY_MISSING,
                "this input-capable worker request runs inside no admitted operation, "
                "so it was not sent; effects execute only under an operation grant",
            )
        if grant.provider_instance_generation is not None and grant.provider_instance_generation != self._generation:
            raise AuthorityRefusedError(
                _authority.AUTHORITY_STALE,
                f"grant {grant.grant_id} bound provider generation {grant.provider_instance_generation}; "
                f"the AT-SPI worker supervisor is now generation {self._generation}, so the request "
                "was not sent and a new operation needs fresh admission",
                receipt={"grant": grant.summary(), "generation": self._generation},
            )
        live = self.worker_instance_id
        if grant.worker_instance_id is None or grant.worker_instance_id != live:
            raise AuthorityRefusedError(
                _authority.AUTHORITY_WRONG_WORKER,
                f"grant {grant.grant_id} binds worker {grant.worker_instance_id!r}; the live worker is "
                f"{live!r}, so the request was not sent. A restarted worker "
                "executes no earlier grant",
                receipt={"grant": grant.summary(), "worker_instance_id": live},
            )
        self._request_counter += 1
        payload["operation_grant"] = grant.to_wire()
        payload["dispatch_id"] = f"{grant.grant_id}:{self._request_counter}"
        # The worker binds the request's material to the grant itself; what
        # crosses with it is only the position in the admitted plan and the
        # derivations the issuer verified, which the worker re-verifies
        # against its OWN read observations: only rows of the CURRENT step
        # travel, and only with the transformation inputs (`before`,
        # `match`) the relation is made of.
        context = _authority.current_context()
        if context is not None:
            if context.plan_index is not None:
                payload["plan_index"] = int(context.plan_index)
            if context.execution is not None:
                rows = [
                    {"key": r["key"], "value": r["value"], "basis": r["basis"], "source": r["source"],
                     **({"before": r["before"]} if r.get("before") is not None else {}),
                     **({"match": r["match"]} if r.get("match") is not None else {})}
                    for r in context.execution.derived
                    if not r.get("unbound") and r.get("plan_index") == context.plan_index
                ]
                if rows:
                    payload["derived_material"] = rows

    def _attach_read_context(self, payload: Dict[str, Any]) -> None:
        """Put the ambient operation's grant on a READ as context only.

        A read consumes nothing and is retryable, so it carries NO
        dispatch_id and is never refused for its context: when no
        operation is in flight, or the grant binds another worker
        instance or an earlier supervisor generation, nothing is attached
        and the read runs authority-free. What the context buys is the
        worker's own observation record: strings its reads return under
        this grant at this step become the provenance a later
        derivation's `before` must name."""
        grant = _authority.current_grant()
        if grant is None:
            return
        if grant.provider_instance_generation is not None and grant.provider_instance_generation != self._generation:
            return
        if grant.worker_instance_id is None or grant.worker_instance_id != self.worker_instance_id:
            return
        payload["operation_grant"] = grant.to_wire()
        context = _authority.current_context()
        if context is not None and context.plan_index is not None:
            payload["plan_index"] = int(context.plan_index)

    def retire_grant(self, grant_id: str, cause: str = "issuer_retired", *,
                     worker_instance_id: Optional[str] = None) -> str:
        """Tell the live worker the issuer retired ``grant_id``: no later
        dispatch of that record executes there, whatever dispatch id it
        carries. Carries no authority itself (it removes some).

        A worker that cannot be shown to have retired the grant does not
        stay usable: it is terminated before this returns, and the lock is
        held throughout, so no other request reaches it in between. The
        request is sent once and never replayed - a replacement worker never
        held the grant, so its acknowledgement would prove nothing - and no
        worker is spawned here. Returns the actual outcome:

        ``confirmed``: the worker the grant bound answered that it retired
        this grant. ``worker_gone``: no live worker is the one the grant
        bound (none is running, or ``worker_instance_id`` names another), so
        none holds it. ``worker_terminated``: not confirmed (refused, timed
        out, unreadable, or not an acknowledgement of this grant) and the
        worker was terminated, its exit observed. ``unreachable``: not
        confirmed and its exit could not be observed; its request pipe is
        closed and this client no longer holds it, so it is sent nothing
        further."""
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return "worker_gone"
            if worker_instance_id is not None and worker_instance_id != self._worker_instance_id:
                return "worker_gone"
            result: Optional[Dict[str, Any]] = None
            try:
                result = self._call_once(
                    "retire_grant", {"grant_id": grant_id, "cause": cause}, 3_000, read_only=True)
            except Exception:
                result = None
            finally:
                confirmed = (result is not None and result.get("retired") is True
                             and result.get("grant_id") == grant_id)
                if not confirmed and self._proc is proc:
                    self._terminate()
            if confirmed:
                return "confirmed"
            return "worker_terminated" if proc.poll() is not None else "unreachable"

    def revoke_grant(self, grant_id: str, facts: Optional[Dict[str, Any]] = None, *,
                     worker_instance_id: Optional[str] = None,
                     timeout: Optional[float] = None) -> Dict[str, Any]:
        """Revoke ``grant_id`` in the live worker because its request was
        cancelled, while the dispatch being revoked may hold this
        client's request pipe and ``_lock``.

        It never touches either. The revocation crosses on the worker's
        out-of-band channel, which a worker thread serves beside the request
        loop: it revokes the grant in the worker's ledger - that worker's
        linearization point against its sinks - and acknowledges. A
        worker that cannot be shown to have revoked the grant (no channel,
        refused, unreadable, not answered within ``timeout``) is terminated
        before this returns, and the dispatch in flight there resolves through
        the lost-reply path: ``may_have_applied``, never clean. Terminating the
        worker does not cut short a covered helper it had started: that runs
        on in its operation's helper domain until the domain is closed. Sent
        once, never replayed; no worker is spawned. Returns ``{"outcome": ...}``:

        ``confirmed`` (with ``effects_admitted``: the effect rows the worker
        had admitted under the grant at its revocation, ``None`` if it never
        executed it): the worker the grant bound acknowledged. ``not_bound``:
        the grant names no worker. ``worker_gone``: no live worker is the one
        the grant bound. ``worker_terminated``: not acknowledged; terminated
        and its exit observed. ``unreachable``: not acknowledged and its exit
        not observed within the bound."""
        if worker_instance_id is None:
            return {"outcome": "not_bound"}
        with self._control_lock:
            channel = self._revocation_channel
            if channel is not None and not channel.closed:
                proc: Any = channel.proc
                instance = channel.instance_id
            else:
                # No channel was ever opened with this process (a supervisor
                # that did not spawn it): judge the process itself.
                proc, instance = self._proc, self._worker_instance_id
            if proc is None or proc.poll() is not None or instance != worker_instance_id:
                return {"outcome": "worker_gone"}
            wait = _REVOCATION_TIMEOUT_S if timeout is None else timeout
            reply = (self._exchange_revocation(channel, grant_id, facts or {}, wait)
                     if channel is not None and channel.live and not channel.closed else None)
            if (isinstance(reply, dict) and reply.get("revoked") is True
                    and reply.get("grant_id") == grant_id):
                return {"outcome": "confirmed", "effects_admitted": reply.get("effects_at_revocation")}
            return {"outcome": self._contain_unrevoked(proc)}

    def _exchange_revocation(self, channel: "_RevocationChannel", grant_id: str,
                             facts: Dict[str, Any], timeout: float) -> Optional[Dict[str, Any]]:
        """Send one revocation and read its acknowledgement, or ``None``.
        Called under ``_control_lock``, so one exchange owns the channel."""
        self._revocation_counter += 1
        message_id = self._revocation_counter
        raw_reason = facts.get("reason")
        reason = raw_reason if isinstance(raw_reason, str) else ""
        line = json.dumps({
            "id": message_id, "op": "revoke_grant", "grant_id": grant_id,
            "cause": str(facts.get("cause") or _authority.REVOCATION_CANCELLED), "reason": reason[:200],
        }) + "\n"
        payload = line.encode("utf-8")
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            while payload:
                # Non-blocking: a worker that stopped reading can never park
                # the canceller here; a full pipe is an unconfirmed revocation.
                written = os.write(channel.write_fd, payload)
                payload = payload[written:]
        except OSError:
            return None
        while True:
            while b"\n" in channel.buffer:
                raw, channel.buffer = channel.buffer.split(b"\n", 1)
                try:
                    reply = json.loads(raw.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    continue
                if isinstance(reply, dict) and reply.get("id") == message_id:
                    return reply
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                ready, _, _ = select.select([channel.read_fd], [], [], remaining)
                if not ready:
                    return None
                chunk = os.read(channel.read_fd, 65536)
            except (OSError, ValueError):
                return None
            if not chunk:
                return None  # the worker's end closed: it exited or dropped the channel
            channel.buffer += chunk

    @staticmethod
    def _contain_unrevoked(proc: Any) -> str:
        """Terminate a worker that could not be shown to have revoked a grant,
        without the request lock its dispatch may hold: the dispatch in
        flight observes the exit through its own lost-reply path. Returns
        ``worker_terminated`` once the exit is observed, else ``unreachable``."""
        for stop in (proc.terminate, proc.kill):
            try:
                stop()
                proc.wait(timeout=_CONTAINMENT_WAIT_S)
                break
            except Exception:
                continue
        return "worker_terminated" if proc.poll() is not None else "unreachable"

    @property
    def stderr_tail(self) -> List[str]:
        """Recent worker stderr lines for diagnostics."""
        return list(self._stderr_tail)

    def add_restart_callback(self, callback: Callable[[int], None]) -> None:
        """Notify *callback* after a replacement worker is ready."""
        self._restart_callbacks.append(callback)

    def consume_spawn_timing(self) -> Dict[str, Any]:
        """Return and clear this client's complete spawn-timing aggregate."""

        with self._lock:
            count = self._spawn_timing_count
            snapshot = {
                "count": count,
                "failures": self._spawn_timing_failures,
                "total_ms": round(self._spawn_timing_total_ms, 1),
                "max_ms": (
                    round(self._spawn_timing_max_ms, 1) if count else None
                ),
                "last_spawn_ms": self._spawn_timing_last_ms,
            }
            self._spawn_timing_count = 0
            self._spawn_timing_failures = 0
            self._spawn_timing_total_ms = 0.0
            self._spawn_timing_max_ms = 0.0
            self._spawn_timing_last_ms = None
            return snapshot

    def _record_spawn_timing(self, wall_ms: float, *, failed: bool) -> None:
        elapsed = max(0.0, float(wall_ms))
        self._spawn_timing_count += 1
        self._spawn_timing_failures += int(bool(failed))
        self._spawn_timing_total_ms += elapsed
        self._spawn_timing_max_ms = max(self._spawn_timing_max_ms, elapsed)
        self._spawn_timing_last_ms = round(elapsed, 1)

    def start(self) -> None:
        """Start the worker and verify that GI/AT-SPI initialized."""
        with self._lock:
            self._closed = False
            if self.alive:
                return
            self._spawn()

    def stop(self) -> None:
        """Stop the worker permanently until :meth:`start` is called."""
        with self._lock:
            self._closed = True
            self._terminate()

    def restart(self) -> int:
        """Replace the worker and return the new supervisor generation."""
        with self._lock:
            self._closed = False
            self._restart_locked()
            return self._generation

    def set_focus_journal(self, path: Optional[str]) -> None:
        """Record this client's DEFAULT journal destination.

        Only consulted when no caller has claimed the current request.
        A shared client cannot be owned by one session, so the binding
        that actually decides an artifact's home is
        :func:`focus_journal_owner`, entered per request.
        """
        with self._lock:
            self._focus_journal = path or None

    def _request_focus_journal(self) -> Optional[str]:
        """Whose journal this request belongs to: the caller's, else the default."""
        return FOCUS_JOURNAL_OWNER.get() or self._focus_journal

    def health(self, deadline_ms: int = 3_000) -> Dict[str, Any]:
        """The live worker's health, with ``helper_channel``: whether the
        worker's covered-helper channel can carry a request, as BOTH ends see
        it - ``state`` ``open``, ``absent`` (the worker never adopted one),
        ``broken`` (either end ended; it is never repaired, and the worker's
        covered helpers refuse until it is replaced) or ``unknown`` (the
        worker did not report its end) - plus ``adopted``, the worker's own
        view (``worker``) and the supervisor end's (``supervisor``)."""
        with self._lock:
            result = self._call("health", {}, deadline_ms, read_only=True)
            result["helper_channel"] = self._helper_channel_health(result.get("helper_channel"))
        return result

    def _helper_channel_health(self, reported: Any) -> Dict[str, Any]:
        worker = dict(reported) if isinstance(reported, Mapping) else None
        with self._helper_lock:
            helper = self._helper_channel
            adopted = (helper is not None and helper.proc is self._proc
                       and helper.instance_id is not None)
            supervisor = helper.server.status() if helper is not None else {"state": "absent"}
        worker_state = (worker or {}).get("state")
        if not adopted or worker_state == "absent":
            state = "absent"
        elif worker_state == "broken" or supervisor.get("state") != "serving":
            state = "broken"
        elif worker_state == "open":
            state = "open"
        else:
            state = "unknown"
        return {"state": state, "adopted": adopted, "worker": worker, "supervisor": supervisor}

    def list_apps(
        self, deadline_ms: int = 5_000, *, extents_pid: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """The registry read. ``extents_pid`` asks the worker for the AT-SPI
        size of that application's top levels (``extents``) as well."""
        params: Dict[str, Any] = {} if extents_pid is None else {"extents_pid": int(extents_pid)}
        result = self._call("list_apps", params, deadline_ms, read_only=True)
        return result.get("apps", [])

    def snapshot(
        self,
        pid: int,
        max_depth: int = 20,
        deadline_ms: int = _DEFAULT_DEADLINE_MS,
        mode: str = "bfs",
        visible_rect: Optional[Dict[str, int]] = None,
        atspi_root: Optional[int] = None,
        atspi_path: Optional[List[int]] = None,
        atspi_title: Optional[str] = None,
        atspi_address: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        payload = {
            "pid": pid,
            "max_depth": max_depth,
            "mode": mode,
            "visible_rect": visible_rect,
        }
        if atspi_root is not None:
            payload["atspi_root"] = atspi_root
        if atspi_path is not None:
            payload["atspi_path"] = list(atspi_path)
        if atspi_title:
            payload["atspi_title"] = atspi_title
        if atspi_address:
            payload["atspi_address"] = dict(atspi_address)
        return self._call(
            "snapshot",
            payload,
            deadline_ms,
            read_only=True,
        )
    def discover(
        self,
        *,
        pid: Optional[int],
        window_title: Optional[str],
        max_depth: int,
        timeout: float,
        deadline_ms: int = _DEFAULT_DEADLINE_MS,
    ) -> Dict[str, Any]:
        """Run the legacy normalized discovery operation in the worker."""
        return self._call(
            "discover",
            {
                "pid": pid,
                "window_title": window_title,
                "max_depth": max_depth,
                "timeout": timeout,
            },
            deadline_ms,
            read_only=True,
        )

    def backend_call(
        self,
        method: str,
        *,
        pid: Optional[int],
        window_id: Optional[str],
        atspi_root: Optional[int] = None,
        atspi_path: Optional[List[int]] = None,
        atspi_title: Optional[str] = None,
        atspi_address: Optional[Dict[str, str]] = None,
        args: Optional[List[Any]] = None,
        kwargs: Optional[Dict[str, Any]] = None,
        mutating: bool,
        deadline_ms: int = _DEFAULT_DEADLINE_MS,
        retry_read: bool = True,
    ) -> Any:
        """Call one allow-listed Linux backend method inside the worker.

        A mutating call carries the ambient operation's grant and a fresh
        dispatch id (:meth:`_attach_operation_grant`); with no admitted
        operation in flight it is refused here and never sent. A read
        carries the grant as read context only (:meth:`_attach_read_context`
        - no dispatch id, never refused for it), so the worker records what
        its own reads returned while nothing the read reaches can produce
        an effect.
        """
        payload: Dict[str, Any] = {
            "method": method,
            "pid": pid,
            "window_id": window_id,
            "args": list(args or []),
            "kwargs": dict(kwargs or {}),
        }
        if mutating:
            self._attach_operation_grant(payload)
        else:
            self._attach_read_context(payload)
        if atspi_root is not None:
            payload["atspi_root"] = atspi_root
        if atspi_path is not None:
            payload["atspi_path"] = list(atspi_path)
        if atspi_title:
            payload["atspi_title"] = atspi_title
        if atspi_address:
            payload["atspi_address"] = dict(atspi_address)
        result = self._call(
            "backend_call",
            payload,
            deadline_ms,
            read_only=not mutating,
            retry_read=retry_read,
        )
        return result.get("value")
    def start_events(
        self, pid: Optional[int], *, lightweight: bool = False
    ) -> Dict[str, Any]:
        return self._call(
            "start_events",
            {"pid": pid, "lightweight": bool(lightweight)},
            5_000,
            read_only=True,
        )

    def poll_events(self, deadline_ms: int = 1_000) -> List[Dict[str, Any]]:
        # The worker is a strictly serial stdin loop AND the client lock is
        # held for each round-trip, so the poll hold bounds how long a
        # concurrent request (an event_status fence on the authority
        # client, or a snapshot walk on the command client) can queue
        # behind it. Capping the hold at ~4ms keeps fence latency near its
        # queue-empty floor; the watcher loop re-polls immediately, so
        # event cadence is preserved with ~4ms finer pump slices.
        # Measured: 250ms cap => walk grows +280ms/observe; 20ms cap =>
        # flat for walks but leaves a bimodal 0-20ms fence queue-wait
        # (batch-4 probe); 4ms cap bounds that wait by the same factor.
        result = self._call(
            "poll_events",
            {"wait_ms": min(4, max(0, deadline_ms - 100))},
            deadline_ms,
            read_only=True,
        )
        return list(result.get("events") or [])

    def stop_events(self) -> None:
        try:
            self._call("stop_events", {}, 3_000, read_only=True)
        except WorkerError:
            pass
    def event_status(self, pid: Optional[int] = None) -> Dict[str, Any]:
        """Synchronous listener state for reuse-time certificate attestation."""
        return self._call("event_status", {"pid": pid}, 3_000, read_only=True)

    def do_action(
        self,
        pid: int,
        window_id: Optional[str] = None,
        atspi_root: Optional[int] = None,
        atspi_path: Optional[List[int]] = None,
        atspi_title: Optional[str] = None,
        atspi_address: Optional[Dict[str, str]] = None,
        automation_id: str = "",
        name: str = "",
        role: str = "",
        action_index: int = 0,
        action_name: str = "",
        deadline_ms: int = _DEFAULT_DEADLINE_MS,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "pid": pid,
            "window_id": window_id,
            "automation_id": automation_id,
            "name": name,
            "role": role,
            "action_index": action_index,
            "action_name": action_name,
        }
        # DoAction can fall back to native pointer input in the worker: it
        # is always input-capable, so it always carries the grant.
        self._attach_operation_grant(payload)
        if atspi_root is not None:
            payload["atspi_root"] = atspi_root
        if atspi_path is not None:
            payload["atspi_path"] = list(atspi_path)
        if atspi_title:
            payload["atspi_title"] = atspi_title
        if atspi_address:
            payload["atspi_address"] = dict(atspi_address)
        return self._call(
            "do_action",
            payload,
            deadline_ms,
            read_only=False,
        )

    def _spawn(self) -> None:
        timing_on = os.environ.get("VTCU_AUTHORITY_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        started = time.monotonic() if timing_on else 0.0
        failed = True
        try:
            self._spawn_worker()
            failed = False
        finally:
            if timing_on:
                self._record_spawn_timing(
                    (time.monotonic() - started) * 1000.0,
                    failed=failed,
                )

    def _spawn_worker(self) -> None:
        # The worker is the process that talks to the accessibility bus, so it
        # is the point where authority is granted. On the secure cell only the
        # admitted owner's process (the A2 launch's ``W``) may start one; every
        # other caller - a library user, a nested CLI outside the binding, a
        # restart racing admission - is refused before a pipe or a child exists.
        from .. import cell_a2

        if cell_a2.cell_required():
            refusal = cell_a2.owner_refusal()
            if refusal is not None:
                raise WorkerError(
                    "refusing to start the AT-SPI worker outside the cell's "
                    f"owner-bound launch: {refusal}",
                    generation=self._generation,
                )
        root = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        # The grant-revocation channel (``authority.REVOCATION_CHANNEL_PROTOCOL``):
        # the worker reads revocations on ``request_r`` and acknowledges on
        # ``reply_w``; this process keeps the other two ends. Separate from the
        # request pipe, so a cancellation reaches a worker busy with the very
        # dispatch it revokes.
        request_r, request_w = os.pipe()
        reply_r, reply_w = os.pipe()
        # The helper channel (``helper_domain.PROTOCOL``): the worker never
        # starts a covered helper itself; it asks the supervisor of this
        # process over this socket, so the helper and its accounting live in
        # the operation's own domain and outlive this worker.
        helper_parent, helper_worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        env = {
            **os.environ,
            "VTCU_ATSPI_WORKER": "1",
            **self._extra_env,
            _authority.REVOCATION_CHANNEL_ENV: f"{request_r},{reply_w}",
            _helper_domain.CHANNEL_ENV: str(helper_worker.fileno()),
        }
        self._responses = queue.Queue()
        try:
            os.set_blocking(request_w, False)
            process = subprocess.Popen(
                [self._python_exe, "-m", _WORKER_MODULE],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                cwd=root,
                env=env,
                pass_fds=(request_r, reply_w, helper_worker.fileno()),
            )
        except BaseException:
            for fd in (request_w, reply_r):
                try:
                    os.close(fd)
                except OSError:
                    pass
            helper_parent.close()
            raise
        finally:
            # The worker's ends live in the worker only.
            for fd in (request_r, reply_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            helper_worker.close()
        with self._control_lock:
            self._proc = process
            self._revocation_channel = _RevocationChannel(process, request_w, reply_r)
        server = _helper_domain.HelperChannelServer(
            helper_parent, lambda request, proc=process: self._authorize_helper(proc, request),
            name=f"vtcu-helper-channel-{process.pid}",
        )
        with self._helper_lock:
            self._helper_channel = _HelperChannel(process, server)
        server.start()
        self._generation += 1
        response_queue = self._responses
        self._stdout_thread = threading.Thread(
            target=self._drain_stdout,
            args=(process, response_queue),
            name="vtcu-a11y-stdout",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(process,),
            name="vtcu-a11y-stderr",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

        init_line = self._queue_get(5.0)
        if init_line is None:
            detail = self._diagnostic("worker did not send an init response")
            self._terminate()
            raise WorkerError(detail, generation=self._generation)
        try:
            init = json.loads(init_line)
        except json.JSONDecodeError as exc:
            self._terminate()
            raise WorkerError(
                f"a11y worker sent invalid init JSON: {exc}",
                generation=self._generation,
            ) from exc
        if init.get("status") != "ok":
            detail = self._diagnostic(
                f"a11y worker initialization failed: "
                f"{init.get('error', 'unknown error')}"
            )
            self._terminate()
            raise WorkerError(detail, generation=self._generation)

        ready = init.get("result") if isinstance(init.get("result"), dict) else {}
        instance = ready.get("worker_instance_id")
        if not isinstance(instance, str) or not instance:
            # A worker that publishes no instance identity cannot be bound
            # by any grant: no mutating request could ever be admitted to
            # it, so it is not accepted as a worker at all.
            self._terminate()
            raise WorkerError(
                self._diagnostic("a11y worker init reply carries no worker_instance_id"),
                generation=self._generation,
            )
        if ready.get("grant_protocol_version") != _authority.PROTOCOL_VERSION:
            self._terminate()
            raise WorkerError(
                self._diagnostic(
                    f"a11y worker speaks grant protocol {ready.get('grant_protocol_version')!r}, "
                    f"this client speaks {_authority.PROTOCOL_VERSION!r}"
                ),
                generation=self._generation,
            )
        self._worker_instance_id = instance
        with self._control_lock:
            channel = self._revocation_channel
            if channel is not None and channel.proc is process:
                # Bound to exactly this instance; usable only if the worker
                # serves the protocol (otherwise a revocation contains it).
                channel.instance_id = instance
                channel.live = ready.get("revocation_channel") == _authority.REVOCATION_CHANNEL_PROTOCOL
        with self._helper_lock:
            helper = self._helper_channel
            if helper is not None and helper.proc is process:
                # Covered helpers are served for exactly this instance, and
                # only when the worker adopted the channel: without it they
                # refuse in the worker, never run there.
                helper.instance_id = (instance if ready.get("helper_domain_channel") == _helper_domain.PROTOCOL
                                      else None)
        log.info(
            "a11y worker ready (pid=%s, generation=%d, instance=%s)",
            self._proc.pid if self._proc else None,
            self._generation,
            instance,
        )

    def _terminate(self) -> None:
        with self._control_lock:
            proc = self._proc
            self._proc = None
            channel, self._revocation_channel = self._revocation_channel, None
            if channel is not None:
                channel.close()
        with self._helper_lock:
            helper, self._helper_channel = self._helper_channel, None
        if helper is not None:
            # Stops serving this worker. A helper it already started keeps
            # running in its operation's domain until that domain is closed.
            helper.server.close()
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass

    def _restart_locked(self) -> None:
        self._terminate()
        self._spawn()
        for callback in list(self._restart_callbacks):
            try:
                callback(self._generation)
            except Exception:
                log.exception("a11y restart callback failed")

    def ensure_running(self) -> bool:
        """Spawn the worker if it is not alive; ``True`` when one is live.

        Admission calls this before binding a grant to a worker instance:
        a grant must name the worker that will answer, and a worker
        replaced *after* admission is exactly what the instance and
        generation checks refuse. Spawning is process supervision, not an
        effect on the desktop. A stopped client stays stopped.
        """
        with self._lock:
            if self._closed:
                return False
            try:
                self._ensure_running_locked()
            except WorkerError:
                return False
            return self.alive

    def _ensure_running_locked(self) -> None:
        if self.alive:
            return
        if self._closed:
            # A stopped client cannot have written anything, so this lane's
            # dispatch state is a known NO, not silence.
            merge_marks(NO, method="client_stopped", origin="atspi_worker")
            raise WorkerError(
                "a11y worker is stopped",
                generation=self._generation,
            )
        self._restart_locked()

    def _call(
        self,
        op: str,
        params: Dict[str, Any],
        deadline_ms: int,
        *,
        read_only: bool = True,
        retry_read: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            self._ensure_running_locked()
            try:
                return self._call_once(
                    op, params, deadline_ms, read_only=read_only
                )
            except WorkerError as exc:
                transport_failed = not self.alive
                if transport_failed and read_only and not retry_read:
                    # Optional latency probes must not spend a second deadline
                    # replaying a timed-out read. Leave the worker stopped; the
                    # next authoritative operation will restart it normally.
                    raise
                if transport_failed:
                    self._restart_locked()
                if not read_only or exc.outcome == "unknown":
                    raise
                if not transport_failed:
                    # A protocol-level rejection (bad arguments, unsupported
                    # operation) is deterministic and must not be replayed.
                    raise
                # A read can safely be replayed once after replacement.  The
                # generation change tells scene/window consumers to resync.
                return self._call_once(
                    op, params, deadline_ms, read_only=True
                )

    @contextlib.contextmanager
    def _reply_boundary(self, op: str, params: Dict[str, Any], *,
                        read_only: bool) -> Iterator[_ReplyHandling]:
        """The one fail-closed boundary over a worker reply.

        Everything that interprets the reply runs inside it - the queue read,
        JSON decoding, envelope shape, ``id``, ``status``, ``outcome``,
        execution evidence, effect parsing, restriction merge, authority
        merge, and construction of the typed result. The reply is untrusted
        input from another process, so the boundary does not enumerate what
        can be wrong with it: whatever makes control leave by an exception
        before the reader made the reply safe gets the lost-reply treatment -
        the dispatch is preserved UNKNOWN, the operation is latched
        mutation-terminal, the worker is terminated - and the caller receives
        a typed :class:`WorkerError` naming the defect instead of the raw
        parser exception. A mutating request is therefore never returned to
        its issuer clean because decoding, shape validation or the authority
        merge failed. A read-only request keeps its own contract: its
        evidence is preserved as NO and nothing is latched.
        """
        reply = _ReplyHandling()
        try:
            yield reply
        except BaseException as exc:
            if not reply.handled:
                _merge_worker_dispatch(
                    NO if read_only else UNKNOWN, op=op, method=_leg_method(op, params))
                if not read_only:
                    _merge_worker_authority(None, lost="worker_reply_unprocessable")
                self._terminate()
            if isinstance(exc, PlatformError):
                # Raised deliberately by the reader, which had already made
                # the reply safe: its own type, outcome and receipt stand.
                raise
            raise WorkerError(
                f"a11y worker reply could not be processed during {op!r}: "
                f"{type(exc).__name__}: {exc}",
                outcome="not_applied" if read_only else "unknown",
                generation=self._generation,
            ) from exc

    def _call_once(
        self,
        op: str,
        params: Dict[str, Any],
        deadline_ms: int,
        *,
        read_only: bool,
    ) -> Dict[str, Any]:
        """One request/reply round trip, inside the fail-closed boundary that
        makes an unprocessable reply safe before it reaches the issuer.

        A mutating dispatch is, for exactly this round trip, the one dispatch
        on whose behalf the worker may ask for a covered helper
        (:meth:`_authorize_helper`): before it is written nothing may be
        asked for it, and after its reply - or its loss - nothing more."""
        grant = params.get("operation_grant") if not read_only else None
        dispatch_id = params.get("dispatch_id")
        marker: Optional[Tuple[Any, str, str, Optional[str]]] = None
        if isinstance(grant, dict) and isinstance(grant.get("grant_id"), str) and isinstance(dispatch_id, str):
            marker = (self._proc, grant["grant_id"], dispatch_id, self._worker_instance_id)
            with self._helper_lock:
                self._helper_inflight = marker
        try:
            with self._reply_boundary(op, params, read_only=read_only) as reply:
                return self._read_reply(
                    op, params, deadline_ms, read_only=read_only, reply=reply)
        finally:
            if marker is not None:
                with self._helper_lock:
                    if self._helper_inflight is marker:
                        self._helper_inflight = None

    def _bound_instance_locked(self, process: Any, grant_id: Any, dispatch_id: Any) -> str:
        """The live worker instance ``process`` serves, when ``grant_id``'s
        ``dispatch_id`` is exactly the dispatch in flight to it; refuses
        otherwise. The caller holds ``_helper_lock``."""
        channel = self._helper_channel
        instance = channel.instance_id if channel is not None and channel.proc is process else None
        if instance is None:
            raise _helper_domain.refusal(
                _authority.HELPER_DISPATCH_UNBOUND,
                "this helper channel belongs to no live, bound worker instance", stage="dispatch_binding")
        inflight = self._helper_inflight
        if (inflight is None or inflight[0] is not process or inflight[1] != grant_id
                or inflight[2] != dispatch_id or inflight[3] != instance):
            raise _helper_domain.refusal(
                _authority.HELPER_DISPATCH_UNBOUND,
                f"grant {grant_id!r} dispatch {dispatch_id!r} is not the dispatch in flight to this worker",
                stage="dispatch_binding", grant_id=grant_id, dispatch_id=dispatch_id)
        return instance

    def _authorize_helper(
        self, process: Any, request: Mapping[str, Any],
    ) -> Tuple["_helper_domain.HelperDomainLifecycle", Callable[[], ContextManager[None]]]:
        """Admit one covered-helper request from ``process`` (its helper
        channel's thread): only for the grant and dispatch this client has in
        flight to exactly that live worker instance, and only into that
        grant's own open domain - a worker shared by several grants holds no
        shared helper authority. Refuses before anything starts otherwise.
        Returns the lifecycle and the admission its gate re-decides under."""
        grant_id, dispatch_id = request.get("grant_id"), request.get("dispatch_id")
        with self._helper_lock:
            instance = self._bound_instance_locked(process, grant_id, dispatch_id)
        lifecycle = _helper_domain.process_supervisor().lifecycle(str(grant_id))
        if lifecycle is None:
            raise _helper_domain.refusal(
                _authority.HELPER_DOMAIN_UNAVAILABLE,
                f"grant {grant_id!r} owns no open helper domain (never opened, or already closed)",
                stage="dispatch_binding", grant_id=grant_id)
        if lifecycle.worker_instance_id != instance:
            raise _helper_domain.refusal(
                _authority.HELPER_DISPATCH_UNBOUND,
                f"grant {grant_id!r} names worker {lifecycle.worker_instance_id!r}, not {instance!r}",
                stage="dispatch_binding", grant_id=grant_id)

        @contextlib.contextmanager
        def admitted() -> Iterator[None]:
            # Decided again at the gate and held across it: the dispatch's
            # end - its reply, its deadline, its worker's loss - clears the
            # in-flight marker under this same lock, so the gate opens while
            # the dispatch is in flight or not at all.
            with self._helper_lock:
                if self._bound_instance_locked(process, grant_id, dispatch_id) != instance:
                    raise _helper_domain.refusal(
                        _authority.HELPER_DISPATCH_UNBOUND, "another worker instance took this channel",
                        stage="dispatch_binding", grant_id=grant_id)
                yield

        return lifecycle, admitted

    def _read_reply(
        self,
        op: str,
        params: Dict[str, Any],
        deadline_ms: int,
        *,
        read_only: bool,
        reply: _ReplyHandling,
    ) -> Dict[str, Any]:
        proc = self._proc
        if proc is None or proc.stdin is None:
            # Nothing was written, so nothing can have crossed.
            _merge_worker_dispatch(
                NO, op=op, method=_leg_method(op, params)
            )
            raise WorkerError(
                "a11y worker has no request pipe",
                generation=self._generation,
            )

        self._request_counter += 1
        request_id = str(self._request_counter)
        request = {
            "id": request_id,
            "op": op,
            "deadline_ms": deadline_ms,
            **params,
        }
        owner = self._request_focus_journal()
        if owner:
            # Reserved envelope key, never an op parameter: the worker
            # binds it before dispatch so a record written deep in the
            # backend lands in the calling SESSION's own output, even when
            # several sessions share this worker.
            request["focus_journal"] = owner
        attempted_write = False
        try:
            attempted_write = True
            proc.stdin.write(json.dumps(request, default=str) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            # The write began: bytes may have reached the worker before the
            # pipe failed, so a mutating request cannot be established as NO.
            _merge_worker_dispatch(
                NO if read_only else UNKNOWN, op=op, method=_leg_method(op, params)
            )
            if not read_only:
                _merge_worker_authority(None, lost="worker_pipe_broke_after_write_began")
            self._terminate()
            raise WorkerError(
                f"a11y worker pipe broke before {op!r} completed: {exc}",
                outcome=(
                    "unknown"
                    if not read_only and attempted_write
                    else "not_applied"
                ),
                generation=self._generation,
            ) from exc

        response_line = self._queue_get(deadline_ms / 1000.0)
        if response_line is None:
            exit_code = proc.poll()
            detail = (
                f"a11y worker {'died' if exit_code is not None else 'timed out'} "
                f"during {op!r} (exit_code={exit_code}, "
                f"generation={self._generation})"
            )
            outcome = "not_applied" if read_only else "unknown"
            # The request was fully written; the worker may have acted before
            # it died or stopped answering. Record that before terminating
            # the only witness.
            _merge_worker_dispatch(
                NO if outcome == "not_applied" else UNKNOWN,
                op=op,
                method=_leg_method(op, params),
            )
            if outcome == "unknown":
                _merge_worker_authority(
                    None,
                    lost="worker_died_before_reply" if exit_code is not None else "worker_reply_timed_out",
                )
            reply.handled = True
            self._terminate()
            raise WorkerError(
                self._diagnostic(
                    f"{detail}. "
                    + (
                        "Outcome is unknown; do not replay before observing."
                        if outcome == "unknown"
                        else "The read was not completed."
                    )
                ),
                outcome=outcome,
                generation=self._generation,
            )

        try:
            response = json.loads(response_line)
        except json.JSONDecodeError as exc:
            # The request was fully written, so an unreadable reply leaves a
            # mutating invocation unestablished rather than known-NO.
            _merge_worker_dispatch(
                NO if read_only else UNKNOWN, op=op, method=_leg_method(op, params)
            )
            if not read_only:
                _merge_worker_authority(None, lost="worker_reply_unreadable")
            reply.handled = True
            self._terminate()
            raise WorkerError(
                f"a11y worker sent invalid JSON during {op!r}: {exc}",
                outcome="not_applied" if read_only else "unknown",
                generation=self._generation,
            ) from exc

        if not isinstance(response, dict):
            # A well-formed JSON document that is not an object (a list, a
            # bare string, a number) reached `response.get(...)` and raised
            # AttributeError, which unwound past every merge site and left the
            # request with no evidence at all - a silent collapse to NO over a
            # worker that may have dispatched. The envelope is validated
            # BEFORE any member access, and the unestablished invocation is
            # preserved as UNKNOWN.
            _merge_worker_dispatch(
                NO if read_only else UNKNOWN, op=op, method=_leg_method(op, params)
            )
            if not read_only:
                # The same lost-reply latch every sibling
                # branch applies. Without it the issuer held an UNKNOWN
                # dispatch and no restriction, and - the worker being
                # terminated below, its own latch with it - the issuer's
                # session-side sinks stayed open over a mutation that may
                # have applied.
                _merge_worker_authority(None, lost="worker_reply_not_an_object")
            reply.handled = True
            self._terminate()
            raise WorkerError(
                f"a11y worker sent a non-object reply during {op!r}: "
                f"{type(response).__name__}",
                outcome="not_applied" if read_only else "unknown",
                generation=self._generation,
            )

        if str(response.get("id")) != request_id:
            _merge_worker_dispatch(
                NO if read_only else UNKNOWN, op=op, method=_leg_method(op, params)
            )
            if not read_only:
                _merge_worker_authority(None, lost="worker_reply_id_mismatch")
            reply.handled = True
            self._terminate()
            raise WorkerError(
                f"a11y worker response id mismatch during {op!r}: "
                f"expected {request_id!r}, got {response.get('id')!r}",
                outcome="not_applied" if read_only else "unknown",
                generation=self._generation,
            )
        status = response.get("status")
        if status is not None and not isinstance(status, str):
            # Undecidable: the reader cannot tell an error reply from a
            # success one, so it can trust neither the result it is about to
            # hand back nor the outcome it is about to normalize. Validated
            # before either is used semantically; the boundary makes the
            # request safe.
            raise _UntrustworthyReply(
                f"status is {type(status).__name__}, not a string")
        # ONE trust verdict for the whole reply, taken
        # before either branch reads it and applied at the single merge point
        # below, so the error and success paths cannot disagree about it. A
        # read-only request has its own contract and is not latched.
        defect = None if read_only else _reply_trust_defect(response)
        if status == "error":
            # A well-formed error reply means the worker processed the
            # request and survived; its serialized recorder is the
            # authoritative evidence, independent of the outcome label (an
            # error that already dispatched is exactly the case that matters).
            _merge_worker_evidence(
                response.get("execution"),
                op=op,
                method=_leg_method(op, params),
                read_only=read_only,
            )
            outcome = _reply_outcome(response.get("outcome"), read_only=read_only)
            _merge_worker_authority(response.get("authority_effects"),
                                    restriction=response.get("authority_restriction"),
                                    mutating=not read_only, defect=defect)
            reply.handled = True
            refusal = response.get("refusal")
            if isinstance(refusal, dict) and isinstance(refusal.get("code"), str):
                # The worker refused a route that cannot exist on this
                # attachment, or its grant guard refused. Re-raise the typed
                # contract so the executor promotes it to a terminal
                # refusal; it is not a WorkerError and must never be replayed.
                message = str(response.get("error", "route unavailable"))
                for prefix in ("AuthorityRefusedError: ", "RouteUnavailableError: "):
                    if message.startswith(prefix):
                        message = message[len(prefix):]
                if refusal.get("authority") is True:
                    raise AuthorityRefusedError(
                        refusal["code"],
                        message,
                        receipt=refusal.get("receipt") if isinstance(refusal.get("receipt"), dict) else None,
                        route=str(refusal.get("route") or ""),
                    )
                if (refusal["code"] == ATTACHED_VISUAL_INPUT_CODE
                        and isinstance(refusal.get("surface"), str)
                        and isinstance(refusal.get("message"), str)):
                    visual_error = AttachedVisualInputRefused(refusal["message"], surface=refusal["surface"])
                    visual_error.outcome = str(outcome)
                    raise visual_error
                keys = refusal.get("keys")
                raise RouteUnavailableError(
                    message,
                    route=str(refusal.get("route") or ""),
                    code=refusal["code"],
                    keys=keys if isinstance(keys, list) else (),
                )
            authority = response.get("coordinate_authority")
            if isinstance(authority, dict) and isinstance(authority.get("code"), str):
                # The worker's recipient gate (or its authority classifier)
                # refused: the same typed refusal, code and receipt intact.
                message = str(response.get("error", "coordinate authority refused"))
                prefix = "CoordinateAuthorityError: "
                if message.startswith(prefix):
                    message = message[len(prefix):]
                error = CoordinateAuthorityError(
                    authority["code"],
                    message,
                    receipt=authority.get("receipt") if isinstance(authority.get("receipt"), dict) else None,
                )
                error.outcome = str(outcome)
                raise error
            if response.get("input_error") is True:
                # The backend's own verdict, made in a live worker: a
                # selector it refused or a readback it could not confirm.
                # It keeps its type and certainty so the caller reports it
                # as a refusal, not a worker death to replay.
                message = str(response.get("error", "input error"))
                prefix = "InputError: "
                if message.startswith(prefix):
                    message = message[len(prefix):]
                raise InputError(message, outcome=str(outcome))
            raise WorkerError(
                f"a11y worker error during {op!r}: "
                f"{response.get('error', 'unknown error')}",
                outcome=str(outcome),
                generation=self._generation,
            )

        result = response.get("result", {})
        if not isinstance(result, dict):
            result = {"value": result}
        result.setdefault("worker_generation", self._generation)
        _merge_worker_evidence(
            result.pop("execution", None) or response.get("execution"),
            op=op,
            method=_leg_method(op, params),
            read_only=read_only,
        )
        _merge_worker_authority(response.get("authority_effects"),
                                restriction=response.get("authority_restriction"),
                                mutating=not read_only, defect=defect)
        reply.handled = True
        return result

    def _queue_get(self, timeout: float) -> Optional[str]:
        try:
            return self._responses.get(timeout=max(0.01, timeout))
        except queue.Empty:
            return None

    def _drain_stdout(
        self,
        proc: Optional[subprocess.Popen[str]],
        response_queue: queue.Queue[Optional[str]],
    ) -> None:
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                response_queue.put(line.strip())
        finally:
            response_queue.put(None)

    def _drain_stderr(
        self,
        proc: Optional[subprocess.Popen[str]],
    ) -> None:
        if proc is None or proc.stderr is None:
            return
        for line in proc.stderr:
            cleaned = line.rstrip()
            if cleaned:
                self._stderr_tail.append(cleaned)

    def _diagnostic(self, message: str) -> str:
        if not self._stderr_tail:
            return message
        return f"{message}; worker stderr: {' | '.join(self._stderr_tail)}"


class RemoteAtspiEventWatcher:
    """Poll worker-owned native events without importing GI in the parent."""

    def __init__(
        self,
        client: A11yClient,
        pid: Optional[int],
        callback: Callable[[Dict[str, Any]], None],
        *,
        lease_seconds: Optional[float] = None,
        stop_client_on_stop: bool = False,
        transition_on_any_event: bool = False,
        lightweight_events: bool = False,
    ) -> None:
        self.client = client
        self.pid = pid
        self.callback = callback
        self.active = False
        self.error: Optional[str] = None
        self.thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._generation = client.generation
        self._tree_revision = 0
        self._event_count = 0
        self._dirty_paths: List[Tuple[float, List[int]]] = []
        self._revision_lock = threading.Lock()
        self._transition_event = threading.Event()
        self._transition_on_any_event = bool(transition_on_any_event)
        self._lightweight_events = bool(lightweight_events)
        self._transition_armed = False
        self._suspended = threading.Event()
        self._lease_seconds = (
            max(0.1, float(lease_seconds))
            if lease_seconds is not None
            else None
        )
        self._lease_lock = threading.Lock()
        self._lease_timer: Optional[threading.Timer] = None
        self._stop_client_on_stop = bool(stop_client_on_stop)
        # Certificate transport is supported: this
        # event worker can bracket an independent fresh snapshot, while the
        # worker protocol also retains its legacy attended-read diagnostic.
        # Reuse still requires a valid per-snapshot certificate plus a
        # synchronous attest_reuse() call at lookup time.
        self.certifies_gap_free_reads = True

    @property
    def alive(self) -> bool:
        """Whether this exact event authority is usable."""
        return (
            self.active
            and self.client.alive
            and self.client.generation == self._generation
        )

    @property
    def generation(self) -> int:
        """Supervisor generation that owns the event authority."""
        return int(self.client.generation)

    def snapshot(self, **kwargs: Any) -> Dict[str, Any]:
        """Take a legacy attended snapshot in the event worker."""
        if not self.alive:
            raise RuntimeError("AT-SPI snapshot authority is not active")
        self._touch_lease()
        result = self.client.snapshot(**kwargs)
        self._touch_lease()
        return result

    def authority_event_count(self) -> int:
        """Return the authority's synchronous count for cache-key scoping."""
        status = self._authority_fence()
        decline = self._bracket_decline(status, status)
        if decline is not None:
            raise RuntimeError(
                f"AT-SPI event authority status is unclean: {decline['reason']}"
            )
        event_count = status["event_count"]
        self._touch_lease()
        return event_count

    def authority_fence_once(self) -> Dict[str, Any]:
        """One synchronous fence serving both count and reuse attestation.

        A certified cache hit previously paid two worker round-trips —
        ``authority_event_count`` for the cache-key scope and
        ``attest_reuse`` for the certificate check — when both read the
        same fence facts. Returns ``{"decline": None, "status": ...}`` for
        a clean fence or ``{"decline": {...}, "status": None}`` when the
        bracket checks fail; raises when the authority is not alive (the
        same contract as ``authority_event_count``).
        """
        status = self._authority_fence()
        decline = self._bracket_decline(status, status)
        if decline is not None:
            return {"decline": decline, "status": None}
        self._touch_lease()
        return {"decline": None, "status": status}


    def certify_snapshot(
        self,
        snapshot_client: A11yClient,
        *,
        retries: int = 1,
        **snapshot_kwargs: Any,
    ) -> Dict[str, Any]:
        """Bracket another worker's fresh snapshot with event-stream fences.

        The event-only authority never walks the tree, so provider-local
        cache-fill notifications caused by the read cannot masquerade as
        application mutations. Both fences synchronously pump the authority
        worker. A certificate is issued only when listener identity, target,
        pump accounting, and event count remain coherent across the entire
        command-worker snapshot.
        """
        from ..backends.linux.revision_certificate import RevisionCertificate

        # A3 diagnostic (L5R task-latency plan): flag-gated bracket anatomy.
        # Fence/snapshot/fence walls are measured only when
        # VTCU_AUTHORITY_TIMING is truthy and attached to the result as
        # ``authority_timing``; otherwise nothing is measured or emitted.
        _timing_on = os.environ.get("VTCU_AUTHORITY_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        timing_started = time.monotonic() if _timing_on else 0.0
        timing_totals = {
            "fence_before_ms": 0.0,
            "snapshot_ms": 0.0,
            "fence_after_ms": 0.0,
        }
        timing_attempts: List[Dict[str, Any]] = []

        def record_phase(
            attempt_timing: Dict[str, Any], key: str, started: float
        ) -> None:
            if not _timing_on:
                return
            elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
            timing_totals[key] += elapsed_ms
            attempt_timing[key] = round(elapsed_ms, 1)

        def timing_receipt() -> Dict[str, Any]:
            if not _timing_on:
                return {}
            authority_total_ms = max(
                0.0, (time.monotonic() - timing_started) * 1000.0
            )
            phase_total_ms = sum(timing_totals.values())
            receipt: Dict[str, Any] = {
                key: round(value, 1)
                for key, value in timing_totals.items()
            }
            receipt.update(
                {
                    "authority_total_ms": round(authority_total_ms, 1),
                    "authority_overhead_ms": round(
                        max(0.0, authority_total_ms - phase_total_ms), 1
                    ),
                    "attempt_count": len(timing_attempts),
                    "attempts": [dict(item) for item in timing_attempts],
                }
            )
            return receipt

        attempts = max(1, int(retries) + 1)
        declines: List[Dict[str, Any]] = []
        last_result: Dict[str, Any] = {}
        for _attempt in range(attempts):
            attempt_timing: Dict[str, Any] = {"attempt": _attempt + 1}
            if _timing_on:
                timing_attempts.append(attempt_timing)
            try:
                _t0 = time.monotonic() if _timing_on else 0.0
                before = self._authority_fence()
                record_phase(attempt_timing, "fence_before_ms", _t0)
            except Exception as exc:
                record_phase(attempt_timing, "fence_before_ms", _t0)
                _fallback_t0 = time.monotonic() if _timing_on else 0.0
                last_result = dict(snapshot_client.snapshot(**snapshot_kwargs))
                record_phase(attempt_timing, "snapshot_ms", _fallback_t0)
                if _timing_on:
                    attempt_timing["outcome"] = "before_fence_failed"
                declines.append(
                    {
                        "reason": "before_fence_failed",
                        "detail": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
            _t1 = time.monotonic() if _timing_on else 0.0
            last_result = dict(snapshot_client.snapshot(**snapshot_kwargs))
            record_phase(attempt_timing, "snapshot_ms", _t1)
            try:
                _t2 = time.monotonic() if _timing_on else 0.0
                after = self._authority_fence()
                record_phase(attempt_timing, "fence_after_ms", _t2)
            except Exception as exc:
                record_phase(attempt_timing, "fence_after_ms", _t2)
                if _timing_on:
                    attempt_timing["outcome"] = "after_fence_failed"
                declines.append(
                    {
                        "reason": "after_fence_failed",
                        "detail": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
            decline = self._bracket_decline(before, after)
            if decline is not None:
                if _timing_on:
                    attempt_timing["outcome"] = str(decline["reason"])
                declines.append(decline)
                continue
            controls = last_result.get("controls") or []
            before_pump = before["pump"]
            after_pump = after["pump"]
            certificate = RevisionCertificate(
                watcher_epoch=before["watcher_epoch"],
                armed_before_walk=True,
                pre_event_count=before["event_count"],
                post_event_count=after["event_count"],
                pumps=2,
                pump_iterations=(
                    before_pump["iterations"] + after_pump["iterations"]
                ),
                pump_cap_exhausted=(
                    before_pump["cap_exhausted"]
                    or after_pump["cap_exhausted"]
                ),
                pending_at_end=after_pump["pending_at_end"],
                suspends=0,
                walked_nodes=len(controls),
            )
            if certificate.gap_free():
                if _timing_on:
                    attempt_timing["outcome"] = "certified"
                last_result["cache_reusable"] = True
                last_result["certificate"] = certificate.to_dict()
                last_result["cache_decline"] = None
                last_result["cache_authority"] = "event_worker_bracket"
                if _timing_on:
                    last_result["authority_timing"] = timing_receipt()
                self._touch_lease()
                return last_result
            if _timing_on:
                attempt_timing["outcome"] = "certificate_invalid"
            declines.append({"reason": "certificate_invalid"})

        # Never transport a command-worker or same-worker certificate through
        # this authority path. Only the independent bracket above can issue
        # the cache receipt consumed by the parent.
        last_result["cache_reusable"] = False
        last_result["certificate"] = None
        last_result["cache_decline"] = {
            "reason": "authority_bracket_declined",
            "attempts": declines,
        }
        last_result["cache_authority"] = "event_worker_bracket"
        if _timing_on:
            last_result["authority_timing"] = timing_receipt()
        self._touch_lease()
        return last_result

    def _authority_fence(self) -> Dict[str, Any]:
        if not self.alive:
            raise RuntimeError("AT-SPI event authority is not active")
        status = self.client.event_status(self.pid)
        pump = status.get("pump")
        if not isinstance(pump, dict):
            raise RuntimeError("AT-SPI event authority omitted pump accounting")
        return {
            "listener_active": status.get("listener_active") is True,
            "event_count": status.get("event_count"),
            "watcher_epoch": status.get("watcher_epoch"),
            "target_pid": status.get("target_pid"),
            "pid_matches": (
                status.get("pid_matches") is True
                and self.pid is not None
                and status.get("target_pid") == self.pid
            ),
            "pump": {
                "iterations": pump.get("iterations"),
                "cap_exhausted": pump.get("cap_exhausted"),
                "pending_at_end": pump.get("pending_at_end"),
                "error": pump.get("error"),
            },
        }

    @staticmethod
    def _bracket_decline(
        before: Dict[str, Any], after: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        for label, fence in (("before", before), ("after", after)):
            pump = fence.get("pump") or {}
            if (
                fence.get("listener_active") is not True
                or fence.get("pid_matches") is not True
                or type(fence.get("event_count")) is not int
                or fence.get("event_count", -1) < 0
                or type(fence.get("watcher_epoch")) is not int
                or fence.get("watcher_epoch", -1) < 0
                or type(pump.get("iterations")) is not int
                or pump.get("iterations", -1) < 0
                or type(pump.get("cap_exhausted")) is not bool
                or type(pump.get("pending_at_end")) is not bool
                or type(pump.get("error")) is not bool
                or pump["cap_exhausted"]
                or pump["pending_at_end"]
                or pump["error"]
            ):
                return {"reason": f"{label}_fence_unclean", "fence": fence}
        if before["watcher_epoch"] != after["watcher_epoch"]:
            return {"reason": "authority_rearmed"}
        if before["target_pid"] != after["target_pid"]:
            return {"reason": "authority_target_changed"}
        if before["event_count"] != after["event_count"]:
            return {
                "reason": "event_during_snapshot",
                "pre_event_count": before["event_count"],
                "post_event_count": after["event_count"],
            }
        return None

    def attest_reuse(self, certificate: Any) -> bool:
        """Reuse-time attestation for a stored revision certificate.

        Queries the worker's current listener state synchronously — never
        the parent's polled counters, which lag up to the poll cap. Any
        error, dead listener, re-arm, or observed event fails attestation.
        """
        try:
            status = self._authority_fence()
        except Exception:
            return False
        if self._bracket_decline(status, status) is not None:
            return False
        event_count = status["event_count"]
        epoch = status["watcher_epoch"]
        attested = certificate.attest_against(
            watcher_epoch=epoch,
            current_event_count=event_count,
            listener_active=True,
        )
        if attested:
            self._touch_lease()
        return attested

    def start(self) -> "RemoteAtspiEventWatcher":
        """Register native events and begin the polling thread."""
        self._stop_event.clear()
        self._suspended.clear()
        self.error = None
        try:
            self._start_client_events()
            self.active = True
            self.thread = threading.Thread(
                target=self._run,
                name="vtcu-remote-atspi-events",
                daemon=True,
            )
            self.thread.start()
            self._touch_lease()
        except Exception as exc:
            self.error = str(exc)
            self.active = False
        return self

    def stop(self) -> None:
        self._cancel_lease()
        self._stop_event.set()
        self.active = False
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=1.0)
        self.client.stop_events()
        if self._stop_client_on_stop:
            self.client.stop()

    def _touch_lease(self) -> None:
        lease_seconds = getattr(self, "_lease_seconds", None)
        if lease_seconds is None or not getattr(self, "active", False):
            return
        with self._lease_lock:
            if self._lease_timer is not None:
                self._lease_timer.cancel()
            timer = threading.Timer(lease_seconds, self._expire_lease)
            timer.daemon = True
            self._lease_timer = timer
            timer.start()

    def _cancel_lease(self) -> None:
        with self._lease_lock:
            timer = self._lease_timer
            self._lease_timer = None
        if timer is not None and timer is not threading.current_thread():
            timer.cancel()

    def _expire_lease(self) -> None:
        with self._lease_lock:
            self._lease_timer = None
        self.stop()

    def _start_client_events(self) -> None:
        if self._lightweight_events:
            self.client.start_events(self.pid, lightweight=True)
        else:
            self.client.start_events(self.pid)

    def suspend(self) -> None:
        """Temporarily deregister events before an authoritative tree walk."""
        if not self.active or self._suspended.is_set():
            return
        self._suspended.set()
        try:
            self.client.stop_events()
        except Exception as exc:
            self.error = str(exc)
            self.active = False
            raise

    def resume(self) -> None:
        """Restore events after the full snapshot has resynchronized state."""
        if not self._suspended.is_set():
            return
        if not self.active or self._stop_event.is_set():
            self._suspended.clear()
            return
        try:
            self._start_client_events()
        except Exception as exc:
            self.error = str(exc)
            self.active = False
            raise
        finally:
            self._suspended.clear()

    def get_revision(self) -> int:
        """Return current atomic tree revision counter."""
        with self._revision_lock:
            return self._tree_revision

    def get_event_count(self) -> int:
        """Return the monotonic count of all target events received."""
        with self._revision_lock:
            return self._event_count

    def get_revision_snapshot(self, last_revision: int = 0) -> Tuple[int, List[List[int]]]:
        """Return (current_revision, dirty_paths_since_last_revision)."""
        with self._revision_lock:
            current_rev = self._tree_revision
            if current_rev == last_revision:
                return (current_rev, [])
            paths = [list(path) for _ts, path in self._dirty_paths]
            return (current_rev, paths)

    def reset_revision(self) -> None:
        """Reset tree revision counter and dirty paths buffer."""
        with self._revision_lock:
            self._tree_revision = 0
            self._dirty_paths.clear()

    def clear_transition_signal(self) -> None:
        """Clear the transition event signal before dispatching a UI action."""
        with self._revision_lock:
            self._transition_event.clear()
            self._transition_armed = False

    def arm_transition_signal(self) -> bool:
        """Arm this live authority for one post-dispatch transition hint."""
        if not self.alive:
            return False
        with self._revision_lock:
            self._transition_event.clear()
            self._transition_armed = True
        self._touch_lease()
        return True

    def wait_transition_signal(self, timeout: float = 1.0) -> bool:
        """Wait for a native AT-SPI structural transition signal or timeout."""
        if not self.alive:
            return False
        woken = self._transition_event.wait(timeout=max(0.0, float(timeout)))
        if woken:
            self._touch_lease()
        return woken

    def wait_transition_quiescence(
        self,
        *,
        timeout: float,
        quiescence: float = 0.15,
    ) -> bool:
        """Wait for a quiet suffix in locally delivered authority events.

        This is only a settle-latency hint. It neither certifies an event-
        complete stream nor replaces the fresh post-action observation. A
        dead/restarted authority or an exhausted deadline returns ``False``.
        """
        timeout_s = max(0.0, float(timeout))
        quiet_s = max(0.0, float(quiescence))
        if not self.alive or timeout_s <= 0.0 or quiet_s <= 0.0:
            return False
        started = time.monotonic()
        deadline = started + timeout_s
        quiet_since = started
        event_count = self.get_event_count()
        while True:
            if not self.alive:
                return False
            now = time.monotonic()
            if now - quiet_since >= quiet_s:
                self._touch_lease()
                return True
            if now >= deadline:
                return False
            time.sleep(
                min(
                    0.01,
                    deadline - now,
                    quiet_s - (now - quiet_since),
                )
            )
            current_count = self.get_event_count()
            if current_count != event_count:
                event_count = current_count
                quiet_since = time.monotonic()

    def _record_event_revision(self, event: Dict[str, Any]) -> None:
        with self._revision_lock:
            self._event_count += 1
            structural = bool(event.get("structural"))
            if structural or (
                self._transition_on_any_event and self._transition_armed
            ):
                self._transition_event.set()
                self._transition_armed = False
            if structural:
                self._tree_revision += 1
                path = event.get("payload", {}).get("path")
                if path:
                    self._dirty_paths.append((time.monotonic(), list(path)))
                    if len(self._dirty_paths) > 64:
                        self._dirty_paths.pop(0)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            if self._suspended.is_set():
                self._stop_event.wait(0.02)
                continue
            try:
                if self.client.generation != self._generation:
                    self._generation = self.client.generation
                    self._start_client_events()
                    evt = {
                        "type": "worker:restarted",
                        "source": "atspi",
                        "structural": True,
                        "payload": {"generation": self._generation},
                    }
                    self._record_event_revision(evt)
                    self.callback(evt)
                for event in self.client.poll_events(deadline_ms=1_000):
                    self._record_event_revision(event)
                    self.callback(event)
            except Exception as exc:
                self.error = str(exc)
                self.active = False
                return
        self.active = False
