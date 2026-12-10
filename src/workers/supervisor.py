"""Supervisor and leases — claim/reap/reset over worker slots.

The supervisor owns the *slot lifecycle*: a fixed pool of worker slots,
each backed by a ``WorkerRuntime`` envelope with a **supervisor-held bus**
(so reset can re-run payloads without losing the bus).  Sessions claim a
slot with an unguessable, generation-bound ``WorkerLease``; every mutating
dispatch passes ``gate`` first and fails closed on expiry or generation
mismatch (the ``topology_guard`` discipline extended from
frames to workers).

Reap policy: an expired lease marks its slot for reap.  Reap tears down
the envelope, bumps the slot's generation (killing every outstanding
lease against it), rebuilds the envelope, wipes the XDG roots, and
re-proves readiness — **reset proves a known application state, it does
not assert it**.  A slot never accepts a new claim until its
readiness re-proves.

Liveness policy: daemon liveness is verified before issuing any lease in
``claim`` (liveness before lease) and before any payload execution in
``run_payload`` / ``run_payload_bounded`` (liveness before dispatch).  A
dead envelope is refused and reaped with reason ``"liveness"``, never
silently healed: the slot re-proves at its next claim.

Bounds: per-claim wall-time ceilings are enforced at ``run_payload``
with a typed refusal; process/output quotas are checked by the live suite.
Leases are in-memory (not persisted), but the *slot authority*
is explicitly cross-process: an exclusive, inode-pinned claim on each slot,
shared with every sandbox it launches, so two supervisors, a supervisor and a
standalone runtime, or two spellings of one directory never own a slot at the
same time.  What each slot must never become — another owner's — is decided
before a lease exists and outlives every generation of it.

Pool layout: the supervisor is the one place that knows every slot, and its
pool is declared, never inferred (``Supervisor(pool=...)``).  It authorizes
nothing - no claim, no reset wipe - unless each slot is the one directory
holding its spec's roots and every slot is a distinct direct child of that
pool (``worker_domain``, the rule every runtime applies to itself).  Each
envelope it builds declares the same pool and every other slot, which its
plan must keep concealed and its readiness probe observes as unreachable; a
``runtime_factory`` whose runtime declares anything else is never started.
A claim re-checks a started envelope against its proof before it issues a
lease, and a payload refused for confinement reaps its slot, so a slot whose
layout changed after its proof re-proves before it runs anything again.

Concurrency: every slot state transition is serialized by the slot's own
lock - claim (with any start, expiry/confinement/liveness reap and lease
issue), heartbeat, release, gate, reset, shutdown and slot_states - so two
operations on one slot can never both start an envelope, overwrite an
installed runtime, or abandon one.  A payload runs outside the lock; the reap
its outcome triggers retires only the runtime that payload used, and only if
it is still the slot's installed runtime, so a stale path never retires or
re-generations a replacement.  Every runtime the supervisor hands to
``start()`` stays in its ledger until it is retired; ``shutdown()`` is
terminal - claims, resets and dispatches that begin after it are refused -
and retires every slot's runtime and anything still in the ledger.

Injectable seams (``clock``, ``runtime_factory``, ``wiper``) follow the
``wayland_probe`` convention so the whole state machine is unit-testable
without a display.
"""

from __future__ import annotations

import _thread
import contextlib
import copy
import ctypes
import dataclasses
import errno
import fcntl
import itertools
import json
import logging
import math
import os
import stat
import secrets
import subprocess
import sys
import threading
import time
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import (
    Any, Callable, ContextManager, Dict, FrozenSet, Generic, Iterator, List, Optional, Sequence, Tuple, TypeVar, Union,
)
import select

from .contracts import (
    LEASE_ID_MIN_HEX,
    _HEX_RE,
    PUBLICATION_UNRECORDED,
    FINALIZATION_CAUSES,
    BoundedPayloadPartial,
    InvalidWorkerReceipt,
    WorkerLease,
    WorkerReceipt,
    WorkerRefusal,
    WorkerRefusalReason,
    WorkerSpec,
    new_lease_id,
    require_publication_pair,
    validate_legacy_source,
    validate_quota_publication,
    _remaining_budget,
    _require_bool,
    _require_int,
    _require_number,
    _require_positive_number,
    _require_str,
    _require_text,
)
from .runtime import (
    RUNTIME_IDENTITY,
    CELL_REFUSED,
    ConfinementRefused,
    EnvelopeNotLive,
    EnvelopeReceipt,
    ReapReceipt,
    WorkerRuntime,
    worker_domain,
    plan_worker_confinement,
)
from .outcomes import (
    ADMISSION,
    CLEANUP_COMPLETE,
    CLEANUP_PENDING,
    CLEANUP_UNCERTAIN,
    LIFECYCLE,
    SUPERVISOR_MINTED,
    SUPPLIED,
    Captures,
    Obligation,
    OutcomeBook,
    OutcomeCapacity,
    _captured_exception_evidence,
    _captured_exception_text,
    _captured_number_evidence,
    _captured_type_identity,
    _captured_type_name,
    is_finite_native,
    owned_evidence,
    owned_text,
    type_name,
)
from ..cell_a2 import cell_required as _cell_required, owner_refusal as _cell_owner_refusal
from . import store_client
from .slot_identity import (
    IDENTITY_REFUSED,
    OWNERSHIP_REFUSED,
    META_DIRNAME,
    POOL_PIN,
    SlotIdentityRefused,
    SlotOwnership,
    _fsid_of_fd,
    declared_roots,
    identity_from_record,
    open_at,
    slot_root_for,
)
from .descriptor_custody import (
    UNCERTAIN,
    CustodyEntry,
    CustodyError,
    CustodyRoot,
    capture_dup,
    capture_open,
    identify,
    release,
    release_all,
    uncertain_error,
)
from .lock_custody import CustodyLock, holding, holding_within
from .evidence_guard import EvidenceGuard, GuardUnavailable
from .sandbox_birth import GatedPopen, complete_owner_credential_map

#: Every documented quota breach kind; the receipt refuses any other value.
_QUOTA_KINDS = frozenset({"wall_time", "output_size"})


@dataclass
class QuotaReceipt(WorkerReceipt):
    """Evidence of one bounded-quota breach and the reap it caused.

    L6.C: breach → typed reap with receipt.  The slot's generation bumps
    inside the reap, so every outstanding lease against it dies — the
    reap is proven empty by ``reap_receipt.clean`` before reuse.

    A stamped worker receipt.  The wire carries the full nested
    ``reap_receipt`` — stamped in its own right, so its survivors, errors
    and identity survive what the old flat ``reap_clean`` spelling
    discarded — beside the derived ``reap_clean`` summary.  Loading
    refuses a summary that contradicts the nested receipt, and a summary
    without a receipt never becomes proof of a clean reap.

    ``publication`` (worker receipt contract v3) is the capped
    log's own state when the breach was told: ``None`` when no capped log
    was opened (a wall budget exhausted before dispatch), ``{"outcome":
    "published", ...}`` when its final judgment completed and nothing failed
    after it, and ``{"outcome": "stopped", ...}`` when it was refused or
    failed at or after any effect (the D2 effects record says what was left;
    the pair is present only when the ``post_replace`` judgment completed).
    A v2 record migrated with provenance carries ``PUBLICATION_UNRECORDED``
    — the field is omitted from its wire with the validated marker, never
    written as a native value or invented.
    """

    kind: str  # "wall_time" | "output_size"
    slot_id: str
    limit: float
    observed: float
    reap_receipt: Optional[ReapReceipt] = None
    generation_after: int = 0
    detail: str = ""
    publication: Any = dataclasses.field(kw_only=True)

    def __post_init__(self) -> None:
        if self.kind not in _QUOTA_KINDS:
            raise ValueError(f"kind must be one of {sorted(_QUOTA_KINDS)}, got {self.kind!r}")
        self.slot_id = _require_str("slot_id", self.slot_id)
        self.limit = _require_number("limit", self.limit, minimum=0)
        self.observed = _require_number("observed", self.observed, minimum=0)
        if self.reap_receipt is not None and not isinstance(self.reap_receipt, ReapReceipt):
            raise ValueError(f"reap_receipt must be a ReapReceipt or None, got {self.reap_receipt!r}")
        self.generation_after = _require_int("generation_after", self.generation_after, minimum=0)
        self.detail = _require_text("detail", self.detail)
        if self.kind == "output_size" and self.publication is None:
            raise ValueError("an output_size breach follows a write to an opened capped log")
        if self.publication is not PUBLICATION_UNRECORDED:
            self.publication = validate_quota_publication(self.publication)

    @property
    def reap_clean(self) -> bool:
        return bool(self.reap_receipt and self.reap_receipt.clean)

    def _wire_payload(self) -> Dict[str, Any]:
        if self.reap_receipt is not None and not isinstance(self.reap_receipt, ReapReceipt):
            raise ValueError(f"reap_receipt must be a ReapReceipt or None, got {self.reap_receipt!r}")
        payload = super()._wire_payload()
        if self.publication is PUBLICATION_UNRECORDED:
            # Historical evidence: the key is absent, and only the validated
            # provenance marker says why.  The sentinel is never JSON.
            payload.pop("publication", None)
            if "legacy_source" not in getattr(self, "_wire_extensions", {}):
                raise InvalidWorkerReceipt(
                    "an unrecorded publication is serialized only with validated legacy provenance"
                )
        else:
            payload["publication"] = self.publication
        payload["reap_receipt"] = None if self.reap_receipt is None else self.reap_receipt.to_dict()
        payload["reap_clean"] = self.reap_clean
        return payload

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> "QuotaReceipt":
        if "reap_clean" not in data:
            raise InvalidWorkerReceipt("a QuotaReceipt wire payload carries its reap_clean summary")
        if "reap_receipt" not in data:
            # Absence is not evidence: current wire spells "no reap ran" as an
            # explicit null receipt, never as a missing key to be inferred.
            raise InvalidWorkerReceipt(
                "a QuotaReceipt wire payload carries its reap_receipt (null when no reap ran)"
            )
        summary = data.pop("reap_clean")
        if not isinstance(summary, bool):
            raise InvalidWorkerReceipt(f"reap_clean must be a bool, got {summary!r}")
        nested = data["reap_receipt"]
        if nested is None:
            # No receipt on the wire: the summary alone never becomes cleanup proof.
            if summary:
                raise InvalidWorkerReceipt(
                    "reap_clean is true without the nested ReapReceipt; cleanup cannot be "
                    "inferred from the summary alone"
                )
            reap = None
        else:
            if not isinstance(nested, dict):
                raise InvalidWorkerReceipt(
                    f"reap_receipt must be a stamped ReapReceipt object, got {type(nested).__name__}"
                )
            reap = ReapReceipt.from_dict(nested)
            if summary != reap.clean:
                raise InvalidWorkerReceipt(
                    f"reap_clean does not match the carried ReapReceipt: it is {reap.clean}"
                )
        missing = [
            key for key in ("kind", "slot_id", "limit", "observed", "generation_after")
            if key not in data
        ]
        if missing:
            raise InvalidWorkerReceipt(f"QuotaReceipt wire payload is missing {', '.join(missing)}")
        legacy = None
        if "legacy_source" in data:
            legacy = validate_legacy_source(data["legacy_source"], receipt_type="QuotaReceipt")
            if legacy["schema_version"] != 2:
                # A v1 quota carrier was never loadable (its flat summary lost the
                # nested reap); only a v2 producer recorded this receipt.
                raise InvalidWorkerReceipt(
                    "a QuotaReceipt is historical only from version 2, got "
                    f"legacy_source {legacy['schema_version']!r}"
                )
        if "publication" in data:
            if legacy is not None:
                # A v2 producer recorded no publication; a migrated record cannot
                # gain one, and a current record never carries the marker.
                raise InvalidWorkerReceipt(
                    "a legacy QuotaReceipt records no publication; it cannot also carry one"
                )
            publication = data["publication"]
        elif legacy is None:
            # Absence is not evidence: current wire spells "no capped log" as an
            # explicit null, never as a missing key to be inferred.
            raise InvalidWorkerReceipt(
                "a QuotaReceipt wire payload carries its publication (null when no capped log was opened)"
            )
        else:
            publication = PUBLICATION_UNRECORDED
        return cls(
            kind=data["kind"], slot_id=data["slot_id"], limit=data["limit"],
            observed=data["observed"], reap_receipt=reap,
            generation_after=data["generation_after"], detail=data.get("detail", ""),
            publication=publication,
        )


@dataclass
class BoundedPayloadResult(WorkerReceipt):
    """One bounded payload run that published its log: outcome + bounded output evidence.

    ``output_bytes`` is the capped size of the sink log; ``tail`` is its
    last lines for diagnostics.  ``timed_out`` distinguishes a plain
    timeout (no reap) from a quota breach (reap → ``QuotaReceipt``
    instead of this type).

    ``log_identity`` is ``(st_dev, st_ino)`` of the inode this operation
    wrote and linked: checked through the writer's own descriptor before
    the first name existed, and linked through that descriptor.
    ``verified_at_utc`` (ISO-8601, ``Z``) is when the final route judgment
    (``post_replace``) completed: every directory from ``/`` to the log's
    parent was the one held, by identity and by name, and none was a pool,
    a pool entry or a recorded pin.  ``log_path`` is the caller's spelling.
    Nothing here claims that ``log_path`` names ``log_identity`` at or after
    ``verified_at_utc``: the final name's binding is not compared (the
    publication-identity slice), and a rename or replacement afterwards is
    not seen.  A consumer checks what it opens against ``log_identity``,
    never trusts the spelling alone, and knows the pair's limit: an
    ``(st_dev, st_ino)`` pair names an inode only while that inode exists.
    Once the written inode is unlinked and freed another file may be given
    the same pair (no inode generation is recorded), so a match says nothing
    about a log whose inode may have been freed.  ``run_payload_bounded``
    sets both fields on every result.

    A stamped worker receipt: the wire carries the shared
    ``schema_version``/``receipt_type`` stamps, revalidated fields, and any
    unknown additive JSON keys.  The publication pair stays optional in
    Python for existing consumers, but when either half is present the
    S-A pair rules hold: both halves together, a nonnegative
    ``[st_dev, st_ino]``, a strict UTC stamp, no clock comparison.
    """

    returncode: Optional[int]
    output_bytes: int
    log_path: str
    timed_out: bool = False
    tail: str = ""
    log_identity: Optional[Tuple[int, int]] = None
    verified_at_utc: Optional[str] = None

    def __post_init__(self) -> None:
        if self.returncode is not None and (
            not isinstance(self.returncode, int) or isinstance(self.returncode, bool)
        ):
            raise ValueError(f"returncode must be an int or None, got {self.returncode!r}")
        self.output_bytes = _require_int("output_bytes", self.output_bytes, minimum=0)
        self.log_path = _require_str("log_path", self.log_path)
        self.timed_out = _require_bool("timed_out", self.timed_out)
        self.tail = _require_text("tail", self.tail)
        pair = require_publication_pair(self.log_identity, self.verified_at_utc)
        # Kept as the documented (st_dev, st_ino) tuple; the wire spells it [st_dev, st_ino].
        self.log_identity = None if pair is None else (pair[0], pair[1])

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> "BoundedPayloadResult":
        # The five outcome fields are required on current wire: a stamped
        # payload must not inherit `timed_out=False` (or any other default)
        # by omission. The publication pair stays optional for historical and
        # in-process records; the live producer always sets it on a result.
        missing = [
            key for key in ("returncode", "output_bytes", "log_path", "timed_out", "tail")
            if key not in data
        ]
        if missing:
            raise InvalidWorkerReceipt(f"BoundedPayloadResult wire payload is missing {', '.join(missing)}")
        return cls(
            returncode=data["returncode"], output_bytes=data["output_bytes"],
            log_path=data["log_path"], timed_out=data["timed_out"], tail=data["tail"],
            log_identity=data.get("log_identity"), verified_at_utc=data.get("verified_at_utc"),
        )


#: ``WorkerObservation.kind`` values: what the returned observation describes.
OBSERVATION_ENVELOPE = "envelope"
OBSERVATION_QUOTA = "quota"
OBSERVATION_REAP = "reap"


def _owned_json(value: Any) -> str:
    """Canonical JSON text of supervisor-owned plain data (sorted keys, no nonfinite number)."""
    return json.dumps(value, sort_keys=True, allow_nan=False)


@dataclass(frozen=True)
class WorkerObservation:
    """A supervisor-owned observation of one runtime result, detached from the runtime (Slice A, R-EGRESS).

    Returned by ``reset`` (``kind="envelope"``: the start that proved the
    slot ready), by ``run_payload_bounded`` on a quota breach
    (``kind="quota"``) and by ``shutdown`` (``kind="reap"``, one per
    retired runtime that produced a receipt).  It is never the runtime's
    receipt object: every field is text the supervisor wrote when it
    captured that result, and each view method decodes fresh plain data,
    so nothing the runtime does to its own objects afterwards, and nothing
    a consumer does to a view, changes what this or any later observation
    says.  This is an in-process value, not a worker wire receipt or a new
    receipt version.

    ``control()``: the captured control projection and each control
    field's status (``available``/``invalid``/``unavailable``); for a reap
    also the retirement kind, ``cleanup`` (``complete`` only for a clean
    stop whose controls were all read and agree) and the observed attempt
    state; for a quota whether a reap ran.  ``evidence()``: the owned
    diagnostic record — the receipt's own serialization or why it is
    unavailable — with any disagreement between that serialization and the
    captured controls (``discrepancy``) and the supervisor's annotations.
    ``receipt()``: the genuine stamped version-3 payload, present only when
    the diagnostic serialization was a valid receipt agreeing with every
    captured control (and, for a reap, a ``clean``/``unclean`` result);
    otherwise ``None`` — an unavailable receipt is never spelled as a
    synthetic one, and a quota whose reap ran but cannot be represented has
    no receipt rather than ``reap_receipt: null`` (which means no reap
    ran).  ``quota()``: the breach (kind, slot, limit, observed,
    generation after, detail) and its independently observed ``publication``.
    The capped log is recorded even when a reap cannot be represented by a
    genuine receipt. A publication is not proof of a clean retirement.
    ``outcome_id``: the retained outcome that owns this result when one
    exists (a clean shutdown stop has none); ``runtime_key``: the
    supervisor's key of the exact runtime.
    """

    kind: str
    slot_id: str
    outcome_id: Optional[str]
    runtime_key: Optional[str]
    control_json: str
    evidence_json: str
    receipt_json: Optional[str] = None
    quota_json: Optional[str] = None

    def control(self) -> Dict[str, Any]:
        return json.loads(self.control_json)

    def evidence(self) -> Any:
        return json.loads(self.evidence_json)

    def receipt(self) -> Optional[Dict[str, Any]]:
        return None if self.receipt_json is None else json.loads(self.receipt_json)

    def quota(self) -> Optional[Dict[str, Any]]:
        return None if self.quota_json is None else json.loads(self.quota_json)

    def typed_receipt(self) -> Optional[WorkerReceipt]:
        """A new typed receipt loaded from ``receipt()`` (validated as stamped wire), or ``None``."""
        if self.receipt_json is None:
            return None
        carrier = {
            OBSERVATION_ENVELOPE: EnvelopeReceipt, OBSERVATION_REAP: ReapReceipt, OBSERVATION_QUOTA: QuotaReceipt,
        }[self.kind]
        return carrier.from_dict(json.loads(self.receipt_json))

    @property
    def cleanup(self) -> Optional[str]:
        """The captured cleanup state of the reap this observes; ``None`` when no reap ran (or for an envelope)."""
        control = self.control()
        if self.kind == OBSERVATION_QUOTA:
            control = control.get("retirement")
        return None if not control else control.get("cleanup")

    @property
    def ready(self) -> Optional[bool]:
        """For an envelope: whether readiness was established from captured controls."""
        if self.kind != OBSERVATION_ENVELOPE:
            return None
        return self.control()["readiness"] == "established"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind, "slot_id": self.slot_id, "outcome_id": self.outcome_id,
            "runtime_key": self.runtime_key, "control": self.control(), "evidence": self.evidence(),
            "receipt": self.receipt(), "quota": self.quota(),
        }

    def _with_quota_detail(self, detail: str) -> "WorkerObservation":
        """The same quota observation with ``detail`` (finishing failures told), in both its views."""
        quota = self.quota()
        assert quota is not None
        quota["detail"] = detail
        receipt = self.receipt()
        if receipt is not None:
            receipt["detail"] = detail
        return dataclasses.replace(
            self, quota_json=_owned_json(quota), receipt_json=None if receipt is None else _owned_json(receipt),
        )

#: Default per-claim wall-time ceiling (L6.C "bound time").
DEFAULT_WALL_LIMIT_S = 1800.0

#: Default TTL handed to ``claim`` when the caller does not name one.
DEFAULT_LEASE_TTL_S = 300.0

#: Default per-claim payload output ceiling (L6.C "bound output").
DEFAULT_OUTPUT_LIMIT_BYTES = 64 * 1024 * 1024

#: Refusal detail for a claim or reset that begins after ``shutdown()``.
SHUTDOWN_DETAIL = "supervisor is shut down; no envelope will be started"

#: What failed while a dispatched operation was being finished (M-2), as its
#: receipt's ``detail`` or a note on the stop on its way out names it.
COMMAND_NOT_CLOSED = "the payload command could not be closed"
AUTHORITY_NOT_RELEASED = "the slot authority could not be released"
SINK_NOT_RELEASED = "a descriptor copy of the operation's log sink has an uncertain close outcome"
PROCESS_NOT_SETTLED = "the payload process could not be reaped and its output pipe closed"
DRAIN_NOT_COMPLETED = (
    "the drain and authority release that follow the operation's count-out did not complete; what they had not "
    "done stays owed (a pending cleanup obligation, the slot authority held) until a later settling or shutdown"
)
FINISH_NOT_COMPLETED = (
    "the operation's finish stopped before it completed; what it had not done stays owed, fail-closed - an "
    "operation not counted out still holds off a reset and the slot authority, and a pending cleanup obligation, "
    "an authority release and unreleased descriptor copies wait for a later settling or shutdown"
)
#: The slot authority could not be shown to retain an operation's descriptor copy that shares its lock and whose close
#: is uncertain (``Supervisor._retain_doubted``, or the walk that decides it, failed): it is latched unknown first.
DOUBT_NOT_RETAINED = (
    "the slot authority could not be shown to retain the operation's descriptor copies that share its lock and have "
    "an uncertain close outcome; it is latched unknown instead - nothing new is built on it and it is never released "
    "as held"
)

#: Noted on an interruption a retirement still owed its first delivery when the publication that delivery was to
#: follow could not be stored (its republication is bounded): the interruption is raised all the same, and what the
#: stop recorded stays for the next settling, which never stops the runtime again.
RESOLUTION_NOT_STORED = (
    "the resolution of the cleanup obligation whose stop recorded this interruption could not be stored; the "
    "obligation stays pending with the stop's record, which a later settling or shutdown publishes without "
    "stopping the runtime again"
)
RETIREMENT_NOT_STORED = (
    "the retirement of the slot's installed runtime whose stop recorded this interruption could not be stored; the "
    "runtime stays installed with the stop's record - never leased, dispatched to or stopped again - until a later "
    "settling or shutdown publishes it"
)
_LOG = logging.getLogger(__name__)


#: Site identifiers of the supervisor's reporting catch sites (Option B
#: completion); ``outcomes`` names its own rendering guards the same way.  A
#: site never re-raises, renders or annotates what it caught: it hands the
#: object, once, to the operation's recording owner (``_Recorder.absorb``).
_SITE_NOTE = "add_note"
_SITE_ATTACH_NOTE = "attach_note"
_SITE_ATTACH_READ = "attach_mark_read"
_SITE_ATTACH_WRITE = "attach_mark_write"
_SITE_CONTEXT = "set_context"
_SITE_DELIVERY_EXCEPTION = "delivery_exception"
_SITE_DELIVERY_REPR = "delivery_repr"
_SITE_ROUTE_METADATA = "route_metadata"
_SITE_CONTEXT_EVIDENCE = "context_evidence"
_SITE_RECEIPT_REPR = "receipt_fallback_repr"
_SITE_RECEIPT_CAPTURE = "receipt_capture_defect"
_SITE_FRAME_INSPECTION = "frame_inspection"
_SITE_REPORT_SINK = "report_sink"
_SITE_REPORT_FALLBACK = "report_fallback"
_SITE_DESCRIBE = "describe"
_SITE_DELIVERY_ANNOTATION = "delivery_annotation"
_SITE_DISPATCH_FINALIZATION = "dispatch_finalization"
_SITE_UNSTORED_PUBLICATION = "unstored_publication"

#: Diagnostic journal limits: builder-chosen private defaults (Option B
#: completion contract), not production capacity decisions.  Charged as the
#: UTF-8 bytes of each summary's canonical JSON with every integer at full width.
_JOURNAL_RECORD_BYTES = 1536
_JOURNAL_OWNER_RECORDS = 32
_JOURNAL_OWNER_BYTES = 16384
_JOURNAL_TOTAL_RECORDS = 256
_JOURNAL_TOTAL_BYTES = 131072
#: How long a reporting guard waits for the journal before its record is lost.
_JOURNAL_LOCK_TIMEOUT_S = 0.05
#: Code points kept of each summary text field (longer text is cut around ``...``).
_SPELL_SITE, _SPELL_PHASE, _SPELL_TYPE, _SPELL_ID, _SPELL_SLOT, _SPELL_KIND = 32, 32, 128, 72, 64, 16
#: Counters, occurrence counts and the sequence saturate here.
_SATURATED = (1 << 63) - 1
#: The charged width of every integer field (20 digits), so a growing counter
#: never changes what a record or header is charged.
_CHARGE_INT = 10 ** 19
#: The default association of a record: its recording owner's own outcome.
_OWN = object()


def _bounded_spelling(text: str, limit: int) -> Tuple[str, bool]:
    """``text`` cut deterministically to ``limit`` code points around ``...``, and whether it was cut."""
    if len(text) <= limit:
        return text, False
    keep = limit - 3
    head = (keep + 1) // 2
    return text[:head] + "..." + text[len(text) - (keep - head):], True


def _charge(fields: Dict[str, Any]) -> int:
    """UTF-8 bytes of owned summary fields' canonical JSON, every integer charged at full width."""
    widened = {key: _CHARGE_INT if type(value) is int else value for key, value in fields.items()}
    text = json.dumps(widened, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return len(text.encode("utf-8", "surrogatepass"))


class _JournalUnavailable(Exception):
    """Internal: the journal lock was not acquired in time; the record is lost, never waited for."""


class _Summary:
    """One owned record of contained reporting failures; it references no failure object.

    Keyed in its entry by (site, phase, type, outcome ID): a repeat increments
    ``occurrences`` (saturating) and replaces ``last_id``.  ``first_id``/
    ``last_id`` are ``id()`` values observed at ingestion, meaningful only
    while that object is otherwise known alive.
    """

    __slots__ = (
        "seq", "site", "phase", "type", "interruption", "outcome", "outcome_id",
        "first_id", "last_id", "occurrences", "truncated", "charge",
    )

    def __init__(self, seq: int, fields: Dict[str, Any], caught_id: int, charge: int) -> None:
        self.seq: int = seq
        self.site: str = fields["site"]
        self.phase: str = fields["phase"]
        self.type: str = fields["type"]
        self.interruption: bool = fields["interruption"]
        self.outcome: str = fields["outcome"]
        self.outcome_id: Optional[str] = fields["outcome_id"]
        self.first_id: int = caught_id
        self.last_id: int = caught_id
        self.occurrences: int = 1
        self.truncated: bool = fields["truncated"]
        self.charge: int = charge

    def view(self) -> Dict[str, Any]:
        return {
            "seq": self.seq, "site": self.site, "phase": self.phase, "type": self.type,
            "interruption": self.interruption, "outcome": self.outcome, "outcome_id": self.outcome_id,
            "first_id": self.first_id, "last_id": self.last_id, "occurrences": self.occurrences,
            "truncated": self.truncated, "bytes": self.charge,
        }


class _Completion:
    """Whether one recording owner's operation has completed: set once, never cleared, never locked.

    Created with the owner (``_Recorder.completion``) and shared by its
    journal entry (``_Entry.completion``), so completing is one store that
    needs no journal lock and can never be lost to a busy journal; every
    journal decision taken under the lock (inspection, eviction, release)
    reads it.  It references nothing.
    """

    __slots__ = ("done",)

    def __init__(self) -> None:
        self.done = False


class _Entry:
    """One recording owner's summaries, created with its first stored record.

    ``completion`` is the owner's own completion cell: the entry is
    ``completed`` exactly when its operation has completed, whenever the
    journal is next read.
    """

    __slots__ = ("token", "header", "completion", "lost", "charge", "records", "keys", "newest")

    def __init__(self, token: int, header: Dict[str, Any], charge: int, completion: _Completion) -> None:
        self.token: int = token
        self.header: Dict[str, Any] = header
        self.completion: _Completion = completion
        self.lost: int = 0
        self.charge: int = charge
        self.records: List[_Summary] = []
        self.keys: Dict[Tuple[Any, ...], _Summary] = {}
        self.newest: int = 0

    @property
    def completed(self) -> bool:
        return self.completion.done

    def view(self) -> Dict[str, Any]:
        return {
            **self.header, "state": "completed" if self.completion.done else "active", "lost": self.lost,
            "bytes": self.charge, "records": [record.view() for record in self.records],
        }


class _Recorder:
    """One operation's recording owner: where the reporting failures it contained go (Option B completion).

    Created for each supervisor operation call (a dispatch's lives on its
    ``_Dispatched``), with a correlation fixed from supervisor-owned values:
    operation kind and token, slot, dispatch key and lease ID where there is
    one.  ``about`` is the outcome owner (``_Owner``/``_Attempt``) its records
    concern by default; a record names that outcome only while its ID is in the
    slot's published book (*established*), otherwise ``absent``.  It holds no
    failure object.  ``absorbed``: it contained at least one reporting failure
    (stored or lost); ``lost``: at least one could not be recorded;
    ``completion``: its completion cell (``complete``), shared with its entry.
    """

    __slots__ = (
        "journal", "token", "kind", "slot", "slot_id", "dispatch_key", "lease_id",
        "about", "subject", "absorbed", "lost", "completion",
    )

    def __init__(
        self, journal: "_DiagnosticJournal", kind: str, *, slot: Optional["SlotState"], slot_id: Optional[str],
        dispatch_key: Optional[str], lease_id: Optional[str], about: Any, subject: Any,
    ) -> None:
        self.journal = journal
        self.token = next(journal._tokens)
        self.kind = kind
        self.slot = slot
        self.slot_id = slot_id
        self.dispatch_key = dispatch_key
        self.lease_id = lease_id
        self.about = about
        self.subject = None if subject is None else weakref.ref(subject)
        self.absorbed = False
        self.lost = False
        self.completion = _Completion()

    def absorb(self, site: str, caught: BaseException, *, about: Any = _OWN, phase: Optional[str] = None) -> None:
        """Hand one contained failure to the journal; never raises, renders or reports it again.

        Ingestion observes only ``id(caught)`` and its constant-read type; the
        journal keeps an owned summary and no reference to ``caught``.  A
        failure of recording loses this one record (``lost``), counted where
        the journal can be reached without waiting, and is never recorded.
        """
        self.absorbed = True
        try:
            self.journal._ingest(self, site, caught, about, phase)
        except BaseException:  # recording is never itself reported: this one record is lost
            self.lost = True
            self.journal._count_lost(self)

    def absorb_all(self, captures: Captures, *, about: Any = _OWN, phase: Optional[str] = None) -> None:
        """``absorb`` the captures an inner renderer returned, in the order they were caught."""
        if not captures:
            return
        try:
            for site, caught in captures:
                self.absorb(site, caught, about=about, phase=phase)
        except BaseException:  # as ``absorb``: lost, never reported
            self.lost = True

    @property
    def completed(self) -> bool:
        return self.completion.done

    def complete(self) -> None:
        """The operation writes no more as itself: its entry becomes eviction-eligible (never released).

        One store into the owner's completion cell, which its journal entry
        shares: no lock is taken or waited for, so completion is never lost
        to a busy journal, and calling it again changes nothing.
        """
        self.completion.done = True

    def phase(self) -> str:
        """The dispatch's own phase while it lives, otherwise the operation kind."""
        subject = None if self.subject is None else self.subject()
        phase = None if subject is None else subject.phase
        return phase if type(phase) is str else self.kind

    def outcome_of(self, about: Any) -> Optional[str]:
        """The established outcome ID a record concerns, or ``None`` (absent); never invents one."""
        owner = self.about if about is _OWN else about
        outcome_id = None if owner is None else owner.outcome_id
        slot = self.slot
        if type(outcome_id) is str and slot is not None and outcome_id in slot.outcomes.records:
            return outcome_id
        return None

    def concerning(self, about: Any) -> "_Concerning":
        """This same owner, its records concerning ``about`` by default (one entry, one ``absorbed``)."""
        return _Concerning(self, about)


class _Concerning:
    """A recording owner seen through another default association; it forwards, it owns nothing."""

    __slots__ = ("recorder", "about")

    def __init__(self, recorder: _Recorder, about: Any) -> None:
        self.recorder = recorder
        self.about = about

    def absorb(self, site: str, caught: BaseException, *, about: Any = _OWN, phase: Optional[str] = None) -> None:
        self.recorder.absorb(site, caught, about=self.about if about is _OWN else about, phase=phase)

    def absorb_all(self, captures: Captures, *, about: Any = _OWN, phase: Optional[str] = None) -> None:
        self.recorder.absorb_all(captures, about=self.about if about is _OWN else about, phase=phase)


class _DiagnosticJournal:
    """The supervisor's bounded, process-local store of contained reporting failures (Option B completion).

    Persistent records are owned summaries (``_Summary``) grouped by recording
    owner (``_Entry``): constant site, phase, constant-read type, outcome
    association, ingestion-time identities and a saturating occurrence count;
    never the failure object, its traceback, context, cause or frames, and
    no transported exception is ever mutated to make room.  The limits are
    charged in canonical-JSON UTF-8 bytes of the summaries (integers at full
    width): they bound retained summary content, not heap, RSS or transient
    allocation.  A new record over its owner's limits is lost and counted;
    over the journal's, the oldest completed entries are evicted first and
    active ones never are.  Every change is all or nothing: what it needs is
    made before anything changes, so a store, loss, eviction or release that
    fails (an allocation, say) leaves records, indexes, counts and charges
    exactly consistent, and a failed store is only ever lost (counted, as
    any lost record, when the lock is free) - never also kept.  The lock is
    never waited on for longer than ``_JOURNAL_LOCK_TIMEOUT_S`` by a
    reporting guard, and completion never takes it (``_Completion``).  It
    stays a plain lock - a reporting guard that re-enters the journal on the
    thread holding it waits out that bound and is refused, never let in -
    and is held only through ``holding_within``, so no interruption leaves
    it held.
    Nothing here is durable, caller-visible, an outcome, an obligation or
    an authority; ``shutdown``, ``reset`` and ``acknowledge`` neither read
    nor release it.
    """

    def __init__(
        self, *, record_bytes: int = _JOURNAL_RECORD_BYTES, owner_records: int = _JOURNAL_OWNER_RECORDS,
        owner_bytes: int = _JOURNAL_OWNER_BYTES, total_records: int = _JOURNAL_TOTAL_RECORDS,
        total_bytes: int = _JOURNAL_TOTAL_BYTES,
    ) -> None:
        limits = {
            "record_bytes": record_bytes, "owner_records": owner_records, "owner_bytes": owner_bytes,
            "total_records": total_records, "total_bytes": total_bytes,
        }
        for name, value in limits.items():
            if type(value) is not int or value < 1:
                raise ValueError(f"journal limit {name} must be a positive int")
        self.limits = limits
        self.nonce = secrets.token_hex(8)
        self._lock = _thread.allocate_lock()
        self._tokens = itertools.count(1)
        self._entries: Dict[int, _Entry] = {}
        self._seq = 0
        self._records = 0
        self._bytes = 0
        self._counters: Dict[str, int] = dict.fromkeys((
            "lost_owner_budget", "lost_aggregate_budget", "lost_record_ceiling", "lost_unavailable",
            "evicted_entries", "evicted_records", "released_entries", "released_records",
        ), 0)

    def owner(
        self, kind: str, *, slot: Optional["SlotState"] = None, slot_id: Optional[str] = None,
        dispatch_key: Optional[str] = None, lease_id: Optional[str] = None, about: Any = None, subject: Any = None,
    ) -> _Recorder:
        """A new recording owner for one operation; no entry exists until its first record."""
        return _Recorder(
            self, kind, slot=slot, slot_id=slot_id, dispatch_key=dispatch_key, lease_id=lease_id,
            about=about, subject=subject,
        )

    # ── ingestion (always contained by ``_Recorder.absorb``) ──

    def _ingest(self, recorder: _Recorder, site: str, caught: BaseException, about: Any, phase: Optional[str]) -> None:
        caught_id = id(caught)
        # Constant-read type metadata; a failure while recording only spells it unavailable.
        spelled, _ = _captured_type_identity(caught)
        interruption = not issubclass(type(caught), Exception)
        outcome_id = recorder.outcome_of(about)
        site_text, cut_site = _bounded_spelling(site, _SPELL_SITE)
        phase_text, cut_phase = _bounded_spelling(recorder.phase() if phase is None else owned_text(phase), _SPELL_PHASE)
        type_text, cut_type = _bounded_spelling(spelled, _SPELL_TYPE)
        id_text, cut_id = (None, False) if outcome_id is None else _bounded_spelling(outcome_id, _SPELL_ID)
        fields: Dict[str, Any] = {
            "seq": 0, "site": site_text, "phase": phase_text, "type": type_text, "interruption": interruption,
            "outcome": "absent" if id_text is None else "established", "outcome_id": id_text,
            "first_id": 0, "last_id": 0, "occurrences": 0, "truncated": cut_site or cut_phase or cut_type or cut_id,
            "bytes": 0,
        }
        charge = _charge(fields)
        header, header_charge = self._header(recorder)
        stored, _ = holding_within(
            self._lock, _JOURNAL_LOCK_TIMEOUT_S, self._store,
            recorder, (site_text, phase_text, type_text, id_text), fields, charge, header, header_charge, caught_id,
        )
        if not stored:
            raise _JournalUnavailable()

    @staticmethod
    def _header(recorder: _Recorder) -> Tuple[Dict[str, Any], int]:
        """An entry's owned correlation header and its charge (state and lost charged at full width)."""
        cut = False

        def spelled(value: Optional[str], limit: int) -> Optional[str]:
            nonlocal cut
            if value is None:
                return None
            text, was_cut = _bounded_spelling(owned_text(value), limit)
            cut = cut or was_cut
            return text

        header: Dict[str, Any] = {
            "token": recorder.token, "kind": spelled(recorder.kind, _SPELL_KIND),
            "slot_id": spelled(recorder.slot_id, _SPELL_SLOT),
            "dispatch_key": spelled(recorder.dispatch_key, _SPELL_ID),
            "lease_id": spelled(recorder.lease_id, _SPELL_ID),
        }
        header["truncated"] = cut
        return header, _charge({**header, "state": "completed", "lost": 0, "bytes": 0})

    def _store(
        self, recorder: _Recorder, key: Tuple[Any, ...], fields: Dict[str, Any], charge: int,
        header: Dict[str, Any], header_charge: int, caught_id: int,
    ) -> None:
        """Under the lock: count a repeat, or add a record within the owner and journal limits.

        All or nothing.  Every object, count, charge and sequence value the
        change needs is made first; then the only steps that can still fail
        are the two index insertions of a record into an existing entry, and
        the second undoes the first; the rest are stores of values already
        made.  A new owner's entry is built whole (header, first record, both
        indexes, charge) before one insertion publishes it.  A store that
        fails therefore leaves the journal as it was (completed entries it
        evicted to make room are themselves fully accounted for), and the
        sequence advances only for a record that is stored.
        """
        token = recorder.token
        entry = self._entries.get(token)
        if entry is not None:
            found = entry.keys.get(key)
            if found is not None:
                occurrences = found.occurrences + 1 if found.occurrences < _SATURATED else _SATURATED
                found.occurrences = occurrences
                found.last_id = caught_id
                return
        if charge > self.limits["record_bytes"]:
            self._lose(recorder, entry, "lost_record_ceiling")
            return
        added = charge if entry is not None else charge + header_charge
        owner_records = 0 if entry is None else len(entry.records)
        owner_bytes = 0 if entry is None else entry.charge
        if owner_records + 1 > self.limits["owner_records"] or owner_bytes + added > self.limits["owner_bytes"]:
            self._lose(recorder, entry, "lost_owner_budget")
            return
        seq = self._seq + 1 if self._seq < _SATURATED else _SATURATED
        record = _Summary(seq, fields, caught_id, charge)
        fresh: Optional[_Entry] = None
        if entry is None:
            fresh = _Entry(token, header, added, recorder.completion)
            fresh.keys[key] = record
            fresh.records.append(record)
            fresh.newest = seq
        while not self._fits(added) and self._evict(keep=token):
            pass
        if not self._fits(added):
            self._lose(recorder, entry, "lost_aggregate_budget")
            return
        records = self._records + 1
        total = self._bytes + added
        if entry is None:
            self._entries[token] = fresh
        else:
            charged = entry.charge + charge
            entry.keys[key] = record
            try:
                entry.records.append(record)
            except BaseException:
                del entry.keys[key]
                raise
            entry.charge = charged
            entry.newest = seq
        self._seq = seq
        self._records = records
        self._bytes = total

    def _fits(self, added: int) -> bool:
        return (self._records + 1 <= self.limits["total_records"]
                and self._bytes + added <= self.limits["total_bytes"])

    def _evict(self, *, keep: int) -> bool:
        """Drop the oldest completed entry other than ``keep``; ``False`` when there is none."""
        victim = next((entry for token, entry in self._entries.items() if entry.completed and token != keep), None)
        if victim is None:
            return False
        self._drop(victim, "evicted_entries", "evicted_records")
        return True

    def _drop(self, entry: _Entry, entries_counter: str, records_counter: str) -> None:
        """Remove ``entry`` with exactly its own records and charge, counted, in one step."""
        count = len(entry.records)
        records = self._records - count
        total = self._bytes - entry.charge
        dropped_entries = self._bumped(entries_counter, 1)
        dropped_records = self._bumped(records_counter, count)
        del self._entries[entry.token]
        self._records = records
        self._bytes = total
        self._counters[entries_counter] = dropped_entries
        self._counters[records_counter] = dropped_records

    def _lose(self, recorder: _Recorder, entry: Optional[_Entry], counter: str) -> None:
        """Count one record lost to a limit, in one step."""
        counted = self._bumped(counter, 1)
        lost = 0 if entry is None else min(entry.lost + 1, _SATURATED)
        self._counters[counter] = counted
        if entry is not None:
            entry.lost = lost
        recorder.lost = True

    def _bumped(self, counter: str, by: int) -> int:
        """``counter`` advanced by ``by``, saturating; made, not stored."""
        return min(self._counters[counter] + by, _SATURATED)

    def _count_lost(self, recorder: _Recorder) -> None:
        """After a failed ingestion: count it only if the journal is free now; never waits, never raises."""
        try:
            holding_within(self._lock, 0, self._count_unavailable, recorder)
        except BaseException:  # recording failure is never reported
            pass

    def _count_unavailable(self, recorder: _Recorder) -> None:
        """``_count_lost`` under the lock."""
        entry = self._entries.get(recorder.token)
        counted = self._bumped("lost_unavailable", 1)
        lost = 0 if entry is None else min(entry.lost + 1, _SATURATED)
        self._counters["lost_unavailable"] = counted
        if entry is not None:
            entry.lost = lost

    # ── inspection and release (private; never called from a reporting guard) ──

    def _locked(self, fn: Callable[..., Any], *args: Any) -> Any:
        held, result = holding_within(self._lock, 5.0, fn, *args)
        if not held:
            raise RuntimeError("the diagnostic journal is unavailable")
        return result

    def snapshot(self, token: Optional[int] = None) -> Dict[str, Any]:
        """A detached copy (plain owned data) of the journal, or of one owner's entry; reading never releases."""
        return self._locked(self._snapshot, token)

    def _snapshot(self, token: Optional[int]) -> Dict[str, Any]:
        return {
            "journal": self.nonce, "limits": dict(self.limits),
            "totals": {
                "entries": len(self._entries), "records": self._records, "bytes": self._bytes,
                "sequence": self._seq,
            },
            "counters": dict(self._counters),
            "entries": [entry.view() for entry in self._entries.values() if token is None or entry.token == token],
        }

    def named(self, recorder: _Recorder) -> str:
        """``describe`` text of one owner's summaries: ``(site, type, occurrences)`` and losses, owned."""
        held, found = holding_within(self._lock, _JOURNAL_LOCK_TIMEOUT_S, self._named_records, recorder)
        if not held or found is None:
            return "<diagnostic journal unavailable>"
        named, lost = found
        return f"{named!r} (journal {self.nonce} owner {recorder.token}, lost {lost}, unrecorded {recorder.lost})"

    def _named_records(self, recorder: _Recorder) -> Tuple[List[Tuple[Any, Any, Any]], int]:
        entry = self._entries.get(recorder.token)
        named = [] if entry is None else [(record.site, record.type, record.occurrences) for record in entry.records]
        return named, 0 if entry is None else entry.lost

    def release(self, through_seq: Optional[int] = None) -> int:
        """Drop completed entries (all, or those whose newest record seq <= ``through_seq``); returns how many.

        Active entries are never released.  Records are sequenced at their
        first occurrence.  Each entry is released whole (``_drop``).
        Releasing never touches an outcome, obligation, authority,
        ``_finalizations`` or delivery.
        """
        if through_seq is not None and type(through_seq) is not int:
            raise TypeError("through_seq must be an int or None")
        return self._locked(self._release_through, through_seq)

    def _release_through(self, through_seq: Optional[int]) -> int:
        victims = [
            entry for entry in self._entries.values()
            if entry.completed and (through_seq is None or entry.newest <= through_seq)
        ]
        for entry in victims:
            self._drop(entry, "released_entries", "released_records")
        return len(victims)


def _delivery_exception(exc: BaseException, recorder: _Recorder, *, about: Any = _OWN) -> str:
    """Supplemental exception text; even a failed rendering fallback is not a new outcome.

    What the inner renderer contained comes back with its text and goes to
    ``recorder`` (never rendered again); a failure that escaped it is this
    guard's own.
    """
    try:
        text, captured = _captured_exception_text(exc)
        recorder.absorb_all(captured, about=about)
        return text
    except BaseException as absorbed:
        recorder.absorb(_SITE_DELIVERY_EXCEPTION, absorbed, about=about)
        return "<exception diagnostic unavailable>"


def _delivery_repr(value: Any, recorder: _Recorder, *, about: Any = _OWN) -> str:
    """An owned diagnostic spelling, never another delivery or cleanup boundary."""
    try:
        return owned_text(repr(value))
    except BaseException as absorbed:
        recorder.absorb(_SITE_DELIVERY_REPR, absorbed, about=about)
        return "<outcome diagnostic unavailable>"


def _told(detail: str, failures: Sequence[Tuple[str, BaseException]], recorder: _Recorder) -> str:
    """``detail`` followed by every failure while finishing the operation: none is ever left out."""
    told = [detail] if detail else []
    told.extend(f"{what}: {_delivery_exception(failed, recorder)}" for what, failed in failures)
    return "; ".join(told)


def _recorded_text(exc: BaseException, recorder: _Recorder, *, about: Any = _OWN) -> str:
    """``exception_text`` with what its guards contained handed to ``recorder`` (no text dropped or changed)."""
    text, captured = _captured_exception_text(exc)
    recorder.absorb_all(captured, about=about)
    return text


def _recorded_evidence(exc: BaseException, recorder: _Recorder, *, about: Any = _OWN) -> Dict[str, str]:
    """``exception_evidence`` with what its guards contained handed to ``recorder``."""
    evidence, captured = _captured_exception_evidence(exc)
    recorder.absorb_all(captured, about=about)
    return evidence


def _recorded_number(value: Any, recorder: _Recorder, *, about: Any = _OWN) -> Dict[str, Any]:
    """``number_evidence`` with what its guards contained handed to ``recorder``."""
    evidence, captured = _captured_number_evidence(value)
    recorder.absorb_all(captured, about=about)
    return evidence


def _recorded_type_name(value: Any, recorder: _Recorder, *, about: Any = _OWN) -> str:
    """``type_name`` with what its guard contained handed to ``recorder``."""
    name, captured = _captured_type_name(value)
    recorder.absorb_all(captured, about=about)
    return name


#: A finishing failure's ``finalization`` step (M2), from the constant the
#: finish records it under.  Only the two finishing steps have a token; the
#: finish's other failures (a sink copy, a drain, the settle) stay told in
#: ``detail`` - the field's vocabulary is closed.
_FINALIZATION_STEPS = {
    COMMAND_NOT_CLOSED: "command_close",
    AUTHORITY_NOT_RELEASED: "authority_release",
}


def _finalization_entries(
    failures: Sequence[Tuple[str, BaseException]], recorder: _Recorder,
) -> List[Dict[str, Any]]:
    """The ordered finishing-step failures of one finish (M2); ``[]`` when none is a step.

    A close or release that raised is ``may_have_applied``: ordinary VFS offers
    no way to prove it did nothing, so the outcome never claims ``not_applied``
    without such a proof.  Its errno (an ``OSError``'s, retained as an integer)
    is carried in the entry; the step's own ``detail`` text stays the account
    in words.
    """
    entries: List[Dict[str, Any]] = []
    seen: List[str] = []
    for what, failure in failures:
        step = _FINALIZATION_STEPS.get(what)
        # A step is told once, in execution order (the contract's closed shape).
        if step is None or step in seen:
            continue
        seen.append(step)
        try:
            number = failure.errno if isinstance(failure, OSError) else None
            if number is not None:
                # The integer value, not a producer's formatting/comparison hooks.
                number = int.__int__(number)
                _errno_token(number)
        except BaseException as absorbed:
            # Supplemental metadata cannot replace a finishing failure.
            recorder.absorb(_SITE_DISPATCH_FINALIZATION, absorbed, phase="finalization")
            number = None
        entries.append({
            "step": step,
            "outcome": "may_have_applied",
            "error": _recorded_type_name(failure, recorder),
            "errno": _errno_record(number),
        })
    return entries


def _completed_block(
    returncode: Optional[int], output_bytes: int, timed_out: bool,
) -> Dict[str, Any]:
    """The payload's actual completion (M2-D2): exit status, capped bytes written, timeout.

    Never its ``tail``: a partial's evidence must not persist payload output.
    """
    return {"returncode": returncode, "output_bytes": output_bytes, "timed_out": timed_out}


#: ``flock`` answers meaning "this filesystem cannot lock a directory at all".
#: Inside an evidence route they refuse (``route_lock_unsupported``): an owner
#: that could not lock its own root there either would be indistinguishable
#: from free ground.
_DIRECTORY_LOCK_UNSUPPORTED = frozenset({errno.ENOLCK, errno.ENOSYS, errno.EOPNOTSUPP})

#: ``flock`` answers meaning another open description holds a conflicting lock.
_DIRECTORY_LOCK_BUSY = frozenset({errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES})

#: Pauses between the nonblocking ``LOCK_SH`` attempts on a directory entering
#: an evidence route (five attempts over about 0.75 s), then ``route_contended``.
#: Transient contention passes; a holder that keeps its lock refuses, whoever
#: it is - a live authority, or ``systemd-tmpfiles --clean`` working on the
#: directory for an hour.  The holder is never identified and never admitted.
ROUTE_LOCK_BACKOFF_S: Tuple[float, ...] = (0.05, 0.1, 0.2, 0.4)

#: Most directories an evidence route, or the chain above its root, may hold.
_ROUTE_DEPTH_LIMIT = 256

#: Detail prefix of every typed evidence-route refusal, after the
#: ``"payload log refused: "`` prefix of the dispatch receipt.
EVIDENCE_ROUTE_REFUSED = "evidence route refused: "

#: ``open(O_TMPFILE)`` failures that mean "this filesystem cannot create an
#: unnamed inode" (``EOPNOTSUPP`` from 9p/DrvFS WSL drive mounts and other
#: filesystems without it, ``EISDIR`` from a kernel without the flag, ``EINVAL``
#: from a filesystem that rejects it).  Any other error is an ordinary failure.
_UNNAMED_INODE_UNSUPPORTED = frozenset({errno.EOPNOTSUPP, errno.EISDIR, errno.EINVAL})

#: Detail prefix of the typed refusal for bounded-log storage without unnamed
#: inodes, after the ``"payload log refused: "`` prefix of the dispatch receipt.
UNSHARED_WRITER_REFUSED = "unshared writer unavailable: "


class UnsharedWriterUnavailable(SlotIdentityRefused):
    """Bounded-log evidence refused: its storage cannot hold an unshared writer.

    Evidence bytes are written only to an unnamed ``O_TMPFILE`` inode, which no
    other process can open or link by name while the payload streams into it.
    A filesystem without unnamed inodes (WSL drive mounts such as ``/mnt/c``
    included) gets no named writable substitute: the dispatch is refused before
    the payload starts and before any directory or file is created on the
    route.  ``pre_effect`` is ``False`` only if directories this operation
    created on the route are left behind (a filesystem change beneath a
    directory that had just been created; ``created`` names them), and the
    detail then says so instead of claiming that nothing was created.

    With nothing created the receipt is the refusal, unchanged
    (``isolation_unproven``, this detail).  After a created directory it is a
    ``BoundedPayloadPartial`` whose effects record (``effects()``, kind
    ``unshared_writer_unavailable``) names each directory with its identity.
    """

    def __init__(
        self, log_file: Path, cause: OSError, created: Sequence[RouteEffect] = (), phase: str = "pre_writer",
    ) -> None:
        self.log_file = log_file
        self.errno = cause.errno
        self.phase = phase
        self.route_created = tuple(created)
        self.created = tuple(effect.path for effect in self.route_created)
        self.pre_effect = not self.created
        effect = (
            "nothing was created and the payload was not started"
            if self.pre_effect else
            "the payload was not started; directories this operation created on the "
            f"route are left in place: {', '.join(self.created)}"
        )
        super().__init__(
            f"{UNSHARED_WRITER_REFUSED}{log_file}: its filesystem cannot create an unnamed "
            f"(O_TMPFILE) inode ({errno.errorcode.get(cause.errno, cause.errno)}: "
            f"{cause.strerror or cause}); bounded-log evidence is never written to a named "
            f"temporary; {effect}"
        )

    def effects(self) -> Dict[str, Any]:
        """The effects record (``validate_route_effects``) of this refusal."""
        return _effects_record(
            "unshared_writer_unavailable", self.phase, payload_started=False,
            created=self.route_created, cause_errno=self.errno,
        )


class _NoUnnamedInode(Exception):
    """Internal: the directory's filesystem cannot create an unnamed inode."""

    def __init__(self, cause: OSError) -> None:
        super().__init__(str(cause))
        self.cause = cause


def _unnamed_inode(parent: int) -> int:
    """A writable inode with no name on ``parent``'s filesystem, never a named one."""
    try:
        return os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=parent)
    except OSError as exc:
        if exc.errno in _UNNAMED_INODE_UNSUPPORTED:
            raise _NoUnnamedInode(exc) from exc
        raise


def _errno_name(number: int) -> str:
    """The canonical name of an errno (95 is ``EOPNOTSUPP``, whatever Python prints)."""
    return "EOPNOTSUPP" if number == errno.EOPNOTSUPP else errno.errorcode.get(number, "E?")


def _errno_token(number: Optional[int]) -> str:
    """One canonical spelling of an errno: its name and its number (95 is ``EOPNOTSUPP/95``)."""
    if number is None:
        return "-"
    return f"{_errno_name(number)}/{number}"


def _errno_record(number: Optional[int]) -> Optional[Dict[str, Any]]:
    """An errno as an effects-record field: ``{"name", "number"}`` or ``None``."""
    return None if number is None else {"name": _errno_name(number), "number": number}


def _uncertainty(cause: str, subject: str, number: Optional[int] = None) -> Dict[str, Any]:
    """One entry of an effects record's ``uncertain`` list."""
    return {"cause": cause, "subject": subject, "errno": _errno_record(number)}


@dataclass(frozen=True)
class RouteEffect:
    """Something an evidence route operation left on the filesystem.

    ``kind`` is ``"directory"`` (created on the route), ``"staging_name"`` or
    ``"final_name"`` (a name linked to the written inode).  ``path`` is the
    route spelling it was made under, which is where it is only while nothing
    moved; ``directory`` is the identity of the directory it was made in and
    ``identity`` that of the object itself (``None`` when it was not observed).
    """

    kind: str
    path: str
    directory: Tuple[int, int]
    identity: Optional[Tuple[int, int]]

    def __str__(self) -> str:
        made = "not observed" if self.identity is None else f"{self.identity[0]}:{self.identity[1]}"
        return (
            f"{self.kind.replace('_', ' ')} {self.path} (inode {made}, "
            f"made in directory {self.directory[0]}:{self.directory[1]})"
        )

    def to_dict(self) -> Dict[str, Any]:
        """This effect as an effects-record entry."""
        return {
            "kind": self.kind,
            "path": self.path,
            "directory": list(self.directory),
            "identity": None if self.identity is None else list(self.identity),
        }


def _effects_record(
    kind: str, phase: str, *, payload_started: bool,
    created: Sequence[RouteEffect] = (), surviving: Sequence[RouteEffect] = (),
    removed: Sequence[RouteEffect] = (), cleanup: Sequence[Dict[str, Any]] = (),
    cause: Optional[str] = None, cause_errno: Optional[int] = None,
) -> Dict[str, Any]:
    """The effects record (D2, ``validate_route_effects``) of one stopped bounded-log operation.

    ``uncertain`` holds the cleanup outcomes the operation recorded, then
    every object it made but never observed, then - when the route was
    found relocated - every object it made on that route: its spelling is
    not where it is.
    """
    left = (*created, *surviving)
    uncertain = [dict(entry) for entry in cleanup]
    uncertain += [_uncertainty("identity_unobserved", effect.path) for effect in left if effect.identity is None]
    if kind == "route_relocated":
        uncertain += [_uncertainty("path_relocated", effect.path) for effect in left]
    return {
        "kind": kind,
        "phase": phase,
        "pre_effect": not (payload_started or created or surviving or removed),
        "payload_started": payload_started,
        "cause": cause,
        "errno": _errno_record(cause_errno),
        "created": [effect.to_dict() for effect in created],
        "surviving": [effect.to_dict() for effect in surviving],
        "removed": [effect.to_dict() for effect in removed],
        "uncertain": uncertain,
    }


class EvidenceRouteRefused(SlotIdentityRefused):
    """A bounded-log evidence route refused, with what it had already done.

    Its receipt is a ``WorkerRefusal`` with reason ``evidence_route_refused``
    when the operation had no effect at all, and a ``BoundedPayloadPartial``
    otherwise; both carry ``effects()`` (the structured record) and, as
    detail, ``"payload log refused: "`` + ``EVIDENCE_ROUTE_REFUSED`` +
    ``"<kind> [phase=<phase>...] <log path>: <reason>; <outcome>"``.  The
    attributes carry the same record for in-process consumers:

    ``kind``
        what refused (``evidence_root_undeclared``, ``evidence_root_inadmissible``,
        ``route_outside_evidence_root``, ``route_in_worker_pool``,
        ``route_recorded_owner``, ``route_contended``, ``route_lock_unsupported``,
        ``route_not_lockable``, ``route_relocated``, ``route_mount_crossing``,
        ``route_ownership_unknown``, ``route_unverifiable``, ``route_io_error``).
    ``phase``
        where: ``declaration``, ``admission``, ``open``, ``pre_probe``,
        ``pre_mkdir``, ``post_mkdir``, ``pre_writer``, ``pre_payload``,
        ``payload``, ``pre_link``, ``link``, ``post_link``, ``replace``,
        ``post_replace``.
    ``created`` / ``surviving`` / ``removed``
        every directory this operation created, every name it linked that
        is still there, and every name it removed by name - only ever the
        staging name, after the guarded ``renameat2`` itself failed.  A refusal never
        removes anything.
    ``uncertain``
        what the operation cannot vouch for (``validate_route_effects``).
    ``pre_effect``
        ``True`` only when nothing happened: the payload was not started and
        nothing was created, linked or removed.
    ``payload_started``
        whether the payload command was launched.
    ``cause`` / ``errno``
        a sub-reason token (root admissibility) and the errno, when one applies.
    ``published``
        ``(log identity, verified_at_utc)`` when the operation stopped after
        its publication - the ``post_replace`` judgment had completed - and
        ``None`` otherwise.  The final name is then in ``surviving`` with the
        written identity: a later failure never erases a publication.
    """

    def __init__(
        self, kind: str, subject: Union[str, os.PathLike[str]], reason: str, *, phase: str,
        created: Sequence[RouteEffect] = (), surviving: Sequence[RouteEffect] = (),
        removed: Sequence[RouteEffect] = (), cleanup: Sequence[Dict[str, Any]] = (),
        cause: Optional[str] = None, cause_errno: Optional[int] = None,
        payload_started: bool = False,
        published: Optional[Tuple[Tuple[int, int], str]] = None,
    ) -> None:
        self.kind = kind
        self.subject = os.fspath(subject)
        self.reason = reason
        self.phase = phase
        self.created = tuple(created)
        self.surviving = tuple(surviving)
        self.removed = tuple(removed)
        self.cause = cause
        self.errno = cause_errno
        self.payload_started = payload_started
        self.published = published
        self._record = _effects_record(
            kind, phase, payload_started=payload_started, created=self.created,
            surviving=self.surviving, removed=self.removed, cleanup=cleanup,
            cause=cause, cause_errno=cause_errno,
        )
        self.uncertain = tuple(self._record["uncertain"])
        self.pre_effect = self._record["pre_effect"]
        header = f"{kind} [phase={phase}"
        if cause is not None:
            header += f" cause={cause}"
        if cause_errno is not None:
            header += f" errno={_errno_token(cause_errno)}"
        header += "]"
        if phase == "declaration":
            outcome = "nothing was created"
        else:
            parts = ["the payload ran" if payload_started else "the payload was not started"]
            if published is not None:
                (device, inode), verified_at = published
                parts.append(
                    f"the log was published: inode {device}:{inode} passed its final judgment at {verified_at}"
                )
            left = (*self.created, *self.surviving)
            if left:
                parts.append("left in place, never removed: " + "; ".join(str(effect) for effect in left))
            if self.removed:
                parts.append(
                    "removed by name; the kernel did not condition removal on inode identity: "
                    + "; ".join(str(effect) for effect in self.removed)
                )
            if self.uncertain:
                parts.append(
                    "uncertain: " + "; ".join(f"{entry['cause']} {entry['subject']}" for entry in self.uncertain)
                )
            if not (left or self.removed or self.uncertain):
                parts.append("this operation left nothing on the route")
            outcome = "; ".join(parts)
        super().__init__(f"{EVIDENCE_ROUTE_REFUSED}{header} {self.subject}: {reason}; {outcome}")

    def effects(self) -> Dict[str, Any]:
        """The effects record (``validate_route_effects``) of this refusal."""
        return copy.deepcopy(self._record)


def _lock_shared(fd: int) -> Optional[Tuple[str, int, str]]:
    """``LOCK_SH|LOCK_NB`` with the bounded retry; ``None`` once held.

    Otherwise ``(kind, errno, reason)``: a conflict that persisted, a
    filesystem that cannot lock directories, or any other lock failure.  No
    answer is ever turned into admission without the lock.
    """
    pauses = (*ROUTE_LOCK_BACKOFF_S, None)
    for pause in pauses:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return None
        except OSError as exc:
            if exc.errno in _DIRECTORY_LOCK_BUSY:
                if pause is not None:
                    time.sleep(pause)
                    continue
                return (
                    "route_contended", exc.errno,
                    f"a conflicting lock persisted through {len(pauses)} attempts over "
                    f"{sum(ROUTE_LOCK_BACKOFF_S):.2f} s; its holder is not identified and "
                    "is treated as an owner",
                )
            if exc.errno in _DIRECTORY_LOCK_UNSUPPORTED:
                return (
                    "route_lock_unsupported", exc.errno,
                    "the filesystem cannot lock it, so an owner holding it cannot be excluded",
                )
            return ("route_not_lockable", exc.errno, f"it cannot be locked: {exc.strerror or exc}")
    raise AssertionError("unreachable")


def _mount_id(fd: int) -> int:
    """The mount an open descriptor was reached through (``/proc/self/fdinfo``)."""
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise OSError(errno.ENODATA, f"descriptor {fd} reports no mount")


def _holds_pool_metadata(fd: int) -> bool:
    """Whether the held directory is a worker pool (it holds the identity-metadata directory)."""
    try:
        os.stat(META_DIRNAME, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _root_inadmissibility(st: os.stat_result) -> Optional[Tuple[str, str]]:
    """``(cause, reason)`` when a held evidence root may not hold trusted evidence."""
    if not stat.S_ISDIR(st.st_mode):
        return "not_a_directory", "the evidence root is not a directory"
    if st.st_uid != os.geteuid():
        return "not_owned", f"the evidence root is owned by uid {st.st_uid}, not uid {os.geteuid()}"
    if st.st_mode & 0o022:
        return (
            "group_or_other_writable",
            f"the evidence root's mode {oct(stat.S_IMODE(st.st_mode))} lets another principal write into it",
        )
    return None


def _broker_root_inadmissibility(st: os.stat_result, attested_identity: Optional[List[int]]) -> Optional[Tuple[str, str]]:
    """The cell-mode evidence-root judgment: the broker-attested store object.

    Exclusivity of the parent-write right is the mechanism.  Ownership of the
    root is attested by the broker, which judges true uids in the init user
    namespace (inside the owner's user namespace the storage principal's uid
    is unmapped); the owner binds the held root to the attested identity and
    judges the mode locally.  The legacy euid-ownership rule is the non-cell
    posture and is not applied to a store the owner cannot own by design.
    """
    if not stat.S_ISDIR(st.st_mode):
        return "not_a_directory", "the evidence root is not a directory"
    if attested_identity is None or [st.st_dev, st.st_ino] != list(attested_identity):
        return (
            "not_attested",
            f"the evidence root {st.st_dev}:{st.st_ino} is not the broker-attested store object "
            f"{attested_identity}",
        )
    if st.st_mode & 0o022:
        return (
            "group_or_other_writable",
            f"the evidence root's mode {oct(stat.S_IMODE(st.st_mode))} lets another principal write into it",
        )
    return None


#: The seals a bounded-log writer carries into the broker: no further write,
#: shrink, grow or reseal after the handoff (the sealed-output handoff).
_BROKER_SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


class _BrokerGuard:
    """No-op guard for broker-mode routes: exclusivity replaces observation.

    The Landlock threads, inotify self-move latch and held-initial compare
    exist to narrow a same-user name race.  In a cell the broker is the sole
    writer of protected names, so there is no racer to observe or confine;
    the mutation methods are never called on this path (publication goes
    through the broker), and calling one is a programming error.
    """

    def watch(self, directory: int) -> None:
        pass

    def watch_ancestor(self, directory: int) -> bool:
        return False

    def check(self) -> None:
        pass

    def close(self) -> None:
        pass

    def open_unnamed(self, *args: Any) -> None:
        raise AssertionError("broker-mode routes never open unnamed inodes through the guard")

    def mkdir(self, *args: Any) -> None:
        raise AssertionError("broker-mode routes create directories through the broker")

    def link(self, *args: Any) -> None:
        raise AssertionError("broker-mode routes publish through the broker")

    def replace(self, *args: Any) -> None:
        raise AssertionError("broker-mode routes publish through the broker")

    def unlink(self, *args: Any) -> None:
        raise AssertionError("broker-mode routes clean staging through the broker")


@dataclass(frozen=True)
class _HeldDirectory:
    """A directory held by descriptor, with the entry name and spelling it was reached by."""

    name: str
    path: str
    fd: int
    identity: Tuple[int, int]  # (st_dev, st_ino)
    owner_key: Tuple[str, int]  # (filesystem id, st_ino): the form identity records use


def _held_directory(name: str, path: str, fd: int) -> _HeldDirectory:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, f"{path} is not a directory")
    return _HeldDirectory(name, path, fd, (st.st_dev, st.st_ino), (_fsid_of_fd(fd), st.st_ino))


class _EvidenceRoot:
    """The operator-declared evidence root, held from declaration to ``shutdown()``.

    ``above`` holds every directory from ``/`` down to the root's parent by
    ``O_PATH`` descriptor and records the name each was reached by; none is
    ever locked.  ``root`` holds the root itself, readable.  ``mount`` is the
    mount every directory of an evidence route must share with the root.
    The declared root's descriptors are custody ``entries`` of its own
    ``custody`` root (in ``above`` + ``root`` order): released once each at
    ``shutdown()``, never by number.  An operation's copy owns none of its
    own; its entries are the operation's.
    """

    def __init__(self, spelling: str, above: Tuple[_HeldDirectory, ...], root: _HeldDirectory, mount: int,
                 *, entries: Tuple[CustodyEntry, ...] = (), custody: Optional[CustodyRoot] = None):
        self.spelling = spelling
        self.above = above
        self.root = root
        self.mount = mount
        self.entries = entries
        self.custody = custody

    def descriptors(self) -> List[int]:
        return [held.fd for held in (*self.above, self.root)]

    def duplicate(self, custody: CustodyRoot) -> "_EvidenceRoot":
        """A copy whose descriptors are registered in ``custody`` (one operation's view).

        Each copy is one ``F_DUPFD_CLOEXEC`` duplicate at fd 3 or above of a
        declared descriptor that still names what it was acquired as, taken
        straight into ``custody``.  A copy that cannot be completed leaves what
        it took there, for the owner of ``custody`` to release; a copy is never
        closed by its numbers (``close`` is for the declared root alone).
        """
        copies: List[_HeldDirectory] = []
        for held, source in zip((*self.above, self.root), self.entries):
            entry = custody.entry(f"evidence root copy of {held.path}", parent=source)
            try:
                number = capture_dup(entry, source)
            except CustodyError as exc:
                raise SlotIdentityRefused(
                    f"{IDENTITY_REFUSED}the evidence root {held.path} cannot be copied: {exc}"
                ) from exc
            copies.append(dataclasses.replace(held, fd=number))
        return _EvidenceRoot(self.spelling, tuple(copies[:-1]), copies[-1], self.mount)

    def close(self) -> None:
        """Release the declared root's descriptors, each once; a repeated call continues an interrupted one."""
        assert self.custody is not None, "an operation's copy is released through the operation's custody"
        interrupted = self.custody.drain()
        if interrupted:
            raise interrupted[0]


def _declare_evidence_root(declared: Union[str, os.PathLike[str]], pool: Path) -> _EvidenceRoot:
    """Open, verify and hold the evidence root an operator declared.

    The spelling must be absolute, normalized and free of symlinks: it is
    walked from ``/`` one component at a time without following any link.
    The root must be a directory owned by the effective uid, not writable by
    group or other, readable, lockable, able to hold an unnamed (``O_TMPFILE``)
    inode, not a worker pool, not beneath one and not spelled inside this
    supervisor's own pool.  Every refusal is ``evidence_root_inadmissible``
    with a ``cause`` token, raised before anything is created.
    """
    if not isinstance(declared, (str, os.PathLike)):
        raise TypeError("evidence_root must name a directory")
    spelling = os.fspath(declared)
    if not isinstance(spelling, str):
        raise TypeError("evidence_root must be a text path")

    def inadmissible(cause: str, reason: str, number: Optional[int] = None) -> EvidenceRouteRefused:
        return EvidenceRouteRefused(
            "evidence_root_inadmissible", spelling, reason, phase="declaration",
            cause=cause, cause_errno=number,
        )

    trimmed = spelling.rstrip("/")
    if "\0" in spelling or not spelling.startswith("/") or not trimmed or os.path.normpath(trimmed) != trimmed:
        raise inadmissible("not_absolute_normal", "the evidence root must be an absolute, normalized path other than /")
    if _relative_inside(trimmed, os.fspath(pool)) is not None:
        raise inadmissible("inside_own_pool", f"it is spelled inside this supervisor's worker pool {pool}")
    names = trimmed.split("/")[1:]
    if len(names) >= _ROUTE_DEPTH_LIMIT:
        raise inadmissible("too_deep", f"it is more than {_ROUTE_DEPTH_LIMIT} directories deep")
    if _cell_required():
        try:
            client = store_client.owner_client()
            store_status = client.status()
        except store_client.StoreClientError as exc:
            raise inadmissible(
                "storage_broker_unavailable" if exc.code == "storage_broker_unavailable" else "storage_broker_refused",
                f"the protected-storage broker refused the evidence root: [{exc.code}] {exc.detail}", exc.errno,
            ) from exc
        evidence_spelling = store_status["evidence"]["spelling"]
        if trimmed != evidence_spelling and not trimmed.startswith(evidence_spelling + "/"):
            raise inadmissible("outside_protected_store", f"a cell admits evidence only beneath {evidence_spelling}")
        ancestry_problem = store_client.verify_store_ancestry(trimmed, client.broker_uid, attested=store_status)
        if ancestry_problem is not None:
            raise inadmissible("unprotectable", ancestry_problem)
    custody = CustodyRoot(f"evidence root {trimmed}")
    admitted = custody.admit()
    held: List[_HeldDirectory] = []
    entries: List[CustodyEntry] = []
    try:
        try:
            entry = custody.entry("evidence root /")
            capture_open(entry, "/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
            entries.append(entry)
            held.append(_held_directory("/", "/", entry.fd))
            for depth, name in enumerate(names):
                path = "/" + "/".join(names[: depth + 1])
                last = depth == len(names) - 1
                flags = (os.O_RDONLY if last else os.O_PATH) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                entry = custody.entry(f"evidence root {path}")
                try:
                    capture_open(entry, name, flags, dir_fd=held[-1].fd)
                except OSError as exc:
                    cause = "not_readable" if last and exc.errno == errno.EACCES else "unreachable"
                    raise inadmissible(
                        cause, f"{path} cannot be held without following a link: {exc.strerror or exc}",
                        exc.errno,
                    ) from exc
                entries.append(entry)
                held.append(_held_directory(name, path, entry.fd))
        except (OSError, SlotIdentityRefused) as exc:
            if isinstance(exc, EvidenceRouteRefused):
                raise
            raise inadmissible(
                "unverifiable", f"its chain cannot be identified: {exc}", getattr(exc, "errno", None),
            ) from exc
        root = held[-1]
        problem = (
            _broker_root_inadmissibility(os.fstat(root.fd), store_status["evidence"]["identity"])
            if _cell_required() else _root_inadmissibility(os.fstat(root.fd))
        )
        if problem is not None:
            raise inadmissible(*problem)
        for directory in held:
            try:
                pool_here = _holds_pool_metadata(directory.fd)
            except OSError as exc:
                raise inadmissible(
                    "unverifiable", f"{directory.path} cannot be searched for pool metadata: "
                    f"{exc.strerror or exc}", exc.errno,
                ) from exc
            if pool_here:
                raise inadmissible(
                    "worker_pool", f"{directory.path} is a worker pool; evidence never goes inside one",
                )
        probe = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=root.fd)
        try:
            problem_lock = _lock_shared(probe)
        finally:
            os.close(probe)
        if problem_lock is not None:
            kind, number, reason = problem_lock
            raise inadmissible(
                {"route_contended": "contended", "route_lock_unsupported": "lock_unsupported"}.get(kind, "not_lockable"),
                reason, number,
            )
        if not _cell_required():
            try:
                os.close(_unnamed_inode(root.fd))
            except _NoUnnamedInode as missing:
                raise inadmissible(
                    "no_unnamed_inode",
                    "its filesystem cannot create an unnamed (O_TMPFILE) inode, the only writer bounded-log "
                    "evidence uses", missing.cause.errno,
                ) from missing.cause
            except OSError as exc:
                raise inadmissible("unnamed_inode_failed", f"an unnamed inode cannot be created there: {exc.strerror or exc}", exc.errno) from exc
        try:
            mount = _mount_id(root.fd)
        except OSError as exc:
            raise inadmissible("unverifiable", f"its mount cannot be read: {exc.strerror or exc}", exc.errno) from exc
        return _EvidenceRoot(trimmed, tuple(held[:-1]), root, mount, entries=tuple(entries), custody=custody)
    except BaseException as failure:
        # Everything opened is in ``custody``, including a descriptor whose
        # number never reached ``entries`` or ``held``: each is released once.
        # What the release raises takes the failure's place only when it
        # outranks it: never an original interruption's.  Both are kept
        # in ``custody`` with its entries - the declaration's own root,
        # which a refused declaration leaves to its exception's frames alone.
        try:
            interrupted = release_all(custody.entries)
            if interrupted:
                raise interrupted[0]
        except BaseException as cleanup:
            if admitted.prevailing(failure, cleanup, *custody.entries) is cleanup:
                raise
        raise


def _relative_inside(path: Union[str, os.PathLike[str]], root: str) -> Optional[str]:
    """The path spelled relative to ``root``, or ``None`` when it escapes it.

    Purely lexical and normalized: ``..`` segments are collapsed first, so a
    spelling that merely passes through the root's neighbourhood is never
    misjudged, and the result is the one spelling a descriptor-anchored walk
    can follow without ever traversing a symlink.
    """
    candidate = os.path.relpath(os.fspath(path), root)
    if candidate == ".." or candidate.startswith(".." + os.sep):
        return None
    return candidate


# ── Owned receipt observations ─────────────
#
# A receipt a runtime returns is foreign: its attributes may be properties,
# its values subclasses whose methods run code, its ``to_dict`` anything.
# Each start, stop or revoke result is captured once, right after it
# returns, into the immutable observations below; classification, cleanup,
# judgment, summaries, settlement, reuse, ACK, shutdown and every consumer
# view read only those.  Nothing here makes a receipt true: a runtime that
# consistently lies is not detected (C1), and a capture is a stable record
# of the values read, not an atomic instant of the producer's state.

#: Status of one captured control field.
FIELD_AVAILABLE = "available"
FIELD_INVALID = "invalid"
FIELD_UNAVAILABLE = "unavailable"

_REAP_CONTROLS = ("clean", "surviving_pids", "leftover_socket", "errors")
_START_CONTROLS = ("ready", "isolation_proven")


def _is_interruption(exc: BaseException) -> bool:
    """Not an ordinary ``Exception``, judged by the exact type (never a ``__class__`` property)."""
    return not issubclass(type(exc), Exception)


def _owned_bool(value: Any) -> bool:
    if type(value) is bool:
        return value
    raise TypeError("not a bool")


def _builtin_items(value: Any) -> Tuple[Any, ...]:
    """The items of a ``list``/``tuple`` (or subclass), read through the builtin type's own iterator."""
    if issubclass(type(value), list):
        return tuple(list.__iter__(value))
    if issubclass(type(value), tuple):
        return tuple(tuple.__iter__(value))
    raise TypeError("not a list or tuple")


def _owned_pids(value: Any) -> Tuple[int, ...]:
    pids = []
    for item in _builtin_items(value):
        if not issubclass(type(item), int) or issubclass(type(item), bool):
            raise TypeError("a pid is not an int")
        pid = int.__index__(item)                # an exact int; no method of a subclass runs
        if pid < 1:
            raise ValueError("a pid is not positive")
        pids.append(pid)
    return tuple(pids)


def _owned_texts(value: Any) -> Tuple[str, ...]:
    return tuple(owned_text(item) for item in _builtin_items(value))


class _Reads:
    """Contained reads of one foreign receipt: each named field read once, its status kept.

    A getter that raises makes its field ``unavailable`` (with the owned
    evidence of that failure); a value outside the field's domain is
    ``invalid``.  Conversion uses builtin slots only (``_owned_bool``,
    ``_owned_pids``, ``_owned_texts``, ``owned_text``), so no method of the
    value runs.  The first interruption a getter raised is kept, with its
    evidence, for the caller to propagate *after* it published what was
    captured; it is never absorbed into silence and never re-raised
    here.  A getter's failure is the field's evidence, not a reporting
    failure; what rendering that evidence, an invalid value's type or the
    receipt's diagnostic serialization contained is kept in ``captures``,
    and a defect of the capture itself in ``defect``, until both are handed
    over once (``taken``) to the caller's recording owner.

    A kept interruption's traceback holds the ``read`` frame that caught it
    and, through ``f_back``, every frame that was calling it, for as long as
    the interruption lives - it is delivered, and may be retained.  So
    ``read`` binds nothing it rendered (``_unavailable``/``_invalid`` do),
    the reader keeps no capture once they are handed over or cannot be
    (``forget``), and neither does an observer's or its caller's frame.
    """

    def __init__(self, receipt: Any) -> None:
        self._receipt = receipt
        self.fields: Dict[str, Dict[str, Any]] = {}
        self.interruption: Optional[Tuple[BaseException, Dict[str, str]]] = None
        self.captures: List[Tuple[str, BaseException]] = []
        self.defect: Optional[Exception] = None

    def read(self, name: str, convert: Callable[[Any], Any]) -> Any:
        try:
            raw = getattr(self._receipt, name)
        except BaseException as exc:  # the producer's getter: a failure is an unavailable field, kept
            self._unavailable(name, exc)
            return None
        try:
            value = convert(raw)
        except (TypeError, ValueError):
            self._invalid(name, raw)
            return None
        self.fields[name] = {"status": FIELD_AVAILABLE}
        return value

    def _unavailable(self, name: str, exc: BaseException) -> None:
        """A getter's failure as its field's evidence, rendered once outside the frame that caught it."""
        evidence, captured = _captured_exception_evidence(exc)
        self.captures.extend(captured)
        self.fields[name] = {"status": FIELD_UNAVAILABLE, "error": evidence}
        if self.interruption is None and _is_interruption(exc):
            self.interruption = (exc, evidence)

    def _invalid(self, name: str, raw: Any) -> None:
        """A value outside its field's domain, spelled by its type outside the frame that read it."""
        spelled, captured = _captured_type_name(raw)
        self.captures.extend(captured)
        self.fields[name] = {"status": FIELD_INVALID, "type": spelled}

    def evidence(self) -> Tuple[Any, bool]:
        """The receipt's diagnostic evidence (``_rendered_evidence``); what its rendering contained is kept."""
        evidence, rendered, captured = _rendered_evidence(self._receipt)
        self.captures.extend(captured)
        return evidence, rendered

    def taken(self) -> Captures:
        """What was kept - captures in the order caught, then the defect - handed over once.

        The reader keeps none of it afterwards.  A hand-over that cannot be
        built raises and leaves them kept for the observer's final ``forget``
        (lost uncounted); the observer still returns what it observed.
        """
        captured = tuple(self.captures)
        if self.defect is not None:
            captured += ((_SITE_RECEIPT_CAPTURE, self.defect),)
        self.forget()
        return captured

    def forget(self) -> None:
        """Keep no capture: they were handed over, or they cannot be (lost uncounted)."""
        self.captures.clear()
        self.defect = None

    def statuses(self, names: Sequence[str]) -> List[str]:
        """``name status`` for each of ``names`` that was not read available."""
        return [f"{name} {self.fields[name]['status']}" for name in names
                if self.fields[name]["status"] != FIELD_AVAILABLE]


def _rendered_evidence(receipt: Any) -> Tuple[Any, bool, Captures]:
    """``receipt``'s diagnostic evidence as owned data, whether it is its own serialization, and captures.

    ``to_dict`` is called once and its result converted, by the book's own
    canonical serialization, into new plain JSON data (``owned_evidence``).
    Any failure of it, ``BaseException`` included, records unavailable
    evidence (``unserializable`` with an owned fallback ``repr``) rather
    than interrupting the publication it belongs to; a receipt is never
    inferred from a failed serialization.  This does not make publication
    signal-atomic.  The serialization failure is evidence; the fallback
    ``repr``'s own failure (``receipt_fallback_repr``) and what rendering the
    serialization failure contained are returned as captures, never
    rendered again.
    """
    if receipt is None:
        return None, False, ()
    try:
        return owned_evidence(receipt.to_dict()), True, ()
    except BaseException as exc:  # rendering cannot replace the owned failure
        fallback: Optional[BaseException] = None
        try:
            spelled: Optional[str] = owned_text(repr(receipt))[:512]
        except BaseException as failed:  # no recursive rendering of the fallback's failure
            spelled = None
            fallback = failed
        evidence, captured = _captured_exception_evidence(exc)
        if fallback is not None:
            captured = ((_SITE_RECEIPT_REPR, fallback),) + captured
        return {"unserializable": evidence, "repr": spelled}, False, captured


def _discrepancy(evidence: Any, rendered: bool, controls: Dict[str, Any]) -> Tuple[str, ...]:
    """The captured controls the diagnostic serialization does not spell identically (owned data only)."""
    if not rendered or not isinstance(evidence, dict):
        return ()
    return tuple(name for name, value in controls.items() if name not in evidence or evidence[name] != value)


def _genuine(carrier: type, evidence: Any, rendered: bool) -> Optional[str]:
    """The canonical stamped v3 payload ``evidence`` is, reconstructed by the trusted carrier, or ``None``."""
    if not rendered or not isinstance(evidence, dict):
        return None
    try:
        return _owned_json(carrier.from_dict(evidence).to_dict())
    except (TypeError, ValueError, RecursionError):
        return None


@dataclass(frozen=True)
class _ReapObservation:
    """One stop or revoke result, captured once into supervisor-owned values.

    ``clean`` is the control verdict: ``True`` only when an exact ``True``
    ``clean`` was read together with valid, consistent deciding fields
    (no surviving pid, no leftover socket, no error); ``False`` for a
    valid, consistent negative result; ``None`` — cleanup *not established*
    — when any of the four controls is unavailable or invalid or they
    contradict one another (``unreadable`` says which).  A ``None`` is never
    read as clean, nor as an observed survivor.  The owned values are
    present only for controls read available.  ``evidence_json``: the
    diagnostic serialization (``to_dict``, once) or why it is unavailable;
    never a control source.  ``discrepancy``: captured controls that
    serialization contradicts or omits.  ``receipt_json``: the genuine v3
    payload, only for an established verdict without discrepancy.
    """

    clean: Optional[bool]
    surviving_pids: Optional[Tuple[int, ...]]
    leftover_socket: Optional[bool]
    errors: Optional[Tuple[str, ...]]
    unreadable: Optional[str]
    fields_json: str
    evidence_json: str
    discrepancy: Tuple[str, ...] = ()
    receipt_json: Optional[str] = None

    def fields(self) -> Dict[str, Any]:
        return json.loads(self.fields_json)

    def evidence(self) -> Any:
        return json.loads(self.evidence_json)


#: A stop or revoke that returned, but whose capture an interruption cut short:
#: nothing was read, and nothing is ever read from that receipt again.
_CAPTURE_INTERRUPTED = _ReapObservation(
    clean=None, surviving_pids=None, leftover_socket=None, errors=None,
    unreadable="its capture was interrupted before it completed",
    fields_json=_owned_json({name: {"status": FIELD_UNAVAILABLE} for name in _REAP_CONTROLS}),
    evidence_json=_owned_json({"unavailable": "capture interrupted"}),
)


def _observe_reap(reads: _Reads) -> Tuple[_ReapObservation, Captures]:
    """Capture a stop or revoke receipt once, through its caller's reader: controls first, then its evidence.

    ``reads`` is the caller's, made before any getter runs: the first
    interruption a getter raised stays kept there (``reads.interruption``)
    for the caller to record and propagate after publication, so recovering
    it never depends on building what this returns (R-CARRIER-1).  Returns
    the observation and the reporting failures its renderers contained, for
    the caller's recording owner; a defect of the capture itself is an
    unavailable observation whose cause is returned as a
    ``receipt_capture_defect`` capture (after what the renderers contained
    before it).  A capture whose hand-over cannot be built (no room) keeps
    its observation and returns no captures (lost uncounted), as
    ``_observe_start`` does.  The only ordinary exception it can raise is a
    failure to build its own result (no room even for that): the caller then
    loses that observation and those captures, never the interruption.
    Neither this frame nor the reader keeps a capture once returned or lost
    (``_Reads``).
    """
    try:
        try:
            verdict = reads.read("clean", _owned_bool)
            pids = reads.read("surviving_pids", _owned_pids)
            socket = reads.read("leftover_socket", _owned_bool)
            errors = reads.read("errors", _owned_texts)
            missing = reads.statuses(_REAP_CONTROLS)
            clean: Optional[bool] = None
            unreadable: Optional[str] = None
            if missing:
                unreadable = ", ".join(missing)
            elif verdict != (not pids and not socket and not errors):
                unreadable = "clean contradicts its deciding fields"
            else:
                clean = verdict
            evidence, rendered = reads.evidence()
            controls = {
                name: value for name, value in (
                    ("clean", verdict), ("surviving_pids", None if pids is None else list(pids)),
                    ("leftover_socket", socket), ("errors", None if errors is None else list(errors)),
                ) if reads.fields[name]["status"] == FIELD_AVAILABLE
            }
            discrepancy = _discrepancy(evidence, rendered, controls)
            observation = _ReapObservation(
                clean=clean, surviving_pids=pids, leftover_socket=socket, errors=errors, unreadable=unreadable,
                fields_json=_owned_json(reads.fields), evidence_json=_owned_json(evidence),
                discrepancy=discrepancy,
                receipt_json=None if clean is None or discrepancy else _genuine(ReapReceipt, evidence, rendered),
            )
        except Exception as caught:  # a defect of the capture itself is an unavailable observation, never a stop failure
            reads.defect = caught
        else:
            try:
                return observation, reads.taken()
            except Exception:  # no room to hand captures over: the observation alone (the interruption is the reader's)
                return observation, ()
        try:
            return _CAPTURE_INTERRUPTED, reads.taken()
        except Exception:  # no room even to hand the defect over: the unavailable observation alone
            return _CAPTURE_INTERRUPTED, ()
    finally:
        reads.forget()


@dataclass(frozen=True)
class _StartObservation:
    """One start receipt, captured once into supervisor-owned values.

    ``ready``/``isolation_proven``: exact bools read available, else
    ``None``.  Readiness is ``established`` only when both are exactly
    ``True``; a valid ``False`` is an observed not-ready start; an
    unavailable or invalid required control is readiness *not
    established*, never ready.  ``detail`` is read (once) only for a start
    that is not established — the success path reads no more than it did —
    and is owned text or ``None`` (its status in ``fields_json``).
    ``annotations``: the supervisor's own notes (an unproven ready, a
    failed-start reap), kept apart from what the runtime reported and never
    written into its receipt.  ``evidence_json``/``discrepancy``/
    ``receipt_json`` as for ``_ReapObservation``.
    """

    runtime_key: Optional[str]
    ready: Optional[bool]
    isolation_proven: Optional[bool]
    detail: Optional[str]
    fields_json: str
    evidence_json: str
    discrepancy: Tuple[str, ...] = ()
    receipt_json: Optional[str] = None
    annotations: Tuple[str, ...] = ()

    @property
    def established(self) -> bool:
        return self.ready is True and self.isolation_proven is True

    @property
    def unreadable(self) -> Optional[str]:
        """Which required control left readiness not established (``None`` when one was a valid refusal)."""
        if self.established or self.ready is False or (self.ready is True and self.isolation_proven is False):
            return None
        fields = self.fields()
        return ", ".join(
            f"{name} {fields[name]['status']}" for name in _START_CONTROLS
            if fields[name]["status"] != FIELD_AVAILABLE
        )

    @property
    def detail_text(self) -> str:
        """The runtime's detail (or why it is unavailable) followed by the supervisor's annotations."""
        told: List[str] = []
        status = self.fields().get("detail")
        if self.detail:
            told.append(self.detail)
        elif status is not None and status["status"] != FIELD_AVAILABLE:
            told.append(f"the start receipt's detail is {status['status']}")
        told.extend(self.annotations)
        return "; ".join(told)

    def fields(self) -> Dict[str, Any]:
        return json.loads(self.fields_json)

    def evidence(self) -> Any:
        return json.loads(self.evidence_json)

    def control(self) -> Dict[str, Any]:
        return {
            "ready": self.ready, "isolation_proven": self.isolation_proven,
            "readiness": "established" if self.established else (
                "not_established" if self.unreadable is not None else "not_ready"
            ),
            "fields": self.fields(), "discrepancy": list(self.discrepancy),
        }

    def annotated(self, *notes: str) -> "_StartObservation":
        return dataclasses.replace(self, annotations=self.annotations + tuple(note for note in notes if note))


def _start_capture_failed(runtime_key: Optional[str]) -> _StartObservation:
    """A start receipt whose capture failed (its body, or carrying back its result): readiness not established."""
    return _StartObservation(
        runtime_key=runtime_key, ready=None, isolation_proven=None, detail=None,
        fields_json=_owned_json({name: {"status": FIELD_UNAVAILABLE} for name in (*_START_CONTROLS, "detail")}),
        evidence_json=_owned_json({"unavailable": "capture failed"}),
    )


#: The same failed start capture, made once at import and bound to no runtime key: what ``_start_slot``
#: falls back to when not even ``_start_capture_failed`` can be built after its observer's result was lost
#: (no room), so recovering the reader's interruption constructs nothing (SD3-LB).  Only the runtime key is
#: missing, and the published ``start_not_ready`` event names it.
_START_CAPTURE_FAILED = _start_capture_failed(None)


def _observe_start(reads: _Reads, *, runtime_key: Optional[str]) -> Tuple[_StartObservation, Captures]:
    """Capture a start receipt once, through its caller's reader: controls, ``detail`` if not established, evidence.

    ``reads`` is the caller's, made before any getter runs: the first
    interruption a getter raised stays kept there (``reads.interruption``)
    for the caller to publish and then propagate, so recovering it never
    depends on building what this returns (as for ``_observe_reap``).
    Returns the observation and the reporting failures its renderers
    contained (a capture defect's cause as ``receipt_capture_defect``), for
    the caller's recording owner; a defect of the capture itself is
    readiness not established.  The only ordinary exception it can raise is
    a failure to build its own result (no room even for that): the caller
    then loses that observation and those captures, never the interruption.
    Neither this frame nor the reader keeps a capture once returned or lost
    (``_Reads``).
    """
    try:
        try:
            ready = reads.read("ready", _owned_bool)
            proven = reads.read("isolation_proven", _owned_bool)
            detail: Optional[str] = None
            if not (ready is True and proven is True):
                detail = reads.read("detail", owned_text)
            evidence, rendered = reads.evidence()
            controls = {
                name: value for name, value in (("ready", ready), ("isolation_proven", proven), ("detail", detail))
                if name in reads.fields and reads.fields[name]["status"] == FIELD_AVAILABLE
            }
            discrepancy = _discrepancy(evidence, rendered, controls)
            established = ready is True and proven is True
            observation = _StartObservation(
                runtime_key=runtime_key, ready=ready, isolation_proven=proven, detail=detail,
                fields_json=_owned_json(reads.fields), evidence_json=_owned_json(evidence), discrepancy=discrepancy,
                receipt_json=_genuine(EnvelopeReceipt, evidence, rendered) if established and not discrepancy else None,
            )
        except Exception as caught:
            reads.defect = caught
            observation = _start_capture_failed(runtime_key)
        try:
            return observation, reads.taken()
        except Exception:  # no room to hand captures over: the observation alone (the interruption is the reader's)
            return observation, ()
    finally:
        reads.forget()


def _envelope_observation(slot_id: str, outcome_id: Optional[str], observed: _StartObservation) -> WorkerObservation:
    """A new detached consumer view of a start observation."""
    return WorkerObservation(
        kind=OBSERVATION_ENVELOPE, slot_id=slot_id, outcome_id=outcome_id, runtime_key=observed.runtime_key,
        control_json=_owned_json(observed.control()),
        evidence_json=_owned_json({
            "receipt": observed.evidence(), "discrepancy": list(observed.discrepancy),
            "annotations": list(observed.annotations),
        }),
        receipt_json=observed.receipt_json,
    )



@dataclass(frozen=True, slots=True)
class _InstalledLease:
    """The supervisor's private record of the lease installed on a slot; never handed out.

    Exact owned values only: the lease ID minted here, the slot's own ID,
    the generation it was issued at, and the native issue/renewal instants
    and deadline the checked arithmetic produced.  ``expires_at`` is the
    absolute upper bound of every presentation's authority (OQ-1): a
    presented lease may narrow it, never extend it, and only a successful
    ``heartbeat`` replaces the record.  Consumers receive
    ``presentation()`` - a new public ``WorkerLease`` on every call, whose
    mutation changes only that value.
    """

    lease_id: str
    slot_id: str
    generation: int
    issued_at: float
    renewed_at: float
    expires_at: float

    def presentation(self) -> WorkerLease:
        return WorkerLease(
            lease_id=self.lease_id, slot_id=self.slot_id, generation=self.generation,
            issued_at=self.issued_at, renewed_at=self.renewed_at, expires_at=self.expires_at,
        )


@dataclass(frozen=True, slots=True)
class _Presented:
    """A presented lease captured once into exact owned values (``_present``); never its object."""

    lease_id: str
    slot_id: str
    generation: int
    expires_at: float


def _owned_real(value: Any) -> Any:
    """An ``int``/``float`` (or subclass) as the exact builtin value, read through the builtin slot.

    ``bool`` and every other type are returned unchanged for the caller's
    validator to refuse; no method of a subclass runs.
    """
    cls = type(value)
    if issubclass(cls, bool):
        return value
    if issubclass(cls, int):
        return int.__index__(value)
    if issubclass(cls, float):
        return float.__float__(value)
    return value


def _owned_key(value: Any) -> Optional[str]:
    """A supplied slot or outcome name as an exact owned ``str``; ``None`` for non-text."""
    return owned_text(value) if issubclass(type(value), str) else None


_ID_DOMAIN = f">= {LEASE_ID_MIN_HEX} lowercase hex chars"


def _owned_id(name: str, value: Any) -> str:
    """A supplied admission or lease ID as an exact owned ``str`` in the ID domain; else ``ValueError``.

    A ``str`` subclass is copied through the builtin slot (``owned_text``)
    before anything reads it, so none of the supplied object's methods -
    hash, equality, length, formatting - ever runs; the domain (32 or more
    lowercase hex digits, the whole string) is judged on that copy, never
    trimmed, case-folded or replaced.  Non-text is refused by its type name.
    """
    if not issubclass(type(value), str):
        raise ValueError(f"{name} must be {_ID_DOMAIN}, got a {type_name(value)}")
    owned = owned_text(value)
    if len(owned) < LEASE_ID_MIN_HEX or _HEX_RE.fullmatch(owned) is None:
        raise ValueError(f"{name} must be {_ID_DOMAIN}, got {owned[:80]!r}")
    return owned


def _present(lease: Any) -> _Presented:
    """Capture a presented lease once, before any lock: each field read once, owned and validated.

    Only ``lease_id``, ``slot_id``, ``generation`` and ``expires_at`` are
    read, each once, from a ``WorkerLease`` (or subclass) instance; none of
    its methods (``is_expired``, ``matches``, ``to_dict``) is ever called,
    and nothing later reads the object again, so a caller's edits after
    capture change nothing.  A value outside the lease domain - not a
    ``WorkerLease``, an unreadable field, an ID that is not 32 or more
    lowercase hex digits, an empty or non-text slot, a negative or non-int
    generation, an expiry that is not a finite int/float - raises
    ``ValueError`` naming the field, never formatting the offending object.
    An interruption raised by a subclass's own getter propagates unchanged:
    nothing has been read under a lock or changed yet.
    """
    if not issubclass(type(lease), WorkerLease):
        raise ValueError(f"a presented lease must be a WorkerLease, got a {type_name(lease)}")
    raw: Dict[str, Any] = {}
    for name in ("lease_id", "slot_id", "generation", "expires_at"):
        try:
            raw[name] = object.__getattribute__(lease, name)
        except Exception as exc:
            raise ValueError(f"the presented lease's {name} is unreadable ({type_name(exc)})") from None
    lease_id = _owned_id("the presented lease's lease_id", raw["lease_id"])
    slot_id = _owned_key(raw["slot_id"])
    if not slot_id:
        raise ValueError(f"the presented lease's slot_id must be a non-empty str, got a {type_name(raw['slot_id'])}")
    generation = _owned_real(raw["generation"])
    if type(generation) is not int or generation < 0:
        raise ValueError(
            f"the presented lease's generation must be an int >= 0, got a {type_name(raw['generation'])}"
        )
    expires_at = _owned_real(raw["expires_at"])
    if not is_finite_native(expires_at):
        raise ValueError(
            f"the presented lease's expires_at must be a finite int/float, got a {type_name(raw['expires_at'])}"
        )
    return _Presented(lease_id=lease_id, slot_id=slot_id, generation=generation, expires_at=expires_at)


@dataclass(frozen=True)
class SlotCore:
    """Everything a slot publishes, replaced as a whole by one store.

    A transition computes its successor core first and then assigns it once
    (``SlotState.publish``): an interruption before that store leaves the
    previous publication intact, never half of a lease, a generation without
    its reap count, or a detached runtime without its owner.  The outcome
    book (``outcomes``) is part of the same publication.
    """

    generation: int = 0
    runtime: Optional[WorkerRuntime] = None
    #: The owned observation of the last start receipt (never the runtime's object).
    receipt: Optional[_StartObservation] = None
    #: The supervisor's private record of the installed lease (never a consumer's object).
    lease: Optional[_InstalledLease] = None
    ready: bool = False
    claims: int = 0
    reaps: int = 0
    wall_limit: float = DEFAULT_WALL_LIMIT_S
    claim_time: float = 0.0
    last_reap_reason: str = ""
    output_limit_bytes: int = DEFAULT_OUTPUT_LIMIT_BYTES
    #: Effectful claims that ended without a lease (one per failed judgment).
    admission_failures: int = 0
    #: The admission outcome the installed lease pins (lease-pin-only load).
    lease_admission: Optional[str] = None
    outcomes: OutcomeBook = dataclasses.field(default_factory=OutcomeBook)


_T = TypeVar("_T")


class _CoreField(Generic[_T]):
    """A ``SlotState`` attribute read from, and published into, its core."""

    def __set_name__(self, owner: type, name: str) -> None:
        self.name = name

    def __get__(self, slot: "SlotState", owner: Optional[type] = None) -> _T:
        return getattr(slot.core, self.name)

    def __set__(self, slot: "SlotState", value: _T) -> None:
        slot.publish(**{self.name: value})


class _PayloadOperation:
    """One ``run_payload`` operation's count on its slot (R-SIGNAL accounting).

    The operation is counted while its token is in the slot's ``in_flight``
    set: the count-in adds it, under the slot's lock, and the count-out is
    ``token.counted_in.discard(token)`` - one C-level call that takes no lock,
    allocates nothing and is a no-op once made.  Until the count-in,
    ``counted_in`` is a set of the token's own, which it never enters, so the
    count-out of an operation never counted in is a no-op too.  ``runtime`` is
    the exact runtime the operation was admitted on.
    """

    __slots__ = ("counted_in", "runtime")

    def __init__(self) -> None:
        self.counted_in: set[Any] = set()
        self.runtime: Any = None


@dataclass(eq=False, slots=True)
class _QuotaWatch:
    """One bounded call's limits and first crossing, shared by admission and its reserved finisher.

    Registered before a quota is tested. Recording the crossing is one store of the measured value;
    it needs neither the slot lock, an allocation, a diagnostic, nor a functioning caller afterwards.
    """

    runtime: WorkerRuntime
    started: float
    claim_time: float
    wall_limit: float
    output_limit: int
    wall_at: Optional[float] = None
    output_bytes: Optional[int] = None
    told: Optional[str] = None
    #: What stopped the capped log after the breach, when it was an ordinary
    #: failure: its typed route record is the ledger's publication evidence.
    stopped: Optional[BaseException] = None
    interruption: Optional[BaseException] = None

    @property
    def breached(self) -> bool:
        return self.output_bytes is not None or self.wall_at is not None


class SlotState:
    """The supervisor's bookkeeping for one worker slot.

    Published state lives in one immutable ``SlotCore``; each attribute below
    reads it, and a multi-field transition replaces it with ``publish``.
    """

    generation = _CoreField[int]()
    runtime = _CoreField[Optional[WorkerRuntime]]()
    receipt = _CoreField[Optional[_StartObservation]]()
    lease = _CoreField[Optional[_InstalledLease]]()
    ready = _CoreField[bool]()
    claims = _CoreField[int]()
    reaps = _CoreField[int]()
    wall_limit = _CoreField[float]()
    claim_time = _CoreField[float]()
    last_reap_reason = _CoreField[str]()
    output_limit_bytes = _CoreField[int]()
    admission_failures = _CoreField[int]()
    lease_admission = _CoreField[Optional[str]]()
    outcomes = _CoreField[OutcomeBook]()

    def __init__(self, spec: WorkerSpec) -> None:
        self.spec = spec
        self.core = SlotCore()
        #: The exclusive, identity-pinned authority this slot is used under.  It
        #: is taken once and kept across claims, reaps, generations and resets —
        #: a refusal latches, so a substituted slot is never re-proved.
        self.ownership: Optional[SlotOwnership] = None
        #: An acquisition that failed or was interrupted after it may have
        #: begun, or an operation's finish that could not show the authority
        #: retains a copy of its lock whose close is uncertain (F1): the
        #: authority is ``unknown`` — never treated as held, never released as
        #: held, and every later claim, reset and dispatch refuses.  It is the
        #: authority's own latch as well: the slot is the holder the authority
        #: is acquired under (``AuthorityLatch``), and every refusal check of the
        #: authority reads this attribute, so the one store that latches it
        #: refuses a direct holder too - there is no second state to tell.
        self.authority_unknown = False
        #: Every descriptor an acquisition of this slot's authority takes is
        #: registered under this root before it is opened (descriptor
        #: custody): an acquisition that never returned leaves its
        #: descriptors here, closed or accountable, never lost.  The slot's
        #: confinement-planning probes are registered here as well.
        self.custody = CustodyRoot(f"supervisor slot {spec.slot_id}")
        #: Payload operations dispatched outside the slot lock, one token each
        #: (``run_payload``'s ``_PayloadOperation``, a bounded dispatch's
        #: ``_Dispatched``, naming its exact runtime): counted in under the slot
        #: lock, counted out by the token's discard.  A reset never wipes while
        #: one is in flight, and the authority is never released while one is.
        self.in_flight: set[Any] = set()
        self._quota_watches: set[_QuotaWatch] = set()

    def _quota_blocked(self) -> bool:
        """Only the installed runtime's crossings close admission. A count-out cannot reopen it."""
        if not self._quota_watches:
            return False
        runtime = self.core.runtime
        # Finishing an unaffected dispatch can discard its own watch on another thread.
        return any(w.runtime is runtime and w.breached for w in tuple(self._quota_watches))

    @property
    def operations(self) -> int:
        """Payload operations in flight: the size of ``in_flight``, so a count-out is one discard."""
        return len(self.in_flight)

    def publish(self, **changes: Any) -> None:
        """Replace the published core in one store."""
        self.core = dataclasses.replace(self.core, **changes)

    @property
    def acquisition_in_doubt(self) -> bool:
        """An acquisition of this slot's authority left records that are not settled, and none is held.

        Every acquisition registers in its own child of ``custody`` before it
        opens anything; a refused one whose release was certain is detached
        (``Supervisor._settle_failed_acquisitions``).  A child that is still
        unsettled while the slot holds no authority belongs to an acquisition
        that failed or was interrupted after it may have begun.  Read under the
        slot lock, so no acquisition is in flight; derived from the records, so
        no interruption can skip it.  Whoever observes it latches
        ``authority_unknown`` (``Supervisor._latch_acquisition_doubt``), so a
        later release of those records never turns the slot back into unheld.
        """
        return self.ownership is None and any(child.unsettled() for child in self.custody.children)

    @property
    def authority(self) -> str:
        if self.authority_unknown or self.acquisition_in_doubt:
            return "unknown"
        return "held" if self.ownership is not None else "unheld"

    def to_dict(self, *, stop_attempted: bool = False) -> Dict[str, object]:
        """``ready`` is false for a runtime whose one stop was already attempted."""
        core = self.core
        ready = (
            core.ready
            and core.runtime is not None
            and not stop_attempted
            and not self._quota_blocked()
            and core.runtime.liveness_refusal() is None
        )
        return {
            "slot_id": self.spec.slot_id,
            "generation": core.generation,
            "ready": ready,
            "claimed": core.lease is not None,
            "lease_id": core.lease.lease_id if core.lease else "",
            "claims": core.claims,
            "reaps": core.reaps,
            "last_reap_reason": core.last_reap_reason,
            "operations": self.operations,
            "identity": self.ownership.evidence() if self.ownership is not None else {},
        }


@dataclass(frozen=True)
class _Retirement:
    """What the one stop attempt on an exact runtime was observed to do.

    ``kind``: ``clean`` (``stop`` returned a receipt whose captured controls
    are all available and agree on no survivor, socket or error),
    ``unclean`` (they are available and agree on a survivor, socket or
    error), ``unreadable`` (``stop`` returned, but a control was
    unavailable, invalid or contradicted the others: cleanup is not
    established, and no survivor is claimed either), ``error`` (``stop``
    raised an ordinary exception; the existing forced revocation was
    attempted), ``interrupted`` (an interruption arrived once the stop was
    claimed and before ``stop`` returned; the forced revocation was
    attempted) or ``unrecorded`` (an earlier attempt claimed the stop and
    recorded no result).  Only ``clean`` completes cleanup; a revocation
    receipt never promotes ``error``/``interrupted``/``unrecorded``; nothing
    here observes termination.  ``stop_attempted`` is true only when
    ``stop`` was observed to return or raise; an interruption at its call
    may have arrived before it was entered, so it is then ``None`` (not
    established).  ``earlier``: the result was recorded by an earlier
    attempt whose publication an interruption or a failure prevented; it is
    published now and the runtime is not stopped again.  Its interruption
    is not raised again — an earlier operation's attempt was that
    operation's to deliver — unless the republishing operation's own attempt
    recorded it and nothing has raised it yet: that first delivery still
    follows this publication (``_retire_installed``, ``_resolve_obligation``).
    ``observation``: the captured stop receipt (``clean``, ``unclean``,
    ``unreadable``) or the captured revocation receipt
    (otherwise, when one returned) — read once when it returned, so no
    publication, summary, settlement or consumer view calls into the
    runtime's receipt again.  ``errors``: the supervisor's own notes, never
    written into a receipt.
    """

    runtime_key: str
    kind: str
    observation: Optional[_ReapObservation]
    revoke_attempted: bool
    errors: Tuple[str, ...]
    interruption: Optional[BaseException] = dataclasses.field(default=None, compare=False)
    interruption_evidence: Optional[Dict[str, str]] = dataclasses.field(default=None, compare=False)
    stop_attempted: Optional[bool] = True
    earlier: bool = False

    @property
    def clean(self) -> bool:
        return self.kind == "clean"

    @property
    def cleanup(self) -> str:
        return CLEANUP_COMPLETE if self.clean else CLEANUP_UNCERTAIN

    @property
    def receipt_phase(self) -> Optional[str]:
        if self.observation is None:
            return None
        return "stop" if self.kind in ("clean", "unclean", "unreadable") else "revoke"

    def control(self) -> Dict[str, Any]:
        """The retirement's captured control projection (no diagnostic evidence)."""
        observation = self.observation
        return {
            "runtime_key": self.runtime_key,
            "kind": self.kind,
            "cleanup": self.cleanup,
            "stop_attempted": self.stop_attempted,
            "revoke_attempted": self.revoke_attempted,
            "recorded_by_earlier_attempt": self.earlier,
            "termination_observed": None,
            "receipt_phase": self.receipt_phase,
            "receipt_fields": None if observation is None else observation.fields(),
            "unreadable": None if observation is None else observation.unreadable,
        }

    def evidence(self) -> Dict[str, Any]:
        observation = self.observation
        return {
            **self.control(),
            "receipt": None if observation is None else observation.evidence(),
            "discrepancy": [] if observation is None else list(observation.discrepancy),
            "errors": list(self.errors),
            "interruption": self.interruption_evidence,
        }

    @property
    def representable(self) -> Optional[str]:
        """The genuine v3 reap payload, only for a clean/unclean result whose controls it agrees with."""
        if self.kind not in ("clean", "unclean") or self.observation is None:
            return None
        return self.observation.receipt_json


#: What a retirement hands its caller: ``[retirement, lifecycle_id]``.  A list made before the publication is
#: stored, so that handing it over needs no room afterwards (callers unpack it like a pair).
_Handover = List[Any]


def _reap_observation(slot_id: str, outcome_id: Optional[str], retirement: _Retirement) -> WorkerObservation:
    """A new detached consumer view of a retirement (``shutdown``)."""
    evidence = retirement.evidence()
    return WorkerObservation(
        kind=OBSERVATION_REAP, slot_id=slot_id, outcome_id=outcome_id, runtime_key=retirement.runtime_key,
        control_json=_owned_json(retirement.control()),
        evidence_json=_owned_json({
            "receipt": evidence["receipt"], "discrepancy": evidence["discrepancy"],
            "annotations": evidence["errors"], "interruption": evidence["interruption"],
        }),
        receipt_json=retirement.representable,
    )


#: ``_StopRecord.receipt``/``revoke_receipt`` before ``stop``/``revoke`` returned anything.
_UNSET: Any = object()


class _StopRecord:
    """The one stop attempt on an exact runtime, recorded as each result is observed.

    Claimed (stored in the supervisor's stop ledger) before ``stop`` is
    called and kept until the runtime leaves the ledger.  Each observation
    is written by one statement when it happens, so an interruption leaves
    exactly what was observed; whoever later publishes this runtime's
    retirement publishes this record and never stops the runtime again.
    ``receipt``/``revoke_receipt``: what ``stop``/``revoke`` returned — kept
    only as the mark that it returned; each is read by its one capture
    (``observation``/``revoke_observation``) and never again.  A receipt
    whose capture began but did not complete is ``_CAPTURE_INTERRUPTED``:
    reconstructing a retirement never reads a receipt.  ``begun``: the
    captures that started (so an interruption between a return and its
    capture is followed by that one capture, never by a second).
    ``finished``: the attempting frame has left (normally or not).
    ``owed_by``: the recording-owner token (``_Recorder.token``) of the
    operation that still owes this record's interruption its first delivery,
    or ``None``.  Set only by ``_retire_installed``, when that operation's own
    attempt recorded the interruption and the publication failed, so a failed
    republication cannot lose it: that operation does not leave its recovery
    on an ordinary failure while the record names it - its own settling
    (``_settle_owed``, ``_retire_owed``) republishes the record once more
    with the interruption for the operation to raise.  Cleared once that
    publication is stored (a hand-over, not the delivery: the operation
    raises after it) - or, when that settling is not stored either, as the
    interruption is handed over all the same, the record left unpublished
    for a later settling (``RETIREMENT_NOT_STORED``).  The record existing is
    not ownership (an earlier operation's record is never adopted, whether
    its interruption was delivered or not), and a token left behind by an
    operation that an interruption ended is inert: no other operation ever
    matches it.
    """

    def __init__(self, key: str) -> None:
        self.key = key
        self.receipt: Any = _UNSET
        self.observation: Optional[_ReapObservation] = None
        self.error: Optional[Exception] = None
        self.revoked = False
        self.revoke_receipt: Any = _UNSET
        self.revoke_observation: Optional[_ReapObservation] = None
        self.errors: List[str] = []
        self.interruption: Optional[BaseException] = None
        self.interruption_evidence: Optional[Dict[str, str]] = None
        self.begun: FrozenSet[str] = frozenset()
        self.finished = False
        self.owed_by: Optional[int] = None

    def interrupted(self, exc: BaseException, recorder: _Recorder, evidence: Optional[Dict[str, str]] = None) -> None:
        """Keep the first interruption, its evidence rendered once (before the interruption is stored).

        What rendering it contained goes to ``recorder`` after both are stored.
        """
        if self.interruption is None:
            captured: Captures = ()
            if evidence is None:
                evidence, captured = _captured_exception_evidence(exc)
            self.interruption_evidence = evidence
            self.interruption = exc
            recorder.absorb_all(captured)

    def capture(self, which: str, recorder: _Recorder) -> None:
        """Capture what ``stop`` (``which="stop"``) or ``revoke`` returned, once.

        Reporting failures the capture contained go to ``recorder`` after the
        observation is stored; the receipt is never read again for them.
        This frame keeps none of them once submitted, on any exit: a getter's
        interruption the capture kept holds it through ``f_back`` (``_Reads``).

        The reader is this frame's, made before any getter runs, so the
        interruption a getter raised (``reads.interruption``) is recovered
        however the observer exits, and it and the observation are stored
        before anything here allocates.  When not even the observer's result
        can be carried back (no room), the observation is the incomplete
        ``_CAPTURE_INTERRUPTED`` and its captures are lost uncounted, as a
        failed hand-over's are: a failure of the capture, never of ``stop`` or
        ``revoke`` (R-CARRIER-1).
        """
        self.begun = self.begun | {which}
        reads = _Reads(self.receipt if which == "stop" else self.revoke_receipt)
        try:
            observation, captured = _observe_reap(reads)
        except Exception:  # no room even to carry the result back: the observation and its captures are lost
            observation, captured = _CAPTURE_INTERRUPTED, ()
        try:
            interruption = reads.interruption
            if interruption is not None:
                self.interrupted(interruption[0], recorder, interruption[1])
            if which == "stop":
                self.observation = observation
            else:
                self.revoke_observation = observation
            if interruption is not None:
                self.errors.append(f"interrupted while reading the {which} receipt: {interruption[1]['type']}")
            recorder.absorb_all(captured)
        finally:
            del captured

    def _captured(self, which: str) -> Optional[_ReapObservation]:
        returned = self.receipt if which == "stop" else self.revoke_receipt
        if returned is _UNSET:
            return None
        observation = self.observation if which == "stop" else self.revoke_observation
        return _CAPTURE_INTERRUPTED if observation is None else observation

    def ensure_captured(self, which: str, recorder: _Recorder) -> None:
        """After an interruption: capture a result that returned and whose capture never began."""
        returned = self.receipt if which == "stop" else self.revoke_receipt
        if returned is not _UNSET and which not in self.begun:
            self.capture(which, recorder)

    def retirement(self, *, earlier: bool = False, undelivered: bool = False) -> _Retirement:
        """This record as a retirement; ``earlier`` republishes it, keeping its interruption only when ``undelivered``.

        ``undelivered``: the republishing operation's own attempt recorded the
        interruption and nothing has raised it yet (``_Retirement.earlier``).
        """
        errors = list(self.errors)
        stop_attempted: Optional[bool] = None
        observation = self._captured("stop")
        if observation is not None:
            kind = {True: "clean", False: "unclean", None: "unreadable"}[observation.clean]
            stop_attempted = True
        elif self.interruption is not None:
            kind, observation = "interrupted", self._captured("revoke")
        elif self.error is not None:
            kind, observation, stop_attempted = "error", self._captured("revoke"), True
        else:
            kind, observation = "unrecorded", self._captured("revoke")
            errors.append(
                "an earlier stop attempt on this runtime recorded no result; whether stop() ran is not established"
            )
        return _Retirement(
            self.key, kind, observation, self.revoked, tuple(errors),
            interruption=self.interruption if undelivered or not earlier else None,
            interruption_evidence=self.interruption_evidence,
            stop_attempted=stop_attempted, earlier=earlier,
        )


class AdmissionDeadlineRefused(ValueError):
    """The deadline sampled at issue or renewal is not an admissible future instant.

    ``reason`` is ``clock_sample_unsupported`` (the sample is not a finite
    native int/float), ``deadline_type_unsupported``, ``deadline_nonfinite``
    or ``deadline_not_advancing``.  A ``ValueError``, as the frozen lease
    constructor's refusal of a non-advancing deadline was.
    """

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


def _checked_deadline(sample: Any, ttl: Any, recorder: _Recorder) -> Any:
    """``sample + ttl`` when it is a finite native instant strictly after ``sample``.

    Native ``OverflowError`` propagates unchanged; every other inadmissible
    deadline raises ``AdmissionDeadlineRefused``.  The sum is used unchanged:
    no rounding up, clamping or retry with another duration.  What rendering
    the refused values contained goes to the calling operation's ``recorder``.
    """
    if not is_finite_native(sample):
        raise AdmissionDeadlineRefused(
            "clock_sample_unsupported",
            f"the clock sample {_recorded_number(sample, recorder)} is not a finite int/float",
        )
    deadline = sample + ttl
    if type(deadline) not in (int, float):
        raise AdmissionDeadlineRefused(
            "deadline_type_unsupported", f"the deadline {_recorded_number(deadline, recorder)} is not an int/float",
        )
    if not is_finite_native(deadline):
        raise AdmissionDeadlineRefused(
            "deadline_nonfinite", f"the deadline {_recorded_number(deadline, recorder)} is not finite",
        )
    if not deadline > sample:
        raise AdmissionDeadlineRefused(
            "deadline_not_advancing",
            f"ttl {_recorded_number(ttl, recorder)} does not advance the clock sample "
            f"{_recorded_number(sample, recorder)}",
        )
    return deadline


_CONTEXT_OF = BaseException.__dict__["__context__"]


def _context_evidence(exc: BaseException, recorder: _Recorder) -> Optional[Dict[str, str]]:
    """Evidence of ``exc.__context__``, read through ``BaseException``'s own slot (no property of a subclass).

    An unreadable slot is no evidence, as before; its failure goes to ``recorder``.
    """
    try:
        context = _CONTEXT_OF.__get__(exc, type(exc))
    except Exception as unreadable:
        recorder.absorb(_SITE_CONTEXT_EVIDENCE, unreadable)
        return None
    return None if context is None else _recorded_evidence(context, recorder)


def _add_note(
    exc: BaseException, note: str, recorder: _Recorder, *, site: str = _SITE_NOTE, about: Any = _OWN,
) -> None:
    """Try a delivery hint without requiring the selected exception to accept it; a refusal is recorded."""
    try:
        exc.add_note(note)
    except BaseException as absorbed:
        recorder.absorb(site, absorbed, about=about)


def _set_context(
    exc: BaseException, context: Optional[BaseException], recorder: _Recorder, *, about: Any = _OWN,
) -> None:
    """Best-effort supplementary context, preserving an existing one and the selected exception."""
    if context is None or context is exc:
        return
    try:
        if exc.__context__ is None:
            exc.__context__ = context
    except BaseException as absorbed:
        recorder.absorb(_SITE_CONTEXT, absorbed, about=about)


def _note_unstored(interruption: BaseException, what: str, unstored: BaseException, recorder: Any) -> None:
    """Note on an owed interruption that the publication its delivery was to follow could not be stored.

    A hint, as every note is: an ordinary failure building or adding it is
    recorded under the operation (``recorder``) and dropped, never raised in
    the interruption's place.  Only text is kept, never ``unstored`` itself.
    """
    try:
        _add_note(interruption, _told("", [(what, unstored)], recorder), recorder)
    except Exception as unannotated:
        recorder.absorb(_SITE_DELIVERY_ANNOTATION, unannotated)


def _attach(exc: BaseException, recorder: _Recorder, *, about: Any = _OWN, **marks: str) -> None:
    """Name the retained outcome on an exception without replacing it (once).

    A correlation hint, not evidence: it is written after the outcome was
    published. Failure of an attribute or note hook, including a synchronous
    interruption, cannot replace the already selected exception; each one is
    recorded under the calling operation (``recorder``), associated with the
    outcome it names (``about``).  Building the note's text can fail too (no room): that failure is recorded
    the same way and the hint is dropped.
    """
    try:
        if all(getattr(exc, key, None) == value for key, value in marks.items()):
            return
    except BaseException as absorbed:
        recorder.absorb(_SITE_ATTACH_READ, absorbed, about=about)
    for key, value in marks.items():
        try:
            setattr(exc, key, value)
        except BaseException as absorbed:
            recorder.absorb(_SITE_ATTACH_WRITE, absorbed, about=about)
    try:
        note = "retained outcome: " + ", ".join(f"{key}={value}" for key, value in marks.items())
    except Exception as unbuilt:  # no room for the hint: it never replaces the selected exception
        recorder.absorb(_SITE_ATTACH_NOTE, unbuilt, about=about)
        return
    _add_note(exc, note, recorder, site=_SITE_ATTACH_NOTE, about=about)


def _reap_told(observation: Optional[_ReapObservation]) -> List[str]:
    """What a captured reap receipt reported, in owned words (never claims termination)."""
    told: List[str] = []
    if observation is None:
        return told
    if observation.surviving_pids:
        told.append(f"surviving pids {list(observation.surviving_pids)}")
    if observation.leftover_socket:
        told.append("left the display socket behind")
    if observation.errors:
        told.append(f"reap errors: {'; '.join(observation.errors)}")
    if observation.unreadable is not None:
        told.append(f"receipt controls not established ({observation.unreadable})")
    return told


def _retirement_summary(retirement: _Retirement) -> str:
    """A retirement's actual result in words (never claims termination)."""
    told = _reap_told(retirement.observation)
    told.extend(retirement.errors)
    if retirement.interruption_evidence is not None and not told:
        told.append(f"interrupted: {retirement.interruption_evidence['type']}")
    return "; ".join(told) or retirement.kind


def _confinement_detail(exc: BaseException) -> str:
    """A confinement reap's refusal detail in owned text, taken inside the refusal's own handler.

    The reap itself runs after that handler was left (``run_payload``, ``_admitted_bounded_operation``): an
    interruption it delivers keeps the exception state it was selected with, never the refusal as its
    ``__context__``.
    """
    return f"filesystem confinement refused: {exc}; the slot was reaped and re-proves at its next claim"


class _Owner:
    """The outcome a preparation's events belong to; opened when first needed.

    ``active``: the outcome is opened active (``OutcomeBook.active``) and
    stays retained, whatever is acknowledged, until its owner concludes it.
    """

    def __init__(
        self, outcome_id: Optional[str], kind: str, origin: str = SUPERVISOR_MINTED, *, active: bool = False,
    ) -> None:
        self.outcome_id = outcome_id
        self.kind = kind
        self.origin = origin
        self.active = active

    def record(self, book: OutcomeBook, event: Dict[str, Any]) -> OutcomeBook:
        """``book`` with ``event`` appended under this owner, opening it first if needed."""
        if self.outcome_id is None:
            self.outcome_id = new_lease_id()
        if self.outcome_id not in book.records:
            book = book.opened(self.outcome_id, self.kind, self.origin, active=self.active)
        book, _ = book.appended(self.outcome_id, event)
        return book


class _Attempt(_Owner):
    """One claim's reservation and saved evidence (the completion owner).

    Whether it is reserved or judged is read from the *published* book (its
    ID retained; still active), never from a flag an interruption could
    leave ahead of, or behind, the publication it describes.
    """

    def __init__(self, admission_id: str, origin: str, *, generation_before: int) -> None:
        super().__init__(admission_id, ADMISSION, origin, active=True)
        self.admission_id = admission_id
        self.generation_before = generation_before
        self.prepared: Optional[str] = None       # "new" | "reused"
        self.prior_reaps: List[str] = []
        self.authority_before = "unheld"

    def reserved(self, slot: "SlotState") -> bool:
        return self.admission_id in slot.outcomes.records

    def unjudged(self, slot: "SlotState") -> bool:
        return self.admission_id in slot.outcomes.active


@dataclass
class _Start:
    """What one envelope preparation did.

    ``unreadable``: a required readiness control of the start receipt could
    not be read (readiness not established).  ``captured``: the first
    interruption a start-receipt getter raised, kept until the failure was
    published.  ``interruption`` is what the caller propagates after
    publication: the retirement's (a real stop interruption keeps its
    delivery precedence) or else the captured one; ``primary`` is the cause
    it carries as context.
    """

    ready: bool = False
    phase: str = ""
    raised: Optional[BaseException] = None
    retirement: Optional[_Retirement] = None
    unreadable: bool = False
    captured: Optional[BaseException] = None

    @property
    def interruption(self) -> Optional[BaseException]:
        if self.retirement is not None and self.retirement.interruption is not None:
            return self.retirement.interruption
        return self.captured

    @property
    def primary(self) -> Optional[BaseException]:
        if self.raised is not None:
            return self.raised
        return self.captured if self.captured is not self.interruption else None


@dataclass(frozen=True)
class _LogAuthority:
    """One operation's duplicated descriptors; these are not an ownership snapshot.

    ``pinned`` is every directory this slot's authority pins, the pool and
    the slot included: owners like any other, never exempt from a route.
    ``root`` is this operation's copy of the declared evidence root, if any.
    ``entries`` are the custody entries of every duplicate here — the integer
    fields are their borrowed numbers.  They belong to the dispatched
    operation's custody; a route that accepts this authority releases them
    through it, each once, never by number.
    """

    pool_fd: int
    meta_fd: int
    pool_root: str
    pinned: frozenset[Tuple[str, int]]
    root: Optional[_EvidenceRoot]
    custody: CustodyRoot
    entries: Tuple[CustodyEntry, ...] = ()
    #: Protected-storage binding (cell mode): the enrolled client and the
    #: dispatch's slot registration.  ``None`` outside a cell.
    store: Optional[store_client.StoreClient] = None
    slot_id: Optional[str] = None
    slot_token: Optional[str] = None

    def descriptors(self) -> List[int]:
        return [self.pool_fd, self.meta_fd, *(self.root.descriptors() if self.root is not None else ())]


class _EvidenceRoute:
    """One bounded-log operation's hold on its route, from admission to close.

    ``chain`` runs from the evidence root to the log's parent.  Each entry is
    a readable open description this operation made, locked ``LOCK_SH`` (with
    the bounded retry) before its first judgment and kept locked until
    ``close``: a cooperating locker - another VT-CU authority, or a cleaner
    that honours locks - cannot take any of them exclusively for the whole
    operation.  Nothing is exempt, not even this supervisor's own pins: none
    of them may be on an evidence route, and an own slot moved onto one
    conflicts with its own authority's exclusive lock.

    A judgment (``judge``) checks, in this order: the root is still
    admissible; no held directory, or directory above the root, is a worker
    pool, a pool entry or a recorded pin; and, last, continuity - every
    directory from ``/`` down is still the inode its recorded name resolves
    to (no-follow) beneath the directory held above it, and the ``..`` walk
    from the log's parent meets exactly the recorded identities up to ``/``.
    The guard also remembers self-moves of scoped directories and readable
    ancestors. No ancestor above the root is locked; a search-only ancestor
    is compared by descriptor and name, not assumed to be watched. Neither
    observation nor an advisory lock prevents a host rename.

    ``recorder`` is the recording owner of the dispatched operation this
    route belongs to (Option B completion): every route and log method that
    contains a reporting failure - publication, reader close, the log's
    ``__exit__``, route close, ``_open_log`` - records it there, whether or
    not its own frame holds a ``dispatched`` local.

    The duplicated sink (``authority.entries``) is accepted by sharing: the
    route releases those entries at ``close`` through the dispatched
    operation's custody, so a route that is never built, or whose close is
    interrupted, leaves them to that operation's finishing owner rather
    than to a number.  ``descriptors`` holds only what the route opened.
    """

    def __init__(
        self, authority: _LogAuthority, log_file: Path,
        owners: Callable[[_LogAuthority], Tuple[set[Tuple[str, int]], set[Tuple[str, int]]]],
        recorder: _Recorder,
    ) -> None:
        self.authority = authority
        self.log_file = log_file
        self.owners = owners
        self.recorder = recorder
        self.chain: List[_HeldDirectory] = []
        self.store = authority.store
        self.slot_id = authority.slot_id
        self.slot_token = authority.slot_token
        self.route_id: Optional[str] = None
        self.guard: Any = _BrokerGuard() if self.store is not None else EvidenceGuard()
        self.descriptors: List[int] = []
        self.initial_leaf = authority.custody.entry("initial bounded-log destination")
        self.sink: Tuple[CustodyEntry, ...] = (*authority.entries, self.initial_leaf)
        self.created: List[RouteEffect] = []
        self.surviving: List[RouteEffect] = []
        self.removed: List[RouteEffect] = []
        #: Cleanup outcomes, as ``uncertain`` entries of the effects record.
        self.cleanup: List[Dict[str, Any]] = []
        #: Set once the payload command has been launched (``Popen`` returned).
        self.payload_started = False
        #: ``(written identity, verified_at_utc)`` once the ``post_replace`` judgment passed.
        self.published: Optional[Tuple[Tuple[int, int], str]] = None
        self.stage = "admission"

    # ── refusals ──

    def refusal(
        self, kind: str, reason: str, phase: str, *,
        cause: Optional[str] = None, cause_errno: Optional[int] = None,
    ) -> EvidenceRouteRefused:
        return EvidenceRouteRefused(
            kind, self.log_file, reason, phase=phase, created=self.created,
            surviving=self.surviving, removed=self.removed, cleanup=self.cleanup,
            cause=cause, cause_errno=cause_errno, payload_started=self.payload_started,
            published=self.published,
        )

    def had_effect(self) -> bool:
        """Whether the payload was launched or anything was created, linked or removed."""
        return bool(self.payload_started or self.created or self.surviving or self.removed or self.cleanup)

    def failure(self, exc: BaseException, reason: Optional[str] = None) -> BaseException:
        """``exc`` itself while this operation has had no effect; after any, a typed record of it.

        An untyped bounded-log refusal therefore always means that the payload
        was not started and that nothing was created, linked or removed; a
        failure after any of those is ``route_io_error``, names what was left
        and is reported as a partial outcome, never as a refusal.  A failure
        reading its cause/errno metadata is recorded under this route's
        operation (``recorder``), phased by the route's stage.
        """
        if not self.had_effect():
            return exc
        try:
            cause = exc if isinstance(exc, OSError) else exc.__cause__
            cause_errno = cause.errno if isinstance(cause, OSError) else None
            if cause_errno is not None:
                # Retain the integer value, not a producer's comparison/hash/format hooks.
                cause_errno = int.__int__(cause_errno)
                # A finite but unrenderable number is unavailable metadata too.
                _errno_token(cause_errno)
        except BaseException as absorbed:
            # Supplemental metadata cannot replace a failure after effects.
            self.recorder.absorb(_SITE_ROUTE_METADATA, absorbed, phase=self.stage)
            cause_errno = None
        return self.refusal(
            "route_io_error", reason or _delivery_exception(exc, self.recorder), self.stage, cause_errno=cause_errno,
        )

    # ── holding the route ──

    @property
    def leaf(self) -> int:
        return self.chain[-1].fd

    def path_of(self, name: str) -> str:
        return os.path.join(self.chain[-1].path, name)

    def pin_destination(self, name: str) -> int:
        """A held, non-writing identity until close, or -1 for atomic no-replace.

        Capture the descriptor in the dispatched operation's custody before
        the kernel returns it. Neither an interrupted handoff nor inode reuse
        can turn an old integer pair into authority to replace a new file.
        """
        try:
            capture_open(self.initial_leaf, name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.leaf)
        except FileNotFoundError:
            if self.initial_leaf.number is not None:  # an observation error is not proof of an absent name
                raise
            return -1
        st = identify(self.initial_leaf)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("the existing bounded log is not a private regular file")
        return self.initial_leaf.fd

    def admit(self) -> Tuple[str, ...]:
        """Judge the spelling, then hold the root: the components below it, or a refusal."""
        self.stage = "admission"
        root = self.authority.root
        if root is None:
            raise self.refusal(
                "evidence_root_undeclared",
                "this supervisor declares no evidence root; bounded-log evidence is accepted only beneath one",
                "admission",
            )
        absolute = os.path.abspath(self.log_file)
        if _relative_inside(absolute, self.authority.pool_root) is not None:
            raise self.refusal(
                "route_in_worker_pool",
                f"it is spelled inside the worker pool {self.authority.pool_root}, whose slots payloads can write",
                "admission",
            )
        relative = _relative_inside(absolute, root.spelling)
        if relative is None:
            raise self.refusal(
                "route_outside_evidence_root", f"it is not beneath the evidence root {root.spelling}", "admission",
            )
        parts = Path(relative).parts if relative != os.curdir else ()
        if not parts:
            raise ValueError(f"{self.log_file} names a directory, not a log")
        if len(parts) + len(root.above) >= _ROUTE_DEPTH_LIMIT:
            raise self.refusal("route_unverifiable", f"the route is more than {_ROUTE_DEPTH_LIMIT} directories deep", "admission")
        try:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=root.root.fd)
        except OSError as exc:
            raise self.refusal(
                "evidence_root_inadmissible", f"the evidence root cannot be opened readable: {exc.strerror or exc}",
                "admission", cause="not_readable", cause_errno=exc.errno,
            ) from exc
        self._hold(fd, root.root.name, root.spelling, "admission")
        if self.store is not None:
            # The broker creates every missing route component now, under its
            # exclusive name authority; enter() below only opens and judges
            # what it published.  The route is bound to this slot registration.
            if self.slot_id is None or self.slot_token is None:
                raise self.refusal(
                    "route_unverifiable", "the dispatch carries no protected-storage slot registration", "admission",
                )
            try:
                ensured = self.store.ensure_route(self.slot_id, self.slot_token, parts[:-1])
            except store_client.StoreClientError as exc:
                raise self.refusal(
                    "route_unverifiable", f"the protected-storage broker refused the route: [{exc.code}] {exc.detail}",
                    "admission", cause=exc.code, cause_errno=exc.errno,
                ) from exc
            self.route_id = ensured["route_id"]
            for made in ensured.get("created", []):
                self.created.append(RouteEffect(
                    "directory", made["path"], tuple(made["parent_identity"]), tuple(made["identity"]),
                ))
        try:
            for ancestor in root.above:
                self.guard.watch_ancestor(ancestor.fd)
        except GuardUnavailable as exc:
            raise self._guard_refusal(exc, "admission") from exc
        self.judge("admission")
        return parts

    def _open_directory(self, name: str, phase: str) -> Optional[int]:
        """A readable, no-follow descriptor for ``name`` below the leaf; ``None`` when absent."""
        try:
            return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.leaf)
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            raise self.refusal(
                "route_not_lockable",
                f"{self.path_of(name)} cannot be opened readable, so it can be neither locked nor judged",
                phase, cause_errno=exc.errno,
            ) from exc

    def _guard_refusal(self, exc: GuardUnavailable, phase: str) -> EvidenceRouteRefused:
        kind = "route_relocated" if exc.errno == errno.ESTALE else "route_unverifiable"
        return self.refusal(kind, f"kernel evidence guard: {exc}", phase, cause_errno=exc.errno)

    def _hold(self, fd: int, name: str, path: str, phase: str) -> None:
        """Own ``fd``, check its mount, lock it shared, and add it to the chain."""
        self.descriptors.append(fd)
        try:
            held = _held_directory(name, path, fd)
            mount = _mount_id(fd)
        except (OSError, SlotIdentityRefused) as exc:
            raise self.refusal(
                "route_unverifiable", f"{path} cannot be identified: {exc}", phase,
                cause_errno=getattr(exc, "errno", None),
            ) from exc
        assert self.authority.root is not None
        if mount != self.authority.root.mount:
            raise self.refusal(
                "route_mount_crossing", f"{path} is on another mount than the evidence root", phase,
            )
        problem = _lock_shared(fd)
        if problem is not None:
            kind, number, reason = problem
            raise self.refusal(kind, f"{path}: {reason}", phase, cause_errno=number)
        try:
            self.guard.watch(fd)
        except GuardUnavailable as exc:
            raise self._guard_refusal(exc, phase) from exc
        self.chain.append(held)

    def enter(self, name: str, phase: str = "open") -> bool:
        """Hold and judge the existing directory ``name``; ``False`` when there is none."""
        self.stage = phase
        fd = self._open_directory(name, phase)
        if fd is None:
            return False
        self._hold(fd, name, self.path_of(name), phase)
        self.judge(phase)
        return True

    def create(self, name: str) -> None:
        """Create the missing directory ``name`` (``0700``) under a parent judged immediately before.

        The parent's filesystem must first be able to hold the unnamed writer:
        a probe inode is opened and closed, which is itself judged for
        first.  The probe goes through the same kernel-confined unnamed open as
        the writer - ``WRITE_FILE`` beneath the held root, so a parent that has
        left it is denied by the VFS - and creates no name.  The directory is
        recorded as created the moment ``mkdir`` succeeds, so every later
        refusal names it; it is never removed.
        """
        path = self.path_of(name)
        parent = self.chain[-1].identity
        self.judge("pre_probe")
        assert self.authority.root is not None
        probe = ctypes.c_int(-1)
        try:
            try:
                self.guard.open_unnamed(self.authority.root.root.fd, self.leaf, probe)
            except GuardUnavailable as exc:
                raise self._guard_refusal(exc, "pre_probe") from exc
            except OSError as exc:
                if exc.errno in _UNNAMED_INODE_UNSUPPORTED:
                    raise _NoUnnamedInode(exc) from exc
                raise
        finally:
            if probe.value != -1:
                os.close(probe.value)
        self.judge("pre_mkdir")
        self.stage = "pre_mkdir"
        assert self.authority.root is not None
        made = ctypes.c_int()
        creation = RouteEffect("directory", path, parent, None)
        try:
            self.guard.mkdir(self.authority.root.root.fd, self.leaf, name, made)
        except GuardUnavailable as exc:
            raise self._guard_refusal(exc, self.stage) from exc
        except FileExistsError:
            pass  # A competing legitimate creator: open, lock and judge its entry below.
        except PermissionError:
            # The VFS denied the mutation. Prefer a witnessed relocation to
            # a generic EACCES; neither path retries with an unconfined mkdir.
            self.judge("pre_mkdir")
            raise
        finally:
            if made.value:
                self.created.append(creation)
        self.stage = "post_mkdir"
        fd = self._open_directory(name, "post_mkdir")
        if fd is None:
            raise self.refusal("route_relocated", f"{path} vanished right after it was made", "post_mkdir")
        if made.value:
            try:
                st = os.fstat(fd)
            except OSError:
                os.close(fd)
                raise
            self.created[-1] = dataclasses.replace(self.created[-1], identity=(st.st_dev, st.st_ino))
        self._hold(fd, name, path, "post_mkdir")
        self.judge("post_mkdir")

    def judge(self, phase: str) -> None:
        self.stage = phase
        try:
            self._judge(phase)
            self.guard.check()
        except GuardUnavailable as exc:
            raise self._guard_refusal(exc, phase) from exc
        except EvidenceRouteRefused:
            raise
        except (OSError, SlotIdentityRefused) as exc:
            raise self.refusal(
                "route_unverifiable", f"the route cannot be judged: {exc}", phase,
                cause_errno=getattr(exc, "errno", None),
            ) from exc

    def _judge(self, phase: str) -> None:
        root = self.authority.root
        assert root is not None and self.chain
        problem = (
            _broker_root_inadmissibility(
                os.fstat(self.chain[0].fd),
                (self.store.store_status or {}).get("evidence", {}).get("identity"),
            )
            if self.store is not None else _root_inadmissibility(os.fstat(self.chain[0].fd))
        )
        if problem is not None:
            cause, reason = problem
            raise self.refusal("evidence_root_inadmissible", reason, phase, cause=cause)
        try:
            entries, pins = self.owners(self.authority)
        except (OSError, ValueError, SlotIdentityRefused) as exc:
            raise self.refusal(
                "route_ownership_unknown", f"the worker pool's entries or identity records cannot be read: {exc}",
                phase,
            ) from exc
        held = [*root.above, *self.chain]
        for directory in held:
            if _holds_pool_metadata(directory.fd):
                raise self.refusal(
                    "route_in_worker_pool", f"{directory.path} is a worker pool; evidence never goes inside one", phase,
                )
            if directory.owner_key in entries:
                raise self.refusal("route_in_worker_pool", f"{directory.path} is an entry of the worker pool", phase)
            if directory.owner_key in pins:
                raise self.refusal(
                    "route_recorded_owner", f"{directory.path} is a directory a slot authority pinned", phase,
                )
        # Continuity last: whatever moved while the owners were read is seen here.
        for parent, child in zip(held, held[1:]):
            try:
                named = os.stat(child.name, dir_fd=parent.fd, follow_symlinks=False)
                bound: Optional[Tuple[int, int]] = (named.st_dev, named.st_ino)
            except FileNotFoundError:
                bound = None
            if bound != child.identity:
                raise self.refusal(
                    "route_relocated",
                    f"{child.path} no longer names the directory held for it beneath {parent.path}",
                    phase,
                )
        walker: Optional[int] = None
        try:
            current = held[-1].fd
            for expected in reversed(held):
                st = os.fstat(current)
                if (st.st_dev, st.st_ino) != expected.identity:
                    raise self.refusal(
                        "route_relocated",
                        f"walking '..' from {held[-1].path} met {st.st_dev}:{st.st_ino} where "
                        f"{expected.path} ({expected.identity[0]}:{expected.identity[1]}) was held",
                        phase,
                    )
                above = os.open("..", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=current)
                if walker is not None:
                    os.close(walker)
                walker = current = above
            st = os.fstat(current)
            if (st.st_dev, st.st_ino) != held[0].identity:
                raise self.refusal(
                    "route_relocated", f"the held chain above {held[-1].path} no longer ends at /", phase,
                )
        finally:
            if walker is not None:
                os.close(walker)

    def close(self, pending: Optional[BaseException] = None) -> None:
        """Release every lock and descriptor this operation holds; a failed release never replaces ``pending``.

        Every descriptor is closed even when one of them fails.  With
        ``pending`` - the stop already on its way out - the failure is a note
        on it.  Without one it is raised, typed with this operation's effects
        (``failure``): after a publication it names the published log, which a
        failed release cannot erase.  The accepted sink duplicates are
        released last, through their custody entries: each once, whatever
        happened to them before.
        """
        descriptors, self.descriptors = self.descriptors, []
        sink, self.sink = self.sink, ()
        failed: Optional[OSError] = None
        try:
            self.guard.close()
        except OSError as exc:
            failed = exc
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except OSError as exc:
                if failed is None:
                    failed = exc
        for entry in reversed(sink):
            if release(entry) == UNCERTAIN and failed is None:
                failed = uncertain_error(entry)
        if failed is None:
            return
        reason = f"{self.log_file} route descriptors could not all be released: {failed.strerror or failed}"
        if pending is not None:
            pending.add_note(reason)
            return
        failure = self.failure(failed, reason)
        if failure is failed:
            raise failed
        raise failure from failed


class _BoundedLog:
    """Write an unnamed inode this operation created, then publish it by name.

    The bytes go only to an unnamed ``O_TMPFILE`` inode: while the payload
    streams, no name exists for anyone to open or link.  There is no named
    writable substitute; storage without unnamed inodes is refused before the
    payload starts (``UnsharedWriterUnavailable``).  No preexisting leaf is
    ever opened for writing or truncated.  The route's shared locks stay held
    from admission until ``close``, after the last judgment.  Closing a failed
    operation drops the writer, which frees an inode that never had a name.

    Publication judges the route immediately before the first name exists
    (``pre_link``), once the staging name exists (``post_link``) and once the
    final name exists (``post_replace``, the final verification).  The first
    name is made by a joined native thread that Landlock confines to
    regular-file creation beneath the held evidence root and that links the
    exact read-only descriptor of the unnamed inode (``linkat`` with
    ``AT_EMPTY_PATH``), never a pathname.  The staging name is renamed to the
    final name in the same held directory by another such thread and only
    while it still names that same inode; a name already observed to be
    another inode is never renamed or removed.  Cleanup after a failed
    ``renameat2`` asks the same guard to unlink the staging name only while its
    identity matches the exact read-only descriptor.  Ordinary VFS has no
    link/rename/unlink-if-inode primitive: the identity comparison is
    immediately before the mutation in that thread, but a same-user actor can
    still replace the name in the interval, and that residual race is not
    detectable here.  The unnamed ``O_TMPFILE`` allocation is confined by
    ``WRITE_FILE`` beneath the held root, so a parent that has left it is
    denied by the VFS; it still creates no directory entry, and the first name
    ever made for the inode is the guarded link.  What the final name was
    before the payload ran decides publication: an absent destination is
    created with an atomic ``RENAME_NOREPLACE`` (a late occupant makes the
    publication fail ``EEXIST`` and is never touched), while an existing one
    is replaced only while it still names the initial object.  That initial
    object is held by a read-only, non-writing ``O_PATH`` descriptor in the
    route's custody until close, so its inode cannot be freed and its
    ``st_dev``/``st_ino`` cannot be reused before the comparison; the native
    thread compares ``fstat`` of that descriptor immediately before the
    rename.  If that name is vacant at publication, the rename is also
    ``RENAME_NOREPLACE``, so a late occupant fails ``EEXIST`` untouched and is
    never displaced.  For a same-named held object, ordinary VFS has no atomic
    inode-CAS: a swap after that comparison is not seen.  A late hardlink to the old inode
    leaves the name's identity unchanged and its bytes intact.  A refusal before the link names nothing.  A refusal after it
    removes nothing: the staging or final name stays where it is and the
    refusal names it with its identities.  Not claimed here: the unnamed inode can still be
    reopened or linked through ``/proc/<pid>/fd`` by a same-user host process
    while this process is dumpable, the staging name exists between its link
    and the replace (F5a/F5b), and a relocation after the last judgment is not
    seen.  A publication records the written
    identity and the time its final judgment completed (``published``), and
    the final name stays among the operation's effects: a failure after it -
    the reader, the writer or a route descriptor failing to close - is a
    partial outcome naming the published log, never a success and never an
    exception that drops it.  Nothing that fails while closing replaces a
    stop already on its way out.  The success receipt's ``log_path`` stays
    the caller's spelling, not a verified location.
    """

    def __init__(self, stream: Any, name: str, route: _EvidenceRoute, destination: int) -> None:
        self.stream = stream
        self.name = name
        self.route = route
        self.parent = route.leaf
        self.log_file = route.log_file
        #: Held O_PATH descriptor or -1 for an initially vacant destination.
        self.destination = destination
        self._reader: Optional[int] = None
        #: Set when the brokered handoff detached the raw writer; the buffered
        #: object is then unusable and its close is not attempted again.
        self._writer_detached = False

    @property
    def published(self) -> Optional[Tuple[Tuple[int, int], str]]:
        """``(written identity, verified_at_utc)`` once the ``post_replace`` judgment passed."""
        return self.route.published

    def __enter__(self) -> Any:
        self.route.stage = "payload"
        return self.stream

    def launched(self) -> None:
        """The payload command was launched (``Popen`` returned): every later stop had an effect."""
        self.route.payload_started = True

    def failure(self, exc: BaseException, reason: str) -> BaseException:
        """The route's typed record of a failure; after ``launched`` it is never ``exc`` itself.

        Its contained metadata failures go to the route's recording owner (the dispatch).
        """
        return self.route.failure(exc, reason)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is None:
                self._publish()
            elif isinstance(exc, Exception) and not isinstance(
                exc, (EvidenceRouteRefused, UnsharedWriterUnavailable),
            ):
                failure = self.route.failure(exc)
                if failure is not exc:
                    if isinstance(exc, SlotIdentityRefused):
                        raise failure from exc
                    # Not a refusal: the exception propagates, naming what was left.
                    exc.add_note(str(failure))
        except BaseException as raised:
            self.close(pending=raised)
            raise
        self.close(pending=exc)

    def _publish(self) -> None:
        try:
            self._link_and_replace()
        except BaseException as stopped:
            self._close_reader(pending=stopped)
            raise
        self._close_reader()

    def _link_and_replace(self) -> None:
        route = self.route
        if route.store is not None:
            self._publish_brokered()
            return
        staging = f".vtcu-log-{secrets.token_hex(16)}"
        staged: Optional[RouteEffect] = None
        try:
            route.stage = "pre_link"
            self.stream.flush()
            route.judge("pre_link")
            source = self.stream.fileno()
            self._reader = readonly = os.open(f"/proc/self/fd/{source}", os.O_RDONLY | os.O_CLOEXEC)
            original, reopened = os.fstat(source), os.fstat(readonly)
            if (original.st_dev, original.st_ino) != (reopened.st_dev, reopened.st_ino):
                raise ValueError("the unnamed evidence inode changed while closing its writer")
            written = (original.st_dev, original.st_ino)
            # Close the supervisor's writable description before publishing
            # any name. Hardlinks to staging or the final leaf cannot share
            # a later supervisor write; replacement never truncates the old inode.
            self.stream.close()
            route.stage = "link"
            linked = ctypes.c_int()
            try:
                try:
                    route.guard.link(
                        route.authority.root.root.fd, self.parent, readonly, staging, linked,
                    )
                except GuardUnavailable as exc:
                    raise route._guard_refusal(exc, "link") from exc
            finally:
                # The native thread sets ``linked`` as soon as the name exists,
                # so an interruption on the way back still records what was made.
                if linked.value:
                    staged = RouteEffect(
                        "staging_name", route.path_of(staging), route.chain[-1].identity, written,
                    )
                    route.surviving.append(staged)
            route.judge("post_link")
            route.stage = "replace"
            replaced = ctypes.c_int()
            final = RouteEffect("final_name", route.path_of(self.name), route.chain[-1].identity, written)
            try:
                try:
                    route.guard.replace(
                        route.authority.root.root.fd, self.parent, readonly, staging, self.name, replaced,
                        self.destination,
                    )
                except GuardUnavailable as exc:
                    raise route._guard_refusal(exc, "replace") from exc
            finally:
                # renameat2 made the final name and removed the staging one; an
                # interruption on return never leaves the receipt naming a name
                # this operation already moved away.
                if replaced.value:
                    if staged in route.surviving:
                        route.surviving.remove(staged)
                    staged = None
                    route.surviving.append(final)
            route.judge("post_replace")
            verified_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            # The final name stays in ``surviving``: no later failure erases a publication.
            route.published = (written, verified_at)
        except EvidenceRouteRefused:
            # Whatever this operation named stays where it is; the refusal names it.
            raise
        except (OSError, ValueError) as exc:
            note = self._remove_staging(staging, staged) if staged is not None else ""
            failure = route.failure(exc, f"{self.log_file} could not be published: {exc}{note}")
            if failure is exc:
                raise
            raise failure from exc

    def _publish_brokered(self) -> None:
        """Sealed-memfd handoff: the broker alone names the published object.

        The owner flushes, verifies the unnamed inode through a read-only
        alias (the retained worker-output validation), seals it against any
        further write/shrink/grow/reseal, and hands the descriptor over.  The
        broker copies into its own ``O_TMPFILE``, links staging and renames
        under its exclusive name authority, recording intent and outcome; the
        receipt's identity is the published object the broker recorded.  A
        lost broker is a truthful uncertainty, never a silent retry.
        """
        route = self.route
        raw = None
        source = -1
        try:
            route.stage = "pre_link"
            self.stream.flush()
            route.judge("pre_link")
            raw = self.stream.detach()
            self._writer_detached = True
            source = raw.fileno()
            self._reader = readonly = os.open(f"/proc/self/fd/{source}", os.O_RDONLY | os.O_CLOEXEC)
            original, reopened = os.fstat(source), os.fstat(readonly)
            if (original.st_dev, original.st_ino) != (reopened.st_dev, reopened.st_ino):
                raise ValueError("the unnamed evidence inode changed while closing its writer")
            fcntl.fcntl(source, fcntl.F_ADD_SEALS, _BROKER_SEALS)
            route.stage = "link"
            expected = None if self.destination == -1 else [os.fstat(self.destination).st_dev,
                                                            os.fstat(self.destination).st_ino]
            assert route.store is not None and route.route_id is not None and route.slot_token is not None
            response = route.store.publish(route.route_id, route.slot_token, self.name, expected, source)
            route.stage = "replace"
            published = (response["published"][0], response["published"][1])
            route.surviving.append(RouteEffect(
                "final_name", route.path_of(self.name), route.chain[-1].identity, published,
            ))
            route.judge("post_replace")
            route.published = (published, response["verified_at"])
        except store_client.StoreClientError as exc:
            self._absorb_broker_effects(exc.effects)
            if exc.code in ("broker_lost", "broker_timeout", "storage_broker_unavailable"):
                route.cleanup.append(_uncertainty("publication_interrupted", route.path_of(self.name)))
            failure = route.failure(exc, f"{self.log_file} could not be published: [{exc.code}] {exc.detail}")
            if failure is exc:
                raise
            raise failure from exc
        except (OSError, ValueError) as exc:
            failure = route.failure(exc, f"{self.log_file} could not be published: {exc}")
            if failure is exc:
                raise
            raise failure from exc
        finally:
            if raw is not None:
                raw.close()

    def _absorb_broker_effects(self, effects: Dict[str, Any]) -> None:
        """The broker's recorded effects as this route's typed effect lists."""
        route = self.route
        directory = route.chain[-1].identity if route.chain else (0, 0)
        for item in effects.get("surviving", []):
            identity = item.get("identity")
            route.surviving.append(RouteEffect(
                item.get("kind", "final_name"), item.get("path", ""), directory,
                None if identity is None else (identity[0], identity[1]),
            ))
        for item in effects.get("removed", []):
            identity = item.get("identity")
            route.removed.append(RouteEffect(
                item.get("kind", "staging_name"), item.get("path", ""), directory,
                None if identity is None else (identity[0], identity[1]),
            ))
        for item in effects.get("cleanup", []):
            route.cleanup.append(item)

    def _close_reader(self, pending: Optional[BaseException] = None) -> None:
        """Close the read-only descriptor the name was linked through; a failure never replaces ``pending``.

        Without ``pending`` the log was just published, so a failure is typed
        with the operation's effects - a partial outcome naming the published
        log - never an exception that drops it.
        """
        reader, self._reader = self._reader, None
        if reader is None:
            return
        try:
            os.close(reader)
        except OSError as exc:
            reason = f"{self.log_file} reader could not be closed: {exc.strerror or exc}"
            if pending is not None:
                pending.add_note(reason)
                return
            raise self.route.failure(exc, reason) from exc

    def _remove_staging(self, staging: str, staged: RouteEffect) -> str:
        """After ``renameat2`` itself failed: remove the staging name only while it is still ours.

        No judgment refused here, so the held directory was judged with the
        name in it a moment before.  The native guard unlinks only a name whose
        current inode is the exact read-only descriptor this operation linked;
        ordinary VFS has no unlink-if-inode operation, so the comparison is
        immediately before ``unlinkat`` in the same thread and a same-user
        actor can still replace the name in that interval.  A removed name is
        recorded in ``removed`` - with what this operation had linked there -
        and as ``removed_unverified`` (not atomically verified); a name already
        gone is ``absent_at_cleanup``; a name that is no longer that inode, or
        any refusal or failure to remove, leaves the name in ``surviving`` and
        is ``cleanup_failed``.
        """
        route = self.route
        assert route.authority.root is not None
        reader = self._reader
        removed = ctypes.c_int()
        try:
            if reader is None:
                # A staged name cannot exist without the descriptor it was linked through.
                raise OSError(errno.ESTALE, os.strerror(errno.ESTALE))
            route.guard.unlink(route.authority.root.root.fd, self.parent, reader, staging, removed)
        except FileNotFoundError as exc:
            route.surviving.remove(staged)
            route.cleanup.append(_uncertainty("absent_at_cleanup", staged.path, exc.errno))
            return " (the staging name was already gone)"
        except GuardUnavailable as exc:
            # A latched or unavailable guard never mutates; the name stays and is named.
            route.cleanup.append(_uncertainty("cleanup_failed", staged.path, exc.errno))
            return f" (the staging name was left: the kernel evidence guard refused the cleanup: {exc})"
        except OSError as exc:
            route.cleanup.append(_uncertainty("cleanup_failed", staged.path, exc.errno))
            if exc.errno == errno.ESTALE:
                return " (the staging name no longer names the inode this operation linked; it was left)"
            return f" (the staging name could not be removed: {exc.strerror or exc})"
        finally:
            # The native thread sets ``removed`` as soon as unlinkat succeeded, so
            # an interruption on the way back cannot claim the name survived.
            if removed.value:
                if staged in route.surviving:
                    route.surviving.remove(staged)
                route.removed.append(staged)
                route.cleanup.append(_uncertainty("removed_unverified", staged.path))
        return " (the staging name was removed by identity-checked name)"

    def discard_writer(self) -> None:
        """Drop the writer; its inode never had a name, so nothing else is removed."""
        if self._writer_detached:
            return
        try:
            self.stream.close()
        except OSError as exc:
            raise SlotIdentityRefused(
                f"payload log refused: {self.log_file} writer could not be closed: {exc}"
            ) from exc

    def close(self, pending: Optional[BaseException] = None) -> None:
        """Drop the writer and release the route; nothing that fails here replaces ``pending``.

        Without ``pending`` a writer that cannot close is raised, after the
        route is released; after a publication its receipt is a partial outcome
        naming the published log (``run_payload_bounded``).
        """
        closing: Optional[SlotIdentityRefused] = None
        try:
            self.discard_writer()
        except SlotIdentityRefused as failed:
            if pending is None:
                closing = pending = failed
            else:
                pending.add_note(str(failed))
        finally:
            self.route.close(pending=pending)
        if closing is not None:
            raise closing


class _Dispatched:
    """Execution truth and completion obligations, retained independently of the caller.

    A finishing owner is reserved before admission.  Builtin gates witness
    execution and caller departure normally.  If an interruption skips the
    bytecode that invokes a context exit, the owner independently observes
    departure of the exact registered synchronous frame, never merely a
    timeout, before bypassing that private gate.

    ``recorder`` is this operation's recording owner in the supervisor's
    diagnostic journal (Option B completion): every reporting failure
    contained while this dispatch owns the call - including in its log,
    route and nested retirement paths - is an owned summary there, never a
    retained failure object.  ``diagnostics()`` reads that entry.

    The finishing owner records what its steps meet (``failed``,
    ``interruption``) only after the state they leave is stored, and a
    record those lists have no room for - or a failure that ends the finish
    before its steps are done - is kept by stores into this record's own
    slots, nothing allocated: it is told and delivered as a recorded one is
    (``failures_told``, ``interruptions_told``), and an unfinished phase is
    never read as a clean finish (FRQ-1).
    """

    def __init__(
        self, lease: _Presented, log_file: Path, journal: _DiagnosticJournal, slot: Optional[SlotState],
    ) -> None:
        self.key = secrets.token_hex(16)
        # The descriptors this operation duplicates for its log sink are
        # registered here before they are taken; the finishing owner releases
        # whatever no route released.
        self.custody = CustodyRoot(f"dispatch {self.key}")
        # The payload process, recorded as soon as ``Popen`` returns: the
        # finishing owner reaps it and closes its stdout pipe once the
        # operation is over, so a stop retained here for diagnosis (with its
        # traceback frames) never keeps a pipe open or a child unreaped.
        self.process: Optional[subprocess.Popen] = None
        self.process_settled = False
        self.lease = lease
        self.log_file = log_file
        # Own the value as soon as construction returns, before descriptor
        # access or admission can fail. Diagnostic tracebacks may retain it,
        # but only after the completion owner has attempted its close.
        self.command: Optional[Sequence[str]] = None
        self.command_attempted = False
        self.command_close_complete = False
        self.admitted = False
        self.counted = False
        self.claims = [True]
        self.failures: List[Tuple[str, Exception]] = []
        self.interrupted: List[BaseException] = []
        # Record each v3 step before any fallible call to the diagnostic list.
        # One fallback slot cannot hold both failures if that list cannot grow.
        self.command_close_failure: Optional[BaseException] = None
        self.authority_release_failure: Optional[BaseException] = None
        # What the finish could not record in those lists - no room to grow them, or what ended it before its steps
        # were done: the first failure (with what it was) and the first interruption, each kept by stores into
        # these slots, nothing allocated, and told or delivered as recorded ones are.
        self.unrecorded_what = FINISH_NOT_COMPLETED
        self.unrecorded_failure: Optional[BaseException] = None
        self.unrecorded_interruption: Optional[BaseException] = None
        self.opened: List[_BoundedLog] = []
        self.outcome: Optional[BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal] = None
        self.stop: Optional[BaseException] = None
        self.phase = "reserved"
        self.authority_pending = False
        self.finished = False
        self.wait_interrupted: Optional[BaseException] = None
        self.abandoned = False
        self.delivered = False
        # Normal exit from the protected API handoff, not a consumer ACK.
        self.handoff_complete = False
        self.caller_ident = _thread.get_ident()
        self.caller_frame: Any = None
        self.execution_frame: Any = None
        self.gate_recoveries: List[str] = []
        # The exact runtime this operation was admitted on (its drain target).
        self.runtime: Any = None
        self.quota_watch: Optional[_QuotaWatch] = None
        self.execution = _thread.allocate_lock()
        self.caller = _thread.allocate_lock()
        self.done = _thread.allocate_lock()
        self.done.acquire()
        self.recorder = journal.owner(
            "dispatch", slot=slot, slot_id=lease.slot_id, dispatch_key=self.key, lease_id=lease.lease_id,
            subject=self,
        )

    def diagnostics(self) -> Optional[Dict[str, Any]]:
        """This operation's journal entry as detached owned data, or ``None`` while it holds no record."""
        entries = self.recorder.journal.snapshot(self.recorder.token)["entries"]
        return entries[0] if entries else None

    def wait_gate(self, gate: Any, *, execution: bool) -> bool:
        """Acquire a gate, or independently witness that its protected frame left.

        A tracing callback can request a real signal immediately before a
        normal context exit calls the builtin unlock.  Never depend on the
        interrupted caller to repair that gate.  Only the reserved owner
        uses this fallback, and it never releases a still-active caller's
        gate or any slot/state/authority lock.
        """
        while not gate.acquire(timeout=0.1):
            # Capture the registered frames BEFORE the stack snapshot.  A
            # pre-entry snapshot must never be combined with a newly admitted
            # operation's frame/flags and mistaken for execution departure.
            caller_frame = self.caller_frame
            execution_frame = self.execution_frame
            stopped_before_entry = (
                execution_frame is None and (self.stop is not None or self.outcome is not None)
            )
            try:
                frame = sys._current_frames().get(self.caller_ident)
                caller_live = execution_live = False
                while frame is not None:
                    caller_live |= frame is caller_frame
                    execution_live |= frame is execution_frame
                    frame = frame.f_back
            except BaseException as unavailable:
                # An audit hook may refuse inspection.  That is not proof of
                # departure: retain the owner and await the real gate or a
                # later successful observation instead of finalizing early.
                self.recorder.absorb(_SITE_FRAME_INSPECTION, unavailable)
                self.report(logging.ERROR)
                continue
            execution_left = (
                execution and (
                    (execution_frame is not None and not execution_live) or stopped_before_entry
                )
            )
            if not caller_live or execution_left:
                self.gate_recoveries.append("execution" if execution else "caller")
                return False
        return True

    def failed(self, what: str, failure: BaseException) -> None:
        """Record a failure of this operation's finish as ``(what, failure)``; never raises an ordinary exception.

        ``failures`` holds it.  When that list cannot grow (no room), the
        first such failure is kept in this record's own slots instead - two
        stores, nothing allocated - and is told all the same (``failures_told``).  A
        caller that kept it there first, by those stores, before calling
        anything (a call can itself need room: a code object's first entry
        under an active tracer or monitoring tool allocates) has the slots
        freed once the list holds it, so it is told once.
        """
        try:
            self.failures.append((what, failure))
        except Exception:
            if self.unrecorded_failure is None:
                self.unrecorded_what = what
                self.unrecorded_failure = failure
        else:
            if self.unrecorded_what == what and self.unrecorded_failure is failure:
                self.unrecorded_failure = None

    def interruption(self, interrupted: BaseException) -> None:
        """Record an interruption of this operation's finish; never raises an ordinary exception.

        ``interrupted`` holds it.  One that list has no room for is kept in
        this record's own slot instead (the first; one store) and keeps its
        precedence when the call's outcome is delivered.
        """
        try:
            self.interrupted.append(interrupted)
        except Exception:
            if self.unrecorded_interruption is None:
                self.unrecorded_interruption = interrupted
        else:
            if self.unrecorded_interruption is interrupted:
                self.unrecorded_interruption = None

    def failures_told(self) -> List[Tuple[str, BaseException]]:
        """The finish's failures, preserving the order of close and release even if recording failed.

        Once the finish has ended (``finished``) in any phase but
        ``finished`` with nothing recorded or kept to say why - no failure and
        no interruption - that it did not complete is told
        (``FINISH_NOT_COMPLETED``): an unfinished phase never reads as a
        clean finish.  A failure both listed and kept is told once.
        """
        told: List[Tuple[str, BaseException]] = list(self.failures)
        kept = self.unrecorded_failure
        close, release = self.command_close_failure, self.authority_release_failure
        if kept is not None and not (
            (self.unrecorded_what == COMMAND_NOT_CLOSED and kept is close)
            or (self.unrecorded_what == AUTHORITY_NOT_RELEASED and kept is release)
        ):
            if not any(what == self.unrecorded_what and found is kept for what, found in told):
                told.append((self.unrecorded_what, kept))
        if close is not None and not any(what == COMMAND_NOT_CLOSED for what, _ in told):
            # Process settlement precedes command close; sink, drain and release follow it.
            index = next((i for i, (what, _) in enumerate(told) if what != PROCESS_NOT_SETTLED), len(told))
            told.insert(index, (COMMAND_NOT_CLOSED, close))
        if release is not None and not any(what == AUTHORITY_NOT_RELEASED for what, _ in told):
            told.append((AUTHORITY_NOT_RELEASED, release))
        if (self.finished and self.phase != "finished" and not told and not self.interrupted
                and self.unrecorded_interruption is None):
            told.append((FINISH_NOT_COMPLETED, RuntimeError(f"the finish ended in phase {self.phase}")))
        return told

    def interruptions_told(self) -> List[BaseException]:
        """Every interruption of this finish: those recorded, then the one kept in this record's slot (once)."""
        told = list(self.interrupted)
        kept = self.unrecorded_interruption
        if kept is not None and not any(found is kept for found in told):
            told.append(kept)
        return told

    def report(self, level: int) -> None:
        """A diagnostic sink cannot stop completion or replace execution truth.

        Nothing is built before the guard: with no room even to spell the
        operation's key, the report is lost (recorded as such) and the
        finishing owner still goes on to its tail.
        """
        message = "bounded operation"
        recorder = self.recorder
        try:
            message = f"bounded operation {self.key}"
            message = (
                f"{self.describe()}; failures={_told('', self.failures_told(), recorder)}; "
                f"interruptions={_delivery_repr(self.interruptions_told(), recorder)}"
            )
            _LOG.log(level, "%s", message)
        except BaseException as failed:
            recorder.absorb(_SITE_REPORT_SINK, failed)
            try:
                diagnostic = "; finalization diagnostic sink failed: " + _delivery_exception(failed, recorder)
                os.write(2, (message + diagnostic + "\n").encode("utf-8"))
            except BaseException as fallback_failed:
                recorder.absorb(_SITE_REPORT_FALLBACK, fallback_failed)

    def describe(self) -> str:
        recorder = self.recorder
        try:
            publication = [log.published for log in self.opened if log.published is not None]
            return (
                f"bounded operation {self.key}, slot={self.lease.slot_id}, lease={self.lease.lease_id}, "
                f"log={str(self.log_file)!r}, phase={self.phase}, counted={self.counted}, "
                f"command_attempted={self.command_attempted}, command_close_complete={self.command_close_complete}, "
                f"authority_release_pending={self.authority_pending}; outcome={_delivery_repr(self.outcome, recorder)}; "
                f"stop={_delivery_repr(self.stop, recorder)}; observed_publications={publication!r}; "
                # Recorded failures are named from their owned summaries (site, constant-read
                # type, occurrences): naming one never runs its (possibly hostile) code again.
                f"gate_recoveries={self.gate_recoveries!r}; "
                f"diagnostic_failures={recorder.journal.named(recorder)}"
            )
        except BaseException as failed:
            recorder.absorb(_SITE_DESCRIBE, failed)
            return "bounded operation diagnostic unavailable"


class _BoundedHandoff:
    """The caller gate/handoff scope; transporting an exception requires no attribute writes."""

    def __init__(self, supervisor: Supervisor, dispatched: _Dispatched, *, inline: bool) -> None:
        self.supervisor = supervisor
        self.dispatched = dispatched
        self.inline = inline

    def __enter__(self) -> None:
        self.dispatched.caller.acquire()

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        try:
            if exc_type is None:
                self.dispatched.handoff_complete = True
                if self.inline:
                    self.supervisor._retire_finalization(self.dispatched)
        finally:
            self.dispatched.caller.release()
            if self.inline:
                # Inline completion already finished and reported on this thread; the
                # caller's translation was the last writer as this operation.
                self.dispatched.recorder.complete()


class Supervisor:
    """Claim/reap/reset over a fixed pool of isolated worker slots.

    ``pool`` is required: the directory every slot must be a direct child
    of. Only the own slot is granted to each allow-list sandbox; the domain
    declaration remains mandatory for layout and observed-sibling checks.
    A slot elsewhere is refused, never assigned an inferred pool.

    Runtime ownership: every created-and-started runtime is stopped at most
    once — immediately when its start fails or raises, when a failed issue
    retires what it prepared, otherwise at reap, reset or shutdown, or when
    the last operation on a runtime a failed issue left pending completes —
    and is recorded in the supervisor's ledger from the moment it is handed
    to ``start()`` until a clean retirement has been published.  A stop that
    raises is followed by forced revocation and never leaves ``slot.runtime``
    installed.  A retirement that is not clean keeps the runtime in the ledger
    under an uncertain cleanup obligation: the slot refuses claims and resets,
    and its authority is kept, until the process ends.  A failed start
    leaves its slot holding no runtime and keeps the start receipt; it is not
    a slot reap, because no lease was ever bound to that envelope.  Every
    admission and lifecycle outcome is retained in the slot's outcome book
    (``admission_outcome``, ``outcome_load``, ``acknowledge``).

    Concurrency: each slot has its own lock; every state transition on the
    slot holds it, payload execution does not.  ``shutdown()`` is terminal.

    Slot authority: each slot is used under exactly one ``SlotOwnership``
    (``slot_identity``), taken on the first claim/reset — after the
    declaration and pool layout have been judged — and kept for the whole
    supervisor lifetime, across claims, reaps, generations and resets.  It is
    passed to every real runtime (``bind_ownership``) so one authority covers
    the supervisor, the envelope and every sandbox it launches, and it is
    released only by ``shutdown()`` — immediately where no payload operation
    is in flight, and otherwise by the moment the slot's last in-flight
    operation completes: an authority is never closed under an operation
    still using it, nor while the slot owes a cleanup obligation, and an
    authority whose acquisition failed is ``unknown`` and never released as
    held.  The authority pins the pool, the slot and every declared
    root by inode; a slot
    whose identity changes is refused on the next claim, reset, heartbeat and
    dispatch — permanently for that authority and, through the pool-local
    record, for every later one — and it is never re-proved, re-adopted or
    wiped.  The rule holds for an injected factory object too: the supervisor
    judges its own authority before every operation, so a stand-in runtime is
    never a way to use a slot the supervisor could not authorize.  A payload
    operation in flight is counted (``SlotState.operations``: its token is in
    the slot's ``in_flight`` set) and refuses a reset, which would otherwise
    wipe the roots it is using; the count drains exactly once when the
    operation is finished, even when its payload command cannot be closed:
    a bounded operation is finished on a thread of its own, and
    ``run_payload`` counts out by its token's discard, one C-level call no
    interruption of the calling thread can skip (R-SIGNAL).

    Evidence root: bounded-log evidence (``run_payload_bounded``) is accepted
    only beneath ``evidence_root``, a directory the operator declares.  It is
    opened, verified (``_declare_evidence_root``) and held from construction
    until ``shutdown()``; an inadmissible root raises ``EvidenceRouteRefused``
    (``evidence_root_inadmissible``) here, and a supervisor without one
    refuses every bounded-log dispatch (``evidence_root_undeclared``).  No
    route is ever redirected: one outside the root, or spelled inside the
    pool, refuses.
    """

    def __init__(
        self,
        specs: Sequence[WorkerSpec],
        *,
        pool: Union[str, os.PathLike[str]],
        clock: Callable[[], float] = time.time,
        runtime_factory: Optional[Callable[[WorkerSpec], WorkerRuntime]] = None,
        wiper: Optional[Callable[[Dict[str, str]], None]] = None,
        evidence_root: Optional[Union[str, os.PathLike[str]]] = None,
        outcome_capacity: Optional[OutcomeCapacity] = None,
    ) -> None:
        # L6 secure cell: no slot authority, lock, lease or evidence route is
        # taken by an unadmitted process.  This is before every effect below
        # (including the evidence root's descriptors).
        cell_refusal = _cell_owner_refusal(namespace_init=True)
        if cell_refusal is not None:
            raise SlotIdentityRefused(
                f"{OWNERSHIP_REFUSED}{CELL_REFUSED}{cell_refusal}; no slot authority is taken"
            )
        if runtime_factory is not None and _cell_required():
            raise SlotIdentityRefused(
                f"{OWNERSHIP_REFUSED}{CELL_REFUSED}an injected runtime factory is not a supported"
                " secure-cell launch; no slot authority is taken"
            )
        if outcome_capacity is not None and not isinstance(outcome_capacity, OutcomeCapacity):
            raise TypeError("outcome_capacity must be an OutcomeCapacity or None")
        if not isinstance(pool, (str, os.PathLike)) or not os.fspath(pool):
            raise TypeError("pool must name the directory holding every worker slot")
        if not specs:
            raise ValueError("supervisor needs at least one worker spec")
        seen: set[str] = set()
        displays: set[str] = set()
        for spec in specs:
            if spec.slot_id in seen:
                raise ValueError(f"duplicate slot_id: {spec.slot_id!r}")
            if spec.display in displays:
                raise ValueError(f"duplicate display: {spec.display!r}")
            seen.add(spec.slot_id)
            displays.add(spec.display)
        self._pool = Path(os.fspath(pool))
        self._clock = clock
        self._runtime_factory = runtime_factory or self._default_runtime
        # ``None`` means the identity-verified, descriptor-anchored wipe of
        # the slot's own roots; an injected wiper is a trusted seam that
        # receives the declared roots exactly as before.
        self._wiper = wiper
        self._slots: Dict[str, SlotState] = {
            spec.slot_id: SlotState(spec=spec) for spec in specs
        }
        # One lock per slot serializes its state transitions (re-entrant:
        # claim/heartbeat/run_payload call gate under it).  Every lock here is
        # a custody lock (``lock_custody``): no interruption leaves one held;
        # shutdown and the finishing owner take theirs through ``holding``.
        self._slot_locks: Dict[str, CustodyLock] = {
            spec.slot_id: CustodyLock() for spec in specs
        }
        # Guards the ledger and the terminal flag; always taken after, never
        # before, a slot lock; always through ``holding``.
        self._state_lock = CustodyLock()
        # Every runtime handed to start() whose cleanup is not established
        # complete: it leaves only on a clean stop.  An unclean, failed or
        # interrupted retirement keeps its entry (and its obligation).
        self._ledger: Dict[int, Tuple[str, WorkerRuntime]] = {}
        # Ledger keys whose one stop has been claimed, with what that attempt
        # observed: never stopped again, and published from this record.
        self._stop_attempted: Dict[int, _StopRecord] = {}
        # The start evidence (receipt, runtime key, which outcome started it)
        # of each runtime whose start proved ready, for a claim that reuses it.
        self._runtime_starts: Dict[int, Dict[str, Any]] = {}
        # A stable evidence key per registered runtime.  (The payload
        # operations running on each exact runtime are the tokens in its slot's
        # ``in_flight`` set that name it: ``_ops_on``.)
        self._runtime_keys: Dict[int, str] = {}
        # RE-1': the thread inside a claim/heartbeat/reset of each slot, or
        # inside a retirement of its runtime (stop/capture through publication),
        # holds that slot's mark lock - always under the slot lock, so it is
        # never contended.  Its owner and nesting are the lock's own record.
        self._mark_locks: Dict[str, CustodyLock] = {spec.slot_id: CustodyLock() for spec in specs}
        self._capacity = outcome_capacity
        self._closed = False
        # What each slot's authority release ended with, once its close was attempted
        # (``release_status``): the broker's answer included, whatever the outcome.
        self._releases: Dict[str, Dict[str, Any]] = {}
        # Diagnostic records, never dispatch/retry capabilities.  Only clean
        # successes retire after owner reporting and a normal API handoff.
        # Object keys cannot collide or be reused while an old owner holds them;
        # the random diagnostic key is not registry identity.
        self._finalizations: Dict[_Dispatched, _Dispatched] = {}
        # Contained reporting failures of every operation, as bounded owned
        # summaries (Option B completion).  Separate from outcomes, obligations,
        # authority and ``_finalizations``; never released by shutdown/reset/ACK.
        self._journal = _DiagnosticJournal()
        # Declared last: nothing above can fail once these descriptors are held.
        # Read under a slot lock by every bounded dispatch; closed by shutdown()
        # only after every slot lock has been passed once more.
        self._evidence_root: Optional[_EvidenceRoot] = (
            None if evidence_root is None else _declare_evidence_root(evidence_root, self._pool)
        )

    # ── Pool state ───────────────────────────────────────────────────

    def slot_states(self) -> List[Dict[str, object]]:
        rows = []
        for slot_id, slot in self._slots.items():
            with self._slot_locks[slot_id]:
                rows.append(slot.to_dict(stop_attempted=self._stop_record(slot.runtime) is not None))
        return rows

    # ── Contained reporting failures (private, Option B completion) ──

    def _diagnostics(self) -> Dict[str, Any]:
        """A detached snapshot of the diagnostic journal: owned summaries only; reading never releases.

        Private and process-local: not a receipt, an outcome, durable evidence
        or caller notification.
        """
        return self._journal.snapshot()

    def _release_diagnostics(self, through_seq: Optional[int] = None) -> int:
        """Release completed journal entries (all, or those whose newest record seq <= ``through_seq``).

        Diagnostic consumption only: never an outcome ACK, a cleanup, an
        authority release, a retirement of ``_finalizations`` or a replay.
        Active entries are never released.  Returns how many were released.
        """
        return self._journal.release(through_seq)

    def _recorder(
        self, kind: str, slot_id: Optional[str], *, lease_id: Optional[str] = None, about: Any = None,
    ) -> _Recorder:
        """A recording owner for one operation call on ``slot_id`` (owned key) of this supervisor."""
        return self._journal.owner(
            kind, slot=None if slot_id is None else self._slots.get(slot_id), slot_id=slot_id,
            lease_id=lease_id, about=about,
        )

    # ── Retained outcomes ────────────────────────────────────────────

    def admission_outcome(self, slot_id: str, outcome_id: str) -> Optional[Dict[str, Any]]:
        """The retained outcome ``outcome_id`` of ``slot_id``, or ``None``.

        Answers only for that slot's own book: an ID retained by another slot
        is never this slot's outcome.  A copy; reading never acknowledges.
        Both names are owned copies before any lookup (``_named``); a
        non-text ``outcome_id`` is retained by no slot.
        """
        slot_id, slot = self._named(slot_id)
        key = _owned_key(outcome_id)
        with self._slot_locks[slot_id]:
            core = slot.core
            if key is None:
                return None
            return core.outcomes.snapshot(key, lease_pin=core.lease_admission)

    def outcome_load(self, slot_id: str) -> Dict[str, Any]:
        """The slot's admission load ``P = |U ∪ L|`` and what it is made of.

        ``unacknowledged`` and ``lease_pinned`` list IDs for discovery only;
        a listing is not ownership.  ``threshold``/``hard_bound`` are the
        configured ``N - R`` and ``N``, or ``None`` without a capacity.
        """
        slot_id, slot = self._named(slot_id)
        with self._slot_locks[slot_id]:
            core = slot.core
            book = core.outcomes
            return {
                "slot_id": slot_id,
                "unacknowledged": book.unacknowledged_ids(),
                "lease_pinned": [core.lease_admission] if core.lease_admission in book.records else [],
                "load": book.load(core.lease_admission),
                "threshold": None if self._capacity is None else self._capacity.threshold,
                "hard_bound": None if self._capacity is None else self._capacity.hard_bound,
                "retained": list(book.records),
                "obligations": {
                    owner: {"state": obligation.state, "runtime_key": obligation.runtime_key}
                    for owner, obligation in book.obligations.items()
                },
                "authority": slot.authority,
            }

    def acknowledge(self, slot_id: str, outcome_id: str, through_seq: int) -> int:
        """Acknowledge ``outcome_id`` through event ``through_seq``; idempotent.

        Returns the outcome's watermark.  Acknowledging a sequence the outcome
        does not have yet, or an ID this slot does not retain, raises
        ``ValueError``/``KeyError``.  Acknowledgment never resolves cleanup:
        an outcome that still owns an obligation, or that the installed lease
        pins, stays retained.  Later evidence re-arms it.  The slot and
        outcome names are owned copies and ``through_seq`` an exact ``int``
        before anything compares or stores them: no method of a supplied
        subclass decides, or is retained in, the book.
        """
        through = _require_int("through_seq", _owned_real(through_seq), minimum=1)
        slot_id, slot = self._named(slot_id)
        key = _owned_key(outcome_id)
        with self._slot_locks[slot_id]:
            core = slot.core
            if key is None or key not in core.outcomes.records:
                named = repr(key[:80]) if key is not None else f"named by a {type_name(outcome_id)}"
                raise KeyError(f"slot {slot_id!r} retains no outcome {named}")
            book = core.outcomes.acknowledged(key, through)
            watermark = book.records[key].acknowledged_through
            slot.publish(outcomes=book.settled(core.lease_admission))
            return watermark

    def _slot_lock(self, slot_id: str) -> ContextManager[object]:
        """The slot's lock; a no-op for an unknown slot (its refusal needs none)."""
        lock = self._slot_locks.get(slot_id)
        return lock if lock is not None else contextlib.nullcontext()

    def _is_closed(self) -> bool:
        return holding(self._state_lock, getattr, self, "_closed")

    @staticmethod
    def _shutdown_refusal(slot_id: str) -> WorkerRefusal:
        return WorkerRefusal(
            reason=WorkerRefusalReason.WORKER_REPLACED.value,
            slot_id=slot_id,
            detail=SHUTDOWN_DETAIL,
        )

    @staticmethod
    def _dispatch_shutdown_refusal(lease: _Presented) -> WorkerRefusal:
        """The terminal refusal for a dispatch that begins after ``shutdown()``.

        Shaped like every other lease-bound refusal: it names the lease that
        presented itself, at the generation that lease was issued at.
        """
        return WorkerRefusal(
            reason=WorkerRefusalReason.WORKER_REPLACED.value,
            slot_id=lease.slot_id,
            detail=SHUTDOWN_DETAIL,
            lease_id=lease.lease_id,
            generation=lease.generation,
        )

    @staticmethod
    def _lease_refusal(lease: _Presented, reason: WorkerRefusalReason, detail: str) -> WorkerRefusal:
        """A refusal naming the presented lease (its owned ID, slot and generation)."""
        return WorkerRefusal(
            reason=reason.value, slot_id=lease.slot_id, detail=detail,
            lease_id=lease.lease_id, generation=lease.generation,
        )

    def _slot(self, slot_id: str) -> SlotState:
        slot = self._slots.get(slot_id)
        if slot is None:
            raise KeyError(f"unknown slot: {slot_id!r}")
        return slot

    def _named(self, slot_id: Any) -> Tuple[str, SlotState]:
        """A supplied slot name as an owned copy and its slot, before any lock or lookup uses it.

        Unknown or non-text names raise ``KeyError`` (formatted from the owned
        copy or the type name, never the supplied object).
        """
        key = _owned_key(slot_id)
        slot = None if key is None else self._slots.get(key)
        if slot is None:
            raise KeyError(f"unknown slot: {key!r}" if key is not None else f"unknown slot: a {type_name(slot_id)}")
        return key, slot

    # ── Slot authority ───────────────────────────────────────────────

    def _slot_ownership(self, slot: SlotState, *, create: bool) -> SlotOwnership:
        """This slot's one authority, taken once and kept across its lifetime.

        Acquired only after the declaration and the pool layout have been
        judged, then verified before every operation that uses it.  ``create``
        lets the first claim create the slot and its roots; later operations
        only ever verify the pinned identity, so a slot that was renamed aside
        and replaced is refused instead of re-adopted.
        """
        if self._latch_acquisition_doubt(slot):
            raise SlotIdentityRefused(
                f"{IDENTITY_REFUSED}the slot authority is unknown: an earlier acquisition failed or was "
                "interrupted after it may have begun, or an operation's finish could not show that it retains a "
                "copy of its lock whose close is uncertain; it is never treated as held or released as held"
            )
        if slot.ownership is None:
            try:
                # Acquired under the slot as its holder (``AuthorityLatch``): the authority's every refusal check
                # reads ``slot.authority_unknown`` itself, so latching the slot latches the authority.
                slot.ownership = SlotOwnership.acquire(
                    slot.spec, pool=self._pool, create=create,
                    holder=f"supervisor slot {slot.spec.slot_id}", custody=slot.custody, latch=slot,
                )
            except SlotIdentityRefused:
                # Refused before anything was created; the refusal released
                # what it took.  A release whose outcome is uncertain leaves
                # the authority unknown, fail-closed, rather than unheld.  The
                # latch is decided in a ``finally``: an interruption inside the
                # settling (its loop's back-edge lies outside any handler) can
                # no longer leave the slot reading unheld.
                settled = False
                try:
                    settled = self._settle_failed_acquisitions(slot)
                finally:
                    if not settled:
                        slot.authority_unknown = True
                raise
            except BaseException:
                # Anything else may have left descriptors or records behind:
                # the authority is unknown, not unheld.
                slot.authority_unknown = True
                raise
            if _cell_required():
                # The owner's gid map is bound to the control flocks it holds; complete it now
                # that this slot's authority is acquired, before any worker is created.
                detail = complete_owner_credential_map()
                if detail:
                    slot.authority_unknown = True
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}the owner credential map is unusable: {detail}")
        if create:
            slot.ownership.establish(create=True)
        else:
            slot.ownership.verify()
        return slot.ownership

    def _identity_refusal(self, slot: SlotState) -> Optional[str]:
        """The latched/observed slot-authority refusal, or ``None``.

        Applies to every runtime a factory can build: the supervisor's own
        authority is judged for the slot, so an injected runtime never becomes
        a way to use a slot the supervisor could not authorize.
        """
        try:
            ownership = self._slot_ownership(slot, create=False)
            ownership.verify_declaration(slot.spec)
        except SlotIdentityRefused as exc:
            return str(exc)
        return None

    def _guard_identity(self, slot: SlotState) -> Optional[WorkerRefusal]:
        """A refusal when this slot is no longer the one the supervisor pinned."""
        detail = self._identity_refusal(slot)
        if detail is None:
            return None
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
            slot_id=slot.spec.slot_id,
            detail=detail,
            generation=slot.generation,
        )

    @staticmethod
    def _dispatch_identity_refusal(
        slot: SlotState, lease: _Presented, refusal: WorkerRefusal,
    ) -> WorkerRefusal:
        """An identity refusal shaped like every other lease-bound refusal.

        Carries the presenting lease's id and the generation the lease was
        issued at — the slot's own generation, which the refusal does not
        change: nothing was reaped here — so a caller cannot read a slot
        teardown into an identity refusal.
        """
        return WorkerRefusal(
            reason=refusal.reason,
            slot_id=lease.slot_id,
            detail=refusal.detail,
            lease_id=lease.lease_id,
            generation=lease.generation,
        )

    def _release_authority(self, slot: SlotState) -> None:
        """Close the slot's authority once nothing can still be using it.

        Called after every payload operation drains its bookkeeping (the
        caller holds the slot's lock).  The authority is closed only when
        shutdown has begun, this was the slot's last in-flight operation, and
        no live envelope runtime is still bound to it; any earlier state is a
        no-op.  ``shutdown()`` itself closes the authority for a slot that
        drained before its pass, so exactly one of the two closes it — an
        authority is never closed under an operation still using it, and
        never closed twice.  It is never closed while the slot still owns a
        cleanup obligation (a runtime whose cleanup is not established
        complete): that authority is retained, fail-closed, for the life of
        this process.  An ``unknown`` authority is never released as held.
        """
        if not self._authority_releasable(slot):
            return
        ownership = slot.ownership
        assert ownership is not None
        try:
            ownership.close()
        except BaseException:
            self._releases[slot.spec.slot_id] = {"released": False, "revocation": ownership.revocation()}
            raise
        self._releases[slot.spec.slot_id] = {"released": True, "revocation": ownership.revocation()}
        slot.ownership = None

    def release_status(self) -> Dict[str, Dict[str, Any]]:
        """Per slot, where its authority stands: the completion boundary of a release (a snapshot).

        ``authority`` is ``never_held`` (no authority was taken), ``held`` (still held:
        before ``shutdown()``, under an in-flight operation, or retained fail-closed for a
        cleanup obligation or an unknown authority - nothing was given back and nothing
        revoked), ``released`` (closed: in a cell the broker acknowledged revoking the slot's
        credential, or had bound none, before the control flock was given up) or
        ``release_incomplete`` (the close was attempted and refused: a descriptor's close is
        uncertain, or the broker did not acknowledge the revocation - ``shutdown()`` raised
        for it).  ``revocation`` is the broker's answer (``SlotOwnership.revocation``),
        ``None`` outside a cell and before a release.

        Returning a lease (``release``) never changes this: it ends the lease, not the
        slot's authority, and claims nothing about revocation.  ``released`` says the former
        credential is revoked; the slot's next generation completes after it, and a claim
        made before that is refused ``slot_transition_pending``.
        """
        status: Dict[str, Dict[str, Any]] = {}
        for slot_id, slot in self._slots.items():
            attempted = self._releases.get(slot_id)
            if attempted is not None and (attempted["released"] or slot.ownership is not None):
                authority = "released" if attempted["released"] else "release_incomplete"
                revocation = attempted["revocation"]
            else:
                authority = "never_held" if slot.ownership is None else "held"
                revocation = None
            status[slot_id] = {"authority": authority, "revocation": revocation}
        return status

    @staticmethod
    def _settle_failed_acquisitions(slot: SlotState) -> bool:
        """Whether every descriptor a failed acquisition of ``slot`` took is verified closed.

        Settled roots are detached from the slot's custody.  An unsettled one
        stays there: an uncertain close is retained, never forgotten.  Called
        only while the slot holds no authority.
        """
        settled = True
        for child in tuple(slot.custody.children):
            if not child.retire():
                settled = False
        return settled

    @staticmethod
    def _latch_acquisition_doubt(slot: SlotState) -> bool:
        """Whether the slot's authority is unknown, latching what the custody records show.

        An earlier acquisition's unsettled records (``SlotState.acquisition_in_doubt``)
        latch ``authority_unknown`` here even when the handler that should
        have latched it was skipped; the latch is never cleared.  A bounded
        operation's finish latches it too, when it cannot show the authority
        retains a copy of its lock whose close is uncertain (F1).  Either way
        that one store is the authority's latch as well: an authority present
        is held under the slot (``AuthorityLatch``) and its every refusal check
        reads this attribute, so nothing is told here and nothing waits for a
        gate to agree.
        """
        if slot.acquisition_in_doubt:
            slot.authority_unknown = True
        return slot.authority_unknown

    @staticmethod
    def _release_abandoned_acquisitions(slot: SlotState) -> None:
        """Release what interrupted acquisitions and probes left in ``slot``'s custody.

        The authority the slot still holds is not touched — it is released
        only as held (``_release_authority``).  Every other root under the
        slot's custody belongs to an acquisition whose authority never
        arrived, and a direct entry to a planning probe that never finished;
        each held entry is attempted once, and an uncertain one stays
        registered there.  Called with the slot's lock held, so no
        acquisition or probe is in flight.  An acquisition in doubt latches
        the slot's authority ``unknown`` first: releasing its records later
        is no proof the authority was never taken.  Each root is drained
        under its own handler; the first interruption propagates after every
        root was drained, and one delivered between roots propagates at once,
        leaving what it did not reach registered for the next call
        (``shutdown()`` is re-entered for exactly that).
        """
        Supervisor._latch_acquisition_doubt(slot)
        held = slot.ownership.custody if slot.ownership is not None else None
        interrupted = release_all(slot.custody.entries)
        for child in tuple(slot.custody.children):
            if child is not held:
                try:
                    interrupted.extend(child.drain())
                except BaseException as exc:  # delivered at the drain's own check points
                    interrupted.append(exc)
            child.retire()
        if interrupted:
            raise interrupted[0]

    def _authority_releasable(self, slot: SlotState) -> bool:
        """Held, closed, and nothing installed, running or owed on the slot."""
        return (
            slot.ownership is not None and not slot.authority_unknown and self._is_closed()
            and not slot.operations and slot.runtime is None and not slot.outcomes.obligations
        )

    # ── Claim / release / heartbeat ──────────────────────────────────

    def claim(
        self,
        slot_id: str,
        *,
        ttl: float = DEFAULT_LEASE_TTL_S,
        wall_limit: float = DEFAULT_WALL_LIMIT_S,
        output_limit_bytes: int = DEFAULT_OUTPUT_LIMIT_BYTES,
        admission_id: Optional[str] = None,
    ) -> WorkerLease | WorkerRefusal:
        """Claim an idle slot.  Envelope is (re)started if needed.

        Serialized with every other operation on the slot: a concurrent
        claim waits, then is refused while this one's lease is held, and a
        claim that begins after ``shutdown()`` is refused and starts nothing.
        A claim made by the thread already inside a claim, heartbeat, reset
        or retirement of the same slot (from a runtime, receipt, clock or
        wiper callback) is refused before the lock, with nothing reserved,
        reaped or changed.

        ``ttl`` must be a finite positive real duration (not bool).
        Native deadline arithmetic is checked before effects as a preflight
        only; the lease is issued at the post-start clock sample, where the
        deadline must be a finite native int/float strictly after that
        sample.  ``output_limit_bytes`` must be a positive int
        (not bool).  ``wall_limit`` uses the quota receipt's finite,
        nonnegative int/float domain (not bool), without coercion.  Zero
        permits a claim but no bounded dispatch.  Every value is judged
        before even an expired lease can be reaped, an envelope started, or
        an ownership taken: an invalid one raises ValueError on an idle,
        expired, held or closed slot alike, and on an unknown slot name.

        ``admission_id`` is the consumer's correlation ID for this admission
        (at least 32 lowercase hex digits, the whole string), minted before
        the call; without one the supervisor mints it.  A supplied ID, the
        slot name and the quota numbers are owned exact values before
        anything hashes, compares, stores or formats them: a ``str``/``int``/
        ``float`` subclass is copied through the builtin slot, so none of its
        methods decides or is retained.  Every claim that has an effect retains
        its outcome under that ID (``admission_outcome``): the reaps it made,
        the envelope it prepared, the lease it committed, or the failed
        judgment with the actual retirement of what it prepared.  A failed
        issue raises what it raised before — ``AdmissionDeadlineRefused``
        (a ``ValueError``) or the native ``OverflowError`` — after its
        prepared envelope has been retired once (or, while an earlier
        operation still runs on it, handed to a pending cleanup owner), and
        the exception names the retained outcome.  A slot owing a cleanup
        obligation, whose authority is unknown, or (with a configured
        ``outcome_capacity``) whose retained load reaches ``N - R`` refuses
        before any effect.

        The returned lease is a detached presentation of the supervisor's
        private installed record: editing it changes only that value, never
        the installed lease, its deadline, the events or the accounting.  A
        held lease is reaped as expired only at a finite clock sample at or
        past its private deadline; at any other sample the claim refuses as
        ``slot already claimed`` and reaps nothing.
        """
        _require_positive_number("ttl", ttl)
        output_limit_bytes = _require_int("output_limit_bytes", _owned_real(output_limit_bytes), minimum=1)
        wall_limit = _require_number("wall_limit", _owned_real(wall_limit))
        if admission_id is not None:
            admission_id = _owned_id("admission_id", admission_id)
        # Check native arithmetic before effects, without replacing the
        # post-start issue-time/expiry rule with a pre-start clock rule.
        # A small ttl may become representable if the clock steps backward.
        _ = self._clock() + ttl
        slot_id, slot = self._named(slot_id)
        if self._reentered(slot_id):
            return self._reentry_refusal(slot_id, "claim")
        # The claim's recording owner: its admission becomes the records'
        # outcome only once reserved in the slot's book (never reserved for it).
        recorder = self._recorder("claim", slot_id)
        try:
            with self._slot_locks[slot_id], self._marked(slot_id):
                if self._is_closed():
                    return self._shutdown_refusal(slot_id)
                return self._claim_locked(
                    slot, ttl=ttl, wall_limit=wall_limit, output_limit_bytes=output_limit_bytes,
                    admission_id=admission_id, recorder=recorder,
                )
        finally:
            recorder.complete()

    def _claim_locked(
        self,
        slot: SlotState,
        *,
        ttl: float,
        wall_limit: float,
        output_limit_bytes: int,
        admission_id: Optional[str],
        recorder: _Recorder,
    ) -> WorkerLease | WorkerRefusal:
        """The claim itself; the caller holds the slot's lock.

        What an earlier interruption left unpublished is published first
        (``_settle``).  Pre-effect gates next (a held lease, unknown
        authority, backlog, an unresolved obligation).  The admission is
        reserved — published active under its ID — immediately before its
        first effect, every effect publishes with its evidence, and the
        record stays retained while active, whatever is acknowledged.  Any
        exception that escapes while the admission is still unjudged in the
        published book — an evidence-construction error, an unexpected
        arithmetic error, an interruption between a stop and its
        publication or between the commit's evidence and its store — enters
        the owned failure (``_fail_owned``): the runtime this admission
        prepared, or whose stop it began, is retired once with the recorded
        result and the failed judgment is published, before the exception
        propagates.
        """
        slot_id = slot.spec.slot_id
        origin = SUPPLIED if admission_id is not None else SUPERVISOR_MINTED
        if admission_id is None:
            admission_id = new_lease_id()
        elif admission_id in slot.outcomes.records:
            raise ValueError(
                f"admission_id {admission_id} is already retained for slot {slot_id}; nothing was changed"
            )
        self._settle(slot, by="claim", entered=True, recorder=recorder)
        held = slot.lease
        sample = None if held is None else self._clock()
        expired = held is not None and is_finite_native(sample) and sample >= held.expires_at
        if held is not None and not expired:
            return WorkerRefusal(
                reason=WorkerRefusalReason.WORKER_REPLACED.value,
                slot_id=slot_id,
                detail="slot already claimed" if is_finite_native(sample) else (
                    "slot already claimed: the clock sample is not a finite int/float, so the held lease "
                    "is not established expired and nothing was reaped"
                ),
                lease_id=held.lease_id,
                generation=slot.generation,
            )
        gated = self._admission_gate(slot)
        if gated is not None:
            return gated
        if slot._quota_blocked():
            return WorkerRefusal(
                reason=WorkerRefusalReason.WORKER_REPLACED.value, slot_id=slot_id,
                generation=slot.generation, detail="the installed runtime is awaiting quota retirement",
            )
        attempt = _Attempt(admission_id, origin, generation_before=slot.generation)
        # Records now concern this admission, established once it is reserved.
        recorder.about = attempt
        try:
            return self._claim_attempt(
                slot, attempt, expired=expired, ttl=ttl, wall_limit=wall_limit,
                output_limit_bytes=output_limit_bytes, recorder=recorder,
            )
        except BaseException as exc:
            if attempt.unjudged(slot):
                retirement = self._fail_owned(
                    slot, attempt, reason="raised", error=exc, delivery="raised", recorder=recorder,
                    error_context=_context_evidence(exc, recorder),
                )
                if retirement is not None and retirement.interruption is not None:
                    self._raise_after(retirement.interruption, attempt, slot_id, primary=exc, recorder=recorder)
            elif attempt.reserved(slot) and slot.lease_admission == attempt.admission_id:
                # Committed and published, but the lease never reached the
                # caller: say so; the lease stays installed until it expires.
                core = slot.core
                book, _ = core.outcomes.appended(attempt.admission_id, {
                    "event": "commit_not_returned", "lease_id": core.lease.lease_id if core.lease else None,
                    "error": _recorded_evidence(exc, recorder),
                })
                slot.publish(outcomes=book)
            if attempt.reserved(slot):
                _attach(exc, recorder, admission_id=attempt.admission_id, admission_slot_id=slot_id)
            raise

    def _claim_attempt(
        self,
        slot: SlotState,
        attempt: "_Attempt",
        *,
        expired: bool,
        ttl: float,
        wall_limit: float,
        output_limit_bytes: int,
        recorder: _Recorder,
    ) -> WorkerLease | WorkerRefusal:
        slot_id = slot.spec.slot_id
        if expired:
            # ARB-B (expiry): the claim reaps the expired lease's envelope now.
            self._reserve(slot, attempt)
            retirement = self._claim_reap(slot, attempt, label="", reason="expiry", recorder=recorder)
            if not attempt.unjudged(slot):
                return self._claim_reap_outcome(slot, attempt, retirement, "the expired lease's envelope", recorder)
        layout = self._layout_refusal(slot)
        if layout is not None:
            if attempt.reserved(slot):
                self._fail_owned(slot, attempt, reason="layout_refused", detail=layout, recorder=recorder)
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=layout,
            )
        attempt.authority_before = slot.authority
        try:
            self._slot_ownership(slot, create=True)
        except SlotIdentityRefused as exc:
            # The slot is not the one this authority pinned (or another live
            # owner holds it): nothing is started, reaped or re-proved.
            if attempt.reserved(slot):
                self._fail_owned(slot, attempt, reason="authority_refused", detail=str(exc), recorder=recorder)
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=str(exc),
                generation=slot.generation,
            )
        if slot.ready and slot.runtime is not None and slot.runtime.confinement_refusal() is not None:
            # ARB-B (confinement): the started envelope's proof no longer
            # describes its slot (the slot moved since): it is reaped, never
            # leased, and re-proves below as a slot that was never started.
            self._reserve(slot, attempt)
            retirement = self._claim_reap(
                slot, attempt, label="confinement", reason="confinement", recorder=recorder,
            )
            if not attempt.unjudged(slot):
                return self._claim_reap_outcome(slot, attempt, retirement, "the unconfined envelope", recorder)
        if not slot.ready:
            self._reserve(slot, attempt)
            attempt.prepared = "new"
            started = self._start_slot(slot, owner=attempt, recorder=recorder)
            if started.raised is not None or started.interruption is not None or not started.ready:
                return self._failed_start(slot, attempt, started, "envelope failed to start", recorder)
        else:
            # Reuse is this admission's preparation: published with the exact
            # runtime's own start evidence and provenance before anything
            # can fail on it.
            attempt.prepared = "reused"
            self._reserve(slot, attempt, prepared=self._reuse_evidence(slot))
        runtime = slot.runtime
        liveness = self._liveness(runtime)
        if liveness is not None:
            # ARB-B (liveness): the prepared envelope is reaped now; this
            # claim's judgment is the failure, published with that reap.
            self._reserve(slot, attempt)
            retirement = self._claim_reap(
                slot, attempt, label="liveness", reason="liveness", failing="liveness", detail=liveness,
                recorder=recorder,
            )
            if retirement is not None and retirement.interruption is not None:
                self._raise_after(retirement.interruption, attempt, slot_id, recorder=recorder)
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=f"the slot's envelope is not live: {liveness}; the slot was reaped and re-proves at its next claim",
            )
        now = self._clock()
        try:
            deadline = _checked_deadline(now, ttl, recorder)
        except (AdmissionDeadlineRefused, OverflowError) as refused:
            retirement = self._fail_issue(slot, attempt, refused, now, ttl, recorder)
            _attach(refused, recorder, admission_id=attempt.admission_id, admission_slot_id=slot_id)
            if retirement is not None and retirement.interruption is not None:
                self._raise_after(retirement.interruption, attempt, slot_id, primary=refused, recorder=recorder)
            raise
        installed = _InstalledLease(
            lease_id=new_lease_id(),
            slot_id=owned_text(slot_id),
            generation=slot.generation,
            issued_at=now,
            renewed_at=now,
            expires_at=deadline,
        )
        presentation = installed.presentation()
        core = slot.core
        book, _ = core.outcomes.judged(attempt.admission_id, {
            "event": "judgment", "judgment": "committed", "lease_id": installed.lease_id,
            "generation": installed.generation, "issued_at": _recorded_number(now, recorder),
            "expires_at": _recorded_number(deadline, recorder), "prepared": attempt.prepared,
            "prior_reaps": len(attempt.prior_reaps), "authority": slot.authority,
            "authority_taken": attempt.authority_before == "unheld",
        })
        slot.publish(
            lease=installed, claims=core.claims + 1, wall_limit=wall_limit,
            output_limit_bytes=output_limit_bytes, claim_time=now,
            lease_admission=attempt.admission_id, outcomes=book,
        )
        return presentation

    def heartbeat(self, lease: WorkerLease, *, ttl: float = DEFAULT_LEASE_TTL_S) -> WorkerLease | WorkerRefusal:
        """Renew a live lease.  Expired or mismatched leases refuse.

        A slot whose pinned identity no longer holds refuses the renewal too:
        an active lease never keeps a substituted slot usable, and nothing is
        re-proved or re-adopted here.

        ``ttl`` passes the claim's admission shape and is judged before the
        gate: an invalid ttl raises ValueError even for an expired,
        mismatched or otherwise refused lease, and the slot is untouched.
        The presented lease is then captured once (``_present``): one that
        is not a lease value raises ValueError, before any lock.

        Authorization is the gate's (``_authorize``) against the private
        installed record.  At the renewal sample the lease must still be
        live under both its private deadline and the presented one — one
        that expired between the gate and that sample refuses
        ``lease_expired`` — and the new deadline must be a finite native
        int/float strictly after the sample: otherwise ``AdmissionDeadlineRefused``
        (or the native ``OverflowError``) is raised and the installed lease
        is left exactly as it was.  A renewal is never born expired.  The
        renewal replaces the private record (same ID, slot, generation and
        issue instant) and returns a new detached presentation of it.  A
        renewal by the thread already inside a claim, heartbeat, reset or
        retirement of the slot (a runtime, receipt or clock callback) is
        refused ``worker_replaced`` after that capture, renewing nothing.
        """
        _require_positive_number("ttl", ttl)
        presented = _present(lease)
        slot_id = presented.slot_id
        if slot_id in self._slots and self._reentered(slot_id):
            return self._reentry_refusal(slot_id, "heartbeat", lease=presented)
        recorder = self._recorder("heartbeat", slot_id, lease_id=presented.lease_id)
        try:
            with self._slot_lock(slot_id), self._marked(slot_id):
                known = self._slots.get(slot_id)
                if known is not None and not self._is_closed():
                    # A lease bound to a runtime whose stop already finished is
                    # torn here (its retirement published), never renewed.
                    self._settle(known, by="heartbeat", entered=True, recorder=recorder)
                installed = self._authorize(presented, recorder)
                if isinstance(installed, WorkerRefusal):
                    return installed
                slot = self._slots[slot_id]
                identity = self._guard_identity(slot)
                if identity is not None:
                    return self._dispatch_identity_refusal(slot, presented, identity)
                now = self._clock()
                if is_finite_native(now) and now >= min(installed.expires_at, presented.expires_at):
                    return self._lease_refusal(
                        presented, WorkerRefusalReason.LEASE_EXPIRED, "lease deadline passed at the renewal sample",
                    )
                deadline = _checked_deadline(now, ttl, recorder)
                renewed = dataclasses.replace(installed, renewed_at=now, expires_at=deadline)
                presentation = renewed.presentation()
                slot.publish(lease=renewed)
                return presentation
        finally:
            recorder.complete()

    def release(self, lease: WorkerLease) -> bool:
        """Return a lease.  True when the slot accepted the return.

        A valid return appends ``lease_released`` to the lease's admission
        outcome and acknowledges it through that event.  Refused (``False``)
        for the thread already inside a claim, heartbeat, reset or retirement of the slot,
        for a value that is not a lease (``_present``), and for a lease whose
        ID or generation is not the private installed record's.  Returning a
        lease only ends authority, so its expiry does not decide here (as
        before); the event names the installed ID, never the presented object.

        Completion boundary: this ends the LEASE.  The slot's authority - its
        control flock, its broker registration and, in a cell, the content
        credential mapped for this owner - stays with the supervisor until
        ``shutdown()``; a return here revokes nothing and claims nothing about
        the broker (``release_status``).
        """
        try:
            presented = _present(lease)
        except ValueError:
            return False
        slot_id = presented.slot_id
        if slot_id in self._slots and self._reentered(slot_id):
            return False
        with self._slot_lock(slot_id):
            slot = self._slots.get(slot_id)
            installed = None if slot is None else slot.lease
            if installed is None:
                return False
            if installed.lease_id != presented.lease_id or installed.generation != presented.generation:
                return False
            core = slot.core
            book = core.outcomes
            pinned = core.lease_admission
            if pinned is not None and pinned in book.records:
                book, seq = book.appended(pinned, {"event": "lease_released", "lease_id": installed.lease_id})
                book = book.acknowledged(pinned, seq)
            slot.publish(lease=None, lease_admission=None, outcomes=book.settled(None))
            return True

    # ── Admission ownership internals ────────────────────────────────

    def _reentered(self, slot_id: str) -> bool:
        """RE-1': this thread is the slot's lifecycle owner — inside a claim,
        heartbeat or reset of the slot, or a retirement of its runtime.

        The mark counts only while this thread also owns the slot lock.
        Neither can be left held by an interruption (custody locks), so a
        mark never outlives the scope that took it.
        """
        mark = self._mark_locks.get(slot_id)
        if mark is None or not mark._is_owned():
            return False
        owned = getattr(self._slot_locks.get(slot_id), "_is_owned", None)
        return bool(owned is not None and owned())

    def _marked(self, slot_id: str) -> ContextManager[Any]:
        """Mark this thread as the slot's lifecycle owner for the duration (under its lock).

        The mark is the slot's mark lock, taken here by ``with`` for a claim,
        heartbeat or reset (whose ``with`` keeps the trace-model window
        ``lock_custody`` names); a retirement and an obligation resolution
        take it through ``holding`` instead.  Nesting-safe: a retirement
        within a claim, heartbeat or reset only adds a level, so leaving it
        never removes the enclosing owner's mark.  Re-entered by no other
        thread (it is taken under the slot lock).  A no-op for an unknown slot.
        """
        mark = self._mark_locks.get(slot_id)
        return mark if mark is not None else contextlib.nullcontext()

    def _reentry_refusal(
        self, slot_id: str, operation: str, *, lease: Optional[_Presented] = None,
    ) -> WorkerRefusal:
        return WorkerRefusal(
            reason=WorkerRefusalReason.WORKER_REPLACED.value,
            slot_id=slot_id,
            detail=(
                f"reentrant {operation} refused: this thread is already inside a claim, heartbeat, "
                "reset or retirement of the slot; nothing was changed"
            ),
            lease_id=lease.lease_id if lease is not None else "",
            generation=lease.generation if lease is not None else None,
        )

    def _admission_gate(self, slot: SlotState) -> Optional[WorkerRefusal]:
        """Pre-effect refusals shared by claim and reset, in contract order.

        Unknown authority, then (with a configured capacity) the retained
        load ``P = |U ∪ L| >= N - R``, then any unresolved cleanup obligation.
        """
        slot_id = slot.spec.slot_id
        if self._latch_acquisition_doubt(slot):
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=(
                    f"{IDENTITY_REFUSED}the slot authority is unknown after a failed or interrupted "
                    "acquisition, or a finish that could not show it retains a copy of its lock whose close is "
                    "uncertain; nothing was started, reaped or wiped"
                ),
                generation=slot.generation,
            )
        core = slot.core
        if self._capacity is not None:
            load = core.outcomes.load(core.lease_admission)
            if load >= self._capacity.threshold:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.WORKER_REPLACED.value,
                    slot_id=slot_id,
                    detail=(
                        f"outcome_backlog: {load} retained outcome(s) unacknowledged or lease-pinned reach "
                        f"threshold={self._capacity.threshold} (hard_bound={self._capacity.hard_bound}); "
                        "acknowledge retained outcomes first; nothing was reaped, started or wiped"
                    ),
                    generation=slot.generation,
                )
        if core.outcomes.obligations:
            owed = ", ".join(
                f"{owner} ({obligation.state}, runtime {obligation.runtime_key})"
                for owner, obligation in core.outcomes.obligations.items()
            )
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=(
                    f"cleanup obligation unresolved: {owed}; a runtime of this slot is not established "
                    "stopped, so nothing is started, reaped or wiped here (no recovery proof path exists)"
                ),
                generation=slot.generation,
            )
        return None

    def _reserve(self, slot: SlotState, attempt: _Attempt, *, prepared: Optional[Dict[str, Any]] = None) -> None:
        """Publish the admission's reservation (active) immediately before its first effect.

        ``prepared``: a reused runtime's preparation event, published in the
        same store as the reservation.
        """
        book = slot.outcomes
        if not attempt.reserved(slot):
            book = attempt.record(book, {
                "event": "reserved", "id_origin": attempt.origin, "generation": slot.generation,
            })
        if prepared is not None:
            book = attempt.record(book, prepared)
        if book is not slot.outcomes:
            slot.publish(outcomes=book)

    def _reuse_evidence(self, slot: SlotState) -> Dict[str, Any]:
        """The ``prepared`` event of a claim reusing the installed runtime: its own start evidence.

        The start receipt, runtime key and which outcome started it were
        recorded when that start proved ready.  Nothing is reconstructed: a
        runtime without that record (installed by no start this supervisor
        observed) says so and carries only the slot's current receipt.
        """
        runtime = slot.runtime
        start = self._start_of(runtime)
        event: Dict[str, Any] = {"event": "prepared", "prepared": "reused"}
        if start is not None:
            event.update(start)
        else:
            event.update(
                runtime_key=None if runtime is None else self._runtime_key(runtime),
                receipt=None if slot.receipt is None else slot.receipt.evidence(), start_recorded=False,
            )
        return event

    def _stop_record(self, runtime: Any) -> Optional[_StopRecord]:
        if runtime is None:
            return None
        return self._stop_attempted.get(id(runtime))

    def _liveness(self, runtime: Optional[WorkerRuntime]) -> Optional[str]:
        """Why ``runtime`` may not be leased or dispatched to, or ``None``.

        A runtime whose one stop was already attempted is never leased,
        reused or dispatched to again, whatever its own liveness answer.
        """
        if runtime is None:
            return "slot has no live envelope"
        if self._stop_record(runtime) is not None:
            return (
                "its one stop was already attempted and that retirement is not yet published "
                "(an interruption intervened); it is never leased or dispatched to again"
            )
        return runtime.liveness_refusal()

    def _settle(
        self, slot: SlotState, *, by: str, recorder: _Recorder, entered: bool = False, orphans: bool = True,
        deliver: bool = True,
    ) -> Optional[_Handover]:
        """Publish what an interruption left unpublished, before this operation acts.

        An installed runtime whose one stop already finished (its record is
        complete) is retired with that recorded result — published as a
        lifecycle outcome, never stopped again; a pending obligation whose
        runtime's stop finished is resolved the same way.  With ``orphans``,
        an admission still reserved but unjudged — its claim no longer
        running — gets its failed judgment ``orphaned`` (counted once in
        ``admission_failures``) and a lifecycle outcome a reset never
        concluded is concluded.  The caller holds the slot lock.  Nothing is
        done on the thread inside a claim, heartbeat, reset or retirement of the slot
        (its owner still runs) unless that owner is the caller (``entered``).
        Reporting failures contained here are the settling operation's (``recorder``).
        Returns that installed runtime's retirement and lifecycle ID (a
        ``_Handover``), or ``None``: it carries an interruption only for the
        operation that still owes it (``_retire_installed``; ``deliver``:
        nothing propagates at the caller), which raises it - ``reset``'s own
        outer settling (``_settle_owed``).  Once that retirement is published
        - or when ``deliver`` says an interruption already propagates at the
        caller - an ordinary failure of the rest of this settling (the other
        obligations, the orphans) is dropped, never raised over that
        interruption: the next settling finds the same state and does it.
        """
        mark = self._mark_locks.get(slot.spec.slot_id)
        if not entered and mark is not None and mark._is_owned():
            return None
        runtime = slot.runtime
        record = self._stop_record(runtime)
        settled: Optional[_Handover] = None
        if runtime is not None and record is not None and record.finished:
            settled = self._retire_installed(
                slot, runtime, by=by, reason="interrupted_publication", label="interrupted_publication",
                recorder=recorder, deliver=deliver,
            )
        try:
            for obligation in list(slot.outcomes.obligations.values()):
                held = self._stop_record(obligation.runtime)
                if (obligation.state == CLEANUP_PENDING and held is not None and held.finished
                        and not self._ops_on(slot, obligation.runtime)):
                    self._resolve_obligation(slot, obligation, by=by, recorder=recorder)
            if orphans:
                self._settle_orphans(slot, by=by)
        except Exception:
            if deliver and (settled is None or settled[0].interruption is None):
                raise
        return settled

    def _settle_owed(
        self, slot: SlotState, *, by: str, recorder: _Recorder, deliver: bool,
    ) -> Optional[List[Any]]:
        """``reset``'s own outer settling (``_settle``), made once; returns what ``reset`` raises.

        ``[interruption, lifecycle_id]`` when this reset still owes the
        installed runtime's stop record its interruption - the interruption
        to raise and the lifecycle outcome its retirement was stored under -
        or ``None`` when it has nothing of its own to raise.  The settling
        republishes the record this reset's own attempt left unpublished
        (``_StopRecord.owed_by``), never a second stop or receipt read.  When
        it raises an ordinary failure while the record still names this
        reset - neither the reset's publication nor this settling's, each
        with its fallback republication, was stored - it is not made again:
        a persistent failure would keep the reset republishing under the
        slot's lock and mark for good.  The name is cleared and the record
        stays with the installed runtime, never leased or stopped again, for a
        later settling or ``shutdown`` to publish.  With ``deliver``, the
        interruption is handed back all the same, with no lifecycle outcome
        (nothing was stored) and the failure noted on it
        (``RETIREMENT_NOT_STORED``); otherwise the interruption already
        propagating keeps its precedence and the failure is recorded under the
        reset (``unstored_publication``), neither raised nor kept.  An
        interruption propagates at once; anything else propagates as before.
        """
        owed: List[Any] = [None, None]          # made first: handing back an unstored interruption needs no room
        try:
            settled = self._settle(slot, by=by, entered=True, orphans=False, recorder=recorder, deliver=deliver)
        except Exception as unstored:
            held = self._stop_record(slot.runtime)
            if held is None or held.owed_by != recorder.token or held.interruption is None:
                raise
            held.owed_by = None                 # handed over: delivered by the reset, or yielded to what propagates
            if not deliver:
                recorder.absorb(_SITE_UNSTORED_PUBLICATION, unstored)
                return None
            _note_unstored(held.interruption, RETIREMENT_NOT_STORED, unstored, recorder)
            owed[0] = held.interruption
            return owed
        if settled is None:
            return None
        settled[0] = settled[0].interruption    # the handover itself, so delivering it needs no room either
        return settled

    @staticmethod
    def _settle_orphans(slot: SlotState, *, by: str) -> None:
        """Judge reservations no running claim owns any more; conclude abandoned resets' outcomes."""
        core = slot.core
        book = core.outcomes
        failures = 0
        for outcome_id in sorted(book.active):
            record = book.records.get(outcome_id)
            if record is not None and record.kind == ADMISSION:
                book, _ = book.judged(outcome_id, {
                    "event": "judgment", "judgment": "failed", "reason": "orphaned",
                    "materialized_by": by, "lease_published": False,
                })
                failures += 1
            else:
                book = book.concluded(outcome_id)
        if book is not core.outcomes:
            slot.publish(admission_failures=core.admission_failures + failures, outcomes=book)

    @staticmethod
    def _told_outcome(detail: str, attempt: _Attempt) -> str:
        """A new refusal's detail naming the admission that retains its outcome."""
        return f"{detail}; admission {attempt.admission_id} failed and its outcome is retained"

    def _judgment(
        self, slot: SlotState, attempt: _Attempt, *, reason: str, generation_after: int,
        cleanup: Optional[str], delivery: str, recorder: _Recorder, error: Optional[BaseException] = None,
        detail: Optional[str] = None, **extra: Any,
    ) -> Dict[str, Any]:
        event: Dict[str, Any] = {
            "event": "judgment", "judgment": "failed", "reason": reason, "detail": detail,
            "error": None if error is None else _recorded_evidence(error, recorder, about=attempt),
            "prepared": attempt.prepared, "prior_reaps": list(attempt.prior_reaps),
            "generation_before": attempt.generation_before, "generation_after": generation_after,
            "lease_published": False, "cleanup": cleanup, "delivery": delivery,
            "authority": slot.authority,
        }
        event.update(extra)
        return event

    def _fail_owned(
        self, slot: SlotState, attempt: _Attempt, *, reason: str, recorder: _Recorder,
        error: Optional[BaseException] = None, detail: Optional[str] = None,
        delivery: str = "returned", cleanup: Optional[str] = None, **extra: Any,
    ) -> Optional[_Retirement]:
        """Publish a reserved admission's failed judgment, once, owning what it prepared.

        When the installed runtime is one this admission prepared (new or
        reused), or one whose stop already began, it is retired here as a
        failed issue retires it: one stop — or the result an earlier stop
        attempt recorded, never a second stop — or, while an earlier
        operation still runs on it, a pending obligation its last operation
        drains.  Its generation is invalidated once; a lease still installed
        (a claim-driven reap whose publication was interrupted) is torn.
        Detachment, obligation, judgment and ``admission_failures`` are one
        store.  ``cleanup`` is the judgment's cleanup state when nothing is
        retired here (a failed start already retired what it started).
        Returns the retirement for the caller to re-raise its interruption.
        """
        core = slot.core
        runtime = core.runtime
        stopped = self._stop_record(runtime) is not None
        owned = runtime is not None and (attempt.prepared is not None or stopped)
        book = core.outcomes
        retirement: Optional[_Retirement] = None
        changes: Dict[str, Any] = {}
        if owned:
            assert runtime is not None
            outstanding = self._ops_on(slot, runtime)
            if outstanding and not stopped:
                cleanup = CLEANUP_PENDING
                book = book.with_obligation(
                    Obligation(attempt.admission_id, runtime, self._runtime_key(runtime), CLEANUP_PENDING)
                )
            else:
                retirement = self._retire_exact(runtime, recorder)
                # The stop and its capture ran the runtime's code on this
                # thread, which may have acknowledged an outcome (the slot
                # lock is reentrant): build on the latest book, never lose it.
                book = slot.outcomes
                cleanup = CLEANUP_COMPLETE if retirement.clean else CLEANUP_UNCERTAIN
                if not retirement.clean:
                    book = book.with_obligation(
                        Obligation(attempt.admission_id, runtime, retirement.runtime_key, CLEANUP_UNCERTAIN)
                    )
            changes.update(runtime=None, receipt=None, ready=False, generation=core.generation + 1)
            if core.lease is not None:
                if core.lease_admission in book.records:
                    book, _ = book.appended(core.lease_admission, {
                        "event": "lease_reaped", "lease_id": core.lease.lease_id, "by": "claim",
                        "reason": "admission_cleanup", "reaped_under": attempt.admission_id,
                    })
                changes.update(lease=None, lease_admission=None)
            extra.update(
                operations_outstanding=outstanding,
                retirement=None if retirement is None else retirement.evidence(),
            )
        event = self._judgment(
            slot, attempt, reason=reason, generation_after=changes.get("generation", core.generation),
            cleanup=cleanup, delivery=delivery, recorder=recorder, error=error, detail=detail,
            runtime_installed=runtime is not None and not owned, **extra,
        )
        book, _ = book.judged(attempt.admission_id, event)
        slot.publish(**changes, admission_failures=core.admission_failures + 1, outcomes=book)
        self._forget_clean(runtime, retirement)
        return retirement

    def _claim_reap(
        self, slot: SlotState, attempt: _Attempt, *, label: str, reason: str, recorder: _Recorder,
        failing: Optional[str] = None, detail: Optional[str] = None,
    ) -> Optional[_Retirement]:
        """A reap the claim's attempt owns: one stop, then one publication.

        The detach, generation and reap count, the reap evidence under the
        admission ID, the torn lease's ``lease_reaped`` and — when the reap is
        unclean or interrupted, or when it is itself the failure (``failing``)
        — the failed judgment and the exact runtime's obligation, all land in
        the same store.  A clean reap does not judge: admission continues.
        """
        core = slot.core
        runtime = core.runtime
        outstanding = self._ops_on(slot, runtime)
        retirement = self._retire_exact(runtime, recorder) if runtime is not None else None
        generation = core.generation + 1
        # Build on the book as the stop left it (a same-thread acknowledgment
        # during the stop or its capture is kept, not overwritten).
        book, _ = slot.outcomes.appended(attempt.admission_id, {
            "event": "reap", "by": "claim", "reason": reason,
            "operations_outstanding_at_reap": outstanding,
            "generation_before": core.generation, "generation_after": generation,
            "lease_id": None if core.lease is None else core.lease.lease_id,
            "retirement": None if retirement is None else retirement.evidence(),
        })
        if core.lease is not None and core.lease_admission in book.records:
            assert core.lease_admission is not None
            book, _ = book.appended(core.lease_admission, {
                "event": "lease_reaped", "lease_id": core.lease.lease_id, "by": "claim",
                "reason": reason, "reaped_under": attempt.admission_id,
            })
        attempt.prior_reaps.append(reason)
        changes: Dict[str, Any] = dict(
            runtime=None, receipt=None, lease=None, ready=False,
            generation=generation, reaps=core.reaps + 1, last_reap_reason=label, lease_admission=None,
        )
        unclean = retirement is not None and not retirement.clean
        if unclean:
            assert retirement is not None
            book = book.with_obligation(
                Obligation(attempt.admission_id, runtime, retirement.runtime_key, CLEANUP_UNCERTAIN)
            )
        if unclean or failing is not None:
            interrupted = retirement is not None and retirement.interruption is not None
            book, _ = book.judged(attempt.admission_id, self._judgment(
                slot, attempt,
                reason=failing or f"{reason}_reap_{retirement.kind if retirement else 'none'}",
                generation_after=generation,
                cleanup=None if retirement is None else (CLEANUP_COMPLETE if retirement.clean else CLEANUP_UNCERTAIN),
                delivery="raised" if interrupted else "returned", recorder=recorder, detail=detail,
            ))
            changes["admission_failures"] = core.admission_failures + 1
        slot.publish(**changes, outcomes=book.settled(None))
        self._forget_clean(runtime, retirement)
        return retirement

    def _claim_reap_outcome(
        self, slot: SlotState, attempt: _Attempt, retirement: Optional[_Retirement], what: str, recorder: _Recorder,
    ) -> WorkerRefusal:
        """W-1: an unclean or interrupted claim-driven reap ends the admission."""
        assert retirement is not None
        if retirement.interruption is not None:
            self._raise_after(retirement.interruption, attempt, slot.spec.slot_id, recorder=recorder)
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
            slot_id=slot.spec.slot_id,
            detail=self._told_outcome(
                f"{what} could not be retired clean ({retirement.kind}: {_retirement_summary(retirement)}); "
                "its runtime is retained under a cleanup obligation and nothing was started",
                attempt,
            ),
            generation=slot.generation,
        )

    def _failed_start(
        self, slot: SlotState, attempt: _Attempt, started: _Start, default_detail: str, recorder: _Recorder,
    ) -> WorkerRefusal:
        """A claim whose preparation failed: judge it, then return or raise as before.

        The decisive cause is the captured start result: a valid not-ready
        or unproven start is ``start_failed``, a start whose required
        readiness control could not be read is ``start_unreadable``
        (readiness not established, never ready).  The detail is the owned
        observation's text; no receipt attribute is read here.  An
        interruption captured from a start-receipt getter, or one that cut
        the retirement short, propagates only after the judgment is
        published, with the decisive cause kept.
        """
        retirement = started.retirement
        raised = started.raised
        interrupted = started.interruption
        if raised is not None:
            reason = f"{started.phase}_raised"
        elif started.unreadable:
            reason = f"{started.phase}_unreadable"
        else:
            reason = f"{started.phase}_failed"
        receipt_detail = (slot.receipt.detail_text if slot.receipt else "") or default_detail
        self._fail_owned(
            slot, attempt, reason=reason, recorder=recorder, error=raised,
            detail=None if raised is not None else receipt_detail,
            delivery="raised" if raised is not None or interrupted is not None else "returned",
            cleanup=None if retirement is None else retirement.cleanup,
        )
        if interrupted is not None:
            self._raise_after(interrupted, attempt, slot.spec.slot_id, primary=started.primary, recorder=recorder)
        if raised is not None:
            _attach(raised, recorder, admission_id=attempt.admission_id, admission_slot_id=slot.spec.slot_id)
            raise raised
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
            slot_id=slot.spec.slot_id,
            detail=receipt_detail,
        )

    def _fail_issue(
        self, slot: SlotState, attempt: _Attempt, refused: BaseException, sample: Any, ttl: Any, recorder: _Recorder,
    ) -> Optional[_Retirement]:
        """The deadline at the issue sample was inadmissible: own what was prepared.

        The prepared runtime (new or reused) is retired once, here — or, while
        an earlier operation still runs on that exact runtime, detached to a
        pending obligation its last operation drains.  The generation that
        runtime served is invalidated once.  Published with the failed
        judgment in one store; no lease, claim or quota state is published.
        """
        return self._fail_owned(
            slot, attempt,
            reason=refused.reason if isinstance(refused, AdmissionDeadlineRefused) else "deadline_overflow",
            recorder=recorder, delivery="raised", error=refused,
            phase="issue", clock_sample=_recorded_number(sample, recorder), ttl=_recorded_number(ttl, recorder),
        )

    @staticmethod
    def _raise_after(
        interruption: BaseException, owner: Optional[_Owner], slot_id: str, *, recorder: _Recorder,
        primary: Optional[BaseException] = None, mark: str = "admission_id",
        outcome: Optional[str] = None, kind: str = LIFECYCLE,
    ) -> None:
        """Propagate an interruption only after its ownership was published.

        Its annotation's contained failures are the calling operation's
        (``recorder``), associated with ``owner``'s outcome once established.
        The annotation is a correlation hint and the interruption's
        publication is stored before this runs, so nothing here may replace
        it: an ordinary failure of the annotation - building the owner
        included (``owner`` is ``None``: it is made here from ``outcome`` and
        ``kind``, inside the same guard) - is recorded under the calling
        operation and dropped, and the interruption is raised either way.
        """
        try:
            if owner is None:
                owner = _Owner(outcome, kind)
            if owner.outcome_id is not None:
                _attach(interruption, recorder, about=owner, **{mark: owner.outcome_id, "admission_slot_id": slot_id})
            if primary is not None and primary is not interruption:
                _add_note(
                    interruption,
                    f"interrupted while cleaning up after {_delivery_exception(primary, recorder, about=owner)}",
                    recorder, about=owner,
                )
                _set_context(interruption, primary, recorder, about=owner)
        except Exception as unannotated:
            recorder.absorb(_SITE_DELIVERY_ANNOTATION, unannotated, about=owner)
        raise interruption

    # ── Exact-runtime retirement ─────────────────────────────────────

    # Every ``_state_lock`` section runs through ``holding`` in a function of
    # its own (``lock_custody``): no interruption - delivered at a check point,
    # or raised before any instruction - leaves the lock held, and no
    # transition frame contains an acquisition of it.

    def _register(self, slot_id: str, runtime: WorkerRuntime) -> str:
        """Record a runtime before ``start()`` can launch anything; returns its evidence key."""
        key = f"{slot_id}/{secrets.token_hex(8)}"
        holding(self._state_lock, self._record_registration, id(runtime), slot_id, runtime, key)
        return key

    def _record_registration(self, ident: int, slot_id: str, runtime: WorkerRuntime, key: str) -> None:
        self._ledger[ident] = (slot_id, runtime)
        self._runtime_keys[ident] = key

    def _runtime_key(self, runtime: Any) -> str:
        return holding(self._state_lock, self._runtime_keys.get, id(runtime), f"unregistered/{id(runtime):x}")

    @staticmethod
    def _ops_on(slot: SlotState, runtime: Any) -> int:
        """Operations counted on ``slot`` that run on the exact ``runtime`` (their tokens name it).

        Read from a snapshot of the slot's ``in_flight`` set - one C-level
        copy - so a count-out made meanwhile on another thread, which takes no
        lock, never changes the set under the count.
        """
        if runtime is None:
            return 0
        return sum(1 for token in tuple(slot.in_flight) if token.runtime is runtime)

    def _claim_stop(self, runtime: Any, record: _StopRecord) -> _StopRecord:
        """Store ``record`` as ``runtime``'s one stop unless one is already stored; returns the stored one."""
        return holding(self._state_lock, self._stop_attempted.setdefault, id(runtime), record)

    def _record_start(self, runtime: Any, start: Dict[str, Any]) -> None:
        holding(self._state_lock, self._runtime_starts.__setitem__, id(runtime), start)

    def _start_of(self, runtime: Any) -> Optional[Dict[str, Any]]:
        return None if runtime is None else holding(self._state_lock, self._runtime_starts.get, id(runtime))

    def _retire_exact(self, runtime: WorkerRuntime, recorder: _Recorder) -> _Retirement:
        """The one stop attempt on ``runtime``; never raises an ordinary exception.

        The stop is claimed — a ``_StopRecord`` stored in the stop ledger —
        inside the protected region, and ``stop`` is attempted once.  What
        it returns is captured at once (``_StopRecord.capture``): the four
        cleanup controls, read once each, then the diagnostic evidence; the
        receipt is never read again.  An ordinary exception from ``stop`` is
        followed by the existing forced revocation — attempted before the
        stop's error is described, so an unreadable description can never
        skip it — whose receipt is captured the same way; the stop's error
        is the supervisor's own note, never written into that receipt.  Once
        ``stop`` returned, an ordinary failure of its capture is that
        capture's own (no room): what was stored stands as an incomplete
        observation, never a stop error, and nothing is revoked; once the
        forced revocation returned, an ordinary failure of its capture (its
        note included) is likewise that capture's own, never a stop or revoke
        error, and the stop's error stays the recorded cause.  An
        interruption anywhere after the claim and before ``stop`` returned
        is captured, after a best-effort revocation, and returned for the
        caller to publish and then re-raise; one arriving after ``stop``
        returned keeps that receipt (captured once if its capture had not
        begun).  An interruption a receipt getter raised is kept the same
        way and propagates only after publication.  A runtime whose stop was
        already claimed is never stopped again: its record's result is
        returned (``earlier``), so whoever publishes after an interruption
        publishes what was observed, and an attempt that recorded nothing is
        ``unrecorded``, never "attempted".  The runtime stays in the ledger
        until ``_forget_clean`` — after the caller published a clean
        retirement — removes it.  Reporting failures contained while rendering
        its errors or capturing its receipts are the retiring operation's
        (``recorder``); none changes what is stopped, revoked or kept.
        """
        key = self._runtime_key(runtime)
        mine = _StopRecord(key)
        try:
            earlier = self._claim_stop(runtime, mine)
            if earlier is not mine:
                return earlier.retirement(earlier=True)
            mine.receipt = runtime.stop()
            try:
                mine.capture("stop", recorder)
            except Exception:  # stop returned: its capture's own failure is never a stop error (no revocation)
                pass
        except Exception as exc:
            if self._stop_attempted.get(id(runtime)) is not mine:
                raise                              # nothing was claimed: nothing attempted
            mine.error = exc
            mine.revoked = True
            try:
                mine.revoke_receipt = runtime.revoke()
            except Exception as revoke_exc:
                mine.errors.extend([
                    f"stop raised {_recorded_text(exc, recorder)}",
                    f"revoke raised {_recorded_text(revoke_exc, recorder)}",
                ])
            except BaseException as revoke_interrupted:
                mine.errors.extend([
                    f"stop raised {_recorded_text(exc, recorder)}",
                    f"revoke interrupted: {_recorded_type_name(revoke_interrupted, recorder)}",
                ])
                mine.interrupted(revoke_interrupted, recorder)
            else:
                mine.errors.append(f"stop raised {_recorded_text(exc, recorder)}")
                try:
                    mine.capture("revoke", recorder)
                except Exception:  # revoke returned: its capture's own failure is never a stop or revoke error
                    pass
        except BaseException as interrupted:
            if self._stop_attempted.get(id(runtime)) is not mine:
                raise                              # nothing was claimed: nothing attempted
            if mine.receipt is not _UNSET:
                mine.errors.append(f"interrupted after stop returned: {_recorded_text(interrupted, recorder)}")
                mine.interrupted(interrupted, recorder)
                mine.ensure_captured("stop", recorder)
            else:
                mine.errors.append(f"stop interrupted: {_recorded_text(interrupted, recorder)}")
                mine.interrupted(interrupted, recorder)
                mine.revoked = True
                try:
                    mine.revoke_receipt = runtime.revoke()
                    mine.capture("revoke", recorder)
                except BaseException as later:
                    mine.errors.append(f"revoke after interruption raised {_recorded_text(later, recorder)}")
                    mine.ensure_captured("revoke", recorder)
        finally:
            mine.finished = True
        return mine.retirement()

    def _forget_clean(self, runtime: Any, retirement: Optional[_Retirement]) -> None:
        """After its retirement was published: a clean runtime leaves the ledger.

        Never before the publication, so an interruption in between leaves the
        runtime's stop record (and its result) rather than forgotten and
        stopped again.  Anything not clean stays.
        """
        if runtime is None or retirement is None or not retirement.clean:
            return
        holding(self._state_lock, self._forget_ledger, id(runtime))

    def _forget_ledger(self, ident: int) -> None:
        self._ledger.pop(ident, None)
        self._stop_attempted.pop(ident, None)
        self._runtime_keys.pop(ident, None)
        self._runtime_starts.pop(ident, None)

    def _retire_installed(
        self, slot: SlotState, runtime: WorkerRuntime, *, by: str, reason: str, label: str, recorder: _Recorder,
        count_reap: bool = True, record_clean: bool = True, deliver: bool = True,
    ) -> _Handover:
        """Retire the slot's installed runtime with no claim owning it; one publication.

        Operation reap, reset and shutdown.  A lifecycle outcome records the
        retirement (for shutdown only when unclean); an unclean or interrupted
        one owns the exact runtime as an uncertain obligation.  Detachment,
        generation, reap count, the torn lease's ``lease_reaped`` and that
        evidence are one store.  The caller re-raises an interruption.  An
        interruption between the stop and that store publishes the recorded
        result before it propagates (never a second stop), so the lease and
        runtime never outlive a stop that returned.  An ordinary failure there
        (building the retirement or publishing it) is followed by the same
        republication; when this call's own attempt recorded an interruption,
        which nothing has raised yet, that interruption is still returned for
        the caller to raise after the publication and the failure is neither
        raised nor kept (``_Retirement.earlier``).

        That first delivery survives a failed recovery too (SD3-LC): before
        the republication, the record names this operation as still owing it
        (``_StopRecord.owed_by``: the recording owner's token).  When the
        republication fails as well (building it or publishing it), the
        runtime stays installed with that record, and this operation's next
        retirement of it - its own settling (``reset``'s ``_settle_owed``;
        ``_retire_owed`` for shutdown and the quota and operation reaps) -
        republishes the record, never stopping again, with the interruption,
        returns it for delivery and clears the name.  That settling is made
        once: when its publication is not stored either, the name is cleared
        and the interruption is delivered all the same - noted
        ``RETIREMENT_NOT_STORED``, under no lifecycle outcome - and the record
        stays with the installed runtime for a later settling or ``shutdown``
        to publish, so a persistent failure ends the operation instead of
        keeping it republishing under the slot's lock and mark.
        ``deliver=False``: an interruption already propagates at the caller,
        so the record is published as evidence only and that interruption
        keeps its precedence; an ordinary failure of that owed republication
        is then neither raised nor kept either.  A later operation never
        adopts an earlier operation's interruption, delivered or not: it
        republishes the record without it.

        An interruption that arrives while the retirement is being published
        keeps its precedence over a failure of the evidence fallback made for
        it: that failure is dropped and the interruption propagates (the
        record's evidence is then the next settling's, and the name left on
        the record is inert).  What is handed over is made before the store
        - ``[retirement, lifecycle_id]``, its ID filled in once the store
        succeeded - so that no allocation stands between the store and the
        caller that raises the interruption.

        RE-1': the whole retirement — stop or revoke, receipt capture,
        normal or fallback publication and clean-ledger forgetting — runs
        under the slot's lifecycle mark, so a runtime or receipt callback on
        this thread cannot become a second owner: nested claim, heartbeat,
        reset and dispatch refuse, ``release`` returns ``False`` and
        ``shutdown()`` raises, each before any effect.  Only this frame
        publishes the result the attempt actually recorded.  The mark is held
        through ``holding`` (``lock_custody``): no interruption - delivered at
        a check point, at a traced line or at any single instruction - leaves
        a level of it behind for every other thread's claim, heartbeat, reset
        or count-out on this slot to wait on while it holds the slot lock.
        """
        return holding(
            self._mark_locks[slot.spec.slot_id], self._retire_installed_held, slot, runtime,
            by=by, reason=reason, label=label, recorder=recorder, count_reap=count_reap,
            record_clean=record_clean, deliver=deliver,
        )

    def _retire_installed_held(
        self, slot: SlotState, runtime: WorkerRuntime, *, by: str, reason: str, label: str, recorder: _Recorder,
        count_reap: bool, record_clean: bool, deliver: bool,
    ) -> _Handover:
        """``_retire_installed`` under the slot's mark."""
        outstanding = self._ops_on(slot, runtime)
        record = self._stop_record(runtime)
        own = record is None                         # this call's attempt claims the stop and its first delivery
        try:
            if record is not None and record.owed_by == recorder.token:
                # This operation's own attempt, whose interruption it still owes: its record, never a second stop.
                retirement = record.retirement(earlier=True, undelivered=deliver)
            else:
                retirement = self._retire_exact(runtime, recorder)
            handover: _Handover = [retirement, None]        # made before the store: nothing is built after it
            handover[1] = self._publish_installed(
                slot, runtime, retirement, outstanding=outstanding, by=by, reason=reason, label=label,
                count_reap=count_reap, record_clean=record_clean,
            )
        except BaseException as failed:
            record = self._stop_record(runtime) if slot.runtime is runtime else None
            if record is None:
                raise
            if own and record.interruption is not None:
                record.owed_by = recorder.token      # kept past this handler: this operation still owes it
            owes = record.owed_by == recorder.token
            undelivered = owes and deliver and not _is_interruption(failed)
            superseded = False
            try:
                # The record's result, never a second stop (``_retire_exact`` returns the same for a claimed stop).
                retirement = record.retirement(earlier=True, undelivered=undelivered)
                handover = [retirement, None]
                handover[1] = self._publish_installed(
                    slot, runtime, retirement, outstanding=outstanding, by=by, reason=reason, label=label,
                    count_reap=count_reap, record_clean=record_clean,
                )
            except Exception:
                if not _is_interruption(failed):
                    raise
                superseded = True                        # the interruption propagates; its evidence is the next settling's
            if superseded:
                raise
            if owes:
                record.owed_by = None                # published: handed over, or yielded to what propagates
            if not owes or _is_interruption(failed):
                raise                                # owed and ordinary: its interruption, or the caller's, follows
        else:
            if record is not None and record.owed_by == recorder.token:
                record.owed_by = None                # published: handed over, or yielded to what propagates
        return handover

    def _retire_owed(
        self, slot: SlotState, runtime: WorkerRuntime, *, by: str, reason: str, label: str, recorder: _Recorder,
        count_reap: bool = True, record_clean: bool = True,
    ) -> _Handover:
        """``_retire_installed`` for an operation with no outer settling of its own, then that settling once.

        ``shutdown`` and the quota and operation reaps.  When the retirement
        raises an ordinary failure while the installed runtime's stop record
        still names this operation (``_StopRecord.owed_by``: its own attempt
        recorded the interruption, and neither the publication nor its
        fallback was stored), it is retired once more - the operation's own
        settling: the record republished with the interruption, its fallback
        included, never a second stop or receipt read - and the interruption
        is returned for the operation to raise once that publication is
        stored.  When that settling's publication is not stored either,
        nothing is tried again: a persistent failure would keep the operation
        republishing under the slot's lock and mark for good.  The name is
        cleared and the interruption raised here, outside any handler of this
        call (the failure is neither its context nor kept), with the failure
        noted on it (``RETIREMENT_NOT_STORED``) and no lifecycle outcome named:
        the record stays with the installed runtime - never leased, dispatched
        to or stopped again - for a later settling or ``shutdown`` to publish.
        An interruption propagates at once, and any other failure propagates
        as before.
        """
        try:
            return self._retire_installed(
                slot, runtime, by=by, reason=reason, label=label, recorder=recorder,
                count_reap=count_reap, record_clean=record_clean,
            )
        except Exception:
            held = self._stop_record(runtime) if slot.runtime is runtime else None
            if held is None or held.owed_by != recorder.token:
                raise
        # The operation's own settling, made once: the record republished with the interruption it still owes.
        try:
            return self._retire_installed(
                slot, runtime, by=by, reason=reason, label=label, recorder=recorder,
                count_reap=count_reap, record_clean=record_clean,
            )
        except Exception as unstored:
            held = self._stop_record(runtime) if slot.runtime is runtime else None
            if held is None or held.owed_by != recorder.token or held.interruption is None:
                raise
            owed = held.interruption
            held.owed_by = None                      # handed over: raised below, never adopted by another operation
            _note_unstored(owed, RETIREMENT_NOT_STORED, unstored, recorder)
        raise owed

    def _publish_installed(
        self, slot: SlotState, runtime: WorkerRuntime, retirement: _Retirement, *, outstanding: int,
        by: str, reason: str, label: str, count_reap: bool, record_clean: bool,
    ) -> Optional[str]:
        """The one store of ``_retire_installed``; returns the lifecycle ID it recorded under."""
        core = slot.core
        generation = core.generation + 1
        book = core.outcomes
        lifecycle_id: Optional[str] = None
        if record_clean or not retirement.clean:
            owner = _Owner(None, LIFECYCLE)
            book = owner.record(book, {
                "event": "retired", "operation": by, "by": by, "reason": reason,
                "operations_outstanding_at_reap": outstanding,
                "generation_before": core.generation, "generation_after": generation,
                "lease_id": None if core.lease is None else core.lease.lease_id,
                "retirement": retirement.evidence(),
                "delivery": ("raised" if by != "shutdown" else "raised_after_publication")
                if retirement.interruption is not None else "none",
            })
            lifecycle_id = owner.outcome_id
            if not retirement.clean:
                assert lifecycle_id is not None
                book = book.with_obligation(
                    Obligation(lifecycle_id, runtime, retirement.runtime_key, CLEANUP_UNCERTAIN)
                )
        if core.lease is not None and core.lease_admission in book.records:
            assert core.lease_admission is not None
            book, _ = book.appended(core.lease_admission, {
                "event": "lease_reaped", "lease_id": core.lease.lease_id, "by": by, "reason": reason,
                "lifecycle_id": lifecycle_id,
            })
        changes: Dict[str, Any] = dict(
            runtime=None, receipt=None, lease=None, ready=False,
            generation=generation, lease_admission=None,
        )
        if count_reap:
            changes.update(reaps=core.reaps + 1, last_reap_reason=label)
        slot.publish(**changes, outcomes=book.settled(None))
        self._forget_clean(runtime, retirement)
        return lifecycle_id

    def _reap_obligated(
        self, slot: SlotState, runtime: WorkerRuntime, *, by: str, recorder: _Recorder,
    ) -> Optional[_Retirement]:
        """An operation reap of a runtime a pending obligation owns: one stop, resolved under its ID.

        Reaps +1, generation +0 (its judgment already invalidated it).  Any
        other runtime that is no longer installed is never stopped again.
        """
        obligation = slot.outcomes.obligation_for(runtime)
        if obligation is None or obligation.state != CLEANUP_PENDING:
            return None
        return self._resolve_obligation(slot, obligation, by=by, count_reap=True, recorder=recorder)

    def _resolve_obligation(
        self, slot: SlotState, obligation: Obligation, *, by: str, recorder: _Recorder, count_reap: bool = False,
    ) -> _Retirement:
        """One stop of a pending obligation's runtime; resolution appended under its owner ID.

        ``count_reap``: an operation reap counts one reap in the same store.
        An interruption between the stop and that store publishes the
        recorded result before it propagates (never a second stop).  Runs
        under the slot's lifecycle mark (RE-1', as ``_retire_installed``):
        the obligation keeps its one owner until this frame publishes.  Its
        contained reporting failures are the resolving operation's, concerning
        the obligation's outcome.  An ordinary failure building or publishing
        the resolution is followed by the same republication, made once; when
        this call's attempt made the runtime's first stop (no record before
        it: the pending owner never stopped it) and recorded an interruption
        that nothing has raised yet, that interruption is still returned for
        the caller (``shutdown``, the draining operation, an operation reap)
        to raise after the publication, and the failure is neither raised nor
        kept (``_Retirement.earlier``).  When that republication is not stored
        either, it is not tried again - a persistent failure would keep this
        call republishing under the slot's lock and mark for good: the
        interruption is raised here all the same, outside any handler of this
        call (the failure is neither its context nor kept), noted
        ``RESOLUTION_NOT_STORED``, and the obligation stays pending with the
        stop's record for a later settling or ``shutdown`` to publish, never
        stopping the runtime again.  A resolution republishing an earlier
        attempt's record raises its own failure, never that interruption.  The
        mark is held through ``holding``, as in ``_retire_installed``: no
        interruption leaves a level of it behind for another thread - the
        finishing operation's drain among them - to wait on while it holds the
        slot lock.
        """
        concerning = recorder.concerning(_Owner(obligation.owner_id, ADMISSION))
        return holding(
            self._mark_locks[slot.spec.slot_id], self._resolve_obligation_held, slot, obligation, concerning,
            by=by, count_reap=count_reap,
        )

    def _resolve_obligation_held(
        self, slot: SlotState, obligation: Obligation, concerning: _Concerning, *, by: str, count_reap: bool,
    ) -> _Retirement:
        """``_resolve_obligation`` under the slot's mark."""
        own = self._stop_record(obligation.runtime) is None   # this call's attempt claims the first stop
        owed: Optional[BaseException] = None
        try:
            retirement = self._retire_exact(obligation.runtime, concerning)
            self._publish_resolution(slot, obligation, retirement, by=by, count_reap=count_reap)
        except BaseException as failed:
            record = (self._stop_record(obligation.runtime)
                      if slot.outcomes.obligations.get(obligation.owner_id) is obligation else None)
            if record is None:
                raise
            # The record's result, never a second stop (``_retire_exact`` returns the same for a claimed stop).
            undelivered = own and record.interruption is not None and not _is_interruption(failed)
            try:
                retirement = self._republish_resolution(
                    slot, obligation, record, undelivered=undelivered, by=by, count_reap=count_reap,
                )
            except Exception as unstored:
                if (not undelivered or record.interruption is None
                        or slot.outcomes.obligations.get(obligation.owner_id) is not obligation):
                    raise
                # Republished once and still not stored: never tried again under the slot's lock and mark.  The
                # interruption this call owes is raised below, the obligation left pending with its stop's record.
                owed = record.interruption
                _note_unstored(owed, RESOLUTION_NOT_STORED, unstored, concerning)
            else:
                if not undelivered:
                    raise
        if owed is not None:
            raise owed
        return retirement

    def _republish_resolution(
        self, slot: SlotState, obligation: Obligation, record: _StopRecord, *, undelivered: bool, by: str,
        count_reap: bool,
    ) -> _Retirement:
        """``_resolve_obligation``'s fallback: the record republished once as the resolution, never a second stop.

        ``undelivered``: the record's interruption is still this call's to
        deliver, so the republication carries it, for the caller to raise once
        the publication is stored.  A failure building or publishing it
        propagates; it is not retried (``_resolve_obligation``).
        """
        retirement = record.retirement(earlier=True, undelivered=undelivered)
        self._publish_resolution(slot, obligation, retirement, by=by, count_reap=count_reap)
        return retirement

    def _publish_resolution(
        self, slot: SlotState, obligation: Obligation, retirement: _Retirement, *, by: str, count_reap: bool,
    ) -> None:
        core = slot.core
        book, _ = core.outcomes.appended(obligation.owner_id, {
            "event": "resolution", "by": by, "retirement": retirement.evidence(),
            "cleanup": CLEANUP_COMPLETE if retirement.clean else CLEANUP_UNCERTAIN,
        })
        if retirement.clean:
            book = book.without_obligation(obligation.owner_id)
        else:
            book = book.with_obligation(dataclasses.replace(obligation, state=CLEANUP_UNCERTAIN))
        changes: Dict[str, Any] = {"reaps": core.reaps + 1} if count_reap else {}
        slot.publish(outcomes=book.settled(core.lease_admission), **changes)
        self._forget_clean(obligation.runtime, retirement)

    def _drain(self, slot: SlotState, runtime: WorkerRuntime, recorder: _Recorder) -> None:
        """After an operation on ``runtime`` is counted out: its last one drains a pending obligation.

        The draining operation (``recorder``) owns what the drain contains.
        """
        if self._ops_on(slot, runtime):
            return
        obligation = slot.outcomes.obligation_for(runtime)
        if obligation is None or obligation.state != CLEANUP_PENDING:
            return
        retirement = self._resolve_obligation(slot, obligation, by="drain", recorder=recorder)
        if retirement.interruption is not None:
            self._raise_after(
                retirement.interruption, None, slot.spec.slot_id, outcome=obligation.owner_id, kind=ADMISSION,
                mark="cleanup_outcome", recorder=recorder,
            )

    # ── Fail-closed dispatch gate ────────────────────────────────────

    def gate(self, lease: WorkerLease) -> WorkerRefusal | None:
        """Fail-closed lease check before any lease-bound dispatch.

        Returns ``None`` when the lease is live (not expired, slot and
        generation both matching, and still the slot's lease); otherwise a
        typed refusal.  Lease-only by contract: the slot's identity is
        judged separately — after this gate, by heartbeat and every
        dispatch, and before a lease exists by claim and reset — so this
        check never claims an isolation verdict it does not make.  The
        presented lease is captured once (``_present``; a value that is not
        a lease raises ValueError) and judged against the slot's private
        installed record under that slot's lock (``_authorize``).
        """
        presented = _present(lease)
        recorder = self._recorder("gate", presented.slot_id, lease_id=presented.lease_id)
        try:
            with self._slot_lock(presented.slot_id):
                verdict = self._authorize(presented, recorder)
                return verdict if isinstance(verdict, WorkerRefusal) else None
        finally:
            recorder.complete()

    def _authorize(self, presented: _Presented, recorder: _Recorder) -> WorkerRefusal | _InstalledLease:
        """Judge a captured presentation against its slot's private record; the caller holds that slot's lock.

        Refusals in contract order: an unknown slot; a clock sample that is
        not a finite int/float (liveness cannot be established, so it is
        never read as unexpired); the presented deadline passed; a generation
        that is not the slot's; an ID or generation that is not the installed
        record's; then the private installed deadline passed.  The effective
        deadline is the earlier of the presented and the private one: a
        presentation narrows authority, never extends it (OQ-1).  Returns the
        installed record on success.  Nothing here changes any state.
        """
        slot = self._slots.get(presented.slot_id)
        if slot is None:
            return self._lease_refusal(presented, WorkerRefusalReason.WORKER_REPLACED, "unknown slot")
        now = self._clock()
        if not is_finite_native(now):
            return self._lease_refusal(
                presented, WorkerRefusalReason.LEASE_EXPIRED,
                f"the clock sample {_recorded_number(now, recorder)['type']} is not a finite int/float: "
                "the lease is not established live",
            )
        if now >= presented.expires_at:
            return self._lease_refusal(presented, WorkerRefusalReason.LEASE_EXPIRED, "lease deadline passed")
        if presented.generation != slot.generation:
            return self._lease_refusal(
                presented, WorkerRefusalReason.GENERATION_MISMATCH, f"slot generation is {slot.generation}",
            )
        installed = slot.lease
        if (installed is None or installed.lease_id != presented.lease_id
                or installed.generation != presented.generation):
            return self._lease_refusal(
                presented, WorkerRefusalReason.WORKER_REPLACED, "lease no longer holds the slot",
            )
        if now >= installed.expires_at:
            return self._lease_refusal(
                presented, WorkerRefusalReason.LEASE_EXPIRED,
                "the installed lease deadline passed; a presented deadline never extends it",
            )
        if slot._quota_blocked():
            return self._lease_refusal(
                presented, WorkerRefusalReason.WORKER_REPLACED, "the installed runtime is awaiting quota retirement",
            )
        return installed

    # ── Payload execution ────────────────────────────────────────────

    def run_payload(
        self,
        lease: WorkerLease,
        argv: Sequence[str],
        *,
        timeout: float,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess | WorkerRefusal:
        """Run one payload inside the leased slot's envelope.

        Passes the gate first; enforces the claim's wall-time ceiling.  A
        payload the envelope refuses to confine (its slot or a sibling moved
        since the proof) launches nothing, reaps the slot - the lease dies
        with the old generation - and returns ``isolation_unproven``.  The
        checks and any reap hold the slot's lock; the payload itself runs
        outside it, and a reap its outcome triggers retires only the runtime
        it ran in, and only while that is still the slot's runtime.  The
        lease is captured once at entry (``_present``); the slot, lock,
        refusals and count-out use only that capture, so editing the lease
        while the payload runs changes nothing.  A dispatch by the thread
        already inside a claim, heartbeat, reset or retirement of the slot
        (from a runtime, receipt or clock callback) is refused
        ``worker_replaced`` right after that capture: nothing is
        authorized, counted, run or reaped (RE-1').

        Accounting (R-SIGNAL): the operation is counted in under the slot's
        lock, its token entering the slot's ``in_flight`` set, and counted
        out by that token's discard - one C-level call that takes no lock and
        is a no-op once made.  The discard is the first thing done once the
        operation's scope is left, before the drain and the authority release,
        and it is made again in this frame, inside its protected range and in
        its ``finally`` (``holding``'s pattern), which encloses the count-in.
        So a finished operation is counted out exactly once whatever
        interrupts it - a signal at any check point, an interrupted wait for a
        contended lock, a single raise at any instruction - and the count never
        drops while its payload runs.  Delivery is unchanged: an interruption
        propagates from where it lands.  One that stops the drain or the
        authority release leaves that obligation pending and the authority
        held, fail-closed, for the next ``shutdown()`` to settle.
        """
        presented = _present(lease)
        slot_id = presented.slot_id
        if slot_id in self._slots and self._reentered(slot_id):
            return self._reentry_refusal(slot_id, "run_payload", lease=presented)
        # What the caller itself is handling, if anything: the completion tells it from what propagates.
        outer = sys.exception()
        recorder = self._recorder("run_payload", slot_id, lease_id=presented.lease_id)
        operation = _PayloadOperation()
        try:
            result = self._run_counted(presented, argv, timeout, extra_env, operation, outer, recorder)
            operation.counted_in.discard(operation)
        finally:
            # The count-out again, first: nothing that stopped the operation after its count-in - inside its
            # scope, at a ``try:`` the exception table leaves uncovered, or here - leaves it counted.
            operation.counted_in.discard(operation)
            recorder.complete()
        return result

    def _run_counted(
        self, presented: _Presented, argv: Sequence[str], timeout: float, extra_env: Optional[Dict[str, str]],
        operation: _PayloadOperation, outer: Optional[BaseException], recorder: _Recorder,
    ) -> subprocess.CompletedProcess | WorkerRefusal:
        """``run_payload``'s admission, count-in, payload, reap and completion (its caller encloses the count-in)."""
        slot_id = presented.slot_id
        with self._slot_lock(slot_id):
            if self._is_closed():
                return self._dispatch_shutdown_refusal(presented)
            refusal = self._authorize(presented, recorder)
            if isinstance(refusal, WorkerRefusal):
                return refusal
            slot = self._slots[slot_id]
            runtime = slot.runtime
            if runtime is None:
                return self._lease_refusal(
                    presented, WorkerRefusalReason.ISOLATION_UNPROVEN, "slot has no live envelope",
                )
            liveness = self._liveness(runtime)
            if liveness is not None:
                return self._liveness_reap(slot, presented, liveness, runtime=runtime, recorder=recorder)
            identity = self._guard_identity(slot)
            if identity is not None:
                return self._dispatch_identity_refusal(slot, presented, identity)
            elapsed = self._clock() - slot.claim_time
            remaining = _remaining_budget(slot.wall_limit, elapsed)
            if remaining <= 0:
                return self._lease_refusal(
                    presented, WorkerRefusalReason.LEASE_EXPIRED, f"wall limit {slot.wall_limit}s exhausted",
                )
            # Counted in last, in one step: the token, naming its exact runtime, enters the slot's set.  A set's
            # growth can fail after it inserted the token; the caller's count-out discards it then too, so a
            # failure here counts nothing and runs nothing.
            operation.runtime = runtime
            operation.counted_in = slot.in_flight
            slot.in_flight.add(operation)
        confinement: Optional[str] = None
        not_live: Optional[str] = None
        try:
            try:
                return runtime.run(
                    argv, timeout=min(timeout, remaining), extra_env=extra_env
                )
            except ConfinementRefused as exc:
                confinement = _confinement_detail(exc)
            except EnvelopeNotLive as exc:
                not_live = str(exc)
            # Both refusal handlers are left before the reap: its stop, and the interruption it may select and
            # deliver, keep the exception state they were raised with (never the refusal as ``__context__``).
            with self._slot_lock(slot_id):
                if confinement is not None:
                    return self._confinement_reap(slot, presented, confinement, runtime=runtime, recorder=recorder)
                assert not_live is not None
                return self._liveness_reap(slot, presented, not_live, runtime=runtime, recorder=recorder)
        finally:
            # Counted out first, by the token's discard: no lock to wait for and no check point before the
            # call, so no signal - and no interrupted wait - skips it (R-SIGNAL).
            operation.counted_in.discard(operation)
            # What propagates out of this scope, if anything (never what the caller is handling).
            flying = sys.exception()
            if flying is outer:
                flying = None
            try:
                # The drain and the authority release, under the slot's lock held through ``holding``: no
                # interruption leaves a level of it behind for another thread or a shutdown to wait on.
                holding(self._slot_locks[slot_id], self._finish_payload_held, slot, runtime, recorder)
            except Exception as failed:
                # An interruption propagating out of the operation - a selected one a reap delivered after its
                # publication was stored, or any other - is never replaced by an ordinary failure of the
                # completion: the failure is recorded under the operation and the interruption propagates.
                # Only the drain or the authority release can fail here, after the operation was counted out
                # and with the release attempted: a drain that failed leaves its obligation pending in the
                # book (a later settling or ``shutdown`` resolves it, never stopping twice), and no authority
                # is released while an obligation is owed.
                if flying is None or not _is_interruption(flying):
                    raise
                recorder.absorb(_SITE_DISPATCH_FINALIZATION, failed)
            flying = None

    def run_payload_bounded(
        self,
        lease: WorkerLease,
        argv: Sequence[str],
        *,
        timeout: float,
        log_path: Path | str,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal:
        """Run one payload with bounded output and enforced quotas.

        Output streams to ``log_path`` capped at the claim's
        ``output_limit_bytes``: breach → kill the payload, **reap the
        slot** (generation bumps, lease dies), and return a detached
        ``WorkerObservation`` with ``kind="quota"`` (L6.C "breach → typed
        reap with receipt"): its ``quota()`` is the breach, its
        ``receipt()`` the stamped v3 ``QuotaReceipt`` payload whenever the
        reap's result can be represented truthfully, never the runtime's
        receipt object.  A
        plain wall-time overrun likewise reaps; its observed consumption is
        counted from the claim, not from the dispatch.  A breach is recorded
        when it is seen and decides the outcome whatever the capped log's
        publication then does: a publication that is refused or
        fails, a failure after the publication, or a failure ending the
        payload is told in the quota ``detail`` - as ``payload log refused:``
        and the refusal that stop would otherwise have returned - and the
        slot is still reaped.  The quota views carry no structured effects
        record or publication pair for that stop: what it left on the route
        is in that text only (an open receipt-contract decision). Recording
        the breach closes admission on that exact runtime. If interrupted
        before its stop is claimed, the reserved finisher takes the reap;
        an earlier interruption retains precedence. A per-call timeout
        (shorter than the remaining budget) is NOT a quota breach — the
        payload is ended, its log published, and it returns
        ``BoundedPayloadResult(timed_out=True)``, leaving the slot, its lease
        and its generation to the caller.  A payload the envelope refuses to
        confine reaps the
        slot and returns ``isolation_unproven``, as ``run_payload`` does.
        The checks and any reap hold the slot's lock; the payload and its
        output loop run outside it, and a breach reaps only the runtime the
        payload ran in, and only while that is still the slot's runtime.

        ``log_path`` must lie beneath the supervisor's declared evidence
        root (``Supervisor(evidence_root=...)``) and outside its pool; any
        other route is refused before the payload starts
        (``EvidenceRouteRefused`` kinds, ``_open_log``).

        The bounded-log receipts say what happened.  A stop before any effect
        is a ``WorkerRefusal``: ``evidence_route_refused`` with its effects
        record for an evidence-route refusal, ``isolation_unproven`` for the
        S2 storage refusal and for an untyped one.  A stop after any effect -
        the payload was launched, or a directory was created or a name linked
        or removed - is a ``BoundedPayloadPartial`` naming every effect, never
        a refusal.  A published log is a ``BoundedPayloadResult`` carrying the
        written inode (``log_identity``) and the time its final judgment
        completed (``verified_at_utc``); its ``log_path`` is the caller's
        spelling, not a location verified at or after that time.  A failure
        after the publication - the reader, the writer or a route descriptor
        failing to close - is still a ``BoundedPayloadPartial``: its effects
        name the final name with the written identity, and it carries the
        same ``log_identity`` and ``verified_at_utc``.

        Completion ownership is reserved before admission, never handed off
        from an exception handler after effects.  The caller's execution gate
        or an independent observation of its registered execution frame's
        departure lets the owner close once, count out once and release when due.  Failure to
        start that owner stops before command construction or dispatch; there
        is no signal-exposed no-thread fallback.

        The first interruption while waiting is held until completion; a
        second may leave the wait, not cancel the owner.  Outcome, publication
        evidence and completion obligations live in a retained operation
        record, independently of exception notes.  An unconsumed completion is
        reported by the owner through ``sys.unraisablehook`` after the caller
        leaves.  Failed or unconsumed records remain in ``_finalizations`` for
        diagnosis, not replay.  Clean zero-exit successes retire only after
        owner reporting and normal exit from the protected API handoff.  That
        handoff is not proof of consumer receipt or processing: interruption
        at the return boundary is not atomically acknowledged by this API.
        Receipt kinds and post-publication partial semantics are unchanged.
        Neither command close nor payload effects are retried.

        The lease is captured once at entry (``_present``; a value that is
        not a lease raises ValueError before any owner is reserved).  The
        admission, the finishing owner's lock, count-out and every receipt
        use only that capture, so editing the lease during the operation
        changes nothing.  A dispatch by the thread already inside a claim,
        heartbeat, reset or retirement of the slot is refused
        ``worker_replaced`` right after that capture — before the
        caller-owned-lock restriction, a finishing owner, path conversion,
        command or log exist.  A caller-owned slot lock without that
        mark keeps the existing rules: refused on the main thread, inline
        elsewhere.
        """
        presented = _present(lease)
        if presented.slot_id in self._slots and self._reentered(presented.slot_id):
            return self._reentry_refusal(presented.slot_id, "run_payload_bounded", lease=presented)
        lock = self._slot_locks.get(presented.slot_id)
        owned = getattr(lock, "_is_owned", None)
        inline = bool(owned is not None and owned())
        if inline and threading.current_thread() is threading.main_thread():
            raise RuntimeError("bounded dispatch cannot retain a caller-owned slot lock on the signal thread")
        dispatched = _Dispatched(presented, Path(log_path), self._journal, self._slots.get(presented.slot_id))
        dispatched.caller_frame = sys._getframe()
        slot = self._slots.get(presented.slot_id)
        with self._bounded_handoff(dispatched, inline=inline):
            try:
                with dispatched.execution:
                    if not inline:
                        # If creation starts a thread and then raises, the gate
                        # still opens, but no operation has been admitted.
                        _thread.start_new_thread(self._finish_dispatched, (slot, presented, dispatched))
                    self._finalizations[dispatched] = dispatched
                    try:
                        dispatched.outcome = self._admitted_bounded_operation(
                            presented, argv, timeout=timeout, extra_env=extra_env, dispatched=dispatched,
                        )
                    except BaseException as stopped:
                        dispatched.stop = stopped
                if inline:
                    # Python signals cannot be delivered to a non-main caller.
                    self._finish_dispatched(slot, presented, dispatched, report=False)
                return self._await_finalization(dispatched)
            except BaseException as interrupted:
                recorder = dispatched.recorder
                if not dispatched.admitted:
                    _add_note(interrupted,
                        "bounded payload dispatch was not admitted; any constructed command "
                        "is owned by finalization, never replay command cleanup", recorder,
                    )
                    _add_note(interrupted, dispatched.describe(), recorder)
                    raise
                if (dispatched.admitted and not dispatched.delivered and not dispatched.abandoned
                        and dispatched.wait_interrupted is None):
                    # Covers wait setup and outcome translation too, not only
                    # the lock waits.  The owner is already independent here.
                    dispatched.wait_interrupted = interrupted
                    return self._await_finalization(dispatched)
                if not dispatched.delivered:
                    dispatched.abandoned = True
                    _add_note(interrupted, dispatched.describe(), recorder)
                    _add_note(interrupted,
                        "completion remains owned; do not replay the payload or command close; "
                        "unconsumed completion is reported through sys.unraisablehook", recorder,
                    )
                raise

    def _bounded_handoff(self, dispatched: _Dispatched, *, inline: bool) -> ContextManager[None]:
        """A delivery attempt is eligible only when its protected path exits normally.

        ``delivered`` is set before return/raise translation, so it alone
        cannot distinguish a returned success from an interrupted delivery.
        The threaded owner observes this mark only after the caller gate
        opens.  Inline completion has already finished reporting here.
        """
        return _BoundedHandoff(self, dispatched, inline=inline)

    def _retire_finalization(self, dispatched: _Dispatched) -> None:
        """Forget only a settled success, after the owner's last diagnostic.

        No capacity target, reset or shutdown can discard an obligation.
        This is not a receipt ACK, a cleanup action, or permission to replay.
        An operation that contained a reporting failure (recorded or lost)
        stays retained for diagnosis; its journal summaries are independent
        of this registry and are neither released nor kept by it.  So does
        one whose finish did not complete (its phase is not ``finished``) or
        kept a failure or interruption its lists had no room for.
        """
        outcome = dispatched.outcome
        if (
            dispatched.finished and dispatched.handoff_complete and dispatched.delivered
            and dispatched.admitted and dispatched.command_attempted and dispatched.command_close_complete
            and not dispatched.counted and not dispatched.authority_pending and dispatched.phase == "finished"
            and isinstance(outcome, BoundedPayloadResult) and outcome.returncode == 0 and not outcome.timed_out
            and dispatched.stop is None and dispatched.wait_interrupted is None and not dispatched.abandoned
            and not dispatched.failures and not dispatched.interrupted
            and dispatched.unrecorded_failure is None and dispatched.unrecorded_interruption is None
            and not dispatched.recorder.absorbed and not dispatched.gate_recoveries
        ):
            self._finalizations.pop(dispatched, None)

    def _admitted_bounded_operation(
        self, lease: _Presented, argv: Sequence[str], *, timeout: float,
        extra_env: Optional[Dict[str, str]], dispatched: _Dispatched,
    ) -> BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal:
        """Existing bounded admission and execution, inside a reserved completion owner."""
        dispatched.execution_frame = sys._getframe()
        log_file = dispatched.log_file
        with self._slot_lock(lease.slot_id):
            if self._is_closed():
                return self._dispatch_shutdown_refusal(lease)
            refusal = self._authorize(lease, dispatched.recorder)
            if isinstance(refusal, WorkerRefusal):
                return refusal
            slot = self._slot(lease.slot_id)
            runtime = slot.runtime
            if runtime is None:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=lease.slot_id,
                    detail="slot has no live envelope",
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                )
            liveness = self._liveness(runtime)
            if liveness is not None:
                return self._liveness_reap(slot, lease, liveness, runtime=runtime, recorder=dispatched.recorder)
            identity = self._guard_identity(slot)
            if identity is not None:
                return self._dispatch_identity_refusal(slot, lease, identity)
            env = runtime.payload_env(extra_env)
            refused: Optional[str] = None
            try:
                dispatched.command = runtime.payload_command(argv, launch_class="M6")
            except ConfinementRefused as exc:
                refused = _confinement_detail(exc)
            if refused is not None:
                # The refusal's handler is left before the reap (see ``run_payload``): the interruption it may
                # select and deliver keeps the exception state it was raised with.
                return self._confinement_reap(slot, lease, refused, runtime=runtime, recorder=dispatched.recorder)
            payload_argv = dispatched.command
            try:
                command_fds = tuple(getattr(payload_argv, "pass_fds", ()) or ())
            except SlotIdentityRefused as exc:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=lease.slot_id,
                    detail=str(exc),
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                )
            started = self._clock()
            # M6: the claim's wall quota is counted from the claim, captured here under the slot's lock - a later
            # claim of this slot never re-times this operation.
            claim_time = slot.claim_time
            elapsed_before = started - claim_time
            wall_limit = slot.wall_limit
            output_limit = slot.output_limit_bytes
            remaining = _remaining_budget(wall_limit, elapsed_before)
            quota = _QuotaWatch(runtime, started, claim_time, wall_limit, output_limit)
            dispatched.quota_watch = quota
            slot._quota_watches.add(quota)
            quota.wall_at = started if remaining <= 0 else None
            if quota.wall_at is not None:
                return self._quota_reap(slot, quota, dispatched)
            # M6: the per-call timeout runs only when it is shorter than the remaining quota; otherwise the quota's
            # deadline comes first and is the one that binds.  Compared here, before any effect, so a timeout that
            # does not compare stops the dispatch as it always did.
            request_timeout = timeout if timeout < remaining else None
            try:
                sink = self._log_sink(slot, dispatched.custody)
            except SlotIdentityRefused as exc:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=lease.slot_id,
                    detail=str(exc),
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                )
            # Counted in last: the runtime it runs on, the admission, then its token enters the slot's set - the
            # finishing owner discards it whatever stops the dispatch after the admission (a set's growth can
            # fail after it inserted the token), so nothing counted is left without a count-out.
            dispatched.runtime = runtime
            dispatched.admitted, dispatched.counted = True, True
            slot.in_flight.add(dispatched)
            dispatched.phase = "executing"
        dispatched.outcome = self._bounded_operation(
            lease, slot, sink, log_file, payload_argv, env, command_fds,
            request_timeout=request_timeout, quota_remaining=remaining, quota=quota,
            opened=dispatched.opened, dispatched=dispatched,
        )
        return dispatched.outcome

    def _await_finalization(
        self, dispatched: _Dispatched,
    ) -> BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal:
        later: Optional[BaseException] = None
        if dispatched.wait_interrupted is None:
            try:
                if not dispatched.finished:
                    dispatched.done.acquire()
            except BaseException as delivered:
                dispatched.wait_interrupted = delivered
        try:
            if not dispatched.finished:
                dispatched.done.acquire()
        except BaseException as delivered:
            later = delivered
            dispatched.abandoned = True
        return self._finished_outcome(
            dispatched.lease, dispatched.log_file, dispatched.opened, dispatched,
            dispatched.outcome, dispatched.stop, dispatched.wait_interrupted, later,
        )

    def _finished_outcome(
        self,
        lease: _Presented,
        log_file: Path,
        opened: List[_BoundedLog],
        dispatched: _Dispatched,
        outcome: Optional[BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal],
        stop: Optional[BaseException],
        interrupted: Optional[BaseException],
        later: Optional[BaseException],
    ) -> BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal:
        """What a dispatched operation's call returns or raises once it stops waiting (``run_payload_bounded``).

        An interruption - delivered to the calling thread while it waited, or
        raised by the command's ``close()`` or the authority release - takes
        precedence and propagates with every failure, every other interruption
        and the outcome it interrupted (a receipt, or the stop, which it also
        keeps as its context) as notes.  Otherwise a stop propagates with each
        failure as a note, and a receipt is returned with the failures told.

        A call that stopped waiting before its finish was complete (a second
        interruption) raises that interruption naming the outcome and the one
        it held; the finishing thread reports whatever fails after that as an
        unraisable exception (``sys.unraisablehook``), so nothing goes untold.

        The finish's own record decides what is told, never the absence of a
        list entry (FRQ-1): a failure or interruption its lists had no room
        for is told or delivered from the record's slots like a recorded one,
        and a finish whose phase is not ``finished`` is never returned as a
        clean receipt - what ended it is told, or ``FINISH_NOT_COMPLETED`` when
        nothing was recorded (``_Dispatched.failures_told``).
        """
        established = stop if stop is not None else outcome
        recorder = dispatched.recorder
        if dispatched.abandoned and not dispatched.finished:
            assert later is not None, "only a second interruption stops the wait"
            if interrupted is not None:
                _add_note(later, f"held while waiting: {_delivery_exception(interrupted, recorder)}", recorder)
            _add_note(later,
                "the call stopped waiting for the operation's finish, which continues on its own thread: "
                "any admitted operation counts against the slot until its command is closed and it is counted out, "
                "and anything that fails then is reported as an unraisable exception", recorder,
            )
            _add_note(later,
                f"interrupted while finishing an operation whose outcome was {_delivery_repr(established, recorder)}",
                recorder,
            )
            _add_note(later, dispatched.describe(), recorder)
            if stop is not None and interrupted is not None:
                _set_context(interrupted, stop, recorder)
            _set_context(later, interrupted if interrupted is not None else stop, recorder)
            raise later
        failures: Sequence[Tuple[str, BaseException]] = dispatched.failures
        if dispatched.unrecorded_failure is not None or dispatched.phase != "finished":
            # A failure the finish could not record, or a finish that did not complete: told as recorded failures
            # are, so an unfinished phase is never returned as a clean receipt (FRQ-1).
            failures = dispatched.failures_told()
        if (interrupted is None and later is None and not dispatched.interrupted
                and dispatched.unrecorded_interruption is None):
            # Nothing was interrupted: no list is built before a stop is raised (nothing may fail between a stored
            # publication and its raise); a delivered interruption and the notes it takes are the rest of this method.
            interruptions: Sequence[BaseException] = ()
        else:
            interruptions = (
                [found for found in (interrupted, later) if found is not None] + dispatched.interruptions_told()
            )
        if interruptions:
            raised = interruptions[0]
            for failure in failures:
                _add_note(raised, _told("", [failure], recorder), recorder)
            for other in interruptions[1:]:
                _add_note(raised, f"also interrupted while finishing: {_delivery_exception(other, recorder)}", recorder)
            if dispatched.counted:
                _add_note(raised,
                    "the operation could not be counted out: it still holds off a reset and the slot authority",
                    recorder,
                )
            if dispatched.authority_pending:
                _add_note(raised,
                    "slot authority release remains incomplete; ownership is retained, never reacquired", recorder,
                )
            _add_note(raised,
                f"interrupted while finishing an operation whose outcome was {_delivery_repr(established, recorder)}",
                recorder,
            )
            _add_note(raised, dispatched.describe(), recorder)
            if stop is not None:
                _set_context(raised, stop, recorder)
            dispatched.delivered = True
            raise raised
        if stop is not None:
            for failure in failures:
                _add_note(stop, _told("", [failure], recorder), recorder)
            if not issubclass(type(stop), Exception):
                _add_note(stop, dispatched.describe(), recorder)
            dispatched.delivered = True
            raise stop
        assert outcome is not None, "an operation that did not stop has an outcome"
        if not failures:
            dispatched.delivered = True
            return outcome
        if isinstance(outcome, BoundedPayloadResult):
            [log] = opened
            assert log.published is not None, "a result is returned only after its log's final judgment"
            finalization = _finalization_entries(failures, recorder)
            completed = _completed_block(outcome.returncode, outcome.output_bytes, outcome.timed_out)
            if finalization:
                # The payload ran to its exit or per-call timeout and its
                # log was published; what failed was finishing the operation, not
                # the route.  The pair and final name stay as the bounded-log contract defines them,
                # and the failure's own errno lives in its finalization entry.
                result = BoundedPayloadPartial(
                    slot_id=lease.slot_id, lease_id=lease.lease_id, generation=lease.generation,
                    log_path=str(log_file),
                    effects=_effects_record(
                        "finalization_incomplete", "post_replace", payload_started=True,
                        created=log.route.created, surviving=log.route.surviving,
                        removed=log.route.removed, cleanup=log.route.cleanup,
                        cause=FINALIZATION_CAUSES[finalization[0]["step"]],
                    ),
                    detail=_told("", failures, recorder),
                    log_identity=list(log.published[0]), verified_at_utc=log.published[1],
                    finalization=finalization, completed=completed,
                )
            else:
                # A success claims a clean outcome.  The log is published, so this is
                # the partial every failure after a publication is: it names the
                # published log with its identity and judgment time (RB-1).
                failure = log.route.failure(failures[0][1], _told("", failures, recorder))
                result = self._log_outcome(
                    lease, log_file, failure, f"payload log refused: {failure}", completed=completed,
                )
        else:
            if isinstance(outcome, WorkerObservation):
                result = outcome._with_quota_detail(_told(outcome.quota()["detail"], failures, recorder))
            else:
                # An established partial keeps its kind and publication pair; a
                # refusal keeps its carrier (and has none).  Either way the
                # finishing-step failures join its record, in execution order,
                # and the words stay in detail.
                result = dataclasses.replace(
                    outcome, detail=_told(outcome.detail, failures, recorder),
                    finalization=_finalization_entries(failures, recorder),
                )
        dispatched.delivered = True
        return result

    def _bounded_operation(
        self,
        lease: _Presented,
        slot: SlotState,
        sink: Optional[_LogAuthority],
        log_file: Path,
        payload_argv: Sequence[str],
        env: Dict[str, str],
        command_fds: Tuple[int, ...],
        *,
        request_timeout: Optional[float],
        quota_remaining: float,
        quota: _QuotaWatch,
        opened: List[_BoundedLog],
        dispatched: _Dispatched,
    ) -> BoundedPayloadResult | BoundedPayloadPartial | WorkerObservation | WorkerRefusal:
        """One dispatched bounded-log operation, up to its outcome; ``run_payload_bounded`` finishes it.

        Holds and judges the route, launches and streams the payload, then
        publishes the log or types the stop with its effects.  Runs outside
        the slot lock (a quota reap takes it).  ``opened`` receives the log
        once its route is held, so a failure while finishing can still name
        the publication.

        M6: two deadlines run, each keeping its cause.  The claim's wall quota
        ends at ``started + quota_remaining`` - the claim's own end, since the
        remainder was taken from the claim at ``started`` - and its expiry is
        a ``wall_time`` breach whose observed consumption is counted from the
        claim (``claim_time``), so time spent before this dispatch is never
        dropped.  The caller's per-call timeout runs from the payload's launch
        and only when it is shorter than the remaining quota; its expiry ends
        the payload (killed and waited for, its log published) and returns
        ``BoundedPayloadResult(timed_out=True)`` with no reap: the slot, its
        lease and its generation stay the caller's.  When both have passed by
        the time they are looked at, the quota is exhausted and the breach is
        the quota's.

        A breach is recorded when it is seen - before the payload is
        ended, and before the chunk that crossed the output limit is written
        - and the reap follows whatever stops the capped log afterwards.  An
        ordinary failure (the publication refused or failing, a failure after
        it, a failure ending the payload) is told on the reap as
        ``payload log refused: <refusal>``, typed with the route's effects as
        the partial would have been; an interruption is raised after the reap
        was attempted, out of the handler that caught it, with what the reap
        raised noted on it.  A stop before any breach is handled as before.
        """
        log: Optional[_BoundedLog] = None
        # The payload's own facts, kept for a partial that follows its
        # publication (M2-D2): what actually ran, never an inferred tail.
        proc: Optional[subprocess.Popen] = None
        written = 0
        output_limit = quota.output_limit
        timed_out = False
        try:
            try:
                log = self._open_log(sink, log_file, dispatched.recorder)
            except (OSError, SlotIdentityRefused, ValueError) as exc:
                dispatched.outcome = self._log_outcome(lease, log_file, exc, f"payload log refused: {exc}")
                return dispatched.outcome
            opened.append(log)
            tail = ""
            try:
                with log as output:
                    # A gated command's sandbox is pinned and released before this
                    # returns (global R1); ``kill`` then ends the sandbox through its
                    # init's pidfd before the launcher, and ``wait`` settles its end.
                    # A command without a birth gate (a stand-in runtime's) launches as before.
                    launch = GatedPopen if getattr(payload_argv, "birth", None) is not None else subprocess.Popen
                    proc = launch(
                        payload_argv, env=env, pass_fds=command_fds,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    )
                    # Before anything else can fail: the finishing owner settles it.
                    dispatched.process = proc
                    log.launched()
                    assert proc.stdout is not None
                    quota_deadline = quota.started + quota_remaining
                    request_deadline = (math.inf if request_timeout is None
                                        else self._clock() + request_timeout)
                    fd = proc.stdout.fileno()
                    while True:
                        now = self._clock()
                        quota.wall_at = now if now >= quota_deadline else None
                        if quota.wall_at is not None:
                            proc.kill()
                            proc.wait(timeout=5)
                            break
                        if now >= request_deadline:
                            proc.kill()
                            proc.wait(timeout=5)
                            timed_out = True
                            break
                        wait_for = min(0.1, max(0.001, min(quota_deadline, request_deadline) - now))
                        readable, _, _ = select.select([fd], [], [], wait_for)
                        if not readable:
                            continue
                        chunk = proc.stdout.read1(65536)
                        if not chunk:
                            break  # EOF: the payload exited
                        available = max(0, output_limit - written)
                        written += len(chunk)
                        quota.output_bytes = written if written > output_limit else None
                        if available:
                            try:
                                output.write(chunk[:available])
                            except OSError as exc:
                                proc.kill()
                                proc.wait(timeout=5)
                                raise log.failure(exc, f"{log_file} write failed: {exc}") from exc
                        if quota.output_bytes is not None:
                            proc.kill()
                            proc.wait(timeout=5)
                            break
                    # Reap the child so ``returncode`` is populated on clean exit.
                    if proc.returncode is None:
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                    if not quota.breached:
                        # Read the tail back through the same descriptor the log was
                        # written through: a pathname swapped after the write can
                        # never feed another owner's bytes into the receipt.
                        try:
                            output.flush()
                        except OSError as exc:
                            raise log.failure(exc, f"{log_file} flush failed: {exc}") from exc
                        try:
                            size = output.tell()
                            output.seek(max(0, size - 2048))
                            tail = output.read().decode("utf-8", errors="replace")
                        except OSError:
                            tail = ""
            except BaseException as stop:
                if not quota.breached:
                    raise
                # NF-1: the breach is already decided, so nothing that stopped the capped log afterwards - its
                # publication refused or failing, a failure after the publication, a failure ending the payload -
                # replaces the typed reap.  An ordinary failure is told on the reap in its own receipt's words, taken
                # here as owned text; an interruption is raised once the reap was attempted, out of this handler.
                if issubclass(type(stop), Exception):
                    quota.stopped = stop  # preserve the stop before any diagnostic projection
                    typed = stop if issubclass(type(stop), EvidenceRouteRefused) else log.route.failure(stop)
                    # The ledger keeps the typed record only; the receipt's words are told separately.
                    quota.stopped = typed
                    quota.told = (f"payload log refused: {typed}" if issubclass(type(typed), EvidenceRouteRefused)
                                  else _delivery_exception(typed, dispatched.recorder))
                else:
                    quota.interruption = stop
            if quota.breached:
                with self._slot_lock(lease.slot_id):
                    dispatched.outcome = self._quota_reap(slot, quota, dispatched)
                return dispatched.outcome
            assert log.published is not None, "a log that closed without a refusal was published"
            log_identity, verified_at_utc = log.published
            dispatched.outcome = BoundedPayloadResult(
                returncode=proc.returncode,
                output_bytes=min(written, output_limit),
                log_path=str(log_file),
                timed_out=timed_out,
                tail=tail,
                log_identity=log_identity,
                verified_at_utc=verified_at_utc,
            )
            return dispatched.outcome
        except SlotIdentityRefused as exc:
            if quota.breached:
                raise  # a retirement failure is not a log refusal
            if log is not None and not isinstance(exc, (EvidenceRouteRefused, UnsharedWriterUnavailable)):
                # Whatever reaches here after the payload was launched is typed with its effects.
                exc = log.route.failure(exc)
            detail = f"payload log refused: {exc}" if isinstance(exc, EvidenceRouteRefused) else str(exc)
            # A stop after the publication names the payload's actual completion: its
            # exit status, the bytes it wrote into the capped log, and its timeout.
            completed = None
            if isinstance(exc, EvidenceRouteRefused) and exc.published is not None:
                completed = _completed_block(
                    None if proc is None else proc.returncode,
                    min(written, output_limit),
                    timed_out,
                )
            dispatched.outcome = self._log_outcome(lease, log_file, exc, detail, completed=completed)
            return dispatched.outcome

    def _finish_quota(self, slot: SlotState, quota: _QuotaWatch, dispatched: _Dispatched) -> None:
        """Settle a detected breach before finishing the command, even if the caller lost its stack.

        Recover only an *unclaimed* stop. An interrupted acquisition leaves that obligation due;
        an ordinary failure ends recovery. Neither a claimed stop nor an unstored retirement
        publication is retried here. A still-installed runtime keeps its fence across count-out.
        """
        if not quota.breached:
            slot._quota_watches.discard(quota)
            dispatched.quota_watch = None
            return

        def select_stop(first: Optional[BaseException], later: BaseException) -> BaseException:
            if first is None or first is later:
                return later
            if _is_interruption(later) and not _is_interruption(first):
                first, later = later, first
            _add_note(first, f"the quota reap after the breach raised {_delivery_exception(later, dispatched.recorder)}",
                      dispatched.recorder)
            return first

        primary = quota.interruption
        if dispatched.stop is not None:
            primary = select_stop(primary, dispatched.stop)
        if dispatched.outcome is None:
            while True:
                try:
                    with self._slot_lock(slot.spec.slot_id):
                        runtime = quota.runtime
                        needs_stop = slot.runtime is runtime
                        if not needs_stop:
                            owed = slot.outcomes.obligation_for(runtime)
                            needs_stop = owed is not None and owed.state == CLEANUP_PENDING
                        if needs_stop and self._stop_record(runtime) is None:
                            dispatched.outcome = self._quota_reap(slot, quota, dispatched)
                    break
                except BaseException as reaping:
                    primary = select_stop(primary, reaping)
                    if not _is_interruption(reaping) or self._stop_record(quota.runtime) is not None:
                        break
                    # As for count-out, a synchronous interruption is retained, not a cancellation
                    # of the reserved owner. Recheck exact ownership under the lock before any stop.
                    time.sleep(0.01)
        dispatched.stop = primary
        if primary is not None and quota.told is not None:
            _add_note(primary, quota.told, dispatched.recorder)
        if slot.runtime is not quota.runtime:
            slot._quota_watches.discard(quota)
            dispatched.quota_watch = None
        elif primary is not None:
            _add_note(primary, "the installed runtime remains fenced by its quota breach; retirement is not established",
                      dispatched.recorder)

    def _finish_dispatched(
        self, slot: Optional[SlotState], lease: _Presented, dispatched: _Dispatched, *, report: bool = True,
    ) -> None:
        """The reserved owner: no signal-thread locks and no post-effect thread creation.

        The payload process is reaped and its stdout pipe closed first: the
        operation is over, whatever stopped it.  Command close is attempted
        once.  Sink copies no route released are released once; one whose
        close turns out uncertain is a failure of this operation, and one that
        shares a lock of the slot's authority latches that authority
        (``SlotOwnership.retain_uncertain``).  Accounting is monotone: the
        operation is counted out under the slot's lock (``_count_out``), and
        an ordinary failure that stops that count-out before its discard is
        followed by the discard here - its token's, then its marker, no lock
        and nothing allocated - so no failure leaves it counted.  The count-out
        and the drain and authority release that follow it are attempted
        again, with a yield and without a fixed retry ceiling, only after a
        synchronous interruption, which is retained once.  An ordinary failure
        ends them: it is recorded once as this operation's failure
        (``DRAIN_NOT_COMPLETED``) and never retried, so a persistent one cannot
        keep this owner, its caller or its log busy.  What they had not done
        stays as recorded - a pending obligation in the book for a later
        settling or ``shutdown`` (never stopped twice), the authority retained,
        fail-closed, for shutdown's existing recovery path; the same holds for
        an ordinary failure of the authority release.  A blocking finalizer
        remains owned; caller abandonment cannot cancel it or license replay.

        Every record of what a step met is made after the state that step
        leaves is stored, and through the record's guarded helpers
        (``_Dispatched.failed``/``interruption``): a list with no room to grow
        keeps the first failure and the first interruption in the record's own
        slots instead, so an allocation failure while recording never conceals
        what it was recording, and the finish goes on to its count-out.  What a
        helper is about to record is kept in those slots by stores made here
        before it is called, because a call can fail at its entry, before its
        guard runs (CPython instruments a code object at its next entry under
        a tracer or a changed monitoring state, and that needs room): such a
        refusal - an ordinary exception out of a helper whose body never
        raises one - leaves the record kept, and the finish goes on all the
        same, an interruption keeping its precedence (IR-1).  The same holds
        for the steps themselves: the process settle and the command close
        hand back every ordinary failure, so one raised out of them is their
        entry refused - the step not made, told as its own failure
        (``PROCESS_NOT_SETTLED``, ``COMMAND_NOT_CLOSED``), never recorded or
        delivered as an interruption.  An ordinary
        failure ending the count-out stores its truth first - the token's
        discard, the marker, the release pending while an authority is held,
        the phase, and the failure itself in the record's slots - before it
        calls anything, then lists the failure.  Anything that still ends the
        steps early is kept by the same stores, made inline, and leaves the
        phase it stopped in, which no receipt reads as a clean finish
        (``_finished_outcome``); the gates are released, the call answered and
        the owner's report made all the same (FRQ-1).

        The authority retains a copy that shares its lock and whose close is
        uncertain before the count-out (F1).  When that retention, or the walk
        that decides it, fails, the slot's authority is latched ``unknown``
        first - one store, nothing allocated, never cleared: nothing new is
        built on it and it is never released as held.  That store is the
        authority's own latch too (it is held under the slot,
        ``AuthorityLatch``): from it on, a direct holder's verification,
        duplicate, wipe or command is refused as every gate is, whatever the
        record and the report made after it meet.  Then the failure is kept
        and recorded (``DOUBT_NOT_RETAINED``) and the finish goes on to its
        count-out, so no later dispatch runs on that authority and no
        operation is left counted for it.  The sink release and the retention
        are each entered by a constant store of their phase made before their
        first custody walk, so a finish that ends anywhere in them - at the
        sink release's first walk, or in the retention's handler before its
        latch - latches the authority the same way (the outer capture reads
        those two phases); its steps still end there, fail-closed.
        """
        try:
            dispatched.claims.pop()
        except IndexError:
            return
        acquired = dispatched.wait_gate(dispatched.execution, execution=True)
        try:
            unfinished = False
            if dispatched.quota_watch is not None:
                assert slot is not None
                self._finish_quota(slot, dispatched.quota_watch, dispatched)
            if dispatched.process is not None and not dispatched.process_settled:
                dispatched.phase = "process_settle"
                unsettled: Optional[BaseException] = None
                try:
                    unsettled = self._settle_process(dispatched)
                except Exception as refused:
                    # It hands back every ordinary failure, so one out of it is its entry refused: never settled.
                    unsettled = refused
                except BaseException as interrupted:
                    # Kept before the record is called (it can fail at its entry), then listed (IR-1).
                    if dispatched.unrecorded_interruption is None:
                        dispatched.unrecorded_interruption = interrupted
                    try:
                        dispatched.interruption(interrupted)
                    except Exception:
                        pass  # refused at its entry: kept above
                if unsettled is not None:
                    if dispatched.unrecorded_failure is None:
                        dispatched.unrecorded_what = PROCESS_NOT_SETTLED
                        dispatched.unrecorded_failure = unsettled
                    try:
                        dispatched.failed(PROCESS_NOT_SETTLED, unsettled)
                    except Exception:
                        pass  # refused at its entry: kept above
            if dispatched.command is not None:
                dispatched.phase = "command_close"
                command, dispatched.command = dispatched.command, None
                dispatched.command_attempted = True
                unclosed: Optional[BaseException] = None
                try:
                    unclosed = self._close_command(command)
                except Exception as refused:
                    unclosed = refused  # as above: its entry refused, the command never closed
                except BaseException as interrupted:
                    if dispatched.unrecorded_interruption is None:
                        dispatched.unrecorded_interruption = interrupted
                    try:
                        dispatched.interruption(interrupted)
                    except Exception:
                        pass  # refused at its entry: kept above
                else:
                    dispatched.command_close_complete = unclosed is None
                if unclosed is not None:
                    dispatched.command_close_failure = unclosed
                    if dispatched.unrecorded_failure is None:
                        dispatched.unrecorded_what = COMMAND_NOT_CLOSED
                        dispatched.unrecorded_failure = unclosed
                    try:
                        dispatched.failed(COMMAND_NOT_CLOSED, unclosed)
                    except Exception:
                        pass  # refused at its entry: kept above
            # The sink release and the retention are each entered by a constant store of their phase, made before
            # their first custody walk: a finish that ends anywhere in them - at that first walk included - leaves
            # the phase there, and the outer capture latches the authority unknown (F1).
            dispatched.phase = "sink_release"
            if dispatched.custody.held():
                # Sink duplicates no route released (none was built, or its
                # close was interrupted) are released here, each once.
                pending = dispatched.custody.held()
                try:
                    drained = dispatched.custody.drain()
                except BaseException as interrupted:
                    if dispatched.unrecorded_interruption is None:
                        dispatched.unrecorded_interruption = interrupted
                    try:
                        dispatched.interruption(interrupted)
                    except Exception:
                        pass  # refused at its entry: kept above
                else:
                    if drained:
                        # What the drain's attempts caught, each through the guarded record - the first kept
                        # before any call - never one list growth that loses them all when it has no room.
                        if dispatched.unrecorded_interruption is None:
                            dispatched.unrecorded_interruption = drained[0]
                        for caught in drained:
                            try:
                                dispatched.interruption(caught)
                            except Exception:
                                pass  # refused at its entry: the first is kept above
                doubted = [entry for entry in pending if entry.state == UNCERTAIN]
                if doubted:
                    try:
                        unreleased: BaseException = uncertain_error(doubted[0])
                    except Exception as undescribed:
                        unreleased = undescribed  # the copy's close is uncertain all the same
                    if dispatched.unrecorded_failure is None:
                        dispatched.unrecorded_what = SINK_NOT_RELEASED
                        dispatched.unrecorded_failure = unreleased
                    try:
                        dispatched.failed(SINK_NOT_RELEASED, unreleased)
                    except Exception:
                        pass  # refused at its entry: kept above
            if slot is not None:
                dispatched.phase = "retention"
                try:
                    if dispatched.custody.doubted():
                        holding(self._slot_locks[lease.slot_id], self._retain_doubted, slot, dispatched)
                except BaseException as unretained:
                    # F1, latched before the count-out: a copy the authority could not be shown to retain may still
                    # hold its lock, so the authority is latched unknown first - one store, nothing allocated, never
                    # cleared, and the authority's own latch too (it reads this attribute at every refusal check), so
                    # no record below can leave a direct holder admitted - then what stopped the retention is kept and
                    # recorded; the finish goes on.
                    slot.authority_unknown = True
                    if issubclass(type(unretained), Exception):
                        if dispatched.unrecorded_failure is None:
                            dispatched.unrecorded_what = DOUBT_NOT_RETAINED
                            dispatched.unrecorded_failure = unretained
                        try:
                            dispatched.failed(DOUBT_NOT_RETAINED, unretained)
                        except Exception:
                            pass  # refused at its entry: kept above
                    else:
                        if dispatched.unrecorded_interruption is None:
                            dispatched.unrecorded_interruption = unretained
                        try:
                            dispatched.interruption(unretained)
                        except Exception:
                            pass  # refused at its entry: kept above
            if dispatched.admitted:
                assert slot is not None
                dispatched.phase = "accounting"
                while True:
                    try:
                        self._count_out(slot, lease, dispatched)
                        break
                    except Exception as failed:
                        # An ordinary failure is this operation's, recorded once and never retried (a persistent one
                        # would otherwise keep this owner spinning, its caller waiting and each attempt reported).
                        # Counted out here if it stopped the count-out before its discard - the token's discard, one
                        # C-level call that takes no lock, allocates nothing and is a no-op once made, then the
                        # marker: the operation is over.  The release this count-out owed is not established while
                        # the slot holds an authority.  What it leaves is stored first (constant stores, nothing
                        # allocated); only then is the failure recorded, so a record with no room never reads as a
                        # finished drain (FRQ-1).
                        slot.in_flight.discard(dispatched)
                        dispatched.counted = False
                        unfinished = True
                        if slot.ownership is not None:
                            dispatched.authority_pending = True
                        dispatched.phase = (
                            "authority_retained" if dispatched.authority_pending else "cleanup_incomplete"
                        )
                        if dispatched.unrecorded_failure is None:
                            # Kept by stores before any call (a call can itself need room), then listed.
                            dispatched.unrecorded_what = DRAIN_NOT_COMPLETED
                            dispatched.unrecorded_failure = failed
                        dispatched.failed(DRAIN_NOT_COMPLETED, failed)
                        break
                    except BaseException as interrupted:
                        if dispatched.unrecorded_interruption is None:
                            dispatched.unrecorded_interruption = interrupted
                        try:
                            dispatched.interruption(interrupted)
                            dispatched.report(logging.WARNING)
                        except Exception:
                            pass  # refused at its entry: kept above, and the count-out is attempted again
                        time.sleep(0.01)
            dispatched.phase = (
                "authority_retained" if dispatched.authority_pending else
                "cleanup_incomplete" if unfinished or (
                    dispatched.command_attempted and not dispatched.command_close_complete
                ) or dispatched.custody.unsettled() else "finished"
            )
        except BaseException as escaped:
            # What ended the steps early is this finish's: kept by stores made here, no call and nothing allocated
            # (an interruption keeps its precedence), the phase it stopped in left as it is - the gates are still
            # released, the call answered and the report made (FRQ-1).  Inside the sink release or the retention -
            # each phase stored before its first walk - the retention of an uncertain lock copy was not decided, or
            # its handler had not latched yet: the authority is latched unknown first (F1), by the one store that
            # is the authority's own latch too.
            if slot is not None and (dispatched.phase == "sink_release" or dispatched.phase == "retention"):
                slot.authority_unknown = True
            if not issubclass(type(escaped), Exception):
                if dispatched.unrecorded_interruption is None:
                    dispatched.unrecorded_interruption = escaped
            elif dispatched.unrecorded_failure is None:
                dispatched.unrecorded_what = FINISH_NOT_COMPLETED
                dispatched.unrecorded_failure = escaped
        finally:
            if acquired:
                dispatched.execution.release()
            dispatched.execution_frame = None
            dispatched.finished = True
            dispatched.done.release()
        # Failure visibility never depends on a caller's receipt ACK: a
        # signal can land at the return boundary after that ACK was stored.
        dispatched.report(
            logging.ERROR if (
                dispatched.failures or dispatched.interrupted or dispatched.authority_pending
                or dispatched.unrecorded_failure is not None or dispatched.unrecorded_interruption is not None
                or dispatched.phase != "finished"
            ) else logging.INFO,
        )
        try:
            if report:
                caller_acquired = dispatched.wait_gate(dispatched.caller, execution=False)
                # Caller departure proves it cannot touch either gate again.
                # Repair only these private gates, never a caller-owned state lock.
                if caller_acquired or dispatched.caller.locked():
                    dispatched.caller.release()
                if not acquired and dispatched.execution.locked():
                    dispatched.execution.release()
                dispatched.caller_frame = None
                if not dispatched.delivered and (dispatched.admitted or dispatched.command_attempted):
                    failure = RuntimeError("a bounded operation completed after its call stopped waiting for it")
                    recorder = dispatched.recorder
                    _add_note(failure, dispatched.describe(), recorder)
                    for found in dispatched.failures_told():
                        _add_note(failure, _told("", [found], recorder), recorder)
                    for interrupted in dispatched.interruptions_told():
                        _add_note(
                            failure, f"interrupted while finishing: {_delivery_exception(interrupted, recorder)}",
                            recorder,
                        )
                    raise failure
            else:
                dispatched.caller_frame = None

            if report:
                self._retire_finalization(dispatched)
        finally:
            if report:
                # The caller has left and this owner reported last: the operation
                # writes no more as itself, so its journal entry may be evicted.
                dispatched.recorder.complete()

    @staticmethod
    def _retain_doubted(slot: SlotState, dispatched: _Dispatched) -> None:
        """Under the slot's lock: the authority retains the operation's uncertain lock-bearing copies."""
        if slot.ownership is not None:
            slot.ownership.retain_uncertain(dispatched.custody.doubted())

    def _count_out(self, slot: SlotState, lease: _Presented, dispatched: _Dispatched) -> None:
        """Count one finished operation out once, drain a pending obligation its runtime
        owes, then release the slot's authority if shutdown left that to it (under the slot's lock,
        through ``holding``: an interruption never leaves it held for the next attempt)."""
        holding(self._slot_locks[lease.slot_id], self._count_out_held, slot, dispatched)

    def _count_out_held(self, slot: SlotState, dispatched: _Dispatched) -> None:
        # Counted out by its token's discard, then the marker: a retried count-out discards nothing twice and
        # never another operation's token.
        slot.in_flight.discard(dispatched)
        dispatched.counted = False
        if dispatched.runtime is not None:
            dispatched.phase = "drain"
            self._drain(slot, dispatched.runtime, dispatched.recorder)
        dispatched.phase = "authority_release"
        dispatched.authority_pending = slot.ownership is not None
        try:
            self._release_authority(slot)
        except Exception as exc:
            dispatched.authority_release_failure = exc
            # Kept before the record is called (it can fail at its entry), then listed (IR-1).
            if dispatched.unrecorded_failure is None:
                dispatched.unrecorded_what = AUTHORITY_NOT_RELEASED
                dispatched.unrecorded_failure = exc
            try:
                dispatched.failed(AUTHORITY_NOT_RELEASED, exc)
            except Exception:
                pass  # refused at its entry: kept above, the release still pending
        else:
            dispatched.authority_pending = False

    def _finish_payload_held(self, slot: SlotState, runtime: WorkerRuntime, recorder: _Recorder) -> None:
        """``run_payload``'s completion under the slot's lock, once its operation was counted out: drain, release."""
        try:
            # The last operation on a runtime a failed issue left
            # pending retires it now (OR-1 deferred drain).
            self._drain(slot, runtime, recorder)
        finally:
            self._release_authority(slot)

    def _settle_finalizations(self) -> None:
        """At shutdown: finish what finished operations left behind, keeping every record.

        ``_finalizations`` retains failed and unconsumed operations for
        diagnosis; shutdown never discards one.  It does complete their
        cleanup: a payload process the finishing owner could not settle is
        reaped (and its pipe closed), and sink copies still held - a release
        whose drain was cut short - are attempted once each.  An operation
        whose finishing owner is still running is left to it.  The first
        interruption propagates after every operation was attempted; one
        delivered between operations propagates at once and the next
        ``shutdown()`` continues.
        """
        interrupted: List[BaseException] = []
        for dispatched in list(self._finalizations):
            if not dispatched.finished:
                continue
            if dispatched.process is not None and not dispatched.process_settled:
                try:
                    self._settle_process(dispatched)
                except BaseException as exc:
                    interrupted.append(exc)
            if dispatched.custody.held():
                try:
                    interrupted.extend(dispatched.custody.drain())
                except BaseException as exc:
                    interrupted.append(exc)
        if interrupted:
            raise interrupted[0]

    @staticmethod
    def _settle_process(dispatched: _Dispatched) -> Optional[Exception]:
        """Reap the operation's payload process and close its stdout pipe, once the operation is over.

        The bounded read loop reaps a payload that exited and kills one that
        breached a quota.  A stop that escaped the loop - ``select`` refusing a
        descriptor past 1,024, a second ``TimeoutExpired`` from a reap, an
        interruption - left the process running or unreaped and its pipe
        open, referenced only by the stop's traceback, which ``_finalizations``
        keeps for diagnosis.  A process still running is killed (its operation
        is over), then reaped; the pipe is closed either way.  Returns the
        failure that kept it from being settled, or ``None``.
        """
        proc = dispatched.process
        assert proc is not None
        failure: Optional[Exception] = None
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
        except Exception as exc:
            failure = exc
        stdout = proc.stdout
        if stdout is not None:
            try:
                stdout.close()
            except Exception as exc:
                if failure is None:
                    failure = exc
        dispatched.process_settled = failure is None
        return failure

    @staticmethod
    def _close_command(command: Optional[Sequence[str]]) -> Optional[Exception]:
        """Close a constructed command once, independently of payload admission.

        Returns the failure that kept it from closing (``COMMAND_NOT_CLOSED``),
        or ``None`` - handed back as it was caught, nothing built around it, so
        a close that failed can always be told.  An interruption
        (``KeyboardInterrupt``, ``SystemExit``) is not a failed close and
        propagates.  A command is never closed a second time: once its
        ``close()`` has run, its descriptor numbers may name another owner's
        files.
        """
        try:
            close_command = getattr(command, "close", None)
            if not callable(close_command):
                return None
            close_command()
        except Exception as exc:
            return exc
        return None

    @staticmethod
    def _log_outcome(
        lease: _Presented, log_file: Path, exc: BaseException, detail: str, *,
        finalization: Optional[List[Dict[str, Any]]] = None,
        completed: Optional[Dict[str, Any]] = None,
    ) -> WorkerRefusal | BoundedPayloadPartial:
        """The receipt of a bounded-log operation that ``exc`` stopped (D1-D3).

        An evidence-route refusal that had no effect at all is
        ``evidence_route_refused`` with its effects record.  Every stop after
        an effect - a route refusal, ``route_io_error``, or the S2 storage
        refusal after a created directory - is a ``BoundedPayloadPartial``;
        one after the publication (the ``post_replace`` judgment completed)
        also carries the publication's ``log_identity``, ``verified_at_utc``
        and the payload's actual ``completed`` block (M2-D2).  The S2 storage
        refusal with nothing created and an untyped refusal (which by
        construction had no effect) keep ``isolation_unproven``.

        ``finalization`` is the ordered finishing-step failures this receipt
        is delivered with (``[]`` when none); ``completed`` is accepted exactly
        when a publication pair is set.
        """
        if isinstance(exc, EvidenceRouteRefused) or (
            isinstance(exc, UnsharedWriterUnavailable) and not exc.pre_effect
        ):
            effects = exc.effects()
            if not effects["pre_effect"]:
                published = exc.published if isinstance(exc, EvidenceRouteRefused) else None
                return BoundedPayloadPartial(
                    slot_id=lease.slot_id, lease_id=lease.lease_id, generation=lease.generation,
                    log_path=str(log_file), effects=effects, detail=detail,
                    log_identity=None if published is None else list(published[0]),
                    verified_at_utc=None if published is None else published[1],
                    finalization=[] if finalization is None else finalization,
                    completed=completed if published is not None else None,
                )
            return WorkerRefusal(
                reason=WorkerRefusalReason.EVIDENCE_ROUTE_REFUSED.value, slot_id=lease.slot_id,
                detail=detail, lease_id=lease.lease_id, generation=lease.generation, effects=effects,
                finalization=[] if finalization is None else finalization,
            )
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value, slot_id=lease.slot_id,
            detail=detail, lease_id=lease.lease_id, generation=lease.generation,
            finalization=[] if finalization is None else finalization,
        )

    def _log_sink(self, slot: SlotState, custody: CustodyRoot) -> Optional[_LogAuthority]:
        """Duplicate authority and the evidence root, without freezing a possibly incomplete owner set.

        Every duplicate is registered in ``custody`` — the dispatched
        operation's — before it is taken.  A sink that cannot be completed
        releases what it took before the failure propagates; whatever an
        interruption keeps from that release stays in ``custody``, and what
        the release raises takes the failure's place only when it outranks it
        (its admission's ``prevailing``): never an original interruption's.
        Both are kept in ``custody`` with what the release was given.
        """
        ownership = slot.ownership
        if ownership is None:
            return None
        admitted = custody.admit()
        try:
            pool_fd = ownership.dup_dir_fd(POOL_PIN, custody)
            meta_fd = ownership.dup_meta_fd(custody)
            root = self._evidence_root.duplicate(custody) if self._evidence_root is not None else None
            return _LogAuthority(
                pool_fd=pool_fd,
                meta_fd=meta_fd,
                pool_root=str(ownership.pool_root),
                pinned=frozenset(
                    (pinned.fsid, pinned.st_ino)
                    for pinned in ownership.identity().paths if pinned.kind == "dir"
                ),
                root=root,
                custody=custody,
                entries=tuple(entry for entry in custody.entries if entry.held),
                store=ownership._store,
                slot_id=ownership.declaration.slot_id if ownership._store is not None else None,
                slot_token=ownership._store_token,
            )
        except BaseException as failure:
            try:
                interrupted = release_all(custody.entries)
                if interrupted:
                    raise interrupted[0]
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *custody.entries) is cleanup:
                    raise
            raise

    def _open_log(self, sink: Optional[_LogAuthority], log_file: Path, recorder: _Recorder) -> _BoundedLog:
        """Hold the route to ``log_file`` beneath the evidence root and open its unnamed writer.

        The route is refused before anything is held when there is no
        evidence root, when ``log_file`` is spelled inside the worker pool
        (every slot, so every directory a payload can write, is there) or
        outside the root.  Then each directory from the root down is opened
        readable without following a link, checked to be on the root's mount,
        shared-locked, watched and judged (``_EvidenceRoute``). A missing
        component is created ``0700`` by a kernel-restricted thread beneath
        the held root. The writer is an unnamed ``O_TMPFILE`` inode created right
        after another judgment, and the route is judged once more before the
        payload starts.  Every lock stays held until the log is closed.

        A refusal before any effect says so.  One after this operation created
        a directory names the creation, with its identity if observed, and leaves
        it in place; the receipt is partial. Advisory locks do not prohibit
        renames. A scoped self-move latches a refusal, not a freeze of the
        entire host path or a guarantee after final verification.
        ``recorder`` is the dispatched operation's
        recording owner; the route and log carry it to every nested path.
        """
        if sink is None:
            raise ValueError(f"{log_file} cannot be judged without a slot authority")
        route = _EvidenceRoute(sink, log_file, self._pool_log_owners, recorder)
        try:
            try:
                parts = route.admit()
                for part in parts[:-1]:
                    if not route.enter(part):
                        if route.store is not None:
                            raise route.refusal(
                                "route_relocated",
                                f"{route.path_of(part)} vanished after the broker established it",
                                "open",
                            )
                        route.create(part)
                route.stage = "pre_writer"
                destination = route.pin_destination(parts[-1])
                try:
                    stream = self._open_sink_leaf(route)
                except GuardUnavailable as exc:
                    raise route._guard_refusal(exc, "pre_writer") from exc
            except _NoUnnamedInode as missing:
                raise UnsharedWriterUnavailable(
                    log_file, missing.cause, route.created, route.stage,
                ) from missing.cause
            log = _BoundedLog(stream, parts[-1], route, destination)
            try:
                route.judge("pre_payload")
            except BaseException as refused:
                try:
                    log.discard_writer()
                except SlotIdentityRefused as closing:
                    # A writer that cannot close never hides what refused.
                    refused.add_note(str(closing))
                raise
            return log
        except (EvidenceRouteRefused, UnsharedWriterUnavailable) as refused:
            route.close(pending=refused)
            raise
        except Exception as exc:
            failure = route.failure(exc)
            route.close(pending=failure)
            if failure is exc:
                raise
            raise failure from exc
        except BaseException as interrupted:
            route.close(pending=interrupted)
            raise

    @staticmethod
    def _listing(directory_fd: int) -> List[str]:
        """Entry names of a held directory, read through a fresh open description of it."""
        fresh = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=directory_fd)
        try:
            return os.listdir(fresh)
        finally:
            os.close(fresh)

    def _pool_log_owners(
        self, authority: _LogAuthority,
    ) -> Tuple[set[Tuple[str, int]], set[Tuple[str, int]]]:
        """The pool's current entries, and every pinned directory: this slot's and the records'.

        Directory identities use each opened fd's filesystem, never the pool's
        assumed filesystem. Records also cover released owners and sandboxes
        that outlive the process which held their directory lock.  They are read
        through the metadata directory the authority holds, never through its
        name.  A pin is an owner whatever pool spelling its record carries.  An
        entry or record that cannot be read raises: an unknown owner set is
        never an empty one.
        """
        entries: set[Tuple[str, int]] = set()
        pins = set(authority.pinned)
        # Listing advances a directory's offset, which every duplicate of one
        # open description shares: list through descriptions of this call's own.
        for name in self._listing(authority.pool_fd):
            st = os.stat(name, dir_fd=authority.pool_fd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                continue
            child = open_at(authority.pool_fd, name, os.O_PATH | os.O_DIRECTORY)
            try:
                entries.add((_fsid_of_fd(child), os.fstat(child).st_ino))
            finally:
                os.close(child)
        meta = authority.meta_fd
        for name in self._listing(meta):
            if not (name.startswith("slot-") and name.endswith(".json")):
                continue
            record = open_at(meta, name, os.O_RDONLY | os.O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(record).st_mode):
                    raise ValueError(f"the identity record {name} is not a regular file")
                chunks: List[bytes] = []
                size = 0
                while True:
                    chunk = os.read(record, 65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > 1024 * 1024:
                        raise ValueError(f"the identity record {name} is too large")
                    chunks.append(chunk)
                identity = identity_from_record(json.loads(b"".join(chunks)))
            finally:
                os.close(record)
            pins.update(
                (pinned.fsid, pinned.st_ino)
                for pinned in identity.paths if pinned.kind == "dir"
            )
        return entries, pins

    @staticmethod
    def _open_sink_leaf(route: _EvidenceRoute) -> Any:
        """Open only a new unnamed writer; an existing leaf is never opened for writing."""
        assert route.authority.root is not None
        route.judge("pre_writer")
        if route.store is not None:
            # The writer is an owner-private sealed memfd, not an O_TMPFILE in
            # the broker's directory: the owner never holds a write right on
            # a protected parent.  The broker copies the sealed bytes into its
            # own unnamed inode and gives them their name.
            try:
                writer_fd = os.memfd_create("vtcu-bounded-log", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            except OSError as exc:
                raise _NoUnnamedInode(exc) from exc
            return os.fdopen(writer_fd, "wb+")
        writer = ctypes.c_int(-1)
        try:
            try:
                route.guard.open_unnamed(route.authority.root.root.fd, route.leaf, writer)
            except GuardUnavailable:
                raise
            except OSError as exc:
                if exc.errno in _UNNAMED_INODE_UNSUPPORTED:
                    raise _NoUnnamedInode(exc) from exc
                raise
            return os.fdopen(writer.value, "wb+")
        except BaseException:
            # The native thread stored the descriptor before this frame resumed,
            # so an interruption on the way out never leaks the writer.
            if writer.value != -1:
                os.close(writer.value)
            raise

    @staticmethod
    def _quota_publication(
        quota_watch: _QuotaWatch, dispatched: _Dispatched,
    ) -> Optional[Dict[str, Any]]:
        """The capped log's own state when the breach is told.

        ``None`` only when no capped log was opened (e.g. a wall budget
        exhausted before dispatch).  ``published`` requires the final route
        judgment to have completed with nothing failing after it.  Anything
        refused or failing at or after an effect is ``stopped``: its D2 effects
        record says what was left, and the pair is present exactly when the
        ``post_replace`` judgment completed. Nothing here is inferred from
        the breach; it comes from the operation's own route.
        """
        log = dispatched.opened[0] if dispatched.opened else None
        if log is None:
            return None
        route = log.route
        published = route.published
        if published is not None and quota_watch.stopped is None and quota_watch.interruption is None:
            (device, inode), verified_at = published
            return {
                "outcome": "published",
                "log_identity": [device, inode],
                "verified_at_utc": verified_at,
                "effects": None,
            }
        stop = quota_watch.stopped
        if isinstance(stop, EvidenceRouteRefused):
            effects = stop.effects()
        else:
            # A breach only ever ends a payload that was launched, so the route
            # has an effect; the record says exactly what it left.
            effects = _effects_record(
                "route_io_error", route.stage, payload_started=route.payload_started,
                cause="publication_interrupted" if quota_watch.interruption is not None else None,
                created=route.created, surviving=route.surviving, removed=route.removed,
                cleanup=route.cleanup,
            )
        return {
            "outcome": "stopped",
            "log_identity": None if published is None else [published[0][0], published[0][1]],
            "verified_at_utc": None if published is None else published[1],
            "effects": effects,
        }

    def _quota_reap(
        self,
        slot: SlotState, quota_watch: _QuotaWatch, dispatched: _Dispatched,
    ) -> WorkerObservation:
        """Reap a slot for a quota breach and return its detached observation (``kind="quota"``).

        Retires ``runtime`` - the envelope the breaching payload ran in - only
        while it is still the slot's runtime, or while a pending obligation
        owns it (then reaps +1, generation unchanged); when a competing
        operation already retired it, nothing is reaped (``control()``
        ``reaped`` false; the v3 receipt view carries ``reap_receipt: null``)
        and its replacement is untouched.  The retirement is published with
        its lifecycle evidence before an interruption propagates.  The
        observation is built from the captured retirement, never from the
        runtime's receipt: a reap whose result is not a clean/unclean receipt
        agreeing with its controls has no v3 receipt view at all (its quota,
        control and evidence still say what happened).  The quota fields are
        validated by ``QuotaReceipt`` exactly as before, and its ``publication``
        record is the capped log's own state (Decision B).  The caller holds
        the slot's lock. The dispatched operation owns the reap's diagnostics.
        """
        runtime, recorder = quota_watch.runtime, dispatched.recorder
        kind = "output_size" if quota_watch.output_bytes is not None else "wall_time"
        retirement: Optional[_Retirement] = None
        owner: Optional[str] = None
        if slot.runtime is not None and slot.runtime is runtime:
            retirement, owner = self._retire_owed(
                slot, runtime, by=f"quota:{kind}", reason=f"quota:{kind}", label=f"quota:{kind}", recorder=recorder,
            )
        else:
            obligation = slot.outcomes.obligation_for(runtime)
            owner = None if obligation is None else obligation.owner_id
            retirement = self._reap_obligated(slot, runtime, by=f"quota:{kind}", recorder=recorder)
        if retirement is not None and retirement.interruption is not None:
            self._raise_after(retirement.interruption, None, slot.spec.slot_id, outcome=owner, kind=LIFECYCLE,
                              mark="lifecycle_outcome", recorder=recorder)
        # Receipt construction, including arithmetic and diagnostic formatting, follows retirement.
        if quota_watch.output_bytes is not None:
            limit, observed = quota_watch.output_limit, quota_watch.output_bytes
            detail = f"payload wrote {observed} bytes"
        else:
            assert quota_watch.wall_at is not None
            limit, observed = quota_watch.wall_limit, quota_watch.wall_at - quota_watch.claim_time
            if dispatched.admitted:
                after_admission = observed - (quota_watch.started - quota_watch.claim_time)
                detail = (f"payload exceeded the claim's wall limit mid-run: {observed:.3f}s since the claim,"
                          f" {after_admission:.3f}s of it after this dispatch was admitted")
            else:
                detail = "wall limit exhausted before dispatch"
        if quota_watch.told is not None:
            detail = f"{detail}; {quota_watch.told}"
        if retirement is not None and not retirement.clean:
            detail += (
                f"; the reap was not clean ({retirement.kind}: {_retirement_summary(retirement)}): "
                f"outcome {owner} keeps its runtime under a cleanup obligation"
            )
        breach = QuotaReceipt(
            kind=kind, slot_id=slot.spec.slot_id, limit=limit, observed=observed,
            reap_receipt=None, generation_after=slot.generation, detail=detail,
            publication=self._quota_publication(quota_watch, dispatched),
        )
        wire = breach.to_dict()
        quota = {key: wire[key] for key in
                 ("kind", "slot_id", "limit", "observed", "generation_after", "detail", "publication")}
        receipt_json: Optional[str] = None
        if retirement is None:
            receipt_json = _owned_json(wire)
        elif retirement.representable is not None:
            reap = ReapReceipt.from_dict(json.loads(retirement.representable))
            receipt_json = _owned_json(dataclasses.replace(breach, reap_receipt=reap).to_dict())
        evidence = None if retirement is None else retirement.evidence()
        return WorkerObservation(
            kind=OBSERVATION_QUOTA, slot_id=slot.spec.slot_id, outcome_id=owner,
            runtime_key=None if retirement is None else retirement.runtime_key,
            control_json=_owned_json({
                "reaped": retirement is not None,
                "retirement": None if retirement is None else retirement.control(),
            }),
            evidence_json=_owned_json({"retirement": None if evidence is None else {
                "receipt": evidence["receipt"], "discrepancy": evidence["discrepancy"],
                "annotations": evidence["errors"], "interruption": evidence["interruption"],
            }}),
            receipt_json=receipt_json, quota_json=_owned_json(quota),
        )


    # ── Reset ────────────────────────────────────────────────────────

    def reset(self, slot_id: str) -> WorkerObservation | WorkerRefusal:
        """Reset a slot to a proven known state.

        Reaps the envelope (bumping generation), wipes the slot's XDG roots
        — never its artifact root, whose contents survive the reset as
        evidence — rebuilds, and re-proves readiness.  The slot accepts no
        claim until readiness re-proves.  Only valid on unclaimed slots —
        resetting under a live lease is a caller bug and refuses.  A pool
        whose slots cannot be confined from one another is refused after the
        reap and before the wipe, which never runs on a layout the
        supervisor would not authorize.  The slot is judged against the
        authority's pinned identity *before* anything is reaped or wiped, so
        a substituted slot is never torn down or erased; and a reset refuses
        while a payload operation is still using the slot, because wiping
        under a live operation would erase the very resources it holds.

        A slot the supervisor has never taken an authority for — before its
        first claim — is reset exactly as a first claim would build it: the
        pool layout is judged first, and the authority is taken with
        ``create=True`` only after that check passes.  A layout the
        supervisor refuses is therefore never modified: no identity
        directory, lock or pinned record appears in it, and reset works on
        a slot whose directories do not exist yet.

        Holds the slot's lock throughout; refused, creating nothing, once
        ``shutdown()`` has begun, when called by the thread already inside a
        claim, heartbeat, reset or retirement of the slot, when the slot authority is
        unknown, when the slot owes a cleanup obligation (no proof path
        exists to clear it) or, with a configured ``outcome_capacity``, when
        the retained load reaches ``N - R``.

        Retirement of the installed envelope is one stop, published with a
        lifecycle outcome; an unclean or failed stop refuses
        ``isolation_unproven`` with nothing wiped or started, its runtime kept
        under an uncertain obligation, and an interrupted one is published
        first and then re-raised.  The authority is held before any factory,
        wipe or start (an unheld slot takes it, as claim does).  A wipe that
        refuses or raises, a factory that raises, and a start that raises or
        is not ready are each retained under the reset's outcome, the
        started runtime retired once, and the frozen refusal or exception
        returned or raised.

        A reset that proves readiness returns a detached
        ``WorkerObservation`` (``kind="envelope"``) of the captured start —
        never the runtime's ``EnvelopeReceipt`` object; ``receipt()`` is its
        genuine v3 payload and ``outcome_id`` the reset's lifecycle outcome
        when it retained one.
        """
        slot_id, slot = self._named(slot_id)
        if self._reentered(slot_id):
            return self._reentry_refusal(slot_id, "reset")
        # The reset's recording owner: its records concern the lifecycle outcome
        # it adopts, once that is established in the slot's book.
        recorder = self._recorder("reset", slot_id)
        try:
            with self._slot_locks[slot_id], self._marked(slot_id):
                if self._is_closed():
                    return self._shutdown_refusal(slot_id)
                self._settle(slot, by="reset", entered=True, recorder=recorder)
                if slot.lease is not None:
                    return WorkerRefusal(
                        reason=WorkerRefusalReason.WORKER_REPLACED.value,
                        slot_id=slot_id,
                        detail="release the lease before reset",
                        lease_id=slot.lease.lease_id,
                        generation=slot.generation,
                    )
                if slot.operations:
                    return WorkerRefusal(
                        reason=WorkerRefusalReason.WORKER_REPLACED.value,
                        slot_id=slot_id,
                        detail=(
                            f"slot operation in progress: reset refused while {slot.operations} "
                            "payload operation(s) still use the slot; nothing was stopped or wiped"
                        ),
                        generation=slot.generation,
                    )
                gated = self._admission_gate(slot)
                if gated is not None:
                    return gated
                # Identity is judged first — but only where an authority already
                # exists: an authority is taken, never created, here, so the
                # layout below is judged before any metadata exists that a
                # refused layout would have to keep.  A slot that is no longer
                # the pinned inode is refused before anything is stopped, wiped
                # or rebuilt, so a replacement is never torn down or erased and
                # the generation does not move for it.
                if slot.ownership is not None:
                    identity = self._guard_identity(slot)
                    if identity is not None:
                        return identity
                owner = _Owner(None, LIFECYCLE, active=True)
                recorder.about = owner
                try:
                    try:
                        return self._reset_locked(slot, owner, recorder)
                    except BaseException as exc:
                        # A retirement whose publication this interruption or failure
                        # cut short is published before it propagates (never stopped
                        # again).  When it is this reset's own and its interruption was
                        # never raised (the publication and its fallback both failed),
                        # and what escaped is an ordinary failure, that settling returns
                        # the interruption: it is delivered below instead, outside this
                        # handler, so the failure is neither its context nor kept (SD3-LC).
                        # The settling is made once (``_settle_owed``): when its publication is not stored either,
                        # the interruption is handed back all the same, with nothing stored and the failure noted,
                        # and the record stays for a later settling - never a reset republishing for good.
                        settled = self._settle_owed(slot, by="reset", recorder=recorder,
                                                    deliver=not _is_interruption(exc))
                        if settled is None or settled[0] is None:
                            if owner.outcome_id is not None:
                                try:
                                    _attach(exc, recorder, lifecycle_outcome=owner.outcome_id, admission_slot_id=slot_id)
                                except Exception as unannotated:  # a hint: it never replaces what propagates
                                    recorder.absorb(_SITE_DELIVERY_ANNOTATION, unannotated, about=owner)
                            raise
                    interruption, lifecycle_id = settled
                    self._raise_after(interruption, None, slot_id, outcome=lifecycle_id, kind=LIFECYCLE,
                                      mark="lifecycle_outcome", recorder=recorder)
                finally:
                    if owner.outcome_id is not None and owner.outcome_id in slot.outcomes.active:
                        core = slot.core
                        slot.publish(
                            outcomes=core.outcomes.concluded(owner.outcome_id).settled(core.lease_admission),
                        )
        finally:
            recorder.complete()

    def _reset_locked(self, slot: SlotState, owner: _Owner, recorder: _Recorder) -> WorkerObservation | WorkerRefusal:
        """Reset's effects, every one published under ``owner`` before it can be lost."""
        slot_id = slot.spec.slot_id
        # Only after the gates is this supervisor's own envelope retired; a
        # layout refusal is then reported with nothing wiped.
        retirement, lifecycle_id = self._reap_slot(slot, by="reset", recorder=recorder)
        if lifecycle_id is not None:
            # The reset adopts its retirement's lifecycle outcome and keeps it
            # active (retained whatever is acknowledged) until it concludes - unless
            # that retirement carries an interruption: it is raised at once, the
            # outcome is retained by its uncertain obligation, nothing is left to
            # conclude, and an activation would only be one more step between the
            # stored publication and the raise.
            owner.outcome_id = lifecycle_id
            if retirement is not None and retirement.interruption is None:
                slot.publish(outcomes=slot.outcomes.activated(lifecycle_id))
        if retirement is not None:
            if retirement.interruption is not None:
                raise retirement.interruption
            if not retirement.clean:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=slot_id,
                    detail=(
                        f"reset could not retire the slot's envelope clean ({retirement.kind}: "
                        f"{_retirement_summary(retirement)}); lifecycle outcome {lifecycle_id} keeps its "
                        "runtime under a cleanup obligation; nothing was wiped or started"
                    ),
                    generation=slot.generation,
                )
        layout = self._layout_refusal(slot)
        if layout is not None:
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=layout,
                generation=slot.generation,
            )
        if slot.ownership is None:
            # A first reset of a never-claimed slot: the layout has just
            # been judged valid, so the authority may now create the slot
            # and its roots, exactly as the first claim would — and it is
            # held before any factory, wipe or start (no runtime is ever
            # installed under unheld authority).
            try:
                self._slot_ownership(slot, create=True)
            except SlotIdentityRefused as exc:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=slot_id,
                    detail=str(exc),
                    generation=slot.generation,
                )
        try:
            wiped = self._wipe_slot(slot)
        except BaseException as raised:
            slot.publish(outcomes=owner.record(slot.outcomes, {
                "event": "wipe_raised", "error": _recorded_evidence(raised, recorder),
            }))
            raise
        if wiped is not None:
            slot.publish(outcomes=owner.record(slot.outcomes, {"event": "wipe_refused", "detail": wiped.detail}))
            return wiped
        started = self._start_slot(slot, owner=owner, recorder=recorder)
        if started.interruption is not None:
            self._raise_after(started.interruption, owner, slot_id, primary=started.primary,
                              mark="lifecycle_outcome", recorder=recorder)
        if started.raised is not None:
            raise started.raised
        if not started.ready:
            detail = (slot.receipt.detail_text if slot.receipt else "") or "envelope failed to restart"
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=detail,
            )
        assert slot.receipt is not None
        outcome_id = owner.outcome_id if owner.outcome_id in slot.outcomes.records else None
        return _envelope_observation(slot_id, outcome_id, slot.receipt)

    def _wipe_slot(self, slot: SlotState) -> Optional[WorkerRefusal]:
        """Wipe the slot's own XDG content; refuse when a known state is not reached.

        The default wipe walks the declared XDG roots through verified
        descriptors with ``O_NOFOLLOW`` — the artifact root is named out
        explicitly so a reset can never erase the evidence it holds.  A
        symlink planted inside a root is unlinked, never traversed, no
        pre-existing directory is chmodded, and a root that is no longer the
        pinned inode raises instead of being touched.  An injected ``wiper``
        is a trusted seam and keeps its declared signature.
        """
        slot_id = slot.spec.slot_id
        if self._wiper is not None:
            try:
                self._wiper(slot.spec.xdg_roots)
            except Exception as exc:
                return WorkerRefusal(
                    reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                    slot_id=slot_id,
                    detail=f"reset wipe refused: {exc}",
                    generation=slot.generation,
                )
            return None
        if slot.ownership is None:
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=f"{IDENTITY_REFUSED}the slot has no pinned authority; nothing was wiped",
                generation=slot.generation,
            )
        try:
            errors = slot.ownership.wipe_roots(names=tuple(slot.spec.xdg_roots))
        except SlotIdentityRefused as exc:
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail=str(exc),
                generation=slot.generation,
            )
        if errors:
            return WorkerRefusal(
                reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
                slot_id=slot_id,
                detail="reset wipe refused: " + "; ".join(errors[:5]),
                generation=slot.generation,
            )
        return None

    def shutdown(self) -> List[WorkerObservation]:
        """Tear down every slot envelope (final supervisor teardown).

        Unlike ``reset``, this leaves slots stopped rather than
        re-proven — the supervisor is going away, so orphans are the
        only acceptable residue.  Terminal: claims, resets and dispatches
        that begin after it are refused.  Each slot is retired under its
        lock, so a claim already starting an envelope finishes first and its
        runtime is retired here; then every runtime still in the ledger (started
        but no longer installed in a slot) is retired too.  Returns one
        detached ``WorkerObservation`` (``kind="reap"``) per retired runtime
        whose stop or revocation returned a receipt — the captured result,
        never the runtime's receipt object; ``cleanup()`` is ``complete``
        only for a clean stop, ``receipt()`` is ``None`` where no genuine
        clean/unclean v3 receipt agrees with the captured controls, and
        ``outcome_id`` names the lifecycle or cleanup outcome that retains
        the result (``None`` for a clean stop no outcome records).

        Authority accounting: a slot's authority is closed here only when no
        payload operation is in flight for it, nothing is installed and it
        owes no cleanup obligation.  A slot whose operation is still running
        keeps its authority, and the operation's own completion closes it
        (``_release_authority``) — an authority is never closed under the
        operation still using it.  A slot owing an obligation keeps its
        authority for the life of this process (fail-closed).  The evidence
        root is dropped once every one of its descriptors is verified closed;
        one whose close is uncertain is kept and refused
        (``SlotIdentityRefused``, raised after any slot authority's refusal)
        by this and every later ``shutdown()``, never reported as a completed
        teardown.  In a cell an authority's close asks the broker to revoke
        the slot's credential while its control flock is still held; a close
        the broker did not acknowledge (lost, refused, or a re-gown it could
        not do in time) releases the descriptors all the same and is raised
        here the same way - a ``shutdown()`` that returns has, for every slot
        whose authority it closed, the broker's acknowledgement that the
        former credential is revoked.  ``release_status()`` says per slot
        which of these holds; a slot it reports ``held`` gave nothing back.

        Locks: the state lock, each slot lock and every slot mark this takes -
        its retirements' (``_retire_installed``), its obligation resolutions'
        (``_resolve_obligation``) and its stragglers' - are taken through
        ``holding`` (``lock_custody``), so no interruption leaves one held - a
        later ``shutdown()``, a finishing operation or a claim on another
        thread never waits on a lock this one was interrupted with.

        Exact-runtime ownership: each runtime is stopped at most once over
        the supervisor's life.  An installed runtime is stopped here; a
        pending obligation's runtime is stopped and resolved under its
        original outcome; an uncertain obligation's runtime is never stopped
        again (no proof path exists, so it stays owed); an admission whose
        reservation was orphaned by a repeated interruption has its failed
        judgment materialized once.  An unclean shutdown stop keeps its
        runtime under an uncertain obligation with one lifecycle outcome.
        An interruption of a stop is published first and then propagates;
        calling ``shutdown()`` again continues without stopping anything
        twice.  An interruption this shutdown's own retirement recorded is
        this shutdown's to deliver even when that retirement's publication
        and its fallback failed: it settles the record once more
        (``_retire_owed``) and raises it after the publication that is stored
        - before it builds that retirement's receipt view, which the raising
        call would never return - or, when that settling is not stored either,
        raises it all the same with the failure noted and the record left with
        the installed runtime for a later ``shutdown()``, which publishes it
        and never raises it.  The same holds for an interruption the first
        stop of a pending obligation's runtime recorded
        (``_resolve_obligation``): republished once, then raised either way.
        A persistent publication failure therefore ends this call; it never
        keeps it republishing under a slot's lock and mark.  Every per-slot retirement here
        (installed runtime, pending obligation, ledger straggler) runs under
        that slot's lifecycle mark.
        Called by the thread inside a claim, heartbeat or reset of any slot,
        or inside a retirement of any slot's runtime (from a runtime or
        receipt callback, including one of this shutdown's own stops), it
        raises ``RuntimeError`` before any effect: the terminal flag, other
        slots, the stop ledger and the evidence root are left alone.
        """
        if any(self._reentered(slot_id) for slot_id in self._slots):
            raise RuntimeError(
                "shutdown() was called from inside a claim, heartbeat, reset or retirement on this thread; "
                "nothing was changed"
            )
        holding(self._state_lock, setattr, self, "_closed", True)
        # One recording owner per slot this shutdown retires (Option B completion);
        # shutdown neither reads nor releases the diagnostic journal otherwise.
        recorders = {slot_id: self._recorder("shutdown", slot_id) for slot_id in self._slots}
        try:
            receipts: List[WorkerObservation] = []
            for slot_id, slot in self._slots.items():
                holding(self._slot_locks[slot_id], self._shutdown_slot, slot_id, slot, recorders[slot_id], receipts)
            stragglers = holding(self._state_lock, list, self._ledger.values())
            for slot_id, runtime in stragglers:
                holding(
                    self._slot_locks[slot_id], holding, self._mark_locks[slot_id], self._shutdown_straggler,
                    slot_id, self._slots[slot_id], runtime, recorders[slot_id], receipts,
                )
            refused: List[SlotIdentityRefused] = []
            for slot_id, slot in self._slots.items():
                holding(self._slot_locks[slot_id], self._shutdown_release, slot, refused)
            self._settle_finalizations()
            # Every slot lock has been passed since the terminal flag was set, so no
            # dispatch is still between its closed-check and its copy of the root.
            # The root is dropped only once its release is complete: one cut
            # short is continued by the next shutdown(), never lost, and one whose
            # release is uncertain is kept and refused - on this and every later
            # shutdown() - never reported as a completed teardown.
            root = holding(self._state_lock, getattr, self, "_evidence_root")
            if root is not None:
                root.close()
                kept = holding(self._state_lock, self._evidence_root_released, root)
                if kept is not None:
                    refused.append(kept)
            if refused:
                raise refused[0]
            return receipts
        finally:
            for recorder in recorders.values():
                recorder.complete()

    def _shutdown_slot(
        self, slot_id: str, slot: SlotState, recorder: _Recorder, receipts: List[WorkerObservation],
    ) -> None:
        """``shutdown()``'s first pass over one slot, under its lock: the installed runtime, pending obligations, orphans."""
        runtime = slot.runtime
        if runtime is not None:
            # This shutdown's own settling (as reset's, SD3-LC): while the record
            # still names this shutdown, an ordinary failure of the retirement is
            # followed by its republication once (never a second stop), with the
            # interruption delivered below - or, unstored, raised by the settling
            # itself.  Otherwise the failure propagates as before.
            retirement, lifecycle_id = self._retire_owed(
                slot, runtime, by="shutdown", reason="shutdown", label="", recorder=recorder,
                count_reap=False, record_clean=False,
            )
            if retirement.interruption is not None:
                # Raised before the receipt view is built: this call raises, so the view of
                # this retirement would never be returned (and building it could fail).
                self._raise_after(retirement.interruption, None, slot_id, outcome=lifecycle_id,
                                  kind=LIFECYCLE, mark="lifecycle_outcome", recorder=recorder)
            if retirement.observation is not None:
                receipts.append(_reap_observation(slot_id, lifecycle_id, retirement))
        for obligation in list(slot.outcomes.obligations.values()):
            if obligation.state != CLEANUP_PENDING:
                continue
            retirement = self._resolve_obligation(slot, obligation, by="shutdown", recorder=recorder)
            if retirement.interruption is not None:
                self._raise_after(retirement.interruption, None, slot_id, outcome=obligation.owner_id,
                                  kind=ADMISSION, mark="cleanup_outcome", recorder=recorder)
            if retirement.observation is not None:
                receipts.append(_reap_observation(slot_id, obligation.owner_id, retirement))
        self._settle_orphans(slot, by="shutdown")

    def _shutdown_straggler(
        self, slot_id: str, slot: SlotState, runtime: WorkerRuntime, recorder: _Recorder,
        receipts: List[WorkerObservation],
    ) -> None:
        """``shutdown()``'s second pass, under the slot's lock and mark: one runtime started but never installed."""
        if slot.runtime is runtime or slot.outcomes.obligation_for(runtime) is not None:
            return                       # installed (an operation still runs) or owed
        # Started but never installed or stopped: stopped once here.  One
        # whose stop already recorded a result an interruption kept
        # from being published: that result is published now instead.
        fresh = self._stop_record(runtime) is None
        retirement = self._retire_exact(runtime, recorder)
        self._forget_clean(runtime, retirement)
        owner = _Owner(None, LIFECYCLE)
        if not retirement.clean:
            book = owner.record(slot.outcomes, {
                "event": "retired", "operation": "shutdown", "by": "shutdown", "reason": "straggler",
                "retirement": retirement.evidence(),
            })
            assert owner.outcome_id is not None
            slot.publish(outcomes=book.with_obligation(
                Obligation(owner.outcome_id, runtime, retirement.runtime_key, CLEANUP_UNCERTAIN)
            ))
        if retirement.interruption is not None:
            self._raise_after(retirement.interruption, owner, slot_id, mark="lifecycle_outcome",
                              recorder=recorder)
        if fresh and retirement.observation is not None:
            receipts.append(_reap_observation(slot_id, owner.outcome_id, retirement))

    def _shutdown_release(self, slot: SlotState, refused: List[SlotIdentityRefused]) -> None:
        """``shutdown()``'s last pass over one slot, under its lock: its authority and abandoned acquisitions.

        Every envelope has been retired, so no sandbox of this supervisor
        still holds a copy of the lock: the authority can be released with
        the process that held it — unless an operation is still in flight
        (its completion releases it) or a runtime's cleanup is not
        established complete.  A release that cannot be established complete
        keeps the authority, fail-closed, and is raised once every other
        slot, operation and the evidence root had their release.
        """
        if self._authority_releasable(slot):
            try:
                self._release_authority(slot)
            except SlotIdentityRefused as incomplete:
                refused.append(incomplete)
        self._release_abandoned_acquisitions(slot)

    def _evidence_root_released(self, root: _EvidenceRoot) -> Optional[SlotIdentityRefused]:
        """Under ``_state_lock``, after ``root.close()`` returned: drop the root, or keep it and refuse.

        A root whose descriptors are all verified closed is dropped.  One
        with an uncertain close is kept - never dropped, never retried by
        number - and the refusal returned names those descriptors, so no
        ``shutdown()`` reports the teardown complete while one may be open.
        """
        if self._evidence_root is not root:
            return None
        if not root.custody.unsettled():
            self._evidence_root = None
            return None
        uncertain = root.custody.uncertain()
        return SlotIdentityRefused(
            f"{IDENTITY_REFUSED}evidence root release incomplete: the close outcome is uncertain for "
            + (", ".join(f"{entry.role} fd {entry.number}" for entry in uncertain) or "an unsettled descriptor")
            + "; the root is kept, never dropped or retried by number, so this shutdown is not complete"
        )

    # ── Internals ────────────────────────────────────────────────────

    def _siblings_of(self, slot: SlotState) -> List[WorkerSpec]:
        return [other.spec for other in self._slots.values() if other is not slot]

    def _default_runtime(self, spec: WorkerSpec) -> Any:
        """A supervisor-held-bus envelope declaring this pool and every other slot.

        A late-acquired slot whose incarnation credential the owner's write-once map
        cannot carry runs its workers in a minted slot-credential namespace
        through a ``RemoteWorkerRuntime`` proxy; a first-birth slot keeps the owner-map
        path. The proxy is the default for that slot, not an injected seam (a cell
        refuses injected runtime factories).
        """
        siblings = [slot.spec for slot in self._slots.values() if slot.spec.slot_id != spec.slot_id]
        from .credential_minter import RemoteWorkerRuntime, late_slot_credential
        if late_slot_credential(spec.slot_id):
            return RemoteWorkerRuntime(spec, pool=self._pool, siblings=siblings)
        return WorkerRuntime(spec, pool=self._pool, siblings=siblings, bus_owner="supervisor")

    @staticmethod
    def _declaration_shape_refusal(slot: SlotState) -> Optional[str]:
        """Refuse a declaration whose existing paths cannot be a usable slot.

        Read-only and ahead of any authority: a slot directory or declared
        root that already exists as a symlink or a non-directory is refused
        before the pool's identity directory, a control lock, a lifetime lock
        or a record is created.  A path that does not exist yet is not a
        refusal — a first claim or reset builds it.
        """
        try:
            checks: List[Tuple[str, Path]] = [("the slot directory", slot_root_for(slot.spec))]
            checks.extend(
                (f"the root {name}", path) for name, path in declared_roots(slot.spec)
            )
        except SlotIdentityRefused as exc:
            return str(exc)
        for label, path in checks:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                return f"{IDENTITY_REFUSED}{label} {path} cannot be observed: {exc.strerror or exc}"
            if stat.S_ISLNK(st.st_mode):
                return f"{IDENTITY_REFUSED}{label} {path} is a symlink, not a directory"
            if not stat.S_ISDIR(st.st_mode):
                return (
                    f"{IDENTITY_REFUSED}{label} {path} is not a directory; "
                    "the declaration is refused before any slot state is created"
                )
        return None

    def _layout_refusal(self, slot: SlotState) -> Optional[str]:
        """Why this slot's pool cannot keep its workers apart, or ``None``.

        Judge the live domain and its source/dependency grants before any
        claim or host-side reset wipe. An unsupported namespace layout is
        not authorization to erase it before start() can refuse.  A slot the
        supervisor already took an authority for is also judged against the
        frozen declaration, so a mutated spec is refused rather than
        re-planned around the authority that pinned the old paths.
        """
        # Planning probes run under the slot's lock (claim and reset hold it),
        # so one still registered here was cut short and will never finish.
        leftover = release_all(slot.custody.entries)
        if leftover:
            raise leftover[0]
        try:
            domain = worker_domain(
                slot.spec, pool=self._pool, siblings=self._siblings_of(slot), custody=slot.custody,
            )
            if slot.ownership is not None:
                slot.ownership.verify_declaration(slot.spec)
                declared = slot.ownership.declaration
                if (declared.slot_root, declared.pool_root) != (domain.slot, domain.pool):
                    return (
                        f"{IDENTITY_REFUSED}the declaration now resolves to slot {domain.slot} in pool "
                        f"{domain.pool}; this authority froze {declared.slot_root} in {declared.pool_root}"
                    )
            else:
                shape = self._declaration_shape_refusal(slot)
                if shape is not None:
                    return shape
            if slot.spec.runtime == RUNTIME_IDENTITY:
                plan_worker_confinement(slot.spec, domain, custody=slot.custody,
                                        ownership=slot.ownership)
        except SlotIdentityRefused as exc:
            return str(exc)
        except ConfinementRefused as exc:
            return f"filesystem confinement refused: {exc}"
        return None

    def _domain_mismatch(self, slot: SlotState, runtime: object) -> Optional[str]:
        """Why a factory's runtime would confine this slot other than as authorized, or ``None``.

        Applies to every ``WorkerRuntime``, the sandbox this supervisor's
        authorization speaks for: its declared pool and siblings must be
        exactly the supervisor's, or a claim would be granted on a plan the
        sandbox does not apply (a factory declaring no siblings leaves each
        one unobserved by the readiness probe).
        """
        if not isinstance(runtime, WorkerRuntime):
            return None
        try:
            declared = runtime.domain()
            expected = worker_domain(
                slot.spec, pool=self._pool, siblings=self._siblings_of(slot), custody=slot.custody,
            )
        except ConfinementRefused as exc:
            return f"filesystem confinement refused: {exc}"
        if (declared.slot, declared.pool, sorted(declared.siblings)) == (
            expected.slot, expected.pool, sorted(expected.siblings)
        ):
            return None
        return (
            f"filesystem confinement refused: the runtime built for {slot.spec.slot_id} declares slot "
            f"{declared.slot}, pool {declared.pool} and siblings {[str(path) for path in sorted(declared.siblings)]}; "
            f"the supervisor authorizes slot {expected.slot}, pool {expected.pool} and siblings "
            f"{[str(path) for path in sorted(expected.siblings)]}"
        )

    def _confinement_reap(
        self,
        slot: SlotState,
        lease: _Presented,
        detail: str,
        *,
        runtime: WorkerRuntime,
        recorder: _Recorder,
    ) -> WorkerRefusal:
        """Reap a slot whose envelope refused a payload for confinement; nothing was launched.

        ARB-B (confinement).  ``detail`` is the refusal's owned text, taken by
        the caller inside the refusal's own handler (``_confinement_detail``):
        the reap runs after that handler was left, so the interruption it may
        select and deliver keeps the exception state it was raised with and
        the refusal is never its ``__context__``.  Retires ``runtime`` only
        while it is still the slot's runtime, or while a pending obligation
        owns it (the caller holds the slot's lock); an envelope already
        retired is never stopped again and its replacement is untouched.
        """
        detail = self._operation_reap(slot, runtime, by="confinement", detail=detail, recorder=recorder)
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
            slot_id=lease.slot_id,
            detail=detail,
            lease_id=lease.lease_id,
            generation=lease.generation,
        )

    def _liveness_reap(
        self,
        slot: SlotState,
        lease: _Presented,
        detail: str,
        *,
        runtime: WorkerRuntime,
        recorder: _Recorder,
    ) -> WorkerRefusal:
        """Reap a slot whose envelope daemons died; nothing was dispatched.

        ARB-B (liveness), with the same exact-runtime rule as
        ``_confinement_reap``.
        """
        told = (
            f"the slot's envelope is not live: {detail}; nothing was dispatched; "
            "the slot was reaped and re-proves at its next claim"
        )
        told = self._operation_reap(slot, runtime, by="liveness", detail=told, recorder=recorder)
        return WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value,
            slot_id=lease.slot_id,
            detail=told,
            lease_id=lease.lease_id,
            generation=lease.generation,
        )

    def _operation_reap(
        self, slot: SlotState, runtime: WorkerRuntime, *, by: str, detail: str, recorder: _Recorder,
    ) -> str:
        """An operation's reap of the exact runtime it ran on; returns the refusal detail.

        Publishes before an interruption propagates.  An unclean retirement
        is named in the detail with the outcome that keeps the runtime.  The
        reaping operation (``recorder``) owns what the reap contains.
        """
        retirement: Optional[_Retirement]
        if slot.runtime is runtime:
            retirement, owner = self._retire_owed(slot, runtime, by=by, reason=by, label=by, recorder=recorder)
        else:
            obligation = slot.outcomes.obligation_for(runtime)
            owner = None if obligation is None else obligation.owner_id
            retirement = self._reap_obligated(slot, runtime, by=by, recorder=recorder)
        if retirement is None:
            return detail
        if retirement.interruption is not None:
            self._raise_after(retirement.interruption, None, slot.spec.slot_id, outcome=owner, kind=LIFECYCLE,
                              mark="lifecycle_outcome", recorder=recorder)
        if not retirement.clean:
            detail += (
                f"; the reap was not clean ({retirement.kind}: {_retirement_summary(retirement)}): "
                f"outcome {owner} keeps its runtime under a cleanup obligation"
            )
        return detail

    def _reap_slot(
        self, slot: SlotState, *, by: str, recorder: _Recorder, reason: str = "",
    ) -> Union[_Handover, Tuple[None, None]]:
        """Tear down the installed envelope (if any) and bump the generation.

        With a runtime installed this is ``_retire_installed`` (a lifecycle
        outcome, one stop).  An empty slot keeps the existing administrative
        reap: generation and reap count move, nothing is stopped.
        """
        runtime = slot.runtime
        if runtime is not None:
            return self._retire_installed(slot, runtime, by=by, reason=reason or by, label=reason, recorder=recorder)
        core = slot.core
        slot.publish(
            receipt=None, lease=None, ready=False, lease_admission=None,
            generation=core.generation + 1, reaps=core.reaps + 1, last_reap_reason=reason,
        )
        return None, None

    def _start_slot(self, slot: SlotState, *, owner: _Owner, recorder: _Recorder) -> _Start:
        """(Re)build the slot's envelope and prove readiness, owning every failure.

        A runtime declaring a domain other than the supervisor's, or one that
        cannot share the slot authority, is never started; its refusal is the
        slot's receipt.  Otherwise the runtime is recorded in the ledger and
        installed before ``start()`` can launch anything.  A ``start()`` that
        raises, or a start that is not ready with enforceable isolation, is
        retired here exactly once; that is not a slot reap — no lease was ever
        bound to that envelope — so ``generation``, ``reaps`` and
        ``last_reap_reason`` are untouched, and the not-ready receipt stays the
        slot's receipt.  Every failure appends its actual evidence (factory
        error, start error, receipt, retirement) under ``owner`` in the same
        store that detaches the runtime; an unclean or interrupted retirement
        leaves the runtime owned by an uncertain obligation.  Nothing here
        raises: the caller publishes its judgment and then re-raises a
        factory/start exception or an interruption.  The caller holds the
        slot's lock and already holds the slot authority.  Reporting failures
        contained while rendering that evidence or capturing receipts are the
        preparing operation's (``recorder``); none changes a judgment.
        """
        slot_id = slot.spec.slot_id
        if slot.runtime is not None:
            # Never overwrite an installed runtime: retire it first, once.
            installed = slot.runtime
            retirement = self._retire_exact(installed, recorder)
            book = owner.record(slot.outcomes, {"event": "retired_installed", "retirement": retirement.evidence()})
            if not retirement.clean:
                assert owner.outcome_id is not None
                book = book.with_obligation(
                    Obligation(owner.outcome_id, installed, retirement.runtime_key, CLEANUP_UNCERTAIN)
                )
            slot.publish(runtime=None, ready=False, outcomes=book)
            self._forget_clean(installed, retirement)
            if not retirement.clean:
                return _Start(phase="retire_installed", retirement=retirement)
        try:
            runtime = self._runtime_factory(slot.spec)
        except BaseException as raised:
            slot.publish(outcomes=owner.record(slot.outcomes, {
                "event": "factory_raised", "error": _recorded_evidence(raised, recorder),
            }))
            return _Start(phase="factory", raised=raised)
        refused = self._domain_mismatch(slot, runtime)
        binder = getattr(runtime, "bind_ownership", None)
        if refused is None and callable(binder) and slot.ownership is not None:
            # One authority covers the supervisor's claim, this envelope and
            # every sandbox it launches; a runtime that cannot take it is
            # never started under a second, competing claim.
            try:
                binder(slot.ownership)
            except (RuntimeError, TypeError) as exc:
                refused = (
                    f"{IDENTITY_REFUSED}the runtime for {slot_id} cannot share "
                    f"the slot authority: {exc}"
                )
        if refused is not None:
            receipt = EnvelopeReceipt(
                runtime=RUNTIME_IDENTITY,
                display=slot.spec.display,
                ready=False,
                detail=refused,
                isolation_backend="bwrap",
                isolation_proven=False,
            )
            observed, contained = _observe_start(_Reads(receipt), runtime_key=None)
            try:
                recorder.absorb_all(contained)
            finally:
                del contained
            slot.publish(runtime=None, ready=False, receipt=observed, outcomes=owner.record(slot.outcomes, {
                "event": "start_refused", "detail": refused, "started": False,
            }))
            return _Start(phase="preparation")
        # The previous runtime is detached. Its still-running calls retain their own observations;
        # neither a late crossing nor a retained watch belongs to this fresh installation.
        slot._quota_watches.clear()
        key = self._register(slot_id, runtime)
        slot.publish(runtime=runtime, ready=False)
        try:
            receipt = runtime.start()
        except BaseException as raised:
            retirement = self._retire_exact(runtime, recorder)
            book = owner.record(slot.outcomes, {
                "event": "start_raised", "runtime_key": key, "error": _recorded_evidence(raised, recorder),
                "retirement": retirement.evidence(),
            })
            if not retirement.clean:
                assert owner.outcome_id is not None
                book = book.with_obligation(Obligation(owner.outcome_id, runtime, key, CLEANUP_UNCERTAIN))
            slot.publish(runtime=None, ready=False, outcomes=book)
            self._forget_clean(runtime, retirement)
            return _Start(phase="start", raised=raised, retirement=retirement)
        # The start receipt is captured once: the readiness controls (and,
        # for a start that is not established, its detail), then its
        # diagnostic evidence.  Nothing below reads the receipt again or
        # writes into it; the supervisor's notes are annotations.  The reader
        # is this frame's, made before any getter runs, so the interruption a
        # getter raised (``reads.interruption``) is recovered however the
        # observer exits; when not even its result can be carried back (no
        # room), the capture failed (readiness not established) and its
        # captures are lost uncounted.  Should even that failed observation
        # find no room, the one made at import stands in (SD3-LB): the
        # interruption is the reader's and stays this frame's to hand back
        # (``_Start.captured``), whatever the recovery can or cannot build.
        # What the capture contained is submitted and dropped at once: a
        # getter's interruption it kept holds this frame through ``f_back``
        # (``_Reads``).
        reads = _Reads(receipt)
        try:
            observed, contained = _observe_start(reads, runtime_key=key)
        except Exception:  # no room even to carry the result back: the observation and its captures are lost
            contained = ()
            try:
                observed = _start_capture_failed(key)
            except Exception:  # no room for that either: the failed capture made at import (nothing is built)
                observed = _START_CAPTURE_FAILED
        try:
            recorder.absorb_all(contained)
        finally:
            del contained
        captured = reads.interruption
        interruption = None if captured is None else captured[0]
        ready = observed.established
        notes: List[str] = []
        if observed.ready is True and observed.isolation_proven is False:
            notes.append("runtime reported ready without enforceable isolation proof")
        elif observed.unreadable is not None:
            notes.append(f"readiness not established: {observed.unreadable}")
        if not ready:
            # The supervisor launched this envelope, so it owns its teardown:
            # reap it now, exactly once.  No lease was ever bound to it, so
            # this is not a slot reap.
            retirement = self._retire_exact(runtime, recorder)
            if not retirement.clean:
                summary = []
                reap = retirement.observation
                if reap is not None and (reap.surviving_pids or reap.leftover_socket):
                    socket_note = (
                        "left the display socket behind" if reap.leftover_socket
                        else "left no display socket"
                    )
                    summary.append(
                        f"failed-start reap left surviving pids {list(reap.surviving_pids or ())} and {socket_note}"
                    )
                if reap is not None and reap.errors:
                    summary.append(f"reap errors: {'; '.join(reap.errors)}")
                if reap is not None and reap.unreadable is not None:
                    summary.append(f"failed-start reap receipt not established ({reap.unreadable})")
                summary.extend(retirement.errors)
                if not summary:
                    summary.append("failed-start reap unclean")
                notes.append("; ".join(summary))
            observed = observed.annotated(*notes)
            book = owner.record(slot.outcomes, {
                "event": "start_not_ready", "runtime_key": key, "receipt": observed.evidence(),
                "control": observed.control(), "annotations": list(observed.annotations),
                "interruption": None if captured is None else captured[1],
                "retirement": retirement.evidence(),
            })
            if not retirement.clean:
                assert owner.outcome_id is not None
                book = book.with_obligation(Obligation(owner.outcome_id, runtime, key, CLEANUP_UNCERTAIN))
            slot.publish(runtime=None, ready=False, receipt=observed, outcomes=book)
            self._forget_clean(runtime, retirement)
            return _Start(
                phase="start", retirement=retirement, unreadable=observed.unreadable is not None,
                captured=interruption,
            )
        # The actual successful start receipt and its provenance: retained
        # under the preparing outcome now, and recorded for any later claim
        # that reuses this exact runtime.
        book = slot.outcomes
        recorded = owner.outcome_id is not None and owner.outcome_id in book.records
        start = {
            "runtime_key": key, "receipt": observed.evidence(), "control": observed.control(),
            "started_by": "claim" if isinstance(owner, _Attempt) else "reset",
            "started_under": owner.outcome_id if recorded else None,
            "started_at_generation": slot.generation, "start_recorded": True,
        }
        self._record_start(runtime, start)
        if recorded:
            book = owner.record(book, {"event": "prepared", "prepared": "new", **start})
        slot.publish(receipt=observed, ready=True, outcomes=book)
        return _Start(ready=True, phase="start")


#: The reset wipe is identity-verified and descriptor-anchored
#: (``SlotOwnership.wipe_roots``); there is no path-based fallback wiper.
