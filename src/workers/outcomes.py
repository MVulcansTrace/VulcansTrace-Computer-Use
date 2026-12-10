"""Retained admission and lifecycle outcomes of one worker slot (FA-1 engineering trial).

An *outcome* is the history of one admission (``claim``) or one lifecycle
event that retired an installed runtime without a claim owning it (an
operation reap, a reset, an unclean shutdown stop).  Its ID is either
minted by the consumer before entry and supplied to ``claim``
(``supplied``) or minted by the supervisor (``supervisor_minted``).  Every
event appended to an outcome gets the slot's next sequence number.

The book is immutable: each transition builds a new ``OutcomeBook`` and the
supervisor publishes it together with the rest of the slot's state in one
store, so a reader never sees evidence without the state it describes, or
state without its evidence.

Acknowledgment is explicit and by sequence number
(``acknowledge(id, through_seq)``); returning or raising never acknowledges.
An outcome is *unacknowledged* while it has an event above its watermark.
The admission load is ``P = |U ∪ L|`` where ``U`` is the unacknowledged
outcome IDs and ``L`` the ID pinned by the installed lease only (the
lease-pin-only rule).  An outcome is retained while it is unacknowledged,
lease-pinned, owns an unresolved cleanup obligation, or is *active* — its
owning claim or reset has not concluded it yet (an admission concludes with
its judgment) — and only otherwise may it be forgotten: acknowledging an
active outcome advances its watermark but never evicts the record its owner
still has to complete.  Mandatory evidence is never refused or dropped to
satisfy a count.  Nothing here survives the process: this is in-process
retention, not durable storage, and the book is not a proof that any
process ended.
"""

from __future__ import annotations

import json
import math
import numbers
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

#: Outcome kinds.
ADMISSION = "admission"
LIFECYCLE = "lifecycle"

#: Where an outcome ID came from.
SUPPLIED = "supplied"
SUPERVISOR_MINTED = "supervisor_minted"

#: Cleanup states of an exact runtime retired by an outcome.
CLEANUP_COMPLETE = "complete"
CLEANUP_PENDING = "pending"
CLEANUP_UNCERTAIN = "uncertain"


@dataclass(frozen=True)
class OutcomeCapacity:
    """Admission backpressure parameters: ``N`` (hard bound on unacknowledged
    outcome IDs per slot), ``K`` (history entries per ID) and ``R`` (the
    allowance for one mandatory lifecycle ID per installed runtime).

    Claims and resets are refused before any effect while ``P >= N - R``.
    These are *qualification parameters*; no production capacity is chosen.
    """

    hard_bound: int
    history_limit: int
    lifecycle_allowance: int

    def __post_init__(self) -> None:
        for name in ("hard_bound", "history_limit", "lifecycle_allowance"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be an int, got {value!r}")
        if not 1 <= self.lifecycle_allowance < self.hard_bound:
            raise ValueError("outcome capacity needs 1 <= R < N")
        if self.history_limit < 3:
            raise ValueError("outcome capacity needs K >= 3")

    @property
    def threshold(self) -> int:
        return self.hard_bound - self.lifecycle_allowance


#: N=8, K=6, R=1 — the model defaults, adopted for qualification only.
QUALIFICATION_CAPACITY = OutcomeCapacity(hard_bound=8, history_limit=6, lifecycle_allowance=1)


#: Longest spelling evidence keeps of one value.
_TEXT_LIMIT = 64
#: Integers beyond this many bits are spelled without a decimal conversion.
_DECIMAL_BITS = 192


def _bounded(text: str, limit: int = _TEXT_LIMIT) -> str:
    if len(text) <= limit:
        return text
    half = (limit - 4) // 2
    return text[:half] + "..." + text[-half:]


def owned_text(text: str) -> str:
    """An exact ``str`` holding ``text``'s characters, copied without calling its methods.

    A ``__str__`` or ``__repr__`` callback may return a ``str`` subclass; its
    ``__format__``, ``__add__``/``__radd__``, ``__len__``, ``__getitem__`` or
    comparison methods would then run again wherever the rendered text is
    later formatted, joined, sorted or truncated.  The copy carries none of
    them.  Anything that is not a ``str`` at all is refused (``TypeError``):
    rendering that produced some other object produced no text.
    """
    return str.__str__(text)


#: Constant spellings of type metadata that could not be read.
_TYPE_UNAVAILABLE = "<type metadata unavailable>"
_TYPE_ATTRIBUTES = {name: type.__dict__[name] for name in ("__name__", "__qualname__", "__module__")}

#: Site identifiers of this module's rendering guards (Option B completion).
#: A guard that contains a reporting failure renders, annotates and re-raises
#: nothing of it: the capturing variants (``_captured_*``) hand the caught
#: object back to their caller, once, as a capture ``(site, failure)`` next to
#: the unchanged owned value, for the caller's recording owner to ingest.
SITE_TYPE_METADATA = "type_metadata"
SITE_EXCEPTION_MESSAGE = "exception_message"
SITE_NUMBER_RENDER = "number_render"

#: The failures a capturing renderer's guards contained, in the order caught.
Captures = Tuple[Tuple[str, BaseException], ...]


def _captured_type_attribute(cls: type, name: str) -> Tuple[str, Captures]:
    """``cls``'s own ``__name__``/``__qualname__``/``__module__`` as an exact ``str``, and its capture.

    Read through ``type``'s own descriptor, so a metaclass property or
    ``__getattribute__`` of the same name never runs; a value that is not
    text (a class body may bind ``__module__`` to anything) is unavailable.
    No foreign code runs here, so the guard is reached only by an
    asynchronous interruption or an allocation failure; that failure is
    returned, never raised.  The handler only stores the caught object.
    """
    failed: Optional[BaseException] = None
    try:
        value = _TYPE_ATTRIBUTES[name].__get__(cls, type)
        if issubclass(type(value), str):
            return owned_text(value), ()
    except BaseException as caught:  # type metadata is evidence; it never replaces the failure being published
        failed = caught
    if failed is None:
        return _TYPE_UNAVAILABLE, ()
    return _TYPE_UNAVAILABLE, ((SITE_TYPE_METADATA, failed),)


def _captured_type_name(value: Any) -> Tuple[str, Captures]:
    """``type_name`` and what its guard caught."""
    return _captured_type_attribute(type(value), "__name__")


def _captured_type_identity(value: Any) -> Tuple[str, Captures]:
    """``type_identity`` and what its guards caught (``__module__`` read first, then ``__qualname__``)."""
    cls = type(value)
    module, first = _captured_type_attribute(cls, "__module__")
    qualname, second = _captured_type_attribute(cls, "__qualname__")
    return f"{module}.{qualname}", first + second


def type_name(value: Any) -> str:
    """The class name of ``value`` as owned text, read without running any of its class's code.

    Owner-free spelling: a failure its guard contained is not handed to
    anyone.  Supervisor code in an operation uses ``_captured_type_name``.
    """
    return _captured_type_name(value)[0]


def type_identity(value: Any) -> str:
    """``module.qualname`` of ``value``'s class, read the same way (``type_name``); owner-free."""
    return _captured_type_identity(value)[0]


def _int_spelling(value: int) -> Tuple[str, int]:
    """A bounded spelling of an int and its bit length, with no decimal conversion of a large one.

    CPython refuses (``ValueError``) to convert an int of more than
    ``sys.get_int_max_str_digits()`` decimal digits to text, and the
    conversion is quadratic below that limit.  A large magnitude is
    therefore spelled by its leading and trailing 64 bits in hex and its
    bit length: shifts and masks only, linear and never refused.
    """
    bits = int.bit_length(value)
    if bits <= _DECIMAL_BITS:
        return int.__repr__(int(value)), bits
    magnitude = -value if value < 0 else value
    lead = int(magnitude >> (bits - 64))
    tail = int(magnitude & ((1 << 64) - 1))
    sign = "-" if value < 0 else ""
    return f"{sign}0x{lead:x}...{tail:016x} ({bits} bits)", bits


def _captured_number_evidence(value: Any) -> Tuple[Dict[str, Any], Captures]:
    """``number_evidence`` and the failures its guards contained, in the order caught.

    The value's own rendering failure stays its evidence (``unrepresentable``)
    exactly as before and is also returned as a capture (``number_render``),
    followed by whatever rendering that failure's evidence contained.  The
    handler only stores the caught object; the same foreign calls run in the
    same order as ``number_evidence`` always made them.
    """
    kind, captures = _captured_type_name(value)
    failed: Optional[BaseException] = None
    try:
        if type(value) is bool:
            return {"type": kind, "repr": repr(value)}, captures
        if isinstance(value, int):
            text, bits = _int_spelling(value)
            if bits <= _DECIMAL_BITS:
                return {"type": kind, "repr": text}, captures
            return {"type": kind, "repr": text, "spelling": "hex_bounded", "bit_length": bits}, captures
        if isinstance(value, float):
            return {"type": kind, "repr": float.__repr__(float(value))}, captures
        if isinstance(value, numbers.Rational):
            numerator, denominator = value.numerator, value.denominator
            if isinstance(numerator, int) and isinstance(denominator, int):
                (top, top_bits), (bottom, bottom_bits) = _int_spelling(numerator), _int_spelling(denominator)
                if max(top_bits, bottom_bits) > _DECIMAL_BITS:
                    return {"type": kind, "repr": f"{kind}({top}, {bottom})", "spelling": "hex_bounded"}, captures
        return {"type": kind, "repr": owned_text(_bounded(repr(value)))}, captures
    except BaseException as caught:  # evidence must not replace the failure being published
        failed = caught
    evidence, rendered = _captured_exception_evidence(failed)
    return (
        {"type": kind, "repr": None, "unrepresentable": evidence},
        captures + ((SITE_NUMBER_RENDER, failed),) + rendered,
    )


def number_evidence(value: Any) -> Dict[str, Any]:
    """A bounded textual record of a clock/duration value, finite or not.

    Evidence never stores a nonfinite JSON number or an arbitrarily long
    integer: it records the native type and a bounded spelling.  An integer
    too large for an exact short decimal is spelled by its bit length and
    leading/trailing hex digits (``spelling: "hex_bounded"``), a rational
    with such a part by its numerator and denominator the same way, and a
    value whose own ``repr`` fails keeps that failure as its evidence.  The
    spelling is an owned ``str`` (``owned_text``), never a subclass a
    ``repr`` callback returned.  Callback failures include ``BaseException``:
    rendering is not an admission or cancellation boundary. This is not
    asynchronous-signal atomicity; an interruption in the fallback or
    outside the protected rendering call can still propagate.  The type is
    read by ``type_name`` and runs no code of the value's class.

    Owner-free spelling: contained failures are not handed to anyone.
    Supervisor code in an operation uses ``_captured_number_evidence``.
    """
    return _captured_number_evidence(value)[0]


def _captured_exception_evidence(exc: BaseException) -> Tuple[Dict[str, str], Captures]:
    """``exception_evidence`` and the failures its guards contained, in the order caught.

    The message guard's caught object is returned as an ``exception_message``
    capture instead of being dropped after its type is spelled; the evidence
    itself is unchanged.  ``str(exc)`` runs once, as always.
    """
    kind, captures = _captured_type_identity(exc)
    failed: Optional[BaseException] = None
    try:
        message = owned_text(str(exc))
        if len(message) > 512:
            message = message[:509] + "..."
    except BaseException as caught:  # a hostile __str__ may itself raise an interruption
        failed = caught
    if failed is not None:
        name, named = _captured_type_name(failed)
        message = f"<message unrenderable: {name}>"
        captures = captures + ((SITE_EXCEPTION_MESSAGE, failed),) + named
    return {"type": kind, "message": message}, captures


def exception_evidence(exc: BaseException) -> Dict[str, str]:
    """The type and bounded message, without retaining the exception object.

    A callback-thrown interruption is an unavailable message, not a new
    primary failure. Do not render that secondary exception recursively.
    The message is an owned ``str`` (``owned_text``): a ``str`` subclass
    returned by ``__str__`` is copied, and a non-``str`` result is an
    unavailable message, so formatting or freezing the evidence later runs
    no callback of the exception's.  The type is read by ``type_identity``
    (never a metaclass ``__module__``/``__qualname__`` property), and a
    failed message records only the constant-read type of its failure.
    This protects rendering, not arbitrary asynchronous interruption.

    Owner-free spelling: the failure a guard contained is not handed to
    anyone.  Supervisor code in an operation uses
    ``_captured_exception_evidence`` and gives it to its recording owner.
    """
    return _captured_exception_evidence(exc)[0]


def _captured_exception_text(exc: BaseException) -> Tuple[str, Captures]:
    """``exception_text`` and the failures its guards contained (type name first, then evidence)."""
    name, captures = _captured_type_name(exc)
    evidence, rendered = _captured_exception_evidence(exc)
    return f"{name}: {evidence['message']}", captures + rendered


def exception_text(exc: BaseException) -> str:
    """``Type: message`` for a note or detail, with the same rendering containment; owner-free."""
    return _captured_exception_text(exc)[0]


def _canonical(value: Any) -> str:
    """The book's canonical JSON spelling: sorted keys, and a nonfinite number is a defect."""
    return json.dumps(value, sort_keys=True, allow_nan=False)


def _frozen_event(event: Mapping[str, Any]) -> str:
    """Freeze an event as canonical JSON; a nonfinite number is a defect, not evidence."""
    return _canonical(event)


def _distinct_members(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """One object of canonical JSON text; refuses a member name it repeats."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("two members of one object have the same name in canonical JSON")
    return members


def owned_evidence(value: Any) -> Any:
    """``value`` as new plain data equal to its canonical JSON form, read from it once.

    ``value`` is serialized once, exactly as the book freezes an event, and
    that text is decoded: the result holds only ``dict``, ``list``, ``str``,
    ``int``, ``float``, ``bool`` and ``None`` objects nothing else refers
    to.  Freezing, copying or formatting it later therefore runs none of
    the callbacks the original carried (a mapping's ``items``, a sequence's
    ``__iter__``, a key's comparisons) and sees none of its later
    mutations; it publishes exactly the text this one serialization
    produced.  Raises whatever that serialization raises — callbacks may
    raise ``BaseException`` — or ``ValueError`` when two members of one
    object collide in canonical JSON (one would be silently lost).  A
    caller that must not fail records that as unavailable evidence.
    """
    return json.loads(_canonical(value), object_pairs_hook=_distinct_members)


@dataclass(frozen=True)
class OutcomeRecord:
    """One outcome's immutable history."""

    outcome_id: str
    kind: str
    origin: str
    events: Tuple[Tuple[int, str], ...] = ()
    acknowledged_through: int = 0

    @property
    def last_seq(self) -> int:
        return self.events[-1][0] if self.events else 0

    @property
    def unacknowledged(self) -> bool:
        return self.last_seq > self.acknowledged_through


@dataclass(frozen=True, eq=False)
class Obligation:
    """An exact runtime whose cleanup is not established complete (OR-1).

    ``pending``: a failed issue found the runtime busy; it is retired once
    the last operation on that exact runtime completes.  ``uncertain``: its
    one stop was attempted and did not establish a clean result, or was
    interrupted.  The runtime is never installed in its slot meanwhile.
    """

    owner_id: str
    runtime: Any
    runtime_key: str
    state: str


@dataclass(frozen=True)
class OutcomeBook:
    """A slot's retained outcomes, obligations and sequence counter.

    ``active``: outcomes whose owning claim or reset is still running (or was
    interrupted before it concluded them).  An active outcome is never
    forgotten, whatever its watermark: its owner still appends to it.
    """

    records: Mapping[str, OutcomeRecord] = field(default_factory=lambda: MappingProxyType({}))
    obligations: Mapping[str, Obligation] = field(default_factory=lambda: MappingProxyType({}))
    seq: int = 0
    active: FrozenSet[str] = frozenset()

    # ── reads ────────────────────────────────────────────────────────

    def unacknowledged_ids(self) -> List[str]:
        return [outcome_id for outcome_id, record in self.records.items() if record.unacknowledged]

    def load(self, lease_pin: Optional[str]) -> int:
        """``P = |U ∪ L|`` with ``L`` the installed lease's pin only."""
        unacknowledged = set(self.unacknowledged_ids())
        if lease_pin is not None and lease_pin in self.records:
            unacknowledged.add(lease_pin)
        return len(unacknowledged)

    def obligation_for(self, runtime: Any) -> Optional[Obligation]:
        for obligation in self.obligations.values():
            if obligation.runtime is runtime:
                return obligation
        return None

    def unjudged_admissions(self) -> List[str]:
        """Admission outcomes reserved but not yet judged (active, or orphaned by an interruption)."""
        return [
            outcome_id for outcome_id, record in self.records.items()
            if record.kind == ADMISSION and outcome_id in self.active
        ]

    def snapshot(self, outcome_id: str, *, lease_pin: Optional[str]) -> Optional[Dict[str, Any]]:
        record = self.records.get(outcome_id)
        if record is None:
            return None
        obligation = self.obligations.get(outcome_id)
        return {
            "outcome_id": record.outcome_id,
            "kind": record.kind,
            "id_origin": record.origin,
            "events": [dict(json.loads(text), seq=seq) for seq, text in record.events],
            "acknowledged_through": record.acknowledged_through,
            "unacknowledged": record.unacknowledged,
            "active": outcome_id in self.active,
            "lease_pinned": outcome_id == lease_pin,
            "obligation": None if obligation is None else {
                "state": obligation.state, "runtime_key": obligation.runtime_key,
            },
        }

    # ── transitions (each returns a new book) ────────────────────────

    def opened(self, outcome_id: str, kind: str, origin: str, *, active: bool = False) -> "OutcomeBook":
        if outcome_id in self.records:
            raise ValueError(f"outcome {outcome_id} is already retained for this slot")
        records = dict(self.records)
        records[outcome_id] = OutcomeRecord(outcome_id, kind, origin)
        book = replace(self, records=MappingProxyType(records))
        return book.activated(outcome_id) if active else book

    def appended(self, outcome_id: str, event: Mapping[str, Any]) -> Tuple["OutcomeBook", int]:
        """Append one mandatory event; never refused for capacity."""
        record = self.records[outcome_id]
        seq = self.seq + 1
        records = dict(self.records)
        records[outcome_id] = replace(record, events=record.events + ((seq, _frozen_event(event)),))
        return replace(self, records=MappingProxyType(records), seq=seq), seq

    def judged(self, outcome_id: str, event: Mapping[str, Any]) -> Tuple["OutcomeBook", int]:
        """Append an admission's judgment and conclude it, in one transition."""
        book, seq = self.appended(outcome_id, event)
        return book.concluded(outcome_id), seq

    def activated(self, outcome_id: str) -> "OutcomeBook":
        if outcome_id in self.active:
            return self
        return replace(self, active=self.active | {outcome_id})

    def concluded(self, outcome_id: str) -> "OutcomeBook":
        if outcome_id not in self.active:
            return self
        return replace(self, active=self.active - {outcome_id})

    def acknowledged(self, outcome_id: str, through_seq: int) -> "OutcomeBook":
        record = self.records[outcome_id]
        if through_seq > record.last_seq:
            raise ValueError(
                f"outcome {outcome_id} has no event {through_seq}; its last event is {record.last_seq}"
            )
        if through_seq <= record.acknowledged_through:
            return self                           # idempotent
        records = dict(self.records)
        records[outcome_id] = replace(record, acknowledged_through=through_seq)
        return replace(self, records=MappingProxyType(records))

    def with_obligation(self, obligation: Obligation) -> "OutcomeBook":
        obligations = dict(self.obligations)
        obligations[obligation.owner_id] = obligation
        return replace(self, obligations=MappingProxyType(obligations))

    def without_obligation(self, owner_id: str) -> "OutcomeBook":
        obligations = dict(self.obligations)
        obligations.pop(owner_id, None)
        return replace(self, obligations=MappingProxyType(obligations))

    def settled(self, lease_pin: Optional[str]) -> "OutcomeBook":
        """Forget acknowledged outcomes that are not active, lease-pinned or obligated."""
        keep = {
            outcome_id: record for outcome_id, record in self.records.items()
            if record.unacknowledged or outcome_id == lease_pin or outcome_id in self.obligations
            or outcome_id in self.active
        }
        if len(keep) == len(self.records):
            return self
        return replace(self, records=MappingProxyType(keep))


def is_finite_native(value: Any) -> bool:
    """A native ``int`` or finite ``float`` (never ``bool``): the timestamp domain."""
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)
