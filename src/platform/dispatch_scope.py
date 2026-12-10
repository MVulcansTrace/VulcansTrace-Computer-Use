"""Scoped execution evidence: who invoked what, what it did, and what is unresolved.

Why this module exists
----------------------
``dispatched`` answers exactly one question: **did execution cross the canonical
platform-dispatch boundary?** The boundary is the *invocation* of an
action-directed platform primitive - a mutating xdotool verb, an AT-SPI write
(DoAction, GrabFocus, NativeSelect, EditableText/setContents, scroll_to, Value
set), a mutter ``_dispatch_action`` DBus call, a UIA pattern invocation, a
``SendInput``/``WM_SETTEXT`` send, an activation primitive, process creation
(``CreateProcessW``, ``subprocess.Popen``), ``proc.terminate()``/``os.kill``.
It is marked AT INVOCATION and never
conditioned on the primitive's return: a DoAction answering ``False`` has
crossed.

The fact is never inferred from status, outcome, terminality, world mutation,
AT-SPI events, or success/failure labels, and it is never falsified or omitted
to preserve a refusal label. Three states, and the third is load-bearing:

``False``/absent   NO       - known that no primitive was invoked.
``True``           YES      - at least one invocation is known to have happened.
``None``           UNKNOWN  - no invocation confirmed, but transport or process
                              loss prevents establishing whether one happened.

UNKNOWN must never collapse to NO. That collapse is what a plain boolean forces,
and it is the failure this module exists to prevent: reporting "we could not
read whether it crossed" as "it did not cross" invites a replay over a desktop
that may already have been mutated.

Why one request-wide value is not enough
----------------------------------------
A single request-wide ``dispatched`` compares facts of different scopes. One
request routinely contains more than one kind of platform activity:

* the **requested mutation** - the click, the write, the scroll the caller
  asked for, including the suboperations that are semantically part of it;
* **auxiliary** activity performed on the request's behalf but not itself the
  requested mutation - a recovery Escape, a preparation scroll, a focus grab,
  an attach-time activation.

Collapsing those into one boolean produces two symmetrical lies. A recovery
Escape makes a request read YES, so a primary refusal that never touched the
target looks like a possible write. And a primary ``not_applied`` reads as
"the desktop was not touched", so a real recovery keystroke disappears. Both
mislead exactly the decision the fact exists for: whether a blind retry is
safe.

So evidence is **scoped**. Four facts, all of which must survive to every
consumer that makes a safety decision:

1. requested-mutation invocation  - tri-state, PRIMARY legs only;
2. auxiliary invocation           - tri-state, AUXILIARY legs only;
3. requested-mutation effect      - ``applied``/``not_applied``/``unknown``,
   the effect summary of the requested mutation *only*;
4. unresolved relevant effects    - whether any relevant leg, primary or
   auxiliary, has a side effect that could not be resolved.

``not_applied`` means the requested mutation produced no effect. It does NOT
mean no primitive was invoked (an invoked primitive whose zero effect is known
is legitimately ``dispatched: true`` + ``not_applied``), and it says nothing
about auxiliary activity.

Public shape
------------
Four facts, one added public field. Top-level ``dispatched`` keeps its
established meaning as the request-wide *existential* invocation fact, and
:class:`ExecutionEvidence` carries the scoped facts beside it::

    {"dispatched": true,
     "execution": {"primary":   {"dispatched": false, "effect": "not_applied"},
                   "auxiliary": {"dispatched": true},
                   "unresolved_effects": true,
                   "retry_safe": false,
                   "retry_blocked_by": ["unresolved_effects", ...]}}

Nothing reconstructs a scoped fact from ``dispatched`` or from an outcome
label: where measured evidence exists, it is the only source.

Ownership
---------
Every recorded action-directed primitive is owned by a scope, declared at the
CALL SITE, never derived from the final status or outcome. Nested operations
keep their ownership: a ``recover`` invoked inside ``act`` records AUXILIARY
legs into the shared request scope while ``act``'s own click stays PRIMARY.
:func:`auxiliary_scope` re-attributes everything recorded inside it, so a
helper that does not know why it was called still files correctly.

Propagation
-----------
The ContextVar is only trusted where Python guarantees it propagates - inside
one thread of one process. It does NOT cross the AT-SPI worker boundary, the
federated companion boundary, or threads started outside ``copy_context``.
Those lanes serialize an :class:`ExecutionEvidence` snapshot into their reply
(normal AND exceptional) and the caller merges it explicitly with
:func:`merge_evidence`.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
from dataclasses import dataclass, field, replace
from typing import Any, Iterator, Mapping, Optional

__all__ = [
    "NO",
    "YES",
    "UNKNOWN",
    "PRIMARY",
    "AUXILIARY",
    "DispatchLeg",
    "DispatchScope",
    "ExecutionEvidence",
    "current_scope",
    "current_evidence",
    "mark",
    "mark_unknown",
    "mark_auxiliary",
    "mark_auxiliary_unknown",
    "record_effect",
    "merge_marks",
    "merge_evidence",
    "auxiliary_scope",
    "in_dispatch_scope",
    "request_scope",
    "merge_verdict",
    "publishes_dispatch_verdict",
    "begin_request_scope",
    "end_request_scope",
    "retry_safety",
    "attach_execution_evidence",
    "execution_evidence_of",
    "publish_execution",
    "evidence_on",
]

# The three states, named so call sites read as the contract rather than as
# bare literals. They are the *published* values of ``dispatched``.
NO: bool = False
YES: bool = True
UNKNOWN: None = None

#: Ownership of one recorded primitive. Declared by the call site.
PRIMARY = "primary"
AUXILIARY = "auxiliary"

_OWNERSHIPS = (PRIMARY, AUXILIARY)

#: The effect vocabulary of the requested mutation, ordered by certainty loss.
_EFFECTS = ("applied", "not_applied", "unknown")


def _tri(value: Any) -> Optional[bool]:
    """Coerce an arbitrary payload value to the tri-state, defaulting to NO.

    A non-boolean, non-``None`` leftover is not evidence, so it reads as NO
    rather than being trusted. ``None`` is preserved: it is UNKNOWN, the one
    state that must never be invented *or* discarded.
    """
    if value is True:
        return YES
    if value is None:
        return UNKNOWN
    return NO


def merge_verdict(existing: Any, verdict: Optional[bool]) -> Optional[bool]:
    """Combine two tri-state invocation facts, monotonically.

    YES outranks UNKNOWN outranks NO, because evidence that something crossed
    the boundary can never be retracted by a later leg that did not, and
    uncertainty can never be resolved away by a different leg's certainty.
    """
    known = _tri(existing) if existing is not None else UNKNOWN
    if existing is None:
        known = UNKNOWN
    if known is YES or verdict is YES:
        return YES
    if known is UNKNOWN or verdict is UNKNOWN:
        return UNKNOWN
    return NO


def _merge_effect(existing: Optional[str], effect: Optional[str]) -> Optional[str]:
    """Combine two requested-mutation effect summaries.

    ``unknown`` dominates - an unresolved effect cannot be resolved by another
    leg reporting a clean one. Otherwise ``applied`` dominates ``not_applied``:
    part of the requested mutation landing means the requested mutation had an
    effect.
    """
    values = [value for value in (existing, effect) if value in _EFFECTS]
    if not values:
        return existing if existing in _EFFECTS else None
    if "unknown" in values:
        return "unknown"
    if "applied" in values:
        return "applied"
    return "not_applied"


@dataclass
class DispatchLeg:
    """One leg's execution evidence.

    ``dispatched`` is tri-state with the module's semantics. ``ownership`` says
    whose activity it was and comes from the call site, never from status.
    ``effect`` is the leg's effect summary when it is known; it is consumed
    only for PRIMARY legs (as the requested-mutation effect) and, for any leg,
    as the source of ``unresolved``. ``method``, ``detail`` and ``origin``
    exist for diagnosis only; they never participate in a verdict.
    """

    method: str
    dispatched: Optional[bool]
    detail: Optional[str] = None
    origin: str = "local"
    ownership: str = PRIMARY
    effect: Optional[str] = None

    @property
    def unresolved(self) -> bool:
        """This leg left a side effect that could not be resolved."""
        return self.effect == "unknown" or (
            self.effect is None and self.dispatched is UNKNOWN
        )

    def to_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "method": self.method,
            "dispatched": self.dispatched,
            "ownership": self.ownership,
        }
        if self.detail:
            row["detail"] = self.detail
        if self.origin != "local":
            row["origin"] = self.origin
        if self.effect:
            row["effect"] = self.effect
        return row


@dataclass(frozen=True)
class ExecutionEvidence:
    """An immutable snapshot of the four scoped facts.

    Frozen because it is carried through exception unwind, across the worker
    and companion wires, and into the durable journal: a snapshot that a later
    frame could edit would let the record disagree with what was measured.
    """

    primary: Optional[bool] = NO
    auxiliary: Optional[bool] = NO
    effect: Optional[str] = None
    unresolved_effects: bool = False

    # -- derived -----------------------------------------------------------
    @property
    def dispatched(self) -> Optional[bool]:
        """The request-wide existential invocation fact.

        Any scoped YES -> YES; otherwise any scoped UNKNOWN -> UNKNOWN;
        all-NO -> NO. This is what top-level ``dispatched`` publishes, and it
        is never a substitute for either scoped fact.
        """
        return merge_verdict(self.primary, self.auxiliary)

    def merged(self, other: "ExecutionEvidence") -> "ExecutionEvidence":
        """Monotone join of two snapshots. Nothing subtracts."""
        return ExecutionEvidence(
            primary=merge_verdict(self.primary, other.primary),
            auxiliary=merge_verdict(self.auxiliary, other.auxiliary),
            effect=_merge_effect(self.effect, other.effect),
            unresolved_effects=self.unresolved_effects or other.unresolved_effects,
        )

    def is_empty(self) -> bool:
        """No measured activity at all: all-NO, no effect, nothing unresolved."""
        return (
            self.primary is NO
            and self.auxiliary is NO
            and self.effect is None
            and not self.unresolved_effects
        )

    # -- serialization -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        """The public ``execution`` object, including the retry derivation."""
        safe, blockers = retry_safety(self)
        payload: dict[str, Any] = {
            "primary": {"dispatched": self.primary},
            "auxiliary": {"dispatched": self.auxiliary},
            "unresolved_effects": self.unresolved_effects,
            "retry_safe": safe,
        }
        if self.effect is not None:
            payload["primary"]["effect"] = self.effect
        if blockers:
            payload["retry_blocked_by"] = blockers
        return payload

    @classmethod
    def from_dict(cls, payload: Any) -> Optional["ExecutionEvidence"]:
        """Rebuild a snapshot from a wire/journal payload, or ``None``.

        Only the four measured facts are read back; ``retry_safe`` is always
        re-derived, so a stale or hostile wire value can never grant retry
        permission it did not measure.
        """
        if not isinstance(payload, dict):
            return None
        primary = payload.get("primary")
        auxiliary = payload.get("auxiliary")
        effect = None
        if isinstance(primary, dict):
            primary_dispatched = _tri(primary.get("dispatched"))
            candidate = primary.get("effect")
            if candidate in _EFFECTS:
                effect = candidate
        else:
            primary_dispatched = _tri(primary)
        if isinstance(auxiliary, dict):
            auxiliary_dispatched = _tri(auxiliary.get("dispatched"))
        else:
            auxiliary_dispatched = _tri(auxiliary)
        return cls(
            primary=primary_dispatched,
            auxiliary=auxiliary_dispatched,
            effect=effect,
            unresolved_effects=bool(payload.get("unresolved_effects")),
        )


#: The snapshot recorded when nothing at all has been measured.
EMPTY_EVIDENCE = ExecutionEvidence()


def retry_safety(
    evidence: ExecutionEvidence, *, authority_valid: bool = True
) -> tuple[bool, list[str]]:
    """Derive whether the same operation may be blindly retried, and why not.

    Retry permission is NEVER derived from the request-wide existential fact:
    that value answers "did anything happen", and a recovery Escape makes it
    YES over an untouched target while a lost witness makes it UNKNOWN over a
    target that was certainly written. The derivation reads the scoped facts:

    * the requested mutation's own effect must be a known zero
      (``not_applied``, or no effect recorded at all beside a known-NO primary);
    * the requested mutation's own invocation must not be UNKNOWN;
    * no relevant leg may hold an unresolved side effect;
    * the caller's authority/target must still be valid - auxiliary recovery
      legitimately changes the desktop under a primary that never ran, so a
      *safely unapplied* primary may still require focus/target revalidation.

    Returns ``(retry_safe, blockers)``; ``blockers`` is the ordered list of
    reasons, empty exactly when ``retry_safe``.
    """
    blockers: list[str] = []
    if evidence.effect == "applied":
        blockers.append("requested_mutation_applied")
    if evidence.effect == "unknown":
        blockers.append("requested_mutation_effect_unknown")
    if evidence.primary is UNKNOWN:
        blockers.append("primary_invocation_unknown")
    if evidence.primary is YES and evidence.effect is None:
        # The requested mutation's primitive is KNOWN to have been invoked
        # and nothing measured what it did. That is not the documented safe
        # shape ("no effect recorded beside a known-NO primary") - it is an
        # unmeasured effect, and it is exactly what an exception raised
        # after a real write leaves behind. Treating it as retryable would
        # invite the replay this whole contract exists to prevent.
        blockers.append("requested_mutation_effect_unmeasured")
    if evidence.unresolved_effects:
        blockers.append("unresolved_effects")
    if not authority_valid:
        blockers.append("authority_invalid")
    if evidence.auxiliary is not NO and not blockers:
        # A clean, known-unapplied primary beside real auxiliary activity is
        # retryable, but not blindly: the recovery moved the desktop, so the
        # target and focus this attempt resolved may no longer be the ones it
        # would hit. This is a revalidation requirement, not a prohibition.
        blockers.append("revalidate_target_after_auxiliary_activity")
    return (not blockers), blockers


@dataclass
class DispatchScope:
    """Append-only, scope-aware execution evidence for one request.

    Aggregation is monotone per ownership: any YES makes that scope YES
    forever; without a YES, any UNKNOWN makes it UNKNOWN; only an all-NO scope
    is NO. Nothing subtracts, so no ordering of legs can lose a fact, and a
    known invocation in one scope never resolves uncertainty in another.
    """

    legs: list[DispatchLeg] = field(default_factory=list)
    #: Slice coordinate of each leg, parallel to ``legs``.
    _leg_seq: list[int] = field(default_factory=list)
    #: Monotonic coordinate shared by legs, marks, effects and unresolved.
    _seq: int = 0
    #: Bumped by :func:`mark` so a wrapper can attribute intra-leg primitives
    #: (a focus fallback click, a set_text click tier) to the enclosing leg.
    #: Keyed by ownership: an auxiliary focus grab inside a primary leg stays
    #: auxiliary.
    #: Marks are stamped with the leg index current when they were made, so
    #: that ONE slicing rule - "belongs to this slice if its index is at or
    #: after the baseline" - governs legs, effects, unresolved records and
    #: marks alike. Plain integer counters could not answer that question:
    #: a nested slice (fill_form's second field) read the first field's
    #: undrained mark and published a YES for a suboperation that never
    #: reached a primitive.
    _marks: list[tuple[int, str]] = field(default_factory=list)
    _unknown_marks: list[tuple[int, str]] = field(default_factory=list)
    #: Effect summaries recorded against the requested mutation, in order.
    _effects: list[tuple[int, str]] = field(default_factory=list)
    #: Unresolved side effects recorded explicitly (index, reason).
    _unresolved: list[tuple[int, str]] = field(default_factory=list)

    # -- recording ---------------------------------------------------------
    def _next_seq(self) -> int:
        """The canonical slice coordinate, shared by every kind of fact.

        Leg COUNT cannot serve: a suboperation that records only bare marks
        advances no leg, so a later baseline taken as `len(legs)` sat at the
        same coordinate as the earlier one and inherited its marks. One
        monotonic sequence, bumped by every recorded fact, makes "belongs to
        this slice" mean the same thing for legs, marks, effects and
        unresolved records alike.
        """
        self._seq += 1
        return self._seq

    def record(self, leg: DispatchLeg) -> None:
        self._leg_seq.append(self._next_seq())
        self.legs.append(leg)

    def mark(self, ownership: str = PRIMARY) -> None:
        """A primitive was invoked. Monotone; never cleared mid-request."""
        self._marks.append((self._next_seq(), ownership))

    def mark_unknown(self, ownership: str = PRIMARY) -> None:
        """A primitive may or may not have been invoked (transport loss)."""
        self._unknown_marks.append((self._next_seq(), ownership))

    def take_marks(self, ownership: Optional[str] = None) -> tuple[int, int]:
        """Read and drain the intra-leg marks, returning ``(sure, unsure)``.

        ``ownership=None`` drains every scope, for a wrapper that owns the
        whole leg; a specific ownership leaves the other scope's marks
        intact so they can be attributed separately.
        """
        names = _OWNERSHIPS if ownership is None else (ownership,)
        sure, unsure = self.peek_marks(ownership)
        self._marks = [row for row in self._marks if row[1] not in names]
        self._unknown_marks = [
            row for row in self._unknown_marks if row[1] not in names
        ]
        return sure, unsure

    def fold_marks_into_legs(
        self, ownership: str, *, method: str, detail: Optional[str] = None
    ) -> int:
        """Re-file this ownership's pending marks as legs, keeping their place.

        A wrapper that finds marks made BEFORE it began must not discard
        them - they are real invocations - but it must not re-date them
        either. ``record`` stamps a FRESH coordinate, so draining the
        request-global marks and re-filing them here moved an earlier
        field's primitive forward past a later slice's baseline, and that
        slice published an invocation that never happened inside it. The
        original coordinate is preserved, so the one slicing rule - "at or
        after the baseline" - keeps answering the same question for marks
        and for the legs they become.

        Returns the number of legs recorded.
        """
        pending = [
            (seq, YES) for seq, own in self._marks if own == ownership
        ] + [
            (seq, UNKNOWN) for seq, own in self._unknown_marks if own == ownership
        ]
        if not pending:
            return 0
        self._marks = [row for row in self._marks if row[1] != ownership]
        self._unknown_marks = [
            row for row in self._unknown_marks if row[1] != ownership
        ]
        for seq, verdict in sorted(pending):
            self._leg_seq.append(seq)
            self.legs.append(
                DispatchLeg(
                    method=method,
                    dispatched=verdict,
                    ownership=ownership,
                    detail=detail,
                )
            )
        return len(pending)

    def has_measurements(self, since: int = 0) -> bool:
        """Whether anything at all was MEASURED in this slice.

        An all-NO snapshot is ambiguous on its own: it is what an
        instrumented route that reached no primitive publishes, and equally
        what an uninstrumented one publishes for a write it never recorded.
        A consumer promoting "primary NO" to a known zero effect must be
        able to tell those apart, so this reports whether any leg, mark,
        effect or unresolved record exists to have made the NO a finding.
        """
        if any(seq > since for seq in self._leg_seq):
            return True
        if any(seq > since for seq, _ in self._marks):
            return True
        if any(seq > since for seq, _ in self._unknown_marks):
            return True
        if any(seq > since for seq, _ in self._effects):
            return True
        return any(seq > since for seq, _ in self._unresolved)


    def peek_marks(
        self, ownership: Optional[str] = None, since: int = 0
    ) -> tuple[int, int]:
        """Read the intra-leg marks in a slice without draining them."""
        names = _OWNERSHIPS if ownership is None else (ownership,)
        return (
            sum(1 for index, own in self._marks if own in names and index > since),
            sum(
                1
                for index, own in self._unknown_marks
                if own in names and index > since
            ),
        )

    def record_effect(self, effect: str, *, unresolved: Optional[bool] = None) -> None:
        """Record the requested mutation's effect summary.

        Called from the site that knows what the requested mutation did - the
        attempt's own postcondition - never inferred here from a status label.
        """
        if effect in _EFFECTS:
            self._effects.append((self._next_seq(), effect))
        if unresolved or (unresolved is None and effect == "unknown"):
            self._unresolved.append((self._next_seq(), f"effect:{effect}"))

    def record_unresolved(self, reason: str) -> None:
        """Record that some relevant leg left an unresolvable side effect."""
        self._unresolved.append((self._next_seq(), reason))

    def merge(
        self,
        dispatched: Optional[bool],
        *,
        method: str,
        origin: str,
        ownership: str = PRIMARY,
        effect: Optional[str] = None,
    ) -> None:
        """Join a mark that crossed a process/thread boundary.

        Used for the AT-SPI worker and the federated companion, where a
        ContextVar cannot carry the fact and the reply must.
        """
        self.record(
            DispatchLeg(
                method=method,
                dispatched=dispatched,
                origin=origin,
                ownership=ownership,
                effect=effect,
            )
        )

    def merge_evidence(
        self,
        evidence: ExecutionEvidence,
        *,
        method: str,
        origin: str,
        ownership: Optional[str] = None,
    ) -> None:
        """Join a whole scoped snapshot from across a boundary.

        Ownership COMPOSES rather than being copied. A remote boundary calls
        the operation it was asked to perform its "primary" - that is true
        in its own frame, and false in ours whenever we asked for it on
        another request's behalf: the AT-SPI worker's `press_key` is primary
        to the worker and AUXILIARY to an `act` that invoked it through
        `recover`. So the remote primary is filed under the CALLER's
        ownership, and a remote auxiliary is auxiliary here too - support
        activity cannot become a requested mutation by crossing a wire.

        Both scopes are recorded as their own legs so neither can mask the
        other, and the remote effect facts are joined into this scope's.
        """
        owner = ownership or _OWNER.get()
        self.record(
            DispatchLeg(
                method=method,
                dispatched=evidence.primary,
                origin=origin,
                ownership=owner,
                effect=evidence.effect if owner == PRIMARY else None,
            )
        )
        if evidence.auxiliary is not NO:
            self.record(
                DispatchLeg(
                    method=method,
                    dispatched=evidence.auxiliary,
                    origin=origin,
                    ownership=AUXILIARY,
                )
            )
        if evidence.effect is not None and owner == PRIMARY:
            # A remote effect summary describes the remote's own requested
            # operation. It is this request's requested-mutation effect only
            # when we asked for it as our own mutation.
            self._effects.append((self._next_seq(), evidence.effect))
        if evidence.unresolved_effects:
            self._unresolved.append((self._next_seq(), f"{origin}:remote"))

    # -- verdict -----------------------------------------------------------
    def verdict(
        self, since: int = 0, ownership: Optional[str] = None
    ) -> Optional[bool]:
        """NO / YES / UNKNOWN over the legs recorded from ``since`` onward.

        ``since`` slices one retry attempt out of the request so an attempt
        reports its own evidence, while the request-final projection reports
        the whole scope. ``ownership`` restricts the slice to one scope;
        ``None`` is the request-wide existential fact.
        """
        window = [
            leg
            for seq, leg in zip(self._leg_seq, self.legs)
            if seq > since
        ]
        if ownership is not None:
            window = [leg for leg in window if leg.ownership == ownership]
        if any(leg.dispatched is YES for leg in window):
            return YES
        if any(leg.dispatched is UNKNOWN for leg in window):
            return UNKNOWN
        return NO

    def effect(self, since: int = 0) -> Optional[str]:
        """The requested mutation's effect summary over the slice."""
        result: Optional[str] = None
        for index, effect in self._effects:
            if index > since:
                result = _merge_effect(result, effect)
        return result

    def has_unresolved(self, since: int = 0) -> bool:
        """Whether any relevant leg in the slice left an unresolved effect.

        An UNKNOWN invocation is an unresolved effect however it was
        recorded. A leg carrying ``dispatched=UNKNOWN`` says so through
        ``DispatchLeg.unresolved``; a bare mark must say the same, or the
        identical uncertainty would block a retry through one representation
        and silently permit it through the other.
        """
        if any(index > since for index, _ in self._unresolved):
            return True
        if self.peek_marks(since=since)[1]:
            return True
        return any(
            leg.unresolved
            for seq, leg in zip(self._leg_seq, self.legs)
            if seq > since
        )

    def _counter_verdict(self, ownership: str, since: int = 0) -> Optional[bool]:
        """The tri-state held by the intra-leg marks for one ownership."""
        sure, unsure = self.peek_marks(ownership, since=since)
        if sure:
            return YES
        if unsure:
            return UNKNOWN
        return NO

    def evidence(self, since: int = 0) -> ExecutionEvidence:
        """The four scoped facts for the slice, as an immutable snapshot.

        Marks are folded in, not just legs. A backend marks its own
        primitives through :func:`mark`, but a wrapper that drains marks
        into a leg does not exist everywhere - not inside the AT-SPI worker
        process, a compositor route or an activation helper. Reading legs
        alone reported a real primitive as a known NO in exactly those
        places.

        Both sources obey the SAME slice: a mark made before this baseline
        belongs to an earlier suboperation, and letting it answer for this
        one published invocations that never happened here.
        """
        return ExecutionEvidence(
            primary=merge_verdict(
                self.verdict(since=since, ownership=PRIMARY),
                self._counter_verdict(PRIMARY, since=since),
            ),
            auxiliary=merge_verdict(
                self.verdict(since=since, ownership=AUXILIARY),
                self._counter_verdict(AUXILIARY, since=since),
            ),
            effect=self.effect(since=since),
            unresolved_effects=self.has_unresolved(since=since),
        )

    def provenance(self, since: int = 0, limit: int = 32) -> list[dict[str, Any]]:
        """Bounded per-leg rows, for diagnosis. Never the basis of a verdict."""
        return [
            leg.to_dict()
            for seq, leg in zip(self._leg_seq, self.legs)
            if seq > since
        ][-limit:]

    def __len__(self) -> int:
        """The current slice coordinate.

        Every ``baseline = len(scope)`` call site means "everything recorded
        from here on", so this must advance for ANY recorded fact, not only
        for legs.
        """
        return self._seq


_SCOPE: contextvars.ContextVar[Optional[DispatchScope]] = contextvars.ContextVar(
    "vtcu_dispatch_scope", default=None
)
#: The ownership new marks are filed under. Set by the call site, never by
#: status: :func:`auxiliary_scope` flips it for a helper that does not know
#: why it was called.
_OWNER: contextvars.ContextVar[str] = contextvars.ContextVar(
    "vtcu_dispatch_owner", default=PRIMARY
)
_CONFIRM_UNTIL: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar(
    "vtcu_confirm_until_monotonic", default=None
)


@contextlib.contextmanager
def confirmation_budget(deadline: Optional[float]) -> Iterator[None]:
    """Carry an executor's monotonic deadline to the native confirmation wait."""
    if deadline is None:
        yield
        return
    prior = _CONFIRM_UNTIL.get()
    token = _CONFIRM_UNTIL.set(deadline if prior is None else min(prior, deadline))
    try:
        yield
    finally:
        _CONFIRM_UNTIL.reset(token)


def confirmation_horizon(grant_horizon_ns: int) -> int:
    """A local operation budget can shorten a grant, never extend it."""
    until = _CONFIRM_UNTIL.get()
    if until is not None and until < grant_horizon_ns / 1_000_000_000:
        return min(grant_horizon_ns, int(until * 1_000_000_000))
    return grant_horizon_ns


def current_scope() -> Optional[DispatchScope]:
    """The ambient scope, or ``None`` outside any mutating request.

    Returning ``None`` is deliberate: a bare backend call made by a diagnostic
    or a test records nothing rather than inventing a request.
    """
    return _SCOPE.get()


def current_ownership() -> str:
    """The ownership newly recorded primitives are attributed to."""
    return _OWNER.get()


def current_evidence(since: int = 0) -> ExecutionEvidence:
    """The ambient scope's snapshot, or the empty snapshot outside a request."""
    scope = _SCOPE.get()
    if scope is None:
        return EMPTY_EVIDENCE
    return scope.evidence(since=since)


@contextlib.contextmanager
def auxiliary_scope() -> Iterator[None]:
    """Attribute everything recorded inside to AUXILIARY.

    For preparation/recovery/support activity run on the request's behalf:
    a recovery Escape, a preparation scroll, a focus grab, an attach-time
    activation. Nested primitives keep this ownership rather than becoming
    anonymous legs in one undifferentiated accumulator, so a primary refusal
    stays a refusal and the recovery keystroke stays visible.
    """
    token = _OWNER.set(AUXILIARY)
    try:
        yield
    finally:
        _OWNER.reset(token)


@contextlib.contextmanager
def primary_scope() -> Iterator[None]:
    """Attribute everything recorded inside to PRIMARY.

    Needed where a requested mutation is performed *inside* an auxiliary
    helper's call tree and must not inherit its ownership.
    """
    token = _OWNER.set(PRIMARY)
    try:
        yield
    finally:
        _OWNER.reset(token)


def mark(detail: Optional[str] = None, *, ownership: Optional[str] = None) -> None:
    """Record that an action-directed platform primitive was just invoked."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.mark(ownership or _OWNER.get())


def mark_unknown(
    detail: Optional[str] = None, *, ownership: Optional[str] = None
) -> None:
    """Record that a primitive may have been invoked but cannot be confirmed."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.mark_unknown(ownership or _OWNER.get())


def mark_auxiliary(detail: Optional[str] = None) -> None:
    """Record an auxiliary primitive invocation, whatever the ambient owner."""
    mark(detail, ownership=AUXILIARY)


def mark_auxiliary_unknown(detail: Optional[str] = None) -> None:
    """Record an unestablished auxiliary invocation, whatever the owner."""
    mark_unknown(detail, ownership=AUXILIARY)


def record_effect(effect: str, *, unresolved: Optional[bool] = None) -> None:
    """Record the requested mutation's effect summary on the ambient scope."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.record_effect(effect, unresolved=unresolved)


def record_unresolved(reason: str) -> None:
    """Record an unresolved side effect on the ambient scope."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.record_unresolved(reason)


def merge_marks(
    dispatched: Optional[bool],
    *,
    method: str,
    origin: str,
    ownership: Optional[str] = None,
    effect: Optional[str] = None,
) -> None:
    """Join a cross-boundary dispatch mark into the ambient scope, if any."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.merge(
            dispatched,
            method=method,
            origin=origin,
            ownership=ownership or _OWNER.get(),
            effect=effect,
        )


def merge_evidence(
    evidence: Optional[ExecutionEvidence], *, method: str, origin: str
) -> None:
    """Join a cross-boundary scoped snapshot into the ambient scope, if any."""
    if evidence is None:
        return
    scope = _SCOPE.get()
    if scope is not None:
        scope.merge_evidence(evidence, method=method, origin=origin)


class request_scope:
    """Join-or-create the request scope, with honest token discipline.

    Nested public commands (``act`` -> ``recover``, ``fill_form`` -> ``type``)
    REUSE the ambient scope so one MCP request is one scope. Only the creator
    holds a token and only the creator resets it; a joiner resetting a token it
    did not set would tear the scope down under its own caller, which is why
    ``_token`` is ``None`` for joiners.
    """

    __slots__ = ("scope", "_token", "created")

    def __init__(self) -> None:
        self.scope: DispatchScope
        self._token: Optional[contextvars.Token[Optional[DispatchScope]]] = None
        self.created = False

    def __enter__(self) -> DispatchScope:
        existing = _SCOPE.get()
        if existing is not None:
            self.scope = existing
            return self.scope
        self.scope = DispatchScope()
        self._token = _SCOPE.set(self.scope)
        self.created = True
        return self.scope

    def __exit__(self, exc_type, exc, tb) -> bool:
        # Reset in every path - normal return, exception, and cancellation -
        # so a torn-down request can never leak evidence into the next one.
        if self._token is not None:
            _SCOPE.reset(self._token)
            self._token = None
        return False


def in_dispatch_scope(func):
    """Run a public mutating command inside the request scope.

    Join-or-create, so nested commands (``act`` -> ``recover``,
    ``fill_form`` -> ``type``) share one scope and one MCP request keeps one
    answer. The scope is reset in ``finally`` on every path - return,
    exception and cancellation - so evidence cannot leak into the next
    request.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        with request_scope():
            return func(*args, **kwargs)

    return wrapper


def publish_execution(
    result: Any, evidence: ExecutionEvidence, *, force: bool = False
) -> Any:
    """Write the scoped facts and the existential fact onto a result dict.

    The result may ALREADY carry authoritative evidence: a daemon or
    compositor reply measured its facts in another process and they crossed
    the wire on this very payload, where no local scope ever saw them. So
    this joins rather than assigns - the local snapshot is one more witness,
    never the whole truth - and an empty local scope can therefore not
    clobber a remote YES or UNKNOWN.

    Absence of ``dispatched`` is left alone for a genuine, wholly empty NO:
    pre-dispatch refusals (popup guards, stale handles, replay tokens)
    legitimately carry no key, and the contract already reads a missing key as
    NO, so no artificial record is minted. Anything measured - a YES, an
    UNKNOWN, a recorded effect, an unresolved leg - is published, because a
    consumer must never have to reconstruct a scoped fact from an outcome
    label.
    """
    if not isinstance(result, dict):
        return result
    evidence = evidence.merged(evidence_on(result))
    existential = merge_verdict(result.get("dispatched", NO), evidence.dispatched)
    if evidence.is_empty() and existential is NO and not force:
        if "dispatched" in result:
            result["dispatched"] = existential
        return result
    result["dispatched"] = existential
    # Derived retry fields are recomputed by `to_dict` from the MERGED
    # evidence, never copied from whichever side arrived first.
    result["execution"] = evidence.to_dict()
    return result


def evidence_on(result: Any) -> ExecutionEvidence:
    """Authoritative evidence already present on a result payload.

    The only witness for an out-of-process lane. `execution` is preferred
    because it carries the nested primary/auxiliary/effect/unresolved state;
    a bare `dispatched` is the older shape and is read as a request-wide
    existential fact, which is the most that value ever meant. A known NO
    adds nothing and is not minted into a record.
    """
    if not isinstance(result, Mapping):
        return EMPTY_EVIDENCE
    recovered = ExecutionEvidence.from_dict(result.get("execution"))
    if recovered is not None:
        return recovered
    existing = result.get("dispatched", NO)
    if existing is YES or existing is UNKNOWN:
        return ExecutionEvidence(
            primary=existing, unresolved_effects=existing is UNKNOWN
        )
    return EMPTY_EVIDENCE


def publishes_dispatch_verdict(func):
    """Publish the scoped execution evidence on a command's own final result.

    The returned result must not depend on some inner attempt having happened
    to write the field: composite commands (``type``, ``fill_form``,
    ``recover``, ``scroll_into_view``) assemble their answer above the attempt
    layer, and an assembly that drops an earlier leg's evidence publishes a
    confident NO over a desktop that was really touched.

    The slice starts at entry, so this reports the work of the command it
    decorates and never inherits an earlier sibling's verdict.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        scope = _SCOPE.get()
        baseline = len(scope) if scope is not None else 0
        try:
            result = func(*args, **kwargs)
        except BaseException as exc:
            scope = _SCOPE.get()
            if scope is not None:
                # Execution evidence must survive an exception raised AFTER
                # platform activity: the snapshot rides the exception through
                # command unwind, typed client error, MCP error projection and
                # the durable journal, so none of them can say NO over a
                # desktop this attempt really touched.
                attach_execution_evidence(exc, scope.evidence(since=baseline))
            raise
        scope = _SCOPE.get()
        if scope is None or not isinstance(result, dict):
            return result
        return publish_execution(result, scope.evidence(since=baseline))

    return wrapper


def attach_execution_evidence(exc: BaseException, evidence: ExecutionEvidence) -> None:
    """Attach an immutable evidence snapshot to an in-flight exception.

    The smallest mechanism that already crosses every boundary an exception
    crosses: the exception object itself, which the CLI, the session and the
    journal already interrogate for ``dispatched``. Both attributes are set so
    the existing request-wide readers keep working unchanged while scoped
    consumers read ``execution_evidence``. Monotone: re-attaching at an outer
    frame joins rather than replaces, so an inner frame's YES survives an outer
    frame that measured nothing.
    """
    existing = getattr(exc, "execution_evidence", None)
    if isinstance(existing, ExecutionEvidence):
        evidence = existing.merged(evidence)
    try:
        object.__setattr__(exc, "execution_evidence", evidence)
        object.__setattr__(exc, "dispatched", evidence.dispatched)
    except Exception:  # pragma: no cover - exotic exception types
        pass


def execution_evidence_of(exc: BaseException) -> Optional[ExecutionEvidence]:
    """The snapshot an exception carries, rebuilt from ``dispatched`` if not.

    A legacy raiser that only set ``dispatched`` still yields a usable
    snapshot: its value is the existential fact, so it is reported as a
    request-wide UNKNOWN/YES rather than being discarded into NO.
    """
    evidence = getattr(exc, "execution_evidence", None)
    if isinstance(evidence, ExecutionEvidence):
        return evidence
    if hasattr(exc, "dispatched"):
        value = getattr(exc, "dispatched")
        if value is True or value is None:
            # The legacy fact is existential only. Attribute it to PRIMARY,
            # which is the conservative reading: it keeps a blind retry
            # prohibited instead of granting permission the raiser never gave.
            return ExecutionEvidence(
                primary=_tri(value) if value is not None else UNKNOWN,
                unresolved_effects=value is None,
            )
    return None


def begin_request_scope() -> tuple[DispatchScope, Any]:
    """Enter a request scope without a ``with`` block.

    For serve loops whose request body is already a ``try``/``except``: the
    context-manager form would demand re-indenting the whole handler, and a
    silent re-indent of a transport loop is a worse risk than two explicit
    calls. Callers MUST pair this with :func:`end_request_scope` in a
    ``finally``.
    """
    scope = DispatchScope()
    return scope, _SCOPE.set(scope)


def end_request_scope(token: Any) -> None:
    """Leave a scope entered by :func:`begin_request_scope`."""
    _SCOPE.reset(token)
