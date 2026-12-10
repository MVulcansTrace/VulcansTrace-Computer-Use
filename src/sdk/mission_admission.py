"""Mission admission: one executor per mission context, and no new mission
over an unresolved one.

Admission used to be read from a display cache. The router asked
``MissionRunner.status()`` for the *selected* run and refused a new mission
only when that run's ``mission_outcome`` said ``unknown``. A persistence
failure after a real effect left the cache at an older ``running`` snapshot,
so the next mission was admitted and wrote again; a fresh process
selected nothing, and a named status read moved the selector in either
direction; and nothing stopped two executors - two new missions, or a
resume settling a run its original executor was still driving - from
overlapping in one checkpoint root.

The lifecycle contract has three rules:

D1  The exclusion domain is one logical mission context: a configured
    checkpoint root, shared by every participating process that names it,
    or - for a runner without a root - that runner's process-local context.
    Nothing is host-global, and no protection is assumed across roots.
D2  Active ownership, unresolved execution, failed persistence and
    unreconciled durable in-flight state exclude competing new missions.
    Authorized recovery runs under exclusive ownership. Exclusion is
    released only by validated durable resolution or an explicit, auditable
    decision-owner disposition; uncertainty is never erased to admit work.
D3  Admission, recovery preflight, ownership reservation and lifecycle
    transitions are coordinated before any governed effect, and process
    death does not silently clear durable uncertainty.

D2's "unresolved execution" covers settled steps too (conservative
containment): relevant retained unresolved-effect evidence
remains an admission blocker regardless of the requested mutation's
settlement; a resolution must be supported by evidence covering the
specific uncertainty; and where the existing records cannot tell a
legitimate reconciliation from independently unresolved execution, the hold
stays until validated resolution or an authorized disposition. The records
cannot tell them apart today, so this is a hold, not a selective settlement.

A historical recovery is read the same conservative way: a recovery
must not acquire retry or admission authority merely because an older
projection omitted execution evidence. Trustworthy, exactly bound retained
evidence is read by the existing rules; where the retained records cannot
show what the step's child journal recorded - a recovery persisted before
journal answers were bound to the step (``_journal_recovery``), or an
error row whose own ``execution`` an earlier reconciliation never carried
(``_error_row_evidence_not_retained``) - uncertainty is preserved and both
deciders, resume's retry rule and admission, fail closed.

A composite step's
child execution uncertainty is kept apart from the diagnostic reason its
completion was declined for. Each child row of a
``vtcu.cross_os_mission_composite_completion/2`` binding keeps its own
effect, and a frame no one could state keeps an unknown classification,
never a read; admission holds on any row that may be a mutation and was left
unresolved, monotonically across children, logical receipts, attempts, task
and cleanup (``_composite_records_unresolved``). Historical ``/1`` records
are read unchanged; a ``/1`` binding that declined its completion is
ambiguous - it cannot show what its first reason masked - and holds.

This module holds what is not the runner's step loop: the domain lease
(D3), the lifecycle classification of one run's state (D2), the durable
reconstruction of a checkpoint root's admission facts (D1, D2), and the
decision-owner disposition record (the D2 release). None of it is an
operation grant, a retry license or a reconciliation. A disposition
releases one run's hold on new missions for the exact evidence it names and
changes nothing about that run: its outcome, its uncertainty, and the
resume and retry rules that govern it stay what they were.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

try:  # The durable lease is an advisory exclusive flock on a file in the root.
    import fcntl
except ImportError:  # pragma: no cover - federated missions run on POSIX hosts
    fcntl = None  # type: ignore[assignment]

from ..platform.dispatch_scope import ExecutionEvidence, evidence_on
from .mission_checkpoint import (
    COMPOSITE_COMPLETION_ROUTES,
    MISSION_COMPOSITE_COMPLETION_SCHEMA,
    MISSION_COMPOSITE_COMPLETION_V1_SCHEMA,
    MissionCheckpointError,
    MissionCheckpointJournal,
    composite_child_unresolved,
    composite_children_error,
)

MISSION_ADMISSION_SCHEMA = "vtcu.mission_admission/1"
MISSION_DISPOSITION_SCHEMA = "vtcu.mission_admission_disposition/1"
MISSION_RUN_EVIDENCE_SCHEMA = "vtcu.mission_run_evidence/1"

#: The file every participating process locks to own a checkpoint root.
DOMAIN_LEASE_FILE = "mission-domain.lock"
#: Where decision-owner dispositions live: beside run directories, never in
#: one, so a disposition is no part of any run's evidence or proof bundle.
DISPOSITIONS_DIRECTORY = "admission-dispositions"
#: What a disposition releases - and the only thing it releases.
DISPOSITION_RELEASES = "new_mission_admission"

LIFECYCLE_IN_FLIGHT = "in_flight"
LIFECYCLE_INTERRUPTED = "interrupted"
LIFECYCLE_UNCERTAIN = "uncertain"
LIFECYCLE_UNREADABLE = "unreadable"
LIFECYCLE_PAUSED = "paused"
LIFECYCLE_COMPLETED = "completed"

#: Lifecycles that hold their mission context against a new mission.
BLOCKING_LIFECYCLES = frozenset(
    {
        LIFECYCLE_IN_FLIGHT,
        LIFECYCLE_INTERRUPTED,
        LIFECYCLE_UNCERTAIN,
        LIFECYCLE_UNREADABLE,
    }
)

_UNCERTAIN_OUTCOMES = frozenset({"unknown", "ambiguous"})
#: Retry-safety blockers (``platform/dispatch_scope.retry_safety``) that
#: positively record an unresolved effect: an unknown invocation, an unknown
#: requested-mutation effect, or a leg whose side effect was left unresolved.
_UNRESOLVED_EFFECT_BLOCKERS = frozenset(
    {
        "primary_invocation_unknown",
        "requested_mutation_effect_unknown",
        "unresolved_effects",
    }
)
#: The blocker saying an invoked primitive's effect was never measured. It
#: records no unresolved side effect, only that the evidence does not itself
#: establish the requested mutation's effect.
_UNMEASURED_BLOCKER = "requested_mutation_effect_unmeasured"
#: The one blocker a fresh target revalidation discharges before a retry -
#: ``MissionRunner._REVALIDATION_BLOCKERS``, which resume applies.
_REVALIDATION_BLOCKERS = frozenset({"revalidate_target_after_auxiliary_activity"})
#: Requested-mutation effects a receipt can state as known.
_KNOWN_EFFECTS = frozenset({"applied", "not_applied"})
#: Every requested-mutation effect the evidence contract publishes.
_EFFECTS = frozenset({"applied", "not_applied", "unknown"})
#: Step outcomes whose receipt itself establishes the requested effect.
_ESTABLISHED_OUTCOMES = frozenset({"verified", "applied"})
#: The runner's composite-completion decline for a mutating child that did
#: not answer, or whose own answer left its effect unresolved
#: (``mission._completion_children``).
_COMPOSITE_UNRESOLVED_REASON = "mutating_child_unresolved"
#: The one decline reason that records no unresolved effect itself - a frame
#: no one could state - so a ``/2`` binding declined for it is read from its
#: rows alone.
_COMPOSITE_IDENTITY_REASON = "child_identity_unavailable"
_RUN_DIRECTORY_RE = re.compile(r"^run-[0-9a-f]{64}$")
_CHECKPOINT_FILE_RE = re.compile(r"^checkpoint-\d{8}\.json$")
_STEP_FILE_RE = re.compile(r"^step-\d{8}-[0-9a-f]{16}\.json$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DECIDED_BY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
_MAX_REASON_CHARS = 500
_MAX_RECORD_BYTES = 1 << 20
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DISPOSITION_KEYS = frozenset(
    {
        "schema",
        "run_directory",
        "run_id",
        "evidence_sha256",
        "lifecycle",
        "mission_outcome",
        "checkpoint",
        "releases",
        "decided_by",
        "reason",
        "recorded_at",
    }
)


class MissionAdmissionError(ValueError):
    """A typed refusal decided before any governed effect.

    ``mission_executor_active``: another executor owns the mission context.
    ``unresolved_mission_uncertainty``: the context holds an unresolved run.
    ``mission_domain_unavailable``: the context cannot be owned or read, so
    nothing is admitted. The disposition record refuses with its own codes
    (``run_not_found``, ``run_not_blocking``, ``evidence_drift``, ...)."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": str(self), **copy.deepcopy(self.details)}


# -- lifecycle ------------------------------------------------------------


def mission_lifecycle(
    state: Mapping[str, Any],
    inflight: Optional[Mapping[str, Any]] = None,
) -> str:
    """One run's admission lifecycle, from its own state and in-flight record.

    ``in_flight``: a step was prepared - perhaps dispatched, perhaps
    completed by a composite record - and no receipt has settled it.
    ``uncertain``: an outcome, or a logical step receipt, is ``unknown`` or
    ``ambiguous``, or the execution evidence the run retains leaves an
    effect unresolved, whatever label its step was settled with
    (``_carries_unresolved_execution``). ``completed``: the run finished
    without uncertainty, whether or not its proof bundle is sealed yet
    (sealing is evidence-only and dispatches nothing). ``paused``: the
    certainty contract's exact ``not_applied`` stop, whose retry its own
    evidence permits. Anything else - a ``running`` head that no executor is
    advancing, a status this runner never writes - is ``interrupted``.
    Precedence is that order, so a ``running`` head that already carries an
    unknown receipt is ``uncertain``, not resumable."""

    if inflight is not None:
        return LIFECYCLE_IN_FLIGHT
    if _carries_uncertainty(state) or _carries_unresolved_execution(state):
        return LIFECYCLE_UNCERTAIN
    status = state.get("status")
    if status == "completed":
        return LIFECYCLE_COMPLETED
    if status == "paused" and state.get("mission_outcome") == "not_applied":
        return LIFECYCLE_PAUSED
    return LIFECYCLE_INTERRUPTED


def _carries_uncertainty(state: Mapping[str, Any]) -> bool:
    for key in ("mission_outcome", "task_outcome", "cleanup_outcome"):
        if state.get(key) in _UNCERTAIN_OUTCOMES:
            return True
    for key in ("task_steps", "cleanup_steps"):
        for receipt in state.get(key) or ():
            if isinstance(receipt, Mapping) and receipt.get("outcome") in _UNCERTAIN_OUTCOMES:
                return True
    return False


def _carries_unresolved_execution(state: Mapping[str, Any]) -> bool:
    """Whether the execution evidence a run retains leaves an effect
    unresolved.

    Where measured execution evidence exists it is the only source of the
    scoped facts (``platform/dispatch_scope.py``): no outcome label says
    anything about an unknown invocation, an unmeasured effect or an
    unresolved auxiliary leg. Three readings hold a run:

    - D2-S:
      every step receipt the run retains - each logical receipt and each
      earlier attempt, in the task and cleanup phases - holds when one of
      its designated sources positively records an unresolved effect
      (``_records_unresolved_effect``), whatever its label. A ``verified``
      or ``applied`` settlement establishes the requested mutation's own
      effect and resolves no other uncertainty: a lost acknowledgement the
      session proved applied by its postcondition (``reconciled_applied``)
      keeps its unknown invocation and unresolved effects, and its receipt
      cannot be told apart from the same receipt beside an independently
      unresolved auxiliary effect, so both hold until validated durable
      resolution or a decision-owner disposition releases the run.
    - A logical receipt whose own record does not establish its effect
      (``_effect_established``) holds when its ``execution`` states an
      invoked primary whose effect nothing measured.
    - The ``not_applied`` receipt a resume would retry holds exactly
      when ``MissionRunner._consume_retry_safety`` refuses to redispatch it -
      both read the same evidence (``retry_execution_evidence``: its own, or
      for a recovered step its bound child-journal attempts') - so no
      run both refuses its recovery on its evidence and admits a new mission
      over it.

    None of this changes a receipt, a label, a retry rule or the run's own
    continuation. A receipt the runner settled from an answer it received
    and that retains no execution evidence at all (a historical checkpoint)
    keeps the label-only reading, as resume does: no evidence that was never
    recorded is read as resolved, or as unresolved. A step recovered from
    its child's journal is different: its evidence was recorded, in the
    journal, and the recovery retains it only as its reconciliation carried
    it. A retained answer that cannot show what the journal recorded - no
    exact binding (``_journal_recovery`` without F-RID), or an error row
    whose own ``execution`` is absent (``_error_row_evidence_not_retained``)
    - is evidence that cannot be read, never a clean record."""

    for key in ("task_steps", "cleanup_steps"):
        for receipt in _receipts(state, key):
            if _records_unresolved_effect(receipt) or _leaves_effect_unmeasured(receipt):
                return True
    for key in ("task_attempts", "cleanup_attempts"):
        for receipt in _receipts(state, key):
            if _records_unresolved_effect(receipt):
                return True
    pending = _resume_pointer_receipt(state)
    return pending is not None and _forbids_retry(pending)


def _receipts(state: Mapping[str, Any], key: str) -> List[Mapping[str, Any]]:
    receipts = state.get(key)
    if not isinstance(receipts, list):
        return []
    return [receipt for receipt in receipts if isinstance(receipt, Mapping)]


def _records_unresolved_effect(receipt: Mapping[str, Any]) -> bool:
    """Whether one step receipt positively records an unresolved effect in
    one of its designated sources:

    - its own measured ``execution`` object;
    - for a step recovered from its child's journal, each attempt of
      that journal, when the recovery bound it to the exact child request
      the step forwards - recovery keeps that evidence nested and writes no
      ``execution`` of its own (``_journal_records_unresolved``); a recovery
      that retains no exact binding, or an error-row attempt whose own
      ``execution`` it does not retain, cannot be read;
    - for a composite step, the runner's completion binding: every child row
      it kept, whichever reason declined the completion
      (``_composite_records_unresolved``).

    A source that is present but cannot be read is never read as resolved."""

    own = receipt.get("execution")
    if own is not None and (
        not isinstance(own, Mapping) or _states_unresolved_effect(own)
    ):
        return True
    return _journal_records_unresolved(receipt) or _composite_records_unresolved(receipt)


def _states_unresolved_effect(execution: Mapping[str, Any]) -> bool:
    """Whether one measured ``execution`` object records an unresolved
    effect: ``unresolved_effects``, an unknown primary or auxiliary
    invocation (an UNKNOWN invocation is an unresolved effect however it was
    recorded - ``DispatchScope.has_unresolved``), an unknown requested-
    mutation effect, or a stated blocker naming one of them. These are the
    facts the composite-completion contract reads off an answered child
    (``federated_client._CompositeSends.send``). A known applied or
    not-applied effect, an unmeasured one and a revalidation requirement are
    not unresolved effects. A fact present but not readable as its typed
    value is never read as resolved."""

    blockers = _stated_blockers(execution)
    if blockers is None:
        return True
    unresolved = execution.get("unresolved_effects")
    primary = execution.get("primary")
    effect = primary.get("effect") if isinstance(primary, Mapping) else None
    return (
        unresolved is True
        or (unresolved is not None and not isinstance(unresolved, bool))
        or _invocation_unknown(primary)
        or _invocation_unknown(execution.get("auxiliary"))
        or effect == "unknown"
        or (effect is not None and effect not in _EFFECTS)
        or bool(blockers & _UNRESOLVED_EFFECT_BLOCKERS)
    )


def _invocation_unknown(scope: Any) -> bool:
    """A scoped invocation fact that is not a known YES or NO: UNKNOWN,
    absent (``ExecutionEvidence.from_dict`` reads a missing scope as
    UNKNOWN), or unreadable."""
    return not isinstance(scope, Mapping) or not isinstance(scope.get("dispatched"), bool)


def _journal_records_unresolved(receipt: Mapping[str, Any]) -> bool:
    """Whether a child-journal reconciliation bound to this step records an
    unresolved effect in one of its attempts.

    Recovery after a lost response (``MissionRunner._reconcile_inflight``)
    takes the step's outcome from the journal's certainty - which a known
    primary effect decides even beside an unresolved auxiliary leg
    (``RunJournalWriter.record_response`` and ``record_error``) - and
    retains every attempt's journalled execution evidence: a response's in
    its projection (``response_projection.execution``), and an error row's -
    journalled on the row itself, beside no response - as
    ``finished.execution`` (``reconcile_runjournal_request``). Either one
    recording an unresolved effect holds; neither clears the other. Only a
    journal answer that names the step's own request id, and whose every
    attempt names the exact child request the step forwards
    (``child_request_identity``), is this step's evidence; an
    unbound journal is about some other request, and its step is already
    ``unknown``. A bound attempt that was received and never finished left
    an effect nobody resolved.

    A recovered receipt that cannot show what its journal recorded holds as
    evidence that cannot be read: one that retains no exact binding - a
    recovery persisted earlier credited its label from an answer it
    never bound to the step - and a bound error-row attempt whose own
    ``execution`` the retained answer does not carry, which an answer from an earlier
    reconciliation never did whatever the row recorded."""

    identity = receipt.get("child_request_identity")
    if not isinstance(identity, Mapping) or identity.get("bound") is not True:
        return _journal_recovery(receipt)
    reconciliation = receipt.get("child_journal_reconciliation")
    attempts = (
        reconciliation.get("attempts") if isinstance(reconciliation, Mapping) else None
    )
    if (
        not isinstance(attempts, list)
        or not attempts
        or reconciliation.get("request_id") != receipt.get("request_id")
    ):
        return True  # a binding the journal answer does not support cannot be read
    for attempt in attempts:
        if (
            not isinstance(attempt, Mapping)
            or attempt.get("command") != identity.get("command")
            or attempt.get("request_sha256") != identity.get("request_sha256")
        ):
            return True  # an attempt the binding does not name cannot be read
        finished = attempt.get("finished")
        projection = finished.get("response_projection") if isinstance(finished, Mapping) else None
        if not isinstance(projection, Mapping) or _error_row_evidence_not_retained(finished):
            return True
        for execution in (projection.get("execution"), finished.get("execution")):
            if execution is not None and (
                not isinstance(execution, Mapping) or _states_unresolved_effect(execution)
            ):
                return True
    return False


def _composite_records_unresolved(receipt: Mapping[str, Any]) -> bool:
    """Whether a composite step's completion binding records a child whose
    effect the route left unresolved, or cannot show that none did.

    A ``/2`` binding keeps one row per child the route sent, each
    with its own effect, whatever reason - a diagnostic, first in send order
    - declined the completion: any row whose child may have requested a
    mutation (known, or ``mutation: null`` because no one could state its
    frame) and whose effect the route never resolved holds
    (``composite_child_unresolved``), and so does a decline for such a child
    (``mutating_child_unresolved``). A binding that published its completion
    is read from its rows; one declined only for a frame no one could state
    holds exactly when a row does; any other decline - a sends list the
    runner could not read keeps no rows - holds.

    A ``/1`` binding (written earlier) kept an answered child's own
    unresolved evidence only in the decline reason, where an earlier reason
    masked it, and recorded a frame no one could state as a read: one that
    published its completion is read from its rows by the rules it was
    written under; one that declined it cannot show what it masked and holds,
    until the decision owner's disposition. A binding no one can read -
    another schema, a row or field that is not what a writer records, no
    rows at all (a recovery whose record did not bind keeps none, and its
    step is ``unknown`` anyway) - holds: absent or unreadable evidence is
    never read as resolved."""

    if "composite_completion" not in receipt:
        return False
    binding = receipt["composite_completion"]
    if not isinstance(binding, Mapping) or binding.get("reason") == _COMPOSITE_UNRESOLVED_REASON:
        return True
    schema, published = binding.get("schema"), binding.get("published")
    route = binding.get("route")
    command = COMPOSITE_COMPLETION_ROUTES.get(route) if isinstance(route, str) else None
    children = binding.get("children")
    if command is None or not isinstance(children, list):
        return True
    if schema == MISSION_COMPOSITE_COMPLETION_SCHEMA and (
        published is True or (published is False and binding.get("reason") == _COMPOSITE_IDENTITY_REASON)
    ):
        return composite_children_error(
            children, schema=schema, command=command, published=published
        ) is not None or any(composite_child_unresolved(child) for child in children)
    if schema == MISSION_COMPOSITE_COMPLETION_V1_SCHEMA and published is True:
        return composite_children_error(
            children, schema=schema, command=command, published=True
        ) is not None
    return True


def _leaves_effect_unmeasured(receipt: Mapping[str, Any]) -> bool:
    """R-1: a receipt whose own record does not establish its effect, beside
    its own evidence that the requested mutation's primitive was invoked and
    nothing measured what it did. That gap is about the requested effect
    alone, which a settled label establishes."""

    execution = receipt.get("execution")
    if not isinstance(execution, Mapping) or _effect_established(receipt):
        return False
    invoked, effect = _requested_mutation(execution)
    blockers = _stated_blockers(execution) or frozenset()
    return (invoked is True and effect not in _KNOWN_EFFECTS) or _UNMEASURED_BLOCKER in blockers


def retry_execution_evidence(receipt: Mapping[str, Any]) -> Optional[List[Mapping[str, Any]]]:
    """The execution evidence a retry of this step receipt is decided from,
    read once for both deciders - ``MissionRunner._consume_retry_safety``,
    which applies the rule before a resume redispatches the step, and its
    resume-pointer mirror ``_forbids_retry`` - or ``None`` when evidence
    bound to the step cannot be read, which forbids the retry.

    - The receipt's own ``execution`` object, when it is one: what the runner
      recorded for a dispatch it saw answered. A receipt's own value that is
      not an object is read as absent, as resume always has.
    - For a step recovered from its child's journal after a lost response
      (``MissionRunner._reconcile_inflight``), which writes no ``execution``
      of its own: what every attempt of that journal recorded, when the
      recovery bound the journal to the exact child request the step
      forwards (``child_request_identity.bound``) - a response's
      projected ``execution`` (or, for a response that published none, its
      bare dispatch fact, read as the runner reads a response:
      ``evidence_on``) and an error row's own ``execution``
      (``finished.execution``). That is the object a live receipt for
      the same answer carries, so one rule decides a recovered step and a
      live one. Only the record a writer of execution evidence
      produces - the canonical serialization of the four measured facts
      (``_is_execution_record``) - can be read; any other value bound to the
      step, and a binding its journal answer does not support (another
      request id, no attempt, an attempt naming another command or digest,
      or one never finished), cannot permit a retry.
    - A step recovered from its child's journal whose retained answer cannot
      show what that journal recorded cannot permit a retry either, however
      it is labelled: a recovery that retains no exact binding (persisted
      by an earlier build, which credited the journal's label from an answer
      it never bound to the step; ``_journal_recovery``), and a bound attempt
      journalled as an error row whose own ``execution`` the answer does not
      carry (``_error_row_evidence_not_retained``) - an earlier
      reconciliation never carried it, whatever the row recorded, and nothing
      in the retained answer says which reconciliation produced it.

    An unbound journal answer is never this step's evidence (in production
    its step is ``unknown``), and evidence that was never recorded is read as
    neither resolved nor unresolved: a receipt the runner settled from an
    answer it received that retains none keeps the label-only retry."""

    evidence: List[Mapping[str, Any]] = []
    own = receipt.get("execution")
    if isinstance(own, Mapping):
        evidence.append(own)
    identity = receipt.get("child_request_identity")
    if not isinstance(identity, Mapping) or identity.get("bound") is not True:
        return None if _journal_recovery(receipt) else evidence
    reconciliation = receipt.get("child_journal_reconciliation")
    attempts = (
        reconciliation.get("attempts") if isinstance(reconciliation, Mapping) else None
    )
    if (
        not isinstance(attempts, list)
        or not attempts
        or reconciliation.get("request_id") != receipt.get("request_id")
    ):
        return None
    for attempt in attempts:
        if (
            not isinstance(attempt, Mapping)
            or attempt.get("command") != identity.get("command")
            or attempt.get("request_sha256") != identity.get("request_sha256")
        ):
            return None
        finished = attempt.get("finished")
        projection = finished.get("response_projection") if isinstance(finished, Mapping) else None
        if not isinstance(projection, Mapping) or _error_row_evidence_not_retained(finished):
            return None
        answered = projection.get("execution")
        if answered is None:
            bare = evidence_on(projection)
            answered = None if bare.is_empty() else bare.to_dict()
        for execution in (answered, finished.get("execution")):
            if execution is None:
                continue
            if not _is_execution_record(execution):
                return None
            evidence.append(execution)
    return evidence


def _journal_recovery(receipt: Mapping[str, Any]) -> bool:
    """Whether ``receipt`` settled its step from the child's journal after a
    lost response (``MissionRunner._reconcile_inflight`` writes
    ``reconciled_from_child_journal: true``) rather than from an answer the
    runner received. Every build that recovers a step writes the flag; a
    value other than ``true`` that is present is not read as a live
    receipt's absence of it."""

    flag = receipt.get("reconciled_from_child_journal")
    return flag is not None and flag is not False


def _error_row_evidence_not_retained(finished: Mapping[str, Any]) -> bool:
    """Whether one finished journal attempt is an error row whose own
    ``execution`` the retained answer does not carry.

    An error row (``RunJournalWriter.record_error``) is journalled when an
    exception unwound the child's dispatch before any response existed: its
    status is ``error`` and it projects no response, so its measured facts
    live on the row itself. The reconciliation carries them as
    ``finished.execution`` exactly as journalled - absent when the row
    recorded none. Earlier - in a recovery an earlier build persisted, or
    an answer from a child still on such a build - it carried none, whatever
    the row recorded, and the answer names no reconciliation version. So an
    absent (or ``null``) value cannot tell "nothing was measured" from "an
    older projection dropped what was measured": it is evidence that cannot
    be read. A response row keeps its evidence in its projection, which
    every bound recovery carried."""

    return (
        finished.get("response_status") == "error"
        and not finished.get("response_projection")
        and finished.get("execution") is None
    )


def _is_execution_record(value: Any) -> bool:
    """Whether ``value`` is exactly what a writer of execution evidence
    records (``ExecutionEvidence.to_dict``): four measured facts and the retry
    derivation they imply. Re-deriving the object from its facts keeps
    everything such a record states, so a value it changes - a fact of the
    wrong type, a missing scope, a stale or extra derivation - is one no
    writer produced."""

    if not isinstance(value, dict):
        return False
    evidence = ExecutionEvidence.from_dict(value)
    if evidence is None:
        return False
    try:
        return _canonical_json_bytes(evidence.to_dict()) == _canonical_json_bytes(value)
    except (TypeError, ValueError):
        return False


def _forbids_retry(receipt: Mapping[str, Any]) -> bool:
    """``MissionRunner._consume_retry_safety``'s refusal, decided without
    revalidating anything, over the same evidence
    (``retry_execution_evidence``): evidence bound to the step that cannot be
    read, or an object stating an unknown invocation, an unresolved effect, a
    blocker a fresh target revalidation cannot discharge, or ``retry_safe:
    false`` for any reason but that revalidation."""

    evidence = retry_execution_evidence(receipt)
    return evidence is None or any(_execution_forbids_retry(execution) for execution in evidence)


def _execution_forbids_retry(execution: Mapping[str, Any]) -> bool:
    blockers = _stated_blockers(execution)
    if blockers is None:
        return True
    invoked, _ = _requested_mutation(execution)
    if (
        invoked is None
        or execution.get("unresolved_effects") is True
        or blockers - _REVALIDATION_BLOCKERS
    ):
        return True
    return execution.get("retry_safe") is False and blockers != _REVALIDATION_BLOCKERS


def _effect_established(receipt: Mapping[str, Any]) -> bool:
    """The receipt's own record establishes the requested mutation's effect:
    the step was verified or applied, or a verified or applied dispatch
    whose label the shared deadline or an export refusal replaced
    afterwards (``_finalize_step_receipt``). It answers only whether the
    requested effect is established (``_leaves_effect_unmeasured``); it
    never discharges an unresolved effect (D2-S)."""

    outcome = receipt.get("outcome")
    if outcome in _ESTABLISHED_OUTCOMES:
        return True
    if outcome == "budget_exhausted":
        expectation = receipt.get("expectation")
        return (
            isinstance(expectation, Mapping)
            and expectation.get("dispatch_outcome") in _ESTABLISHED_OUTCOMES
        )
    return outcome == "failed" and "export_error" in receipt


def _requested_mutation(execution: Mapping[str, Any]) -> Tuple[Any, Any]:
    """The requested mutation's invocation fact and effect; a primary that
    is not an object is an unknown invocation, as resume reads it."""
    primary = execution.get("primary")
    if not isinstance(primary, Mapping):
        return None, None
    return primary.get("dispatched"), primary.get("effect")


def _stated_blockers(execution: Mapping[str, Any]) -> Optional[FrozenSet[str]]:
    """The stated retry blockers, or ``None`` when they cannot be read."""
    raw = execution.get("retry_blocked_by")
    if not raw:
        return frozenset()
    if isinstance(raw, (list, tuple)):
        return frozenset(str(item) for item in raw)
    return None


def _resume_pointer_receipt(state: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    """The ``not_applied`` receipt a resume of this head would retry - the
    one ``MissionRunner._validate_resume_pointer`` hands to
    ``_consume_retry_safety`` - or ``None``."""

    phase = state.get("phase")
    if phase == "task":
        index_key, logical_key = "next_task_index", "task_steps"
    elif phase == "cleanup":
        index_key, logical_key = "next_cleanup_index", "cleanup_steps"
    else:
        return None
    try:
        index = int(state.get(index_key, 0))
    except (TypeError, ValueError):
        return None
    logical = state.get(logical_key)
    if not isinstance(logical, list) or not 0 <= index < len(logical):
        return None
    receipt = logical[index]
    if isinstance(receipt, Mapping) and receipt.get("outcome") == "not_applied":
        return receipt
    return None


def lifecycle_recovery(lifecycle: str, *, durable: bool) -> str:
    """What may release a blocking lifecycle: an authorized ``mission_resume``
    that reaches a resolved head, or only a decision-owner disposition. A
    process-local run can be neither resumed nor disposed: it holds its
    runner's context for the runner's lifetime."""

    if lifecycle not in BLOCKING_LIFECYCLES:
        return "none"
    if not durable:
        return "none"
    if lifecycle in {LIFECYCLE_IN_FLIGHT, LIFECYCLE_INTERRUPTED}:
        return "mission_resume"
    return "decision_owner_disposition"


# -- domains and their lease ----------------------------------------------


class ProcessLocalMissionDomain:
    """The mission context of a runner without a checkpoint root: that
    runner's own process-local context. Its lease is an in-process lock; its
    admission facts are the runner's own record of unresolved runs."""

    kind = "process_local"
    durable = False

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def acquire(self) -> Callable[[], None]:
        """Own the context, or refuse at once: a caller is never queued."""
        if not self._lock.acquire(blocking=False):
            raise MissionAdmissionError(
                "mission_executor_active",
                "another mission executor is running in this mission context",
                domain=self.describe(),
            )
        return self._lock.release

    def describe(self) -> Dict[str, Any]:
        return {"kind": self.kind}


class CheckpointRootMissionDomain:
    """The mission context of one configured checkpoint root, shared by every
    participating process that names it. Its lease is an exclusive
    ``flock`` on ``<root>/mission-domain.lock``: it spans threads and
    processes, and the kernel drops it when its holder dies - which is why
    nothing durable is ever cleared by the lease's end."""

    kind = "checkpoint_root"
    durable = True

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve(strict=False)

    def acquire(self) -> Callable[[], None]:
        """Own the root, or refuse at once: a caller is never queued."""
        fd = _acquire_root_lease(self.root)
        released = False

        def release() -> None:
            nonlocal released
            if released:
                return
            released = True
            _release_root_lease(fd)

        return release

    def describe(self) -> Dict[str, Any]:
        return {"kind": self.kind}


def _acquire_root_lease(root: Path) -> int:
    domain = {"kind": CheckpointRootMissionDomain.kind}
    if fcntl is None:
        raise MissionAdmissionError(
            "mission_domain_unavailable",
            "this platform offers no exclusive lease for a mission root",
            domain=domain,
        )
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(
            root / DOMAIN_LEASE_FILE,
            os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_CLOEXEC,
            0o600,
        )
    except OSError as exc:
        raise MissionAdmissionError(
            "mission_domain_unavailable",
            "the mission root's lease could not be opened",
            domain=domain,
            error_type=type(exc).__name__,
        ) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise MissionAdmissionError(
                "mission_domain_unavailable",
                "the mission root's lease is not a regular file",
                domain=domain,
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise MissionAdmissionError(
                "mission_executor_active",
                "another mission executor owns this mission root",
                domain=domain,
            ) from exc
        except OSError as exc:
            raise MissionAdmissionError(
                "mission_domain_unavailable",
                "the mission root's lease could not be taken",
                domain=domain,
                error_type=type(exc).__name__,
            ) from exc
    except BaseException:
        os.close(fd)
        raise
    return fd


def _release_root_lease(fd: int) -> None:
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# -- durable reconstruction -------------------------------------------------


@dataclass(frozen=True)
class DomainRun:
    """One run's admission facts, as its mission context sees them."""

    run_id: Optional[str]
    lifecycle: str
    run_directory: Optional[str] = None
    status: Optional[str] = None
    mission_outcome: Optional[str] = None
    checkpoint: Optional[Dict[str, Any]] = None
    inflight: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, Any]] = None
    evidence_sha256: Optional[str] = None
    disposition: Optional[Dict[str, Any]] = None

    @property
    def holds_context(self) -> bool:
        """Whether this run, now, excludes a new mission from its context."""
        return self.lifecycle in BLOCKING_LIFECYCLES and self.disposition is None

    def to_dict(self, *, durable: bool) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "run_directory": self.run_directory,
            "lifecycle": self.lifecycle,
            "status": self.status,
            "mission_outcome": self.mission_outcome,
            "checkpoint": copy.deepcopy(self.checkpoint),
            "inflight": copy.deepcopy(self.inflight),
            "error": copy.deepcopy(self.error),
            "evidence_sha256": self.evidence_sha256,
            "disposition": copy.deepcopy(self.disposition),
            "recovery": lifecycle_recovery(self.lifecycle, durable=durable),
        }


def run_directory_name(run_id: str) -> str:
    """The directory ``MissionCheckpointJournal`` keeps ``run_id`` in."""
    return f"run-{hashlib.sha256(run_id.encode('utf-8')).hexdigest()}"


def scan_checkpoint_root(root: str | Path) -> List[DomainRun]:
    """Reconstruct a checkpoint root's admission facts from validated durable
    evidence alone: every run directory, its validated head and lifecycle
    and, for a run that holds the root, the digest of the exact evidence a
    decision owner reviews to release it plus any disposition bound to that
    digest. Which run a caller selected, what a cache retains and which
    status reads happened take no part in it. An unreadable run holds the
    root: unreadable state is never read as a clean context."""

    root_path = Path(root).expanduser().resolve(strict=False)
    try:
        names = sorted(entry.name for entry in os.scandir(root_path))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise MissionAdmissionError(
            "mission_domain_unavailable",
            "the mission root cannot be listed",
            domain={"kind": CheckpointRootMissionDomain.kind},
            error_type=type(exc).__name__,
        ) from exc
    runs: List[DomainRun] = []
    for name in names:
        if not _RUN_DIRECTORY_RE.fullmatch(name):
            continue
        run = _classify_run_directory(root_path, name)
        if run is None:
            continue
        if run.lifecycle in BLOCKING_LIFECYCLES:
            run = _with_evidence(root_path, run)
        runs.append(run)
    return runs


def admission_report(
    *,
    domain: Mapping[str, Any],
    runs: Sequence[DomainRun],
    durable: bool,
) -> Dict[str, Any]:
    """The admission decision a context's facts make, and the facts."""
    blocking = [run for run in runs if run.holds_context]
    disposed = [
        run
        for run in runs
        if run.lifecycle in BLOCKING_LIFECYCLES and run.disposition is not None
    ]
    return {
        "schema": MISSION_ADMISSION_SCHEMA,
        "domain": copy.deepcopy(dict(domain)),
        "new_mission_allowed": not blocking,
        "blocking_runs": [run.to_dict(durable=durable) for run in blocking],
        "disposed_runs": [run.to_dict(durable=durable) for run in disposed],
    }


def inspect_checkpoint_root(root: str | Path) -> Dict[str, Any]:
    """Read-only admission facts of a checkpoint root, for its operator. It
    takes no lease - an inspection never refuses or delays an executor - so
    it is a snapshot, not a decision."""
    return admission_report(
        domain={"kind": CheckpointRootMissionDomain.kind},
        runs=scan_checkpoint_root(root),
        durable=True,
    )


def _classify_run_directory(root: Path, name: str) -> Optional[DomainRun]:
    path = root / name
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return _unreadable(name, None, "run_directory_unreadable", type(exc).__name__)
    if not stat.S_ISDIR(metadata.st_mode):
        return _unreadable(name, None, "unsafe_run_directory")
    try:
        raw = _read_regular(path / "latest.json")
    except FileNotFoundError:
        if _never_started(path, name):
            return None
        return _unreadable(name, None, "missing_latest_pointer")
    except OSError as exc:
        return _unreadable(name, None, "latest_pointer_unreadable", type(exc).__name__)
    try:
        pointer = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _unreadable(name, None, "corrupt_latest_pointer")
    run_id = pointer.get("run_id") if isinstance(pointer, dict) else None
    if not isinstance(run_id, str) or run_directory_name(run_id) != name:
        return _unreadable(name, None, "run_directory_mismatch")
    try:
        loaded = MissionCheckpointJournal.load(root, run_id)
    except MissionCheckpointError as exc:
        return _unreadable(name, run_id, exc.code)
    except Exception as exc:  # noqa: BLE001 - unreadable state is never a clean context
        return _unreadable(name, run_id, "checkpoint_load_error", type(exc).__name__)
    state = loaded.state
    inflight = loaded.inflight
    return DomainRun(
        run_id=run_id,
        run_directory=name,
        lifecycle=mission_lifecycle(state, inflight),
        status=_string_or_none(state.get("status")),
        mission_outcome=_string_or_none(state.get("mission_outcome")),
        checkpoint={
            "sequence": loaded.sequence,
            "checkpoint_sha256": loaded.checkpoint_sha256,
            "reason": loaded.reason,
        },
        inflight=(
            {
                key: copy.deepcopy(inflight.get(key))
                for key in ("phase", "index", "step_id", "command", "dispatch_state")
            }
            if inflight is not None
            else None
        ),
    )


def _never_started(path: Path, name: str) -> bool:
    """A run directory with no latest pointer proves no dispatch only when it
    holds nothing beyond an uncommitted ``run_started`` root: every step is
    prepared after that root's pointer committed. Anything more means a
    pointer was lost, and the run is unreadable."""

    try:
        checkpoints = [
            entry
            for entry in os.listdir(path / "checkpoints")
            if _CHECKPOINT_FILE_RE.fullmatch(entry)
        ]
    except FileNotFoundError:
        checkpoints = []
    except OSError:
        return False
    try:
        steps = [
            entry
            for entry in os.listdir(path / "steps")
            if _STEP_FILE_RE.fullmatch(entry)
        ]
    except FileNotFoundError:
        steps = []
    except OSError:
        return False
    if steps:
        return False
    if not checkpoints:
        return True
    if checkpoints != ["checkpoint-00000000.json"]:
        return False
    try:
        raw = _read_regular(path / "checkpoints" / checkpoints[0])
        root_checkpoint = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(root_checkpoint, dict) or _canonical_json_bytes(root_checkpoint) != raw:
        return False
    run_id = root_checkpoint.get("run_id")
    return (
        isinstance(run_id, str)
        and run_directory_name(run_id) == name
        and root_checkpoint.get("sequence") == 0
        and root_checkpoint.get("reason") == "run_started"
        and root_checkpoint.get("previous") is None
        and root_checkpoint.get("inflight") is None
        and root_checkpoint.get("step_receipts") == []
    )


def _unreadable(
    name: str,
    run_id: Optional[str],
    code: str,
    error_type: Optional[str] = None,
) -> DomainRun:
    error: Dict[str, Any] = {"code": code}
    if error_type is not None:
        error["error_type"] = error_type
    return DomainRun(
        run_id=run_id,
        run_directory=name,
        lifecycle=LIFECYCLE_UNREADABLE,
        error=error,
    )


def _with_evidence(root: Path, run: DomainRun) -> DomainRun:
    assert run.run_directory is not None
    try:
        evidence = run_directory_evidence(root / run.run_directory)
    except OSError:
        # No digest, so no disposition can bind: the run keeps its hold.
        return run
    return replace(
        run,
        evidence_sha256=evidence,
        disposition=_load_disposition(root, run.run_directory, evidence),
    )


def run_directory_evidence(path: str | Path) -> str:
    """The SHA-256 of a run directory's exact evidence: every member's
    relative path and kind, and every regular file's SHA-256. Symlinks and
    other special members count by kind and are never followed. A
    disposition names this digest, so any later change to the run - a
    resume, a sealed bundle, a moved pointer - unbinds it."""

    base = Path(path)
    members: List[List[Any]] = []
    for current, directories, files in os.walk(base, followlinks=False):
        directories.sort()
        for entry in sorted(directories + files):
            member = Path(current) / entry
            relative = member.relative_to(base).as_posix()
            metadata = member.lstat()
            if stat.S_ISREG(metadata.st_mode):
                members.append([relative, "file", _sha256_file(member)])
            elif stat.S_ISDIR(metadata.st_mode):
                members.append([relative, "directory", None])
            else:
                members.append([relative, "other", None])
    members.sort()
    return _sha256_bytes(
        _canonical_json_bytes(
            {"schema": MISSION_RUN_EVIDENCE_SCHEMA, "members": members}
        )
    )


# -- decision-owner disposition -------------------------------------------


def record_disposition(
    root: str | Path,
    *,
    run_directory: str,
    evidence_sha256: str,
    decided_by: str,
    reason: str,
    now: Optional[Callable[[], datetime]] = None,
) -> Dict[str, Any]:
    """Record the decision owner's explicit release of one run's hold on new
    missions in its checkpoint root.

    The owner names the run directory and the evidence digest they reviewed
    (``inspect_checkpoint_root`` and every admission refusal report it). The
    record is written under the root's lease, so no executor changes the run
    while it is judged, and only when the run holds the root now and its
    evidence is still exactly what the owner named. It is an immutable
    canonical record beside the runs. It releases only
    ``new_mission_admission`` for that exact evidence: the run's checkpoint
    chain, outcome and uncertainty are untouched, ``mission_resume`` and its
    retry rules apply to it unchanged, and nothing is replayed or credited."""

    request = {
        "run_directory": run_directory,
        "evidence_sha256": evidence_sha256,
    }
    if not isinstance(run_directory, str) or not _RUN_DIRECTORY_RE.fullmatch(run_directory):
        raise MissionAdmissionError(
            "invalid_disposition_request",
            "run_directory must name one run-<sha256> directory",
            **request,
        )
    if not isinstance(evidence_sha256, str) or not _SHA256_RE.fullmatch(evidence_sha256):
        raise MissionAdmissionError(
            "invalid_disposition_request",
            "evidence_sha256 must be a lowercase SHA-256",
            **request,
        )
    if not isinstance(decided_by, str) or not _DECIDED_BY_RE.fullmatch(decided_by):
        raise MissionAdmissionError(
            "invalid_disposition_request",
            "decided_by must name the decision owner as a short identifier",
            **request,
        )
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > _MAX_REASON_CHARS
        or any(ord(character) < 32 or ord(character) == 127 for character in reason)
    ):
        raise MissionAdmissionError(
            "invalid_disposition_request",
            f"reason must be 1-{_MAX_REASON_CHARS} printable characters",
            **request,
        )

    domain = CheckpointRootMissionDomain(root)
    release = domain.acquire()
    try:
        runs = scan_checkpoint_root(domain.root)
        target = next(
            (run for run in runs if run.run_directory == run_directory),
            None,
        )
        if target is None:
            raise MissionAdmissionError(
                "run_not_found",
                "no run directory of that name holds or could hold this root",
                **request,
            )
        if target.lifecycle not in BLOCKING_LIFECYCLES:
            raise MissionAdmissionError(
                "run_not_blocking",
                "the run holds no admission hold to release",
                lifecycle=target.lifecycle,
                **request,
            )
        if target.evidence_sha256 is None:
            raise MissionAdmissionError(
                "evidence_unavailable",
                "the run's evidence could not be read, so nothing can bind to it",
                **request,
            )
        if target.evidence_sha256 != evidence_sha256:
            raise MissionAdmissionError(
                "evidence_drift",
                "the run's evidence is not the evidence named; review it again",
                current_evidence_sha256=target.evidence_sha256,
                **request,
            )
        if target.disposition is not None:
            raise MissionAdmissionError(
                "disposition_exists",
                "a disposition already releases this exact evidence",
                disposition=copy.deepcopy(target.disposition),
                **request,
            )
        recorded_at = (now or (lambda: datetime.now(timezone.utc)))()
        record = {
            "schema": MISSION_DISPOSITION_SCHEMA,
            "run_directory": run_directory,
            "run_id": target.run_id,
            "evidence_sha256": evidence_sha256,
            "lifecycle": target.lifecycle,
            "mission_outcome": target.mission_outcome,
            "checkpoint": copy.deepcopy(target.checkpoint),
            "releases": DISPOSITION_RELEASES,
            "decided_by": decided_by,
            "reason": reason,
            "recorded_at": recorded_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        }
        raw = _canonical_json_bytes(record)
        path = _disposition_path(domain.root, run_directory, evidence_sha256)
        _write_new_private_file(path, raw)
    finally:
        release()
    return {
        "schema": MISSION_DISPOSITION_SCHEMA,
        "status": "recorded",
        "record": record,
        "record_sha256": _sha256_bytes(raw),
        "path": str(path),
    }


def _disposition_path(root: Path, run_directory: str, evidence_sha256: str) -> Path:
    return root / DISPOSITIONS_DIRECTORY / f"{run_directory}.{evidence_sha256}.json"


def _load_disposition(
    root: Path,
    run_directory: str,
    evidence_sha256: str,
) -> Optional[Dict[str, Any]]:
    """A valid disposition bound to this run's exact evidence, or ``None``.
    A record that is unreadable, malformed or bound elsewhere releases
    nothing."""

    path = _disposition_path(root, run_directory, evidence_sha256)
    try:
        raw = _read_regular(path)
    except OSError:
        return None
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(record, dict)
        or set(record) != _DISPOSITION_KEYS
        or _canonical_json_bytes(record) != raw
        or record.get("schema") != MISSION_DISPOSITION_SCHEMA
        or record.get("run_directory") != run_directory
        or record.get("evidence_sha256") != evidence_sha256
        or record.get("releases") != DISPOSITION_RELEASES
        or not isinstance(record.get("decided_by"), str)
        or not _DECIDED_BY_RE.fullmatch(record["decided_by"])
        or not isinstance(record.get("reason"), str)
        or not isinstance(record.get("recorded_at"), str)
    ):
        return None
    return {
        "record_sha256": _sha256_bytes(raw),
        "decided_by": record["decided_by"],
        "recorded_at": record["recorded_at"],
        "releases": DISPOSITION_RELEASES,
    }


# -- bytes ----------------------------------------------------------------


def _open_regular(path: Path) -> int:
    """A descriptor on a regular file, never opened through a symlink and
    never blocking on a FIFO planted where a record belongs."""
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IsADirectoryError(f"not a regular file: {path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_regular(path: Path) -> bytes:
    """A small record's bytes (a pointer, a root checkpoint, a disposition)."""
    fd = _open_regular(path)
    try:
        if os.fstat(fd).st_size > _MAX_RECORD_BYTES:
            raise OSError(f"record exceeds {_MAX_RECORD_BYTES} bytes: {path}")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    fd = _open_regular(path)
    try:
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def _write_new_private_file(path: Path, content: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise MissionAdmissionError(
            "mission_domain_unavailable",
            "the disposition directory is not a real directory",
        )
    try:
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
            0o600,
        )
    except FileExistsError as exc:
        raise MissionAdmissionError(
            "disposition_exists",
            "a disposition record for this exact evidence already exists",
            path=str(path),
        ) from exc
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    try:
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(directory)
    except OSError:
        pass
    finally:
        os.close(directory)


def _canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _string_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


__all__ = [
    "BLOCKING_LIFECYCLES",
    "CheckpointRootMissionDomain",
    "DISPOSITIONS_DIRECTORY",
    "DISPOSITION_RELEASES",
    "DOMAIN_LEASE_FILE",
    "DomainRun",
    "LIFECYCLE_COMPLETED",
    "LIFECYCLE_IN_FLIGHT",
    "LIFECYCLE_INTERRUPTED",
    "LIFECYCLE_PAUSED",
    "LIFECYCLE_UNCERTAIN",
    "LIFECYCLE_UNREADABLE",
    "MISSION_ADMISSION_SCHEMA",
    "MISSION_DISPOSITION_SCHEMA",
    "MISSION_RUN_EVIDENCE_SCHEMA",
    "MissionAdmissionError",
    "ProcessLocalMissionDomain",
    "admission_report",
    "inspect_checkpoint_root",
    "lifecycle_recovery",
    "mission_lifecycle",
    "record_disposition",
    "retry_execution_evidence",
    "run_directory_evidence",
    "run_directory_name",
    "scan_checkpoint_root",
]
