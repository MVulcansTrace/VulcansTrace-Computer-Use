"""Transactional multi-step execution (``perform``).

``perform`` runs a short declarative plan locally, collapsing what would
otherwise be N model round trips (observe→decide→act→observe per step) into one
command. It is a **thin orchestrator** over :meth:`SessionActMixin._act_once`,
which already does fresh semantic resolution, dispatch, delta synchronization,
and expectation checking. This module adds none of those primitives — it adds
sequencing, honest stop semantics, and a budget.

Safety contract (binding gates):

* **Fresh resolution per step.** ``_act_once`` resolves every step's query
  against the current synchronized scene — no stored coordinates or stale ids.
* **Stop on ambiguity / unknown / failure.** A step with a postcondition must
  reach ``verified``; a step without one may only reach ``applied``. Every
  other outcome halts the transaction and returns the receipt. The engine
  never silently retries an unknown mutation.
* **Budget enforcement.** A wall-clock deadline or step cap stops the plan with a
  ``budget_exhausted`` receipt; an incomplete task is never reported as success.
* **Not a scripting language.** Steps run sequentially. There is no reflection
  or arbitrary code. The only branch is a bounded, declarative ``on_error``
  recovery action, and it cannot continue after an unproven mutation.

The legacy ``src/script/executor.py`` is intentionally NOT used: it resolves
embedded selectors against a backend without fresh resolution or ambiguity
refusal. This engine reuses only the live session's transactional primitives.
"""

from __future__ import annotations

import copy
import math
import os
import time
from typing import Any, Dict, List, Optional

from .backends.visual_policy import ATTACHED_VISUAL_INPUT_CODE
from .platform import authority
from .platform.dispatch_scope import (
    confirmation_budget,
    current_scope,
    in_dispatch_scope,
    publishes_dispatch_verdict,
)
from .session_common import (
    _TRANSIENT_RETRY_BACKOFF_MS,
    _current_window_ownership_gap,
    _is_close_action,
    _is_transient_dispatch_error,
    _raised_stage_evidence,
    CLOSE_SINGLE_SHOT_REASON,
)
from .session_exact_binding import pending_close_refusal

# --- step statuses -------------------------------------------------------
# ``verified`` and ``applied`` continue the plan. ``applied`` is deliberately
# weaker: the backend proved dispatch, but the caller supplied no postcondition.
STEP_VERIFIED = "verified"
STEP_APPLIED = "applied"
STEP_FAILED = "failed"
STEP_AMBIGUOUS = "ambiguous"
STEP_UNKNOWN = "unknown"
STEP_UNSUPPORTED = "unsupported"
STEP_BUDGET = "budget_exhausted"

#: resolve_query statuses (src/scene.py) that mean "target genuinely absent".
_NO_TARGET = frozenset({"no_match", "scope_not_found", "anchor_not_found"})


def _validate_plan(plan: Any) -> List[Dict[str, Any]]:
    if not isinstance(plan, dict):
        raise ValueError("perform 'plan' must be an object")
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("perform 'plan.steps' must be a non-empty list")
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValueError(f"perform step {i} must be an object")
        when = step.get("when")
        if when is not None and not isinstance(when, dict):
            raise ValueError(f"perform step {i} 'when' must be an object")
        if not isinstance(step.get("action"), dict):
            sid = step.get("step_id", i)
            raise ValueError(f"perform step {i} ('{sid}') requires an 'action' object")
        if "expect" in step and (
            not isinstance(step.get("expect"), dict) or not step.get("expect")
        ):
            raise ValueError(
                f"perform step {i} 'expect' must be a non-empty object"
            )
        on_error = step.get("on_error")
        if on_error is not None:
            if not isinstance(on_error, dict):
                raise ValueError(f"perform step {i} 'on_error' must be an object")
            if not isinstance(on_error.get("action"), dict):
                raise ValueError(f"perform step {i} 'on_error.action' must be an object")
            max_retries = on_error.get("max_retries", 2)
            if not isinstance(max_retries, int) or max_retries < 0 or max_retries > 5:
                raise ValueError(f"perform step {i} 'on_error.max_retries' must be 0-5")
    if "final_expect" in plan and (
        not isinstance(plan.get("final_expect"), dict)
        or not plan.get("final_expect")
    ):
        raise ValueError("perform 'final_expect' must be a non-empty object")
    return steps

def _resolve_budget(budget: Any, step_count: int) -> Dict[str, Any]:
    deadline: Optional[float] = None
    max_steps = step_count
    if budget is not None and not isinstance(budget, dict):
        raise ValueError("perform 'budget' must be an object")
    if isinstance(budget, dict):
        secs = budget.get("deadline_seconds")
        if secs is not None:
            if isinstance(secs, bool):
                raise ValueError("perform deadline_seconds must be a finite number")
            seconds = float(secs)
            if not math.isfinite(seconds) or seconds < 0:
                raise ValueError(
                    "perform deadline_seconds must be a finite non-negative number"
                )
            deadline = time.monotonic() + seconds
        cap = budget.get("max_steps")
        if cap is not None:
            if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
                raise ValueError("perform max_steps must be a non-negative integer")
            max_steps = cap
    return {"deadline": deadline, "max_steps": min(max_steps, step_count)}


def _classify_step(
    result: Dict[str, Any], *, expectation_required: bool = False
) -> str:
    """Map one ``_act_once`` result to a perform step status.

    Resolution outcomes come from :func:`src.scene.resolve_query`:
    ``ambiguous`` (tied candidates — ask the model) vs the ``no_target`` family
    (genuinely absent) vs ``resolved``.
    """
    resolution = result.get("resolution")
    if isinstance(resolution, dict):
        rstatus = resolution.get("status")
        if rstatus == "ambiguous":
            return STEP_AMBIGUOUS
        if rstatus in _NO_TARGET:
            return STEP_UNSUPPORTED
    if result.get("status") in {
        "risk_policy_blocked",
        "resource_policy_blocked",
    }:
        return str(result["status"])
    if result.get("outcome") == "unknown":
        return STEP_UNKNOWN
    if result.get("status") != "ok":
        return STEP_FAILED
    expectations = result.get("expectations")
    if expectation_required:
        if not isinstance(expectations, dict):
            return STEP_FAILED
        if expectations.get("expectations_met") is not True:
            return STEP_FAILED
        return STEP_VERIFIED
    if result.get("outcome") in {"applied", "reconciled_applied"}:
        return STEP_APPLIED
    # A status-only receipt carries no dispatch certainty. Do not let a
    # malformed/legacy provider advance a transaction optimistically.
    return STEP_UNKNOWN


#: Step statuses decided before any dispatch: a resolution that found no
#: single target, or a policy block. Their receipts carry no outcome.
_PRE_DISPATCH_STEPS = frozenset({
    STEP_AMBIGUOUS, STEP_UNSUPPORTED, "risk_policy_blocked", "resource_policy_blocked",
})


def _plan_outcome(receipts: List[Dict[str, Any]]) -> str:
    """The plan's own mutation outcome, in ``act``'s vocabulary.

    ``unknown`` when any step's effect is uncertain (or a dispatched step
    stated no outcome), else ``applied`` when any step applied, else
    ``not_applied``. A plan that stopped after applying a prefix is
    ``applied`` - its status says it did not finish - never absent, which
    left the receipt unable to say that anything ran.
    """
    outcomes = []
    for receipt in receipts:
        outcome = receipt.get("outcome")
        if outcome is None and receipt.get("status") in _PRE_DISPATCH_STEPS:
            outcome = "not_applied"
        outcomes.append(outcome)
    if any(outcome not in ("applied", "reconciled_applied", "not_applied") for outcome in outcomes):
        return "unknown"
    if any(outcome in ("applied", "reconciled_applied") for outcome in outcomes):
        return "applied"
    return "not_applied"

def _ownership_refused(result: Dict[str, Any]) -> bool:
    """A step refused because the bound window's frame is not exactly known."""
    return any(
        isinstance(lim, dict) and lim.get("code") == "window_ownership_ambiguous"
        for lim in result.get("limitations") or []
    )


def _attached_visual_refused(result: Dict[str, Any]) -> bool:
    refusal = result.get("refusal")
    return isinstance(refusal, dict) and refusal.get("code") == ATTACHED_VISUAL_INPUT_CODE


class SessionPerformMixin:
    """Adds the ``perform`` command to :class:`DesktopSession`.

    Shared state (scene, event journal, previous targets, trace) lives on the
    session instance, exactly like the other ``Session*Mixin`` classes.
    """

    # Direct callers bypass `process()`'s publication point; `perform`
    # executes real actions, so it publishes at its own return boundary.
    # Join-or-create, so a `process()`-driven call is unchanged.
    @in_dispatch_scope
    @publishes_dispatch_verdict
    def perform(
        self,
        plan: Dict[str, Any],
        *,
        budget: Optional[Dict[str, Any]] = None,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a declarative transaction plan locally.

        ``plan`` is ``{"steps": [<step>, ...], "final_expect": <opt>}`` where
        each step is ``{"step_id", "action": <act-dict>, "expect"?: <opt>,
        "settle"?: <opt>}``. The ``action`` dict has the same shape
        :meth:`act` accepts (``{"type", "query"|"target", ...}``).

        Returns a ``TransactionReceipt``:

        ``status``
            ``verified`` only when supplied postconditions verified;
            ``applied`` when every action dispatched but no postcondition was
            supplied; otherwise the status that stopped the plan (``failed`` /
            ``ambiguous`` / ``unknown`` / ``unsupported`` /
            ``budget_exhausted``).
        ``completed_steps``
            step ids that either verified their postcondition or were applied
            without one. ``verified_steps`` and ``applied_steps`` distinguish
            those two certainty levels.
        ``stopped_at``
            the step id where the plan halted, or ``None``.
        ``steps``
            one compact receipt per dispatched step.
        ``budget_used``
            ``steps_dispatched`` and ``elapsed_seconds``.
        """
        if (refused := pending_close_refusal(self, "perform")) is not None:
            return refused
        started = time.monotonic()
        steps = _validate_plan(plan)
        plan_budget = _resolve_budget(budget, len(steps))
        max_steps = plan_budget["max_steps"]
        deadline = plan_budget["deadline"]

        final_expect = plan.get("final_expect")
        if self.scene is None and isinstance(final_expect, dict):
            try:
                self.observe(label="perform_baseline", verbosity=verbosity)
            except Exception:
                # The final expectation will fail closed with an unavailable
                # baseline. Plans without one avoid this initial capture.
                pass
        elif self.scene is not None:
            self._refresh_scene_if_stale()
        baseline_scene = copy.deepcopy(self.scene)
        baseline_revision = self._perform_revision()
        receipts: List[Dict[str, Any]] = []
        completed: List[str] = []
        verified_steps: List[str] = []
        applied_steps: List[str] = []
        stopped_at: Optional[str] = None
        stop_status: Optional[str] = None

        for index in range(max_steps):
            if deadline is not None and time.monotonic() >= deadline:
                stopped_at = self._perform_step_id(steps[index], index)
                stop_status = STEP_BUDGET
                break

            step = steps[index]
            step_id = self._perform_step_id(step, index)

            when = step.get("when")
            if when is not None:
                if not self._evaluate_when_condition(when):
                    receipts.append({
                        "step_id": step_id,
                        "status": "skipped",
                        "reason": "when_condition_false",
                        "condition": when,
                    })
                    continue

            # The grant consumes its plan forward: sinks inside this step
            # compare their material against THIS step's admitted arguments
            # only, and the cursor refuses any rewind to an earlier step.
            # The recovery branch below dispatches inside the same step, so
            # its action is measured against the step's own on_error material.
            # Outside an admitted operation plan_step is a no-op.
            with authority.plan_step(index), confirmation_budget(deadline):
                receipt = self._perform_step_with_on_error(
                    step, step_id, verbosity=verbosity, deadline=deadline,
                )
            receipts.append(receipt)
            if receipt["status"] in {STEP_VERIFIED, STEP_APPLIED}:
                completed.append(step_id)
                if receipt["status"] == STEP_VERIFIED:
                    verified_steps.append(step_id)
                else:
                    applied_steps.append(step_id)
                continue
            # Any status weaker than applied stops the transaction honestly.
            stopped_at = step_id
            stop_status = receipt["status"]
            break

        # If the step cap truncated the plan (the loop completed without a
        # stop, but not every step ran), it is budget-exhausted, not verified.
        if stop_status is None and max_steps < len(steps):
            stop_status = STEP_BUDGET
            stopped_at = self._perform_step_id(steps[max_steps], max_steps)

        # Optional plan-level final expectation, checked against the final scene.
        final_verdict = None
        if deadline is not None and time.monotonic() >= deadline and stop_status is None:
            stop_status = STEP_BUDGET
            stopped_at = "final_expect" if isinstance(final_expect, dict) else None
        elif isinstance(final_expect, dict) and stop_status is None:
            final_verdict = self._perform_final_expect(
                final_expect,
                before_scene=baseline_scene,
                verbosity=verbosity,
            )
            if final_verdict.get("expectations_met") is not True:
                stop_status = STEP_FAILED
                stopped_at = "final_expect"

        if stop_status is not None:
            overall = stop_status
        elif isinstance(final_expect, dict) or not applied_steps:
            overall = STEP_VERIFIED
        else:
            overall = STEP_APPLIED
        elapsed = time.monotonic() - started
        result: Dict[str, Any] = {
            "status": overall,
            "outcome": _plan_outcome(receipts),
            "completed_steps": completed,
            "verified_steps": verified_steps,
            "applied_steps": applied_steps,
            "stopped_at": stopped_at,
            "steps": receipts,
            "final_verdict": final_verdict,
            "baseline_revision": baseline_revision,
            "final_revision": self._perform_revision(),
            "budget_used": {
                "steps_dispatched": len(receipts),
                "elapsed_seconds": round(elapsed, 3),
            },
        }
        self._record_event({"command": "perform", "status": overall})
        return result
    def _evaluate_when_condition(self, condition: Dict[str, Any]) -> bool:
        """Evaluate a declarative pre-condition against the current synchronized scene."""
        if not isinstance(condition, dict) or not condition:
            return True
        scene = getattr(self, "scene", None)
        if not isinstance(scene, dict):
            return False

        from .scene import resolve_query, collect_dialogs

        # 1. Dialog presence check
        if "dialog_present" in condition:
            expected = condition["dialog_present"]
            dialogs = collect_dialogs(scene) or [
                w for w in scene.get("windows", []) if w.get("is_modal")
            ]
            if isinstance(expected, bool):
                if bool(dialogs) != expected:
                    return False
            elif isinstance(expected, str):
                target = expected.casefold()
                found = any(
                    target in str(d.get("title") or "").casefold()
                    or target in str(d.get("message") or "").casefold()
                    for d in dialogs
                )
                if not found:
                    return False

        # 2. Control existence check
        if "control_exists" in condition:
            q = condition["control_exists"]
            if isinstance(q, dict):
                res = resolve_query(scene, q)
                if res.get("status") != "resolved":
                    return False

        if "control_absent" in condition:
            q = condition["control_absent"]
            if isinstance(q, dict):
                res = resolve_query(scene, q)
                if res.get("status") == "resolved":
                    return False

        # 3. Text containment check
        if "text_contains" in condition:
            target_text = str(condition["text_contains"]).casefold()
            nodes = scene.get("nodes", {})
            found = any(
                target_text in str(node.get("name") or "").casefold()
                or target_text in str(node.get("text") or "").casefold()
                for node in nodes.values()
            )
            if not found:
                return False

        return True

    # -- one step ---------------------------------------------------------

    def _perform_step(
        self,
        step: Dict[str, Any],
        step_id: str,
        *,
        verbosity: Optional[str],
        deadline: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Resolve → dispatch → delta-sync → verify one step, return a receipt.

        Delegates entirely to ``_act_once`` (fresh resolve, dispatch, delta
        re-observe when the event journal is active, expectation check).
        Known-transient dispatch errors (timing/worker races — the same classes
        ``act``'s flake-retry absorbs) are retried with backoff + a re-observe;
        an ``unknown`` outcome is never retried (gate #2: never redispatch an
        unproven mutation).
        """
        action = dict(step["action"])
        expect = step.get("expect")
        settle = step.get("settle")
        revision_before = self._perform_revision()
        token = step.get("approval_token") or action.get("approval_token")
        if token is not None:
            action["approval_token"] = token
        if deadline is not None and time.monotonic() >= deadline:
            return self._perform_budget_receipt(step_id, revision_before)
        # The coordinate fast path is experimental and off by default. A
        # semantic selector stays semantic unless the caller deliberately
        # opts into the weaker coordinate/display-generation contract.
        fast = self._perform_fast_click(action)
        if fast.get("receipt") is not None:
            early = fast["receipt"]
            early["step_id"] = step_id
            early["revision_before"] = revision_before
            early["revision_after"] = self._perform_revision()
            return early
        action = fast["action"]
        fast_target = fast["target"]

        # Transient-retry loop: absorb known timing/worker-race errors — the
        # same classes `act`'s flake-retry absorbs — but NEVER an unknown
        # outcome. Gate #2 is structural here: any non-FAILED status (verified,
        # ambiguous, unsupported, OR unknown) breaks immediately with no retry.
        # Only a FAILED step whose error is a known-transient *dispatch* failure
        # (the action provably did not apply) is retried, after backoff and a
        # re-observe that re-attaches the AT-SPI worker. Disable for diagnostics
        # with VTCU_PERFORM_TRANSIENT_RETRY=0.
        handle_bound = isinstance(action.get("handle"), dict)
        retry_enabled = (
            not handle_bound
            # A close is single-shot: even a proven pre-send failure is not
            # replayed by the engine (the second request could reach a
            # re-used native number).
            and not _is_close_action(action)
            and os.environ.get("VTCU_PERFORM_TRANSIENT_RETRY", "1") != "0"
        )
        max_attempts = (
            len(_TRANSIENT_RETRY_BACKOFF_MS) + 1
            if retry_enabled
            else 1
        )
        attempts: List[Dict[str, Any]] = []
        dispatched: Dict[str, Any] = {}
        status = STEP_FAILED

        for attempt in range(max_attempts):
            if deadline is not None and time.monotonic() >= deadline:
                return self._perform_budget_receipt(step_id, revision_before)
            scope = current_scope()
            attempt_baseline = len(scope) if scope is not None else 0
            watermark = authority.effect_watermark()
            try:
                dispatched = (
                    self.act(
                        action,
                        settle=settle,
                        observe=True,
                        verbosity=verbosity,
                        expect=expect if isinstance(expect, dict) else None,
                        retry={"max": 0},
                    )
                    if handle_bound
                    else self._act_once(
                        action,
                        settle=settle,
                        observe=True,
                        verbosity=verbosity,
                        expect=expect if isinstance(expect, dict) else None,
                    )
                )
            except Exception as exc:
                # A raised exception is an honest failure — not a known-transient
                # dispatch error string, so it is not retried. Whether it left
                # an effect is what the attempt MEASURED: one that raised after
                # dispatching is `unknown` (never retried, never recovered by
                # on_error, the operation latched), not a plain `failed` the
                # plan would read as applied steps and nothing more.
                receipt = {
                    "step_id": step_id,
                    "status": STEP_FAILED,
                    "error": f"{type(exc).__name__}: {exc}",
                    "revision_before": revision_before,
                    "revision_after": self._perform_revision(),
                }
                uncertain, _evidence = _raised_stage_evidence(
                    exc,
                    scope=scope,
                    baseline=attempt_baseline,
                    watermark=watermark,
                    what=f"perform step {step_id!r}",
                )
                if uncertain:
                    receipt["status"] = STEP_UNKNOWN
                    receipt["outcome"] = "unknown"
                return receipt
            if deadline is not None and time.monotonic() >= deadline:
                receipt = self._perform_budget_receipt(step_id, revision_before)
                receipt["outcome"] = dispatched.get("outcome")
                receipt["dispatch"] = {
                    "status": dispatched.get("status"),
                    "error": dispatched.get("error"),
                }
                return receipt
            status = _classify_step(
                dispatched, expectation_required=isinstance(expect, dict)
            )
            # Any non-FAILED status is terminal — including STEP_UNKNOWN, which
            # is never retried (gate #2: never redispatch an unproven mutation).
            if status != STEP_FAILED:
                break
            err = dispatched.get("error") or ""
            if (
                dispatched.get("outcome") != "not_applied"
                or dispatched.get("retry_allowed") is False
                or _attached_visual_refused(dispatched)
                or not _is_transient_dispatch_error(err)
                or attempt + 1 >= max_attempts
            ):
                break  # genuine failure/refusal, or transient retries exhausted
            # Transient dispatch error with retries remaining: record, back off,
            # and re-observe to re-attach the AT-SPI worker before retrying.
            attempts.append({"attempt": attempt, "error": err})
            backoff = _TRANSIENT_RETRY_BACKOFF_MS[attempt] / 1000.0
            if deadline is not None:
                backoff = min(backoff, max(0.0, deadline - time.monotonic()))
            if backoff:
                time.sleep(backoff)
            if deadline is not None and time.monotonic() >= deadline:
                return self._perform_budget_receipt(step_id, revision_before)
            try:
                self.observe(label="perform_transient_retry", verbosity=verbosity)
            except Exception as exc:
                return {
                    "step_id": step_id,
                    "status": STEP_FAILED,
                    "error": (
                        "transient retry could not establish fresh state: "
                        f"{type(exc).__name__}: {exc}"
                    ),
                    "last_dispatch": {
                        "status": dispatched.get("status"),
                        "error": dispatched.get("error"),
                    },
                    "transient_retries": attempts,
                    "revision_before": revision_before,
                    "revision_after": self._perform_revision(),
                }

        receipt = {
            "step_id": step_id,
            "status": status,
            "action": {"type": action.get("type")},
            "outcome": dispatched.get("outcome"),
            "target": fast_target or self._perform_target(dispatched),
            "expectations": self._perform_expectations(dispatched),
            "resolution": self._perform_resolution(dispatched),
            "error": dispatched.get("error"),
            "revision_before": revision_before,
            "revision_after": self._perform_revision(),
        }
        if _ownership_refused(dispatched):
            receipt["refusal"] = dispatched.get("refusal")
            receipt["limitations"] = dispatched.get("limitations")
        if _attached_visual_refused(dispatched):
            # on_error sees the step receipt, not the underlying act result.
            receipt.update(refusal=dispatched["refusal"], retry_allowed=False,
                           dispatched=dispatched.get("dispatched"))
        elif dispatched.get("retry_allowed") is False:
            # The dispatch's own result forbids replay (a route this
            # attachment cannot have, a covered-helper refusal, a close that
            # is single-shot). The on_error gate reads the receipt, so it
            # must carry that certainty instead of dropping it.
            receipt["retry_allowed"] = False
        if dispatched.get("approval_request") is not None:
            # What an operator approves is the step's action, by this id.
            receipt["approval_request"] = dispatched["approval_request"]
        if attempts:
            receipt["transient_retries"] = attempts
        return receipt

    # Statuses that BLOCK on_error recovery (never retried via branching).
    _ON_ERROR_BLOCKED = frozenset({
        STEP_UNKNOWN,
        "risk_policy_blocked",
        "resource_policy_blocked",
        STEP_BUDGET,
    })

    def _perform_step_with_on_error(
        self,
        step: Dict[str, Any],
        step_id: str,
        *,
        verbosity: Optional[str],
        deadline: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Dispatch one step; if it fails and has ``on_error``, recover + retry.

        Delegates to :meth:`_perform_step` for the actual dispatch. When the
        step returns a status weaker than ``applied`` AND it carries an ``on_error``
        handler AND the status is not in :attr:`_ON_ERROR_BLOCKED`, the recovery
        action is executed, the scene is re-observed, and the original step is
        retried — up to ``on_error.max_retries`` times (default 2).

        Gate safety: ``unknown`` outcomes and ``risk_policy_blocked`` actions
        are never retried via branching (same invariant as transient-retry
        gate #2).  Recovery actions pass through the same risk classifier.
        """
        receipt = self._perform_step(
            step, step_id, verbosity=verbosity, deadline=deadline
        )
        if receipt["status"] in {STEP_VERIFIED, STEP_APPLIED}:
            return receipt

        on_error = step.get("on_error")
        if not isinstance(on_error, dict):
            return receipt  # no handler → stop as before

        if _is_close_action(step.get("action")):
            # A close is single-shot, and its recipient is exactly what may no
            # longer exist: the branch's own action (Escape, a click on a
            # prompt) would act on whatever now holds focus, and the retry
            # would be a second close request. Neither runs automatically;
            # only a new request may act.
            receipt["on_error_suppressed"] = "close_request"
            receipt["on_error_reason"] = CLOSE_SINGLE_SHOT_REASON
            return receipt

        # Gate: never retry unknown or risk-blocked outcomes
        if receipt["status"] in self._ON_ERROR_BLOCKED:
            return receipt
        if _ownership_refused(receipt):
            # The next query lookup would meet the same unattributable
            # binding; an on_error branch would only touch the desktop.
            return receipt
        if receipt.get("outcome") != "not_applied":
            # Recovery is allowed only for a proven non-dispatch. An applied
            # action with an unmet postcondition, or a legacy receipt with no
            # certainty, must stop rather than run a branch and replay.
            return receipt
        if receipt.get("retry_allowed") is False or _attached_visual_refused(receipt):
            # A refusal this attachment cannot have again is not a transient
            # miss: an on_error branch would only touch the desktop and the
            # replay would meet the same typed refusal.
            return receipt

        recovery_action = on_error.get("action", {})
        max_retries = int(on_error.get("max_retries", 2))
        re_observe = on_error.get("re_observe", True)
        on_error_attempts: List[Dict[str, Any]] = []
        last_receipt = receipt

        for retry in range(max_retries):
            if deadline is not None and time.monotonic() >= deadline:
                budget_receipt = self._perform_budget_receipt(
                    step_id, self._perform_revision()
                )
                budget_receipt["on_error_attempts"] = on_error_attempts
                return budget_receipt
            # 1. Execute recovery action (e.g. dismiss a dialog)
            recovery_receipt: Dict[str, Any] = {}
            try:
                recovery_receipt = self.act(
                    dict(recovery_action),
                    settle=step.get("settle"),
                    # A successful recovery is observed exactly once below.
                    # This keeps the retry baseline fresh without paying for
                    # two full tree walks.
                    observe=False,
                    verbosity=verbosity,
                )
            except Exception as exc:
                recovery_receipt = {
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }

            recovery_status = _classify_step(recovery_receipt)
            attempt_record = {
                "retry": retry,
                "original_status": last_receipt["status"],
                "original_error": last_receipt.get("error"),
                "recovery_status": recovery_receipt.get("status"),
                "recovery_outcome": recovery_receipt.get("outcome"),
                "recovery_error": recovery_receipt.get("error"),
            }
            on_error_attempts.append(attempt_record)
            if recovery_status not in {STEP_APPLIED, STEP_VERIFIED}:
                stopped = dict(last_receipt)
                stopped["status"] = recovery_status
                if stopped["status"] == "error":
                    stopped["status"] = STEP_FAILED
                stopped["error"] = (
                    recovery_receipt.get("error")
                    or "on_error recovery did not complete safely"
                )
                stopped["recovery"] = recovery_receipt
                stopped["on_error_attempts"] = on_error_attempts
                return stopped

            # 2. Re-observe to refresh the scene for the retry
            if deadline is not None and time.monotonic() >= deadline:
                budget_receipt = self._perform_budget_receipt(
                    step_id, self._perform_revision()
                )
                budget_receipt["recovery"] = recovery_receipt
                budget_receipt["on_error_attempts"] = on_error_attempts
                return budget_receipt
            if re_observe:
                try:
                    self.observe(
                        label=f"perform_on_error_retry_{retry}",
                        verbosity=verbosity,
                    )
                except Exception as exc:
                    stopped = dict(last_receipt)
                    stopped["status"] = STEP_FAILED
                    stopped["error"] = (
                        "on_error recovery could not establish fresh state: "
                        f"{type(exc).__name__}: {exc}"
                    )
                    stopped["recovery"] = recovery_receipt
                    stopped["on_error_attempts"] = on_error_attempts
                    return stopped

            if deadline is not None and time.monotonic() >= deadline:
                budget_receipt = self._perform_budget_receipt(
                    step_id, self._perform_revision()
                )
                budget_receipt["recovery"] = recovery_receipt
                budget_receipt["on_error_attempts"] = on_error_attempts
                return budget_receipt

            # 3. Retry the original step
            retry_receipt = self._perform_step(
                step, step_id, verbosity=verbosity, deadline=deadline
            )
            last_receipt = retry_receipt
            attempt_record["retry_status"] = retry_receipt["status"]

            if retry_receipt["status"] in {STEP_VERIFIED, STEP_APPLIED}:
                retry_receipt["on_error_attempts"] = on_error_attempts
                return retry_receipt

            # A visual refusal is just as terminal on a replay as on the first attempt.
            if retry_receipt["status"] in self._ON_ERROR_BLOCKED or _attached_visual_refused(retry_receipt):
                retry_receipt["on_error_attempts"] = on_error_attempts
                return retry_receipt

        # All retries exhausted → return the last failure, not the stale first one.
        last_receipt["on_error_attempts"] = on_error_attempts
        return last_receipt

    def _perform_fast_click(self, action: Dict[str, Any]) -> Dict[str, Any]:
        """Pre-resolve a click query in-process; rewrite to a coordinate click.

        Returns ``{"action", "target", "receipt"}``. Only clicks targeted by a
        semantic ``query`` (no explicit target/coords) are candidates. The
        rewrite feeds ``_act_once`` its existing fast coords path, so no new
        dispatch code is added — the win is skipping ``backend.click``'s
        ``_find_single`` tree re-walk.
        """
        noop = {"action": action, "target": None, "receipt": None}
        if os.environ.get("VTCU_EXPERIMENTAL_COORD_FAST_PATH", "0") != "1":
            return noop
        if action.get("type") != "click":
            return noop
        query = action.get("query")
        if not query or action.get("target") or action.get("coords"):
            return noop
        if self.scene is None:
            return noop
        if _current_window_ownership_gap(self.backend) is not None:
            # Fall through to _act_once, which refuses the query lookup.
            return noop

        from .scene import resolve_query

        # The experimental path must still resolve from a synchronized scene
        # and stamp the coordinate with the topology generation that produced
        # it. A topology change between resolution and dispatch then fails
        # closed in SessionActMixin instead of clicking an obsolete pixel.
        self._update_topology_guard()
        self._refresh_scene_if_stale()
        if self._topology_guard.generation <= 0:
            return noop
        resolution = resolve_query(self.scene, query, self._previous_targets)
        rstatus = resolution.get("status")
        if rstatus == "ambiguous":
            return {"action": action, "target": None, "receipt": {
                "status": STEP_AMBIGUOUS,
                "action": {"type": "click"},
                "outcome": None,
                "resolution": self._perform_resolution({"resolution": resolution}),
                "expectations": None,
            }}
        if rstatus != "resolved":
            return {"action": action, "target": None, "receipt": {
                "status": STEP_UNSUPPORTED,
                "action": {"type": "click"},
                "outcome": None,
                "resolution": self._perform_resolution({"resolution": resolution}),
                "expectations": None,
            }}
        node = (self.scene.get("nodes") or {}).get(resolution["node_id"], {})
        bbox = node.get("screen_bbox") or node.get("bbox") or {}
        if not (bbox.get("width") and bbox.get("height")):
            return noop  # no bbox -> fall back to the selector path
        cx = int(bbox["left"] + bbox["width"] / 2)
        cy = int(bbox["top"] + bbox["height"] / 2)
        coordinate_action = {
            "type": "click",
            "coords": [cx, cy],
            "relative": False,
            "display_generation": self._topology_guard.generation,
        }
        return {
            "action": coordinate_action,
            "target": resolution["node_id"],
            "receipt": None,
        }

    def _perform_final_expect(
        self,
        final_expect: Dict[str, Any],
        *,
        before_scene: Optional[Dict[str, Any]],
        verbosity: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """Verify a plan-level expectation against the current scene.

        Reuses :func:`check_expectations` over the plan's baseline and final
        scene. Transition expectations therefore remain truthful.
        """
        if before_scene is None or self.scene is None:
            return {
                "expectations_met": None,
                "passed": None,
                "error": "baseline or final scene unavailable",
            }
        try:
            from .scene import check_expectations, summarize_effects

            effects = summarize_effects(before_scene, self.scene)
            verdict = check_expectations(
                effects,
                final_expect,
                before_scene=before_scene,
                after_scene=self.scene,
            )
            if not isinstance(verdict, dict):
                verdict = {"expectations_met": bool(verdict)}
            verdict["passed"] = verdict.get("expectations_met")
            return verdict
        except Exception as exc:  # pragma: no cover - defensive
            return {
                "expectations_met": None,
                "passed": None,
                "error": f"{type(exc).__name__}: {exc}",
            }

    # -- compact projections + small helpers -------------------------------

    @staticmethod
    def _perform_step_id(step: Dict[str, Any], index: int) -> str:
        sid = step.get("step_id")
        return str(sid) if sid else f"step_{index}"

    def _perform_revision(self) -> int:
        journal = getattr(self, "event_journal", None)
        try:
            return int(journal.revision) if journal is not None else 0
        except Exception:
            return 0

    @staticmethod
    def _perform_target(result: Dict[str, Any]) -> Optional[str]:
        resolution = result.get("resolution")
        if isinstance(resolution, dict):
            # Two shapes reach here: the raw ``resolve_query`` dict of a
            # failed resolution (id under ``node_id``) and the compacted
            # success block ``_act_once`` attaches (id under ``matched``).
            # Reading only ``node_id`` made every success receipt report
            # ``target: null``.
            for key in ("node_id", "matched"):
                if resolution.get(key):
                    return str(resolution[key])
        target = result.get("target")
        return str(target) if target else None

    @staticmethod
    def _perform_expectations(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        exp = result.get("expectations")
        if not isinstance(exp, dict):
            return None
        met = exp.get("expectations_met")
        return {
            "expectations_met": met,
            # Compatibility alias for the short-lived L5R receipt shape.
            "passed": met,
            "results": exp.get("results", []),
            "note": exp.get("note"),
        }

    def _perform_budget_receipt(
        self, step_id: str, revision_before: int
    ) -> Dict[str, Any]:
        return {
            "step_id": step_id,
            "status": STEP_BUDGET,
            "error": "perform deadline exhausted before safe completion",
            "revision_before": revision_before,
            "revision_after": self._perform_revision(),
        }

    @staticmethod
    def _perform_resolution(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        resolution = result.get("resolution")
        if not isinstance(resolution, dict):
            return None
        # Error path: the raw resolve_query dict (status/node_id/matches).
        # Success path: the compact block ``_act_once`` attaches (query/
        # matched/path/alternatives) — no explicit status, because reaching
        # that code means the query resolved.
        matched = resolution.get("node_id") or resolution.get("matched")
        candidates = resolution.get("matches")
        path = resolution.get("path")
        if path is None and isinstance(candidates, list) and candidates:
            path = (candidates[0] or {}).get("path")
        return {
            "status": resolution.get("status")
            or ("resolved" if matched else None),
            "matched": matched,
            "alternatives": resolution.get("alternatives"),
            "candidates": candidates,
            "path": path,
        }
