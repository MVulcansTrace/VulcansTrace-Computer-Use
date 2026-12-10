"""Mission admission is decided under one executor's ownership of its mission
context, from that context's lifecycle facts - never from a display cache.

What these tests guard against, each reproduced with real routers, sessions,
RunJournals and checkpoint chains:

- A step's receipt commit failed after its real write; `mission_status`
  still said `running` without that step, and the next `mission_run` was
  admitted and wrote again. A raw `OSError` escaped `process()`.
- Over identical terminal-unknown or dead-prepared durable state, a
  fresh router admitted a new mission unless a named status read had first
  selected the unresolved run - and a later read could select it away.
- Two executors - two new missions, or a resume settling a run its original
  executor was still driving - overlapped in one checkpoint root and
  collided only at a later immutable-file write.
- The lifecycle was read from outcome labels alone: a `paused`
  (or `completed`/`failed`) run whose own durable receipt measured an
  unresolved, unknown or unmeasured effect held nothing, could be neither
  resumed nor disposed, and a fresh process wrote again over it.
- A settled label concealed an unresolved effect the run's
  own evidence retained - beside a `verified` or `applied` step, inside a
  child-journal recovery, behind a composite completion the runner declined -
  and a reconciled lost acknowledgement cannot be told apart from the same
  receipt beside an independently unresolved auxiliary effect.
- A step recovered `not_applied` from its bound child journal was
  redispatched by its label beside an unresolved effect that journal recorded,
  while the same evidence on a live receipt refused the retry. Resume now
  decides a recovered step's retry from that bound evidence by the live rule.
- A recovery persisted by an earlier build (an error row's `execution`
  dropped from the answer, or no binding at all), and an answer from a child
  still on such a build, retained nothing to decide from, so the step was
  redispatched by its label and the next mission admitted. A historical
  recovery acquires no retry or admission authority because an older
  projection omitted its evidence - such an answer, which a recovery of an
  error row that recorded nothing today cannot be told from, is evidence that
  cannot be read.

The rules: the exclusion domain is one checkpoint root (or
one runner's process-local context); active ownership, unresolved execution,
failed persistence and unreconciled in-flight state exclude a new mission;
recovery runs under exclusive ownership; release is validated durable
resolution or an explicit, auditable decision-owner disposition; ownership is
taken before any governed effect, and process death clears nothing durable.
Conservative containment: relevant retained unresolved-effect
evidence holds the context whatever settled its step, until validated
resolution or an authorized disposition.

Every test drives the production router; effects are counted at the WSLg
backend's real `set_text` and `click_at`, child traffic at the lanes and in
the child's journal.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import io
import itertools
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

from src.cli import main as cli_main
from src.platform.dispatch_scope import (
    AUXILIARY,
    ExecutionEvidence,
    mark,
    mark_unknown,
    record_effect,
    record_unresolved,
)
from src import runjournal
from src.runjournal import read_runjournal
from src.sdk import mission_checkpoint
from src.sdk.client import serve_jsonl
from src.sdk.contracts import ErrorPayload, Request, Response
from src.sdk.mission_admission import (
    DISPOSITIONS_DIRECTORY,
    CheckpointRootMissionDomain,
    MissionAdmissionError,
    mission_lifecycle,
    record_disposition,
    run_directory_name,
    scan_checkpoint_root,
)
from src.sdk.mission_checkpoint import MissionCheckpointJournal
from unittest.mock import patch

import tests.test_mission_composite_completion as fx
from tests.sdk import test_mission as local_fx

_ROOT = Path(__file__).resolve().parents[1]
_TYPE = {
    "command": "type",
    "mode": "best_effort",
    "query": {"name": "Ask the Security Agent", "role": "textbox"},
    "replace": True,
}


def _type_plan(text: str, mission_id: str = "admission-subject") -> Dict[str, Any]:
    """windows -> attach the WSLg fixture -> a real text write -> observe."""
    plan = fx._plan({**_TYPE, "text": text})
    plan["mission_id"] = mission_id
    plan["evidence"]["controlled_text"] = [text]
    return plan


def _writes(desktop: fx._Desktop) -> List[str]:
    """Every real text write the WSLg backend performs from now on."""
    backend = desktop.sessions[0].backend
    writes: List[str] = []
    original = backend.set_text

    def set_text(text: str = "", **selector: Any) -> Any:
        writes.append(text)
        return original(text=text, **selector)

    backend.set_text = set_text
    return writes


def _error(answer: Optional[Response]) -> Dict[str, Any]:
    assert answer is not None and answer.ok is False and answer.error is not None
    return answer.error.to_dict()


def _result(answer: Optional[Response]) -> Dict[str, Any]:
    assert answer is not None and answer.ok is True and answer.result is not None
    return answer.result


def _tree(root: Path) -> Dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _blocking(answer: Response) -> List[tuple[Any, ...]]:
    refusal = _error(answer)
    assert refusal["type"] == "MissionUncertaintyRefused"
    assert refusal["details"]["code"] == "unresolved_mission_uncertainty"
    assert refusal["details"]["dispatch_allowed"] is False
    return [
        (run["run_id"], run["lifecycle"], run["recovery"])
        for run in refusal["details"]["admission"]["blocking_runs"]
    ]


@contextmanager
def _failing_commit(
    reason: Optional[str],
    *,
    step_id: Optional[str] = None,
    seam: str = "append",
    sticky: bool = False,
) -> Iterator[Dict[str, int]]:
    """Fail the commit of one checkpoint - ``reason``, for ``step_id`` when
    given - at one persistence seam: before anything is written
    (``append``), at its detached receipt (``receipt``), at the latest-pointer
    rename (``pointer``), or just after that rename landed, the
    lost-acknowledgement model (``pointer_after``). ``sticky``: once it has
    failed, every later commit fails too - the store stays broken."""

    fired = {"count": 0}
    selected = {"active": False}
    original_append = MissionCheckpointJournal.append
    original_write = mission_checkpoint._write_immutable
    original_replace = os.replace

    def fault() -> None:
        fired["count"] += 1
        raise OSError(errno.ENOSPC, "injected mission persistence fault")

    def armed() -> bool:
        return selected["active"] and fired["count"] == 0

    def append(journal: Any, **kwargs: Any) -> Any:
        if sticky and fired["count"]:
            fault()
        holder = kwargs.get("inflight") or kwargs.get("step_receipt") or {}
        target = (reason is None or kwargs.get("reason") == reason) and (
            step_id is None or holder.get("step_id") == step_id
        )
        previous = selected["active"]
        selected["active"] = target
        try:
            if seam == "append" and armed():
                fault()
            return original_append(journal, **kwargs)
        finally:
            selected["active"] = previous

    def write_immutable(path: Path, content: bytes) -> None:
        if seam == "receipt" and armed() and path.parent.name == "steps":
            fault()
        return original_write(path, content)

    def replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        hit = seam in {"pointer", "pointer_after"} and armed() and Path(dst).name == "latest.json"
        if hit and seam == "pointer":
            fault()
        result = original_replace(src, dst, *args, **kwargs)
        if hit and seam == "pointer_after":
            fault()
        return result

    with patch.object(MissionCheckpointJournal, "append", append), patch.object(
        mission_checkpoint, "_write_immutable", write_immutable
    ), patch.object(mission_checkpoint.os, "replace", replace):
        yield fired


def _reopen(root: Path, command: str) -> fx._Desktop:
    """A fresh router and sessions over a dead host's directories, with the
    attachment its checkpoint names restored (what `_restart` does)."""
    fresh = fx._Desktop(root, command)
    fresh.process("windows", request_id="restore-inventory")
    restored = fresh.process(
        "attach", request_id="restore-attach", platform="wslg",
        window_id="9001", title="VulcansTrace", mode=fx._MODE,
    )
    assert restored.ok, restored.error
    return fresh


def _terminal_unknown_root(root: Path) -> str:
    """A root whose only run is terminally `unknown`: a workspace `find`
    whose completion could not be committed, recovered by a fresh router
    under the child-journal rule (its forwarded request is clock-shaped, so
    nothing binds)."""
    desktop = fx._Desktop(root, "find")
    plan = fx._plan(copy.deepcopy(fx._FIND))
    with _failing_commit("dispatch_completed", step_id="subject"):
        _error(desktop.process("mission_run", manifest=plan))
    run_id = _result(desktop.process("mission_status"))["run_id"]
    fresh = fx._restart(desktop)
    resumed = fx._resume(fresh, run_id, plan)
    assert resumed.ok and resumed.result is not None
    assert resumed.result["mission_outcome"] == "unknown"
    fresh.close()
    return run_id


# -- live failure containment -------------------------------------------------


@pytest.mark.parametrize("seam", ["receipt", "pointer"])
def test_a_receipt_commit_that_fails_after_a_real_write_stops_the_run_and_holds_its_root(
    tmp_path: Path, seam: str
) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    with _failing_commit("step_finished", step_id="subject", seam=seam):
        first = desktop.process("mission_run", manifest=_type_plan("ADMISSION-001"))

    error = _error(first)
    assert error["type"] == "MissionCheckpointError"
    checkpoint = error["details"]["checkpoint"]
    assert checkpoint["code"] == "checkpoint_publication_failed"
    assert checkpoint["checkpoint_reason"] == "step_finished"
    assert checkpoint["error_type"] == "OSError"
    run_id = checkpoint["run_id"]
    assert writes == ["ADMISSION-001"]
    head = fx._latest(tmp_path, run_id)
    assert head["reason"] == "before_dispatch"
    assert head["inflight"]["step_id"] == "subject"

    for status in (
        desktop.process("mission_status").result,
        desktop.process("mission_status", run_id=run_id).result,
    ):
        assert status is not None and status["run_id"] == run_id
        assert (status["status"], status["mission_outcome"]) == ("interrupted", "unknown")
        assert [step["step_id"] for step in status["task_steps"]] == [
            "inventory", "attach", "subject",
        ]
        assert fx._step(status, "subject")["outcome"] == "verified"
        interruption = status["interruption"]
        assert interruption["cause"] == "checkpoint_publication_failed"
        assert interruption["checkpoint_reason"] == "step_finished"
        assert interruption["dispatch_without_acknowledged_receipt"]["step_id"] == "subject"
        assert interruption["acknowledged_checkpoint"]["checkpoint_sha256"] == head[
            "checkpoint_sha256"
        ]
        assert interruption["recovery"] == "mission_resume"

    calls, mission_bytes = len(desktop.calls), _tree(tmp_path / "mission")
    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(second) == [(run_id, "in_flight", "mission_resume")]
    assert _error(second)["details"]["run_id"] == run_id
    # Refused before any child request, any write, and any durable byte.
    assert len(desktop.calls) == calls
    assert writes == ["ADMISSION-001"]
    assert _tree(tmp_path / "mission") == mission_bytes
    desktop.close()


def test_the_hold_needs_no_failure_record_even_when_nothing_more_can_commit(
    tmp_path: Path,
) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    with _failing_commit("step_finished", step_id="subject", sticky=True) as fired:
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]
        refused = desktop.process(
            "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
        )
        # Recovery is authorized, but its own commit fails too: it stops,
        # typed, and the run still holds the root.
        resumed = desktop.process("mission_resume", run_id=run_id, manifest=plan)
        again = desktop.process(
            "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
        )

    assert fired["count"] == 2
    assert _blocking(refused) == [(run_id, "in_flight", "mission_resume")]
    stopped = _error(resumed)["details"]["resume"]
    assert (stopped["code"], stopped["checkpoint_reason"]) == (
        "checkpoint_publication_failed", "inflight_reconciled",
    )
    assert _blocking(again) == [(run_id, "in_flight", "mission_resume")]
    status = desktop.process("mission_status", run_id=run_id).result
    assert status is not None and status["status"] == "interrupted"
    assert fx._step(status, "subject")["outcome"] == "applied"
    assert writes == ["ADMISSION-001"]
    desktop.close()


@pytest.mark.parametrize("route", ["find", "brief"])
def test_a_composite_completion_that_cannot_commit_keeps_its_code_and_holds_the_root(
    tmp_path: Path, route: str
) -> None:
    desktop = fx._Desktop(tmp_path, route)
    writes = _writes(desktop)
    with _failing_commit("dispatch_completed", step_id="subject"):
        first = desktop.process(
            "mission_run", manifest=fx._plan(copy.deepcopy(fx._ROUTES[route]))
        )
    checkpoint = _error(first)["details"]["checkpoint"]
    assert checkpoint["code"] == "completion_publication_failed"
    status = _result(desktop.process("mission_status"))
    run_id = status["run_id"]
    assert status["status"] == "interrupted"
    assert status["interruption"]["checkpoint_reason"] == "dispatch_completed"
    assert status["interruption"]["dispatch_without_acknowledged_receipt"]["step_id"] == "subject"

    calls = len(desktop.calls)
    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(second) == [(run_id, "in_flight", "mission_resume")]
    assert len(desktop.calls) == calls and writes == []
    assert checkpoint["run_id"] == run_id
    desktop.close()


def test_a_cleanup_receipt_that_fails_after_its_write_holds_the_root(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("CLEANUP-001", "admission-cleanup")
    plan["steps"] = plan["steps"][:2]
    plan["cleanup"] = [
        {"step_id": "subject", "platform": "wslg", "request": {**_TYPE, "text": "CLEANUP-001"}}
    ]
    with _failing_commit("cleanup_step_finished", step_id="subject", seam="receipt"):
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]
    assert writes == ["CLEANUP-001"]
    assert fx._latest(tmp_path, run_id)["reason"] == "before_cleanup_dispatch"
    status = desktop.process("mission_status").result
    assert status is not None and status["status"] == "interrupted"
    assert [step["step_id"] for step in status["cleanup_steps"]] == ["subject"]

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(second) == [(run_id, "in_flight", "mission_resume")]
    assert writes == ["CLEANUP-001"]
    desktop.close()


def test_a_lost_commit_acknowledgement_holds_the_root_until_recovery_finishes_without_rewriting(
    tmp_path: Path,
) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    with _failing_commit("step_finished", step_id="subject", seam="pointer_after"):
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]
    # The commit landed; only its acknowledgement was lost. The head is a
    # running one that no executor advances.
    assert fx._latest(tmp_path, run_id)["reason"] == "step_finished"
    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(second) == [(run_id, "interrupted", "mission_resume")]

    resumed = fx._resume(desktop, run_id, plan)
    assert resumed.ok and resumed.result is not None
    assert resumed.result["mission_outcome"] == "verified"
    assert writes == ["ADMISSION-001"]

    third = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert third.ok and writes == ["ADMISSION-001", "ADMISSION-002"]
    desktop.close()


def test_recovery_that_reaches_a_resolved_head_releases_the_root(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    with _failing_commit("step_finished", step_id="subject", seam="receipt"):
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]

    resumed = fx._resume(desktop, run_id, plan)
    assert resumed.ok and resumed.result is not None
    subject = fx._step(resumed.result, "subject")
    # Settled by its own bound child journal: applied, never rewritten.
    assert subject["outcome"] == "applied"
    assert subject["child_request_identity"]["bound"] is True
    assert resumed.result["status"] == "completed"
    assert writes == ["ADMISSION-001"]
    # The live interruption is superseded by the recovery's own state.
    status = desktop.process("mission_status", run_id=run_id).result
    assert status is not None and status["status"] == "completed"

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert second.ok and writes == ["ADMISSION-001", "ADMISSION-002"]
    desktop.close()


# -- controls: nothing becomes a permanent poison -----------------------------


def test_a_start_that_never_committed_holds_nothing(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    with _failing_commit("run_started", seam="pointer"):
        first = desktop.process("mission_run", manifest=_type_plan("ADMISSION-001"))
    assert _error(first)["details"]["checkpoint"]["checkpoint_reason"] == "run_started"
    status = desktop.process("mission_status").result
    assert status is not None and status["status"] == "interrupted"
    assert status["interruption"]["acknowledged_checkpoint"] is None
    assert writes == []

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert second.ok and second.result is not None
    assert second.result["mission_outcome"] == "verified"
    assert writes == ["ADMISSION-002"]
    desktop.close()


def test_a_completed_run_whose_proof_was_not_recorded_holds_nothing(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    with _failing_commit("proof_bundle_sealed"):
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]
    assert fx._latest(tmp_path, run_id)["reason"] == "run_completed"

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert second.ok and writes == ["ADMISSION-001", "ADMISSION-002"]
    # The unchanged resume finishes sealing and dispatches nothing.
    calls = len(desktop.calls)
    sealed = fx._resume(desktop, run_id, plan)
    assert sealed.ok and sealed.result is not None
    assert sealed.result["proof_bundle"]["passed"] is True
    assert len(desktop.calls) == calls
    desktop.close()


def test_an_exact_not_applied_pause_holds_nothing(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    desktop.hook = lambda lane, request: Response(
        ok=True, protocol=11, request_id=str(request.id),
        result={"status": "ok", "outcome": "not_applied"},
    )
    paused = desktop.process("mission_run", manifest=_type_plan("ADMISSION-001"))
    assert paused.ok and paused.result is not None
    assert (paused.result["status"], paused.result["mission_outcome"]) == ("paused", "not_applied")
    desktop.hook = None

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert second.ok and writes == ["ADMISSION-002"]
    desktop.close()


# -- R-1: a run's own execution evidence, never its label alone --------------


def _answered(result: Dict[str, Any]) -> fx.Hook:
    """The subject's child answers ``result`` instead of acting."""
    return lambda lane, request: Response(
        ok=True, protocol=11, request_id=str(request.id), result=copy.deepcopy(result),
    )


def _failed(details: Dict[str, Any]) -> fx.Hook:
    """The subject's child answers an error carrying ``details``."""
    return lambda lane, request: Response(
        ok=False, protocol=11, request_id=str(request.id),
        error=ErrorPayload(type="ActionFailed", message="failed after invocation",
                           details=copy.deepcopy(details)),
    )


def _measured(**facts: Any) -> Dict[str, Any]:
    """An ``execution`` object as the runner records one: the four measured
    facts and the retry derivation they imply."""
    return ExecutionEvidence(**facts).to_dict()


# The review's witness shapes: the contract's own documented example (primary
# not applied, an auxiliary leg unresolved), an unknown primary invocation, and
# a primary invoked with nothing measuring what it did.
_UNRESOLVED_EFFECTS = _measured(effect="not_applied", auxiliary=True, unresolved_effects=True)
_UNKNOWN_INVOCATION = _measured(primary=None)
_UNMEASURED_EFFECT = _measured(primary=True)
# D2-S: the requested mutation applied, an auxiliary leg beside it unresolved -
# what `backends/win/uia.py` records when a container scroll fails and the
# later click lands.
_UNRESOLVED_SIDE_EFFECT = _measured(
    primary=True, effect="applied", auxiliary=True, unresolved_effects=True
)

#: The review's three R-1 witnesses: the subject's answer, the run's own status
#: and outcome (kept as they were), and what `mission_resume` says (unchanged).
_R1_WITNESSES = {
    "paused-unresolved-effects": (
        _answered({"status": "ok", "outcome": "not_applied", "execution": _UNRESOLVED_EFFECTS}),
        ("paused", "not_applied"), "unresolved_execution_evidence",
    ),
    "paused-unknown-invocation": (
        _answered({"status": "ok", "outcome": "not_applied", "execution": _UNKNOWN_INVOCATION}),
        ("paused", "not_applied"), "unresolved_execution_evidence",
    ),
    "completed-failed-effect-unmeasured": (
        _failed({"outcome": "failed", "execution": _UNMEASURED_EFFECT}),
        ("completed", "failed"), "mission_completed",
    ),
}


@pytest.mark.parametrize("witness", list(_R1_WITNESSES))
def test_a_run_whose_own_evidence_leaves_an_effect_unresolved_holds_its_root_until_disposed(
    tmp_path: Path, witness: str
) -> None:
    hook, outcome, resume_code = _R1_WITNESSES[witness]
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    desktop.hook = hook
    run = _result(desktop.process("mission_run", manifest=plan))
    desktop.hook = None
    run_id = run["run_id"]
    assert (run["status"], run["mission_outcome"]) == outcome
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))

    calls = len(desktop.calls)
    refused = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert len(desktop.calls) == calls and writes == []
    desktop.close()

    # A fresh router reads the hold from the durable evidence alone, and no
    # status read, in any order, moves it.
    fresh = _reopen(tmp_path, "type")
    writes = _writes(fresh)
    for reads in ((), ("named",), ("bare",)):
        for read in reads:
            fresh.process("mission_status", **({"run_id": run_id} if read == "named" else {}))
        calls = len(fresh.calls)
        refused = fresh.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
        assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
        assert len(fresh.calls) == calls and writes == []
    # Recovery and its retry rule are unchanged, and resolve nothing.
    assert fx._resume_code(fx._resume(fresh, run_id, plan)) == resume_code
    assert writes == [] and _tree(fx._run_dir(tmp_path, run_id)) == run_bytes

    # The decision owner's disposition is the D2 exit, and changes nothing
    # about the run itself.
    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="effect reviewed on the desktop",
    )
    assert fx._resume_code(fx._resume(fresh, run_id, plan)) == resume_code
    admitted = fresh.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    fresh.close()


#: A paused step's own measured evidence, and whether resume's retry rule
#: (`MissionRunner._consume_retry_safety`) lets the step be retried.
_PAUSES = {
    "nothing-dispatched": (_measured(effect="not_applied"), True),
    "revalidation-only": (_measured(effect="not_applied", auxiliary=True), True),
    "no-execution-object": (None, True),
    "unresolved-effects": (_UNRESOLVED_EFFECTS, False),
    "unknown-invocation": (_UNKNOWN_INVOCATION, False),
    "unmeasured-effect": (_UNMEASURED_EFFECT, False),
    "unknown-effect": (_measured(primary=True, effect="unknown"), False),
    "applied-under-a-not-applied-label": (_measured(primary=True, effect="applied"), False),
}


@pytest.mark.parametrize("pause", list(_PAUSES))
def test_a_pause_holds_its_root_exactly_when_its_own_evidence_forbids_the_retry(
    tmp_path: Path, pause: str
) -> None:
    execution, retryable = _PAUSES[pause]
    answer: Dict[str, Any] = {"status": "ok", "outcome": "not_applied"}
    if execution is not None:
        answer["execution"] = execution
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    desktop.hook = _answered(answer)
    paused = _result(desktop.process("mission_run", manifest=plan))
    desktop.hook = None
    assert (paused["status"], paused["mission_outcome"]) == ("paused", "not_applied")
    [run] = scan_checkpoint_root(tmp_path / "mission")
    assert (run.lifecycle, run.holds_context) == (
        ("paused", False) if retryable else ("uncertain", True)
    )

    resumed = fx._resume(desktop, paused["run_id"], plan)
    if retryable:
        assert _result(resumed)["mission_outcome"] == "verified"
        assert writes == ["ADMISSION-001"]
    else:
        assert fx._resume_code(resumed) == "unresolved_execution_evidence"
        assert writes == []
    desktop.close()


#: A completed run's stopping or finished subject step as its child answered
#: it, the label the runner gave it, and whether its own evidence holds the
#: root: an unresolved effect recorded beside any label (D2-S), or an invoked,
#: unmeasured effect beside a label that does not establish it.
_COMPLETIONS = {
    "refused-beside-an-unmeasured-effect": (
        _failed({"outcome": "refused", "execution": _UNMEASURED_EFFECT}), "refused", True,
    ),
    "failed-beside-an-unresolved-side-effect": (
        _failed({"outcome": "failed", "execution": _UNRESOLVED_SIDE_EFFECT}), "failed", True,
    ),
    "failed-with-its-effect-applied": (
        _failed({"outcome": "failed", "execution": _measured(primary=True, effect="applied")}),
        "failed", False,
    ),
    "failed-without-an-execution-object": (_failed({"outcome": "failed"}), "failed", False),
    # A settlement establishes the requested effect a primitive left unmeasured.
    "verified-effect-unmeasured": (
        _answered({"status": "ok", "outcome": "verified", "execution": _UNMEASURED_EFFECT}),
        "verified", False,
    ),
    # It resolves nothing else. A lost acknowledgement the session proved
    # applied by its postcondition (`reconciled_applied`) keeps its unknown
    # invocation and unresolved leg, which no record tells apart from an
    # independently unresolved side effect.
    "verified-after-a-proven-lost-acknowledgement": (
        _answered({"status": "ok", "outcome": "verified",
                   "execution": _measured(primary=None, unresolved_effects=True)}),
        "verified", True,
    ),
    "verified-beside-an-unresolved-side-effect": (
        _answered({"status": "ok", "outcome": "verified", "execution": _UNRESOLVED_SIDE_EFFECT}),
        "verified", True,
    ),
    "applied-beside-an-unresolved-side-effect": (
        _answered({"status": "ok", "outcome": "applied", "execution": _UNRESOLVED_SIDE_EFFECT}),
        "applied", True,
    ),
    # Known auxiliary activity beside an applied effect is not uncertainty.
    "verified-beside-known-auxiliary-activity": (
        _answered({"status": "ok", "outcome": "verified",
                   "execution": _measured(primary=True, effect="applied", auxiliary=True)}),
        "verified", False,
    ),
}


@pytest.mark.parametrize("completion", list(_COMPLETIONS))
def test_a_completed_run_holds_its_root_only_while_a_step_leaves_its_effect_unresolved(
    tmp_path: Path, completion: str
) -> None:
    hook, label, holds = _COMPLETIONS[completion]
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    desktop.hook = hook
    done = _result(desktop.process("mission_run", manifest=_type_plan("ADMISSION-001")))
    desktop.hook = None
    assert (done["status"], fx._step(done, "subject")["outcome"]) == ("completed", label)

    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    if holds:
        assert _blocking(second) == [(done["run_id"], "uncertain", "decision_owner_disposition")]
        assert writes == []
    else:
        assert second.ok and writes == ["ADMISSION-002"]
    desktop.close()


def _receipt(outcome: str, execution: Any, **recorded: Any) -> Dict[str, Any]:
    return {"step_id": "subject", "outcome": outcome, "execution": execution, **recorded}


_COMPOSITE = "vtcu.cross_os_mission_composite_completion/2"
_COMPOSITE_V1 = "vtcu.cross_os_mission_composite_completion/1"


def _child(mutation: Optional[bool], disposition: str = "answered", *,
           unresolved: Optional[bool] = None) -> Dict[str, Any]:
    """One child row as the runner keeps it: a frame no one could state has
    no digest and no classification (`mutation: None`); a child that did not
    answer has its effect unresolved, an answered one as its answer said."""
    return {
        "platform": "wslg", "command": "find",
        "request_sha256": None if mutation is None else "d" * 64,
        "mutation": mutation, "disposition": disposition,
        "effect_unresolved": disposition != "answered" if unresolved is None else unresolved,
    }


def _legacy(child: Dict[str, Any]) -> Dict[str, Any]:
    """The same row as a `/1` binding kept it: no effect of its own, and an
    unstated frame recorded as a read."""
    row = {key: value for key, value in child.items() if key != "effect_unresolved"}
    return {**row, "mutation": bool(row["mutation"])}


def _composite(reason: Optional[str], *children: Dict[str, Any],
               schema: str = _COMPOSITE) -> Dict[str, Any]:
    """A composite step's settled receipt and the completion binding the
    runner kept: published (no reason), or declined for `reason`."""
    binding: Dict[str, Any] = {
        "schema": schema, "route": "workspace_find", "source": "dispatch",
        "published": reason is None,
        "children": [{"ordinal": ordinal, **child} for ordinal, child in enumerate(children, start=1)],
    }
    if reason is not None:
        binding["reason"] = reason
    return {"step_id": "subject", "outcome": "verified", "composite_completion": binding}


def _completed(*receipts: Dict[str, Any]) -> Dict[str, Any]:
    return {"status": "completed", "phase": "completed", "task_steps": list(receipts)}


def _recovered(outcome: str, finished: Dict[str, Any]) -> Dict[str, Any]:
    """A receipt recovered from one finished attempt of a child journal its
    recovery bound to the exact child request the step forwards."""
    request_id, digest = "mission-request:" + "a" * 64, "d" * 64
    return {
        "step_id": "subject", "outcome": outcome, "request_id": request_id,
        "reconciled_from_child_journal": True,
        "child_request_identity": {
            "platform": "wslg", "command": "act", "request_sha256": digest,
            "bound": True, "reason": None,
        },
        "child_journal_reconciliation": {
            "request_id": request_id, "command": "act", "request_sha256": digest,
            "attempts": [{"attempt": 1, "command": "act", "request_sha256": digest,
                          "finished": finished}],
        },
    }


#: Heads the fixture does not reach directly: what a receipt's own record
#: establishes, a head no executor advances, a reason or fact no one can read,
#: and relabelled settlements.
_HEADS = {
    "budget-exhausted-after-a-verified-dispatch": (_completed(
        _receipt("budget_exhausted", _UNMEASURED_EFFECT,
                 expectation={"provided": False, "met": False, "dispatch_outcome": "verified"}),
    ), "completed"),
    "budget-exhausted-as-answered": (_completed(
        _receipt("budget_exhausted", _UNMEASURED_EFFECT, expectation={"provided": False}),
    ), "uncertain"),
    "export-refused-after-a-verified-dispatch": (_completed(
        _receipt("failed", _UNMEASURED_EFFECT, export_error={"code": "export_path_missing"}),
    ), "completed"),
    "running-past-an-unresolved-step": ({
        "status": "running", "phase": "cleanup", "next_cleanup_index": 0,
        "task_steps": [_receipt("failed", _UNMEASURED_EFFECT)], "cleanup_steps": [],
    }, "uncertain"),
    "unreadable-blockers": (_completed(
        _receipt("failed", {**_measured(primary=True, effect="applied"),
                            "retry_blocked_by": "requested_mutation_applied"}),
    ), "uncertain"),
    # D2-S: a relabel after the dispatch settled resolves no recorded effect.
    "budget-exhausted-after-a-verified-dispatch-beside-an-unresolved-side-effect": (_completed(
        _receipt("budget_exhausted", _UNRESOLVED_SIDE_EFFECT,
                 expectation={"provided": False, "met": False, "dispatch_outcome": "verified"}),
    ), "uncertain"),
    "export-refused-after-a-verified-dispatch-beside-an-unresolved-side-effect": (_completed(
        _receipt("failed", _UNRESOLVED_SIDE_EFFECT, export_error={"code": "export_path_missing"}),
    ), "uncertain"),
    # An UNKNOWN invocation is an unresolved effect however it was recorded.
    "verified-beside-an-unknown-auxiliary-invocation": (_completed(
        _receipt("verified", _measured(primary=True, effect="applied", auxiliary=None)),
    ), "uncertain"),
    "verified-beside-evidence-no-one-can-read": (_completed(
        _receipt("verified", "lost"),
    ), "uncertain"),
    # An error row's execution the reconciliation carried, but no one can
    # read: never read as resolved.
    "recovered-from-an-error-row-whose-execution-no-one-can-read": (_completed(
        _recovered("applied", {"outcome_certainty": "applied", "response_status": "error",
                               "response_projection": {}, "execution": "lost"}),
    ), "uncertain"),
}


@pytest.mark.parametrize("head", list(_HEADS))
def test_the_lifecycle_credits_only_an_effect_the_receipt_itself_establishes(head: str) -> None:
    state, lifecycle = _HEADS[head]
    assert mission_lifecycle(state) == lifecycle


#: Composite completion bindings, and whether the run that retains them
#: holds: each `/2` child row says whether the route left that
#: child's effect unresolved, which holds whenever the child may have been a
#: mutation - a known one, or one whose frame no one could state - whatever
#: reason, in send order, declined the completion; a row, a reason or a
#: binding no one can read holds too. A `/1` binding never kept that per
#: child, so one that declined its completion cannot show what an earlier
#: reason masked and holds; one that published it can.
_MASKED = _composite("child_identity_unavailable", _child(None), _child(False),
                     _child(True, unresolved=True))
_COMPOSITE_HEADS = {
    "mutating-child-left-unresolved-behind-an-earlier-identity-decline": (_completed(_MASKED), "uncertain"),
    "mutating-child-unanswered-behind-an-earlier-identity-decline": (_completed(
        _composite("child_identity_unavailable", _child(None), _child(True, "raised")),
    ), "uncertain"),
    "declined-for-a-frame-no-one-could-state-alone": (_completed(
        _composite("child_identity_unavailable", _child(None), _child(False), _child(True)),
    ), "completed"),
    "unstated-frame-whose-answer-left-its-effect-unresolved": (_completed(
        _composite("child_identity_unavailable", _child(False), _child(None, unresolved=True)),
    ), "uncertain"),
    "unstated-frame-that-never-answered": (_completed(
        _composite("child_identity_unavailable", _child(False), _child(None, "raised")),
    ), "uncertain"),
    "read-left-unresolved": (_completed(
        _composite(None, _child(False, unresolved=True), _child(True)),
    ), "completed"),
    "published": (_completed(_composite(None, _child(False), _child(False), _child(True))), "completed"),
    "child-row-no-one-can-read": (_completed(
        _composite("child_identity_unavailable", _child(None), {**_child(True), "effect_unresolved": "no"}),
    ), "uncertain"),
    "observation-the-runner-could-not-read": (_completed(
        _composite("child_observation_invalid"),
    ), "uncertain"),
    "unregistered-schema": (_completed(
        _composite(None, _child(False), schema="vtcu.cross_os_mission_composite_completion/3"),
    ), "uncertain"),
    "binding-no-one-can-read": (_completed(
        {"step_id": "subject", "outcome": "verified", "composite_completion": "lost"},
    ), "uncertain"),
    "earlier-attempt-left-unresolved-under-a-settled-retry": ({
        **_completed(_receipt("verified", None)),
        "task_attempts": [_MASKED, _receipt("verified", None)],
    }, "uncertain"),
    "cleanup-step-left-unresolved": ({**_completed(), "cleanup_steps": [_MASKED]}, "uncertain"),
    "v1-declined-for-a-frame-no-one-could-state": (_completed(
        _composite("child_identity_unavailable", _legacy(_child(None)), _legacy(_child(False)),
                   _legacy(_child(True)), schema=_COMPOSITE_V1),
    ), "uncertain"),
    "v1-published": (_completed(
        _composite(None, _legacy(_child(False)), _legacy(_child(True)), schema=_COMPOSITE_V1),
    ), "completed"),
}


@pytest.mark.parametrize("head", list(_COMPOSITE_HEADS))
def test_a_composite_binding_holds_its_run_for_any_child_it_left_unresolved(head: str) -> None:
    state, lifecycle = _COMPOSITE_HEADS[head]
    assert mission_lifecycle(state) == lifecycle


@pytest.mark.parametrize(
    "execution", [None, _UNRESOLVED_EFFECTS], ids=["no-execution-object", "unresolved-effects"]
)
def test_a_process_local_pause_holds_the_router_only_when_its_evidence_forbids_the_retry(
    execution: Optional[Dict[str, Any]],
) -> None:
    router, _, windows, _ = local_fx._router()
    windows.act_outcome = "not_applied"
    original = windows.process

    def answer(request: Request) -> Response:
        response = original(request)
        if request.command == "act" and execution is not None and response.result is not None:
            response.result["execution"] = copy.deepcopy(execution)
        return response

    windows.process = answer
    manifest = local_fx._verified_manifest()
    paused = _result(router.process(Request(command="mission_run", args={"manifest": manifest})))
    assert (paused["status"], paused["mission_outcome"]) == ("paused", "not_applied")
    acts = sum(request.command == "act" for request in windows.requests)

    second = router.process(Request(command="mission_run", args={"manifest": manifest}))
    if execution is None:
        assert second.ok
    else:
        assert _blocking(second) == [(paused["run_id"], "uncertain", "none")]
        assert sum(request.command == "act" for request in windows.requests) == acts


# -- D2-S: retained unresolved-effect evidence, whatever settled the step ----


#: The subject step clicks the fixture's Agent Tools toggle and asks the
#: session to verify it reads selected afterwards: the postcondition a lost
#: acknowledgement is reconciled against (`reconciled_applied`).
_CLICK = {
    "command": "act",
    "mode": "best_effort",
    "action": {"type": "click", "coords": {"x": 1, "y": 2}},
    "expect": {"state": {"tree:agenttoolstogglebutton.selected": True}},
}

#: What the WSLg backend's OS boundary does on the subject's click, as the
#: production sites record it: an auxiliary preparation leg, a side effect it
#: could not resolve (`backends/win/uia.py` after a failed container scroll),
#: a lost click acknowledgement, a preparation that fails before the click,
#: and a click whose effect the scope recorded before the host died inside
#: the child (`dies_inside`: the effect it recorded, after an invocation it
#: could confirm or - `unknown_invocation` - could not), or before the scope
#: recorded anything at all (`dies_bare`).
_CLICK_FAULTS: Dict[str, Dict[str, Any]] = {
    "selected": {},
    "auxiliary-then-selected": {"auxiliary": True},
    "auxiliary-unresolved-then-selected": {"auxiliary": True, "unresolved": True},
    "lost-ack-proved": {"lost_ack": True},
    "lost-ack-proved-beside-an-unresolved-auxiliary": {
        "auxiliary": True, "unresolved": True, "lost_ack": True,
    },
    "preparation-unresolved": {"unresolved": True, "before_click": True},
    "preparation-moved-the-desktop": {"auxiliary": True, "before_click": True},
    "died-inside-the-child-beside-an-unresolved-auxiliary": {
        "auxiliary": True, "unresolved": True, "dies_inside": "not_applied",
    },
    "died-inside-the-child-after-an-applied-click-beside-an-unresolved-auxiliary": {
        "auxiliary": True, "unresolved": True, "dies_inside": "applied",
    },
    "died-inside-the-child-beside-resolved-auxiliary-activity": {
        "auxiliary": True, "dies_inside": "not_applied",
    },
    "died-inside-the-child-after-an-invocation-it-could-not-confirm": {
        "unknown_invocation": True, "dies_inside": "not_applied",
    },
    "died-inside-the-child-after-a-click-that-did-not-apply": {"dies_inside": "not_applied"},
    "died-inside-the-child-before-anything-was-measured": {"dies_bare": True},
}


def _click_plan() -> Dict[str, Any]:
    plan = fx._plan(copy.deepcopy(_CLICK))
    plan["mission_id"] = "admission-click"
    return plan


def _fault_click(desktop: fx._Desktop, fault: str) -> None:
    """Fault only the WSLg backend's click and tree read; the session, its
    scope, its reconciliation and the runner stay production code."""
    spec = _CLICK_FAULTS[fault]
    backend = desktop.sessions[0].backend
    selected = {"value": False}
    click_at, snapshot_tree = backend.click_at, backend.snapshot_tree

    def click(x: Any, y: Any, **kwargs: Any) -> Any:
        if spec.get("auxiliary"):
            mark("fixture: preparation", ownership=AUXILIARY)
        if spec.get("unresolved"):
            record_unresolved("fixture_auxiliary_left_unresolved")
        if spec.get("before_click"):
            raise RuntimeError("pointer preparation failed")
        if spec.get("dies_bare"):
            raise fx._HostDied("the host died inside the child before its scope recorded anything")
        if spec.get("dies_inside"):
            # The scope records the click - invoked, its effect known - and
            # the host then dies inside the child: `session.process` journals
            # an error row (`record_error`) and re-raises, so no response
            # exists and that row's own `execution` is all that recorded it.
            if spec.get("unknown_invocation"):
                mark_unknown("fixture: click acknowledgement lost")
            else:
                mark()
            record_effect(spec["dies_inside"])
            selected["value"] = spec["dies_inside"] == "applied"
            raise fx._HostDied("the host died inside the child after its scope recorded the click")
        selected["value"] = True
        if spec.get("lost_ack"):
            mark_unknown("fixture: click acknowledgement lost")
            raise RuntimeError("Did not receive a reply")
        return click_at(x, y, **kwargs)

    def tree() -> Any:
        snapshot = snapshot_tree()
        for node in snapshot.get("controls", []):
            if node.get("automation_id") == "AgentToolsToggleButton":
                node["states"] = ["enabled", "visible"] + (["selected"] if selected["value"] else [])
        return snapshot

    backend.click_at, backend.snapshot_tree = click, tree


#: A click the session settled `verified`, and whether what its own
#: execution evidence recorded beside it holds the root.
_SETTLED = {
    # A lost acknowledgement proven applied by its postcondition (E) ...
    "lost-ack-proved": True,
    # ... the same beside an independently unresolved auxiliary effect (E+U),
    # whose receipt no record tells apart from E ...
    "lost-ack-proved-beside-an-unresolved-auxiliary": True,
    # ... and an unresolved auxiliary effect beside an applied click (U).
    "auxiliary-unresolved-then-selected": True,
    # Controls: a clean click, and auxiliary activity that left nothing
    # unresolved.
    "selected": False,
    "auxiliary-then-selected": False,
}


@pytest.mark.parametrize("fault", list(_SETTLED))
def test_a_settled_step_beside_an_unresolved_effect_holds_its_root_until_disposed(
    tmp_path: Path, fault: str
) -> None:
    desktop = fx._Desktop(tmp_path, "act")
    _fault_click(desktop, fault)
    writes = _writes(desktop)
    run = _result(desktop.process("mission_run", manifest=_click_plan()))
    run_id = run["run_id"]
    assert (run["status"], fx._step(run, "subject")["outcome"]) == ("completed", "verified")
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))

    calls = len(desktop.calls)
    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    if not _SETTLED[fault]:
        assert second.ok and writes == ["ADMISSION-002"]
        desktop.close()
        return
    assert _blocking(second) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert len(desktop.calls) == calls and writes == []
    desktop.close()

    # A fresh router reads the hold from the durable evidence alone, and no
    # status read, in any order, moves it.
    fresh = _reopen(tmp_path, "act")
    writes = _writes(fresh)
    for reads in ((), ("named",), ("bare",), ("bare", "named")):
        for read in reads:
            fresh.process("mission_status", **({"run_id": run_id} if read == "named" else {}))
        calls = len(fresh.calls)
        refused = fresh.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
        assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
        assert len(fresh.calls) == calls and writes == []
    # The run itself is unchanged: it completed, and resume says so.
    assert fx._resume_code(fx._resume(fresh, run_id, _click_plan())) == "mission_completed"

    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="the click's side effects were reviewed on the desktop",
    )
    admitted = fresh.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    fresh.close()


#: A click the child journalled before the host died - before the runner
#: committed its receipt - recovered by a fresh router from that child
#: journal, bound to the exact child request: the outcome recovery
#: takes from the journal's certainty, and whether the run then holds its
#: root.
_RECOVERED = {
    # Recovered `applied` by the journal's certainty; the unresolved
    # auxiliary effect is retained only in the bound journal attempt.
    "auxiliary-unresolved-then-selected": ("applied", True),
    # Recovered `not_applied` beside the same unresolved effect. Resume reads
    # the retry from that bound attempt's evidence, as it reads a live
    # receipt's, and refuses it; the attempt the run retains still
    # records the effect, so the run holds.
    "preparation-unresolved": ("not_applied", True),
    # The host died inside the child, which journalled an error row and
    # no response. The recovered attempt keeps that row's own `execution`, so
    # its unresolved auxiliary effect refuses the retry of the `not_applied`
    # recovery and holds the root - and holds beside an applied click that is
    # never dispatched again.
    "died-inside-the-child-beside-an-unresolved-auxiliary": ("not_applied", True),
    "died-inside-the-child-after-an-applied-click-beside-an-unresolved-auxiliary": (
        "applied", True,
    ),
    # Controls: an error row whose auxiliary activity left nothing unresolved
    # (retried after the target revalidation its evidence demands), and a
    # clean click recovered `applied`; nothing holds.
    "died-inside-the-child-beside-resolved-auxiliary-activity": ("not_applied", False),
    "selected": ("applied", False),
}


def _recovered_attempts(root: Path, run_id: str) -> List[Dict[str, Any]]:
    """The durable receipts a recovery took from the child journal."""
    return [
        attempt
        for attempt in fx._latest(root, run_id)["state"]["task_attempts"]
        if attempt.get("reconciled_from_child_journal")
    ]


def _error_row(root: Path, request_id: str) -> Dict[str, Any]:
    """The `record_error` row the WSLg child journalled for a request."""
    [row] = [
        row
        for row in read_runjournal(root / "wslg" / "runjournal.jsonl")
        if row.get("request_id") == request_id
        and row.get("type") == "dispatch_finished"
        and row.get("response_status") == "error"
    ]
    return row


@pytest.mark.parametrize("fault", list(_RECOVERED))
def test_a_recovered_step_keeps_the_unresolved_effect_its_bound_child_journal_recorded(
    tmp_path: Path, fault: str
) -> None:
    recovered_outcome, holds = _RECOVERED[fault]
    desktop = fx._Desktop(tmp_path, "act", crash="after_child")
    _fault_click(desktop, fault)
    plan = _click_plan()
    run_id, answer = fx._run(desktop, plan)
    assert answer is None  # the host died once the child journalled the click
    fresh = fx._restart(desktop)
    resumed = fx._resume(fresh, run_id, plan)
    if recovered_outcome == "not_applied" and holds:
        assert fx._resume_code(resumed) == "unresolved_execution_evidence"
        assert fresh.subject_dispatches == 0
    else:
        assert _result(resumed)["status"] == "completed"
    [recovered] = _recovered_attempts(tmp_path, run_id)
    assert recovered["child_request_identity"]["bound"] is True
    assert recovered["outcome"] == recovered_outcome
    if recovered_outcome == "applied":
        # Recovered from the journal, never dispatched again.
        assert fx._step(_result(resumed), "subject")["outcome"] == "applied"
        assert fresh.subject_dispatches == 0
    if "dies_inside" in _CLICK_FAULTS[fault]:
        # The attempt keeps the error row's evidence exactly as the child
        # journalled it, beside the row's own certainty.
        row = _error_row(tmp_path, recovered["request_id"])
        [attempt] = recovered["child_journal_reconciliation"]["attempts"]
        assert attempt["finished"]["execution"] == row["execution"]
        assert attempt["finished"]["outcome_certainty"] == row["outcome_certainty"]

    writes = _writes(fresh)
    calls = len(fresh.calls)
    second = fresh.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    if holds:
        assert _blocking(second) == [(run_id, "uncertain", "decision_owner_disposition")]
        assert len(fresh.calls) == calls and writes == []
    else:
        assert second.ok and writes == ["ADMISSION-002"]
    fresh.close()


def test_an_error_rows_unresolved_effect_survives_a_later_recovery_of_its_run(
    tmp_path: Path,
) -> None:
    """Across recovery transitions: the host dies inside the child after
    an applied click beside an unresolved auxiliary effect (an error row, no
    response); the resume recovers the click `applied` without dispatching it
    and the host dies again, after the next step's child answered; a second
    fresh router recovers that step too. The click's recovered receipt keeps
    the row's evidence through it all: the run holds its root for a fresh
    router after every status-read order, a further resume changes nothing,
    and only the decision-owner disposition releases it, its bytes unchanged."""
    desktop = fx._Desktop(tmp_path, "act", crash="after_child")
    _fault_click(
        desktop, "died-inside-the-child-after-an-applied-click-beside-an-unresolved-auxiliary"
    )
    plan = _click_plan()
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    desktop.close()

    looking = fx._Desktop(tmp_path, "observe", crash="after_child")
    looking.process("windows", request_id="restore-inventory")
    assert looking.process(
        "attach", request_id="restore-attach", platform="wslg",
        window_id="9001", title="VulcansTrace", mode=fx._MODE,
    ).ok
    with pytest.raises(fx._HostDied):
        fx._resume(looking, run_id, plan)
    assert [call for call in looking.calls if call[1] == "act"] == []
    fresh = fx._restart(looking)
    resumed = _result(fx._resume(fresh, run_id, plan))
    assert resumed["status"] == "completed"
    assert [call for call in fresh.calls if call[1] == "act"] == []
    assert [
        (attempt["step_id"], attempt["outcome"])
        for attempt in _recovered_attempts(tmp_path, run_id)
    ] == [("subject", "applied"), ("look", "applied")]
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))
    fresh.close()

    reopened = _reopen(tmp_path, "act")
    writes = _writes(reopened)
    for reads in ((), ("named",), ("bare",), ("bare", "named")):
        for read in reads:
            reopened.process("mission_status", **({"run_id": run_id} if read == "named" else {}))
        calls = len(reopened.calls)
        refused = reopened.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
        assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
        assert len(reopened.calls) == calls and writes == []
    assert fx._resume_code(fx._resume(reopened, run_id, plan)) == "mission_completed"

    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="the click's side effects were reviewed on the desktop",
    )
    admitted = reopened.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    reopened.close()


# -- a recovered step's retry is decided from its bound evidence --------


def _subject_request_id(root: Path, run_id: str) -> str:
    """The subject step's request id, from the run's latest checkpoint."""
    latest = fx._latest(root, run_id)
    inflight = latest.get("inflight") or {}
    return str(inflight.get("request_id") or fx._step(latest["state"], "subject")["request_id"])


def _child_attempts(root: Path, request_id: str) -> int:
    """The attempts of one request the WSLg child journalled."""
    return sum(
        1
        for row in read_runjournal(root / "wslg" / "runjournal.jsonl")
        if row.get("request_id") == request_id and row.get("type") == "request_received"
    )


def _clicks(desktop: fx._Desktop) -> List[Any]:
    """Every invocation of the WSLg backend's click primitive from now on."""
    backend = desktop.sessions[0].backend
    clicks: List[Any] = []
    original = backend.click_at

    def click_at(x: Any, y: Any, **kwargs: Any) -> Any:
        clicks.append((x, y))
        return original(x, y, **kwargs)

    backend.click_at = click_at
    return clicks


def _retry(desktop: fx._Desktop, root: Path, run_id: str, plan: Dict[str, Any]) -> str:
    """Resume the run and say what became of its paused subject step -
    `refused`, `retried`, or `revalidated` (retried after a fresh target
    revalidation) - checked against what really executed: the backend's
    click primitive, the child's journal and the runner's dispatch."""
    request_id = _subject_request_id(root, run_id)
    attempts = _child_attempts(root, request_id)
    dispatches = desktop.subject_dispatches
    clicks = _clicks(desktop)
    calls = len(desktop.calls)
    answer = fx._resume(desktop, run_id, plan)
    revalidated = any(call[2] == "subject:revalidate" for call in desktop.calls[calls:])
    if not answer.ok:
        assert fx._resume_code(answer) == "unresolved_execution_evidence", answer.error
        assert (clicks, desktop.subject_dispatches - dispatches, revalidated) == ([], 0, False)
        assert _child_attempts(root, request_id) == attempts
        return "refused"
    assert _result(answer)["status"] == "completed"
    assert (len(clicks), desktop.subject_dispatches - dispatches) == (1, 1)
    assert _child_attempts(root, request_id) == attempts + 1
    return "revalidated" if revalidated else "retried"


def _journalled_evidence(receipt: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The execution object the one bound attempt of a recovery journalled:
    a response's in its projection, an error row's on the row."""
    [attempt] = receipt["child_journal_reconciliation"]["attempts"]
    finished = attempt["finished"]
    return finished["response_projection"].get("execution") or finished.get("execution")


#: A `not_applied` step whose response was lost, recovered by a fresh router
#: from the child journal its recovery bound to the exact child request
#: - the child answered and the host died before the runner's
#: receipt (a response row), or the host died inside the child (an error row)
#: - and what resume does with it: the decision the live rule
#: takes on a receipt stating the same execution evidence. An error row
#: whose recovered answer carries no `execution` states no evidence to compare:
#: it cannot be told from one an older projection stripped, and is never
#: retried (the historical-recovery section below).
_RETRIES = {
    "preparation-unresolved": "refused",
    "preparation-moved-the-desktop": "revalidated",
    "died-inside-the-child-beside-an-unresolved-auxiliary": "refused",
    "died-inside-the-child-after-an-invocation-it-could-not-confirm": "refused",
    "died-inside-the-child-beside-resolved-auxiliary-activity": "revalidated",
    "died-inside-the-child-after-a-click-that-did-not-apply": "retried",
}


@pytest.mark.parametrize("fault", list(_RETRIES))
def test_a_recovered_step_is_retried_exactly_when_a_live_receipt_with_its_evidence_would_be(
    tmp_path: Path, fault: str
) -> None:
    spec = _CLICK_FAULTS[fault]
    plan = _click_plan()
    root = tmp_path / "recovered"
    desktop = fx._Desktop(
        root, "act", crash=None if {"dies_inside", "dies_bare"} & set(spec) else "after_child"
    )
    _fault_click(desktop, fault)
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    fresh = fx._restart(desktop)
    recovered_decision = _retry(fresh, root, run_id, plan)
    fresh.close()
    [recovered] = _recovered_attempts(root, run_id)
    assert (recovered["outcome"], recovered["child_request_identity"]["bound"]) == (
        "not_applied", True,
    )
    assert "execution" not in recovered
    evidence = _journalled_evidence(recovered)

    # The same evidence on the receipt of a step whose answer arrived.
    live_root = tmp_path / "live"
    live = fx._Desktop(live_root, "act")
    answered: Dict[str, Any] = {"status": "ok", "outcome": "not_applied"}
    if evidence is not None:
        answered["execution"] = evidence
    live.hook = _answered(answered)
    paused = _result(live.process("mission_run", manifest=plan))
    live.hook = None
    assert (paused["status"], paused["mission_outcome"]) == ("paused", "not_applied")
    assert fx._step(paused, "subject").get("execution") == evidence
    fresh = fx._restart(live)
    live_decision = _retry(fresh, live_root, paused["run_id"], plan)
    fresh.close()

    assert recovered_decision == live_decision == _RETRIES[fault]


def test_a_recovery_persisted_before_its_retry_decision_is_refused_from_the_durable_receipt(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """The host dies inside the child beside an unresolved auxiliary effect
    (an error row); the resuming process persists the recovery and dies
    before its retry decision. Every later router decides from the durable
    receipt alone: the retry is refused with nothing executed, the run holds
    its root until the decision owner disposes of it, and a resume after the
    disposition still refuses - the run's bytes unchanged throughout."""
    plan = _click_plan()
    desktop = fx._Desktop(tmp_path, "act")
    _fault_click(desktop, "died-inside-the-child-beside-an-unresolved-auxiliary")
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    original = MissionCheckpointJournal.append

    def append(self: Any, **kwargs: Any) -> Any:
        checkpoint = original(self, **kwargs)
        if kwargs.get("reason") == "inflight_reconciled":
            raise fx._HostDied("the resuming host died after it persisted the recovery")
        return checkpoint

    resuming = fx._restart(desktop)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    with pytest.raises(fx._HostDied):
        fx._resume(resuming, run_id, plan)
    monkeypatch.setattr(MissionCheckpointJournal, "append", original)
    assert resuming.subject_dispatches == 0
    latest = fx._latest(tmp_path, run_id)
    assert latest["reason"] == "inflight_reconciled"
    assert fx._step(latest["state"], "subject")["outcome"] == "not_applied"
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))

    fresh = fx._restart(resuming)
    for _ in range(2):
        assert _retry(fresh, tmp_path, run_id, plan) == "refused"
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    writes = _writes(fresh)
    calls = len(fresh.calls)
    second = fresh.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(second) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert len(fresh.calls) == calls and writes == []

    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="the click's side effects were reviewed on the desktop",
    )
    admitted = fresh.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _retry(fresh, tmp_path, run_id, plan) == "refused"
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    fresh.close()


#: Repeated recovery: the first recovery's retry is dispatched and its
#: response is lost too, so the second recovery reads two bound attempts:
#: (first attempt's fault, what the first resume did, the retry's fault, what
#: the second resume does).
_SECOND_LOSSES = {
    # An unresolved effect the retry journalled refuses the next retry.
    "clean-then-unresolved": (
        "died-inside-the-child-after-a-click-that-did-not-apply", "retried",
        "preparation-unresolved", "refused",
    ),
    # Every bound attempt is read: the first attempt's auxiliary activity
    # still demands the target revalidation before the next retry.
    "moved-then-clean": (
        "died-inside-the-child-beside-resolved-auxiliary-activity", "revalidated",
        "died-inside-the-child-after-a-click-that-did-not-apply", "revalidated",
    ),
}


@pytest.mark.parametrize("losses", list(_SECOND_LOSSES))
def test_a_repeated_recovery_decides_the_retry_from_every_bound_attempt(
    tmp_path: Path, losses: str
) -> None:
    first, first_decision, second, second_decision = _SECOND_LOSSES[losses]
    plan = _click_plan()
    desktop = fx._Desktop(tmp_path, "act")
    _fault_click(desktop, first)
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    request_id = _subject_request_id(tmp_path, run_id)
    resuming = fx._restart(
        desktop, crash=None if "dies_inside" in _CLICK_FAULTS[second] else "after_child"
    )
    _fault_click(resuming, second)
    calls = len(resuming.calls)
    with pytest.raises(fx._HostDied):
        fx._resume(resuming, run_id, plan)
    revalidated = any(call[2] == "subject:revalidate" for call in resuming.calls[calls:])
    assert resuming.subject_dispatches == 1 and _child_attempts(tmp_path, request_id) == 2
    assert ("revalidated" if revalidated else "retried") == first_decision

    fresh = fx._restart(resuming)
    assert _retry(fresh, tmp_path, run_id, plan) == second_decision
    assert [
        len(receipt["child_journal_reconciliation"]["attempts"])
        for receipt in _recovered_attempts(tmp_path, run_id)
    ] == [1, 2]
    fresh.close()


def _forged_attempt(change: Any) -> Any:
    """Change the one bound attempt of the recovered receipt the latest
    checkpoint stops at, in the logical receipt and in the attempt list."""

    def mutate(checkpoint: Dict[str, Any]) -> None:
        state = checkpoint["state"]
        pending = state["task_steps"][state["next_task_index"]]
        for receipt in (pending, state["task_attempts"][-1]):
            [attempt] = receipt["child_journal_reconciliation"]["attempts"]
            change(attempt)

    return mutate


#: A clean recovery whose bound evidence is changed to something no writer
#: of execution evidence produces, or whose binding its own journal answer no
#: longer supports - a forged but internally consistent chain. None of it
#: can permit a retry, and the run holds its root: the resume pointer's hold
#: reads the same evidence (the last case holds by that reading alone).
_UNREADABLE = {
    "an-attempt-naming-another-request-digest": lambda attempt: attempt.update(
        request_sha256="0" * 64
    ),
    "evidence-that-is-not-an-object": lambda attempt: attempt["finished"].update(
        execution="lost"
    ),
    "a-fact-of-the-wrong-type": lambda attempt: attempt["finished"]["execution"].update(
        unresolved_effects="no"
    ),
    "a-derivation-its-facts-do-not-imply": lambda attempt: attempt["finished"][
        "execution"
    ].update(retry_safe=False),
}


@pytest.mark.parametrize("change", list(_UNREADABLE))
def test_bound_evidence_no_writer_produced_cannot_permit_a_retry(
    tmp_path: Path, monkeypatch: Any, change: str
) -> None:
    plan = _click_plan()
    desktop = fx._Desktop(tmp_path, "act")
    _fault_click(desktop, "died-inside-the-child-after-a-click-that-did-not-apply")
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    original = MissionCheckpointJournal.append

    def append(self: Any, **kwargs: Any) -> Any:
        checkpoint = original(self, **kwargs)
        if kwargs.get("reason") == "inflight_reconciled":
            raise fx._HostDied("the resuming host died after it persisted the recovery")
        return checkpoint

    resuming = fx._restart(desktop)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    with pytest.raises(fx._HostDied):
        fx._resume(resuming, run_id, plan)
    monkeypatch.setattr(MissionCheckpointJournal, "append", original)
    fx._resign_latest(tmp_path, run_id, _forged_attempt(_UNREADABLE[change]))

    fresh = fx._restart(resuming)
    assert _retry(fresh, tmp_path, run_id, plan) == "refused"
    [run] = scan_checkpoint_root(tmp_path / "mission")
    assert (run.lifecycle, run.holds_context) == ("uncertain", True)
    fresh.close()


def _answered_attempt(execution: Any = None, **projection: Any) -> Dict[str, Any]:
    """A finished `not_applied` attempt the child journalled from a response."""
    if execution is not None:
        projection["execution"] = execution
    return {"outcome_certainty": "not_applied", "response_status": "ok",
            "response_projection": {"status": "ok", **projection}}


def _error_attempt(execution: Any = None) -> Dict[str, Any]:
    """A finished `not_applied` attempt journalled as an error row, its
    execution carried as the attempt's own."""
    finished: Dict[str, Any] = {"outcome_certainty": "not_applied", "response_status": "error",
                                "response_projection": {}}
    if execution is not None:
        finished["execution"] = execution
    return finished


#: The pause a resume would retry, recovered from its child's journal: a
#: running head stopped at a recovered `not_applied` step whose one bound
#: attempt journalled the given answer, and whether its evidence forbids the
#: retry - which holds the run exactly when resume refuses.
#: A response that published no `execution` is read by its bare dispatch
#: fact, as the runner reads a response. An error row whose answer carries no
#: `execution` - absent, or `null` - cannot be read: an earlier reconciliation
#: dropped what the row recorded, and the answer cannot say which it is.
_RECOVERED_PAUSES = {
    "response-nothing-measured": (_answered_attempt(), False),
    "response-measured-not-applied": (
        _answered_attempt(_measured(primary=True, effect="not_applied")), False,
    ),
    "response-revalidation-only": (
        _answered_attempt(_measured(effect="not_applied", auxiliary=True)), False,
    ),
    "response-unresolved-effects": (_answered_attempt(_UNRESOLVED_EFFECTS), True),
    "response-unmeasured-effect": (_answered_attempt(_UNMEASURED_EFFECT), True),
    "response-bare-unknown-dispatch": (_answered_attempt(dispatched=None), True),
    "error-no-execution-carried": (_error_attempt(), True),
    "error-execution-null": ({**_error_attempt(), "execution": None}, True),
    "error-measured-not-applied": (
        _error_attempt(_measured(primary=True, effect="not_applied")), False,
    ),
    "error-revalidation-only": (
        _error_attempt(_measured(effect="not_applied", auxiliary=True)), False,
    ),
    "error-unknown-invocation": (
        _error_attempt(_measured(primary=None, effect="not_applied")), True,
    ),
    "error-derivation-its-facts-do-not-imply": (
        _error_attempt({**_measured(effect="not_applied"), "retry_safe": False}), True,
    ),
}


@pytest.mark.parametrize("pause", list(_RECOVERED_PAUSES))
def test_a_recovered_pause_holds_its_root_exactly_when_its_bound_evidence_forbids_the_retry(
    pause: str,
) -> None:
    finished, forbids = _RECOVERED_PAUSES[pause]
    receipt = _recovered("not_applied", finished)
    state = {
        "status": "running", "phase": "task", "next_task_index": 0,
        "task_steps": [receipt], "task_attempts": [copy.deepcopy(receipt)],
    }
    assert mission_lifecycle(state) == ("uncertain" if forbids else "interrupted")


# -- Historical recoveries: a retained answer that cannot show the journal ---


@contextmanager
def _answered_as_before_o_d2() -> Iterator[None]:
    """The child answers `request_status` as every earlier reconciliation
    did (`reconcile_runjournal_request`): each attempt's
    `finished` without its error row's own `execution`."""
    original = runjournal.reconcile_runjournal_request

    def reconcile(path: Any, request_id: str) -> Dict[str, Any]:
        answer = original(path, request_id)
        for attempt in answer.get("attempts") or []:
            if isinstance(attempt.get("finished"), dict):
                attempt["finished"].pop("execution", None)
        return answer

    with patch.object(runjournal, "reconcile_runjournal_request", reconcile):
        yield


def _as_before_f_rid(checkpoint: Dict[str, Any]) -> None:
    """Every recovered receipt of the latest checkpoint as an earlier build
    persisted it: the journal's answer and the label it credited from
    that answer, with no `child_request_identity` - it never bound the answer
    to the step."""
    state = checkpoint["state"]
    for key in ("task_steps", "task_attempts"):
        for receipt in state[key]:
            if receipt.get("reconciled_from_child_journal"):
                del receipt["child_request_identity"]


def _recover(root: Path, fault: str, source: str, monkeypatch: Any) -> tuple[str, Dict[str, Any], fx._Desktop]:
    """The click fails as `fault` says and its response is lost; a recovery
    as `source` says follows:

    - `before_o_d2`: a build whose reconciliation dropped an error row's
      `execution` recovers the step, persists the recovery, and its host
      dies before the retry decision;
    - `before_f_rid`: a build that never bound the answer to the step does
      the same;
    - `child_before_o_d2`: today's router recovers the step from a child that
      still answers as before, and decides its retry (`refused`);
    - `now`: today's router recovers the step and decides (`refused`).

    Returns the run id, its plan and an open router for what follows."""
    plan = _click_plan()
    spec = _CLICK_FAULTS[fault]
    desktop = fx._Desktop(
        root, "act", crash=None if {"dies_inside", "dies_bare"} & set(spec) else "after_child"
    )
    _fault_click(desktop, fault)
    run_id, answer = fx._run(desktop, plan)
    assert answer is None
    resuming = fx._restart(desktop)
    if source in {"child_before_o_d2", "now"}:
        with _answered_as_before_o_d2() if source == "child_before_o_d2" else nullcontext():
            assert _retry(resuming, root, run_id, plan) == "refused"
        return run_id, plan, resuming
    original = MissionCheckpointJournal.append

    def append(self: Any, **kwargs: Any) -> Any:
        checkpoint = original(self, **kwargs)
        if kwargs.get("reason") == "inflight_reconciled":
            raise fx._HostDied("the recovering host died before its retry decision")
        return checkpoint

    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    with _answered_as_before_o_d2() if source == "before_o_d2" else nullcontext():
        with pytest.raises(fx._HostDied):
            fx._resume(resuming, run_id, plan)
    monkeypatch.setattr(MissionCheckpointJournal, "append", original)
    assert resuming.subject_dispatches == 0
    if source == "before_f_rid":
        fx._resign_latest(root, run_id, _as_before_f_rid)
    return run_id, plan, fx._restart(resuming)


#: A lost `not_applied` response, recovered so that the answer the recovery
#: retains cannot show what the child journalled: (the click's fault, how
#: the recovery came about). Earlier each was redispatched by its label
#: and the next mission admitted.
_UNSHOWN = {
    # An earlier build recovered the error row; the row had recorded an
    # unresolved auxiliary effect, which the retained answer dropped.
    "error-row-recovered-before-o-d2/unresolved-auxiliary": (
        "died-inside-the-child-beside-an-unresolved-auxiliary", "before_o_d2",
    ),
    # The same, where the row had recorded a click measured not applied: a
    # retry its evidence would permit, had the answer kept it.
    "error-row-recovered-before-o-d2/click-measured-not-applied": (
        "died-inside-the-child-after-a-click-that-did-not-apply", "before_o_d2",
    ),
    # Today's router, from a child still answering as before.
    "error-row-answered-by-a-child-before-o-d2/unresolved-auxiliary": (
        "died-inside-the-child-beside-an-unresolved-auxiliary", "child_before_o_d2",
    ),
    # An earlier build credited the response row's `not_applied` from an
    # answer it never bound to the step.
    "response-row-recovered-before-f-rid/unresolved": (
        "preparation-unresolved", "before_f_rid",
    ),
    # Today's recovery of an error row that recorded nothing: its retained
    # answer equals the first case's apart from ids, digests and timing, so
    # it cannot be told from a stripped one.
    "error-row-recovered-now/nothing-measured": (
        "died-inside-the-child-before-anything-was-measured", "now",
    ),
}


@pytest.mark.parametrize("case", list(_UNSHOWN))
def test_a_recovery_whose_answer_cannot_show_what_its_journal_recorded_is_never_retried(
    tmp_path: Path, monkeypatch: Any, case: str
) -> None:
    """Refused from the durable receipt with nothing executed, again from a
    further router, its bytes unchanged; the run holds its root for a fresh
    router whatever status reads came first; the decision owner's disposition
    admits the next mission and grants the run no retry."""
    fault, source = _UNSHOWN[case]
    run_id, plan, fresh = _recover(tmp_path, fault, source, monkeypatch)
    [recovered] = _recovered_attempts(tmp_path, run_id)
    assert recovered["outcome"] == "not_applied"
    if source == "before_f_rid":
        assert "child_request_identity" not in recovered
    else:
        assert recovered["child_request_identity"]["bound"] is True
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))
    for _ in range(2):
        assert _retry(fresh, tmp_path, run_id, plan) == "refused"
        fresh = fx._restart(fresh)
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    fresh.close()

    reopened = _reopen(tmp_path, "act")
    writes = _writes(reopened)
    for reads in ((), ("named",), ("bare", "named")):
        for read in reads:
            reopened.process("mission_status", **({"run_id": run_id} if read == "named" else {}))
        calls = len(reopened.calls)
        refused = reopened.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
        assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
        assert len(reopened.calls) == calls and writes == []
    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="the recovered click's journal was reviewed",
    )
    admitted = reopened.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _retry(reopened, tmp_path, run_id, plan) == "refused"
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    reopened.close()


#: A historical recovery that credited its step `applied` from an answer
#: that cannot show what the child journalled, after which the run went on
#: and completed: (the click's fault, how the recovery came about).
#: Earlier the next mission was admitted and wrote.
_SETTLED_UNSHOWN = {
    # The error row had recorded an unresolved auxiliary effect beside the
    # applied click; an earlier build dropped it from the answer.
    "error-row-recovered-applied-before-o-d2/unresolved-auxiliary": (
        "died-inside-the-child-after-an-applied-click-beside-an-unresolved-auxiliary",
        "before_o_d2",
    ),
    # An earlier build credited `applied` from an answer it never bound
    # to the step, however clean that answer reads.
    "response-row-recovered-applied-before-f-rid/clean": ("selected", "before_f_rid"),
}


@pytest.mark.parametrize("case", list(_SETTLED_UNSHOWN))
def test_a_historical_recovery_that_settled_its_step_holds_its_root_until_disposed(
    tmp_path: Path, monkeypatch: Any, case: str
) -> None:
    """The run continues past its `applied` step and completes, never
    redispatching it; the recovery it retains holds the root until the
    decision owner disposes of it."""
    fault, source = _SETTLED_UNSHOWN[case]
    run_id, plan, fresh = _recover(tmp_path, fault, source, monkeypatch)
    resumed = _result(fx._resume(fresh, run_id, plan))
    assert resumed["status"] == "completed"
    assert fx._step(resumed, "subject")["outcome"] == "applied"
    assert fresh.subject_dispatches == 0
    fresh.close()
    run_bytes = _tree(fx._run_dir(tmp_path, run_id))

    reopened = _reopen(tmp_path, "act")
    writes = _writes(reopened)
    calls = len(reopened.calls)
    refused = reopened.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
    assert _blocking(refused) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert len(reopened.calls) == calls and writes == []
    [held] = scan_checkpoint_root(tmp_path / "mission")
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        tmp_path / "mission", run_directory=held.run_directory,
        evidence_sha256=held.evidence_sha256, decided_by="decision-owner",
        reason="the recovered click's journal was reviewed",
    )
    admitted = reopened.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _tree(fx._run_dir(tmp_path, run_id)) == run_bytes
    reopened.close()


def _unbound(receipt: Dict[str, Any]) -> Dict[str, Any]:
    """A recovered receipt as an earlier build persisted it: no binding."""
    return {key: value for key, value in receipt.items() if key != "child_request_identity"}


_APPLIED_RESPONSE = {"outcome_certainty": "applied", "response_status": "ok",
                     "response_projection": {"status": "ok"}}
_LIVE_VERIFIED = {"step_id": "subject", "outcome": "verified"}


#: Completed runs a historical recovery is retained in - its step settled
#: `applied`, or redispatched by an older build's label-only retry - and
#: whether they hold: an answer that cannot show what the journal recorded
#: does, wherever the run retains it; one that carries the error row's own
#: evidence is read on it.
_HISTORICAL_HEADS = {
    "applied-from-an-error-row-whose-answer-carries-no-execution": (_completed(
        _recovered("applied", {"outcome_certainty": "applied", "response_status": "error",
                               "response_projection": {}}),
    ), "uncertain"),
    "applied-from-an-answer-never-bound-to-the-step": (_completed(
        _unbound(_recovered("applied", _APPLIED_RESPONSE)),
    ), "uncertain"),
    "redispatched-after-an-error-row-whose-answer-carries-no-execution": ({
        **_completed(_LIVE_VERIFIED),
        "task_attempts": [_recovered("not_applied", _error_attempt()), _LIVE_VERIFIED],
    }, "uncertain"),
    "redispatched-after-an-answer-never-bound-to-the-step": ({
        **_completed(_LIVE_VERIFIED),
        "task_attempts": [_unbound(_recovered("not_applied", _answered_attempt())),
                          _LIVE_VERIFIED],
    }, "uncertain"),
    "redispatched-after-an-error-row-whose-answer-carries-its-evidence": ({
        **_completed(_LIVE_VERIFIED),
        "task_attempts": [
            _recovered("not_applied", _error_attempt(_measured(primary=True, effect="not_applied"))),
            _LIVE_VERIFIED,
        ],
    }, "completed"),
}


@pytest.mark.parametrize("head", list(_HISTORICAL_HEADS))
def test_a_retained_historical_recovery_holds_wherever_the_run_keeps_it(head: str) -> None:
    state, lifecycle = _HISTORICAL_HEADS[head]
    assert mission_lifecycle(state) == lifecycle


#: A workspace find that realizes its one off-viewport match through a
#: second, mutating child, and whether the runner's completion binding then
#: holds the root: answered and resolved, the completion is published; when
#: that child raised, or answered saying its own effect is unknown, the
#: runner declines it as `mutating_child_unresolved`.
_REALIZED = {"answered": False, "answered-unresolved": True, "raised": True}


@pytest.mark.parametrize("realized", list(_REALIZED))
def test_a_composite_step_whose_mutating_child_left_its_effect_unresolved_holds_its_root(
    tmp_path: Path, realized: str
) -> None:
    def hook(lane: str, request: Request) -> Optional[Response]:
        realization = request.args.get("realization") or {}
        if realization.get("enabled") is not True:
            payload = (
                fx._find_payload(lane, "off_viewport") if lane == "wslg" else fx._absent_payload(lane)
            )
        elif realized == "raised":
            raise ConnectionError("lost while realizing")
        else:
            payload = fx._find_payload(lane, "visible")
            if realized == "answered-unresolved":
                payload["execution"] = _measured(primary=True, effect="unknown")
        return Response(ok=True, protocol=11, request_id=str(request.id), result=payload)

    subject = {
        **fx._FIND, "mode": fx._MODE,
        "realization": {"enabled": True, "mechanisms": ["scroll"], "max_view_transitions": 1},
    }
    plan = fx._plan(subject, expect={"all": [{"path": ["status"], "equals": "visible"}]})
    desktop = fx._Desktop(tmp_path, "find")
    desktop.hook = hook
    run = _result(desktop.process("mission_run", manifest=plan))
    desktop.hook = None
    binding = fx._step(run, "subject")["composite_completion"]
    assert binding["published"] is not _REALIZED[realized]

    writes = _writes(desktop)
    second = desktop.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    if _REALIZED[realized]:
        assert binding["reason"] == "mutating_child_unresolved"
        assert _blocking(second) == [(run["run_id"], "uncertain", "decision_owner_disposition")]
        assert writes == []
    else:
        assert second.ok and writes == ["ADMISSION-002"]
    desktop.close()


@pytest.mark.parametrize(
    "execution, holds",
    [(_measured(primary=True, effect="applied"), False), (_UNRESOLVED_SIDE_EFFECT, True)],
    ids=["applied", "applied-beside-an-unresolved-side-effect"],
)
def test_a_process_local_settled_step_beside_an_unresolved_effect_holds_the_router(
    execution: Dict[str, Any], holds: bool
) -> None:
    router, _, windows, _ = local_fx._router()
    original = windows.process

    def answer(request: Request) -> Response:
        response = original(request)
        if request.command == "act" and response.result is not None:
            response.result["execution"] = copy.deepcopy(execution)
        return response

    windows.process = answer
    manifest = local_fx._verified_manifest()
    first = _result(router.process(Request(command="mission_run", args={"manifest": manifest})))
    assert first["status"] == "completed"
    acts = sum(request.command == "act" for request in windows.requests)

    second = router.process(Request(command="mission_run", args={"manifest": manifest}))
    if holds:
        assert _blocking(second) == [(first["run_id"], "uncertain", "none")]
        assert sum(request.command == "act" for request in windows.requests) == acts
    else:
        assert second.ok


class _Answering:
    """A composite child that answers with one execution object."""

    def __init__(self, execution: Dict[str, Any]) -> None:
        self.execution = execution

    def process(self, request: Request) -> Response:
        return Response(
            ok=True, protocol=11, request_id=str(request.id),
            result={"status": "ok", "execution": copy.deepcopy(self.execution)},
        )


def test_admission_reads_an_unresolved_effect_as_composite_completion_reads_a_child() -> None:
    """One notion of an unresolved effect across the designated sources: on
    every execution object the evidence contract can publish, a settled step
    holds its root exactly when the composite-completion contract would call
    the same object, answered by a mutating child, unresolved."""
    from src.sdk.federated_client import _CompositeSends

    tri = (True, False, None)
    for primary in tri:
        for auxiliary in tri:
            for effect in (None, "applied", "not_applied", "unknown"):
                for unresolved in (True, False):
                    execution = _measured(primary=primary, auxiliary=auxiliary,
                                          effect=effect, unresolved_effects=unresolved)
                    sends = _CompositeSends()
                    sends.send("wslg", _Answering(execution), Request(command="find", args={}, id="c"))
                    [send] = sends.sends
                    lifecycle = mission_lifecycle(_completed(_receipt("verified", execution)))
                    assert lifecycle == ("uncertain" if send.effect_unresolved else "completed"), execution


# -- a composite child's own effect, whatever reason declined it -------


def _masked(
    root: Path,
    *,
    answer: str = "auxiliary-unresolved",
    lane: str = "wslg",
    realizing: bool = False,
    plan: Optional[Dict[str, Any]] = None,
) -> tuple[fx._Desktop, Dict[str, Any]]:
    """Run a realizing workspace find whose `lane` adapter cannot state one
    of the step's frames - a read, or (`realizing`) the realizing pass -
    while that pass answers `answer` (`fx._REALIZING_ANSWERS`). Returns the
    router and the run's result."""
    desktop = fx._Desktop(root, "find")
    desktop.hook = fx._realizing_hook(answer)
    fx._unstated_frame(desktop, lane, realizing=realizing)
    run = _result(desktop.process("mission_run", manifest=plan or fx._realizing_plan()))
    desktop.hook = None
    return desktop, run


def _refused_before_any_child(desktop: fx._Desktop, run_id: str, text: str) -> None:
    """A new mission over the root is refused for that run alone - held
    until the decision owner releases it - with no child request, no write."""
    writes = _writes(desktop)
    calls = len(desktop.calls)
    answer = desktop.process("mission_run", manifest=_type_plan(text, text.lower()))
    assert _blocking(answer) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert writes == [] and desktop.calls[calls:] == []


@pytest.mark.parametrize("answer", ["auxiliary-unresolved", "primary-unknown", "raised"])
@pytest.mark.parametrize("lane", ["wslg", "windows"], ids=["first-read", "second-read"])
def test_a_mutating_child_left_unresolved_behind_an_identity_decline_holds_its_root(
    tmp_path: Path, lane: str, answer: str
) -> None:
    """A read whose frame no one could state claimed the decline reason first,
    and the exactly identified realizing pass after it left its effect
    unresolved - beside a known applied effect, with its primary effect
    unknown, or never answering. Its own row keeps that, so the root holds,
    in the router that ran it and in a fresh one, before any competing child
    request or write."""
    desktop, run = _masked(tmp_path, answer=answer, lane=lane)
    assert fx._step(run, "subject")["composite_completion"]["reason"] == "child_identity_unavailable"
    _refused_before_any_child(desktop, run["run_id"], "ADMISSION-002")
    desktop.close()
    fresh = _reopen(tmp_path, "type")
    _refused_before_any_child(fresh, run["run_id"], "ADMISSION-003")
    fresh.close()


@pytest.mark.parametrize("answer", ["auxiliary-unresolved", "raised", "resolved"])
def test_a_realizing_frame_no_one_can_state_holds_its_root_while_its_effect_is_unresolved(
    tmp_path: Path, answer: str
) -> None:
    """The realizing pass's own frame cannot be stated, so whether it
    requested a mutation is unknown - never read as a known read. Its effect
    left unresolved holds the root; its clean answer holds nothing, so an
    unstated identity alone imposes no hold."""
    desktop, run = _masked(tmp_path, answer=answer, realizing=True)
    if answer == "resolved":
        writes = _writes(desktop)
        assert desktop.process("mission_run", manifest=_type_plan("ADMISSION-002", "admission-002")).ok
        assert writes == ["ADMISSION-002"]
    else:
        _refused_before_any_child(desktop, run["run_id"], "ADMISSION-002")
    desktop.close()


@pytest.mark.parametrize("realize", [True, False], ids=["clean-realization", "no-realization"])
def test_a_completion_declined_only_for_an_unstated_frame_admits_the_next_mission(
    tmp_path: Path, realize: bool
) -> None:
    """Controls: a read's frame cannot be stated, and every child that may
    be a mutation left its effect resolved - a clean realizing pass, or none
    at all. The completion is still declined; the run holds nothing, and the
    next mission writes."""
    plan = fx._realizing_plan() if realize else fx._plan(copy.deepcopy(fx._FIND))
    desktop, run = _masked(tmp_path, answer="resolved", plan=plan)
    binding = fx._step(run, "subject")["composite_completion"]
    assert (binding["published"], binding["reason"]) == (False, "child_identity_unavailable")
    writes = _writes(desktop)
    assert desktop.process("mission_run", manifest=_type_plan("ADMISSION-002", "admission-002")).ok
    assert writes == ["ADMISSION-002"]
    desktop.close()


def test_a_cleanup_composite_left_unresolved_behind_an_identity_decline_holds_its_root(
    tmp_path: Path,
) -> None:
    """The same masked realizing find, run as the mission's cleanup step."""
    plan = fx._realizing_plan()
    plan["cleanup"] = [plan["steps"].pop(2)]
    desktop, run = _masked(tmp_path, plan=plan)
    [cleanup] = run["cleanup_steps"]
    assert cleanup["composite_completion"]["reason"] == "child_identity_unavailable"
    _refused_before_any_child(desktop, run["run_id"], "ADMISSION-002")
    desktop.close()


def test_the_run_goes_on_past_a_composite_left_unresolved_and_its_root_holds_after(
    tmp_path: Path,
) -> None:
    """Same-run continuation is not this repair's: the run that kept the
    unresolved child row goes on to its own next write, as it always has.
    Only a new mission is refused."""
    plan = fx._realizing_plan()
    plan["evidence"]["controlled_text"] = ["SAME-RUN-001"]
    plan["steps"].append(
        {"step_id": "tail-write", "platform": "wslg", "request": {**_TYPE, "text": "SAME-RUN-001"}}
    )
    desktop = fx._Desktop(tmp_path, "find")
    desktop.hook = fx._realizing_hook("auxiliary-unresolved")
    fx._unstated_frame(desktop, "wslg", realizing=False)
    writes = _writes(desktop)
    run = _result(desktop.process("mission_run", manifest=plan))
    desktop.hook = None
    assert (run["status"], writes) == ("completed", ["SAME-RUN-001"])
    _refused_before_any_child(desktop, run["run_id"], "ADMISSION-002")
    desktop.close()


def test_a_terminal_composite_holds_the_next_mission_at_the_jsonl_boundary(tmp_path: Path) -> None:
    """At the production JSONL boundary, with the masked composite as the
    run's last step - no later step whose own evidence happens to hold the
    run - the next `mission_run` on the stream is refused before any child
    request or write: the run's durable binding holds it, whatever the
    outer envelope said."""
    plan = fx._realizing_plan()
    plan["steps"] = [step for step in plan["steps"] if step["step_id"] != "look"]
    desktop = fx._Desktop(tmp_path, "find")
    desktop.hook = fx._realizing_hook("auxiliary-unresolved")
    fx._unstated_frame(desktop, "wslg", realizing=False)
    writes = _writes(desktop)
    calls_at: Dict[str, int] = {}
    process = desktop.router.process

    def counted(request: Request) -> Response:
        calls_at[str(request.id)] = len(desktop.calls)
        return process(request)

    desktop.router.process = counted  # type: ignore[method-assign]
    lines = [
        {"id": "subject-run", "command": "mission_run", "manifest": plan},
        {"id": "competing-run", "command": "mission_run",
         "manifest": _type_plan("COMPETING-001", "competing")},
    ]
    output = io.StringIO()
    with patch("src.vision.ocr.list_text", return_value=[]):
        serve_jsonl(desktop.router, io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), output)
    answers = {row.get("id"): row for row in map(json.loads, output.getvalue().splitlines())}
    run = answers["subject-run"]["result"]
    assert fx._step(run, "subject")["composite_completion"]["reason"] == "child_identity_unavailable"
    competing = answers["competing-run"]
    assert competing["ok"] is False and competing["error"]["type"] == "MissionUncertaintyRefused"
    refusal = competing["result"]  # a failure's details ride the wire as its result
    assert refusal["code"] == "unresolved_mission_uncertainty"
    assert [
        (row["run_id"], row["lifecycle"]) for row in refusal["admission"]["blocking_runs"]
    ] == [(run["run_id"], "uncertain")]
    assert writes == [] and desktop.calls[calls_at["competing-run"]:] == []
    desktop.close()


_FRESH_ADMISSION = r'''
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import tests.test_mission_composite_completion as fx

desktop = fx._Desktop(Path(sys.argv[2]), "type")
backend = desktop.sessions[0].backend
writes, original = [], backend.set_text

def set_text(text="", **selector):
    writes.append(text)
    return original(text=text, **selector)

backend.set_text = set_text
before = len(desktop.calls)
answer = desktop.process("mission_run", manifest=json.loads(sys.argv[3]))
print("ADMISSION " + json.dumps({
    "pid": os.getpid(), "ok": answer.ok, "writes": writes, "calls": desktop.calls[before:],
    "error": answer.error.to_dict() if answer.error else None,
}))
desktop.close()
'''


def test_a_fresh_process_refuses_a_new_mission_over_a_composite_left_unresolved(
    tmp_path: Path,
) -> None:
    """The hold is the root's, not a router's: a new OS process over the
    same root - sharing nothing with the one that ran the mission - refuses
    the next mission before any child request or write."""
    desktop, run = _masked(tmp_path / "host")
    desktop.close()
    script = tmp_path / "fresh.py"
    script.write_text(_FRESH_ADMISSION)
    completed = subprocess.run(
        [sys.executable, "-B", str(script), str(_ROOT), str(tmp_path / "host"),
         json.dumps(_type_plan("FRESH-001", "fresh"))],
        cwd=str(_ROOT),
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr
    [line] = [line for line in completed.stdout.splitlines() if line.startswith("ADMISSION ")]
    fresh = json.loads(line[len("ADMISSION "):])
    assert fresh["pid"] != os.getpid() and fresh["ok"] is False
    refusal = fresh["error"]
    assert (refusal["type"], refusal["details"]["code"]) == (
        "MissionUncertaintyRefused", "unresolved_mission_uncertainty")
    assert [
        (row["run_id"], row["lifecycle"]) for row in refusal["details"]["admission"]["blocking_runs"]
    ] == [(run["run_id"], "uncertain")]
    assert fresh["writes"] == [] and fresh["calls"] == []


def test_composite_safety_depends_on_neither_send_order_nor_the_first_reason() -> None:
    """At the reducer, over every order of one unstated read, one known read
    and the realizing pass - orders the live route never produces included -
    the realizing child's row keeps its own effect, the same frame answered
    clean and unresolved keeps different rows, and admission holds on
    exactly the unresolved one, whichever reason the order put first."""
    from src.sdk.mission import CompositeChildSend, _completion_children

    query = {"scope": "current_window", "query": {"name": "Agent Tools"}}
    unstated = CompositeChildSend("wslg", "find", None, "answered")
    read = CompositeChildSend("windows", "find", query, "answered")
    for order in itertools.permutations(range(3)):
        kept = {}
        for unresolved in (True, False):
            realized = CompositeChildSend(
                "wslg", "find", {**query, "realization": fx._REALIZE["realization"]},
                "answered", unresolved,
            )
            sends = [(unstated, read, realized)[position] for position in order]
            rows, reason = _completion_children("find", sends)
            [row] = [row for row in rows if row["mutation"] is True]
            assert row["effect_unresolved"] is unresolved
            receipt = {"step_id": "subject", "outcome": "verified", "composite_completion": {
                "schema": _COMPOSITE, "route": "workspace_find", "source": "dispatch",
                "published": False, "reason": reason, "children": rows,
            }}
            assert mission_lifecycle(_completed(receipt)) == (
                "uncertain" if unresolved else "completed"), (order, reason)
            kept[unresolved] = rows
        assert kept[True] != kept[False]


# -- admission is reconstructed from durable evidence --------------------


@pytest.mark.parametrize("reads", [(), ("bare",), ("named",), ("named", "bare")])
def test_a_fresh_router_finds_terminal_uncertainty_whatever_was_read_first(
    tmp_path: Path, reads: tuple[str, ...]
) -> None:
    run_id = _terminal_unknown_root(tmp_path)
    durable = _tree(tmp_path / "mission")
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    for read in reads:
        desktop.process("mission_status", **({"run_id": run_id} if read == "named" else {}))

    calls = len(desktop.calls)
    answer = desktop.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
    assert _blocking(answer) == [(run_id, "uncertain", "decision_owner_disposition")]
    assert len(desktop.calls) == calls and writes == []
    assert _tree(tmp_path / "mission") == durable
    desktop.close()


def test_a_newer_completed_run_does_not_hide_an_older_unresolved_one(tmp_path: Path) -> None:
    unknown_id = _terminal_unknown_root(tmp_path / "a")
    other = fx._Desktop(tmp_path / "b", "type")
    done = other.process("mission_run", manifest=_type_plan("DONE-001", "done"))
    assert done.ok and done.result is not None
    done_id = done.result["run_id"]
    other.close()
    shutil.copytree(
        tmp_path / "b" / "mission" / run_directory_name(done_id),
        tmp_path / "a" / "mission" / run_directory_name(done_id),
    )

    desktop = fx._Desktop(tmp_path / "a", "type")
    writes = _writes(desktop)
    for run_id in (unknown_id, done_id):
        desktop.process("mission_status", run_id=run_id)
    newest = desktop.process("mission_status", run_id=done_id).result
    assert newest is not None and newest["mission_outcome"] == "verified"
    answer = desktop.process("mission_run", manifest=_type_plan("FRESH-001", "fresh"))
    assert _blocking(answer) == [(unknown_id, "uncertain", "decision_owner_disposition")]
    assert writes == []
    desktop.close()


@pytest.mark.parametrize("read", [None, "bare", "named"])
def test_a_dead_prepared_run_holds_the_root_for_a_fresh_router_until_it_is_recovered(
    tmp_path: Path, read: Optional[str]
) -> None:
    desktop = fx._Desktop(tmp_path, "type", crash="after_child")
    dead_writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    run_id, answer = fx._run(desktop, plan)
    assert answer is None and dead_writes == ["ADMISSION-001"]

    fresh = fx._restart(desktop)
    writes = _writes(fresh)
    if read == "bare":
        fresh.process("mission_status")
    elif read == "named":
        named = fresh.process("mission_status", run_id=run_id).result
        assert named is not None and named["status"] == "running"
    calls = len(fresh.calls)
    refused = fresh.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert _blocking(refused) == [(run_id, "in_flight", "mission_resume")]
    assert len(fresh.calls) == calls and writes == []

    resumed = fx._resume(fresh, run_id, plan)
    assert resumed.ok and resumed.result is not None
    assert fx._step(resumed.result, "subject")["outcome"] == "applied"
    assert writes == []
    admitted = fresh.process(
        "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
    )
    assert admitted.ok and writes == ["ADMISSION-002"]
    fresh.close()


def test_unreadable_run_state_holds_the_root_and_a_never_started_directory_does_not(
    tmp_path: Path,
) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    with _failing_commit("run_started", seam="pointer"):
        _error(desktop.process("mission_run", manifest=_type_plan("ADMISSION-001")))
    done = desktop.process("mission_run", manifest=_type_plan("ADMISSION-002", "done"))
    assert done.ok and done.result is not None
    run_id = done.result["run_id"]
    assert writes == ["ADMISSION-002"]

    pointer = json.loads((fx._run_dir(tmp_path, run_id) / "latest.json").read_text())
    head = fx._run_dir(tmp_path, run_id) / pointer["checkpoint"]
    head.write_bytes(head.read_bytes().replace(b'"verified"', b'"VERIFIED"', 1))
    answer = desktop.process("mission_run", manifest=_type_plan("ADMISSION-003", "third"))
    assert _blocking(answer) == [(run_id, "unreadable", "decision_owner_disposition")]
    [run] = _error(answer)["details"]["admission"]["blocking_runs"]
    assert run["error"]["code"] == "checkpoint_digest_drift"
    assert writes == ["ADMISSION-002"]
    desktop.close()


def test_a_named_status_read_does_not_become_the_latest_execution(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "type")
    run_id = _result(desktop.process("mission_run", manifest=_type_plan("ADMISSION-001")))[
        "run_id"
    ]
    fresh = fx._restart(desktop)
    assert _result(fresh.process("mission_status"))["status"] == "idle"
    assert _result(fresh.process("mission_status", run_id=run_id))["status"] == "completed"
    assert _result(fresh.process("mission_status"))["status"] == "idle"
    fresh.close()


# -- one executor per mission context ----------------------------------------


@pytest.mark.parametrize("competitor", ["same_router", "other_router"])
def test_one_executor_owns_a_root_and_a_competitor_is_refused_before_any_effect(
    tmp_path: Path, competitor: str
) -> None:
    host = fx._Desktop(tmp_path / "host", "type")
    writes = _writes(host)
    entered, gate = threading.Event(), threading.Event()

    def hold(lane: str, request: Request) -> None:
        entered.set()
        assert gate.wait(60)
        return None

    host.hook = hold
    plan = _type_plan("ADMISSION-001")
    outcome: Dict[str, Any] = {}
    owner = threading.Thread(
        target=lambda: outcome.update(answer=host.process("mission_run", manifest=plan))
    )
    owner.start()
    try:
        assert entered.wait(60)
        if competitor == "same_router":
            peer, peer_writes = host, writes
        else:
            (tmp_path / "peer").mkdir()
            (tmp_path / "peer" / "mission").symlink_to(tmp_path / "host" / "mission")
            peer = fx._Desktop(tmp_path / "peer", "type")
            peer_writes = _writes(peer)
        [live] = scan_checkpoint_root(tmp_path / "host" / "mission")
        run_id = live.run_id
        assert run_id is not None
        head = fx._latest(tmp_path / "host", run_id)
        calls = len(peer.calls)

        run_refusal = _error(
            peer.process("mission_run", manifest=_type_plan("PEER-001", "peer"))
        )
        resume_refusal = _error(
            peer.process("mission_resume", run_id=run_id, manifest=plan)
        )
        assert run_refusal["type"] == "MissionAdmissionRefused"
        assert run_refusal["details"]["code"] == "mission_executor_active"
        assert resume_refusal["details"]["resume"]["code"] == "mission_executor_active"
        # No preflight read, no child request, no write, no settlement.
        assert len(peer.calls) == calls
        assert writes == [] and peer_writes == []
        assert fx._latest(tmp_path / "host", run_id) == head
    finally:
        gate.set()
        owner.join(60)
    host.hook = None
    assert _result(outcome["answer"])["mission_outcome"] == "verified"
    assert MissionCheckpointJournal.load(tmp_path / "host" / "mission", run_id).reason == (
        "proof_bundle_sealed"
    )
    assert writes == ["ADMISSION-001"]
    admitted = peer.process("mission_run", manifest=_type_plan("PEER-001", "peer"))
    assert admitted.ok
    if peer is not host:
        peer.close()
    host.close()


def test_a_recovery_owns_the_root_against_a_second_recovery_and_a_new_mission(
    tmp_path: Path,
) -> None:
    # The `look` observation is the step the recovery will hold in flight.
    desktop = fx._Desktop(tmp_path, "observe")
    writes = _writes(desktop)
    plan = _type_plan("ADMISSION-001")
    with _failing_commit("step_finished", step_id="subject", seam="pointer_after"):
        run_id = _error(desktop.process("mission_run", manifest=plan))["details"][
            "checkpoint"
        ]["run_id"]
    assert writes == ["ADMISSION-001"]

    entered, gate = threading.Event(), threading.Event()
    desktop.hook = lambda lane, request: (entered.set(), gate.wait(60), None)[2]
    outcome: Dict[str, Any] = {}
    recovery = threading.Thread(
        target=lambda: outcome.update(answer=fx._resume(desktop, run_id, plan))
    )
    recovery.start()
    try:
        assert entered.wait(60)
        calls = len(desktop.calls)
        second = desktop.process("mission_resume", run_id=run_id, manifest=plan)
        assert fx._resume_code(second) == "mission_executor_active"
        newcomer = _error(desktop.process(
            "mission_run", manifest=_type_plan("ADMISSION-002", "admission-second")
        ))
        assert newcomer["details"]["code"] == "mission_executor_active"
        assert len(desktop.calls) == calls and writes == ["ADMISSION-001"]
    finally:
        gate.set()
        recovery.join(60)
    desktop.hook = None
    recovered = _result(outcome["answer"])
    assert (recovered["mission_outcome"], recovered["resume_count"]) == ("verified", 1)
    assert writes == ["ADMISSION-001"]
    desktop.close()


def test_a_competitor_arriving_during_the_admission_check_is_refused(tmp_path: Path) -> None:
    """Ownership is reserved before the check, so two admissions cannot both
    pass a check and then both dispatch."""
    import src.sdk.mission as mission_module

    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    original = mission_module.scan_checkpoint_root
    checking, gate = threading.Event(), threading.Event()

    def slow_check(root: Any) -> Any:
        if not checking.is_set():
            checking.set()
            assert gate.wait(60)
        return original(root)

    outcome: Dict[str, Any] = {}
    with patch.object(mission_module, "scan_checkpoint_root", slow_check):
        first = threading.Thread(
            target=lambda: outcome.update(
                answer=desktop.process("mission_run", manifest=_type_plan("FIRST-001", "first"))
            )
        )
        first.start()
        try:
            assert checking.wait(60)
            calls = len(desktop.calls)
            second = desktop.process("mission_run", manifest=_type_plan("SECOND-001", "second"))
            assert _error(second)["details"]["code"] == "mission_executor_active"
            assert len(desktop.calls) == calls and writes == []
        finally:
            gate.set()
            first.join(60)
    assert outcome["answer"].ok and writes == ["FIRST-001"]
    desktop.close()


def test_a_root_that_cannot_be_owned_admits_nothing(tmp_path: Path) -> None:
    (tmp_path / "mission").mkdir()
    (tmp_path / "mission" / "mission-domain.lock").symlink_to(tmp_path / "elsewhere")
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    calls = len(desktop.calls)
    refusal = _error(desktop.process("mission_run", manifest=_type_plan("ADMISSION-001")))
    assert refusal["type"] == "MissionAdmissionRefused"
    assert refusal["details"]["code"] == "mission_domain_unavailable"
    assert len(desktop.calls) == calls and writes == []
    assert not (tmp_path / "elsewhere").exists()
    desktop.close()


def test_independent_roots_are_independent_contexts(tmp_path: Path) -> None:
    left = fx._Desktop(tmp_path / "left", "type")
    right = fx._Desktop(tmp_path / "right", "type")
    entered, gate = threading.Event(), threading.Event()
    left.hook = lambda lane, request: (entered.set(), gate.wait(60), None)[2]
    outcome: Dict[str, Any] = {}
    owner = threading.Thread(
        target=lambda: outcome.update(
            answer=left.process("mission_run", manifest=_type_plan("LEFT-001", "left"))
        )
    )
    owner.start()
    try:
        assert entered.wait(60)
        answer = right.process("mission_run", manifest=_type_plan("RIGHT-001", "right"))
        assert _result(answer)["mission_outcome"] == "verified"
    finally:
        gate.set()
        owner.join(60)
    assert outcome["answer"].ok
    left.close()
    right.close()


class _Held:
    """A process-local child whose `act` waits for the test's gate."""

    def __init__(self, child: Any) -> None:
        self.child, self.entered, self.gate = child, threading.Event(), threading.Event()
        self.original = child.process
        child.process = self.process

    def process(self, request: Request) -> Response:
        if request.command == "act":
            self.entered.set()
            assert self.gate.wait(60)
        return self.original(request)


def test_one_executor_owns_a_process_local_context() -> None:
    router, _, windows, _ = local_fx._router()
    held = _Held(windows)
    manifest = local_fx._verified_manifest()
    outcome: Dict[str, Any] = {}
    owner = threading.Thread(
        target=lambda: outcome.update(
            answer=router.process(Request(command="mission_run", args={"manifest": manifest}))
        )
    )
    owner.start()
    try:
        assert held.entered.wait(60)
        requests = len(windows.requests)
        refusal = _error(
            router.process(Request(command="mission_run", args={"manifest": manifest}))
        )
        assert refusal["type"] == "MissionAdmissionRefused"
        assert refusal["details"]["code"] == "mission_executor_active"
        assert refusal["details"]["domain"] == {"kind": "process_local"}
        assert len(windows.requests) == requests
    finally:
        held.gate.set()
        owner.join(60)
    assert outcome["answer"].ok
    assert router.process(Request(command="mission_run", args={"manifest": manifest})).ok


# -- process-local lifecycle facts --------------------------------------------


@pytest.mark.parametrize("outcome", ["unknown", "ambiguous"])
def test_process_local_uncertainty_holds_the_router_whatever_status_selects(outcome: str) -> None:
    router, _, windows, _ = local_fx._router()
    windows.act_outcome = outcome
    manifest = local_fx._verified_manifest()
    first = _result(router.process(Request(command="mission_run", args={"manifest": manifest})))
    assert first["mission_outcome"] == outcome
    router.process(Request(command="mission_status", args={"run_id": "mission-run:absent"}))
    router.process(Request(command="mission_status"))
    acts = sum(request.command == "act" for request in windows.requests)

    second = router.process(Request(command="mission_run", args={"manifest": manifest}))
    assert _blocking(second) == [(first["run_id"], "uncertain", "none")]
    assert _error(second)["details"]["admission"]["domain"] == {"kind": "process_local"}
    assert sum(request.command == "act" for request in windows.requests) == acts


class _Unwound(BaseException):
    """The host unwinding mid-dispatch: escapes every `except Exception`."""


def test_a_process_local_run_that_unwinds_mid_dispatch_holds_the_router() -> None:
    router, _, windows, _ = local_fx._router()
    original = windows.process

    def unwind(request: Request) -> Response:
        if request.command == "act":
            raise _Unwound()
        return original(request)

    windows.process = unwind
    manifest = local_fx._verified_manifest()
    with pytest.raises(_Unwound):
        router.process(Request(command="mission_run", args={"manifest": manifest}))
    windows.process = original

    status = router.process(Request(command="mission_status")).result
    assert status is not None and status["status"] == "interrupted"
    assert status["interruption"]["cause"] == "execution_aborted"
    assert status["interruption"]["dispatch_without_acknowledged_receipt"]["step_id"] == (
        "mutate-windows"
    )
    assert status["interruption"]["recovery"] == "none"
    second = router.process(Request(command="mission_run", args={"manifest": manifest}))
    assert _blocking(second) == [(status["run_id"], "interrupted", "none")]


# -- real process death ----------------------------------------------------------


_EXECUTOR = r'''
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import tests.test_mission_composite_completion as fx
from src.sdk.mission_checkpoint import MissionCheckpointJournal

root, marker, reason, step = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5]
plan = json.loads(sys.argv[6])
desktop = fx._Desktop(root, "type")
original = MissionCheckpointJournal.append

def append(journal, **kwargs):
    holder = kwargs.get("inflight") or kwargs.get("step_receipt") or {}
    if kwargs.get("reason") == reason and holder.get("step_id") == step:
        marker.write_text(str(os.getpid()))
        while True:  # alive, owning the root, until SIGKILL
            time.sleep(0.05)
    return original(journal, **kwargs)

MissionCheckpointJournal.append = append
desktop.process("mission_run", manifest=plan)
sys.exit(3)  # never reached its boundary
'''


def test_a_live_executor_in_another_process_owns_the_root_and_its_death_clears_nothing(
    tmp_path: Path,
) -> None:
    script = tmp_path / "executor.py"
    script.write_text(_EXECUTOR)
    marker = tmp_path / "at-boundary"
    plan = _type_plan("ADMISSION-001")
    executor = subprocess.Popen(
        [sys.executable, "-B", str(script), str(_ROOT), str(tmp_path / "host"),
         str(marker), "step_finished", "subject", json.dumps(plan)],
        cwd=str(_ROOT),
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 120
        while not marker.exists():
            assert executor.poll() is None, executor.stderr.read().decode() if executor.stderr else ""
            assert time.monotonic() < deadline
            time.sleep(0.05)
        [live] = scan_checkpoint_root(tmp_path / "host" / "mission")
        run_id = live.run_id
        assert run_id is not None
        (tmp_path / "peer").mkdir()
        (tmp_path / "peer" / "mission").symlink_to(tmp_path / "host" / "mission")
        peer = fx._Desktop(tmp_path / "peer", "type")
        writes = _writes(peer)
        calls = len(peer.calls)
        run_refusal = _error(peer.process("mission_run", manifest=_type_plan("PEER-001", "peer")))
        resume_refusal = _error(peer.process("mission_resume", run_id=run_id, manifest=plan))
        assert run_refusal["details"]["code"] == "mission_executor_active"
        assert resume_refusal["details"]["resume"]["code"] == "mission_executor_active"
        assert len(peer.calls) == calls and writes == []
        peer.close()
    finally:
        executor.kill()
        executor.wait(30)
        if executor.stderr is not None:
            executor.stderr.close()
    assert executor.returncode == -signal.SIGKILL

    # The kernel dropped the lease with its holder; the run's durable state
    # still holds the root, and recovery is the authorized way out.
    host = _reopen(tmp_path / "host", "type")
    writes = _writes(host)
    refused = host.process("mission_run", manifest=_type_plan("ADMISSION-002", "admission-second"))
    assert _blocking(refused) == [(run_id, "in_flight", "mission_resume")]
    subject = fx._step(_result(fx._resume(host, run_id, plan)), "subject")
    assert subject["outcome"] == "applied" and subject["child_request_identity"]["bound"] is True
    admitted = host.process("mission_run", manifest=_type_plan("ADMISSION-002", "admission-second"))
    assert admitted.ok and writes == ["ADMISSION-002"]
    host.close()


# -- D2 release: an explicit, auditable decision-owner disposition ----------------


def _admission_cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, Dict[str, Any]]:
    code = cli_main(["mission-admission", *argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


def test_a_decision_owner_disposition_releases_only_the_hold_it_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_id = _terminal_unknown_root(tmp_path)
    root = tmp_path / "mission"
    directory = run_directory_name(run_id)
    run_bytes = _tree(root / directory)

    code, facts = _admission_cli(capsys, "--mission-root", str(root))
    assert code == 0 and facts["new_mission_allowed"] is False
    [blocking] = facts["blocking_runs"]
    assert (blocking["run_directory"], blocking["lifecycle"], blocking["recovery"]) == (
        directory, "uncertain", "decision_owner_disposition",
    )
    evidence = blocking["evidence_sha256"]
    dispose = ["--mission-root", str(root), "--dispose", directory,
               "--decided-by", "decision-owner", "--reason", "effect reviewed on the desktop"]

    code, refused = _admission_cli(capsys, *dispose, "--evidence-sha256", "0" * 64)
    assert code == 1 and refused["error"]["code"] == "evidence_drift"
    assert refused["error"]["current_evidence_sha256"] == evidence
    assert not (root / DISPOSITIONS_DIRECTORY).exists()

    code, recorded = _admission_cli(capsys, *dispose, "--evidence-sha256", evidence)
    assert code == 0 and recorded["status"] == "recorded"
    record = recorded["record"]
    assert (record["run_id"], record["lifecycle"], record["mission_outcome"]) == (
        run_id, "uncertain", "unknown",
    )
    assert (record["releases"], record["decided_by"]) == ("new_mission_admission", "decision-owner")
    record_path = Path(recorded["path"])
    assert record_path.stat().st_mode & 0o777 == 0o600
    record_bytes = record_path.read_bytes()
    assert hashlib.sha256(record_bytes).hexdigest() == recorded["record_sha256"]

    code, again = _admission_cli(capsys, *dispose, "--evidence-sha256", evidence)
    assert code == 1 and again["error"]["code"] == "disposition_exists"
    assert record_path.read_bytes() == record_bytes

    code, facts = _admission_cli(capsys, "--mission-root", str(root))
    assert facts["new_mission_allowed"] is True and facts["blocking_runs"] == []
    [disposed] = facts["disposed_runs"]
    assert disposed["disposition"]["record_sha256"] == recorded["record_sha256"]

    # The run itself is untouched: its bytes, its outcome, its resume rule.
    assert _tree(root / directory) == run_bytes
    desktop = fx._Desktop(tmp_path, "type")
    writes = _writes(desktop)
    status = desktop.process("mission_status", run_id=run_id).result
    assert status is not None and status["mission_outcome"] == "unknown"
    refusal = desktop.process(
        "mission_resume", run_id=run_id, manifest=fx._plan(copy.deepcopy(fx._FIND))
    )
    assert fx._resume_code(refusal) == "terminal_uncertainty"
    admitted = desktop.process("mission_run", manifest=_type_plan("AFTER-001", "after"))
    assert admitted.ok and writes == ["AFTER-001"]
    assert _tree(root / directory) == run_bytes
    desktop.close()


def test_a_disposition_does_not_outlive_the_evidence_it_named(tmp_path: Path) -> None:
    desktop = fx._Desktop(tmp_path, "find")
    plan = fx._plan(copy.deepcopy(fx._FIND))
    with _failing_commit("dispatch_completed", step_id="subject"):
        _error(desktop.process("mission_run", manifest=plan))
    run_id = _result(desktop.process("mission_status"))["run_id"]
    root = tmp_path / "mission"
    [held] = scan_checkpoint_root(root)
    assert held.lifecycle == "in_flight"
    assert held.run_directory is not None and held.evidence_sha256 is not None
    record_disposition(
        root, run_directory=held.run_directory, evidence_sha256=held.evidence_sha256,
        decided_by="decision-owner", reason="abandoned while in flight",
    )
    assert desktop.process("mission_run", manifest=_type_plan("AFTER-001", "after")).ok

    # Recovery still applies to the disposed run - and changes its evidence.
    resumed = fx._resume(desktop, run_id, plan)
    assert _result(resumed)["mission_outcome"] == "unknown"
    answer = desktop.process("mission_run", manifest=_type_plan("AFTER-002", "after-2"))
    assert _blocking(answer) == [(run_id, "uncertain", "decision_owner_disposition")]
    desktop.close()


def test_a_disposition_needs_the_root_and_binds_nothing_it_did_not_record(
    tmp_path: Path,
) -> None:
    run_id = _terminal_unknown_root(tmp_path)
    root = tmp_path / "mission"
    [held] = scan_checkpoint_root(root)
    directory, evidence = held.run_directory, held.evidence_sha256
    assert directory is not None and evidence is not None

    release = CheckpointRootMissionDomain(root).acquire()
    try:
        with pytest.raises(MissionAdmissionError) as busy:
            record_disposition(
                root, run_directory=directory, evidence_sha256=evidence,
                decided_by="decision-owner", reason="reviewed",
            )
        assert busy.value.code == "mission_executor_active"
    finally:
        release()

    forged = root / DISPOSITIONS_DIRECTORY / f"{directory}.{evidence}.json"
    forged.parent.mkdir()
    forged.write_text(json.dumps({"schema": "vtcu.mission_admission_disposition/1",
                                  "run_directory": directory,
                                  "evidence_sha256": evidence,
                                  "releases": "new_mission_admission"}))
    [still] = scan_checkpoint_root(root)
    assert still.run_id == run_id and still.holds_context and still.disposition is None

    done_root = tmp_path / "other"
    other = fx._Desktop(done_root, "type")
    done = _result(other.process("mission_run", manifest=_type_plan("DONE-001", "done")))
    other.close()
    with pytest.raises(MissionAdmissionError) as idle:
        record_disposition(
            done_root / "mission", run_directory=run_directory_name(done["run_id"]),
            evidence_sha256="0" * 64, decided_by="decision-owner", reason="nothing to release",
        )
    assert idle.value.code == "run_not_blocking"
