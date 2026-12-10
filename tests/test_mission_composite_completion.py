"""A durable composite step that really completed is recovered from its own
completion record, once; a step that did not stays uncertain.

A workspace `find` and a navigation `brief` - one logical step the
router serves with several child requests, each with a clock- or
response-apportioned budget - reconcile `unknown` after a lost response even
when the whole operation completed: nothing durable linked the in-flight step
to its composed result or to the child requests the route really sent.

The router now hands the runner's per-step completion sink, on the step's own
dispatch call and nowhere else, the composed response and the frames it sent.
The runner finalizes the receipt by its own rules and commits it directly
after the step's prepared checkpoint, before the response returns. Resume
restores that receipt once, without dispatching, through the ordinary step
loop. A prefix, a death before or during the commit, a failed commit, a record
that does not bind, a mutating child whose effect is unknown, and everything a
caller sends stay uncertain.

Earlier, 54 of these 63 cases fail: every restoring case (the step
reconciles `unknown`), every case on the receipt's `composite_completion` or
the record itself, and the boundaries that exist only where a record is
written (a death before its write or at its pointer, a failed commit). The 9
controls pass on both trees: deaths before any child, after the first lane and
inside the second lane for both routes, a corrupted latest checkpoint, a
caller's request under the step's id, and a `navigation_route` step.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

import pytest

from src.platform.dispatch_scope import ExecutionEvidence
from src.runjournal import command_request_digest, reconcile_runjournal_request
from src.sdk import mission_checkpoint
from src.sdk.client import InProcessClient
from src.sdk.contracts import ErrorPayload, Request, Response
from src.sdk.deep_find import FindBudget, make_payload
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import MISSION_MANIFEST_SCHEMA
from src.sdk.mission_checkpoint import MissionCheckpointError, MissionCheckpointJournal
from src.sdk.mission_evidence import validate_mission_proof_bundle
from src.sdk.navigation_target import mint_semantic_handle, provider_snapshot_identity
from src.sdk.stdio_process_client import StdioProcessClient
from src.sdk.windows_companion_client import WindowsCompanionClient
from src.session import DesktopSession
from tests.test_session import ColdStartBackend

_MODE = "best_effort"
_ROOT = Path(__file__).resolve().parents[1]
_FIND = {"command": "find", "scope": "workspace", "query": {"name": "Agent Tools"}}
_BRIEF = {"command": "brief", "navigation": {"fresh": False}}
_ROUTES = {"find": _FIND, "brief": _BRIEF}

Hook = Callable[[str, Request], Optional[Response]]


class _HostDied(BaseException):
    """The host dying: it escapes every `except Exception` on the way out."""


class _Lane:
    """One child behind a pass-through that records every request and can
    stand in for it, or kill the host, at the subject step's n-th request."""

    def __init__(self, desktop: "_Desktop", name: str, inner: Any) -> None:
        self.desktop, self.name, self.inner = desktop, name, inner

    def process(self, request: Request) -> Response:
        desktop = self.desktop
        subject = desktop.active is not None and request.id == desktop.active.id
        desktop.calls.append((self.name, request.command, request.id))
        if subject:
            desktop.subject_sends += 1
            if desktop.crash == "before_child" and desktop.subject_sends == desktop.crash_at:
                desktop.crash = None
                raise _HostDied("before the child saw the step's request")
            if desktop.hook is not None:
                answer = desktop.hook(self.name, request)
                if answer is not None:
                    return answer
        response = self.inner.process(request)
        if subject and desktop.crash == "after_child" and desktop.subject_sends == desktop.crash_at:
            desktop.crash = None
            raise _HostDied("after the child answered the step's request")
        return response

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class _Desktop:
    """A federated router over two real in-process sessions with real
    RunJournals and a durable mission root. The subject step's dispatch can
    lose its response after the route returned (``after_route``)."""

    def __init__(self, root: Path, command: str, *, crash: Optional[str] = None,
                 crash_at: int = 1, windows: Any = None) -> None:
        self.root, self.command = root, command
        self.crash, self.crash_at = crash, crash_at
        self.active: Optional[Request] = None
        self.subject_sends = 0
        self.subject_dispatches = 0
        self.hook: Optional[Hook] = None
        self.calls: List[Tuple[str, str, Optional[str]]] = []
        backend = ColdStartBackend()
        backend.with_input = True
        self.sessions = [DesktopSession(backend, root / "wslg", settle=0, annotate=False)]
        wslg = _Lane(self, "wslg", InProcessClient(self.sessions[0]))
        if windows is None:
            self.sessions.append(DesktopSession(ColdStartBackend(), root / "windows", settle=0, annotate=False))
            windows = InProcessClient(self.sessions[1])
        self.router = FederatedDesktopClient(wslg, _Lane(self, "windows", windows),  # type: ignore[arg-type]
                                             mission_root=root / "mission")
        # The runner dispatches durable steps through the router's step
        # dispatcher (the completion seam); on a tree without one, through
        # its plain dispatcher - so the same scenario runs on both.
        runner = self.router._mission_runner
        seam = "_completion_dispatch" if getattr(runner, "_completion_dispatch", None) else "_dispatch"
        dispatch_step = getattr(runner, seam)

        def dispatch(request: Request, *completion: Any) -> Response:
            if request.command != self.command:
                return dispatch_step(request, *completion)
            self.subject_dispatches += 1
            self.active = request
            try:
                response = dispatch_step(request, *completion)
            finally:
                self.active = None
            if self.crash == "after_route":
                self.crash = None
                raise _HostDied("after the route returned, before the runner's receipt")
            return response

        setattr(runner, seam, dispatch)

    def process(self, command: str, *, request_id: Optional[str] = None, **args: Any) -> Response:
        with patch("src.vision.ocr.list_text", return_value=[]):
            return self.router.process(Request(command=command, args=args, id=request_id))

    def close(self) -> None:
        for session in self.sessions:
            session.close()


def _plan(subject: Dict[str, Any], *, platform: str = "wslg", **step: Any) -> Dict[str, Any]:
    """windows -> attach the WSLg fixture window -> the composite step -> observe."""
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "composite-completion",
        "budget": {"deadline_seconds": 60, "max_steps": 8, "max_mutations": 4},
        "evidence": {"mode": "structured"},
        "steps": [
            {"step_id": "inventory", "platform": "federation", "request": {"command": "windows"}},
            {"step_id": "attach", "platform": "wslg",
             "request": {"command": "attach", "window_id": "9001", "mode": _MODE}},
            {"step_id": "subject", "platform": platform, "request": copy.deepcopy(subject), **step},
            {"step_id": "look", "platform": "wslg", "request": {"command": "observe"}},
        ],
        "cleanup": [],
    }


def _run(desktop: _Desktop, plan: Dict[str, Any]) -> Tuple[str, Optional[Response]]:
    """Run the mission; return its run id and its answer (None if the host died)."""
    answer: Optional[Response] = None
    try:
        answer = desktop.process("mission_run", manifest=plan)
    except _HostDied:
        pass
    status = desktop.process("mission_status").result
    assert status is not None
    return str(status["run_id"]), answer


def _restart(desktop: _Desktop, **kwargs: Any) -> _Desktop:
    """A fresh router and fresh sessions over the same directories; the
    caller restores the attachment the checkpoint names."""
    desktop.close()
    fresh = _Desktop(desktop.root, desktop.command, **kwargs)
    fresh.process("windows", request_id="restore-inventory")
    restored = fresh.process("attach", request_id="restore-attach", platform="wslg",
                             window_id="9001", title="VulcansTrace", mode=_MODE)
    assert restored.ok, restored.error
    return fresh


def _resume(desktop: _Desktop, run_id: str, plan: Dict[str, Any]) -> Response:
    return desktop.process("mission_resume", run_id=run_id, manifest=plan)


def _resume_code(answer: Response) -> Any:
    error = answer.error.to_dict() if answer.error else {}
    return ((error.get("details") or {}).get("resume") or {}).get("code")


def _step(receipt: Dict[str, Any], step_id: str) -> Dict[str, Any]:
    return next(step for step in receipt["task_steps"] if step["step_id"] == step_id)


def _latest(root: Path, run_id: str) -> Dict[str, Any]:
    """The authoritative latest checkpoint, read through its pointer."""
    run = _run_dir(root, run_id)
    pointer = json.loads((run / "latest.json").read_text())
    checkpoint = json.loads((run / pointer["checkpoint"]).read_text())
    return {**checkpoint, "checkpoint_sha256": pointer["checkpoint_sha256"]}


def _run_dir(root: Path, run_id: str) -> Path:
    return root / "mission" / f"run-{hashlib.sha256(run_id.encode()).hexdigest()}"


def _chain(root: Path, run_id: str) -> List[Dict[str, Any]]:
    """The authoritative checkpoint chain, oldest first."""
    run = _run_dir(root, run_id)
    pointer = json.loads((run / "latest.json").read_text())
    current: Optional[str] = pointer["checkpoint"]
    chain: List[Dict[str, Any]] = []
    while current is not None:
        checkpoint = json.loads((run / current).read_text())
        chain.append(checkpoint)
        previous = checkpoint["previous"]
        current = f"checkpoints/{previous['file']}" if previous else None
    return chain[::-1]


def _journal_digests(root: Path, request_id: str) -> Dict[str, List[str]]:
    digests: Dict[str, List[str]] = {}
    for lane in ("wslg", "windows"):
        answer = reconcile_runjournal_request(root / lane / "runjournal.jsonl", request_id)
        digests[lane] = [attempt["request_sha256"] for attempt in answer.get("attempts") or []]
    return digests


def _canonical(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _resign_latest(root: Path, run_id: str, mutate: Callable[[Dict[str, Any]], None]) -> None:
    """Rewrite the latest checkpoint and re-sign the pointer: a forged but
    internally consistent chain, which only the binding rule can refuse."""
    run = _run_dir(root, run_id)
    pointer = json.loads((run / "latest.json").read_text())
    path = run / pointer["checkpoint"]
    checkpoint = json.loads(path.read_text())
    mutate(checkpoint)
    raw = _canonical(checkpoint)
    path.write_bytes(raw)
    pointer["checkpoint_sha256"] = hashlib.sha256(raw).hexdigest()
    (run / "latest.json").write_bytes(_canonical(pointer))


def _subject_calls(desktop: _Desktop, request_id: str, since: int = 0) -> List[Tuple[str, str, Optional[str]]]:
    return [call for call in desktop.calls[since:] if call[2] == request_id]


# -- A completed operation is restored once, with nothing dispatched ---------


@pytest.mark.parametrize("restart", [False, True], ids=["same-router", "fresh-router"])
@pytest.mark.parametrize("route", ["find", "brief"])
def test_a_lost_response_is_restored_from_its_completion_record(
        tmp_path: Path, route: str, restart: bool) -> None:
    """The route composed its whole response and the runner committed it;
    the host died before the receipt commit. Resume restores the committed
    receipt - the classified verdict the dispatch finalized - runs the next
    step once and redispatches nothing. Earlier the step is `unknown`."""
    plan = _plan(_ROUTES[route])
    desktop = _Desktop(tmp_path, route, crash="after_route")
    run_id, _ = _run(desktop, plan)
    latest = _latest(tmp_path, run_id)
    assert (latest["reason"], latest["inflight"]["dispatch_state"]) == ("dispatch_completed", "completed")
    record = latest["inflight"]["completion"]
    request_id = str(latest["inflight"]["request_id"])
    if restart:
        desktop = _restart(desktop)
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok, answer.error
    assert answer.result is not None
    subject = _step(answer.result, "subject")
    assert subject["outcome"] == record["receipt"]["outcome"] == "verified"
    assert answer.result["mission_outcome"] == "verified"
    binding = subject["composite_completion"]
    assert (binding["source"], binding["published"], binding["credited"]) == ("recovery", True, True)
    assert binding["checkpoint"] == {"sequence": latest["sequence"], "sha256": latest["checkpoint_sha256"]}
    # Nothing under the step's id reached a child, the step was not
    # dispatched again, and the next step ran exactly once.
    assert _subject_calls(desktop, request_id, since) == []
    assert desktop.subject_dispatches == (0 if restart else 1)
    assert _step(answer.result, "look")["outcome"] == "verified"
    assert sum(1 for call in desktop.calls[since:] if call[1] == "observe") == 1
    # The record binds the frames the route really sent: one per lane, each
    # the digest its child journalled for that attempt.
    journalled = _journal_digests(tmp_path, request_id)
    assert [(row["platform"], row["request_sha256"]) for row in binding["children"]] == [
        ("wslg", journalled["wslg"][0]), ("windows", journalled["windows"][0])]
    assert all(row["disposition"] == "answered" and row["mutation"] is False
               for row in binding["children"])
    # One receipt for the step, and the budget the dispatch charged once.
    assert [attempt["step_id"] for attempt in answer.result["task_attempts"]].count("subject") == 1
    assert answer.result["budget"]["steps_dispatched"] == 4
    # Consumed once: a second resume finds a completed mission.
    assert _resume_code(_resume(desktop, run_id, plan)) == "mission_completed"
    desktop.close()


_OUTPUTS = {
    "met-with-export": {
        "expect": {"all": [{"path": ["scope"], "equals": "workspace"}]},
        "exports": {"scope": {"path": ["scope"], "type": "string"}},
    },
    "unmet": {"expect": {"all": [{"path": ["scope"], "equals": "nowhere"}]}},
    "export-missing": {"exports": {"absent": {"path": ["no", "such", "field"], "type": "string"}}},
}


@pytest.mark.parametrize("case", list(_OUTPUTS))
def test_expectations_and_typed_exports_are_restored_as_the_dispatch_finalized_them(
        tmp_path: Path, case: str) -> None:
    """The record carries the receipt the dispatch finalized: its
    expectation verdict, typed exports and export refusal come back exactly,
    and the mission goes where the uninterrupted run went. Nothing is
    evaluated again on resume."""
    plan = _plan(_FIND, **_OUTPUTS[case])
    control = _Desktop(tmp_path / "control", "find")
    _, live = _run(control, plan)
    control.close()
    assert live is not None and live.ok and live.result is not None
    desktop = _Desktop(tmp_path / "crash", "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    restored, finalized = _step(answer.result, "subject"), _step(live.result, "subject")
    for field in ("outcome", "expectation", "exports", "export_error"):
        assert restored.get(field) == finalized.get(field), field
    assert answer.result["mission_outcome"] == live.result["mission_outcome"]
    assert answer.result["exports"] == live.result["exports"]
    looked = [step["step_id"] for step in answer.result["task_steps"]]
    assert ("look" in looked) is (finalized["outcome"] == "verified")
    desktop.close()


# -- An operation that did not complete, or whose record was not committed ----


def _die_before_completion_commit(monkeypatch: Any) -> None:
    original = MissionCheckpointJournal.append

    def append(self: Any, **kwargs: Any) -> Any:
        if kwargs.get("reason") == "dispatch_completed":
            raise _HostDied("after the route composed, before its completion was written")
        return original(self, **kwargs)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)


def _die_at_pointer(monkeypatch: Any, reason: str) -> None:
    """Write the subject step's checkpoint member for ``reason``, then die
    before ``latest.json`` names it: the member is an orphan."""
    original_append = MissionCheckpointJournal.append
    original_replace = mission_checkpoint._atomic_replace
    armed = {"reason": False, "left": 1}

    def append(self: Any, **kwargs: Any) -> Any:
        step_id = (kwargs.get("inflight") or kwargs.get("step_receipt") or {}).get("step_id")
        armed["reason"] = (
            kwargs.get("reason") == reason and step_id == "subject" and armed["left"] > 0
        )
        return original_append(self, **kwargs)

    def replace(path: Path, content: bytes, *, replace: bool = True) -> None:
        if armed["reason"] and Path(path).name == "latest.json":
            armed["reason"] = False
            armed["left"] -= 1
            raise _HostDied("after the checkpoint member, before the pointer")
        original_replace(path, content, replace=replace)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    monkeypatch.setattr(mission_checkpoint, "_atomic_replace", replace)


_BOUNDARIES = ["before-any-child", "after-first-lane", "inside-second-lane",
               "before-completion-write", "completion-member-orphaned"]


@pytest.mark.parametrize("boundary", _BOUNDARIES)
@pytest.mark.parametrize("route", ["find", "brief"])
def test_an_operation_without_a_committed_completion_stays_uncertain(
        tmp_path: Path, monkeypatch: Any, route: str, boundary: str) -> None:
    """No prefix of the route, and no completion that the authoritative
    chain does not name, credits the step: it is `unknown`, terminal, and
    nothing is dispatched again - even when every child answered."""
    crash = {"before-any-child": ("before_child", 1), "after-first-lane": ("after_child", 1),
             "inside-second-lane": ("after_child", 2)}.get(boundary, (None, 1))
    if boundary == "before-completion-write":
        _die_before_completion_commit(monkeypatch)
    if boundary == "completion-member-orphaned":
        _die_at_pointer(monkeypatch, "dispatch_completed")
    plan = _plan(_ROUTES[route])
    desktop = _Desktop(tmp_path, route, crash=crash[0], crash_at=crash[1])
    with pytest.raises(_HostDied):
        desktop.process("mission_run", manifest=plan)
    monkeypatch.undo()
    status = desktop.process("mission_status").result
    assert status is not None
    run_id = str(status["run_id"])
    latest = _latest(tmp_path, run_id)
    assert (latest["reason"], latest["inflight"]["dispatch_state"]) == ("before_dispatch", "prepared")
    orphans = [json.loads(path.read_text())["reason"]
               for path in sorted((_run_dir(tmp_path, run_id) / "checkpoints").glob("*.json"))]
    assert ("dispatch_completed" in orphans) is (boundary == "completion-member-orphaned")
    request_id = str(latest["inflight"]["request_id"])
    desktop = _restart(desktop)
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    subject = _step(answer.result, "subject")
    assert (subject["outcome"], answer.result["mission_outcome"]) == ("unknown", "unknown")
    assert "composite_completion" not in subject
    assert subject["child_request_identity"]["reason"] == "child_request_identity_unavailable"
    assert _subject_calls(desktop, request_id, since) == [] and desktop.subject_dispatches == 0
    assert _resume_code(_resume(desktop, run_id, plan)) == "terminal_uncertainty"
    desktop.close()


@pytest.mark.parametrize("failure", ["checkpoint-error", "os-error"])
def test_a_failed_completion_commit_stops_the_run_with_the_step_in_flight(
        tmp_path: Path, monkeypatch: Any, failure: str) -> None:
    """The route ran; its completion could not be committed. The run stops
    there - no later step, no cleanup, no outage reading of possible effects
    - and the step stays in flight, so resume can only call it `unknown`."""
    original = MissionCheckpointJournal.append
    error: Exception = (MissionCheckpointError("injected_completion_loss", "disk refused")
                        if failure == "checkpoint-error" else OSError(28, "No space left on device"))

    def append(self: Any, **kwargs: Any) -> Any:
        if kwargs.get("reason") == "dispatch_completed":
            raise error
        return original(self, **kwargs)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find")
    run_id, answer = _run(desktop, plan)
    monkeypatch.undo()
    assert answer is not None and answer.ok is False and answer.error is not None
    assert answer.error.type == "MissionCheckpointError"
    assert answer.error.details["checkpoint"]["code"] == (
        "injected_completion_loss" if failure == "checkpoint-error" else "completion_publication_failed")
    assert not any(call[1] == "observe" for call in desktop.calls)
    assert _latest(tmp_path, run_id)["inflight"]["dispatch_state"] == "prepared"

    resumed = _resume(desktop, run_id, plan)
    assert resumed.ok and resumed.result is not None
    assert _step(resumed.result, "subject")["outcome"] == "unknown"
    assert desktop.subject_dispatches == 1
    desktop.close()


@pytest.mark.parametrize("second_death", [False, True], ids=["receipt-lost", "and-recovery-receipt-lost"])
def test_a_committed_completion_is_consumed_once_across_lost_receipt_commits(
        tmp_path: Path, monkeypatch: Any, second_death: bool) -> None:
    """The completion is committed; the receipt commit after it leaves only
    an orphan member - and, in the second case, so does the first resume's
    own receipt commit. The authoritative head still names the completion,
    so the next resume restores it, once; orphans are not evidence."""
    _die_at_pointer(monkeypatch, "step_finished")
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find")
    with pytest.raises(_HostDied):
        desktop.process("mission_run", manifest=plan)
    monkeypatch.undo()
    run_id = str(desktop.process("mission_status").result["run_id"])  # type: ignore[index]
    assert _latest(tmp_path, run_id)["reason"] == "dispatch_completed"
    desktop = _restart(desktop)
    if second_death:
        _die_at_pointer(monkeypatch, "step_finished")
        with pytest.raises(_HostDied):
            _resume(desktop, run_id, plan)
        monkeypatch.undo()
        assert _latest(tmp_path, run_id)["reason"] == "dispatch_completed"
        desktop = _restart(desktop)
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    assert answer.result["mission_outcome"] == "verified"
    assert _step(answer.result, "subject")["composite_completion"]["credited"] is True
    assert desktop.subject_dispatches == 0
    assert sum(1 for call in desktop.calls[since:] if call[1] == "observe") == 1
    reasons = [checkpoint["reason"] for checkpoint in _chain(tmp_path, run_id)]
    assert reasons.count("dispatch_completed") == 1 and reasons.count("step_finished") == 4
    assert answer.result["budget"]["steps_dispatched"] == 4
    desktop.close()


# -- A committed record proves only what binds to the step -------------------


def _receipt_digest(record: Dict[str, Any]) -> None:
    record["receipt_sha256"] = mission_checkpoint.completion_sha256(record["receipt"])


def _forge_receipt(field: str, value: Any) -> Callable[[Dict[str, Any]], None]:
    def mutate(checkpoint: Dict[str, Any]) -> None:
        record = checkpoint["inflight"]["completion"]
        record["receipt"][field] = value
        _receipt_digest(record)
    return mutate


def _forge_prepared(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["completion"]["prepared_checkpoint"]["sequence"] -= 1


def _forge_reason(checkpoint: Dict[str, Any]) -> None:
    checkpoint["reason"] = "step_finished"


def _forge_export(checkpoint: Dict[str, Any]) -> None:
    record = checkpoint["inflight"]["completion"]
    record["receipt"]["exports"] = {"undeclared": {"type": "string", "value": "x"}}
    _receipt_digest(record)


def _forge_expectation(checkpoint: Dict[str, Any]) -> None:
    record = checkpoint["inflight"]["completion"]
    record["receipt"]["expectation"] = {"provided": True, "met": True, "checks": []}
    _receipt_digest(record)


def _forge_source(checkpoint: Dict[str, Any]) -> None:
    record = checkpoint["inflight"]["completion"]
    record["receipt"]["reconciled_from_child_journal"] = True
    _receipt_digest(record)


def _forge_inflight_mutation(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["mutation"] = True


def _drop(field: str) -> Callable[[Dict[str, Any]], None]:
    def mutate(checkpoint: Dict[str, Any]) -> None:
        record = checkpoint["inflight"]["completion"]
        record["receipt"].pop(field)
        _receipt_digest(record)
    return mutate


def _drop_exports(checkpoint: Dict[str, Any]) -> None:
    record = checkpoint["inflight"]["completion"]
    record["receipt"]["exports"] = {}
    _receipt_digest(record)


_EXPORTING = {"exports": {"scope": {"path": ["scope"], "type": "string"}}}
_UNBOUND: Dict[str, Tuple[Callable[[Dict[str, Any]], None], str, Dict[str, Any]]] = {
    "another-request-digest": (_forge_receipt("request_sha256", "0" * 64),
                               "completion_receipt_identity_mismatch", {}),
    "another-run": (_forge_receipt("request_id", "mission-request:" + "f" * 64),
                    "completion_receipt_identity_mismatch", {}),
    "another-step": (_forge_receipt("step_id", "look"), "completion_receipt_identity_mismatch", {}),
    "not-dispatched": (_forge_receipt("dispatched", False), "completion_receipt_identity_mismatch", {}),
    "unknown-outcome-label": (_forge_receipt("outcome", "succeeded"), "completion_receipt_outcome_invalid", {}),
    "another-prepared-checkpoint": (_forge_prepared, "completion_prepared_checkpoint_mismatch", {}),
    "another-prepared-record": (_forge_inflight_mutation, "completion_prepared_record_mismatch", {}),
    "not-a-completion-checkpoint": (_forge_reason, "completion_checkpoint_reason_mismatch", {}),
    "undeclared-export": (_forge_export, "completion_exports_invalid", {}),
    "declared-export-missing": (_drop_exports, "completion_exports_invalid", _EXPORTING),
    "expectation-missing": (_drop("expectation"), "completion_receipt_malformed", {}),
    "expectation-the-step-never-declared": (_forge_expectation, "completion_expectation_invalid", {}),
    "another-source-field": (_forge_source, "completion_receipt_malformed", {}),
}


@pytest.mark.parametrize("case", list(_UNBOUND))
def test_a_committed_record_that_does_not_bind_leaves_the_step_unknown(
        tmp_path: Path, case: str) -> None:
    """A well-formed record in an intact chain that is about another
    request, run, step or attempt, that lacks a fact the step's receipt
    must carry, or whose receipt this step's rules could not have finalized,
    proves nothing: the step is `unknown`, terminally, the reason is named,
    nothing is dispatched, and the child journals are not consulted as a
    fallback."""
    mutate, reason, step = _UNBOUND[case]
    plan = _plan(_FIND, **step)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    _resign_latest(tmp_path, run_id, mutate)
    desktop = _restart(desktop)
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok, answer.error
    assert answer.result is not None
    subject = _step(answer.result, "subject")
    assert (subject["outcome"], answer.result["mission_outcome"]) == ("unknown", "unknown")
    binding = subject["composite_completion"]
    assert (binding["credited"], binding["reason"]) == (False, reason)
    assert "child_journal_reconciliation" not in subject and subject["exports"] == {}
    assert answer.result["exports"] == {}
    assert not any(call[1] in {"find", "history"} for call in desktop.calls[since:])
    assert _resume_code(_resume(desktop, run_id, plan)) == "terminal_uncertainty"
    desktop.close()


def test_a_corrupted_completion_checkpoint_refuses_the_resume(tmp_path: Path) -> None:
    """Bytes changed under a committed completion, without forging the
    chain, break the digest the pointer names: the chain is refused before
    anything is read from the record, and resume holds."""
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    run = _run_dir(tmp_path, run_id)
    path = run / json.loads((run / "latest.json").read_text())["checkpoint"]
    path.write_bytes(path.read_bytes().replace(b'"verified"', b'"applied"', 1))
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok is False and _resume_code(answer) == "checkpoint_digest_drift"
    assert desktop.calls[since:] == []
    desktop.close()


def test_resume_preflight_runs_before_a_completion_is_consumed(tmp_path: Path) -> None:
    """A fresh router that has not re-established the attachment the
    checkpoint names fails the resume preflight; the committed completion is
    left unconsumed - nothing is recorded, nothing dispatched - and a resume
    after the attachment is restored consumes it."""
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    desktop.close()
    cold = _Desktop(tmp_path, "find")
    refused = _resume(cold, run_id, plan)
    assert refused.ok is False and _resume_code(refused) == "resume_preflight_failed"
    assert _latest(tmp_path, run_id)["reason"] == "dispatch_completed"
    assert cold.subject_dispatches == 0
    cold.process("windows", request_id="restore-inventory")
    restored = cold.process("attach", request_id="restore-attach", platform="wslg",
                            window_id="9001", title="VulcansTrace", mode=_MODE)
    assert restored.ok, restored.error

    answer = _resume(cold, run_id, plan)
    assert answer.ok and answer.result is not None
    assert _step(answer.result, "subject")["composite_completion"]["credited"] is True
    assert cold.subject_dispatches == 0
    cold.close()


def _not_applied(execution: Dict[str, Any]) -> Callable[[Dict[str, Any]], None]:
    def mutate(checkpoint: Dict[str, Any]) -> None:
        record = checkpoint["inflight"]["completion"]
        record["receipt"].update(outcome="not_applied", execution=execution)
        _receipt_digest(record)
    return mutate


@pytest.mark.parametrize("safe", [False, True], ids=["unresolved-effects", "nothing-dispatched"])
def test_a_restored_not_applied_keeps_its_execution_facts_for_the_retry_decision(
        tmp_path: Path, safe: bool) -> None:
    """A committed `not_applied` composite receipt is restored as it was
    finalized: the mission pauses like the live run, and the next resume
    decides any retry from the record's own measured execution facts - an
    unresolved effect holds, a proven non-dispatch allows the one exact
    retry of the same request. The record grants no retry of its own."""
    execution = (
        {"primary": {"dispatched": False}, "auxiliary": {"dispatched": False},
         "unresolved_effects": False, "retry_safe": True}
        if safe else
        {"primary": {"dispatched": None}, "auxiliary": {"dispatched": False},
         "unresolved_effects": True, "retry_safe": False, "retry_blocked_by": ["unresolved_effects"]}
    )
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    _resign_latest(tmp_path, run_id, _not_applied(execution))
    desktop = _restart(desktop)

    paused = _resume(desktop, run_id, plan)
    assert paused.ok and paused.result is not None
    assert (paused.result["status"], paused.result["mission_outcome"]) == ("paused", "not_applied")
    subject = _step(paused.result, "subject")
    assert (subject["outcome"], subject["execution"]) == ("not_applied", execution)
    assert desktop.subject_dispatches == 0

    retried = _resume(desktop, run_id, plan)
    if safe:
        assert retried.ok and retried.result is not None
        assert desktop.subject_dispatches == 1
        assert _step(retried.result, "subject")["request_id"] == subject["request_id"]
    else:
        assert retried.ok is False and _resume_code(retried) == "unresolved_execution_evidence"
        assert desktop.subject_dispatches == 0
    desktop.close()


def _malform(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["completion"]["receipt"]["outcome"] = "failed"  # digest left stale


def _smuggle(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["completion"]["matches"] = [{"name": "Agent Tools"}]


def _child_text(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["completion"]["children"][0]["request_sha256"] = "Agent Tools"


def _unresolved_effect(checkpoint: Dict[str, Any]) -> None:
    child = checkpoint["inflight"]["completion"]["children"][0]
    child.update(mutation=True, disposition="raised")


def _unresolved_answer(checkpoint: Dict[str, Any]) -> None:
    child = checkpoint["inflight"]["completion"]["children"][0]
    child.update(mutation=True, effect_unresolved=True)


def _unstated_child(checkpoint: Dict[str, Any]) -> None:
    child = checkpoint["inflight"]["completion"]["children"][0]
    child.update(request_sha256=None, mutation=None)


def _marker_dropped(checkpoint: Dict[str, Any]) -> None:
    checkpoint["inflight"]["completion"]["children"][0].pop("effect_unresolved", None)


@pytest.mark.parametrize(("mutate", "reason"), [
    (_malform, "completion_receipt_digest_mismatch"),
    (_smuggle, "completion_record_malformed"),
    (_child_text, "completion_children_invalid"),
    (_unresolved_effect, "completion_child_effect_unresolved"),
    (_unresolved_answer, "completion_child_effect_unresolved"),
    (_unstated_child, "completion_children_invalid"),
    (_marker_dropped, "completion_children_invalid"),
], ids=["stale-receipt-digest", "unregistered-field", "free-text-in-child", "unresolved-mutating-child",
        "unresolved-answer-of-a-mutating-child", "unstated-child-frame", "child-effect-marker-dropped"])
def test_a_malformed_record_refuses_the_resume(tmp_path: Path, mutate: Any, reason: str) -> None:
    """A record that is not well formed - a receipt its digest does not
    name, a field outside the registered set, free text where a digest
    belongs, a mutating child no record may carry (one that did not answer,
    or whose own answer left its effect unresolved), a frame no one could
    state, a child row without its effect marker - is corrupt evidence: the
    chain is refused, and resume holds without changing anything."""
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    _resign_latest(tmp_path, run_id, mutate)
    with pytest.raises(MissionCheckpointError) as refused:
        MissionCheckpointJournal.load(tmp_path / "mission", run_id)
    assert (refused.value.code, refused.value.details["reason"]) == ("corrupt_completion_record", reason)
    since = len(desktop.calls)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok is False and _resume_code(answer) == "corrupt_completion_record"
    assert desktop.calls[since:] == []
    desktop.close()


# -- No caller request creates, joins or credits a completion ----------------


def test_a_caller_request_under_the_steps_id_creates_no_completion(tmp_path: Path) -> None:
    """The host died after the step's first lane. A caller then sends the
    step's own workspace find under its genuine id: served by `process`, it
    gets no completion sink, so the chain still ends at the prepared step
    and resume cannot credit it."""
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_child", crash_at=1)
    with pytest.raises(_HostDied):
        desktop.process("mission_run", manifest=plan)
    run_id = str(desktop.process("mission_status").result["run_id"])  # type: ignore[index]
    request_id = str(_latest(tmp_path, run_id)["inflight"]["request_id"])
    replay = {key: value for key, value in _FIND.items() if key != "command"}
    assert desktop.process("find", request_id=request_id, platform="wslg", **replay).ok
    assert _latest(tmp_path, run_id)["reason"] == "before_dispatch"

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    assert _step(answer.result, "subject")["outcome"] == "unknown"
    desktop.close()


@pytest.mark.parametrize("arrival", ["re-entrant", "concurrent"])
def test_a_caller_request_during_the_step_is_never_recorded_in_its_completion(
        tmp_path: Path, arrival: str) -> None:
    """While the step's first lane is at its child, a caller's workspace find
    under the step's genuine id arrives - re-entering the router from inside
    that dispatch, or on another thread. It is served, and it is not in the
    step's completion: the record holds exactly the step's two frames, as
    the children journalled them, and there is one record."""
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    caller: Dict[str, Response] = {}
    other = {"scope": "workspace", "query": {"name": "Ask the Security Agent"}}

    def send(request_id: Optional[str]) -> None:
        caller["answer"] = desktop.process("find", request_id=request_id, **other)

    def hook(lane: str, request: Request) -> Optional[Response]:
        if lane != "wslg" or "answer" in caller:
            return None
        desktop.hook = None
        if arrival == "re-entrant":
            send(request.id)
        else:
            thread = threading.Thread(target=send, args=(request.id,))
            thread.start()
            thread.join(30)
        return None
    desktop.hook = hook
    run_id, _ = _run(desktop, plan)
    assert caller["answer"].ok
    latest = _latest(tmp_path, run_id)
    request_id = str(latest["inflight"]["request_id"])
    children = latest["inflight"]["completion"]["children"]
    journalled = _journal_digests(tmp_path, request_id)
    # The caller's request reached both children first (it arrived before
    # the step's frame left for the WSLg child); the step's frames follow.
    assert len(journalled["wslg"]) == len(journalled["windows"]) == 2
    caller_frames = {journalled["wslg"][0], journalled["windows"][0]}
    assert [row["platform"] for row in children] == ["wslg", "windows"]
    assert children[0]["request_sha256"] == journalled["wslg"][1]
    assert children[1]["request_sha256"] == journalled["windows"][1]
    assert not caller_frames & {row["request_sha256"] for row in children}
    reasons = [checkpoint["reason"] for checkpoint in _chain(tmp_path, run_id)]
    assert reasons.count("dispatch_completed") == 1
    desktop.close()


# -- Every composite branch records the frames it really sent ---------------


def _outage(lane: str, request: Request) -> Optional[Response]:
    if lane == "windows":
        raise ConnectionError("windows companion transport closed")
    return None


def _refusal(lane: str, request: Request) -> Optional[Response]:
    if lane == "windows":
        return Response(ok=False, protocol=11, request_id=str(request.id),
                        error=ErrorPayload(type="DeepFindRefused", message="refused",
                                           details={"code": "provider_unavailable"}))
    return None


def _schema_mismatch(lane: str, request: Request) -> Optional[Response]:
    if lane == "windows":
        return Response(ok=True, protocol=11, request_id=str(request.id), result={"schema": "nope"})
    return None


_BRANCHES = {
    "no-child-window-budget": ("find", {**_FIND, "budget": {"max_windows": 1}}, None, []),
    "lane-outage": ("find", _FIND, _outage, ["answered", "raised"]),
    "lane-refusal": ("find", _FIND, _refusal, ["answered", "answered_error"]),
    "brief-lane-outage": ("brief", _BRIEF, _outage, ["answered", "raised"]),
    "brief-schema-mismatch": ("brief", _BRIEF, _schema_mismatch, ["answered", "answered"]),
}


@pytest.mark.parametrize("branch", list(_BRANCHES))
def test_each_composite_branch_records_what_it_really_sent_and_restores_its_verdict(
        tmp_path: Path, branch: str) -> None:
    """A route that sent nothing, lost a lane to an outage or refusal, or got
    an answer it could not use still composed a response: the record names
    exactly the frames it sent and how each ended, never two clean lanes,
    and resume restores the verdict the uninterrupted run reached."""
    route, subject, hook, dispositions = _BRANCHES[branch]
    plan = _plan(subject)
    control = _Desktop(tmp_path / "control", route)
    control.hook = hook
    _, live = _run(control, plan)
    control.close()
    assert live is not None and live.ok and live.result is not None
    desktop = _Desktop(tmp_path / "crash", route, crash="after_route")
    desktop.hook = hook
    run_id, _ = _run(desktop, plan)
    children = _latest(tmp_path / "crash", run_id)["inflight"]["completion"]["children"]
    assert [row["disposition"] for row in children] == dispositions
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    assert _step(answer.result, "subject")["outcome"] == _step(live.result, "subject")["outcome"]
    assert _step(answer.result, "subject")["composite_completion"]["children"] == children
    assert answer.result["mission_outcome"] == live.result["mission_outcome"]
    assert desktop.subject_dispatches == 0
    desktop.close()


_COMPANION = """
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from src.sdk.client import InProcessClient, serve_jsonl
from src.session import DesktopSession
from tests.test_session import ColdStartBackend
with patch("src.vision.ocr.list_text", return_value=[]):
    session = DesktopSession(ColdStartBackend(), sys.argv[2], settle=0, annotate=False)
    serve_jsonl(InProcessClient(session), sys.stdin, sys.stdout, initial_status=session.status())
"""


def _companion(root: Path) -> WindowsCompanionClient:
    companion = WindowsCompanionClient(StdioProcessClient(
        [sys.executable, "-u", "-c", _COMPANION, str(_ROOT), str(root / "windows")],
        startup_timeout=30.0, request_timeout=30.0))
    companion.start()
    return companion


def test_an_adapter_refusal_is_recorded_as_no_frame_and_restored(tmp_path: Path) -> None:
    """Through the production Windows companion adapter over a real stdio
    child, a WSLg mission's workspace find carries its `platform: wslg` to
    the Windows lane, which the adapter refuses before any frame. The record
    says so - no digest, `adapter_refused` - and the companion journals
    nothing under the step's id. A fresh router and a fresh companion
    restore the completed step."""
    plan = _plan(_FIND)
    companion = _companion(tmp_path)
    desktop = _Desktop(tmp_path, "find", crash="after_route", windows=companion)
    try:
        run_id, _ = _run(desktop, plan)
    finally:
        companion.close()
    latest = _latest(tmp_path, run_id)
    request_id = str(latest["inflight"]["request_id"])
    children = latest["inflight"]["completion"]["children"]
    assert [(row["platform"], row["disposition"]) for row in children] == [
        ("wslg", "answered"), ("windows", "adapter_refused")]
    assert children[1]["request_sha256"] is None
    assert _journal_digests(tmp_path, request_id)["windows"] == []

    desktop.close()
    companion = _companion(tmp_path)
    fresh = _Desktop(tmp_path, "find", windows=companion)
    try:
        fresh.process("windows", request_id="restore-inventory")
        assert fresh.process("attach", request_id="restore-attach", platform="wslg", window_id="9001",
                             title="VulcansTrace", mode=_MODE).ok
        answer = _resume(fresh, run_id, plan)
    finally:
        companion.close()
        fresh.close()
    assert answer.ok and answer.result is not None
    subject = _step(answer.result, "subject")
    assert subject["composite_completion"]["credited"] is True
    assert subject["outcome"] == latest["inflight"]["completion"]["receipt"]["outcome"]
    assert fresh.subject_dispatches == 0


@pytest.mark.parametrize("route", ["find", "brief"])
def test_with_the_windows_lane_active_the_record_keeps_the_real_lane_order(
        tmp_path: Path, route: str) -> None:
    """Attached to the Windows lane (the production companion over a real
    stdio child, attached by `hwnd`), a workspace find reads that lane first
    and a navigation brief still reads WSLg first: the record keeps the order
    the frames were really sent in, each digest the one its child journalled
    after the adapter's normalization, and a fresh router with a fresh
    companion restores the step without dispatching it."""
    plan = _plan(_ROUTES[route], platform="windows")
    plan["steps"][1] = {"step_id": "attach", "platform": "windows",
                        "request": {"command": "attach", "hwnd": "9001", "mode": _MODE}}
    plan["steps"][3] = {"step_id": "look", "platform": "windows", "request": {"command": "observe"}}
    companion = _companion(tmp_path)
    desktop = _Desktop(tmp_path, route, crash="after_route", windows=companion)
    try:
        run_id, _ = _run(desktop, plan)
    finally:
        companion.close()
        desktop.close()
    latest = _latest(tmp_path, run_id)
    request_id = str(latest["inflight"]["request_id"])
    children = latest["inflight"]["completion"]["children"]
    order = ["windows", "wslg"] if route == "find" else ["wslg", "windows"]
    journalled = _journal_digests(tmp_path, request_id)
    assert [(row["platform"], row["request_sha256"]) for row in children] == [
        (lane, journalled[lane][0]) for lane in order]

    companion = _companion(tmp_path)
    fresh = _Desktop(tmp_path, route, windows=companion)
    try:
        fresh.process("windows", request_id="restore-inventory")
        assert fresh.process("attach", request_id="restore-attach", platform="windows", hwnd="9001",
                             title="VulcansTrace", mode=_MODE).ok
        answer = _resume(fresh, run_id, plan)
    finally:
        companion.close()
        fresh.close()
    assert answer.ok, answer.error
    assert answer.result is not None
    subject = _step(answer.result, "subject")
    assert subject["composite_completion"]["credited"] is True
    assert subject["outcome"] == latest["inflight"]["completion"]["receipt"]["outcome"] == "verified"
    assert _step(answer.result, "look")["outcome"] == "verified"
    assert fresh.subject_dispatches == 0


def _find_payload(platform: str, state: str) -> Dict[str, Any]:
    query = {"name": "Agent Tools"}
    node = {"id": "tree:agenttools", "name": "Agent Tools", "role": "button", "automation_id": "",
            "sources": ["tree"], "parent_id": None,
            "state": {"visible": state == "visible", "offscreen": state != "visible"}, "actionable": True}
    scene = {"source": "provider", "nodes": {"tree:agenttools": node}}
    authority = {
        "platform": platform, "router_source": "router:sha256:" + "1" * 64, "child_protocol": 11,
        "serving_runtime_sha256": None, "session_generation": f"{platform}-session",
        "watcher_generation": 1, "window": {"identity": "9001", "generation": 1},
        "attachment": {"platform": platform, "identity": {"window_id": "9001"}},
        "scene_revision": 1,
        "provider_snapshot": provider_snapshot_identity(scene, "tree:agenttools", node),
    }
    handle = mint_semantic_handle(authority=authority, query=query, scene=scene, node_id="tree:agenttools",
                                  node=node, ancestor_labels=[], freshness="fresh")
    return make_payload(
        status=state, scope="active_platform", query=query,
        searched_windows=[{"platform": platform, "identity": "9001", "generation": 1, "current": True,
                           "provider_revision": "provider-scene:sha256:" + "3" * 64, "freshness": "fresh",
                           "complete": True, "status": "searched", "match_count": 1, "realization": None}],
        matches=[{"handle": handle, "state": state, "ancestor_path": [], "rank": 1}],
        budget=FindBudget.parse(None), freshness="fresh")


def _absent_payload(platform: str, reads: int = 0) -> Dict[str, Any]:
    return make_payload(
        status="absent", scope="active_platform", query={"name": "Agent Tools"},
        searched_windows=[{"platform": platform, "identity": "9001", "generation": 1, "current": True,
                           "provider_revision": "provider-scene:sha256:" + "4" * 64, "freshness": "fresh",
                           "complete": True, "status": "searched", "match_count": 0, "realization": None,
                           "provider_reads": reads}],
        matches=[], budget=FindBudget.parse(None), freshness="fresh")


def test_the_record_binds_the_read_allowance_the_first_lane_left(tmp_path: Path) -> None:
    """The second lane's provider-read allowance is what the first lane
    left, so no digest of the step names the second frame in advance. The
    record names the frame the second child really received: it changes with
    the first lane's spend, and it is the digest that child journalled."""
    recorded = {}
    for spent in (1, 3):
        def hook(lane: str, request: Request, spent: int = spent) -> Optional[Response]:
            if lane != "wslg":
                return None
            return Response(ok=True, protocol=11, request_id=str(request.id),
                            result=_absent_payload(lane, reads=spent))
        root = tmp_path / f"spent-{spent}"
        desktop = _Desktop(root, "find")
        desktop.hook = hook
        run_id, answer = _run(desktop, _plan(_FIND))
        desktop.close()
        assert answer is not None and answer.ok
        (completion,) = [checkpoint["inflight"]["completion"] for checkpoint in _chain(root, run_id)
                         if checkpoint["reason"] == "dispatch_completed"]
        request_id = next(checkpoint["inflight"]["request_id"] for checkpoint in _chain(root, run_id)
                          if checkpoint["reason"] == "dispatch_completed")
        windows = completion["children"][1]
        assert windows["platform"] == "windows"
        assert windows["request_sha256"] == _journal_digests(root, request_id)["windows"][0]
        recorded[spent] = windows["request_sha256"]
    assert recorded[1] != recorded[3]


def test_a_handle_narrowed_find_records_its_one_lane_and_restores_its_verdict(tmp_path: Path) -> None:
    """A workspace find addressed by a semantic handle searches only the
    handle's own lane: the record names that one frame, never two lanes, and
    resume restores the verdict the uninterrupted run reached."""
    handle = _find_payload("wslg", "visible")["matches"][0]["handle"]
    plan = _plan({"command": "find", "scope": "workspace", "handle": handle})
    control = _Desktop(tmp_path / "control", "find")
    _, live = _run(control, plan)
    control.close()
    assert live is not None and live.ok and live.result is not None
    desktop = _Desktop(tmp_path / "crash", "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    children = _latest(tmp_path / "crash", run_id)["inflight"]["completion"]["children"]
    assert [row["platform"] for row in children] == ["wslg"]
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    restored = _step(answer.result, "subject")
    assert restored["outcome"] == _step(live.result, "subject")["outcome"]
    assert restored["composite_completion"]["credited"] is True
    assert desktop.subject_dispatches == 0
    desktop.close()


@pytest.mark.parametrize("realized", ["answered", "answered-unresolved", "raised"])
def test_a_realizing_find_is_restored_only_when_its_mutating_pass_resolved(
        tmp_path: Path, realized: str) -> None:
    """The one off-viewport match is realized by a second, mutating child
    find. Answered and resolved, the record carries that frame as a mutation
    and resume restores the step. When that pass raised, or answered with
    its own evidence saying its effect is unknown, no record is committed -
    the live receipt says why - and the lost response stays `unknown`."""
    def hook(lane: str, request: Request) -> Optional[Response]:
        realization = request.args.get("realization") or {}
        if realization.get("enabled") is True:
            if realized == "raised":
                raise ConnectionError("lost while realizing")
            payload = _find_payload(lane, "visible")
            if realized == "answered-unresolved":
                payload["execution"] = {"primary": {"dispatched": True, "effect": "unknown"},
                                        "auxiliary": {"dispatched": False}, "unresolved_effects": True,
                                        "retry_safe": False}
        else:
            payload = _find_payload(lane, "off_viewport") if lane == "wslg" else _absent_payload(lane)
        return Response(ok=True, protocol=11, request_id=str(request.id), result=payload)

    subject = {**_FIND, "mode": _MODE,
               "realization": {"enabled": True, "mechanisms": ["scroll"], "max_view_transitions": 1}}
    plan = _plan(subject, expect={"all": [{"path": ["status"], "equals": "visible"}]})
    control = _Desktop(tmp_path / "control", "find")
    control.hook = hook
    _, live = _run(control, plan)
    control.close()
    assert live is not None and live.ok and live.result is not None
    finalized = _step(live.result, "subject")
    rows = finalized["composite_completion"]["children"]
    assert [row["mutation"] for row in rows] == [False, False, True]
    assert [row["effect_unresolved"] for row in rows] == [False, False, realized != "answered"]
    assert finalized["composite_completion"]["published"] is (realized == "answered")

    desktop = _Desktop(tmp_path / "crash", "find", crash="after_route")
    desktop.hook = hook
    run_id, _ = _run(desktop, plan)
    desktop = _restart(desktop)
    desktop.hook = hook
    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    restored = _step(answer.result, "subject")
    if realized == "answered":
        assert restored["outcome"] == finalized["outcome"] == "verified"
        assert restored["composite_completion"]["credited"] is True
    else:
        assert finalized["composite_completion"]["reason"] == "mutating_child_unresolved"
        assert restored["outcome"] == "unknown" and "composite_completion" not in restored
    assert desktop.subject_dispatches == 0
    desktop.close()


# -- each child's own effect, whatever reason declined the completion --


#: What the realizing pass of a workspace find answers with - the execution
#: object a writer of execution evidence records - or `None` when its send
#: raises: a known applied effect beside an auxiliary leg it left
#: unresolved, a primary effect it could not learn, or a clean applied one.
_REALIZING_ANSWERS: Dict[str, Optional[Dict[str, Any]]] = {
    "auxiliary-unresolved": ExecutionEvidence(
        primary=True, auxiliary=True, effect="applied", unresolved_effects=True).to_dict(),
    "primary-unknown": ExecutionEvidence(primary=True, effect="unknown").to_dict(),
    "resolved": ExecutionEvidence(primary=True, effect="applied").to_dict(),
    "raised": None,
}
_REALIZE = {**_FIND, "mode": _MODE,
            "realization": {"enabled": True, "mechanisms": ["scroll"], "max_view_transitions": 1}}


def _realizing_plan() -> Dict[str, Any]:
    """The realizing workspace find as the subject step. The composed answer
    keeps the read's `off_viewport` (the router does not take a realized
    payload that carries execution evidence), which the step expects, so the
    step settles `verified` whatever its realizing pass left behind."""
    return _plan(_REALIZE, expect={"all": [{"path": ["status"], "equals": "off_viewport"}]})


def _realizing_hook(answer: str, frames: Optional[List[Tuple[str, str]]] = None) -> Hook:
    """The step's children: its reads find the one match off-viewport on
    WSLg and nothing on Windows, and its second, mutating pass answers
    `answer`. `frames` collects each frame the step's children received, as
    `(lane, digest)` by the digest their journals name it with."""
    def hook(lane: str, request: Request) -> Optional[Response]:
        if frames is not None:
            frames.append((lane, command_request_digest(request.command, request.args)))
        if (request.args.get("realization") or {}).get("enabled") is not True:
            payload = _find_payload(lane, "off_viewport") if lane == "wslg" else _absent_payload(lane)
        elif _REALIZING_ANSWERS[answer] is None:
            raise ConnectionError("lost while realizing")
        else:
            payload = _find_payload(lane, "visible")
            payload["execution"] = copy.deepcopy(_REALIZING_ANSWERS[answer])
        return Response(ok=True, protocol=11, request_id=str(request.id), result=payload)
    return hook


def _unstated_frame(desktop: _Desktop, lane: str, *, realizing: bool) -> None:
    """The lane's adapter cannot state the frame of the step's own find - a
    read, or the realizing pass: its `forwarded_request` raises, and the
    router still sends the request unchanged (its defensive path). Every
    other request's frame is the request itself, as with no such hook."""
    def forwarded_request(request: Request) -> Request:
        subject = desktop.active is not None and request.id == desktop.active.id
        realizes = (request.args.get("realization") or {}).get("enabled") is True
        if subject and request.command == "find" and realizes is realizing:
            raise RuntimeError("the adapter cannot state this frame")
        return request
    setattr(desktop.router._clients[lane], "forwarded_request", forwarded_request)


def _committed(root: Path, run_id: str) -> List[str]:
    return [checkpoint["reason"] for checkpoint in _chain(root, run_id)
            if checkpoint["reason"].endswith("dispatch_completed")]


@pytest.mark.parametrize("answer", ["auxiliary-unresolved", "primary-unknown", "resolved"])
@pytest.mark.parametrize("lane", ["wslg", "windows"], ids=["first-read", "second-read"])
def test_a_realized_childs_own_effect_is_kept_whatever_reason_declined_the_completion(
        tmp_path: Path, lane: str, answer: str) -> None:
    """One read's frame cannot be stated, so the completion is
    declined `child_identity_unavailable` - the first reason in send order,
    which the binding still names. The realizing pass after it is exactly
    identified, and its own row says whether its answer left its effect
    unresolved - an auxiliary leg beside a known applied effect, or a
    primary effect it could not learn - beside that reason, not behind it.
    The unstated read is kept as what it is: no digest, no classification."""
    frames: List[Tuple[str, str]] = []
    desktop = _Desktop(tmp_path, "find")
    desktop.hook = _realizing_hook(answer, frames)
    _unstated_frame(desktop, lane, realizing=False)
    run_id, live = _run(desktop, _realizing_plan())
    desktop.close()
    assert live is not None and live.ok and live.result is not None
    binding = _step(live.result, "subject")["composite_completion"]
    assert (binding["schema"], binding["published"], binding["reason"]) == (
        "vtcu.cross_os_mission_composite_completion/2", False, "child_identity_unavailable")
    rows = binding["children"]
    unstated = rows[0 if lane == "wslg" else 1]
    assert (unstated["request_sha256"], unstated["mutation"], unstated["effect_unresolved"]) == (
        None, None, False)
    realized = rows[2]
    assert [(row["platform"], row["request_sha256"]) for row in rows if row is not unstated] == [
        frame for frame, row in zip(frames, rows) if row is not unstated]
    assert (realized["mutation"], realized["disposition"], realized["effect_unresolved"]) == (
        True, "answered", answer != "resolved")
    assert _committed(tmp_path, run_id) == []


@pytest.mark.parametrize("answer", ["auxiliary-unresolved", "raised", "resolved"])
def test_a_realizing_frame_no_one_can_state_is_never_recorded_as_a_read(
        tmp_path: Path, answer: str) -> None:
    """The realizing pass's own frame cannot be stated. Its row has no
    digest and no classification - `mutation: null`, never the `false` that
    would call it a read - and still says whether the route learned its
    effect; nothing about its frame is invented."""
    desktop = _Desktop(tmp_path, "find")
    desktop.hook = _realizing_hook(answer)
    _unstated_frame(desktop, "wslg", realizing=True)
    run_id, live = _run(desktop, _realizing_plan())
    desktop.close()
    assert live is not None and live.ok and live.result is not None
    binding = _step(live.result, "subject")["composite_completion"]
    assert (binding["published"], binding["reason"]) == (False, "child_identity_unavailable")
    reads, realized = binding["children"][:2], binding["children"][2]
    assert [(row["mutation"], row["effect_unresolved"]) for row in reads] == [(False, False)] * 2
    assert (realized["request_sha256"], realized["mutation"], realized["disposition"],
            realized["effect_unresolved"]) == (
        None, None, "raised" if answer == "raised" else "answered", answer != "resolved")
    assert _committed(tmp_path, run_id) == []


def test_a_declined_completion_lost_with_its_response_is_never_credited_or_redispatched(
        tmp_path: Path) -> None:
    """The same decline, its response lost after the route returned: no
    record was committed, so the step stays `unknown` under the child-journal
    rule with nothing dispatched, and a second resume dispatches nothing."""
    plan = _realizing_plan()
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    desktop.hook = _realizing_hook("auxiliary-unresolved")
    _unstated_frame(desktop, "wslg", realizing=False)
    run_id, _ = _run(desktop, plan)
    assert (_latest(tmp_path, run_id)["reason"], _committed(tmp_path, run_id)) == ("before_dispatch", [])
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    restored = _step(answer.result, "subject")
    assert restored["outcome"] == "unknown" and "composite_completion" not in restored
    assert desktop.subject_dispatches == 0
    since = len(desktop.calls)
    assert _resume_code(_resume(desktop, run_id, plan)) == "terminal_uncertainty"
    assert desktop.calls[since:] == [] and desktop.subject_dispatches == 0
    desktop.close()


def test_a_record_an_earlier_build_committed_is_restored_once_as_it_was(tmp_path: Path) -> None:
    """A `/1` record - committed before child rows kept their own effect -
    stays well formed: resume restores it once with nothing dispatched, and
    the restored binding names that record's schema and rows unchanged."""
    legacy = "vtcu.cross_os_mission_composite_completion/1"

    def downgrade(checkpoint: Dict[str, Any]) -> None:
        record = checkpoint["inflight"]["completion"]
        record["schema"] = legacy
        for child in record["children"]:
            child.pop("effect_unresolved", None)

    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route")
    run_id, _ = _run(desktop, plan)
    _resign_latest(tmp_path, run_id, downgrade)
    rows = _latest(tmp_path, run_id)["inflight"]["completion"]["children"]
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    binding = _step(answer.result, "subject")["composite_completion"]
    assert (binding["schema"], binding["credited"], binding["children"]) == (legacy, True, rows)
    assert desktop.subject_dispatches == 0
    assert _resume_code(_resume(desktop, run_id, plan)) == "mission_completed"
    assert desktop.subject_dispatches == 0
    desktop.close()


def test_a_cleanup_composite_step_is_restored_in_the_cleanup_loop(tmp_path: Path) -> None:
    """The same contract in the cleanup phase: a navigation brief run as a
    cleanup step commits its completion (`cleanup_dispatch_completed`); after
    its response is lost, resume restores it in the cleanup loop, once, and
    the mission completes with the cleanup verdict the step finalized."""
    plan = _plan(_FIND)
    plan["steps"] = [step for step in plan["steps"] if step["step_id"] != "subject"]
    plan["cleanup"] = [{"step_id": "subject", "platform": "wslg", "request": dict(_BRIEF)}]
    desktop = _Desktop(tmp_path, "brief", crash="after_route")
    run_id, _ = _run(desktop, plan)
    latest = _latest(tmp_path, run_id)
    assert (latest["reason"], latest["inflight"]["phase"]) == ("cleanup_dispatch_completed", "cleanup")
    desktop = _restart(desktop)

    answer = _resume(desktop, run_id, plan)
    assert answer.ok, answer.error
    assert answer.result is not None
    (cleanup,) = answer.result["cleanup_steps"]
    assert cleanup["outcome"] == latest["inflight"]["completion"]["receipt"]["outcome"] == "verified"
    assert cleanup["composite_completion"]["credited"] is True
    assert (answer.result["cleanup_outcome"], answer.result["mission_outcome"]) == ("verified", "verified")
    assert desktop.subject_dispatches == 0
    assert _resume_code(_resume(desktop, run_id, plan)) == "mission_completed"
    desktop.close()



# -- Time, budgets and evidence ---------------------------------------------


@pytest.mark.parametrize("lost", [False, True], ids=["live", "response-lost"])
def test_a_completion_written_across_the_deadline_keeps_the_dispatch_verdict(
        tmp_path: Path, monkeypatch: Any, lost: bool) -> None:
    """The route completes inside the shared deadline; writing its completion
    carries the clock past it. The verdict is the one judged when the route
    completed, live and restored alike; the write is not a dispatch, grants
    no time, and the next step meets the expired deadline undispatched."""
    now = [0.0]
    original = MissionCheckpointJournal.append

    def append(self: Any, **kwargs: Any) -> Any:
        if kwargs.get("reason") == "dispatch_completed":
            now[0] = 61.0
        return original(self, **kwargs)
    monkeypatch.setattr(MissionCheckpointJournal, "append", append)
    plan = _plan(_FIND)
    desktop = _Desktop(tmp_path, "find", crash="after_route" if lost else None)
    desktop.router._mission_runner._clock = lambda: now[0]
    run_id, answer = _run(desktop, plan)
    if lost:
        desktop = _restart(desktop)
        desktop.router._mission_runner._clock = lambda: now[0]
        answer = _resume(desktop, run_id, plan)
    assert answer is not None and answer.ok and answer.result is not None
    assert _step(answer.result, "subject")["outcome"] == "verified"
    look = _step(answer.result, "look")
    assert (look["outcome"], look["dispatched"], look["budget_boundary"]) == (
        "budget_exhausted", False, "deadline")
    assert answer.result["budget"]["steps_dispatched"] == 3
    assert not any(call[1] == "observe" for call in desktop.calls)
    desktop.close()


def test_navigation_route_steps_publish_no_completion(tmp_path: Path) -> None:
    """Control: a `navigation_route` step is still refused at the router
    for the runner's `platform` field, before any child; it is not served
    by a completing route, so its lost refusal stays `unknown`."""
    route = {"command": "navigation_route", "scope": "current_window",
             "goal": {"name": "Agent Tools", "role": "button"}, "source_brief_revision": None,
             "budget": {"max_bytes": 32768, "max_steps": 8, "max_mutations": 2, "deadline_seconds": 30}}
    plan = _plan(route)
    desktop = _Desktop(tmp_path, "navigation_route", crash="after_route")
    run_id, _ = _run(desktop, plan)
    latest = _latest(tmp_path, run_id)
    assert (latest["reason"], latest["inflight"]["dispatch_state"]) == ("before_dispatch", "prepared")
    request_id = str(latest["inflight"]["request_id"])
    assert _journal_digests(tmp_path, request_id) == {"wslg": [], "windows": []}
    answer = _resume(desktop, run_id, plan)
    assert answer.ok and answer.result is not None
    assert _step(answer.result, "subject")["outcome"] == "unknown"
    desktop.close()


def test_completion_records_carry_no_observed_content_and_seal(tmp_path: Path) -> None:
    """A mission with both composite steps commits two completion records.
    They hold digests, enums and the projected receipt the ordinary receipt
    already persists - no window title, no match, no scene - and the sealed
    proof bundle (which reopens and privacy-inspects every checkpoint)
    passes with no violation."""
    plan = _plan(_FIND)
    plan["steps"].insert(3, {"step_id": "orient", "platform": "wslg", "request": dict(_BRIEF)})
    desktop = _Desktop(tmp_path, "find")
    run_id, answer = _run(desktop, plan)
    desktop.close()
    assert answer is not None and answer.ok and answer.result is not None
    assert answer.result["mission_outcome"] == "verified"
    completions = [checkpoint for checkpoint in _chain(tmp_path, run_id)
                   if checkpoint["reason"] == "dispatch_completed"]
    assert [checkpoint["inflight"]["step_id"] for checkpoint in completions] == ["subject", "orient"]
    for checkpoint in completions:
        raw = _canonical(checkpoint["inflight"])
        for forbidden in (b'"title"', b'"matches"', b'"scene"', b"VulcansTrace", b"Agent Tools"):
            assert forbidden not in raw, forbidden
    validation = validate_mission_proof_bundle(_run_dir(tmp_path, run_id) / "proof-bundle")
    assert validation.passed is True
    assert validation.privacy_receipt["violations"] == []
    assert validation.gate_report["covered_checkpoint"]["count"] == len(_chain(tmp_path, run_id)) - 1
