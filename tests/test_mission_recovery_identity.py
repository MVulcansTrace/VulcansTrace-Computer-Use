"""Mission recovery credits a step only from evidence about that step's request.

When the host dies with a mission step in flight, `mission_resume` asks the
step's child what became of the step's request id (the child RunJournal's
`history {query: request_status}`) and credits the step from the answer.
The answer used to be matched to the step by request id and command alone.
The id is
correlation any caller can write - `mission-request:sha256(run_id, step_id)`
over a published run id - and the child journals whatever arrives under it,
so a caller's different `act` under an in-flight step's id was credited as
the step's own `applied` effect, and the mission ran on.

Reconciliation now binds the journal to the exact child request the step
forwards: the router states that request's RunJournal digest after its route
and the child adapter's own normalization, and every journalled attempt must
carry it. Unbound evidence leaves the step `unknown`.

The tests that need an unbound answer to stay uncertain cover another
request's effect or refusal, a step whose forwarded request is not a
function of the step, and an incomplete child answer; others assert the
receipt's `child_request_identity`. Legitimate recovery, the step's own
exact retry, duplicates and a death inside the child are covered too.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from unittest.mock import patch

import pytest

from src.runjournal import canonical_request_digest, reconcile_runjournal_request
from src.sdk.client import InProcessClient
from src.sdk.contracts import Request, Response
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import MISSION_MANIFEST_SCHEMA
from src.sdk.mission_checkpoint import MissionCheckpointJournal
from src.sdk.stdio_process_client import StdioProcessClient
from src.sdk.windows_companion_client import WindowsCompanionClient
from src.session import DesktopSession
from tests.test_session import ColdStartBackend

_MODE = "best_effort"
_MISSION_CLICK = {"type": "click", "name": "Agent Tools", "role": "button"}
_OTHER_CLICK = {"type": "click", "name": "Ask the Security Agent", "role": "textbox"}
_ROOT = Path(__file__).resolve().parents[1]


class _HostDied(BaseException):
    """The host dying mid-dispatch: it escapes the runner's `except Exception`."""


class _Interruptible:
    """A pass-through to one child that kills the host once, at the first
    mission request for ``command``: before forwarding it (``before`` - the
    child never journals it) or after the child answered (``after`` - the
    child journalled it and the response is lost)."""

    def __init__(self, inner: Any, *, when: Optional[str] = None, command: str = "act") -> None:
        self.inner = inner
        self.when = when
        self.command = command
        self.reached: List[Request] = []

    def process(self, request: Request) -> Response:
        armed = (
            self.when is not None
            and request.command == self.command
            and str(request.id or "").startswith("mission-request:")
        )
        if armed and self.when == "before":
            self.when = None
            raise _HostDied("the host died before the child saw the step")
        self.reached.append(request)
        response = self.inner.process(request)
        if armed and self.when == "after":
            self.when = None
            raise _HostDied("the host died after the child answered")
        return response

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class _Desktop:
    """A federated router over two real in-process sessions with real
    RunJournals; the ``lane`` child sits behind an `_Interruptible`."""

    def __init__(self, root: Path, *, when: Optional[str] = None, command: str = "act",
                 lane: str = "wslg") -> None:
        self.backend = ColdStartBackend()
        self.backend.with_input = True
        self.left = DesktopSession(self.backend, root / "left", settle=0, annotate=False)
        self.right = DesktopSession(ColdStartBackend(), root / "right", settle=0, annotate=False)
        wslg: Any = InProcessClient(self.left)
        windows: Any = InProcessClient(self.right)
        self.subject = _Interruptible(wslg if lane == "wslg" else windows, when=when, command=command)
        self.router = FederatedDesktopClient(
            self.subject if lane == "wslg" else wslg,
            self.subject if lane == "windows" else windows,
            mission_root=root / "mission",
        )

    def process(self, command: str, *, request_id: Optional[str] = None, **args: Any) -> Response:
        with patch("src.vision.ocr.list_text", return_value=[]):
            return self.router.process(Request(command=command, args=args, id=request_id))

    def acts_reached(self) -> List[Dict[str, Any]]:
        return [dict(request.args) for request in self.subject.reached if request.command == "act"]

    def clicks(self) -> List[str]:
        return [call["name"] for call in self.backend.click_calls]

    def close(self) -> None:
        self.left.close()
        self.right.close()


def _manifest(subject: Optional[Dict[str, Any]] = None, *, click_mode: str = _MODE,
              lane: str = "wslg") -> Dict[str, Any]:
    """windows -> attach the WSLg fixture window -> the step under test ->
    observe; on the Windows lane, whose lifecycle commands need no
    attachment, windows -> the step under test."""
    subject = subject or {"command": "act", "action": dict(_MISSION_CLICK), "mode": click_mode, "settle": 0}
    inventory = {"step_id": "inventory", "platform": "federation", "request": {"command": "windows"}}
    steps = [inventory, {"step_id": "subject", "platform": lane, "request": subject}]
    if lane == "wslg":
        steps = [
            inventory,
            {"step_id": "attach", "platform": "wslg",
             "request": {"command": "attach", "window_id": "9001", "mode": _MODE}},
            {"step_id": "subject", "platform": "wslg", "request": subject},
            {"step_id": "look", "platform": "wslg", "request": {"command": "observe"}},
        ]
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "recovery-identity",
        "budget": {"deadline_seconds": 60, "max_steps": 8, "max_mutations": 4},
        "evidence": {"mode": "structured"},
        "steps": steps,
        "cleanup": [],
    }


def _run_until_death(desktop: Any, plan: Dict[str, Any]) -> str:
    with patch("src.vision.ocr.list_text", return_value=[]), pytest.raises(_HostDied):
        desktop.router.process(Request(command="mission_run", args={"manifest": plan}))
    status = desktop.router.process(Request(command="mission_status")).result
    assert status is not None
    return str(status["run_id"])


def _inflight_id(root: Path, run_id: str, step_id: str = "subject") -> str:
    """The in-flight step's id, from the durable checkpoint the resume reads;
    any caller can derive the same from the published run id."""
    inflight = MissionCheckpointJournal.load(root / "mission", run_id).inflight
    assert inflight is not None and inflight["step_id"] == step_id
    return str(inflight["request_id"])


def _restart(root: Path, desktop: _Desktop) -> _Desktop:
    """A fresh router over the same output directories; the caller restores
    the attachment the checkpoint names (the task's exact title)."""
    desktop.close()
    fresh = _Desktop(root)
    fresh.process("windows", request_id="restore-inventory")
    restored = fresh.process("attach", request_id="restore-attach", platform="wslg",
                             window_id="9001", title="VulcansTrace", mode=_MODE)
    assert restored.ok, restored.error
    return fresh


def _resume(desktop: _Desktop, run_id: str, plan: Dict[str, Any]) -> Dict[str, Any]:
    response = desktop.process("mission_resume", run_id=run_id, manifest=plan)
    assert response.ok, response.error
    assert response.result is not None
    return response.result


def _step(receipt: Dict[str, Any], step_id: str) -> Optional[Dict[str, Any]]:
    return next((step for step in receipt["task_steps"] if step["step_id"] == step_id), None)


def _journal(root: Path, request_id: str, side: str = "left") -> Dict[str, Any]:
    return reconcile_runjournal_request(root / side / "runjournal.jsonl", request_id)


def _durable_reconciled(root: Path, members: str = "run-*/steps/step-*.json") -> List[Dict[str, Any]]:
    """The reconciled step receipts as persisted (a later retry replaces the
    logical step in the public receipt, never the detached attempt)."""
    receipts = [json.loads(path.read_text()) for path in sorted((root / "mission").glob(members))]
    return [item for item in receipts if item.get("reconciled_from_child_journal") is True]


# -- Evidence about another request is not evidence about the step ------------


@pytest.mark.parametrize("restart", [False, True], ids=["same-router", "fresh-router"])
def test_a_different_request_under_the_steps_id_is_not_the_steps_effect(
        tmp_path: Path, restart: bool) -> None:
    """The host dies before the child sees the step's click. A caller clicks
    another control under the step's id; the child journals and applies it.
    Resume does not credit that as the step: the step is `unknown`, its
    receipt names the digest the step forwards beside the one the journal
    holds, and the mission stops terminally. Earlier the step was
    `applied` and the mission ran its next step."""
    plan = _manifest()
    first = _Desktop(tmp_path, when="before")
    run_id = _run_until_death(first, plan)
    step_id = _inflight_id(tmp_path, run_id)
    desktop = _restart(tmp_path, first) if restart else first

    caller = desktop.process("act", request_id=step_id, action=dict(_OTHER_CLICK), mode=_MODE, settle=0)
    assert caller.ok, caller.error

    receipt = _resume(desktop, run_id, plan)
    subject = _step(receipt, "subject")
    assert subject is not None
    assert (subject["outcome"], subject["reconciled_from_child_journal"]) == ("unknown", True)
    identity = subject["child_request_identity"]
    journal = subject["child_journal_reconciliation"]
    assert (identity["bound"], identity["reason"]) == (False, "journal_request_digest_mismatch")
    assert (journal["certainty"], journal["command"]) == ("applied", "act")
    assert identity["request_sha256"] != journal["request_sha256"]
    assert (receipt["mission_outcome"], _step(receipt, "look")) == ("unknown", None)
    assert desktop.clicks() == ["Ask the Security Agent"]
    assert first.clicks() == ([] if restart else ["Ask the Security Agent"])
    assert [args["action"]["name"] for args in desktop.acts_reached()] == ["Ask the Security Agent"]

    # The checkpoint chain's detached receipt and its sealed proof-bundle copy.
    for members in ("run-*/steps/step-*.json", "run-*/proof-bundle/steps/step-*.json"):
        assert [item["child_request_identity"]["bound"] for item in _durable_reconciled(tmp_path, members)] == [
            False]

    again = desktop.process("mission_resume", run_id=run_id, manifest=plan)
    assert again.error is not None and again.error.details is not None
    assert again.error.details["resume"]["code"] == "terminal_uncertainty"


@pytest.mark.parametrize("restart", [False, True], ids=["same-router", "fresh-router"])
def test_a_lost_response_reconciles_from_the_steps_own_attempt(
        tmp_path: Path, restart: bool) -> None:
    """The host dies after the child applied the step's click. Resume binds
    the journal's one attempt to the step's request - the same RunJournal
    digest on both sides - credits it `applied` without redispatching, and
    the mission runs its next step."""
    plan = _manifest()
    first = _Desktop(tmp_path, when="after")
    run_id = _run_until_death(first, plan)
    step_id = _inflight_id(tmp_path, run_id)
    desktop = _restart(tmp_path, first) if restart else first

    receipt = _resume(desktop, run_id, plan)
    subject = _step(receipt, "subject")
    assert subject is not None
    assert (subject["outcome"], subject["child_request_identity"]["bound"]) == ("applied", True)
    digest = subject["child_request_identity"]["request_sha256"]
    assert [attempt["request_sha256"] for attempt in _journal(tmp_path, step_id)["attempts"]] == [digest]
    look = _step(receipt, "look")
    assert look is not None and look["outcome"] == "verified"
    assert receipt["mission_outcome"] == "applied"
    assert first.clicks() == ["Agent Tools"]
    assert desktop.clicks() == ([] if restart else ["Agent Tools"])


def test_another_requests_refusal_does_not_license_a_retry(tmp_path: Path) -> None:
    """The host dies before the child sees the step's click. A caller sends
    the same click under the step's id with `mode: exact`, which the child
    refuses `not_applied`. That refusal is about the caller's request, not
    the step's: resume holds the step `unknown` and never redispatches it.
    Earlier it was credited `not_applied` and the step was retried."""
    plan = _manifest()
    desktop = _Desktop(tmp_path, when="before")
    run_id = _run_until_death(desktop, plan)
    step_id = _inflight_id(tmp_path, run_id)

    caller = desktop.process("act", request_id=step_id, action=dict(_MISSION_CLICK), mode="exact", settle=0)
    assert caller.error is not None and caller.error.type == "Refused"
    assert _journal(tmp_path, step_id)["certainty"] == "not_applied"

    receipt = _resume(desktop, run_id, plan)
    subject = _step(receipt, "subject")
    assert subject is not None and subject["outcome"] == "unknown"
    assert subject["child_request_identity"]["reason"] == "journal_request_digest_mismatch"
    assert receipt["mission_outcome"] == "unknown"
    assert [args["mode"] for args in desktop.acts_reached()] == ["exact"]
    assert desktop.clicks() == []


def test_the_steps_own_refusal_still_licenses_its_exact_retry(tmp_path: Path) -> None:
    """The step's own click is refused `not_applied` (it asks for `exact`)
    and the host dies before the receipt is kept. That refusal is the
    step's: resume credits `not_applied` and retries the identical request
    under the same id, which the child journals as a second attempt with
    the same digest."""
    plan = _manifest(click_mode="exact")
    desktop = _Desktop(tmp_path, when="after")
    run_id = _run_until_death(desktop, plan)
    step_id = _inflight_id(tmp_path, run_id)

    receipt = _resume(desktop, run_id, plan)
    subject = _step(receipt, "subject")
    assert subject is not None
    assert (receipt["status"], subject["outcome"]) == ("paused", "not_applied")
    reconciled = [attempt for attempt in receipt["task_attempts"]
                  if attempt.get("reconciled_from_child_journal") is True]
    assert [attempt["outcome"] for attempt in reconciled] == ["not_applied"]
    journal = _journal(tmp_path, step_id)
    assert [attempt["request_sha256"] for attempt in journal["attempts"]] == [journal["request_sha256"]] * 2
    assert [attempt["finished"]["outcome_certainty"] for attempt in journal["attempts"]] == [
        "not_applied", "not_applied"]
    assert desktop.clicks() == []


# -- Duplicates, another command, a death inside the child, an unknown form ---


@pytest.mark.parametrize("case", ["after-identical-replay", "before-different-then-identical"])
def test_duplicate_attempts_under_the_steps_id_stay_uncertain(tmp_path: Path, case: str) -> None:
    """Two attempts under the step's id never credit the step: after the
    step's own applied click an identical replay applies a second time, and
    a different request first leaves the journal with evidence about it."""
    plan = _manifest()
    desktop = _Desktop(tmp_path, when="after" if case.startswith("after") else "before")
    run_id = _run_until_death(desktop, plan)
    step_id = _inflight_id(tmp_path, run_id)
    if case.startswith("before"):
        desktop.process("act", request_id=step_id, action=dict(_OTHER_CLICK), mode=_MODE, settle=0)
    desktop.process("act", request_id=step_id, action=dict(_MISSION_CLICK), mode=_MODE, settle=0)
    assert _journal(tmp_path, step_id)["attempt_count"] == 2

    receipt = _resume(desktop, run_id, plan)
    subject = _step(receipt, "subject")
    assert subject is not None and subject["outcome"] == "unknown"
    assert receipt["mission_outcome"] == "unknown"
    assert len(desktop.acts_reached()) == 2


def test_another_command_under_the_steps_id_binds_nothing(tmp_path: Path) -> None:
    plan = _manifest()
    desktop = _Desktop(tmp_path, when="before")
    run_id = _run_until_death(desktop, plan)
    step_id = _inflight_id(tmp_path, run_id)
    assert desktop.process("observe", request_id=step_id).ok

    subject = _step(_resume(desktop, run_id, plan), "subject")
    assert subject is not None and subject["outcome"] == "unknown"
    assert subject["child_request_identity"]["reason"] == "journal_command_mismatch"


def test_a_request_journalled_without_a_finish_stays_uncertain(tmp_path: Path) -> None:
    """The child journals the step's click and applies it; the host dies
    before the child journals how it finished. The attempt is the step's -
    it binds - but an unfinished attempt is uncertain, so the step is too,
    and it is never redispatched."""
    plan = _manifest()
    desktop = _Desktop(tmp_path)
    finish: Callable[..., Any] = desktop.left._runjournal.record_response

    def die_before_finish(request_id: str, command: str, response: Any, **kwargs: Any) -> None:
        if command == "act" and request_id.startswith("mission-request:"):
            raise _HostDied("the host died before the child journalled the finish")
        finish(request_id, command, response, **kwargs)

    desktop.left._runjournal.record_response = die_before_finish  # type: ignore[method-assign]
    run_id = _run_until_death(desktop, plan)
    desktop.left._runjournal.record_response = finish  # type: ignore[method-assign]
    step_id = _inflight_id(tmp_path, run_id)
    assert [attempt["finished"] for attempt in _journal(tmp_path, step_id)["attempts"]] == [None]

    subject = _step(_resume(desktop, run_id, plan), "subject")
    assert subject is not None and subject["outcome"] == "unknown"
    assert subject["child_request_identity"]["bound"] is True
    assert desktop.clicks() == ["Agent Tools"]
    assert len(desktop.acts_reached()) == 1


def test_a_step_whose_forwarded_request_is_not_a_function_of_the_step_stays_uncertain(
        tmp_path: Path) -> None:
    """A workspace `find` fans out with a per-lane deadline taken from the
    clock, so no request can be named as the one the step forwarded, and a
    journal answer under its id binds nothing even when it is the step's
    own. Previously it was credited by id and command."""
    plan = _manifest({"command": "find", "scope": "workspace", "query": {"name": "Agent Tools"}})
    desktop = _Desktop(tmp_path, when="after", command="find")
    run_id = _run_until_death(desktop, plan)

    subject = _step(_resume(desktop, run_id, plan), "subject")
    assert subject is not None and subject["outcome"] == "unknown"
    assert subject["child_journal_reconciliation"]["certainty"] == "applied"
    identity = subject["child_request_identity"]
    assert (identity["reason"], identity["identity_status"]) == (
        "child_request_identity_unavailable", "not_determined")


_ROUTES = [
    ("wslg", {"command": "act", "action": dict(_MISSION_CLICK), "mode": _MODE, "settle": 0}),
    ("wslg", {"command": "type", "query": {"name": "Ask the Security Agent", "role": "textbox"},
              "text": "PROC-001", "mode": _MODE}),
    ("wslg", {"command": "observe", "verbosity": "compact"}),
    ("wslg", {"command": "find", "query": {"name": "Agent Tools"}}),
    ("wslg", {"command": "brief"}),
    ("wslg", {"command": "history", "query": "fingerprint"}),
    ("windows", {"command": "applications"}),
    ("windows", {"command": "applications", "query": "calc"}),
    ("windows", {"command": "activate", "target": {"kind": "aumid", "app_user_model_id": "Fixture.App"},
                 "mode": _MODE}),
]


@pytest.mark.parametrize(("lane", "subject"), _ROUTES, ids=[
    "act", "type", "observe", "find", "brief", "history", "windows-applications",
    "windows-applications-query", "windows-activate"])
def test_each_named_route_reconciles_the_request_its_child_journalled(
        tmp_path: Path, lane: str, subject: Dict[str, Any]) -> None:
    """Legitimate recovery holds on every route whose forwarded request is a
    function of the step - targeted commands, and the Windows lifecycle
    with its own rewrite of an application query: the step's own lost
    response binds, by the digest the child journalled, and is credited
    with the journal's certainty."""
    plan = _manifest(subject, lane=lane)
    desktop = _Desktop(tmp_path, when="after", command=str(subject["command"]), lane=lane)
    run_id = _run_until_death(desktop, plan)
    step_id = _inflight_id(tmp_path, run_id)
    _resume(desktop, run_id, plan)

    journal = _journal(tmp_path, step_id, side="left" if lane == "wslg" else "right")
    (reconciled,) = _durable_reconciled(tmp_path)
    identity = reconciled["child_request_identity"]
    assert (identity["bound"], identity["request_sha256"]) == (True, journal["attempts"][0]["request_sha256"])
    assert reconciled["outcome"] == journal["attempts"][0]["finished"]["outcome_certainty"]


# -- The Windows child journals what its companion adapter normalized ---------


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


class _CompanionDesktop:
    """A router whose Windows child is the production companion adapter over
    a real stdio child running the canonical `session` server (`serve_jsonl`
    over a `DesktopSession` with its own RunJournal)."""

    def __init__(self, root: Path, *, when: Optional[str] = None) -> None:
        companion = WindowsCompanionClient(StdioProcessClient(
            [sys.executable, "-u", "-c", _COMPANION, str(_ROOT), str(root / "right")],
            startup_timeout=30.0, request_timeout=30.0))
        companion.start()
        self.windows = _Interruptible(companion, when=when, command="attach")
        self.left = DesktopSession(ColdStartBackend(), root / "left", settle=0, annotate=False)
        self.router = FederatedDesktopClient(
            InProcessClient(self.left), self.windows, mission_root=root / "mission")  # type: ignore[arg-type]

    def close(self) -> None:
        self.windows.inner.close()
        self.left.close()


def test_a_windows_attach_reconciles_through_the_companion_normalization(tmp_path: Path) -> None:
    """The Windows companion adapter sends an attach's `hwnd` as `window_id`,
    and the companion session journals that. A mission attach whose response
    was lost binds on a fresh router and a fresh companion, because the router
    states the digest of what the adapter forwards, not of its own request."""
    plan = {
        **_manifest(),
        "steps": [
            {"step_id": "inventory", "platform": "federation", "request": {"command": "windows"}},
            {"step_id": "attach", "platform": "windows",
             "request": {"command": "attach", "hwnd": "9001", "mode": _MODE}},
        ],
    }
    first = _CompanionDesktop(tmp_path, when="after")
    try:
        run_id = _run_until_death(first, plan)
    finally:
        first.close()
    attach_id = _inflight_id(tmp_path, run_id, "attach")

    fresh = _CompanionDesktop(tmp_path)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            resumed = fresh.router.process(Request(
                command="mission_resume", args={"run_id": run_id, "manifest": plan}))
    finally:
        fresh.close()
    assert resumed.ok, resumed.error
    assert resumed.result is not None
    attach = _step(resumed.result, "attach")
    assert attach is not None and attach["outcome"] == "applied"
    identity = attach["child_request_identity"]
    journal = _journal(tmp_path, attach_id, side="right")
    assert (identity["bound"], identity["request_sha256"]) == (True, journal["request_sha256"])
    forwarded = {"command": "attach", "window_id": "9001", "mode": _MODE}
    assert identity["request_sha256"] == canonical_request_digest(forwarded)
    assert identity["request_sha256"] != canonical_request_digest(
        {"command": "attach", "hwnd": "9001", "mode": _MODE})


# -- An incomplete or foreign child answer binds nothing ----------------------


_ID = "mission-request:" + "a" * 64
_DIGEST = "b" * 64
_IDENTITY = {"status": "ok", "platform": "wslg", "command": "act", "request_sha256": _DIGEST}
_ATTEMPT = {"attempt": 1, "command": "act", "request_sha256": _DIGEST,
            "finished": {"outcome_certainty": "applied"}}


def _answer(**changes: Any) -> Dict[str, Any]:
    answer: Dict[str, Any] = {"status": "complete", "found": True, "request_id": _ID, "command": "act",
                              "request_sha256": _DIGEST, "certainty": "applied", "attempt_count": 1,
                              "attempts": [dict(_ATTEMPT)], "drift": []}
    answer.update(changes)
    return answer


@pytest.mark.parametrize(("answer", "identity", "reason"), [
    (_answer(), _IDENTITY, None),
    (_answer(request_id=None), _IDENTITY, "journal_request_id_mismatch"),
    (_answer(command=None), _IDENTITY, "journal_command_mismatch"),
    (_answer(request_sha256=None), _IDENTITY, "journal_request_digest_mismatch"),
    (_answer(attempts=[{"attempt": 1, "command": "act", "finished": {}}]), _IDENTITY,
     "journal_request_digest_mismatch"),
    (_answer(attempts=[dict(_ATTEMPT), {**_ATTEMPT, "attempt": 2, "request_sha256": "c" * 64}]),
     _IDENTITY, "journal_request_digest_mismatch"),
    (_answer(attempts=[dict(_ATTEMPT), {**_ATTEMPT, "attempt": 2, "command": "observe"}]),
     _IDENTITY, "journal_command_mismatch"),
    (_answer(attempts=[]), _IDENTITY, "journal_evidence_absent"),
    (_answer(found=False), _IDENTITY, "journal_evidence_absent"),
    (_answer(), {"status": "not_determined"}, "child_request_identity_unavailable"),
    (_answer(), {**_IDENTITY, "request_sha256": None}, "child_request_identity_unavailable"),
], ids=["bound", "no-id", "no-command", "no-digest", "attempt-without-digest", "later-attempt-digest",
        "later-attempt-command", "no-attempt", "not-found", "no-identity", "identity-without-digest"])
def test_a_child_answer_binds_only_when_every_identity_fact_is_present_and_equal(
        answer: Dict[str, Any], identity: Dict[str, Any], reason: Optional[str]) -> None:
    """An answer naming no request id or command at all used to be accepted.
    A child on another build, or one answering for another request, is not
    credited for what it leaves out or for any one attempt that differs."""
    from src.sdk.mission import _bind_child_journal

    binding = _bind_child_journal(answer, request_id=_ID, identity=identity)
    assert (binding["bound"], binding["reason"]) == (reason is None, reason)
