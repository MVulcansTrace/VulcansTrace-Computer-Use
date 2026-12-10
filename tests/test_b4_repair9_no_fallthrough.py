"""No second mutation channel after an uncertain one; auxiliary
ownership never erases an effect.

* F1 - a GrabFocus that raised after dispatch is ``may_have_applied``; the
  other grab leg, window activation/focus, pointer motion and the coordinate
  click never run over it. The same rule holds at every fallback site that
  swallowed a route's exception (``focus``, ``click`` on an edit, the AT-SPI
  ``scroll_into_view`` sink, the executor's pre-write reveal): the effect
  ledger, not the exception's type, decides whether the next route may run.
* F2 - an AUXILIARY effect that applied (the ``set_text`` focus click) or may
  have applied keeps the transaction uncertain in the journal as it already
  was in the ledger, worker, receipt and public response.
* Preserved - a declined grab (the provider ANSWERED False) or a pre-dispatch
  failure lets the fallback run, and an operation whose only rows are
  declined still reads ``not_applied`` everywhere.

End to end through admission, worker ingress, the real ``LinuxBackend``
method, the real ``_xdotool`` sink (only the subprocess is faked), the real
receipt and the real ``RunJournalWriter``. The error row is written from the
exception exactly as production hands it over: rebuilt by the a11y client
with the worker's outcome, carrying the session's finalized receipt.
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import _helpers
from src.platform import a11y_worker, authority
from src.platform.contracts import InputError
from src.platform.dispatch_scope import request_scope
from src.runjournal import RunJournalWriter
from tests.test_b4_repair7_recipient_instance import RECIPIENT, _act, _Issuer, _node
from tests.test_b4_repair8_outcome_monotonic import _LedgerDesktop

FIELD = {"nodes": {"tree:40": _node("Notes", [0, 0], 10, "edit", "notes-1", y=100)}}
BY_NAME = {"name": "Notes", "role": "edit"}
POINTER = [("xdotool", "mousemove", "30", "110"), ("xdotool", "click", "1")]
ACTIVATE = [("xdotool", "windowactivate", "4242"), ("xdotool", "windowfocus", "4242")]
LOST = RuntimeError("GLib.Error: Timeout was reached")


@pytest.fixture()
def desk(monkeypatch: pytest.MonkeyPatch, tmp_path) -> _LedgerDesktop:
    desktop = _LedgerDesktop(monkeypatch)
    desktop.journal_path = tmp_path / "journal.jsonl"
    # A managed window: click_at would activate and focus it before moving
    # the pointer - the full set of channels F1 must never reach.
    desktop.backend._window_id = RECIPIENT["window_id"]
    desktop.focused = False
    monkeypatch.setattr(_helpers, "_component_is_focused", lambda acc: desktop.focused)
    monkeypatch.setattr(_helpers, "_focus_journal_poll", lambda acc, since, budget_s=0.5: ([], None))
    return desktop


def _journal(path) -> List[str]:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [row["outcome_certainty"] for row in rows if "outcome_certainty" in row]


def _run(desk: _LedgerDesktop, request: Dict[str, Any], method: str, kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Every layer of one operation: sink, ledger, worker, receipt, public,
    and both durable rows."""
    operation = _Issuer(FIELD)._admit_operation("act", request)
    assert operation.decision.grant is not None, operation.decision.denial
    desk.n += 1
    params = {"method": method, **RECIPIENT, "args": [], "kwargs": copy.deepcopy(kwargs),
              "operation_grant": operation.decision.grant.to_wire(), "dispatch_id": f"r9-{desk.n}"}
    before = len(desk.effects)
    error: Optional[BaseException] = None
    journal = RunJournalWriter(desk.journal_path, provenance={})
    with request_scope():
        try:
            a11y_worker._op_backend_call(params)
            worker = "applied"
        except Exception as exc:
            error = exc
            worker = a11y_worker._error_outcome({"op": "backend_call", "method": method, **params}, exc)
        ledger = list(params.get("_authority_effects") or [])
        operation.context.remote_effects.extend(ledger)
        response = operation.attach({"status": "applied" if error is None else "error", "outcome": worker})
        if error is not None:
            # Production shape: the a11y client rebuilds the worker error
            # with the worker's outcome, and the session's unwind attaches
            # the finalized receipt (session_authority._operation_authority).
            carried = InputError(str(error), outcome=worker)
            carried.authorization = response["authorization"]
            journal.record_error("r-err", "act", str(error), revision_before=0, revision_after=0, elapsed=0.0,
                                 exception=carried, request=request)
        journal.record_response("r-resp", "act", response, revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    return {"error": error, "sink": desk.effects[before:], "ledger": [(e["kind"], e["outcome"]) for e in ledger],
            "worker": worker, "public": response["outcome"], "receipt": response["authorization"],
            "journal": _journal(desk.journal_path)}


def _assert_uncertain(row: Dict[str, Any]) -> None:
    """Something may have left: no layer publishes a clean non-effect."""
    assert row["worker"] == row["public"] == "unknown"
    assert row["journal"] and set(row["journal"]) == {"unknown"}
    assert row["receipt"]["retry_safe"] is False
    assert row["receipt"]["requested_mutation_applied"] is None
    assert row["receipt"]["applied_prefix"]


def _field(desk: _LedgerDesktop, component: Any = None) -> Any:
    acc = desk.acc("notes-1", "Notes", "text", x=10, y=100, actions=())
    if component is not None:
        acc.get_component = lambda: component
    desk.live([acc])
    return acc


def _gir(monkeypatch: pytest.MonkeyPatch, desk: _LedgerDesktop, reply: Any, lands: bool = False) -> None:
    def grab_focus(acc: Any) -> Any:
        desk.effects.append(("grab_focus", acc.obj))
        desk.focused = lands
        if isinstance(reply, BaseException):
            raise reply
        return reply
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
    monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(Component=SimpleNamespace(grab_focus=grab_focus)))


# -- F1: an uncertain GrabFocus is terminal ----------------------------------------

@pytest.mark.parametrize("request_, method", [
    (_act({"type": "focus", **BY_NAME}), "focus"),
    (_act({"type": "click", **BY_NAME}), "click"),
], ids=["focus", "click-on-edit"])
def test_an_uncertain_grab_focus_runs_no_other_channel(desk, monkeypatch, request_, method):
    legacy: List[str] = []
    _field(desk, component=SimpleNamespace(grab_focus=lambda: legacy.append("legacy") or True))
    _gir(monkeypatch, desk, LOST)
    row = _run(desk, request_, method, dict(BY_NAME))
    # Exactly the one grab: no legacy leg, no activation, no pointer, no click.
    assert row["sink"] == [("grab_focus", "notes-1")] and legacy == []
    assert row["ledger"] == [(authority.ATSPI_FOCUS, authority.MAY_HAVE_APPLIED)]
    assert isinstance(row["error"], InputError) and row["error"].outcome == "unknown"
    assert "no other route was tried" in str(row["error"])
    _assert_uncertain(row)


@pytest.mark.parametrize("readback", ["raises", "false"])
@pytest.mark.parametrize("request_, method", [
    (_act({"type": "focus", **BY_NAME}), "focus"),
    (_act({"type": "click", **BY_NAME}), "click"),
], ids=["focus", "click-on-edit"])
def test_an_applied_grab_whose_focus_is_unverified_runs_no_other_channel(desk, monkeypatch, request_, method,
                                                                          readback):
    """GrabFocus ANSWERED True (the row is applied), then the focus readback
    raised or said no. The grab left an effect, so neither the legacy leg
    nor activation/pointer/click may run over it."""
    legacy: List[str] = []
    _field(desk, component=SimpleNamespace(grab_focus=lambda: legacy.append("legacy") or True))
    _gir(monkeypatch, desk, True)
    calls = [0]

    def focused(acc: Any) -> bool:
        calls[0] += 1
        if calls[0] > 1 and readback == "raises":  # the pre-check reads False
            raise RuntimeError("GLib.Error: readback lost")
        return False
    monkeypatch.setattr(_helpers, "_component_is_focused", focused)
    row = _run(desk, request_, method, dict(BY_NAME))
    assert row["sink"] == [("grab_focus", "notes-1")] and legacy == []
    assert row["ledger"] == [(authority.ATSPI_FOCUS, authority.APPLIED)]
    assert isinstance(row["error"], InputError) and row["error"].outcome == "unknown"
    _assert_uncertain(row)


def test_an_uncertain_grab_whose_focus_reads_back_stops_there(desk, monkeypatch):
    """The readback proves the target focused: the operation reports it,
    still enters no other channel, and the uncertain row keeps retry off."""
    _field(desk)
    _gir(monkeypatch, desk, LOST, lands=True)
    row = _run(desk, _act({"type": "focus", **BY_NAME}), "focus", dict(BY_NAME))
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [("grab_focus", "notes-1")]
    assert row["ledger"] == [(authority.ATSPI_FOCUS, authority.MAY_HAVE_APPLIED)]
    assert row["receipt"]["retry_safe"] is False
    assert "not_applied" not in row["journal"]


def test_a_declined_grab_still_falls_back_to_the_coordinate_click(desk, monkeypatch):
    """The provider ANSWERED False: nothing uncertain, so the fallback runs."""
    _field(desk)
    _gir(monkeypatch, desk, False)
    desk.on_click = lambda: setattr(desk, "focused", True)
    row = _run(desk, _act({"type": "focus", **BY_NAME}), "focus", dict(BY_NAME))
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [("grab_focus", "notes-1"), *ACTIVATE, *POINTER]
    assert row["ledger"][0] == (authority.ATSPI_FOCUS, authority.NOT_APPLIED)


def test_a_grab_that_failed_before_dispatch_still_falls_back(desk, monkeypatch):
    """No GIR route and no legacy Component: nothing was dispatched."""
    _field(desk)
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", False)
    desk.on_click = lambda: setattr(desk, "focused", True)
    row = _run(desk, _act({"type": "focus", **BY_NAME}), "focus", dict(BY_NAME))
    assert row["error"] is None
    assert row["sink"] == [*ACTIVATE, *POINTER]
    assert authority.ATSPI_FOCUS not in {kind for kind, _ in row["ledger"]}


# -- the same rule at the neighbouring fallback sites ------------------------------

def test_an_uncertain_scroll_to_is_named_unknown_at_its_sink(desk, monkeypatch):
    def scroll_to(kind: Any) -> Any:
        desk.effects.append(("scroll_to", "notes-1"))
        raise LOST
    _field(desk, component=SimpleNamespace(scroll_to=scroll_to))
    row = _run(desk, _act({"type": "scroll_into_view", **BY_NAME}), "scroll_into_view", dict(BY_NAME))
    assert row["sink"] == [("scroll_to", "notes-1")]
    assert row["ledger"] == [(authority.ATSPI_SCROLL, authority.MAY_HAVE_APPLIED)]
    assert isinstance(row["error"], InputError) and row["error"].outcome == "unknown"
    _assert_uncertain(row)


from tests.test_semantic_actions import SemanticBackend, _executor  # noqa: E402


@pytest.mark.parametrize("failure, focus_runs", [
    (InputError("scroll_into_view: atspi.scroll was dispatched and its completion is unknown",
                outcome="unknown"), False),
    (RuntimeError("Control cannot be scrolled into view"), True),
], ids=["uncertain-reveal", "clean-miss"])
def test_the_executor_writes_nothing_after_an_uncertain_reveal(tmp_path, failure, focus_runs):
    class _Backend(SemanticBackend):
        def scroll_into_view(self, **selector: Any) -> str:
            self.calls.append(("scroll_into_view", selector))
            raise failure

    backend = _Backend()
    executor = _executor(tmp_path, backend)
    action = {"type": "enter_text", "automation_id": "Input", "text_value": "x", "replace": True}
    if focus_runs:
        executor._act_enter_text(action, backend)
    else:
        with pytest.raises(InputError) as stopped:
            executor._act_enter_text(action, backend)
        assert stopped.value.outcome == "unknown"
    assert [call[0] for call in backend.calls[1:2]] == (["focus"] if focus_runs else [])
    assert ("set_text" in {call[0] for call in backend.calls}) is focus_runs


def test_the_guard_reads_the_ledger_not_the_exception_type():
    """A plain RuntimeError after an admitted sink is still terminal; the
    same error with nothing uncertain recorded is a clean miss."""
    from tests.test_exact_authority_contract import _grant, _installed

    with _installed(_grant(action_type="focus")):
        watermark = authority.effect_watermark()
        authority.stop_if_uncertain_since(watermark, RuntimeError("clean miss"), "probe")
        with pytest.raises(RuntimeError):
            with authority.effect(authority.ATSPI_FOCUS, detail="probe"):
                raise RuntimeError("reply lost")
        with pytest.raises(InputError) as stopped:
            authority.stop_if_uncertain_since(watermark, RuntimeError("reply lost"), "probe")
        assert stopped.value.outcome == "unknown"
        with pytest.raises(InputError):
            authority.stop_if_uncertain_since(authority.effect_watermark(), InputError("x", outcome="unknown"), "p")


# -- F2: auxiliary ownership never downgrades an effect ----------------------------

def test_an_applied_auxiliary_focus_click_is_never_journalled_not_applied(desk, monkeypatch):
    """The reproduced case: set_text Tier 2's focus click (AUXILIARY) really
    moved and clicked the pointer, then the focus readback failed."""
    _field(desk)
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", False)
    row = _run(desk, _act({"type": "set_text", **BY_NAME, "text": "hi"}), "set_text", {**BY_NAME, "text": "hi"})
    assert row["sink"] == POINTER  # the auxiliary effect really happened
    assert row["ledger"] == [(authority.POINTER_MOTION, authority.APPLIED),
                             (authority.POINTER_BUTTON, authority.APPLIED)]
    assert all(e["role"] == authority.PREPARATION for e in row["receipt"]["effects"])
    assert row["journal"] == ["unknown", "unknown"]  # both rows, error and response
    _assert_uncertain(row)


def test_an_uncertain_auxiliary_click_is_never_journalled_not_applied(desk, monkeypatch):
    """The same auxiliary click, its subprocess lost after invocation."""
    import subprocess
    _field(desk)
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", False)

    def run(tool: str, cmd: List[str], **kwargs: Any) -> Any:
        desk.effects.append(tuple(["xdotool", *cmd[1:]]))
        if cmd[1:2] == ["click"]:
            raise subprocess.TimeoutExpired(cmd, 10)
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
    monkeypatch.setattr(_helpers, "_run_contained_helper", run)
    row = _run(desk, _act({"type": "set_text", **BY_NAME, "text": "hi"}), "set_text", {**BY_NAME, "text": "hi"})
    assert row["sink"] == POINTER
    assert row["ledger"] == [(authority.POINTER_MOTION, authority.APPLIED),
                             (authority.POINTER_BUTTON, authority.MAY_HAVE_APPLIED)]
    assert row["journal"] == ["unknown", "unknown"]
    _assert_uncertain(row)


@pytest.mark.parametrize("rows, expected", [
    ([], "not_applied"),
    ([authority.NOT_APPLIED], "not_applied"),  # declined / withheld only
    ([authority.NOT_APPLIED, authority.APPLIED], "unknown"),
    ([authority.MAY_HAVE_APPLIED], "unknown"),
], ids=["no-rows", "declined-only", "auxiliary-applied", "auxiliary-uncertain"])
def test_the_journal_floor_follows_effect_state_not_ownership(tmp_path, rows, expected):
    """Both durable rows, a primary-NO request: only an applied or uncertain
    row lifts ``not_applied``; a declined row alone never forces unknown."""
    from src.platform.dispatch_scope import auxiliary_scope, mark

    receipt = {"effects": [{"kind": authority.POINTER_BUTTON, "role": authority.PREPARATION, "outcome": o}
                           for o in rows], "retry_safe": not rows}
    path = tmp_path / "journal.jsonl"
    journal = RunJournalWriter(path, provenance={})
    with request_scope():
        with auxiliary_scope():
            mark()
        refused = InputError("refused", outcome="not_applied")
        refused.authorization = receipt
        journal.record_error("e", "act", "refused", revision_before=0, revision_after=0, elapsed=0.0,
                             exception=refused, request={})
        journal.record_response("r", "act", {"status": "error", "outcome": "not_applied", "authorization": receipt},
                                revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    assert _journal(path) == [expected, expected]
