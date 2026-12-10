"""An unresolved effect latches the operation at the moment it
becomes unresolved, and the one continuation an unverified focus leaves is a
consumable capability, not a reusable allowance.

* The direct EditableText continuation is bound to its grant, plan
  step, admitted material and object, and is consumed atomically (under the
  restriction lock) by the first write the sink admits: applied, declined or
  raised, a second write - a fresh dispatch id, a later step, a caller that
  caught the first write's error, a concurrent or queued request - refuses.
* An effectful re-anchor or exact-surface restoration that may have
  applied latches the operation before the dismissal loop or the in-window
  Escape can run; recover publishes ``unknown``.
* Crossing the xdotool boundary is a lifecycle: any exception that
  leaves it (timeout, undecodable output, a parse or verification failure,
  anything) finalizes the permit ``may_have_applied`` and latches before the
  exception reaches the caller. A pre-invocation failure or a clean decline
  does not.
* A non-object worker reply to a mutating request latches the issuer.

End to end where practical: admission, the real Executor, the real worker
``_op_backend_call``, the real client reply merge, the real xdotool sink and
the real recover. Only GIR calls and the xdotool subprocess are seams (one
seam runs a real subprocess that emits invalid UTF-8). Not a live-desktop
qualification.
"""

from __future__ import annotations

import contextvars
import subprocess
import sys
import threading
from typing import Any, Dict, List

import pytest

from src.backends.linux import _helpers
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import mark, request_scope
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from tests.test_b4_repair10_operation_terminal import SCENE, _Field, _Operation
from tests.test_b4_repair7_recipient_instance import _act, _selector
from tests.test_b4_repair8_outcome_monotonic import _LedgerDesktop
from tests.test_exact_authority_contract import _grant, _installed

TEXT = {"text": "authorized"}
_BAD_UTF8 = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"]


# -- the continuation is consumed, end to end ---------------------------------

def _unverified_then(monkeypatch, tmp_path, *, editable: str = "present", first: str = "ok") -> Dict[str, Any]:
    """Unverified semantic-only focus, the executor's direct write, then a
    SECOND direct write under the same grant with a fresh dispatch id."""
    desk = _LedgerDesktop(monkeypatch)
    field = _Field(monkeypatch, desk, editable=editable)
    if first == "throws":
        real = _helpers.Atspi.EditableText.set_text_contents
        calls = [0]

        def mutate_then_throw(acc: Any, text: str) -> bool:
            calls[0] += 1
            real(acc, text)
            if calls[0] == 1:
                raise RuntimeError("GLib.Error: reply lost after the write")
            return True
        monkeypatch.setattr(_helpers.Atspi.EditableText, "set_text_contents", mutate_then_throw)
    operation = _Operation(desk, _act({"type": "enter_text", "target": "tree:40", "text_value": "authorized",
                                        "replace": True}))
    seen: Dict[str, Any] = {}

    class _Backend:
        def get_window_info(self) -> Dict[str, Any]:
            return {"focused": True, "window_id": 4242}

        def focus(self, **kw: Any) -> Any:
            return operation.invoke("focus", kw)

        def scroll_into_view(self, **kw: Any) -> Any:
            return operation.invoke("scroll_into_view", kw)

        def set_text(self, **kw: Any) -> Any:
            seen.setdefault("kw", dict(kw))
            return operation.invoke("set_text", kw)

        def get_control_state(self, **kw: Any) -> Dict[str, Any]:
            return {"focused": desk.focused, "value": field.acc.text}

    executor = Executor({"actions": []}, TraceLogger(output=str(tmp_path / "trace.jsonl")))
    action = {"type": "enter_text", **_selector(SCENE, "tree:40"), "text_value": "authorized", "replace": True,
              "semantic_focus_only": True, "verify": "auto"}
    row: Dict[str, Any] = {}
    with request_scope():
        with authority.executing(operation.op.context):
            try:
                executor._act_enter_text(action, _Backend())
                row["first"] = None
            except Exception as exc:  # the caller catches it and carries on
                row["first"] = exc
            row["writes_after_first"] = len([e for e in desk.effects if e[0] == "editable_text"])
            field.acc.text = "moved on"
            try:
                operation.invoke("set_text", seen["kw"])
                row["second"] = None
            except Exception as exc:
                row["second"] = exc
            row["restriction"] = operation.op.context.execution.restriction
        response = operation.finish(row["second"], tmp_path / "journal.jsonl")
    row.update(writes=len([e for e in desk.effects if e[0] == "editable_text"]), text=field.acc.text,
               channels=field.channels(), receipt=response["authorization"])
    return row


def _assert_second_refused(row: Dict[str, Any]) -> None:
    assert isinstance(row["second"], InputError) and row["second"].outcome == "unknown", row["second"]
    assert row["writes"] == row["writes_after_first"], "a second direct write reached the provider"
    assert row["text"] == "moved on"
    assert row["channels"] == []
    assert row["restriction"] is not None and row["restriction"]["allow"] is None
    assert row["receipt"]["retry_safe"] is False


def test_the_first_direct_write_lands_and_a_second_with_a_fresh_dispatch_refuses(monkeypatch, tmp_path):
    row = _unverified_then(monkeypatch, tmp_path)
    assert row["first"] is None and row["writes_after_first"] == 1
    _assert_second_refused(row)


def test_a_write_that_mutated_then_raised_consumed_the_continuation(monkeypatch, tmp_path):
    row = _unverified_then(monkeypatch, tmp_path, first="throws")
    assert isinstance(row["first"], InputError) and row["first"].outcome == "unknown"
    assert row["writes_after_first"] == 1
    _assert_second_refused(row)


def test_a_declined_continuation_is_not_left_reusable(monkeypatch, tmp_path):
    row = _unverified_then(monkeypatch, tmp_path, editable="declines")
    assert isinstance(row["first"], InputError) and row["first"].outcome == "unknown"
    assert row["writes_after_first"] == 1  # the one declined attempt
    _assert_second_refused(row)


# -- the capability's binding and its atomic consumption (unit) --------------

def _originating_focus_row() -> None:
    """The effect row a real continuation originates from: an AT-SPI focus
    that was dispatched and never read back. ``atspi.py`` mints the
    capability over exactly such a row, and the provenance check enforces that
    binding - a capability with no originating row is not consumable - so the
    fixture models production instead of arming over an empty execution."""
    authority.require_effect(authority.ATSPI_FOCUS, detail="probe focus").applied(
        "probe: dispatched, never read back")


def _arm(obj: str) -> None:
    """Arm the continuation. On a tree without the capability this
    installs the earlier allowance for the same object and channel, so the
    behavioural assertions below discriminate, not the missing symbol."""
    arm = getattr(authority, "continuation_capability", None)
    if arm is not None:
        arm(authority.ATSPI_TEXT, authority.CHANNEL_DIRECT_EDITABLE_TEXT, obj, "probe focus unverified")
    else:
        authority.restrict_execution("probe focus unverified", allow={
            "kind": authority.ATSPI_TEXT, "channel": authority.CHANNEL_DIRECT_EDITABLE_TEXT, "object": obj})


def _direct(**kw: Any) -> Any:
    return authority.require_effect(authority.ATSPI_TEXT, detail="EditableText.set_text_contents",
                                    channel=authority.CHANNEL_DIRECT_EDITABLE_TEXT, material=TEXT, **kw)


@pytest.fixture
def armed():
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            _arm(authority.resolved_object_now())
            yield context


def test_a_dry_check_consumes_nothing_and_the_first_record_consumes_it(armed):
    _direct(record=False)
    _direct(record=False)
    permit = _direct()
    permit.applied()
    with pytest.raises(InputError) as refused:
        _direct()
    assert refused.value.outcome == "unknown"
    assert authority.mutation_terminal()


def test_other_admitted_material_cannot_consume_it(armed, monkeypatch):
    """The step's admitted material changes after the capability was armed,
    in a way the ordinary material check still accepts for this text: only
    the capability's own binding can tell."""
    real = authority.bound_material_now
    _direct(record=False)
    monkeypatch.setattr(authority, "bound_material_now",
                        lambda context: {**real(context), "admitted_for": "another step's field"})
    authority.material_matches(authority.bound_material_now(armed), TEXT)  # still admits the text
    with pytest.raises(InputError):
        _direct()


def test_a_later_plan_step_cannot_consume_the_originating_continuation(armed):
    armed.plan_index = 1
    with pytest.raises(InputError):
        _direct()


@pytest.mark.parametrize("kind", [authority.POINTER_BUTTON, authority.KEYBOARD_TEXT, authority.KEYBOARD_KEY,
                                  authority.ATSPI_FOCUS, authority.FOCUS_ACTIVATE, authority.ATSPI_ACTION])
def test_other_effect_kinds_stay_refused_before_and_after_consumption(armed, kind):
    with pytest.raises(InputError):
        authority.require_effect(kind, record=False)
    _direct().applied()
    with pytest.raises(InputError):
        authority.require_effect(kind, record=False)


def test_the_legacy_route_and_a_changed_object_stay_refused(armed):
    with pytest.raises(InputError):
        authority.require_effect(authority.ATSPI_TEXT, detail="Text.setContents (legacy)", material=TEXT)
    authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/replacement"})
    with pytest.raises(InputError):
        _direct()


def test_a_stale_pre_check_does_not_let_a_second_consumer_through(armed):
    _direct(record=False)  # consumer A checks first...
    _direct().applied()    # ...consumer B takes the capability...
    with pytest.raises(InputError):
        _direct()          # ...and A's own dispatch, after its stale check, refuses.


def test_concurrent_consumers_obtain_at_most_one_permit(armed):
    contexts = [contextvars.copy_context() for _ in range(8)]
    barrier = threading.Barrier(len(contexts))
    won: List[Any] = []
    refused: List[BaseException] = []
    lock = threading.Lock()

    def race() -> None:
        barrier.wait()
        try:
            permit = _direct()
            with lock:
                won.append(permit)
        except InputError as exc:
            with lock:
                refused.append(exc)

    threads = [threading.Thread(target=ctx.run, args=(race,)) for ctx in contexts]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(won) == 1, f"{len(won)} consumers obtained the one-shot continuation"
    assert len(refused) == len(contexts) - 1
    assert all(exc.outcome == "unknown" for exc in refused)


# -- the xdotool invocation lifecycle ----------------------------------------

def _seam(monkeypatch, behaviour: str) -> List[tuple]:
    sent: List[tuple] = []
    monkeypatch.setattr(_helpers.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(tool: str, cmd: List[str], **kw: Any) -> Any:
        sent.append(tuple(cmd))
        if len(sent) > 1 or behaviour == "ok":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if behaviour == "timeout":
            raise subprocess.TimeoutExpired(cmd, 10)
        if behaviour == "decode":
            # a real process; its output does not decode
            return subprocess.run(_BAD_UTF8, capture_output=True, text=True, timeout=kw.get("timeout"))
        if behaviour == "unparsable":
            return subprocess.CompletedProcess(cmd, 0, None, "")  # the reply cannot be interpreted
        if behaviour == "generic":
            raise RuntimeError("transport wrapper failed after the process started")
        if behaviour == "verify":
            return subprocess.CompletedProcess(cmd, 1, "", "BadWindow")
        raise AssertionError(behaviour)
    monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
    monkeypatch.setattr(_helpers, "_run_contained_helper", run)
    return sent


def _press_escape_twice(behaviour: str, monkeypatch) -> Dict[str, Any]:
    sent = _seam(monkeypatch, behaviour)
    row: Dict[str, Any] = {}
    with request_scope():
        with _installed(_grant(action_type="press_key")) as context:
            try:
                _helpers._xdotool("key", "Escape", check=behaviour == "verify")
                row["first"] = None
            except Exception as exc:
                row["first"] = exc
            # Read at the moment the exception reached the caller - never at
            # operation close.
            row["at_escape"] = [(e.kind, e.outcome) for e in context.execution.effects]
            row["restriction"] = context.execution.restriction
            try:
                _helpers._xdotool("key", "Escape")
                row["second"] = None
            except Exception as exc:
                row["second"] = exc
    row["sent"] = sent
    return row


@pytest.mark.parametrize("behaviour", ["timeout", "decode", "unparsable", "generic", "verify"])
def test_any_exit_after_invocation_is_unresolved_and_latched_before_it_escapes(monkeypatch, behaviour):
    row = _press_escape_twice(behaviour, monkeypatch)
    assert row["first"] is not None
    expected = authority.APPLIED if behaviour in ("unparsable", "verify") else authority.MAY_HAVE_APPLIED
    assert row["at_escape"] == [(authority.KEYBOARD_KEY, expected)]
    assert row["restriction"] is not None and row["restriction"]["allow"] is None
    assert isinstance(row["second"], InputError) and row["second"].outcome == "unknown"
    assert len(row["sent"]) == 1, "the caller's next mutation reached the X server"


def test_a_normal_invocation_is_applied_and_leaves_the_operation_open(monkeypatch):
    row = _press_escape_twice("ok", monkeypatch)
    assert row["first"] is None and row["second"] is None
    assert row["at_escape"] == [(authority.KEYBOARD_KEY, authority.APPLIED)]
    assert row["restriction"] is None and len(row["sent"]) == 2


def test_a_failure_before_invocation_is_not_applied_and_leaves_the_operation_open(monkeypatch):
    sent = _seam(monkeypatch, "ok")
    monkeypatch.setattr(_helpers.shutil, "which", lambda name: None)
    with request_scope():
        with _installed(_grant(action_type="press_key")) as context:
            with pytest.raises(FileNotFoundError):
                _helpers._xdotool("key", "Escape")
            assert [(e.kind, e.outcome) for e in context.execution.effects] == [
                (authority.KEYBOARD_KEY, authority.NOT_APPLIED)]
            assert context.execution.restriction is None
            monkeypatch.setattr(_helpers.shutil, "which", lambda name: "/usr/bin/" + name)
            _helpers._xdotool("key", "Escape")
    assert len(sent) == 1


def test_a_clean_provider_decline_does_not_latch():
    with request_scope():
        with _installed(_grant(action_type="click")) as context:
            with pytest.raises(InputError):
                with authority.effect(authority.ATSPI_ACTION, detail="DoAction[0]") as permit:
                    permit.declined("DoAction returned False")
                    raise InputError("declined", outcome="not_applied")
            assert context.execution.restriction is None
            with authority.effect(authority.ATSPI_ACTION, detail="DoAction[0]") as permit:
                permit.applied()


def test_owned_key_cleanup_survives_a_lifecycle_latch(monkeypatch):
    """The bounded cleanup is unchanged: after the latch, one owned
    release runs, a duplicate or unrelated release and any new input refuse."""
    sent = _seam(monkeypatch, "ok")
    with request_scope():
        with _installed(_grant(action_type="press_key")):
            _helpers._xdotool("keydown", "Shift_L")
            monkeypatch.setattr(_helpers, "_run_contained_helper",
                                lambda tool, cmd, **kw: (sent.append(tuple(cmd)), subprocess.run(
                                    _BAD_UTF8, capture_output=True, text=True, timeout=kw.get("timeout")))[1])
            with pytest.raises(UnicodeDecodeError):
                _helpers._xdotool("key", "Escape")
            assert authority.mutation_terminal()
            _seam(monkeypatch, "ok")
            _helpers._xdotool("keyup", "Shift_L")
            with pytest.raises((AuthorityRefusedError, InputError)):
                _helpers._xdotool("keyup", "Shift_L")
            with pytest.raises((AuthorityRefusedError, InputError)):
                _helpers._xdotool("keyup", "Control_L")
            with pytest.raises(InputError):
                _helpers._xdotool("keydown", "Control_L")
            with pytest.raises(InputError):
                _helpers._xdotool("mousemove", "10", "10")


# -- re-anchor and exact-surface restoration --------------------------------

def _recover(monkeypatch, *, native: bool, fault: str) -> Dict[str, Any]:
    """The real recover over two dialogs the attached window owns (closed,
    with a re-anchor to it after each), or over one in-window alert after an
    exact-surface restoration. The attachment's activation runs the real
    xdotool sink; ``fault`` is what its subprocess does: ``timeout``,
    ``decode`` (a real process emitting invalid UTF-8), ``absent`` (xdotool
    not installed: nothing invoked) or ``ok``.
    Recover presses nothing in a native dialog it cannot link to
    the attachment, so the re-anchor between two dismissals is exercised on
    owned windows."""
    from src.session_act import SessionActMixin
    from src.session_authority import admit_standalone
    from src.session_exact_binding import SessionExactBindingMixin

    sent: List[tuple] = []
    monkeypatch.setattr(_helpers.shutil, "which", lambda name: None if fault == "absent" else "/usr/bin/" + name)

    def run(tool: str, cmd: List[str], **kw: Any) -> Any:
        sent.append(tuple(cmd))
        if cmd[1] == "windowactivate" and fault == "timeout":
            raise subprocess.TimeoutExpired(cmd, 10)
        if cmd[1] == "windowactivate" and fault == "decode":
            return subprocess.run(_BAD_UTF8, capture_output=True, text=True, timeout=kw.get("timeout"))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
    monkeypatch.setattr(_helpers, "_run_contained_helper", run)

    class _Backend:
        def __init__(self) -> None:
            self.calls: List[List[Any]] = []
            self.current = "A"

        def list_windows(self) -> List[Dict[str, Any]]:
            if not native:
                return []
            return [{"title": t, "window_id": t, "role": "dialog", "transient_for": 11}
                    for t in ["D1", "D2"]]

        def _snapshot_binding(self) -> Dict[str, Any]:
            return {"_window_id": "A"}

        def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
            self.calls.append(["restore_binding"])

        def switch_window(self, window_id: Any = None) -> None:
            self.calls.append(["switch", window_id])
            if str(window_id) in ("11", "77"):
                # The attachment's own activation: the real sink, faulted.
                _helpers._xdotool("windowactivate", "--sync", str(window_id))
            else:
                self.current = window_id  # a dialog visit

        def close_window(self) -> str:
            return self._dispatch(authority.WINDOW_CLOSE, "Close")

        def _dispatch(self, kind: str, label: str) -> str:
            self.calls.append([label, self.current])
            mark()
            with authority.effect(kind) as permit:
                permit.applied()
            return label

        def press_key(self, key: str) -> str:
            return self._dispatch(authority.KEYBOARD_KEY, key)

        def click(self, name: str, role: str) -> str:
            return self._dispatch(authority.ATSPI_ACTION, name)

    class _Session(SessionActMixin):
        _restore_exact_surface = SessionExactBindingMixin._restore_exact_surface
        _owned_by_attachment = SessionExactBindingMixin._owned_by_attachment
        _attachment_surfaces = SessionExactBindingMixin._attachment_surfaces

        def __init__(self) -> None:
            self.backend = _Backend()
            self.scene, self.known_windows = {}, {}
            self.observed = 0
            if not native:
                self._exact_native_binding = {"native_id": 77, "status": "bound"}

        def _execution_surface_id(self) -> int:
            return 11 if native else 88

        def _surface_authorized(self, surface: Any) -> bool:
            return False

        def _recover_exact_bound(self) -> bool:
            return False

        def _current_window(self) -> Dict[str, Any]:
            return {"window_id": 11 if native else None, "title": "Anchor"}

        def _sync_active_window(self) -> None:
            pass

        def _attached_toplevel_inventory(self) -> List[Dict[str, Any]]:
            return []

        def _reconcile_windows(self, windows: Any) -> None:
            pass

        def _recover_observation(self, verbosity: Any) -> Dict[str, Any]:
            self.observed += 1  # a read: still available under the latch
            return {"dialogs": [] if native else [{"node_id": "tree:alert", "title": "Alert"}]}

        def _record_event(self, event: Any) -> None:
            pass

    session = _Session()
    request = {"command": "recover", "mode": "best_effort", "close": native}
    op = admit_standalone("recover", request, authority.GrantLedger())
    with request_scope():
        with authority.executing(op.context):
            response = session.recover(close=native)
        response = op.attach(response)
    calls = session.backend.calls
    return {"dismissals": [c for c in calls if c[0] in ("Escape", "Cancel", "Close")], "calls": calls,
            "public": response.get("outcome"), "receipt": response["authorization"], "sent": sent,
            "observed": session.observed, "dialogs": response["dialogs"],
            "ledger": [(e["kind"], e["outcome"]) for e in response["authorization"]["effects"]]}


@pytest.mark.parametrize("fault", ["timeout", "decode"])
def test_an_uncertain_reanchor_after_d1_prevents_the_d2_dismissal(monkeypatch, fault):
    row = _recover(monkeypatch, native=True, fault=fault)
    assert row["dismissals"] == [["Close", "D1"]]
    assert ["switch", "D2"] not in row["calls"]
    assert (authority.FOCUS_ACTIVATE, authority.MAY_HAVE_APPLIED) in row["ledger"]
    assert row["public"] == "unknown" and row["receipt"]["retry_safe"] is False
    d1, d2 = row["dialogs"]
    assert d1["outcome"] == "unknown" and d2["attempted"] is False
    assert len([s for s in row["sent"] if s[1] == "windowactivate"]) == 1


@pytest.mark.parametrize("fault", ["timeout", "decode"])
def test_an_uncertain_exact_surface_restoration_prevents_the_later_escape(monkeypatch, fault):
    row = _recover(monkeypatch, native=False, fault=fault)
    assert row["dismissals"] == []
    assert row["ledger"] == [(authority.FOCUS_ACTIVATE, authority.MAY_HAVE_APPLIED)]
    assert row["public"] == "unknown" and row["receipt"]["retry_safe"] is False
    alert = next(d for d in row["dialogs"] if d.get("reason") == "in_window")
    assert alert["attempted"] is False and not alert["method"]
    assert row["observed"] >= 1


def test_a_reanchor_that_never_invoked_still_lets_the_next_dialog_go(monkeypatch):
    """xdotool absent: the activation withheld before invocation - a clean
    miss, so the next dialog is still dismissed and nothing is unknown."""
    row = _recover(monkeypatch, native=True, fault="absent")
    assert row["dismissals"] == [["Close", "D1"], ["Close", "D2"]]
    assert all(outcome != authority.MAY_HAVE_APPLIED for _, outcome in row["ledger"])
    assert row["public"] is None


def test_a_clean_reanchor_changes_nothing(monkeypatch):
    row = _recover(monkeypatch, native=True, fault="ok")
    assert row["dismissals"] == [["Close", "D1"], ["Close", "D2"]]
    assert row["public"] is None


# -- a non-object worker reply ---------------------------------------------

def test_a_non_object_reply_to_a_mutating_request_latches_the_issuer(monkeypatch):
    from src.platform import a11y_client
    from src.platform.contracts import WorkerError

    client = a11y_client.A11yClient.__new__(a11y_client.A11yClient)
    client._proc = type("P", (), {"stdin": type("S", (), {"write": lambda self, d: None,
                                                          "flush": lambda self: None})(),
                                  "poll": lambda self: None})()
    client._generation = 3
    client._request_counter = 0
    client._request_focus_journal = lambda: None
    client._terminate = lambda: None
    client._diagnostic = lambda message: message
    monkeypatch.setattr(client, "_queue_get", lambda timeout: "[1, 2, 3]")
    sent = _seam(monkeypatch, "ok")
    with request_scope():
        with _installed(_grant(action_type="press_key")) as context:
            with pytest.raises(WorkerError):
                client._call_once("backend_call", {"method": "click"}, 10, read_only=False)
            assert context.execution.restriction is not None
            with pytest.raises(InputError):
                _helpers._xdotool("key", "Escape")  # the issuer's own sink
    assert sent == []
