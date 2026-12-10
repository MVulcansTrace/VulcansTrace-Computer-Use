"""Observable keyboard shortcuts, exact focus refusal and partial-batch safety.

``press_key``'s balanced batch is dispatched only once its admission
returns: a refused ``win32.SendInput`` admission leaves no mark, no
``unknown`` receipt, no armed key-up cleanup, no leg, effect row or replay
block (the executor, a whole session and the in-process MCP JSON-RPC loop),
while a batch admitted and entered keeps its uncertainty and releases the
keys it may have pressed. The key-up cleanup's own pre-admission AUXILIARY
mark is pinned as it is, not repaired.
"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import traceback
from types import SimpleNamespace
import sys
from typing import Any, Dict, Optional

import pytest

from src.backends.win import WinBackend
from src.backends.win import _helpers as win_helpers
from src.backends.win import keyboard as native
from src.backends.win.input import InputMixin
from src.mcp_agent_results import _never_dispatched, _project_agent_result
from src.mcp_server import McpSessionServer
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import (
    AUXILIARY, NO, PRIMARY, YES, auxiliary_scope, begin_request_scope, current_scope, end_request_scope,
    publish_execution, retry_safety,
)
from src.runjournal import RunJournalWriter
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.script.schema import validate_script
from src.session import DesktopSession
from src.session_authority import OperationAuthority, sink_refusal_envelope
from tests.authority_helpers import (
    admission_context,
    assert_published_never_dispatched,
    best_effort_grant,
    best_effort_operation,
)


class Desktop:
    def __init__(self):
        self.foreground = 11
        self.focus = 12
        self.pressed = set()
        self.commands = []
        self.accepted_prefix = None
        self.throw_after_delivery = False
        self.after_delivery = lambda: None
        self.before_gui_read = lambda: None
        self.gui_reads = 0
        self.deliveries = 0

    def GetWindowThreadProcessId(self, hwnd, pointer):
        pointer._obj.value = 42 if hwnd in (11, 12, 13, 33) else 88
        return 7 if hwnd in (11, 12, 13, 33) else 8

    def GetForegroundWindow(self):
        return self.foreground

    def GetGUIThreadInfo(self, thread, pointer):
        self.gui_reads += 1
        self.before_gui_read()
        pointer._obj.active = self.foreground
        pointer._obj.focus = self.focus
        return 1

    def IsChild(self, root, child):
        return root == 11 and child in (12, 13)

    def IsWindowEnabled(self, hwnd):
        return 1

    def GetKeyboardLayout(self, thread):
        return 0x409

    def VkKeyScanExW(self, key, layout):
        return 0x131 if key == '!' else ord(key.upper())

    def GetAsyncKeyState(self, key):
        return 0x8000 if key in self.pressed else 0

    def GetWindow(self, hwnd, relation):
        return 11 if hwnd == 33 else 0

    def SendInput(self, count, events, size):
        self.deliveries += 1
        accepted = self.accepted_prefix if self.deliveries == 1 and self.accepted_prefix is not None else count
        for event in events[:accepted]:
            key = event.value.keyboard
            if key.flags & 2:
                self.pressed.discard(key.vk)
            else:
                self.pressed.add(key.vk)
                if key.vk == ord('S') and {0x11, 0x12} <= self.pressed:
                    self.commands.append('save_as')
                    self.foreground = 33  # An application-owned modal is legitimate.
                elif key.vk == ord('A') and 0x11 in self.pressed:
                    self.commands.append('select_all')
                elif key.vk == 0x23:
                    self.commands.append('end')
        if self.deliveries == 1:
            self.after_delivery()
            if self.throw_after_delivery:
                raise OSError('lost native completion')
        return accepted


@pytest.fixture
def desktop(monkeypatch):
    desktop = Desktop()
    backend = WinBackend()
    window = SimpleNamespace(NativeWindowHandle=11, ProcessId=42, runtime_id=(42, 11))
    window.GetRuntimeId = lambda: window.runtime_id
    backend._window = window
    backend.window_generation = 1
    monkeypatch.setattr(native, '_USER32', desktop)
    monkeypatch.setitem(sys.modules, 'pyautogui', SimpleNamespace(
        platformModule=SimpleNamespace(keyboardMapping={
            'ctrl': 0x11, 'shift': 0x10, 'alt': 0x12, 'tab': 0x09,
            'enter': 0x0D, 'return': 0x0D, 'end': 0x23, 'win': 0x5B,
        }), failSafeCheck=lambda: None))
    return backend, desktop


def test_chord_delivers_modifier_state_and_balances_keys(desktop):
    backend, target = desktop
    with best_effort_operation("act", action_type="switch_window"):
        backend.press_key('Ctrl+Alt+S')
    assert target.commands == ['save_as']
    assert target.pressed == set()
    receipt = backend.consume_input_result()
    assert receipt.outcome == 'applied' and receipt.focus_verified
    assert not receipt.delivery_confirmed and not receipt.readback_verified


def test_single_named_key_remains_usable(desktop):
    backend, target = desktop
    with best_effort_operation("act", action_type="switch_window"):
        backend.press_key('End')
    assert target.commands == ['end'] and target.pressed == set()


def test_a_repeated_key_is_one_balanced_batch_of_that_many_presses(desktop):
    """A menu walked from the keyboard takes one key several times: press_key
    with repeat sends them as one balanced batch."""
    backend, target = desktop
    with best_effort_operation("act", {"action": {"type": "press_key", "key": "End", "repeat": 3}}):
        backend.press_key('End', repeat=3)
    assert target.deliveries == 1
    assert target.commands == ['end'] * 3 and target.pressed == set()
    assert backend.consume_input_result().requested['repeat'] == 3


def test_a_repeated_chord_cut_short_releases_what_its_last_press_holds(desktop):
    """Cut short in its second press, a repeated Ctrl+End leaves no key held."""
    backend, target = desktop
    target.accepted_prefix = 5  # Ctrl, End, End up, Ctrl up, then the second Ctrl down.
    with best_effort_operation("act", {"action": {"type": "press_key", "key": "ctrl+End", "repeat": 2}}):
        with pytest.raises(InputError):
            backend.press_key('ctrl+End', repeat=2)
    assert target.commands == ['end'] and target.pressed == set()


@pytest.mark.parametrize('key', ['', 'ctrl++s', 'ctrl+ctrlleft+a', 'ctrl+a+b', 'fnord', 'win+r', 'alt+tab'])
def test_invalid_or_desktop_global_chords_do_not_dispatch(desktop, key):
    backend, target = desktop
    with pytest.raises(InputError) as error:
        backend.press_key(key)
    assert error.value.outcome == 'not_applied'
    assert target.deliveries == 0 and target.commands == []


def test_foreground_mismatch_never_activates_or_types_into_other_app(desktop):
    backend, target = desktop
    target.foreground = 21
    with pytest.raises(InputError) as error:
        backend.press_key('ctrl+a')
    assert error.value.outcome == 'not_applied'
    assert target.foreground == 21 and target.deliveries == 0


def test_foreign_focus_inside_active_thread_is_refused(desktop):
    backend, target = desktop
    target.focus = 21
    with pytest.raises(InputError) as error:
        backend.press_key('ctrl+a')
    assert error.value.outcome == 'not_applied' and target.deliveries == 0


@pytest.mark.parametrize('change', ['focus', 'runtime_id', 'generation'])
def test_changed_target_identity_before_dispatch_is_refused(desktop, change):
    backend, target = desktop

    def replace():
        if target.gui_reads == 2:
            if change == 'focus':
                target.focus = 13
            elif change == 'runtime_id':
                backend._window.runtime_id = (42, 99)
            else:
                backend.window_generation += 1

    target.before_gui_read = replace
    with pytest.raises(InputError) as error:
        backend.press_key('ctrl+a')
    assert error.value.outcome == 'not_applied' and target.deliveries == 0


def test_held_user_modifier_is_not_released_or_combined(desktop):
    backend, target = desktop
    target.pressed.add(0x10)
    with pytest.raises(InputError) as error:
        backend.press_key('ctrl+a')
    assert error.value.outcome == 'not_applied'
    assert target.pressed == {0x10} and target.deliveries == 0


@pytest.mark.parametrize('partial', [True, False])
def test_uncertain_delivery_releases_own_keys_without_replaying_shortcut(desktop, partial):
    backend, target = desktop
    if partial:
        target.accepted_prefix = 3  # Modifier down, modifier down, command down.
    else:
        target.throw_after_delivery = True
    with best_effort_operation("act", action_type="switch_window"):
        with pytest.raises(InputError) as error:
            backend.press_key('ctrl+alt+s')
    assert error.value.outcome == backend.consume_input_result().outcome == 'unknown'
    assert target.commands == ['save_as'] and target.pressed == set()


def test_zero_inserted_events_are_an_invoked_primitive_with_known_zero_effect(desktop):
    backend, target = desktop
    target.accepted_prefix = 0
    with best_effort_operation("act", action_type="switch_window"):
        with pytest.raises(InputError) as error:
            backend.press_key('ctrl+a')
    # SendInput was invoked and the OS reported that it inserted nothing.
    # Invocation and effect are independent facts: the invocation stays YES
    # and the effect is a KNOWN zero, so the honest outcome is
    # `not_applied`. It used to be relabelled `unknown` only because the
    # validator of the day read `not_applied` as a claim that nothing had
    # been dispatched - manufacturing world-uncertainty, and a terminal
    # stop with it, out of a keystroke that provably did nothing.
    assert error.value.outcome == 'not_applied'
    assert backend.consume_input_result().dispatched is True
    assert target.commands == [] and target.pressed == set()


def test_post_dispatch_foreground_loss_is_unknown_not_retryable(desktop):
    backend, target = desktop
    target.after_delivery = lambda: setattr(target, 'foreground', 21)
    with best_effort_operation("act", action_type="switch_window"):
        with pytest.raises(InputError) as error:
            backend.press_key('ctrl+alt+s')
    assert error.value.outcome == 'unknown'
    assert target.commands == ['save_as'] and target.pressed == set()


# -- press_key: the requested batch is dispatched only once admitted --

_PK_KEY = "ctrl+alt+s"  # Save As in the Desktop stand-in: it opens an application-owned modal
_PK_PRESS = {"action": {"type": "press_key", "key": _PK_KEY}}
_PK_ROW = "win32.SendInput:press_key"
_PK_CLEANUP_ROW = "win32.SendInput:key-up cleanup"
_PK_LEG = ("win32.SendInput", YES)
_PK_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_PK_ADMITTED = "admitted"
_PK_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)
_PK_ROUTE = ["Executor._run_one", "Executor._act_press_key", "InputMixin.press_key", "keyboard.press_key"]
_PK_LATE = authority.DEFAULT_DEADLINE + 1.0  # authority clock offset: the act deadline has passed
_PK_LEGS = 4096  # provenance bound: every leg of a slice, never a truncated view
_PK_KEYMAP = {"ctrl": 0x11, "shift": 0x10, "alt": 0x12, "tab": 0x09, "enter": 0x0D, "return": 0x0D,
              "end": 0x23, "win": 0x5B}
#: key -> (its balanced batch as (vk, flags): key-downs in order, key-ups reversed, extended keys flagged;
#:         the commands it triggers in the stand-in; the foreground it leaves)
_PK_BATCHES = {
    "ctrl+alt+s": ([(0x11, 0), (0x12, 0), (0x53, 0), (0x53, 2), (0x12, 2), (0x11, 2)], ["save_as"], 33),
    "ctrl+a": ([(0x11, 0), (0x41, 0), (0x41, 2), (0x11, 2)], ["select_all"], 11),
    "End": ([(0x23, 1), (0x23, 3)], ["end"], 11),
    "!": ([(0x10, 0), (0x31, 0), (0x31, 2), (0x10, 2)], [], 11),  # the layout adds the shift it needs
}


def _pk_order(scope: Any, since: int) -> list[str]:
    """The slice's legs and marks in the order they were recorded - every
    fact takes the scope's next slice coordinate - read back through the
    scope's own slicing."""
    order: list[str] = []
    for at in range(since, len(scope)):
        if len(scope.provenance(since=at, limit=_PK_LEGS)) > len(scope.provenance(since=at + 1, limit=_PK_LEGS)):
            order.append("leg")
        elif sum(scope.peek_marks(since=at)) > sum(scope.peek_marks(since=at + 1)):
            order.append("mark")
    return order


def _pk_state(since: int) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    the scoped evidence and whether it holds anything unresolved - beside
    the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"], leg.get("detail"))
              for leg in scope.provenance(since=since, limit=_PK_LEGS)],
        order=_pk_order(scope, since),
        evidence=scope.evidence(since=since),
        unresolved=scope.has_unresolved(since=since),
        ledger=[(e.detail, e.role, e.outcome, e.cause) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


class _PkBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in: the
    window identity, window list, screenshot and tree the executor's failure
    bundle and the session read around an action."""

    window_id = "11"

    def get_window_info(self) -> Any:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        import numpy as np

        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


def _pk_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The OS seams: the user32 stand-in, whose SendInput records each batch
    with the request scope and the input receipt at its ingress, and whose
    second GUI-thread read of a press - the native focus re-verification
    right before the batch's admission - runs ``w.during_reverify`` once;
    the key map; an authority clock offset by ``w.clock`` seconds; and an
    observer on every admission the sinks ask for."""
    desktop = Desktop()
    w = SimpleNamespace(desktop=desktop, backend=None, sends=[], reads=0, during_reverify=None, since=0,
                        generation=1, provider_generation=1, clock=0.0, admissions=[], raised=[],
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    send, gui_thread_info = desktop.SendInput, desktop.GetGUIThreadInfo

    def send_input(count: int, events: Any, size: int) -> Any:
        receipt = getattr(w.backend, "_last_input_result", None)
        w.sends.append(SimpleNamespace(
            events=[(int(e.value.keyboard.vk), int(e.value.keyboard.flags)) for e in events[:count]],
            ingress=_pk_state(w.since), receipt=None if receipt is None else (receipt.outcome, receipt.dispatched)))
        return send(count, events, size)

    def reading_gui_thread(thread: Any, pointer: Any) -> Any:
        w.reads += 1
        if w.reads == 2 and w.during_reverify is not None:
            change, w.during_reverify = w.during_reverify, None
            change()
        return gui_thread_info(thread, pointer)

    desktop.SendInput = send_input
    desktop.GetGUIThreadInfo = reading_gui_thread
    monkeypatch.setattr(native, "_USER32", desktop)
    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        platformModule=SimpleNamespace(keyboardMapping=dict(_PK_KEYMAP)), failSafeCheck=lambda: None))
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if kwargs.get("record", True):
            row = [kind, kwargs.get("detail", ""), _PK_ADMITTED]
            w.admissions.append(row)
            try:
                return require(kind, **kwargs)
            except AuthorityRefusedError as refused:
                row[2] = refused.code
                raise
            except InputError:
                row[2] = _PK_RESTRICTED
                raise
        return require(kind, **kwargs)

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _pk_attach(w: SimpleNamespace, backend: WinBackend) -> WinBackend:
    """Attach the foreground HWND 11 of pid 42 and keep what press_key raised
    to its caller; every press counts its own GUI-thread reads."""
    window = SimpleNamespace(NativeWindowHandle=11, ProcessId=42, runtime_id=(42, 11), Name="Editor",
                             AutomationId="", ControlTypeName="WindowControl", ClassName="Window",
                             IsEnabled=True, IsOffscreen=False, GetChildren=lambda: [],
                             BoundingRectangle=SimpleNamespace(left=0, top=0, right=200, bottom=200))
    window.GetRuntimeId = lambda: window.runtime_id
    backend._window = window
    backend.window_generation = 1
    press_key = backend.press_key

    def keeping_what_it_raised(*args: Any, **kwargs: Any) -> Any:
        w.reads = 0
        try:
            return press_key(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    setattr(backend, "press_key", keeping_what_it_raised)
    w.backend = backend
    return backend


@pytest.fixture
def press_key_route(tmp_path, monkeypatch):
    """A ``press_key`` route: the executor over a real WinBackend attached to
    the foreground window."""
    w = _pk_world(tmp_path, monkeypatch)
    _pk_attach(w, _PkBackend())
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _pk_press(w: SimpleNamespace, key: str = _PK_KEY, *, owner: Any = None) -> SimpleNamespace:
    """One ``press_key`` action, validated and run by the executor as the
    session hands it over, inside the current request scope: its verdict
    (the trace entry), what press_key raised, the admissions and SendInput
    batches it caused, and the scope's slice after it."""
    step = validate_script({"actions": [{"type": "press_key", "key": key}]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.raised = len(scope), []
    asked, sent = len(w.admissions), len(w.sends)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], sends=w.sends[sent:],
                           after=_pk_state(w.since))


def _pk_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_press_key.__code__: "Executor._act_press_key",
             InputMixin.press_key.__code__: "InputMixin.press_key",
             native.press_key.__code__: "keyboard.press_key"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


@contextlib.contextmanager
def _pk_request() -> Any:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


@contextlib.contextmanager
def _pk_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, operation: Optional[str] = "act", *,
              provider_bound: bool = False, **changes: Any) -> Any:
    """A shipped best-effort grant (the act press_key grant unless a request
    is named), admitted at the live attachment (and, when bound, provider)
    generation and judged at every sink against it - with ``changes``
    applied although admission never issues them (an exact mode, an ordered
    sequence). ``operation=None``: no grant at all."""
    if operation is None:
        yield None
        return
    ledger = authority.GrantLedger("test-session")
    facts = admission_context(issuer_instance_id=ledger.instance_id, binding_generation=w.generation,
                              provider_instance_generation=w.provider_generation if provider_bound else None)
    grant = best_effort_grant(operation, request if request is not None else _PK_PRESS, context=facts)
    if changes:
        grant = dataclasses.replace(grant, **changes)
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session",
        provider_generation=(lambda: w.provider_generation) if provider_bound else (lambda: None),
        binding_generation=lambda: w.generation, environment=authority.environment_identity,
    )
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


def _pk_publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> Dict[str, Any]:
    """What the session publishes over the request: the receipt
    (``OperationAuthority.attach``), the measured execution facts
    (``publish_execution``, unconditionally, as the act attempt does) and
    the run journal's durable certainty."""
    response: Dict[str, Any] = {"status": "ok" if run.ok else "error", "outcome": run.entry["outcome"]}
    if context is not None:
        decision = authority.AuthorizationDecision(requested_mode="best_effort", grant=context.grant)
        OperationAuthority(decision, context, None, {}, {}, {}).attach(response)
    publish_execution(response, scope.evidence(), force=True)
    journal = RunJournalWriter(w.journal)
    request_id = journal.record_request("act", {"command": "act"})
    journal.record_response(request_id, "act", response, revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    rows = [json.loads(line) for line in w.journal.read_text(encoding="utf-8").splitlines()]
    response["journal_certainty"] = [r for r in rows if r.get("type") == "dispatch_finished"][-1][
        "outcome_certainty"]
    return response


def _pk_retire(w: SimpleNamespace) -> None:
    context = authority.current_context()
    assert context is not None
    context.ledger.retire(context.grant.grant_id)


#: refusal -> (grant, what happens during the batch's focus re-verification, the code the batch guard answers).
#: The deadline passing there is the shipped act route under a controlled clock; the re-attach, the provider
#: replacement and the retirement are staged there; a missing grant, grants that list no keyboard.key, an exact
#: and an ordered grant (whose first position is the activation) are constructed contexts reaching the same guard.
_PK_REFUSALS: Dict[str, tuple[Dict[str, Any], Any, str]] = {
    "deadline_passed": ({}, lambda w: setattr(w, "clock", _PK_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": ({}, lambda w: setattr(w, "generation", w.generation + 1), authority.AUTHORITY_DISPLACED),
    "provider_replaced": ({"provider_bound": True},
                          lambda w: setattr(w, "provider_generation", w.provider_generation + 1),
                          authority.AUTHORITY_STALE),
    "operation_retired": ({}, _pk_retire, authority.AUTHORITY_CONSUMED),
    "no_operation_grant": ({"operation": None}, None, authority.AUTHORITY_MISSING),
    "hover_grant": ({"request": {"action": {"type": "hover", "coords": [210, 140]}}}, None,
                    authority.AUTHORITY_EFFECT_UNLISTED),
    "resize_grant": ({"request": {"action": {"type": "resize", "width": 1280, "height": 800}}}, None,
                     authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": ({"mode": authority.OperationMode.EXACT}, None, authority.ROUTE_UNQUALIFIED),
    "ordered_grant": ({"sequence_policy": authority.SEQUENCE_ORDERED}, None, authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_PK_REFUSALS))
def test_press_key_refused_by_its_guard_is_never_dispatched(press_key_route, refusal, owner):
    """The batch is validated - nothing held, focus re-verified - and then the
    guard refuses ``keyboard.key`` before SendInput is entered. Under either
    ambient owner nothing of the batch exists: no mark, no ``unknown``
    receipt, no key-up cleanup armed (so no cleanup admission and no key-up
    events), no leg, effect row or unresolved record - and every consumer
    reads the clean refusal it is. Clean is not a licence to replay: the
    envelope demands fresh admission and the spent grant refuses re-entry."""
    w = press_key_route
    grant, during, code = _PK_REFUSALS[refusal]
    with _pk_grant(w, **grant) as context:
        with _pk_request() as scope:
            w.during_reverify = (lambda: during(w)) if during is not None else None
            run = _pk_press(w, owner=owner)
            evidence = scope.evidence()
        published = _pk_publish(w, run, context, scope)
    # Refused at the guard: SendInput never entered, no cleanup attempted.
    assert w.desktop.deliveries == 0 and run.sends == []
    assert (w.desktop.commands, w.desktop.pressed, w.desktop.foreground) == ([], set(), 11)
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, code)]
    error = run.error
    assert isinstance(error, InputError) and _pk_route(error) == _PK_ROUTE and error.outcome == "not_applied"
    assert isinstance(error.__cause__, AuthorityRefusedError) and error.__cause__.code == code
    # The receipt keeps what was verified, and claims no invocation.
    receipt = run.entry["input"]
    assert (receipt["outcome"], receipt["dispatched"], receipt["focus_verified"]) == ("not_applied", False, True)
    assert receipt["requested"] == {"key": _PK_KEY, "keys": ["ctrl", "alt", "s"], "window_id": "11", "focus_hwnd": "12"}
    # The request scope: nothing of this batch, under either owner.
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_PK_NOTHING, [], [], False)
    assert run.after.unresolved is False
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    envelope = sink_refusal_envelope(error.__cause__, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        authorization = published["authorization"]
        assert (authorization["effects"], authorization["applied_prefix"], authorization["uncertainty"]) == (
            [], [], None)
        assert authorization["retry_safe"] is True and authorization["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


def _pk_spend_budget(w: SimpleNamespace) -> None:
    """Earlier admitted key effects of the same operation spend its whole budget."""
    context = authority.current_context()
    assert context is not None
    for _ in range(context.grant.max_effects):
        with win_helpers._guarded_leg("pyautogui.press", detail="earlier key"):
            pass


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_press_key_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(press_key_route, owner):
    """Earlier key effects of the operation spent its whole effect budget, so
    the guard refuses the batch. The batch adds nothing - no mark, cleanup,
    leg or row - while the spent budget, its rows and the request-wide
    evidence stay exactly as they were: unknown, never retry-safe."""
    w = press_key_route
    with _pk_grant(w) as context:
        with _pk_request() as scope:
            _pk_spend_budget(w)
            before = _pk_state(0)
            run = _pk_press(w, owner=owner)
            whole = _pk_state(0)
        published = _pk_publish(w, run, context, scope)
    code = authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED
    assert w.desktop.deliveries == 0 and run.sends == []
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, code)]
    assert run.error.outcome == "not_applied" and run.error.__cause__.code == code
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_PK_NOTHING, [], False)
    assert run.entry["outcome"] == "not_applied"
    # The spent budget stays spent, with every row that spent it.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert len(whole.ledger) == context.grant.max_effects == authority.BEST_EFFORT_MAX_EFFECTS
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": "refused_after_effect",
                                            "effects": list(range(1, len(whole.ledger) + 1))}
    assert authorization["retry_safe"] is False


def _pk_activation(owner: Any = AUXILIARY, fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the press - the
    press_key grant lists the activation as preparation: one window
    activation through the shared guarded leg, applied on return, or left
    may_have_applied (the operation latched) by a raise."""
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        with win_helpers._guarded_leg("win32.SetForegroundWindow", detail="prepare the window"):
            if fault is not None:
                raise RuntimeError(fault)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_press_key_refused_by_the_operations_latch_adds_no_dispatch(press_key_route, owner):
    """An activation that lost its reply latched the operation, so the guard
    refuses the batch before SendInput. That refusal invoked nothing: no new
    mark, cleanup or leg. The batch's own receipt and verdict are a clean
    miss whose error keeps the restriction's typed ``unknown`` as its cause,
    while the restriction, the earlier activity and the request-wide
    uncertainty stay exactly as they were."""
    w = press_key_route
    with _pk_grant(w) as context:
        with _pk_request() as scope:
            with pytest.raises(RuntimeError):
                _pk_activation(owner, fault="activation reply lost")
            before = _pk_state(0)
            assert before.latched
            run = _pk_press(w, owner=owner)
            whole = _pk_state(0)
        published = _pk_publish(w, run, context, scope)
    assert w.desktop.deliveries == 0 and run.sends == []
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, _PK_RESTRICTED)]
    error = run.error
    assert isinstance(error, InputError) and error.outcome == "not_applied"
    assert type(error.__cause__) is InputError and error.__cause__.outcome == "unknown"
    assert (run.entry["input"]["outcome"], run.entry["input"]["dispatched"]) == ("not_applied", False)
    assert run.entry["outcome"] == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_PK_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    # What came before stands, and still decides the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"]["effects"] == [1] and authorization["retry_safe"] is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _pk_earlier_press(fault: Any = None) -> Any:
    """An earlier press of the same operation, admitted and entered (and, with
    ``fault``, answered by SendInput inserting nothing, a prefix, or losing
    its completion - its owned keys released as shipped); the Save As modal
    it opened is closed again."""
    def earlier(w: SimpleNamespace) -> None:
        if fault is not None:
            fault(w.desktop)
        run = _pk_press(w)
        assert run.admissions[0] == (authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED) and run.sends
        w.desktop.foreground = 11

    return earlier


_PK_REVALIDATE = ["revalidate_target_after_auxiliary_activity"]
_PK_UNMEASURED = ["requested_mutation_effect_unmeasured"]
_PK_TWO_ROWS = [(authority.PRIMARY, authority.APPLIED)] * 2  # the batch and its admitted key-up cleanup

#: earlier activity -> (how, its effect rows (role, outcome), request primary / auxiliary, retry blockers, prefix)
_PK_EARLIER = {
    "activation_applied": (lambda w: _pk_activation(), [(authority.PREPARATION, authority.APPLIED)], (NO, YES),
                           _PK_REVALIDATE, [1]),
    "press_applied": (_pk_earlier_press(), [(authority.PRIMARY, authority.APPLIED)], (YES, NO), _PK_UNMEASURED, [1]),
    "press_zero_inserted": (_pk_earlier_press(lambda d: setattr(d, "accepted_prefix", 0)),
                            [(authority.PRIMARY, authority.APPLIED)], (YES, NO), _PK_UNMEASURED, [1]),
    "press_partially_inserted": (_pk_earlier_press(lambda d: setattr(d, "accepted_prefix", 3)), _PK_TWO_ROWS,
                                 (YES, YES), _PK_UNMEASURED, [1, 2]),
    "press_lost_its_completion": (_pk_earlier_press(lambda d: setattr(d, "throw_after_delivery", True)),
                                  _PK_TWO_ROWS, (YES, YES), _PK_UNMEASURED, [1, 2]),
}


@pytest.mark.parametrize("earlier", sorted(_PK_EARLIER))
def test_press_key_refusal_after_earlier_activity_keeps_that_activity(press_key_route, earlier):
    """A batch refused after the operation already acted - the host
    re-attaches while its focus is re-verified - is a clean miss for its own
    slice only. What came before - an applied activation, or an earlier
    batch that landed, inserted nothing, was partially inserted or lost its
    completion, with its owned-key cleanup - keeps its marks, legs, rows and
    retry blockers: the request stays uncertain, never clean, never
    retry-safe."""
    w = press_key_route
    prepare, rows, (primary, auxiliary), blockers, prefix = _PK_EARLIER[earlier]
    with _pk_grant(w) as context:
        with _pk_request() as scope:
            prepare(w)
            before, delivered = _pk_state(0), w.desktop.deliveries
            w.during_reverify = lambda: setattr(w, "generation", w.generation + 1)
            run = _pk_press(w)
            whole = _pk_state(0)
        published = _pk_publish(w, run, context, scope)
    # This batch: never entered, nothing armed for cleanup, a clean miss of its own.
    assert w.desktop.deliveries == delivered and run.sends == []
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, authority.AUTHORITY_DISPLACED)]
    assert run.error.outcome == "not_applied" and run.entry["outcome"] == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_PK_NOTHING, [], False)
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert [(row[1], row[2]) for row in whole.ledger] == rows
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert retry_safety(whole.evidence) == (False, blockers)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (published["execution"]["retry_safe"], published["execution"]["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": "refused_after_effect", "effects": prefix}
    assert authorization["applied_prefix"] == prefix and authorization["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("key", sorted(_PK_BATCHES))
def test_press_key_admitted_is_marked_before_its_batch_is_entered(press_key_route, key, owner):
    """Admitted, the batch is dispatched from its admission on: when SendInput
    is entered the scope already holds the admitted YES leg and the caller's
    one ambient mark, the effect row is settled with the role the grant
    selects, and the receipt is armed - ``unknown`` and dispatched - so
    whatever SendInput answers is answered as invoked. The batch is the
    shipped one: balanced, in order, extended keys flagged, nothing left
    held, reaching only the attached window (or the modal it owns)."""
    w = press_key_route
    batch, commands, foreground = _PK_BATCHES[key]
    with _pk_grant(w, {"action": {"type": "press_key", "key": key}}):
        with _pk_request():
            run = _pk_press(w, key, owner=owner)
    assert run.ok and run.error is None and run.entry["outcome"] == "applied"
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED)]
    (sent,) = run.sends
    assert sent.events == batch and w.desktop.deliveries == 1
    assert (w.desktop.commands, w.desktop.pressed, w.desktop.foreground) == (commands, set(), foreground)
    ingress = sent.ingress
    assert ingress.legs == [(*_PK_LEG, owner, "press_key")]
    assert ingress.marks == {**_PK_NOTHING, owner: (1, 0)}
    assert ingress.ledger == [(_PK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert sent.receipt == ("unknown", True)
    receipt = run.entry["detail"]["input"]
    assert (receipt["outcome"], receipt["dispatched"], receipt["method"]) == ("applied", True, "native_keyboard")
    assert (run.after.legs, run.after.marks, run.after.unresolved) == (ingress.legs, ingress.marks, False)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_press_key_admitted_records_its_mark_after_its_admitted_leg(press_key_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at SendInput's ingress the scope holds the
    admitted YES leg first and the ambient mark after it (``_dispatch_leg``
    -> receipt armed -> mark -> SendInput), one of each, under the caller's
    ownership."""
    w = press_key_route
    with _pk_grant(w):
        with _pk_request():
            run = _pk_press(w, owner=owner)
    assert run.ok
    (sent,) = run.sends
    assert sent.ingress.order == ["leg", "mark"]
    assert sent.ingress.legs == [(*_PK_LEG, owner, "press_key")]
    assert sent.ingress.marks[owner] == (1, 0) and sum(map(sum, sent.ingress.marks.values())) == 1


#: grant -> the role it lists keyboard.key in; the caller's scope decides only the leg and mark owner
_PK_ROLES = {
    "act_press_key": ("act", _PK_PRESS, authority.PRIMARY),
    "act_switch_window": ("act", {"action": {"type": "switch_window", "title": "Editor"}}, authority.PREPARATION),
    "type": ("type", {"query": {"name": "OK"}, "text": "hello"}, authority.PRIMARY),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("grant", sorted(_PK_ROLES))
def test_press_key_effect_role_is_selected_by_the_grant(press_key_route, grant, owner):
    """Ownership is the caller's, the role is the grant's: under either owner
    the leg and the mark are the caller's, while the effect row takes the
    role its grant lists ``keyboard.key`` in."""
    w = press_key_route
    operation, request, role = _PK_ROLES[grant]
    with _pk_grant(w, request, operation):
        with _pk_request():
            run = _pk_press(w, owner=owner)
    assert run.ok and [s.events for s in run.sends] == [_PK_BATCHES[_PK_KEY][0]]
    assert run.after.legs == [(*_PK_LEG, owner, "press_key")]
    assert run.after.marks == {**_PK_NOTHING, owner: (1, 0)}
    assert run.after.ledger == [(_PK_ROW, role, authority.APPLIED, None)]


#: how SendInput answers the entered batch -> (stand-in setup, receipt outcome, the key-up cleanup batch
#:                                             (None: none armed), commands, executor verdict per owner)
_PK_ENTERED = {
    "zero_inserted": (lambda d: setattr(d, "accepted_prefix", 0), "not_applied", None, [],
                      {PRIMARY: "unknown", AUXILIARY: "not_applied"}),
    "prefix_1_inserted": (lambda d: setattr(d, "accepted_prefix", 1), "unknown", [(0x11, 2)], [],
                          {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    "prefix_3_inserted": (lambda d: setattr(d, "accepted_prefix", 3), "unknown", [(0x53, 2), (0x12, 2), (0x11, 2)],
                          ["save_as"], {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    "prefix_5_inserted": (lambda d: setattr(d, "accepted_prefix", 5), "unknown", [(0x11, 2)], ["save_as"],
                          {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    "completion_lost": (lambda d: setattr(d, "throw_after_delivery", True), "unknown",
                        [(0x53, 2), (0x12, 2), (0x11, 2)], ["save_as"], {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    "foreground_lost": (lambda d: setattr(d, "after_delivery", lambda: setattr(d, "foreground", 21)), "unknown",
                        None, ["save_as"], {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    # SendInput raises before a single event is inserted: still invoked, still unknown, every key released.
    "raised_before_insertion": (lambda d: (setattr(d, "accepted_prefix", 0), setattr(d, "throw_after_delivery", True)),
                                "unknown", [(0x53, 2), (0x12, 2), (0x11, 2)], [],
                                {PRIMARY: "unknown", AUXILIARY: "unknown"}),
    # The whole batch went in, then the native foreground check itself raises: unknown, nothing left to release.
    "foreground_check_raised": (lambda d: setattr(d, "after_delivery", lambda: setattr(
        d, "GetWindowThreadProcessId", lambda hwnd, pointer: 0)), "unknown", None, ["save_as"],
        {PRIMARY: "unknown", AUXILIARY: "unknown"}),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_PK_ENTERED))
def test_press_key_entered_then_failed_keeps_its_uncertainty(press_key_route, case, owner):
    """Past the admission SendInput is invoked, whatever it then answers: the
    leg and the mark stand, the receipt says dispatched, and the outcome is
    the shipped one - a known zero for nothing inserted, unknown for a
    prefix, a lost completion, SendInput raising before it inserted
    anything, a lost foreground or a foreground check that itself raises.
    The key-up cleanup releases exactly the keys the batch may have left
    down (all of them when SendInput raised), nothing is replayed, and the
    request is never retry-safe."""
    w = press_key_route
    setup, outcome, cleanup, commands, verdicts = _PK_ENTERED[case]
    setup(w.desktop)
    with _pk_grant(w) as context:
        with _pk_request() as scope:
            run = _pk_press(w, owner=owner)
        published = _pk_publish(w, run, context, scope)
    assert isinstance(run.error, InputError) and run.error.outcome == outcome
    assert (run.entry["input"]["outcome"], run.entry["input"]["dispatched"]) == (outcome, True)
    assert run.entry["outcome"] == verdicts[owner]
    batches = [s.events for s in run.sends]
    assert batches == [_PK_BATCHES[_PK_KEY][0]] + ([cleanup] if cleanup else [])
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED)] + (
        [(authority.KEYBOARD_KEY, _PK_CLEANUP_ROW, _PK_ADMITTED)] if cleanup else [])
    assert (w.desktop.commands, w.desktop.pressed) == (commands, set())
    assert run.after.legs[0] == (*_PK_LEG, owner, "press_key")
    assert run.after.legs[1:] == ([(*_PK_LEG, AUXILIARY, "key-up cleanup")] if cleanup else [])
    # The batch's mark was taken before SendInput was entered; the cleanup adds its own AUXILIARY one.
    assert run.sends[0].ingress.marks == {**_PK_NOTHING, owner: (1, 0)}
    marks = {**_PK_NOTHING, owner: (1, 0)}
    if cleanup:
        marks[AUXILIARY] = (marks[AUXILIARY][0] + 1, 0)
    assert run.after.marks == marks
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: what happens while the partially inserted batch is delivered -> the code the key-up cleanup's own guard answers
_PK_CLEANUP_REFUSALS = {
    "deadline_passed": (lambda w: setattr(w, "clock", _PK_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": (lambda w: setattr(w, "generation", w.generation + 1), authority.AUTHORITY_DISPLACED),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_PK_CLEANUP_REFUSALS))
def test_press_key_cleanup_refused_after_entry_keeps_its_own_premature_mark(press_key_route, case, owner):
    """Inherited and NOT repaired: the key-up cleanup (``_release``) records
    its AUXILIARY mark before its own admission. Here the batch was admitted
    and entered and three key-downs inserted, so the cleanup is armed; the
    deadline passes (or the host re-attaches) during the delivery, and the
    cleanup's guard refuses - no key-up reaches the desktop and no cleanup
    leg or row exists, yet the cleanup's AUXILIARY mark stands. Only the
    batch's own admission moved; the cleanup's boundary is pinned as it is."""
    w = press_key_route
    change, code = _PK_CLEANUP_REFUSALS[case]
    w.desktop.accepted_prefix = 3
    w.desktop.after_delivery = lambda: change(w)
    with _pk_grant(w) as context:
        with _pk_request() as scope:
            run = _pk_press(w, owner=owner)
        published = _pk_publish(w, run, context, scope)
    assert run.admissions == [(authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED),
                              (authority.KEYBOARD_KEY, _PK_CLEANUP_ROW, code)]
    assert [s.events for s in run.sends] == [_PK_BATCHES[_PK_KEY][0]] and w.desktop.deliveries == 1
    assert w.desktop.pressed == {0x11, 0x12, 0x53}  # the refused cleanup released nothing
    assert run.after.legs == [(*_PK_LEG, owner, "press_key")]
    assert run.after.ledger == [(_PK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.marks == ({PRIMARY: (1, 0), AUXILIARY: (1, 0)} if owner == PRIMARY else
                               {PRIMARY: (0, 0), AUXILIARY: (2, 0)})
    assert run.error.outcome == "unknown"
    assert str(run.error).startswith(
        "native keyboard refused or incomplete: native keyboard batch was only partially inserted; ")
    assert (run.entry["outcome"], published["outcome"], published["execution"]["retry_safe"]) == (
        "unknown", "unknown", False)


def _pk_session(w: SimpleNamespace, tmp_path: Any) -> DesktopSession:
    """A session over a real WinBackend attached to the foreground window."""
    return DesktopSession(_pk_attach(w, _PkBackend()), tmp_path / "session", settle=0, annotate=False)


def _pk_act(key: str) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, "action": {"type": "press_key", "key": key}}


def _pk_journal(tmp_path: Any) -> list[str]:
    rows = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    return [r["outcome_certainty"] for r in rows if r.get("type") == "dispatch_finished" and r.get("command") == "act"]


#: what happens during the first batch's focus re-verification -> the code the batch guard answers. The deadline
#: passing there is the shipped act route; the re-attach is staged there.
_PK_SESSION_REFUSALS = {
    "deadline_passed": (lambda w, session: setattr(w, "clock", _PK_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": (lambda w, session: setattr(
        session, "_attachment_epoch", int(getattr(session, "_attachment_epoch", 0)) + 1),
        authority.AUTHORITY_DISPLACED),
}


@pytest.mark.parametrize("case", sorted(_PK_SESSION_REFUSALS))
def test_press_key_refused_through_a_session_act_leaves_the_next_acts_unblocked(tmp_path, monkeypatch, case):
    """The whole shipped route: ``act`` admits press_key, the batch's focus
    re-verification succeeds while the act deadline passes (or the host
    re-attaches), and the batch guard refuses. The response, its published
    execution facts, the receipt, the journal and the agent surface read a
    refusal that touched nothing; the identical press and a different one
    are each admitted afresh, under grants of their own, and each sends its
    one batch."""
    w = _pk_world(tmp_path, monkeypatch)
    change, code = _PK_SESSION_REFUSALS[case]
    session = _pk_session(w, tmp_path)
    w.during_reverify = lambda: change(w, session)
    try:
        refused = session.process(_pk_act("ctrl+a"))
        refusal = (w.desktop.deliveries, [tuple(row) for row in w.admissions])
        identical = session.process(_pk_act("ctrl+a"))
        different = session.process(_pk_act("End"))
    finally:
        session.close()
    assert refusal == (0, [(authority.KEYBOARD_KEY, _PK_ROW, code)])
    receipt, execution = refused["authorization"], refused["execution"]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(refused) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(refused))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The identical and a different press: new admissions, one batch each.
    assert [tuple(row) for row in w.admissions] == [(authority.KEYBOARD_KEY, _PK_ROW, code),
                                                    (authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED),
                                                    (authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED)]
    assert len({r["authorization"]["grant_id"] for r in (refused, identical, different)}) == 3
    assert [s.events for s in w.sends] == [_PK_BATCHES["ctrl+a"][0], _PK_BATCHES["End"][0]]
    assert (w.desktop.commands, w.desktop.pressed) == (["select_all", "end"], set())
    assert (identical["outcome"], different["outcome"]) == ("applied", "applied")
    assert _pk_journal(tmp_path) == ["not_applied", "applied", "applied"]


def _pk_mcp(server: McpSessionServer, calls: list[tuple[str, Dict[str, Any]]]) -> Dict[int, Dict[str, Any]]:
    """``calls`` as JSON-RPC lines (after ``initialize``) through the
    server's own ``serve`` loop over in-memory line streams; the frames it
    wrote, by request id."""
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
    lines += [{"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": args}}
              for index, (name, args) in enumerate(calls, 1)]
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), out)
    return {frame["id"]: frame for frame in map(json.loads, out.getvalue().splitlines())}


def _pk_mcp_presses(w: SimpleNamespace, tmp_path: Any, surface: str, keys: list[str]) -> list[Dict[str, Any]]:
    """``act`` press_key once per key, then ``close``, over the in-process
    MCP loop on ``surface``; the act replies."""
    session = _pk_session(w, tmp_path)
    server = McpSessionServer(session, tool_surface=surface)
    calls = [("act", {"mode": "best_effort", "action": {"type": "press_key", "key": key}}) for key in keys]
    try:
        frames = _pk_mcp(server, calls + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(keys) + 2))
    return [json.loads(frames[index]["result"]["content"][0]["text"]) for index in range(1, len(keys) + 1)]


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_press_key_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over line
    streams, no subprocess or stdio pipe - on a WinBackend session: the act
    deadline passes during the first batch's focus re-verification and its
    guard refuses. The reply publishes a batch that was never dispatched, so
    neither surface's replay guard keeps an unsafe mutation: the identical
    press and a different one are each admitted afresh, under grants of
    their own, and each reaches the attached window once."""
    w = _pk_world(tmp_path, monkeypatch)
    w.during_reverify = lambda: setattr(w, "clock", _PK_LATE)
    refused, identical, different = _pk_mcp_presses(w, tmp_path, surface, ["ctrl+a", "ctrl+a", "End"])
    assert [tuple(row) for row in w.admissions] == [(authority.KEYBOARD_KEY, _PK_ROW, authority.AUTHORITY_EXPIRED),
                                                    (authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED),
                                                    (authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED)]
    assert [s.events for s in w.sends] == [_PK_BATCHES["ctrl+a"][0], _PK_BATCHES["End"][0]]
    assert (w.desktop.commands, w.desktop.pressed) == (["select_all", "end"], set())
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    for later in (identical, different):
        assert "replay" not in later
        assert (later["outcome"], later["dispatched"]) == ("applied", True)
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, identical, different)}) == 3


#: how SendInput answers the first, entered ctrl+a batch (four events) -> the key-up cleanup batch
_PK_MCP_FAULTS = {
    "completion_lost": (lambda d: setattr(d, "throw_after_delivery", True), [(0x41, 2), (0x11, 2)]),
    "prefix_2_inserted": (lambda d: setattr(d, "accepted_prefix", 2), [(0x41, 2), (0x11, 2)]),
}


@pytest.mark.parametrize("fault", sorted(_PK_MCP_FAULTS))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_press_key_entered_then_failed_over_the_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch, surface, fault):
    """Entered, the batch may have reached the desktop whatever SendInput then
    answered: the keys it may have pressed are released, its reply stays
    ``unknown``, and both surfaces still answer the identical press as a
    duplicate and a different one as following unknown input - neither is
    admitted and neither reaches the desktop."""
    w = _pk_world(tmp_path, monkeypatch)
    setup, cleanup = _PK_MCP_FAULTS[fault]
    setup(w.desktop)
    first, identical, different = _pk_mcp_presses(w, tmp_path, surface, ["ctrl+a", "ctrl+a", "End"])
    assert [tuple(row) for row in w.admissions] == [(authority.KEYBOARD_KEY, _PK_ROW, _PK_ADMITTED),
                                                    (authority.KEYBOARD_KEY, _PK_CLEANUP_ROW, _PK_ADMITTED)]
    assert [s.events for s in w.sends] == [_PK_BATCHES["ctrl+a"][0], cleanup]
    assert (w.desktop.commands, w.desktop.pressed) == (["select_all"], set())
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)
