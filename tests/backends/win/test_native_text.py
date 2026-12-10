"""Native text certainty, same-peer identity and complete readback boundaries."""
from types import SimpleNamespace
from typing import Any, Dict
import contextlib
import ctypes
import json
import subprocess
import sys
import time
import traceback

import numpy as np
import pytest

from src.backends.win import WinBackend
from src.backends.win.uia import UiaMixin
from src.backends.win import text as native
from src.mcp_agent_results import _never_dispatched
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import (
    AUXILIARY, NO, PRIMARY, YES, auxiliary_scope, begin_request_scope, current_scope, end_request_scope,
    publish_execution, retry_safety,
)
from src.runjournal import RunJournalWriter
from src.script.executor import Executor, _classify_failure_outcome
from src.script.jsonl import TraceLogger
from src.script.schema import validate_script
from src.session import DesktopSession
from src.session_authority import OperationAuthority, sink_refusal_envelope
from tests.authority_helpers import best_effort_operation


class Value:
    IsReadOnly = False

    def __init__(self):
        self.contents = ""
        self.writes = []
        self.on_write = lambda: None
        self.on_read = lambda: None

    @property
    def Value(self):
        self.on_read()
        return self.contents

    def SetValue(self, text):
        self.writes.append(text)
        self.contents = text
        self.on_write()


@pytest.fixture
def peer(monkeypatch):
    value = Value()
    control = SimpleNamespace(
        NativeWindowHandle=12, ProcessId=42, ClassName="Edit", Name="Editor",
        IsEnabled=True, HasKeyboardFocus=True, runtime_id=(42, 12),
        GetValuePattern=lambda: value, GetTextPattern=lambda: None,
        SetFocus=lambda: None,
    )
    control.GetRuntimeId = lambda: control.runtime_id
    window = SimpleNamespace(NativeWindowHandle=11, ProcessId=42, GetRuntimeId=lambda: (42, 11))
    host = UiaMixin()
    host._window = window
    host.window_generation = 1
    host._find_control = lambda **sel: control
    host._coord_click = lambda control: None
    keyboard = []
    monkeypatch.setitem(sys.modules, 'pyautogui', SimpleNamespace(
        hotkey=lambda *keys: keyboard.append(keys),
        typewrite=lambda text, **kw: keyboard.append(text),
        press=lambda key: keyboard.append(key),
    ))
    monkeypatch.setattr(native, '_native_pid', lambda hwnd: 42)
    monkeypatch.setattr(native, '_USER32', None)
    monkeypatch.setattr(native._helpers, '_native_foreground_window', lambda: 11)
    with best_effort_operation("act", action_type="enter_text"):
        yield host, control, value, keyboard


def test_renamed_same_peer_verifies_complete_multiline_text(peer):
    host, control, value, _ = peer

    def publish():
        control.Name = value.contents
        value.contents = value.contents.replace('\n', '\r\n')

    value.on_write = publish
    result = host.enter_text('  alpha\nUnicode: café\n', name='Editor')
    assert result['verified'] is True
    assert result['readback'] == '  alpha\r\nUnicode: café\r\n'


@pytest.mark.parametrize('requested,observed', [('line\n', 'line'), ('', 'remaining'), ('new', 'old')])
def test_incomplete_or_wrong_readback_is_unknown(peer, requested, observed):
    host, _, value, keyboard = peer
    value.on_write = lambda: setattr(value, 'contents', observed)
    with pytest.raises(InputError) as error:
        host.enter_text(requested, timeout=0.1)
    assert error.value.outcome == 'unknown'
    assert len(value.writes) == 1 and keyboard == []


def test_throwing_setter_never_falls_through_to_keyboard(peer):
    host, _, value, keyboard = peer

    def uncertain():
        raise RuntimeError('connection lost after applying value')

    value.on_write = uncertain
    with pytest.raises(InputError) as error:
        host.enter_text('written once')
    assert error.value.outcome == 'unknown'
    assert value.contents == 'written once' and keyboard == []


@pytest.mark.parametrize('during_read', [False, True])
def test_identity_change_refuses_even_matching_contents(peer, during_read):
    host, control, value, keyboard = peer

    def replace_peer():
        if value.writes:
            control.runtime_id = (42, 99)

    if during_read:
        value.on_read = replace_peer
    else:
        value.on_write = replace_peer
    with pytest.raises(InputError) as error:
        host.enter_text('matches')
    assert error.value.outcome == 'unknown'
    assert len(value.writes) == 1 and keyboard == []


def test_append_requires_readable_preimage(peer):
    host, _, value, keyboard = peer
    value.contents = None
    with pytest.raises(InputError) as error:
        host.enter_text('addition', replace=False, verify=False)
    assert error.value.outcome == 'not_applied'
    assert value.writes == keyboard == []


def test_append_does_not_accept_an_extra_prefix(peer):
    host, _, value, _ = peer
    value.contents = 'before'
    value.on_write = lambda: setattr(value, 'contents', 'unexpected'+value.contents)
    with pytest.raises(InputError) as error:
        host.enter_text('addition', replace=False, timeout=0.1)
    assert error.value.outcome == 'unknown'


def test_wrong_process_refuses_before_dispatch(peer):
    host, control, value, keyboard = peer
    control.ProcessId = 99
    with pytest.raises(InputError) as error:
        host.enter_text('must not arrive')
    assert error.value.outcome == 'not_applied'
    assert value.writes == keyboard == []


def test_caption_is_never_document_authority(peer):
    host, control, value, keyboard = peer
    control.Name = 'requested'
    control.GetValuePattern = lambda: None
    with pytest.raises(InputError) as error:
        host.enter_text('requested')
    assert error.value.outcome == 'not_applied'
    assert value.writes == keyboard == []


def test_disabled_verification_is_not_verified(peer):
    host, _, value, _ = peer
    value.contents = None
    result = host.enter_text('written', verify=False)
    assert value.contents == 'written'
    assert result['verified'] is False


def test_unproved_keyboard_focus_refuses_before_selection(peer):
    host, control, _, keyboard = peer
    control.GetValuePattern = lambda: None
    control.GetTextPattern = lambda: SimpleNamespace(DocumentRange=SimpleNamespace(GetText=lambda count: 'old'))
    control.HasKeyboardFocus = False
    with pytest.raises(InputError) as error:
        host.enter_text('requested')
    assert error.value.outcome == 'not_applied'
    assert keyboard == []


@pytest.fixture
def combo(peer, monkeypatch):
    host, edit, value, keyboard = peer
    parent = SimpleNamespace(
        NativeWindowHandle=13, ProcessId=42, ClassName="ComboBox",
        IsEnabled=True, GetRuntimeId=lambda: (42, 13),
        GetValuePattern=lambda: value,
    )
    value.contents = "old"
    state = {
        "target": "parent", "committed": "old", "reported_parent": 13,
        "reported_child": 12, "classes": {11: "Window", 12: "Edit", 13: "ComboBox", 14: "Edit"},
        "parents": {12: 13, 13: 11, 14: 13}, "pids": {11: 42, 12: 42, 13: 42, 14: 42},
        "unicode": {12: True, 13: True}, "on_select": lambda: None,
        "on_write": lambda: None, "text_writes": 0,
    }
    host._find_control = lambda **sel: parent if state["target"] == "parent" else edit
    host.uia = SimpleNamespace(ControlFromHandle=lambda hwnd: edit if hwnd == 12 else None)

    def get_class(hwnd, buffer, size):
        buffer.value = state["classes"].get(hwnd, "")
        return len(buffer.value)

    def is_child(root, child):
        for _ in range(4):
            child = state["parents"].get(child)
            if child == root:
                return True
            if child is None:
                break
        return False

    def send(hwnd, message, count, buffer, flags, timeout, result):
        result._obj.value = 1
        if message == 0x164:
            info = ctypes.cast(buffer, ctypes.POINTER(native._ComboBoxInfo)).contents
            info.hwndCombo = state["reported_parent"]
            info.hwndItem = state["reported_child"]
        elif message == 0xB1:
            assert hwnd == 12
            state["on_select"]()
        elif message == 0xC2:
            assert hwnd == 12
            value.contents = ctypes.wstring_at(buffer)
            # The application commits edits only on native edit notifications,
            # not on a UIA setter's matching visible-value echo.
            state["committed"] = value.contents
            state["text_writes"] += 1
            state["on_write"]()
        else:
            raise AssertionError(f"unexpected native message {message}")
        return 1

    monkeypatch.setattr(native, "_USER32", SimpleNamespace(
        GetClassNameW=get_class, GetParent=lambda hwnd: state["parents"].get(hwnd, 0),
        IsChild=is_child, IsWindowUnicode=lambda hwnd: state["unicode"].get(hwnd, True),
        SendMessageTimeoutW=send,
    ))
    monkeypatch.setattr(native, "_native_pid", lambda hwnd: state["pids"].get(hwnd, 0))
    return host, edit, value, keyboard, state


@pytest.mark.parametrize("target", ["parent", "child"])
def test_combo_transaction_updates_application_value_not_only_visible_text(combo, target):
    host, _, value, keyboard, state = combo
    state["target"] = target
    replacement = "  café 日本語 𝄞\t"
    replaced = host.enter_text(replacement, semantic_focus_only=True)
    assert replaced["verified"] and state["committed"] == replacement
    appended = host.enter_text("suffix", replace=False, semantic_focus_only=True)
    assert appended["verified"] and state["committed"] == replacement + "suffix"
    cleared = host.enter_text("", semantic_focus_only=True)
    assert cleared["verified"] and state["committed"] == value.contents == ""
    assert value.writes == keyboard == []


@pytest.mark.parametrize("fault", [
    "missing_child", "wrong_combo", "wrong_parent", "foreign_child", "foreign_combo",
    "non_editable", "ansi_child", "disabled_child", "readonly_child", "no_child_value",
    "wrong_uia_child",
])
def test_combo_parent_refuses_unqualified_child_without_fallback(combo, fault):
    host, edit, value, keyboard, state = combo
    if fault == "missing_child":
        state["reported_child"] = 0
    elif fault == "wrong_combo":
        state["reported_parent"] = 14
    elif fault == "wrong_parent":
        state["parents"][12] = 11
    elif fault == "foreign_child":
        state["pids"][12] = 99
    elif fault == "foreign_combo":
        state["pids"][13] = 99
    elif fault == "non_editable":
        state["classes"][12] = "Static"
    elif fault == "ansi_child":
        state["unicode"][12] = False
    elif fault == "disabled_child":
        edit.IsEnabled = False
    elif fault == "readonly_child":
        value.IsReadOnly = True
    elif fault == "no_child_value":
        edit.GetValuePattern = lambda: None
    elif fault == "wrong_uia_child":
        edit.NativeWindowHandle = 14
    with pytest.raises(InputError) as error:
        host.enter_text("must not arrive", verify=False, semantic_focus_only=True)
    assert error.value.outcome == "not_applied"
    assert state["committed"] == value.contents == "old" and state["text_writes"] == 0
    assert value.writes == keyboard == []


@pytest.mark.parametrize("after_write", [False, True])
def test_combo_child_replacement_never_redirects_or_replays_write(combo, after_write):
    host, _, value, keyboard, state = combo
    state["on_write" if after_write else "on_select"] = lambda: state.__setitem__("reported_child", 14)
    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)
    # Either stop follows a delivered EM_SETSEL: never a clean miss.
    assert error.value.outcome == "unknown"
    assert state["committed"] == value.contents == ("written once" if after_write else "old")
    assert state["text_writes"] == int(after_write)
    assert value.writes == keyboard == []


@pytest.mark.parametrize("after_write", [False, True])
def test_combo_parent_rechecks_original_child_peer_even_without_verification(combo, after_write):
    host, edit, value, keyboard, state = combo
    change = lambda: setattr(edit, "runtime_id", (42, 99))
    state["on_write" if after_write else "on_select"] = change
    with pytest.raises(InputError) as error:
        host.enter_text("written once", verify=False, semantic_focus_only=True)
    assert error.value.outcome == "unknown"
    assert state["committed"] == ("written once" if after_write else "old")
    assert state["text_writes"] == int(after_write) and value.writes == keyboard == []


@pytest.mark.parametrize('failure_message,written', [(0xB1, ''), (0xC2, 'one replacement')])
def test_combo_edit_dispatch_failure_never_replays(peer, monkeypatch, failure_message, written):
    host, _, value, keyboard = peer
    monkeypatch.setattr(native, '_combo_edit_pair', lambda *args: (13, 12))

    def send(hwnd, message, count, buffer, deadline):
        if message == failure_message:
            if message == 0xC2:
                value.contents = ctypes.wstring_at(buffer)
            raise RuntimeError('native receiver did not acknowledge completion')
        return 0

    monkeypatch.setattr(native, '_send', send)
    with pytest.raises(InputError) as error:
        host.enter_text('one replacement')
    # A failed EM_SETSEL may still have selected: unknown, not a clean miss.
    assert error.value.outcome == 'unknown'
    assert value.contents == written
    assert value.writes == keyboard == []


def test_combo_edit_reparenting_after_selection_stops_before_text(peer, monkeypatch):
    host, _, value, keyboard = peer
    parent = [13]
    monkeypatch.setattr(native, '_combo_edit_pair', lambda *args: (parent[0], 12))
    monkeypatch.setattr(native, '_send', lambda *args: parent.__setitem__(0, 14))
    with pytest.raises(InputError) as error:
        host.enter_text('must not arrive')
    assert error.value.outcome == 'unknown'
    assert value.contents == ''
    assert value.writes == keyboard == []



# ── EA-E1: nothing is sent before the combo write is admitted ────


def _combo_messages(state):
    """Record the native messages the combo write sends, in order."""
    sent = []
    state["on_select"] = lambda: sent.append(0xB1)
    state["on_write"] = lambda: sent.append(0xC2)
    return sent


def test_combo_write_sends_nothing_before_the_guard_admits_it(combo):
    """The grant binds ``text`` to one value; presenting another is refused
    by the sink guard - and the refusal must precede EM_SETSEL, which used
    to select the whole field before the guard ran."""
    host, _, value, keyboard, state = combo
    sent = _combo_messages(state)
    request = {"action": {"type": "enter_text", "text": "admitted"}}
    with best_effort_operation("act", request=request):
        with pytest.raises(InputError) as error:
            host.enter_text("must not arrive", semantic_focus_only=True)
    assert sent == []
    assert error.value.outcome == "not_applied"
    assert error.value.__cause__.code == "authority_argument_mismatch"
    assert state["committed"] == value.contents == "old" and state["text_writes"] == 0
    assert value.writes == keyboard == []


# ── a selection that left survives a later stop ──────────────────


def _published(context, outcome) -> Dict[str, Any]:
    """What the session publishes for the backend's own verdict: the public
    response and the receipt ``OperationAuthority.attach`` builds over this
    execution's effect rows (``authority.build_receipt``)."""
    decision = authority.AuthorizationDecision(requested_mode="best_effort", grant=context.grant)
    response: Dict[str, Any] = {"status": "ok" if outcome == "applied" else "error", "outcome": outcome}
    OperationAuthority(decision, context, None, {}, {}, {}).attach(response)
    return response


def _ledger(context):
    return [(effect.detail, effect.outcome) for effect in context.execution.effects]


_REPLACE_UNSENT = "win32.EM_REPLACESEL:combo edit replace"


@pytest.mark.parametrize("text,replace,written", [
    ("new value", True, "new value"), ("suffix", False, "oldsuffix"), ("", True, ""),
], ids=["replace", "append", "clear"])
def test_combo_write_records_one_admitted_value_effect_per_message(combo, text, replace, written):
    """Success is unchanged - both messages once, the value committed - and
    each message is its own admitted value row, in send order, carrying the
    text the write admits: no duplicate and no missing row."""
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    context = authority.current_context()
    assert context is not None

    result = host.enter_text(text, replace=replace, semantic_focus_only=True)

    assert result["verified"] and state["committed"] == value.contents == written
    assert sent == [0xB1, 0xC2]
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                ("em_replacesel sent", authority.APPLIED)]
    assert [(e.kind, e.material) for e in context.execution.effects] == [
        (authority.UIA_VALUE, {"text": written})] * 2
    assert context.execution.restriction is None
    receipt = _published(context, "applied")["authorization"]
    assert receipt["primary_outcome"] == authority.APPLIED
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([1, 2], None)
    assert receipt["requested_mutation_applied"] is True


_LATER_STOPS = {
    "combo_child_replaced": lambda edit, value, state: state.__setitem__("reported_child", 14),
    "child_peer_identity_changed": lambda edit, value, state: setattr(edit, "runtime_id", (42, 99)),
    "child_became_read_only": lambda edit, value, state: setattr(value, "IsReadOnly", True),
}


@pytest.mark.parametrize("stop", sorted(_LATER_STOPS))
def test_a_delivered_selection_survives_a_stop_before_the_write_as_an_applied_prefix(combo, stop):
    """P6: EM_SETSEL was delivered, then the re-check stopped the write. The
    value write is a known miss; the selection is not - it stays an applied
    row ahead of the withheld write, the receipt keeps it as the applied
    prefix of a partial sequence, and nothing reads as a clean, replayable
    miss. An acknowledged selection is resolved, so nothing is latched."""
    host, edit, value, _, state = combo
    sent = _combo_messages(state)
    state["on_select"] = lambda: (sent.append(0xB1), _LATER_STOPS[stop](edit, value, state))
    context = authority.current_context()
    assert context is not None

    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)

    assert sent == [0xB1]
    assert state["committed"] == value.contents == "old" and state["text_writes"] == 0
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                (_REPLACE_UNSENT, authority.NOT_APPLIED)]
    selection, write = context.execution.effects
    assert (write.cause or "").startswith("stopped after EM_SETSEL, before EM_REPLACESEL")
    assert selection.material == write.material == {"text": "written once"}
    assert context.execution.restriction is None
    assert error.value.outcome == "unknown"

    published = _published(context, error.value.outcome)
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert receipt["applied_prefix"] == [1]
    assert receipt["primary_outcome"] == authority.PRIMARY_PARTIAL
    assert receipt["retry_safe"] is False
    assert receipt["requested_mutation_applied"] is None
    # The same rows under the old clean label: the prefix is execution
    # evidence, not a presentation of the verdict, so it still decides.
    relabelled = _published(context, "not_applied")
    assert relabelled["outcome"] == "unknown"
    assert relabelled["authorization"]["applied_prefix"] == [1]
    assert relabelled["authorization"]["retry_safe"] is False
    assert relabelled["authorization"]["completion_source"] == authority.VERDICT_SUPERSEDED_BY_EFFECTS
    # The unwind path closes the execution: the unsent write stays a known miss.
    context.execution.close("unwound")
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                (_REPLACE_UNSENT, authority.NOT_APPLIED)]


def test_a_delivered_selection_stays_applied_beside_a_write_that_may_have_applied(combo, monkeypatch):
    """The replacement left and its acknowledgement was lost: the write is
    uncertain and latches the operation, and the selection before it is
    still its own applied row - one prefix of two effects, in send order."""
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    real = native._send

    def send(hwnd, message, count, buffer, deadline):
        result = real(hwnd, message, count, buffer, deadline)
        if message == 0xC2:
            raise RuntimeError("native text message failed or timed out")
        return result

    monkeypatch.setattr(native, "_send", send)
    context = authority.current_context()
    assert context is not None

    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)

    assert sent == [0xB1, 0xC2]
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                (_REPLACE_UNSENT, authority.MAY_HAVE_APPLIED)]
    assert context.execution.restriction is not None
    assert error.value.outcome == "unknown"
    receipt = _published(context, error.value.outcome)["authorization"]
    assert receipt["applied_prefix"] == [1, 2]
    assert receipt["uncertainty"]["effects"] == [2]
    assert receipt["primary_outcome"] == authority.PRIMARY_UNKNOWN_COMPLETION
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("delivered", [False, True], ids=["not_delivered", "delivered_then_timed_out"])
def test_b_a_selection_that_timed_out_is_an_uncertain_prefix_and_ends_the_operation(combo, monkeypatch, delivered):
    """EM_SETSEL's send failed or timed out. That cannot exclude
    delivery, so the selection is may_have_applied - never applied, never a
    clean miss - the operation is latched mutation-terminal, and the value
    write that was never sent stays a known miss."""
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    real = native._send

    def send(hwnd, message, count, buffer, deadline):
        if message == 0xB1:
            if delivered:
                real(hwnd, message, count, buffer, deadline)
            raise RuntimeError("native text message failed or timed out")
        return real(hwnd, message, count, buffer, deadline)

    monkeypatch.setattr(native, "_send", send)
    context = authority.current_context()
    assert context is not None

    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)

    assert sent == ([0xB1] if delivered else [])
    assert state["committed"] == value.contents == "old" and state["text_writes"] == 0
    assert _ledger(context) == [("win32.EM_SETSEL:combo edit select all", authority.MAY_HAVE_APPLIED),
                                (_REPLACE_UNSENT, authority.NOT_APPLIED)]
    write = context.execution.effects[1]
    assert (write.cause or "").startswith("stopped after EM_SETSEL, before EM_REPLACESEL")
    restriction = context.execution.restriction
    assert restriction is not None and restriction["allow"] is None
    assert "EM_SETSEL" in restriction["cause"]
    assert error.value.outcome == "unknown"
    # What a same-operation retry meets: no further value effect is admitted.
    with pytest.raises(InputError):
        authority.check_effect(authority.UIA_VALUE, material={"text": "written once"})

    published = _published(context, error.value.outcome)
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert receipt["applied_prefix"] == [1]
    assert receipt["uncertainty"]["effects"] == [1]
    assert receipt["primary_outcome"] == authority.PRIMARY_UNKNOWN_COMPLETION
    assert receipt["retry_safe"] is False
    assert receipt["requested_mutation_applied"] is None
    context.execution.close("unwound")
    assert _ledger(context)[1] == (_REPLACE_UNSENT, authority.NOT_APPLIED)


_NO_SELECTION = {
    "text_not_admitted": ({"action": {"type": "enter_text", "text": "admitted"}}, "authority_argument_mismatch"),
    "value_effect_not_granted": ({"action": {"type": "click"}}, "authority_effect_unlisted"),
}


@pytest.mark.parametrize("refusal", sorted(_NO_SELECTION))
def test_c_a_write_refused_before_the_selection_leaves_no_prefix(combo, refusal):
    """The guard refuses before either message: nothing left, and nothing
    is manufactured - no row, a clean not_applied, no prefix."""
    host, _, value, keyboard, state = combo
    sent = _combo_messages(state)
    request, code = _NO_SELECTION[refusal]
    with best_effort_operation("act", request=request) as context:
        with pytest.raises(InputError) as error:
            host.enter_text("must not arrive", semantic_focus_only=True)
        assert context.execution.effects == [] and context.execution.restriction is None
        published = _published(context, error.value.outcome)
    assert sent == []
    assert error.value.outcome == "not_applied"
    assert error.value.__cause__.code == code
    receipt = published["authorization"]
    assert published["outcome"] == "not_applied"
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    assert state["committed"] == value.contents == "old" and value.writes == keyboard == []


def test_c_a_combo_that_fails_before_the_selection_records_no_effect(combo):
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    state["reported_child"] = 0
    context = authority.current_context()
    assert context is not None
    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)
    assert sent == [] and context.execution.effects == []
    assert error.value.outcome == "not_applied"
    receipt = _published(context, error.value.outcome)["authorization"]
    assert (receipt["applied_prefix"], receipt["retry_safe"]) == ([], True)


def test_c_a_refused_replacement_leg_withholds_the_admitted_selection_unsent(combo):
    """Both legs are admitted before either message. When the second
    admission refuses - here the grant's effect budget ends between them -
    the first is withheld unsent: no message, no prefix, no uncertainty."""
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    context = authority.current_context()
    assert context is not None
    execution = context.execution
    execution.effects.extend(
        authority.EffectRecord(sequence=n, kind=authority.UIA_VALUE, role=authority.PRIMARY,
                               acknowledgement=authority.ACK_PROVIDER_REPLY)
        for n in range(1, context.grant.max_effects))

    with pytest.raises(InputError) as error:
        host.enter_text("written once", semantic_focus_only=True)

    assert sent == [] and state["committed"] == value.contents == "old"
    assert error.value.outcome == "not_applied"
    assert error.value.__cause__.code == authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED
    selection = execution.effects[-1]
    assert (selection.detail, selection.outcome) == ("win32.EM_SETSEL:combo edit select all",
                                                     authority.NOT_APPLIED)
    assert selection.cause == "combo edit replace was not admitted; nothing was sent"
    execution.close("unwound")
    assert selection.outcome == authority.NOT_APPLIED and execution.restriction is None


# ── a combo leg is dispatched only when it crosses into its send ──
#
# Admission is not dispatch. The request scope may say a primitive was invoked
# only at its invocation (``src.platform.dispatch_scope``) - the boundary
# ``authority.invocation`` crosses. A guard refusal, an admitted selection
# that is withheld, or a replacement that is never sent reads as never
# invoked; a send that was entered keeps its YES whatever it answered.


def _crossed(scope):
    """The legs the request scope says were invoked, in order."""
    return [(leg["method"], leg["dispatched"]) for leg in scope.provenance()]


def _attempt(error):
    """The act attempt's outcome as the executor classifies this failure from
    the live request scope."""
    return _classify_failure_outcome(error, None, action_type="enter_text", handler_started=True)


def _write(host, text):
    """One enter_text in a fresh request scope: the scope and the result."""
    scope, token = begin_request_scope()
    try:
        return scope, host.enter_text(text, semantic_focus_only=True)
    finally:
        end_request_scope(token)


def _failing_write(host, text="written once"):
    """One enter_text that must fail, in a fresh request scope: the scope, the
    error, and the act attempt's classification of it, read while the scope
    is still live - as the executor reads it."""
    scope, token = begin_request_scope()
    try:
        with pytest.raises(InputError) as error:
            host.enter_text(text, semantic_focus_only=True)
        return scope, error.value, _attempt(error.value)
    finally:
        end_request_scope(token)


@pytest.mark.parametrize("refusal", sorted(_NO_SELECTION))
def test_r5_a_guard_refusal_is_not_recorded_as_dispatched(combo, refusal):
    """The guard refuses before either message. Nothing was invoked, so
    the request scope holds no leg and no mark, the requested mutation is a
    known NO, and the act attempt stays the clean refusal it is - never
    `unknown` because a mark ran ahead of the guard."""
    host, _, _, _, state = combo
    sent = _combo_messages(state)
    request, code = _NO_SELECTION[refusal]
    with best_effort_operation("act", request=request) as context:
        scope, error, attempt = _failing_write(host, "must not arrive")
        assert _ledger(context) == []
    assert sent == [] and error.__cause__.code == code
    assert _crossed(scope) == [] and scope.peek_marks() == (0, 0)
    evidence = scope.evidence()
    assert (evidence.primary, evidence.dispatched) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert error.outcome == attempt == "not_applied"


def test_r5_b_a_selection_admitted_but_never_sent_is_not_dispatched(combo):
    """R4's refused second admission: EM_SETSEL is admitted, the grant's
    effect budget ends before EM_REPLACESEL, and neither message is sent.
    Admitting the selection did not dispatch it; the receipt's clean,
    prefix-free answer stands on the effect rows alone."""
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    context = authority.current_context()
    assert context is not None and context.execution is not None
    context.execution.effects.extend(
        authority.EffectRecord(sequence=n, kind=authority.UIA_VALUE, role=authority.PRIMARY,
                               acknowledgement=authority.ACK_PROVIDER_REPLY)
        for n in range(1, context.grant.max_effects))
    scope, error, attempt = _failing_write(host)
    assert sent == [] and state["committed"] == value.contents == "old"
    assert error.__cause__.code == authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED
    assert _ledger(context)[-1] == ("win32.EM_SETSEL:combo edit select all", authority.NOT_APPLIED)
    assert _crossed(scope) == [] and scope.peek_marks() == (0, 0)
    assert scope.evidence().primary is NO
    assert error.outcome == attempt == "not_applied"
    receipt = _published(context, error.outcome)["authorization"]
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["retry_safe"]) == ([], None, True)


def _combo_child_missing(state, monkeypatch):
    state["reported_child"] = 0


def _replacement_admission_raises(state, monkeypatch):
    admit = native._helpers._admit_leg

    def admit_leg(method, *args, **kwargs):
        if method == "win32.EM_REPLACESEL":
            raise RuntimeError("replacement admission failed")
        return admit(method, *args, **kwargs)

    monkeypatch.setattr(native._helpers, "_admit_leg", admit_leg)


_BEFORE_THE_FIRST_SEND = {
    "combo_child_missing": _combo_child_missing,
    "replacement_admission_raises": _replacement_admission_raises,
}


@pytest.mark.parametrize("failure", sorted(_BEFORE_THE_FIRST_SEND))
def test_r5_e_a_failure_before_the_first_send_is_not_dispatched(combo, monkeypatch, failure):
    """Whatever stops the write before EM_SETSEL is entered - the combo
    relationship failing to prove itself, or any exception after the
    selection was admitted - nothing was invoked."""
    host, _, _, _, state = combo
    sent = _combo_messages(state)
    _BEFORE_THE_FIRST_SEND[failure](state, monkeypatch)
    context = authority.current_context()
    assert context is not None
    scope, error, attempt = _failing_write(host)
    assert sent == []
    assert all(outcome == authority.NOT_APPLIED for _, outcome in _ledger(context))
    assert _crossed(scope) == [] and scope.peek_marks() == (0, 0)
    assert scope.evidence().primary is NO
    assert error.outcome == attempt == "not_applied"


def test_r5_c_each_sent_message_is_dispatched_exactly_once(combo):
    host, _, value, _, state = combo
    sent = _combo_messages(state)
    context = authority.current_context()
    assert context is not None
    scope, result = _write(host, "new value")
    assert result["verified"] and sent == [0xB1, 0xC2]
    assert _crossed(scope) == [("win32.EM_SETSEL", YES), ("win32.EM_REPLACESEL", YES)]
    assert scope.evidence().primary is YES
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                ("em_replacesel sent", authority.APPLIED)]


def test_r5_c_a_guarded_leg_records_its_crossing_once(peer):
    """The shared guarded-leg path crosses through the same boundary: a value
    write that ran is one dispatched leg."""
    host, _, value, _ = peer
    scope, _ = _write(host, "written")
    assert value.writes == ["written"]
    assert _crossed(scope) == [("uia.ValuePattern.SetValue", YES)]


def _failing_send(message, *, deliver, error):
    def install(state, monkeypatch):
        real = native._send

        def send(hwnd, sent_message, count, buffer, deadline):
            if sent_message == message:
                if deliver:
                    real(hwnd, sent_message, count, buffer, deadline)
                raise error
            return real(hwnd, sent_message, count, buffer, deadline)

        monkeypatch.setattr(native, "_send", send)
    return install


def _win32_refuses_selection(state, monkeypatch):
    user32 = native._USER32
    assert user32 is not None
    send = user32.SendMessageTimeoutW
    monkeypatch.setattr(user32, "SendMessageTimeoutW",
                        lambda hwnd, message, *rest: 0 if message == 0xB1 else send(hwnd, message, *rest))


_SETSEL = ("win32.EM_SETSEL", YES)
_SELECTION_UNCERTAIN = [("win32.EM_SETSEL:combo edit select all", authority.MAY_HAVE_APPLIED),
                        (_REPLACE_UNSENT, authority.NOT_APPLIED)]
_AFTER_THE_SEND_WAS_ENTERED = {
    # _send entered, then raised before SendMessageTimeoutW was reached.
    "selection_raised_before_win32": (
        _failing_send(0xB1, deliver=False, error=TimeoutError("native text transaction deadline exceeded")),
        [], [_SETSEL], _SELECTION_UNCERTAIN),
    # SendMessageTimeoutW was called and answered failure.
    "selection_refused_by_win32": (_win32_refuses_selection, [], [_SETSEL], _SELECTION_UNCERTAIN),
    "selection_delivered_then_timed_out": (
        _failing_send(0xB1, deliver=True, error=RuntimeError("native text message failed or timed out")),
        [0xB1], [_SETSEL], _SELECTION_UNCERTAIN),
    "replacement_acknowledgement_lost": (
        _failing_send(0xC2, deliver=True, error=RuntimeError("native text message failed or timed out")),
        [0xB1, 0xC2], [_SETSEL, ("win32.EM_REPLACESEL", YES)],
        [("em_setsel sent", authority.APPLIED), (_REPLACE_UNSENT, authority.MAY_HAVE_APPLIED)]),
}


@pytest.mark.parametrize("fault", sorted(_AFTER_THE_SEND_WAS_ENTERED))
def test_r5_d_a_send_that_was_entered_stays_dispatched_and_uncertain(combo, monkeypatch, fault):
    """Once a leg's send is entered, the dispatch fact is YES whatever the
    transport then does - fails, times out, loses the reply - and the effect
    stays may_have_applied with the operation latched: an uncertain send is
    never folded into "not dispatched". Only the message that was entered is
    a dispatched leg; a replacement that never left is not."""
    host, _, _, _, state = combo
    sent = _combo_messages(state)
    install, expected_sent, expected_crossed, expected_ledger = _AFTER_THE_SEND_WAS_ENTERED[fault]
    install(state, monkeypatch)
    context = authority.current_context()
    assert context is not None
    scope, error, attempt = _failing_write(host)
    assert sent == expected_sent
    assert _crossed(scope) == expected_crossed
    evidence = scope.evidence()
    assert evidence.primary is YES and retry_safety(evidence)[0] is False
    assert _ledger(context) == expected_ledger
    assert context.execution is not None and context.execution.restriction is not None
    assert error.outcome == attempt == "unknown"


@pytest.mark.parametrize("stop", sorted(_LATER_STOPS))
def test_r5_f_the_unsent_replacement_is_not_dispatched_beside_the_kept_selection_prefix(combo, stop):
    """EM_SETSEL was delivered, then the re-check stopped the
    write. The selection crossed and stays the receipt's applied prefix; the
    replacement never left, so it is a withheld row and no dispatched leg.
    Correcting the dispatch record takes nothing from the prefix."""
    host, edit, value, _, state = combo
    sent = _combo_messages(state)
    state["on_select"] = lambda: (sent.append(0xB1), _LATER_STOPS[stop](edit, value, state))
    context = authority.current_context()
    assert context is not None
    scope, error, attempt = _failing_write(host)
    assert sent == [0xB1]
    assert _crossed(scope) == [_SETSEL] and scope.evidence().primary is YES
    assert _ledger(context) == [("em_setsel sent", authority.APPLIED),
                                (_REPLACE_UNSENT, authority.NOT_APPLIED)]
    receipt = _published(context, error.outcome)["authorization"]
    assert (receipt["applied_prefix"], receipt["retry_safe"]) == ([1], False)
    assert error.outcome == attempt == "unknown"


def test_failed_native_message_is_not_empty_text(monkeypatch):
    monkeypatch.setattr(native, '_USER32', SimpleNamespace(SendMessageTimeoutW=lambda *args: 0))
    with pytest.raises(RuntimeError, match='failed or timed out'):
        native._send(12, 0xE, 0, None, time.monotonic()+1)


@pytest.mark.parametrize('copied,after', [(3, 3), (2, 3), (3, 4)])
def test_native_read_requires_complete_utf16_count(monkeypatch, copied, after):
    def get_class(hwnd, buffer, size):
        buffer.value = 'Scintilla'
        return len(buffer.value)

    monkeypatch.setattr(native, '_USER32', SimpleNamespace(
        GetClassNameW=get_class, IsWindowUnicode=lambda hwnd: True, IsChild=lambda root, child: True,
    ))
    lengths = iter((3, after))

    def send(hwnd, message, count, buffer, deadline):
        if message == 0xE:
            return next(lengths)
        target = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_wchar))
        payload = ctypes.create_unicode_buffer('A\U0001D11E')
        ctypes.memmove(target, payload, ctypes.sizeof(payload))
        return copied

    monkeypatch.setattr(native, '_send', send)
    if copied == after == 3:
        assert native._native_read(12, 11, time.monotonic()+1) == 'A\U0001D11E'
    else:
        with pytest.raises(RuntimeError, match='truncated'):
            native._native_read(12, 11, time.monotonic()+1)


@pytest.fixture
def scintilla(peer, monkeypatch):
    host, control, value, keyboard = peer
    control.ClassName = 'Scintilla'
    control.GetValuePattern = lambda: None
    control.HasKeyboardFocus = False
    state = {'codepage': 65001, 'charset': 1, 'readonly': False,
             'acknowledge': True, 'on_write': lambda: None, 'writes': 0}
    value.contents = 'old first\r\nold second\r\n'

    def get_class(hwnd, buffer, size):
        buffer.value = 'Scintilla'
        return len(buffer.value)

    monkeypatch.setattr(native, '_USER32', SimpleNamespace(
        GetClassNameW=get_class, IsWindowUnicode=lambda hwnd: True,
        IsChild=lambda root, child: True,
    ))
    monkeypatch.setattr(native, '_native_read', lambda *args: value.contents)

    def send(hwnd, message, count, buffer, deadline):
        if message == 2137:  # SCI_GETCODEPAGE
            return state['codepage']
        if message == 2490:  # SCI_STYLEGETCHARACTERSET
            return state['charset']
        if message == 2140:  # SCI_GETREADONLY
            return int(state['readonly'])
        if message != 0xC:
            raise AssertionError(f'unexpected native mutation: {message}')
        state['writes'] += 1
        codec = 'utf-8' if state['codepage'] == 65001 else f"cp{state['codepage'] or 1252}"
        # The real Scintilla WM_SETTEXT handler consumes char*, not wchar_t*.
        value.contents = ctypes.string_at(buffer).decode(codec)
        state['on_write']()
        return int(state['acknowledge'])

    monkeypatch.setattr(native, '_send', send)
    return host, control, value, keyboard, state


def test_scintilla_literal_replace_append_and_clear_without_keyboard(scintilla):
    host, _, value, keyboard, _ = scintilla
    requested = '\talpha\n \tUnicode: café 日本語 𝄞\r\n'
    replaced = host.enter_text(requested, semantic_focus_only=True)
    assert replaced['verified'] and replaced['readback'] == requested
    appended = host.enter_text(' \tend\t', replace=False, semantic_focus_only=True)
    assert appended['verified'] and appended['readback'] == requested + ' \tend\t'
    cleared = host.enter_text('', semantic_focus_only=True)
    assert cleared['verified'] and value.contents == ''
    assert keyboard == []


def test_scintilla_readonly_refuses_even_without_verification(scintilla):
    host, _, value, keyboard, state = scintilla
    original = value.contents
    state['readonly'] = True
    with pytest.raises(InputError) as error:
        host.enter_text('must not arrive', verify=False)
    assert error.value.outcome == 'not_applied'
    assert value.contents == original and state['writes'] == 0 and keyboard == []


@pytest.mark.parametrize('codepage,charset,text', [(0, 0, 'café'), (932, 1, '日本語')])
def test_scintilla_preserves_representable_legacy_document_text(scintilla, codepage, charset, text):
    host, _, _, keyboard, state = scintilla
    state.update(codepage=codepage, charset=charset)
    result = host.enter_text(text, semantic_focus_only=True)
    assert result['verified'] and result['readback'] == text
    assert keyboard == []


@pytest.mark.parametrize('codepage,charset,text', [(0, 0, '𝄞'), (932, 1, '\u301c')])
def test_scintilla_lossy_encoding_refuses_before_mutation(scintilla, codepage, charset, text):
    host, _, value, keyboard, state = scintilla
    original = value.contents
    state.update(codepage=codepage, charset=charset)
    with pytest.raises(InputError) as error:
        host.enter_text(text)
    assert error.value.outcome == 'not_applied'
    assert value.contents == original and state['writes'] == 0 and keyboard == []


@pytest.mark.parametrize('failure', ['no_acknowledgement', 'encoding_changed', 'readback_changed'])
def test_scintilla_uncertain_write_never_replays(scintilla, failure):
    host, _, value, keyboard, state = scintilla
    if failure == 'no_acknowledgement':
        state['acknowledge'] = False
    elif failure == 'encoding_changed':
        state['on_write'] = lambda: state.update(codepage=932)
    else:
        state['on_write'] = lambda: setattr(value, 'contents', 'altered')
    with pytest.raises(InputError) as error:
        host.enter_text('\twrite once', timeout=0.1)
    assert error.value.outcome == 'unknown'
    assert state['writes'] == 1 and keyboard == []


def test_scintilla_native_class_mismatch_refuses_before_mutation(scintilla):
    host, _, value, keyboard, state = scintilla
    original = value.contents
    native._USER32.GetClassNameW = lambda hwnd, buffer, size: 0
    with pytest.raises(InputError) as error:
        host.enter_text('must not arrive', verify=False)
    assert error.value.outcome == 'not_applied'
    assert value.contents == original and state['writes'] == 0 and keyboard == []


@pytest.mark.parametrize('text', ['', 'X', 'XX', 'é𝄞X'])
def test_scintilla_payload_survives_bounded_wide_marshalling(text):
    buffer = native._scintilla_buffer(text, (65001, 0))
    raw = buffer.raw
    terminator = next(i for i in range(0, len(raw) - 1, 2) if raw[i:i+2] == b'\0\0')
    marshalled = raw[:terminator+2]
    assert marshalled.split(b'\0', 1)[0].decode('utf-8') == text


def test_scintilla_encoding_drift_during_preparation_refuses_before_write(scintilla, monkeypatch):
    host, _, value, keyboard, state = scintilla
    original = value.contents
    prepare = native._scintilla_buffer

    def change_encoding(text, encoding):
        payload = prepare(text, encoding)
        state['codepage'] = 932
        return payload

    monkeypatch.setattr(native, '_scintilla_buffer', change_encoding)
    with pytest.raises(InputError) as error:
        host.enter_text('must not arrive')
    assert error.value.outcome == 'not_applied'
    assert value.contents == original and state['writes'] == 0 and keyboard == []


def test_scintilla_append_capacity_refuses_before_write(scintilla, monkeypatch):
    host, _, value, keyboard, state = scintilla
    value.contents = 'abcd'
    monkeypatch.setattr(native, '_MAX_TEXT_UNITS', 6)
    with pytest.raises(InputError) as error:
        host.enter_text('\tXY', replace=False)
    assert error.value.outcome == 'not_applied'
    assert value.contents == 'abcd' and state['writes'] == 0 and keyboard == []


def test_scintilla_provider_value_does_not_replace_document_authority(scintilla):
    host, control, value, _, _ = scintilla
    control.GetValuePattern = lambda: SimpleNamespace(Value='first line only')
    original = value.contents
    result = host.enter_text('\tappend', replace=False, semantic_focus_only=True)
    assert result['verified'] and result['readback'] == original + '\tappend'



def test_rich_edit_multiline_goes_through_one_atomic_native_write(peer, monkeypatch):
    """Notepad 11's editor is a `RichEditD2DPT` owning its own HWND, and its UIA
    `ValuePattern.SetValue` never returns for a multi-line payload: measured
    model-free, 240 chars on one line applies and verifies while 17 chars on two
    hangs inside the provider until the companion stops answering, LF and CRLF
    alike, measured model-free with a write probe. Such a document owns a native
    text window, so the literal WM_SETTEXT transaction is available and atomic -
    one message, one acknowledgement, no keyboard fallback.
    """
    host, control, value, keyboard = peer
    control.ClassName = 'RichEditD2DPT'
    sent = []

    def send(hwnd, message, count, buffer, deadline):
        assert message == 0xC, f'unexpected native mutation: {message}'
        sent.append((hwnd, ctypes.cast(buffer, ctypes.c_wchar_p).value))
        value.contents = sent[-1][1]
        return 1

    monkeypatch.setattr(native, '_send', send)
    result = host.enter_text('first line\nsecond line\n')

    assert result['method'] == 'native_wm_settext'
    assert result['verified'] is True
    assert sent == [(12, 'first line\nsecond line\n')]
    # One write, and never the provider call that hangs, nor the keyboard.
    assert value.writes == keyboard == []


def test_rich_edit_readback_in_its_own_line_separator_still_verifies(peer, monkeypatch):
    """A writable control owns its line-ending convention and may re-encode ours.

    Measured live on Notepad 11: a byte-perfect 231-character CRLF write reads
    back through the provider with lone `\r`, and a CRLF-only tolerance called
    that a failure, spent the whole transaction deadline retrying, and raised
    `unknown`/terminal - a successful mutation reported as an unowned stop
    Content still has to match exactly.
    """
    host, control, value, keyboard = peer
    control.ClassName = 'RichEditD2DPT'

    def send(hwnd, message, count, buffer, deadline):
        written = ctypes.cast(buffer, ctypes.c_wchar_p).value
        # What the real RichEdit stores, and hands back, for a CRLF document.
        value.contents = written.replace('\r\n', '\r')
        return 1

    monkeypatch.setattr(native, '_send', send)
    result = host.enter_text('alpha\r\nbeta\r\n')

    assert result['verified'] is True
    assert result['readback'] == 'alpha\rbeta\r'  # honest, not normalised
    assert value.writes == keyboard == []


def test_a_genuinely_different_readback_is_never_normalised_into_success(peer, monkeypatch):
    host, control, value, keyboard = peer
    control.ClassName = 'RichEditD2DPT'
    monkeypatch.setattr(native, '_send',
                        lambda *a: (value.__setattr__('contents', 'alpha\rGAMMA\r'), 1)[1])
    with pytest.raises(InputError) as error:
        host.enter_text('alpha\r\nbeta\r\n', timeout=0.2)
    assert error.value.outcome == 'unknown'


def test_rich_edit_single_line_keeps_the_proven_provider_write(peer):
    """The new route is multi-line only: single-line SetValue is proven live on
    the host and must stay byte-identical."""
    host, control, value, _ = peer
    control.ClassName = 'RichEditD2DPT'

    result = host.enter_text('one line only')

    assert result['method'] == 'value_pattern'
    assert value.writes == ['one line only']


# ── Atomic writers: dispatched only once the write is invoked ──────────────
#
# Scintilla WM_SETTEXT, rich multi-line WM_SETTEXT and ValuePattern.SetValue
# are each ONE primitive behind ONE guarded leg. Their dispatch facts - the
# transaction's own `dispatched` flag and the request-scope mark - are set
# where that leg crosses into its primitive, never ahead of the guard
# (``src.platform.dispatch_scope``: marked AT INVOCATION). A refused write is
# a clean miss nothing reports as possibly applied; a write that was entered
# stays dispatched and uncertain whatever it then answered.

_TEXT = "first\nsecond"  # multi-line, so the rich document takes its WM_SETTEXT route
_REFUSED = "must not\narrive"  # a text neither refusing grant admits

#: route -> (crossed leg, acknowledged effect detail, unresolved effect detail, result method)
_ATOMIC = {
    "scintilla": ("win32.WM_SETTEXT", "wm_settext acknowledged",
                  "win32.WM_SETTEXT:native document replace", "native_wm_settext"),
    "rich_multiline": ("win32.WM_SETTEXT", "wm_settext acknowledged",
                       "win32.WM_SETTEXT:rich multi-line replace", "native_wm_settext"),
    "value_pattern": ("uia.ValuePattern.SetValue", "value_pattern_set",
                      "uia.ValuePattern.SetValue:enter_text", "value_pattern"),
}


def _rich_document(value):
    """A RichEdit document window: WM_SETTEXT replaces its text and answers 1."""
    def deliver(hwnd, message, count, buffer, deadline):
        assert message == 0xC, f"unexpected native mutation: {message}"
        value.contents = ctypes.wstring_at(buffer)
        return 1
    return deliver


@pytest.fixture(params=sorted(_ATOMIC))
def atomic(request, peer, monkeypatch):
    """One atomic writer route with its requested-write primitive observed:
    ``entered`` counts calls into it, ``landed`` the writes that reached the
    document. ``fault`` makes it fail before writing (``before_write``) or
    lose its reply after writing (``after_write``)."""
    host, control, value, keyboard = peer
    leg, acknowledged, unresolved, method = _ATOMIC[request.param]
    writer = SimpleNamespace(host=host, control=control, value=value, keyboard=keyboard, leg=leg,
                             acknowledged=acknowledged, unresolved=unresolved, method=method,
                             fault=None, entered=0, landed=0)

    def primitive(write):
        writer.entered += 1
        if writer.fault == "before_write":
            raise RuntimeError("the write primitive failed before writing")
        answer = write()
        writer.landed += 1
        if writer.fault == "after_write":
            raise RuntimeError("the write landed and its reply was lost")
        return answer

    if request.param == "value_pattern":
        set_value = value.SetValue
        value.SetValue = lambda text: primitive(lambda: set_value(text))
        value.contents = "old\n"
        return writer
    if request.param == "scintilla":
        request.getfixturevalue("scintilla")
        deliver = native._send
    else:
        control.ClassName = "RichEditD2DPT"
        value.contents = "old\n"
        deliver = _rich_document(value)

    def send(hwnd, message, count, buffer, deadline):
        if message != 0xC:  # Scintilla's read-only encoding probes
            return deliver(hwnd, message, count, buffer, deadline)
        return primitive(lambda: deliver(hwnd, message, count, buffer, deadline))

    monkeypatch.setattr(native, "_send", send)
    return writer


def _dispatched_flag(error):
    """The transaction's own dispatch flag as ``enter_text`` raised: the local
    its failure verdict is drawn from (``unknown`` if set, else ``not_applied``)."""
    flags = [frame.f_locals["dispatched"] for frame, _ in traceback.walk_tb(error.__traceback__)
             if frame.f_code is native.enter_text.__code__]
    assert len(flags) == 1
    return flags[0]


def _owned(scope, since=0):
    """The legs the request scope says were invoked, with their owner."""
    return [(leg["method"], leg["dispatched"], leg["ownership"]) for leg in scope.provenance(since=since)]


def _atomic_write(host, text, **options):
    """One enter_text in a fresh request scope: the scope and the result."""
    scope, token = begin_request_scope()
    try:
        return scope, host.enter_text(text, semantic_focus_only=True, **options)
    finally:
        end_request_scope(token)


@pytest.mark.parametrize("refusal", sorted(_NO_SELECTION))
def test_atomic_write_refused_by_its_guard_was_never_dispatched(atomic, refusal):
    """The guard refuses the write before its primitive is entered. Nothing
    was invoked and nothing may say otherwise: the transaction's flag, the
    request scope, the act attempt, the sink envelope and the agent surface
    all read a clean refusal, and the receipt publishes no uncertainty over
    an empty ledger. Clean is not a licence: the envelope still demands a
    fresh admission."""
    w = atomic
    before = w.value.contents
    request, code = _NO_SELECTION[refusal]
    with best_effort_operation("act", request=request) as context:
        scope, error, attempt = _failing_write(w.host, _REFUSED)
        assert context.execution is not None and context.execution.restriction is None
        assert _ledger(context) == []
        published = _published(context, error.outcome)
    assert error.__cause__.code == code
    assert (w.entered, w.landed, w.value.contents) == (0, 0, before)
    assert _dispatched_flag(error) is False
    assert _crossed(scope) == [] and scope.peek_marks() == (0, 0)
    evidence = scope.evidence()
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert error.outcome == attempt == "not_applied"
    envelope = sink_refusal_envelope(error.__cause__, dispatched=evidence.dispatched)
    assert (envelope["outcome"], envelope["refusal"]["retryable"]) == ("not_applied", False)
    assert _never_dispatched({"execution": evidence.to_dict()}) is True
    receipt = published["authorization"]
    assert published["outcome"] == "not_applied"
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    assert w.keyboard == []


_ENTERED = {"before_write": 0, "after_write": 1}  # fault -> writes that landed


@pytest.mark.parametrize("fault", sorted(_ENTERED))
def test_atomic_write_that_was_entered_stays_dispatched_and_uncertain(atomic, fault):
    """Past the guard the write is invoked, whatever its primitive then does:
    failing before it writes or writing and losing the reply, the leg is
    dispatched, the effect may have applied, the operation is latched,
    nothing reads as a clean or retryable miss - and nothing replays it."""
    w = atomic
    w.fault = fault
    context = authority.current_context()
    assert context is not None and context.execution is not None
    scope, error, attempt = _failing_write(w.host, _TEXT)
    assert (w.entered, w.landed) == (1, _ENTERED[fault])
    assert _dispatched_flag(error) is True
    assert _crossed(scope) == [(w.leg, YES)] and scope.peek_marks() == (1, 0)
    evidence = scope.evidence()
    assert evidence.primary is YES and retry_safety(evidence)[0] is False
    assert _never_dispatched({"execution": evidence.to_dict()}) is False
    assert _ledger(context) == [(w.unresolved, authority.MAY_HAVE_APPLIED)]
    assert context.execution.restriction is not None
    assert error.outcome == attempt == "unknown"
    published = _published(context, error.outcome)
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert (receipt["uncertainty"]["effects"], receipt["retry_safe"]) == ([1], False)
    assert w.keyboard == []


@pytest.mark.parametrize("replace", [True, False], ids=["replace", "append"])
def test_atomic_acknowledged_write_crosses_once_with_its_material(atomic, replace):
    """Success is unchanged: one primitive, one dispatched leg, one mark and
    one applied value effect carrying exactly the text written, verified by
    readback - nothing duplicated by where the facts are recorded."""
    w = atomic
    written = _TEXT if replace else w.value.contents + _TEXT
    context = authority.current_context()
    assert context is not None and context.execution is not None
    scope, result = _atomic_write(w.host, _TEXT, replace=replace)
    assert (result["method"], result["verified"], result["readback"]) == (w.method, True, written)
    assert (w.entered, w.landed, w.value.contents) == (1, 1, written)
    assert _owned(scope) == [(w.leg, YES, PRIMARY)]
    assert (scope.peek_marks(PRIMARY), scope.peek_marks(AUXILIARY)) == ((1, 0), (0, 0))
    assert [(e.detail, e.kind, e.role, e.outcome, e.material) for e in context.execution.effects] == [
        (w.acknowledged, authority.UIA_VALUE, authority.PRIMARY, authority.APPLIED, {"text": written})]
    assert context.execution.restriction is None
    receipt = _published(context, "applied")["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"]) == (
        authority.APPLIED, [1], None)
    assert receipt["requested_mutation_applied"] is True
    assert w.keyboard == []


def test_atomic_write_under_an_auxiliary_owner_crosses_as_auxiliary(atomic):
    """Ownership is the caller's: inside an auxiliary scope the crossing and
    its mark are AUXILIARY, while the grant - not the scope - still selects
    the effect's role."""
    w = atomic
    context = authority.current_context()
    assert context is not None and context.execution is not None
    with auxiliary_scope():
        scope, result = _atomic_write(w.host, _TEXT)
    assert result["verified"] and (w.entered, w.landed) == (1, 1)
    assert _owned(scope) == [(w.leg, YES, AUXILIARY)]
    assert (scope.peek_marks(AUXILIARY), scope.peek_marks(PRIMARY)) == ((1, 0), (0, 0))
    assert [e.role for e in context.execution.effects] == [authority.PRIMARY]


def test_atomic_write_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(atomic):
    """A refused write invoked nothing, so even an auxiliary caller has no
    activity to answer for: no auxiliary mark, and no revalidation demanded
    over a desktop nothing touched."""
    w = atomic
    request, code = _NO_SELECTION["text_not_admitted"]
    with best_effort_operation("act", request=request), auxiliary_scope():
        scope, error, attempt = _failing_write(w.host, _REFUSED)
    assert error.__cause__.code == code and w.entered == 0
    assert _dispatched_flag(error) is False
    assert _owned(scope) == [] and scope.peek_marks() == (0, 0)
    evidence = scope.evidence()
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert error.outcome == attempt == "not_applied"


def _activation(fault=None):
    """Preparation the operation really performed before the write: one
    auxiliary window activation through the shared guarded leg - applied on
    return, or left may_have_applied (the operation latched) by a raise."""
    with auxiliary_scope(), native._helpers._guarded_leg("win32.SetForegroundWindow",
                                                         detail="prepare the text target"):
        if fault is not None:
            raise RuntimeError(fault)


def _earlier_auxiliary_applied(writer):
    _activation()


def _earlier_auxiliary_uncertain(writer):
    with pytest.raises(RuntimeError):
        _activation("activation reply lost")


def _earlier_primary_applied(writer):
    assert writer.host.enter_text(_TEXT, semantic_focus_only=True)["verified"]


#: earlier activity -> (how, its effect outcome, latched, retry blockers it leaves)
_EARLIER = {
    "auxiliary_applied": (_earlier_auxiliary_applied, authority.APPLIED, False,
                          ["revalidate_target_after_auxiliary_activity"]),
    "auxiliary_uncertain": (_earlier_auxiliary_uncertain, authority.MAY_HAVE_APPLIED, True,
                            ["revalidate_target_after_auxiliary_activity"]),
    "primary_applied": (_earlier_primary_applied, authority.APPLIED, False,
                        ["requested_mutation_effect_unmeasured"]),
}


@pytest.mark.parametrize("earlier", sorted(_EARLIER))
def test_atomic_refusal_after_earlier_activity_keeps_that_activity(atomic, earlier):
    """A write refused after the operation already acted is a clean miss for
    its own slice only. What came before - an auxiliary activation, applied
    or unresolved, or an earlier applied write - keeps its effect row, its
    latch and its retry blockers: the operation stays partial or uncertain,
    never clean, and auxiliary activity still demands the target be
    revalidated."""
    w = atomic
    prepare, outcome, latched, blockers = _EARLIER[earlier]
    request = {"action": {"type": "enter_text", "text": _TEXT}}
    with best_effort_operation("act", request=request) as context:
        scope, token = begin_request_scope()
        try:
            prepare(w)
            landed, before, baseline = w.landed, _ledger(context), len(scope)
            with pytest.raises(InputError) as raised:
                w.host.enter_text(_REFUSED, semantic_focus_only=True)
            error = raised.value
            attempt = _classify_failure_outcome(error, None, action_type="enter_text",
                                                handler_started=True, scope_baseline=baseline)
            mine, everything = scope.evidence(since=baseline), scope.evidence()
            marks, legs = scope.peek_marks(since=baseline), _owned(scope, since=baseline)
        finally:
            end_request_scope(token)
        assert context.execution is not None
        ledger, restriction = _ledger(context), context.execution.restriction
        published = _published(context, error.outcome)
    # This write: never entered, never dispatched - a clean miss of its own.
    assert w.landed == landed and _dispatched_flag(error) is False
    assert (legs, marks, mine.primary, mine.auxiliary) == ([], (0, 0), NO, NO)
    assert error.outcome == attempt == "not_applied"
    # What came before: kept exactly, and still deciding the operation.
    assert ledger == before and [effect for _, effect in ledger] == [outcome]
    assert (restriction is not None) is latched
    assert everything.dispatched is YES and retry_safety(everything) == (False, blockers)
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert (receipt["applied_prefix"], receipt["uncertainty"]["effects"], receipt["retry_safe"]) == (
        [1], [1], False)


def test_atomic_target_that_changed_before_the_write_is_refused_undispatched(atomic, monkeypatch):
    """The write re-proves its target after preparing its payload and before
    the guard. A target that changed in between is refused there: nothing
    entered, nothing dispatched, a clean miss."""
    w = atomic
    derive = authority.derive_material

    def target_replaced_while_preparing(*args, **kwargs):
        w.control.runtime_id = (42, 99)
        return derive(*args, **kwargs)

    monkeypatch.setattr(authority, "derive_material", target_replaced_while_preparing)
    context = authority.current_context()
    assert context is not None and context.execution is not None
    scope, token = begin_request_scope()
    try:
        with pytest.raises(InputError) as raised:
            w.host.enter_text(_TEXT, replace=False, semantic_focus_only=True)
    finally:
        end_request_scope(token)
    error = raised.value
    assert "identity changed" in str(error.__cause__)
    assert (w.entered, w.landed) == (0, 0) and _dispatched_flag(error) is False
    assert _crossed(scope) == [] and scope.peek_marks() == (0, 0)
    assert error.outcome == "not_applied" and _ledger(context) == []


# ── Keyboard tier: the focus preparation is dispatched only once invoked ───
#
# A TextPattern-only control (no ValuePattern, not Scintilla) is written by
# the keyboard tier, which first moves UIA focus to it through one guarded
# ``uia.SetFocus`` leg. That focus is dispatched when its admitted invocation
# is entered (``src.platform.dispatch_scope``: marked AT INVOCATION): a guard
# refusal never reached the provider and leaves nothing in the request scope,
# while a focus that was entered keeps its YES - its unresolved effect, and
# the latch that stops the rest of the tier - whatever it then answered.
# Each case runs an explicit ``enter_text`` action through the executor into
# the real ``WinBackend``; only the UIA control objects, pyautogui, clip.exe,
# the OS process-ownership / foreground reads and the display model stand in.
# ``admissions`` observes, without changing it, every effect admission the
# tier's sinks ask for, in order. The scope is also read at focus egress -
# the first HasKeyboardFocus read after SetFocus was entered - so the focus
# leg's own record is seen apart from whatever the rest of the tier adds.

_KB_TEXT = "hello"
_KB_FOCUS = "uia.SetFocus"
_KB_FOCUS_ROW = "uia.SetFocus:enter_text keyboard tier"
_KB_SELECT_ALL = (authority.KEYBOARD_KEY, "pyautogui.hotkey:enter_text select all")
_KB_CLIPBOARD = (authority.CLIPBOARD_WRITE, "clip.exe")
_KB_CLICK = (authority.POINTER_BUTTON, "pyautogui.click:click_at")
_KB_BOUNDS = SimpleNamespace(left=10, top=20, right=110, bottom=70)  # centre (60, 45)
_KB_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_KB_ADMITTED = "admitted"
_KB_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)


def _kb_state(since: int) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    the scoped evidence - beside the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"]) for leg in scope.provenance(since=since)],
        evidence=scope.evidence(since=since),
        ledger=[(e.detail, e.role, e.outcome) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


class _KbDocument:
    """A UIA document exposing a TextPattern and no ValuePattern, so
    ``enter_text`` reaches its keyboard tier. ``SetFocus`` is the provider:
    ``entered`` counts calls into it, ``lands`` decides whether focus moves,
    ``fault`` fails it before focus moves or loses its reply after."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w
        self.Name = ""
        self.AutomationId = "Doc"
        self.ControlTypeName = "DocumentControl"
        self.ClassName = "RichDocument"
        self.IsEnabled = True
        self.IsOffscreen = False
        self.ProcessId = 42
        self.NativeWindowHandle = 0
        self.focused = False

    def GetRuntimeId(self) -> Any:
        return [42, 7]

    def GetChildren(self) -> Any:
        return []

    def GetValuePattern(self) -> Any:
        return None

    def GetTextPattern(self) -> Any:
        return SimpleNamespace(DocumentRange=SimpleNamespace(GetText=lambda limit: "old"))

    @property
    def BoundingRectangle(self) -> Any:
        return _KB_BOUNDS

    @property
    def HasKeyboardFocus(self) -> bool:
        w = self._w
        if w.entered > w.entered_before and w.egress is None:
            w.egress = _kb_state(w.since)
        return self.focused

    def SetFocus(self) -> None:
        w = self._w
        w.entered += 1
        if w.fault == "before_focus_moved":
            raise RuntimeError("SetFocus failed before focus moved")
        self.focused = w.lands
        if w.fault == "focus_moved_reply_lost":
            raise RuntimeError("focus moved and the SetFocus reply was lost")


class _KbValue:
    """A ValuePattern provider, for an earlier applied write in the same request."""

    IsReadOnly = False

    def __init__(self) -> None:
        self.Value = "old"
        self.writes: list[str] = []

    def SetValue(self, text: str) -> None:
        self.writes.append(text)
        self.Value = text


class _KbEditor(_KbDocument):
    """An edit control backed by ``_KbValue``: the atomic ValuePattern route."""

    def __init__(self, w: SimpleNamespace) -> None:
        super().__init__(w)
        self.AutomationId = "Value"
        self.ControlTypeName = "EditControl"
        self.ClassName = "Edit"

    def GetRuntimeId(self) -> Any:
        return [42, 8]

    def GetValuePattern(self) -> Any:
        return self._w.value


def _kb_window(w: SimpleNamespace) -> SimpleNamespace:
    children = [w.document, _KbEditor(w)]
    return SimpleNamespace(
        Name="Editor", AutomationId="", ControlTypeName="WindowControl", ClassName="Window",
        IsEnabled=True, IsOffscreen=False, ProcessId=42, NativeWindowHandle=11,
        GetRuntimeId=lambda: [42, 11], GetChildren=lambda: list(children),
        BoundingRectangle=SimpleNamespace(left=0, top=0, right=200, bottom=200),
    )


def _kb_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The provider/OS seams, recording what would have reached the desktop."""
    w = SimpleNamespace(entered=0, entered_before=0, lands=True, fault=None, egress=None, since=0,
                        primitives=[], clipboard=[], coordinate_checks=[],
                        admissions=[], raised=[], value=_KbValue(),
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    w.document = _KbDocument(w)
    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        moveTo=lambda *a, **k: w.primitives.append(("moveTo",)),
        click=lambda *, x, y, **k: w.primitives.append(("click", x, y)),
        hotkey=lambda *keys: w.primitives.append(("hotkey", *keys)),
        press=lambda key: w.primitives.append(("press", key)),
        typewrite=lambda text, **k: w.primitives.append(("typewrite", text)),
    ))
    real_run = subprocess.run

    def run(args: Any, *rest: Any, **kwargs: Any) -> Any:
        if list(args)[:1] != ["clip.exe"]:
            return real_run(args, *rest, **kwargs)
        w.clipboard.append((list(args), kwargs.get("input")))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(native, "_native_pid", lambda hwnd: 42)
    monkeypatch.setattr(native._helpers, "_native_foreground_window", lambda: 11)
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if kwargs.get("record", True):
            row = [kind, kwargs.get("detail", ""), _KB_ADMITTED]
            w.admissions.append(row)
            try:
                return require(kind, **kwargs)
            except AuthorityRefusedError as refused:
                row[2] = refused.code
                raise
            except InputError:
                row[2] = _KB_RESTRICTED
                raise
        return require(kind, **kwargs)

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _kb_attach(w: SimpleNamespace, backend: WinBackend) -> None:
    """Attach the window, and keep what ``enter_text`` raised to the executor."""
    backend._window = _kb_window(w)

    # A display model that cannot be read: the shipped coordinate preflight
    # then refuses a coordinate click before any pointer input, unless a case
    # admits coordinates through the session's validator.
    backend._capture_broker = SimpleNamespace(refresh_display_model=lambda: None, display_model=None,
                                              close=lambda: None)
    enter_text = backend.enter_text

    def keeping_what_it_raised(*args: Any, **kwargs: Any) -> Any:
        try:
            return enter_text(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    backend.enter_text = keeping_what_it_raised


@pytest.fixture
def keyboard_tier(tmp_path, monkeypatch):
    """An explicit ``enter_text`` route into the keyboard tier: the executor
    over a real WinBackend whose attached window holds the document."""
    w = _kb_world(tmp_path, monkeypatch)
    w.backend = WinBackend()
    _kb_attach(w, w.backend)
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _kb_admit_coordinates(w: SimpleNamespace) -> None:
    """The session's coordinate validator admits the fresh bbox centre."""
    def validator(*, action: str, points: Any, capture: Any) -> Dict[str, Any]:
        w.coordinate_checks.append((action, [dict(point) for point in points]))
        return {"display_generation": 1, "topology_fingerprint": "test", "qualified": False}

    w.backend.set_coordinate_authority_validator(validator)


def _kb_enter(w: SimpleNamespace, text: str, *, owner: Any = None, target: str = "Doc",
              semantic_focus_only: bool = False) -> SimpleNamespace:
    """One explicit ``enter_text`` action, validated and run by the executor as
    the session hands it over, inside the current request scope: its verdict
    (the trace entry), what ``enter_text`` raised, the admissions its sinks
    asked for, and the scope's slice after it."""
    step: Dict[str, Any] = {"type": "enter_text", "automation_id": target, "text": text}
    if semantic_focus_only:
        step["semantic_focus_only"] = True
    action = validate_script({"actions": [step]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.egress, w.entered_before, w.raised = len(scope), None, w.entered, []
    asked = len(w.admissions)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(action, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[-1] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], after=_kb_state(w.since))


def _kb_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_enter_text.__code__: "Executor._act_enter_text",
             WinBackend.enter_text.__code__: "WinBackend.enter_text",
             native.enter_text.__code__: "text.enter_text"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


_KB_ROUTE = ["Executor._run_one", "Executor._act_enter_text", "WinBackend.enter_text", "text.enter_text"]


def _kb_publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> Dict[str, Any]:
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


@contextlib.contextmanager
def _kb_request() -> Any:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


def _kb_operation(operation: Any, request: Any) -> Any:
    return best_effort_operation(operation, request=request) if operation is not None else contextlib.nullcontext()


def _kb_act(text: str = _KB_TEXT) -> Dict[str, Any]:
    return {"action": {"type": "enter_text", "automation_id": "Doc", "text": text}}


@contextlib.contextmanager
def _kb_broad(text: str = _KB_TEXT) -> Any:
    """The shipped ``fill_form`` grant: it lists ``uia.focus`` and, with their
    material, every later leg of the keyboard tier - so after an entered
    focus nothing but the operation's latch can refuse them."""
    with best_effort_operation("fill_form", request={"fields": {"Doc": text}}) as context:
        for kind, material in ((authority.UIA_FOCUS, None), (authority.POINTER_BUTTON, None),
                               (authority.KEYBOARD_KEY, {"key": "ctrl+a"}),
                               (authority.KEYBOARD_KEY, {"key": "backspace"}),
                               (authority.KEYBOARD_KEY, {"key": "ctrl+v"}),
                               (authority.KEYBOARD_TEXT, {"text": text}),
                               (authority.CLIPBOARD_WRITE, {"text": text})):
            authority.check_effect(kind, material=material)
        yield context


#: refusal -> (operation, request, the code the focus guard answers)
_KB_REFUSALS = {
    "act_enter_text_grant": ("act", _kb_act(), authority.AUTHORITY_EFFECT_UNLISTED),
    "type_grant": ("type", {"query": {"automation_id": "Doc"}, "text": _KB_TEXT}, authority.AUTHORITY_EFFECT_UNLISTED),
    "no_operation_grant": (None, None, authority.AUTHORITY_MISSING),
}


@pytest.mark.parametrize("refusal", sorted(_KB_REFUSALS))
def test_keyboard_focus_refused_by_its_guard_is_never_dispatched(keyboard_tier, refusal):
    """The guard refuses the focus before SetFocus is entered - the shipped
    enter_text and type grants list no ``uia.focus``, and outside an
    operation there is no grant at all. Nothing was invoked, so the request
    scope holds no mark and no leg for it, and every consumer reads the
    clean refusal it is: the executor's verdict, the published execution
    facts, the agent surface, the journal and the receipt. Clean is not a
    licence to replay: the envelope still demands fresh admission, and the
    spent grant refuses re-entry."""
    w = keyboard_tier
    operation, request, code = _KB_REFUSALS[refusal]
    with _kb_operation(operation, request) as context:
        with pytest.raises(AuthorityRefusedError) as guard:
            authority.check_effect(authority.UIA_FOCUS)
        assert guard.value.code == code
        with _kb_request() as scope:
            run = _kb_enter(w, _KB_TEXT)
            evidence = scope.evidence()
        published = _kb_publish(w, run, context, scope)
    # Refused at the guard: nothing reached the provider or the seat.
    assert (w.entered, w.document.focused, w.egress) == (0, False, None)
    assert w.primitives == [] and w.clipboard == []
    assert (run.entry["input"], w.coordinate_checks) == (None, [])
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, code)]
    error = run.error
    assert isinstance(error, InputError) and _kb_route(error) == _KB_ROUTE
    assert isinstance(error.__cause__, AuthorityRefusedError) and error.__cause__.code == code
    assert _dispatched_flag(error) is False and error.outcome == "not_applied"
    # The request scope: nothing of this focus.
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_KB_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    envelope = sink_refusal_envelope(error.__cause__, dispatched=evidence.dispatched)
    assert (envelope["outcome"], envelope["refusal"]["retryable"]) == ("not_applied", False)
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    if context is not None:
        receipt = published["authorization"]
        assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
        assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


class _KbSessionBackend(WinBackend):
    """The real Windows backend under a real session. Only what the session
    reads around an action stands in: the window identity, the screenshot
    and the tree snapshot."""

    window_id = "11"

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return {"controls": [{"automation_id": "Doc", "name": "", "role": "document",
                              "bbox": {"left": 10, "top": 20, "width": 100, "height": 50}}]}


def test_keyboard_focus_refused_through_a_session_act(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits enter_text (a grant without
    ``uia.focus``), the attempt runs the executor into the backend, and the
    response, the published execution facts, the receipt and the journal
    all read a refusal that touched nothing."""
    w = _kb_world(tmp_path, monkeypatch)
    backend = _KbSessionBackend()
    _kb_attach(w, backend)
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    try:
        response = session.process({"command": "act", "mode": "best_effort", "observe": False,
                                    "action": {"type": "enter_text", "automation_id": "Doc", "text": _KB_TEXT}})
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    assert (w.entered, w.primitives, w.clipboard) == (0, [], [])
    assert [row[0] for row in w.admissions] == [authority.UIA_FOCUS]
    assert w.raised and _kb_route(w.raised[-1]) == _KB_ROUTE
    receipt, execution = response["authorization"], response["execution"]
    assert (response["outcome"], certainty) == ("not_applied", ["not_applied"])
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["retry_safe"] is True and execution.get("retry_blocked_by") is None
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False


def test_keyboard_focus_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(keyboard_tier):
    """A refused focus invoked nothing, so even an auxiliary caller has no
    activity to answer for: no auxiliary mark, and no revalidation demanded
    over a desktop nothing touched."""
    w = keyboard_tier
    with best_effort_operation("act", request=_kb_act()) as context:
        with _kb_request() as scope:
            run = _kb_enter(w, _KB_TEXT, owner=AUXILIARY)
        published = _kb_publish(w, run, context, scope)
    assert (w.entered, w.primitives) == (0, [])
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, authority.AUTHORITY_EFFECT_UNLISTED)]
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_KB_NOTHING, [], [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert retry_safety(run.after.evidence) == (True, [])
    assert run.entry["outcome"] == "not_applied"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True


#: branch -> (text, the admission the tier asks for after the focus, the
#: select-all pair's local flag when the tier raised, marks it added)
_KB_BRANCHES = {
    "ascii": (_KB_TEXT, _KB_SELECT_ALL, True, 1),
    "empty": ("", _KB_SELECT_ALL, True, 1),
    "unicode": ("wörld", _KB_CLIPBOARD, False, 0),
}


@pytest.mark.parametrize("branch", sorted(_KB_BRANCHES))
def test_keyboard_focus_entered_and_returned_stays_dispatched_uncertain_and_latched(keyboard_tier, branch):
    """Under a grant that lists the focus, SetFocus is entered and returns -
    and focus lands. Its reply is never interpreted, so at focus egress the
    leg and its mark stand, the focus effect may have applied (never
    `applied`) and the operation is latched. The tier then asks for its next
    leg - clip.exe before select-all for non-ASCII text, select-all first
    otherwise - and the latch, the only thing the grant leaves to refuse it,
    does: no clipboard, no key. The select-all pair's own local flag and
    mark (a separate residual) are exactly as shipped."""
    w = keyboard_tier
    text, (kind, detail), local, later_marks = _KB_BRANCHES[branch]
    with _kb_broad(text) as context:
        with _kb_request() as scope:
            run = _kb_enter(w, text)
        assert context.execution is not None
        focus = context.execution.effects[0]
        published = _kb_publish(w, run, context, scope)
    # The reply was never interpreted - focus landing is not an acknowledgement.
    assert (focus.kind, focus.outcome, focus.cause) == (
        authority.UIA_FOCUS, authority.MAY_HAVE_APPLIED, "provider_reply_not_interpreted")
    assert (w.entered, w.document.focused) == (1, True)
    egress = w.egress
    assert egress is not None
    assert egress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert egress.legs == [(_KB_FOCUS, YES, PRIMARY)] and egress.evidence.primary is YES
    assert egress.ledger == [(_KB_FOCUS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)] and egress.latched
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, _KB_ADMITTED), (kind, detail, _KB_RESTRICTED)]
    assert w.primitives == [] and w.clipboard == []
    assert (run.entry["input"], w.coordinate_checks) == (None, [])
    assert _kb_route(run.error) == _KB_ROUTE and _dispatched_flag(run.error) is local
    assert run.after.marks == {PRIMARY: (1 + later_marks, 0), AUXILIARY: (0, 0)}
    assert (run.after.legs, run.after.ledger, run.after.latched) == (egress.legs, egress.ledger, True)
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["journal_certainty"] == "unknown"
    assert (receipt["uncertainty"]["effects"], receipt["retry_safe"]) == ([1], False)


_KB_FAULTS = {"before_focus_moved": False, "focus_moved_reply_lost": True}  # fault -> focus moved


@pytest.mark.parametrize("fault", sorted(_KB_FAULTS))
def test_keyboard_focus_entered_then_failed_stays_dispatched_and_uncertain(keyboard_tier, fault):
    """Past the guard SetFocus is invoked, whatever the provider then does:
    failing before focus moved, or moving it and losing the reply, the leg
    and its mark stand, the focus may have applied and the operation is
    latched. Nothing reads it as a clean or retryable miss, and nothing
    after it - no click, no key - is attempted."""
    w = keyboard_tier
    w.fault = fault
    with _kb_broad() as context:
        with _kb_request() as scope:
            run = _kb_enter(w, _KB_TEXT)
        published = _kb_publish(w, run, context, scope)
    assert (w.entered, w.document.focused) == (1, _KB_FAULTS[fault])
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, _KB_ADMITTED)]
    assert w.primitives == [] and w.clipboard == []
    assert (run.entry["input"], w.coordinate_checks) == (None, [])
    assert _kb_route(run.error) == _KB_ROUTE and str(run.error.__cause__).startswith(
        "SetFocus failed" if fault == "before_focus_moved" else "focus moved")
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.legs == [(_KB_FOCUS, YES, PRIMARY)] and run.after.evidence.primary is YES
    assert run.after.ledger == [(_KB_FOCUS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)]
    assert run.after.latched and retry_safety(run.after.evidence)[0] is False
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["journal_certainty"] == "unknown"
    assert (receipt["uncertainty"]["effects"], receipt["retry_safe"]) == ([1], False)


def test_keyboard_focus_under_an_auxiliary_owner_crosses_as_auxiliary(keyboard_tier):
    """Ownership is the caller's: inside an auxiliary scope the focus leg and
    its mark are AUXILIARY, while the grant - not the scope - still selects
    the effect's role."""
    w = keyboard_tier
    with _kb_broad():
        with _kb_request():
            run = _kb_enter(w, _KB_TEXT, owner=AUXILIARY)
    assert w.entered == 1 and w.primitives == [] and run.entry["outcome"] != "applied"
    egress = w.egress
    assert egress is not None
    assert egress.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert egress.legs == [(_KB_FOCUS, YES, AUXILIARY)]
    assert (egress.evidence.primary, egress.evidence.auxiliary) == (NO, YES)
    assert egress.ledger == [(_KB_FOCUS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)] and egress.latched


def _kb_earlier_primary_applied(w: SimpleNamespace) -> None:
    """An earlier enter_text of the same request, written and verified
    through the editor's ValuePattern."""
    run = _kb_enter(w, _KB_TEXT, target="Value")
    assert run.ok and run.entry["outcome"] == "applied" and w.value.writes == [_KB_TEXT]


def _kb_earlier_auxiliary_uncertain(w: SimpleNamespace) -> None:
    with pytest.raises(RuntimeError):
        _activation("activation reply lost")


#: earlier activity -> (how, its effect outcome, latched, retry blockers it leaves)
_KB_EARLIER = {
    "auxiliary_applied": (lambda w: _activation(), authority.APPLIED, False,
                          ["revalidate_target_after_auxiliary_activity"]),
    "auxiliary_uncertain": (_kb_earlier_auxiliary_uncertain, authority.MAY_HAVE_APPLIED, True,
                            ["revalidate_target_after_auxiliary_activity"]),
    "primary_applied": (_kb_earlier_primary_applied, authority.APPLIED, False,
                        ["requested_mutation_effect_unmeasured"]),
}


@pytest.mark.parametrize("earlier", sorted(_KB_EARLIER))
def test_keyboard_focus_refusal_after_earlier_activity_keeps_that_activity(keyboard_tier, earlier):
    """A focus refused after the operation already acted is a clean miss for
    its own slice only. What came before - an auxiliary activation, applied
    or unresolved, or an earlier applied write - keeps its marks, legs,
    effect row, latch and retry blockers: the request stays partial or
    uncertain, never clean."""
    w = keyboard_tier
    prepare, outcome, latched, blockers = _KB_EARLIER[earlier]
    with best_effort_operation("act", request=_kb_act()) as context:
        with _kb_request() as scope:
            prepare(w)
            before = _kb_state(0)
            run = _kb_enter(w, _KB_TEXT)
            whole = _kb_state(0)
        published = _kb_publish(w, run, context, scope)
    # This focus: never entered, never dispatched - a clean miss of its own.
    assert w.entered == 0 and w.primitives == [] and w.clipboard == []
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, authority.AUTHORITY_EFFECT_UNLISTED)]
    assert (run.after.marks, run.after.legs) == (_KB_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert _dispatched_flag(run.error) is False and run.entry["outcome"] == "not_applied"
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [effect for _, _, effect in whole.ledger] == [outcome] and whole.latched is latched
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and receipt["retry_safe"] is False
    assert (receipt["applied_prefix"], receipt["uncertainty"]["effects"]) == ([1], [1])


def _kb_latched_by_auxiliary(w: SimpleNamespace) -> None:
    _kb_earlier_auxiliary_uncertain(w)


def _kb_latched_by_an_earlier_focus(w: SimpleNamespace) -> None:
    """An earlier enter_text of the same request entered SetFocus: its focus
    is unresolved and the tier stopped at the latch."""
    run = _kb_enter(w, _KB_TEXT)
    assert w.entered == 1 and run.entry["outcome"] == "unknown" and w.primitives == []


#: what latched the operation -> the effect rows it left
_KB_LATCHED = {
    "auxiliary_uncertain": (_kb_latched_by_auxiliary, [authority.MAY_HAVE_APPLIED]),
    "earlier_focus_entered": (_kb_latched_by_an_earlier_focus, [authority.MAY_HAVE_APPLIED]),
}


@pytest.mark.parametrize("latch", sorted(_KB_LATCHED))
def test_keyboard_focus_refused_by_the_operations_latch_adds_no_dispatch(keyboard_tier, latch):
    """Under a grant that lists the focus, an operation already latched by
    an unresolved effect refuses it before SetFocus. That refusal invoked
    nothing: no new mark and no new leg - the restriction, the earlier
    activity and the request-wide uncertainty stay exactly as they were."""
    w = keyboard_tier
    prepare, outcomes = _KB_LATCHED[latch]
    with _kb_broad() as context:
        with _kb_request() as scope:
            prepare(w)
            before, entered = _kb_state(0), w.entered
            assert before.latched
            run = _kb_enter(w, _KB_TEXT)
            whole = _kb_state(0)
        published = _kb_publish(w, run, context, scope)
    assert w.entered == entered and w.primitives == [] and w.clipboard == []
    assert run.admissions == [(authority.UIA_FOCUS, _KB_FOCUS_ROW, _KB_RESTRICTED)]
    assert (run.after.marks, run.after.legs) == (_KB_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert _dispatched_flag(run.error) is False
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [effect for _, _, effect in whole.ledger] == outcomes
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


def test_keyboard_focus_semantic_only_entry_still_refuses_before_focus(keyboard_tier):
    """Semantic-only entry refuses the keyboard tier before its focus, as
    shipped - even under a grant that would admit the focus."""
    w = keyboard_tier
    with _kb_broad():
        with _kb_request():
            run = _kb_enter(w, _KB_TEXT, semantic_focus_only=True)
    assert (w.entered, w.primitives, w.clipboard, run.admissions) == (0, [], [], [])
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_KB_NOTHING, [], [], False)
    assert "semantic-only" in str(run.error) and _dispatched_flag(run.error) is False
    assert run.error.outcome == run.entry["outcome"] == "not_applied"


@pytest.mark.parametrize("coordinates", ["refused", "admitted"])
def test_keyboard_focus_unproved_keeps_the_coordinate_attempt_and_sends_nothing(keyboard_tier, coordinates):
    """SetFocus returns but focus does not land. The tier still turns to its
    coordinate click, as shipped: refused by the coordinate preflight, or -
    with coordinates admitted - by the latch the entered focus left. No
    pointer input and no key either way, and the focus stays dispatched."""
    w = keyboard_tier
    w.lands = False
    if coordinates == "admitted":
        _kb_admit_coordinates(w)
    with _kb_broad() as context:
        with _kb_request() as scope:
            run = _kb_enter(w, _KB_TEXT)
        published = _kb_publish(w, run, context, scope)
    assert (w.entered, w.document.focused) == (1, False)
    egress = w.egress
    assert egress is not None
    assert egress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)} and egress.legs == [(_KB_FOCUS, YES, PRIMARY)]
    assert egress.ledger == [(_KB_FOCUS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)] and egress.latched
    focus = (authority.UIA_FOCUS, _KB_FOCUS_ROW, _KB_ADMITTED)
    if coordinates == "refused":
        # The click was asked for at the fresh bbox centre and refused by the
        # coordinate preflight before any pointer input.
        receipt = run.entry["input"]
        assert (receipt["driver"], receipt["action"], receipt["outcome"], receipt["dispatched"]) == (
            "coordinate_authority", "click_at", "not_applied", False)
        assert (receipt["requested"]["x"], receipt["requested"]["y"], w.coordinate_checks) == (60, 45, [])
        assert run.admissions == [focus]
    else:
        assert w.coordinate_checks == [("click_at", [{"x": 60, "y": 45}])]
        assert run.admissions == [focus, (*_KB_CLICK, _KB_RESTRICTED)]
    assert w.primitives == [] and w.clipboard == []
    assert _kb_route(run.error) == _KB_ROUTE
    assert run.after.ledger == egress.ledger and run.after.evidence.primary is YES
    assert run.entry["outcome"] == published["outcome"] == "unknown"
    assert published["execution"]["primary"]["dispatched"] is True and _never_dispatched(published) is False
