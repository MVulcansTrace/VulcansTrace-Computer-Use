"""Plan-step binding and text derivation.

A ``perform`` grant authorizes its ordered plan, one step at a time: a sink
inside step N compares its material against step N's admitted arguments
only, and the plan cursor never rewinds. A text sink that receives a
composed buffer (a splice or a native append) is admitted only through a
derivation ``derive_material`` verified against the admitted fragment.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.platform import authority
from src.platform.contracts import AuthorityRefusedError
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.session import DesktopSession
from src.session_authority import admit_standalone

PLAN_REQUEST = {
    "mode": "best_effort",
    "plan": {
        "steps": [
            {"action": {"type": "click", "coords": [1, 1]}},
            {"action": {"type": "click", "coords": [2, 2]}},
        ]
    },
}


def _perform_authority():
    o = admit_standalone("perform", PLAN_REQUEST, authority.GrantLedger())
    assert o.context is not None, o.refusal
    return o


def test_plan_step_binds_step_material_and_refuses_rewind():
    o = _perform_authority()
    with authority.executing(o.context):
        with authority.plan_step(0):
            permit = authority.require_effect(
                authority.POINTER_BUTTON, material={"coords": [1, 1]}
            )
            permit.applied("step 0 click")
            with pytest.raises(AuthorityRefusedError) as refused:
                authority.require_effect(
                    authority.POINTER_BUTTON, material={"coords": [2, 2]}
                )
            assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
        with authority.plan_step(1):
            permit = authority.require_effect(
                authority.POINTER_BUTTON, material={"coords": [2, 2]}
            )
            permit.applied("step 1 click")
            with pytest.raises(AuthorityRefusedError) as refused:
                authority.require_effect(
                    authority.POINTER_BUTTON, material={"coords": [1, 1]}
                )
            assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
        # The plan is consumed forward only; step 0 is spent.
        with pytest.raises(AuthorityRefusedError) as refused:
            with authority.plan_step(0):
                pass
        assert refused.value.code == authority.AUTHORITY_PLAN_VIOLATION


def test_derivation_made_at_one_step_never_admits_a_later_step(monkeypatch):
    """Two enter_text steps whose tuple index coincides (each step's own
    action is tuple 0): text derived at step 0 from that step's admitted
    BETA must not license writing BETA into step 1's field, whose admitted
    text is ALPHA - at the sink, and at the worker which re-derives the
    sent row under the current step and refuses it."""
    from src.platform import a11y_worker

    request = {
        "mode": "best_effort",
        "plan": {"steps": [
            {"action": {"type": "enter_text", "name": "Field B", "role": "edit", "text": "BETA"}},
            {"action": {"type": "enter_text", "name": "Field A", "role": "edit", "text": "ALPHA"}},
        ]},
    }
    o = admit_standalone("perform", request, authority.GrantLedger())
    assert o.context is not None, o.refusal
    with authority.executing(o.context):
        with authority.plan_step(0):
            row = authority.derive_material("text", "BETA", basis="exact", source="BETA")
            assert row["tuples"] == [0] and row["plan_index"] == 0
            authority.require_effect(
                authority.ATSPI_TEXT, material={"name": "Field B", "role": "edit", "text": "BETA"}
            ).applied("step 0 write")
        with authority.plan_step(1):
            with pytest.raises(AuthorityRefusedError) as refused:
                authority.require_effect(
                    authority.ATSPI_TEXT, material={"name": "Field A", "role": "edit", "text": "BETA"}
                )
            assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
            assert refused.value.receipt["mismatch"]["argument"] == "text"
            # Nor can step 1 re-derive from step 0's admitted or derived text.
            with pytest.raises(AuthorityRefusedError):
                authority.derive_material("text", "BETA", basis="exact", source="BETA")
            authority.require_effect(
                authority.ATSPI_TEXT, material={"name": "Field A", "role": "edit", "text": "ALPHA"}
            ).applied("step 1 write")
    # Worker boundary: a step-0 derivation row sent with a step-1 dispatch.
    entered = []
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(a11y_worker, "_ensure_backend",
                        lambda *a, **k: type("B", (), {"set_text": lambda self, *a, **k: entered.append(k) or "atspi"})())
    monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
    # A complete native recipient: frame position AND frame identity.
    recipient = {"pid": 1, "atspi_root": 0, "atspi_path": [0], "atspi_title": "T",
                 "atspi_address": {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/7"}}
    context = authority.AdmissionContext(
        issuer_instance_id="t", worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, provider_instance_generation=None,
        binding_generation=None, target_generation=None, target_identity=dict(recipient), anchor_context={},
        environment=authority.environment_identity(),
    )
    grant = authority.admit("perform", request, context).grant
    assert grant is not None
    base = {"method": "set_text", **recipient, "window_id": None,
            "args": [], "operation_grant": grant.to_wire()}
    with pytest.raises(AuthorityRefusedError) as refused:
        a11y_worker._op_backend_call({**base, "dispatch_id": f"{grant.grant_id}:1", "plan_index": 1,
                                      "kwargs": {"name": "Field A", "role": "edit", "text": "BETA"},
                                      "derived_material": [{"key": "text", "value": "BETA", "basis": "exact",
                                                            "source": "BETA", "tuples": [0], "plan_index": 0}]})
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert entered == []
    assert a11y_worker._op_backend_call({**base, "dispatch_id": f"{grant.grant_id}:2", "plan_index": 1,
                                         "kwargs": {"name": "Field A", "role": "edit", "text": "ALPHA"}}) == {"value": "atspi"}
    assert entered == [{"name": "Field A", "role": "edit", "text": "ALPHA"}]


def test_plan_step_is_a_noop_without_a_grant():
    with authority.plan_step(0):
        # No executing context: nothing to bind, nothing to refuse.
        assert authority.current_context() is None


class _NullBackend:
    """Backend stub that satisfies DesktopSession without I/O."""


def _make_session(tmp_path) -> DesktopSession:
    sess = DesktopSession(_NullBackend(), tmp_path / "s", settle=0, annotate=False)
    sess._record_event = lambda *a, **k: None  # type: ignore[assignment]
    return sess


def test_perform_dispatches_each_step_inside_its_plan_boundary(tmp_path):
    """The loop itself installs the step boundary: a sink reached through
    ``perform`` may spend only the current step's coordinates."""
    sess = _make_session(tmp_path)
    o = _perform_authority()
    dispatches: list = []

    def fake_act_once(action, **kwargs):
        coords = list(action["coords"])
        other = [2, 2] if coords == [1, 1] else [1, 1]
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.require_effect(
                authority.POINTER_BUTTON, material={"coords": other}
            )
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
        authority.require_effect(
            authority.POINTER_BUTTON, material={"coords": coords}
        ).applied("stub click")
        dispatches.append(coords)
        return {"status": "ok", "outcome": "applied"}

    sess._act_once = fake_act_once  # type: ignore[assignment]
    with authority.executing(o.context):
        result = sess.perform(PLAN_REQUEST["plan"])
    assert result["status"] == "applied"  # no step carries an expectation
    assert dispatches == [[1, 1], [2, 2]]


def test_splice_derivation_admits_composed_text_at_a_text_sink():
    o = admit_standalone(
        "act",
        {"mode": "best_effort", "action": {"type": "enter_text", "text": "NEW"}},
        authority.GrantLedger(),
    )
    assert o.context is not None, o.refusal
    with authority.executing(o.context):
        authority.derive_material("text", "ab-NEW-cd", basis="splice", source="NEW",
                                  before="ab-OLD-cd", match="OLD")
        permit = authority.require_effect(
            authority.ATSPI_TEXT, material={"text": "ab-NEW-cd"}
        )
        permit.applied("composed write")
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.require_effect(
                authority.ATSPI_TEXT, material={"text": "ab-OLD-cd"}
            )
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH


class _StubTextBackend:
    """Native enter_text backend: readable buffer, transactional write."""

    def __init__(self, value: str) -> None:
        self._value = value
        self.writes: list = []

    def get_control_state(self, **sel):
        return {"name": str(sel.get("name") or ""), "value": self._value}

    def enter_text(self, *, text, replace, verify, timeout, semantic_focus_only, **sel):
        self.writes.append({"text": text, "replace": replace})
        return {"verified": True, "method": "stub"}


def _executor(tmp_path: Path, backend) -> Executor:
    logger = TraceLogger(output=str(tmp_path / "trace.jsonl"))
    executor = Executor({"actions": []}, logger)
    executor._backend = backend
    return executor


def _enter_text_authority(action: dict):
    o = admit_standalone(
        "act", {"mode": "best_effort", "action": action}, authority.GrantLedger()
    )
    assert o.context is not None, o.refusal
    return o


def test_executor_splice_derives_the_composed_buffer(tmp_path):
    action = {
        "type": "enter_text",
        "name": "Doc",
        "text": "NEW",
        "replace": {"match": "OLD"},
    }
    backend = _StubTextBackend("abOLDcd")
    executor = _executor(tmp_path, backend)
    o = _enter_text_authority(action)
    with authority.executing(o.context):
        executor._act_enter_text(dict(action), backend)
        assert backend.writes == [{"text": "abNEWcd", "replace": True}]
        permit = authority.require_effect(
            authority.ATSPI_TEXT, material={"text": "abNEWcd"}
        )
        permit.applied("spliced write")
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.require_effect(
                authority.ATSPI_TEXT, material={"text": "abXXYcd"}
            )
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH


def test_executor_append_derives_the_native_composition(tmp_path):
    """replace=False through the native enter_text composes the control's
    buffer with the fragment, so the composed value must be derived before
    the backend call; the fragment alone was never the whole write."""
    action = {"type": "enter_text", "name": "Doc", "text": "NEW", "replace": False}
    backend = _StubTextBackend("keep ")
    executor = _executor(tmp_path, backend)
    o = _enter_text_authority(action)
    with authority.executing(o.context):
        executor._act_enter_text(dict(action), backend)
        assert backend.writes == [{"text": "NEW", "replace": False}]
        permit = authority.require_effect(
            authority.ATSPI_TEXT, material={"text": "keep NEW"}
        )
        permit.applied("appended write")
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.require_effect(
                authority.ATSPI_TEXT, material={"text": "keep OLD"}
            )
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
