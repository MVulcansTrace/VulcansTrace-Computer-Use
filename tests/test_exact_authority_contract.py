"""Acceptance tests for the exact-authority contract.

Each section is one property of the contract, exercised on the public
boundary, the router, the client/worker serialization, the backend and
the bare effect sinks. Nothing here treats a passing test as route
qualification: the registry stays deny-by-default and every ``exact``
request refuses.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import LinuxBackend, _helpers, _icccm_close, x11_native
from src.platform import a11y_worker, authority, helper_domain
from src.platform.a11y_client import A11yClient
from src.platform.contracts import ActionRefusedError, AuthorityRefusedError, InputError, WorkerError
from src.platform.dispatch_scope import NO, UNKNOWN, YES, confirmation_budget, request_scope
from src.platform.input_router import InputRouter
from src.session import DesktopSession
from src.session_authority import OperationAuthority, SessionAuthorityMixin
from tests.authority_helpers import (
    admission_context,
    best_effort_grant,
    best_effort_operation,
    worker_request_authority,
)
from tests.benchmarks._xvfb_harness import _display_socket_alive
from tests.test_session import FakeBackend


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------


class _Native:
    """Records every native primitive a Linux backend would have reached.

    ``xdotool`` (pointer, keyboard, window management), ``xclip`` (clipboard)
    and the X11 facts connection are all intercepted; a test asserts on what
    was invoked, never on the tool's answer.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.xdotool: List[tuple] = []
        self.popen: List[list] = []
        #: ``(argv, text)`` for every write to a forked xclip's stdin.
        self.xclip_writes: List[tuple] = []
        self.x_connections = 0
        self.timeout_verbs: set = set()
        native = self

        def run(binary: str, cmd: List[str], **kwargs: Any):
            assert binary == "xdotool"
            native.xdotool.append(tuple(cmd[1:]))
            if cmd[1] in native.timeout_verbs:
                raise subprocess.TimeoutExpired(cmd, 10)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        real_popen = subprocess.Popen

        class _Fake:
            def __init__(self, cmd):
                self.args = list(cmd)
                self.stdin = _Sink(tuple(cmd))
                self.stdout = None
                self.returncode = 0
                self.pid = 4242

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

            def communicate(self, *a, **k):
                return ("", "")

            def terminate(self):
                pass

            def kill(self):
                pass

        def _Popen(cmd, *args, **kwargs):
            if cmd and cmd[0] == "xclip":
                native.popen.append(list(cmd))
                return _Fake(cmd)
            return real_popen(cmd, *args, **kwargs)

        class _Sink:
            def __init__(self, argv):
                self.argv = argv

            def write(self, text):
                native.xclip_writes.append((self.argv, text))

            def close(self):
                pass

        @contextlib.contextmanager
        def connect():
            native.x_connections += 1
            raise x11_native.X11Unavailable("test cell has no X server")
            yield  # pragma: no cover

        self.run = run
        monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", run)
        monkeypatch.setattr(_helpers.shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(subprocess, "Popen", _Popen)
        monkeypatch.setattr(_helpers, "_read_clipboard_text", lambda: "previous")
        monkeypatch.setattr(x11_native, "connect", connect)
        monkeypatch.setattr("time.sleep", lambda _s: None)

    @property
    def input_verbs(self) -> List[str]:
        return [row[0] for row in self.xdotool if row and row[0] in _helpers._XDOTOOL_MUTATING_VERBS]


@pytest.fixture
def native(monkeypatch: pytest.MonkeyPatch) -> _Native:
    return _Native(monkeypatch)


def _backend() -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = 0x400001
    backend._atspi_window_title = ""
    backend._platform_managed = False
    backend._proc = None
    backend._pid = None
    backend._launch_pid = None
    backend._native_window_pid = None
    backend._atspi_pid = None
    backend._agent_pid = None
    backend._app_accessible = None
    backend._app_accessibles = None
    backend._walk_cache = None
    return backend


_OPEN_SESSIONS: List[DesktopSession] = []


def _session(tmp_path: Path, backend: Any = None) -> DesktopSession:
    session = DesktopSession(backend or FakeBackend(), tmp_path / "session", annotate=False, settle=0)
    _OPEN_SESSIONS.append(session)
    return session


@pytest.fixture(autouse=True)
def _close_open_sessions():
    """A session left open keeps its AT-SPI worker and watcher alive for the
    rest of the pytest process; enough of them starve a later private-X
    cell's worker until its reads time out and restart it mid-operation -
    which the contract then refuses (``authority_stale``), correctly."""
    yield
    while _OPEN_SESSIONS:
        session = _OPEN_SESSIONS.pop()
        try:
            session.close()
        except Exception:
            pass


def _grant(mode: str = "best_effort", operation: str = "act", action_type: str = "click", **kw: Any) -> authority.OperationGrant:
    decision = authority.admit(
        operation, {"mode": mode, "action": {"type": action_type}}, admission_context(**kw)
    )
    assert decision.grant is not None
    return decision.grant


def _forged_exact_grant() -> authority.OperationGrant:
    """A grant admission can never issue: mode exact, listing global input.
    Sinks must refuse it anyway - they never trust a listing under exact."""
    base = _grant()
    return authority.OperationGrant(**{**base.__dict__, "mode": authority.OperationMode.EXACT})


@contextlib.contextmanager
def _installed(grant: authority.OperationGrant, *, origin: str = "session", ledger: Optional[authority.GrantLedger] = None,
               generation=lambda: None, binding=lambda: None, contained: bool = False):
    """``contained``: the operation also owns a real helper domain
    (``vtcu.helper_domain/1``), as session admission gives it, so its xdotool
    effect helpers - parent- or worker-side - really run; disposed at exit."""
    ledger = ledger or authority.GrantLedger(grant.issuer_instance_id if origin == "session" else grant.worker_instance_id)
    lifecycle = helper_domain.process_supervisor().open_lifecycle(grant) if contained else None
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin=origin,
        provider_generation=generation, binding_generation=binding,
        environment=authority.environment_identity, helper_domain=lifecycle,
    )
    try:
        with authority.executing(context):
            yield context
        ledger.retire(grant.grant_id)
    finally:
        if lifecycle is not None:
            context.helper_domain_certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)


# ---------------------------------------------------------------------------
# 1. mode isolation
# ---------------------------------------------------------------------------


class TestModeIsolation:
    @pytest.mark.parametrize("command, body", [
        ("act", {"action": {"type": "click", "name": "Full audit", "role": "button"}}),
        ("type", {"query": {"name": "Agent workspace input", "role": "edit"}, "text": "x"}),
        ("recover", {}),
        ("scroll_into_view", {"query": {"name": "x"}}),
        ("attach", {"title": "Log Diff", "observe": False}),
        ("perform", {"plan": {"steps": []}}),
        ("fill_form", {"fields": []}),
    ])
    def test_omitted_mode_denies_before_anything_runs(self, tmp_path, command, body):
        backend = FakeBackend()
        session = _session(tmp_path, backend)
        response = session.process({"command": command, **body})
        assert response["status"] == "refused"
        assert response["error"] == "mode_required"
        assert response["outcome"] == "not_applied"
        receipt = response["authorization"]
        assert receipt["decision"] == "denied"
        assert receipt["requested_mode"] is None
        assert receipt["grant_id"] is None
        assert receipt["effects"] == []
        assert receipt["retry_safe"] is True
        assert receipt["requested_mutation_applied"] is False

    @pytest.mark.parametrize("mode", ["", "best-effort", "EXACT", 1, True, None, ["exact"]])
    def test_malformed_mode_denies(self, tmp_path, mode):
        session = _session(tmp_path)
        response = session.process({"command": "act", "action": {"type": "click", "name": "x"}, "mode": mode})
        assert response["status"] == "refused"
        assert response["error"] in ("mode_invalid", "mode_required")
        assert response["authorization"]["decision"] == "denied"

    def test_exact_is_accepted_only_for_a_qualified_route_and_none_is(self, tmp_path):
        session = _session(tmp_path)
        response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "exact"})
        assert response["status"] == "refused"
        assert response["error"] == "route_unqualified"
        refusal = response["refusal"]
        assert refusal["route_id"] == "atspi.action"
        assert refusal["qualification"]["status"] == "unqualified"
        assert "AUTH-2" in refusal["qualification"]["dependency"]
        assert response["authorization"]["grant_id"] is None
        assert all(q.exact_status == authority.UNQUALIFIED for q in authority.ROUTE_QUALIFICATIONS.values())

    def test_best_effort_uses_its_own_grant_and_claims_no_recipient(self, tmp_path):
        session = _session(tmp_path)
        response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "best_effort", "observe": False})
        assert response["status"] == "ok"
        receipt = response["authorization"]
        assert receipt["decision"] == "granted"
        assert receipt["requested_mode"] == "best_effort"
        assert receipt["route_id"] == authority.BEST_EFFORT_ROUTE
        assert receipt["qualification"] == {
            "id": "backend.best_effort_cascade/unqualified",
            "version": authority.QUALIFICATION_REGISTRY_VERSION,
            "status": "unqualified",
            "best_effort": True,
        }
        assert receipt["target"]["authoritative"] is None
        assert receipt["exact_recipient_claimed"] is False
        assert receipt["grant_id"]

    def test_exact_denial_never_invokes_best_effort(self, tmp_path, monkeypatch):
        """No grant is issued and no sink is reached: the denial is terminal
        for the operation, it does not fall through to the legacy cascade."""
        issued: List[authority.OperationGrant] = []
        original = authority.admit

        def spy(*args, **kwargs):
            decision = original(*args, **kwargs)
            if decision.grant is not None:
                issued.append(decision.grant)
            return decision

        monkeypatch.setattr(authority, "admit", spy)
        backend = FakeBackend()
        session = _session(tmp_path, backend)
        before = list(getattr(backend, "calls", []))
        response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "exact"})
        assert response["error"] == "route_unqualified"
        assert issued == []
        assert list(getattr(backend, "calls", [])) == before
        assert authority.current_grant() is None

    def test_exact_attached_session_does_not_decorate_best_effort_as_exact(self, tmp_path):
        """A session holding an exact native binding still executes a
        best-effort request as best-effort: the binding is context, the
        receipt names no authoritative recipient."""
        backend = FakeBackend()
        session = _session(tmp_path, backend)
        backend.native_window_liveness = lambda xid: "live"
        session._establish_exact_binding(0x123, resolved=0x123)
        assert session.exact_binding_state()["native_id"] == 0x123
        response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "best_effort", "observe": False})
        receipt = response["authorization"]
        assert receipt["requested_mode"] == "best_effort"
        assert receipt["target"]["authoritative"] is None
        assert receipt["exact_recipient_claimed"] is False
        assert receipt["route_id"] == authority.BEST_EFFORT_ROUTE
        # And the same request under exact still refuses: the anchor licenses nothing.
        exact = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "exact"})
        assert exact["error"] == "route_unqualified"

    def test_admission_precedes_the_binding_probe(self, tmp_path):
        backend = FakeBackend()
        probes: List[int] = []

        def liveness(xid):
            probes.append(xid)
            return "live"

        backend.native_window_liveness = liveness
        session = _session(tmp_path, backend)
        session._establish_exact_binding(0x123, resolved=0x123)
        session.process({"command": "act", "action": {"type": "click", "name": "x"}})
        assert probes == []


# ---------------------------------------------------------------------------
# 2. global exact refusal - public and lower-level paths
# ---------------------------------------------------------------------------


_GLOBAL_ACTIONS = [
    {"type": "click", "coords": [10, 10]},
    {"type": "double_click", "coords": [10, 10]},
    {"type": "right_click", "coords": [10, 10]},
    {"type": "hover", "coords": [10, 10]},
    {"type": "scroll", "direction": "down", "amount": 3},
    {"type": "drag", "from": [10, 10], "to": [50, 50]},
    {"type": "press_key", "key": "ctrl+s"},
    {"type": "type_text", "text": "hello"},
    {"type": "type_text", "text": "x" * 300},
    {"type": "click_text", "text": "OK"},
    {"type": "click", "name": "Full audit", "role": "button"},
]


class TestGlobalExactRefusal:
    @pytest.mark.parametrize("action", _GLOBAL_ACTIONS, ids=lambda a: a["type"] + ("_paste" if len(a.get("text", "")) > 200 else ""))
    def test_public_exact_paths_refuse_before_any_native_effect(self, tmp_path, native, action):
        backend = _backend()
        session = _session(tmp_path, backend)
        response = session.process({"command": "act", "action": action, "mode": "exact"})
        assert response["status"] == "refused"
        assert response["error"] == "route_unqualified"
        assert native.xdotool == []
        assert native.popen == []
        assert native.x_connections == 0
        receipt = response["authorization"]
        assert receipt["effects"] == [] and receipt["applied_prefix"] == []
        assert receipt["primary_outcome"] == "refused"

    @pytest.mark.parametrize("call", [
        lambda b: b.click_at(10, 10),
        lambda b: b.click_at(10, 10, clicks=2),
        lambda b: b.click_at(10, 10, button="right"),
        lambda b: b.hover_at(10, 10),
        lambda b: b.hover_at(10, 10, move_delay=0.2),
        lambda b: b.scroll(direction="down", amount=2),
        lambda b: b.scroll(direction="down", amount=2, coords=[5, 5]),
        lambda b: b.drag(1, 1, 9, 9),
        lambda b: b.press_key(key="ctrl+a"),
        lambda b: b.type_text(text="short"),
        lambda b: b.type_text(text="long\n" * 60),
        lambda b: b.maximize(),
    ], ids=["click", "double_click", "right_click", "hover", "hover_animated", "scroll", "scroll_at", "drag", "key", "type", "paste", "maximize"])
    def test_backend_primitives_refuse_without_a_grant(self, native, call):
        backend = _backend()
        with pytest.raises(AuthorityRefusedError) as info:
            call(backend)
        assert info.value.code == "authority_missing"
        assert native.xdotool == [] and native.popen == [] and native.x_connections == 0

    @pytest.mark.parametrize("call", [
        lambda b: b.click_at(10, 10),
        lambda b: b.hover_at(10, 10),
        lambda b: b.scroll(direction="down", amount=2, coords=[5, 5]),
        lambda b: b.drag(1, 1, 9, 9),
        lambda b: b.press_key(key="ctrl+a"),
        lambda b: b.type_text(text="short"),
        lambda b: b.type_text(text="long\n" * 60),
    ], ids=["click", "hover", "scroll", "drag", "key", "type", "paste"])
    def test_backend_primitives_refuse_global_input_under_a_forged_exact_grant(self, native, call):
        """Even a grant that lists global input under exact is refused by the
        sink: exact global pointer/keyboard has no route, whatever a record says."""
        backend = _backend()
        with _installed(_forged_exact_grant()):
            with pytest.raises(AuthorityRefusedError) as info:
                call(backend)
        assert info.value.code == "route_unqualified"
        assert native.xdotool == [] and native.popen == []

    def test_a_grant_that_covers_only_activation_refuses_the_click_before_activating(self, native):
        """click_at prepares with windowactivate/windowfocus; a grant that
        lists activation but not the button refuses BEFORE the activation."""
        backend = _backend()
        with _installed(_grant(action_type="switch_window")):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.click_at(10, 10)
        assert info.value.code == "authority_effect_unlisted"
        assert native.xdotool == []

    def test_best_effort_click_runs_the_legacy_cascade_and_records_every_effect(self, native):
        backend = _backend()
        with _installed(_grant()) as context:
            assert backend.click_at(10, 10, clicks=2) == "xdotool"
        assert native.input_verbs == ["windowactivate", "windowfocus", "mousemove", "click", "click"]
        kinds = [(e.kind, e.role, e.outcome) for e in context.execution.effects]
        assert kinds == [
            ("focus.activate", "preparation", "applied"),
            ("focus.activate", "preparation", "applied"),
            ("pointer.motion", "preparation", "applied"),
            ("pointer.button", "primary", "applied"),
            ("pointer.button", "primary", "applied"),
        ]

    def test_clearmodifiers_is_gone_from_every_keyboard_verb(self, native):
        backend = _backend()
        with _installed(_grant(action_type="press_key")):
            backend.press_key(key="Return")
        with _installed(_grant(action_type="type_text")):
            backend.type_text(text="abc")
        assert all("--clearmodifiers" not in row for row in native.xdotool)
        assert native.input_verbs == ["key", "type"]


# ---------------------------------------------------------------------------
# 3. fallback closure
# ---------------------------------------------------------------------------


class _Acc:
    """An accessible with no Action interface and a bounding box: the tier-2
    coordinate fallback's input."""

    def __init__(self):
        self.name = "OK"

    def get_name(self):
        return self.name

    def get_role_name(self):
        return "push button"

    def get_state_set(self):
        return None


class TestFallbackClosure:
    def _bbox_backend(self, monkeypatch, native) -> LinuxBackend:
        backend = _backend()
        monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: _Acc())
        monkeypatch.setattr(LinuxBackend, "_authoritative_screen_bounds", lambda self, acc: {"left": 0, "top": 0, "width": 20, "height": 20})
        monkeypatch.setattr(_helpers, "_action_names", lambda acc: [])
        monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
        return backend

    def test_semantic_miss_to_bbox_click_is_closed_under_exact(self, monkeypatch, native):
        backend = self._bbox_backend(monkeypatch, native)
        with _installed(_forged_exact_grant()):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.activate(name="OK", role="button")
        assert info.value.code == "route_unqualified"
        assert native.xdotool == []

    def test_semantic_miss_to_bbox_click_is_closed_without_a_grant(self, monkeypatch, native):
        backend = self._bbox_backend(monkeypatch, native)
        with pytest.raises(AuthorityRefusedError) as info:
            backend.activate(name="OK", role="button")
        assert info.value.code == "authority_missing"
        assert native.xdotool == []

    def test_semantic_miss_to_bbox_click_runs_only_under_best_effort(self, monkeypatch, native):
        backend = self._bbox_backend(monkeypatch, native)
        with _installed(_grant(action_type="activate")):
            assert backend.activate(name="OK", role="button") == "xdotool"
        assert "click" in native.input_verbs

    def test_visual_and_ocr_fallbacks_are_closed(self, monkeypatch, native):
        backend = _backend()
        monkeypatch.setattr(LinuxBackend, "_broker_capture_with_origin", lambda self: (None, {"x": 0, "y": 0, "width": 10, "height": 10}))
        for call in (
            lambda: backend._visual_click("/nonexistent.png"),
            lambda: backend.ocr_click(text="OK"),
        ):
            with pytest.raises((AuthorityRefusedError, Exception)):
                call()
        assert native.xdotool == []

    def test_compatibility_router_paths_are_closed(self, native):
        backend = _backend()
        router = InputRouter(backend=backend, a11y_client=None)
        for call in (
            lambda: router.click(10, 10),
            lambda: router.type_text("hi"),
            lambda: router.press_key("Return"),
            lambda: router.scroll("down", 1),
        ):
            with pytest.raises(AuthorityRefusedError):
                call()
        assert native.xdotool == []

    def test_router_modifier_preparation_is_always_withheld(self, native):
        backend = _backend()
        router = InputRouter(backend=backend, a11y_client=None)
        with _installed(_grant(action_type="press_key")):
            _value, receipt = router.dispatch_operation(action="press_key", operation=lambda: backend.press_key(key="Return"))
        assert "modifier_preparation_withheld" in receipt.detail
        assert native.input_verbs[0] == "key"

    def test_set_text_tier_two_refuses_before_its_focus_click(self, monkeypatch, native):
        backend = _backend()
        monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: _Acc())
        monkeypatch.setattr(_helpers, "_editable_set_text", lambda acc, text: False)
        monkeypatch.setattr(_helpers, "_text_read", lambda *a: None)
        monkeypatch.setattr(LinuxBackend, "_authoritative_screen_bounds", lambda self, acc: {"left": 0, "top": 0, "width": 20, "height": 20})
        with _installed(_grant(action_type="switch_window")):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.set_text(text="x", name="field", role="edit")
        assert info.value.code == "authority_effect_unlisted"
        assert native.xdotool == []


# ---------------------------------------------------------------------------
# 4. authority corruption
# ---------------------------------------------------------------------------


#: The standard worker attachment is a COMPLETE native recipient: frame
#: position plus the frame identity it must still carry.
_WORKER_ADDRESS = {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/7"}
_WORKER_RECIPIENT = {"pid": 4242, "atspi_root": 0, "atspi_path": [0], "atspi_title": "T",
                     "atspi_address": _WORKER_ADDRESS}


def _worker_params(**overrides) -> Dict[str, Any]:
    params = {
        "method": "click", "pid": 4242, "window_id": None, "atspi_root": 0, "atspi_path": [0],
        "atspi_title": "T", "atspi_address": dict(_WORKER_ADDRESS),
        "args": [], "kwargs": {"name": "x", "role": "button"},
    }
    params.update(overrides)
    return params


class TestAuthorityCorruption:
    @pytest.fixture(autouse=True)
    def _isolated_worker(self, monkeypatch):
        monkeypatch.setattr(a11y_worker, "_BACKEND", None)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _backend())
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
        entered: List[Any] = []
        self.entered = entered
        monkeypatch.setattr(LinuxBackend, "click", lambda self, *a, **k: entered.append(k) or "atspi", raising=False)

    def _refused(self, params, code):
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(params)
        assert info.value.code == code, info.value
        assert self.entered == []

    def test_missing(self):
        self._refused(_worker_params(), "authority_missing")

    @pytest.mark.parametrize("record", ["grant", 7, [], {}, {"mode": "best_effort"}, {"mode": "explicit_unbound"}])
    def test_malformed(self, record):
        self._refused(_worker_params(operation_grant=record, dispatch_id="d1"), "authority_malformed")

    def test_unknown_field_and_missing_field(self):
        wire = best_effort_grant(context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID)).to_wire()
        self._refused(_worker_params(operation_grant={**wire, "extra": 1}, dispatch_id="d1"), "authority_malformed")
        short = dict(wire)
        short.pop("allowed_effects")
        self._refused(_worker_params(operation_grant=short, dispatch_id="d2"), "authority_malformed")

    def test_incompatible_protocol_and_registry_version(self):
        wire = best_effort_grant(context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID)).to_wire()
        self._refused(_worker_params(operation_grant={**wire, "protocol_version": "vtcu.operation_grant/0"}, dispatch_id="d1"), "authority_incompatible")
        self._refused(_worker_params(operation_grant={**wire, "qualification_version": "vtcu.route_qualification/0"}, dispatch_id="d2"), "authority_incompatible")

    def test_expired(self):
        grant = best_effort_grant(context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID))
        wire = {**grant.to_wire(), "created_at": time.time() - 1000, "expires_at": time.time() - 1}
        self._refused(_worker_params(operation_grant=wire, dispatch_id="d1"), "authority_expired")

    def test_wrong_worker(self):
        grant = best_effort_grant(context=admission_context(worker_instance_id="some-other-worker"))
        self._refused(_worker_params(operation_grant=grant.to_wire(), dispatch_id="d1"), "authority_wrong_worker")
        grant = best_effort_grant(context=admission_context(worker_instance_id=None))
        self._refused(_worker_params(operation_grant=grant.to_wire(), dispatch_id="d2"), "authority_wrong_worker")

    def test_replay_and_duplicate_dispatch(self):
        params = worker_request_authority(_worker_params())
        assert a11y_worker._op_backend_call(dict(params)) == {"value": "atspi"}
        assert len(self.entered) == 1
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(dict(params))
        assert info.value.code == "authority_consumed"
        assert len(self.entered) == 1

    def test_missing_dispatch_id(self):
        grant = best_effort_grant(context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID))
        self._refused(_worker_params(operation_grant=grant.to_wire()), "authority_malformed")

    def test_stale_provider_generation_and_displaced_binding_refuse_at_the_sink(self, native):
        backend = _backend()
        grant = _grant(provider_instance_generation=3, binding_generation=7)
        with _installed(grant, generation=lambda: 4, binding=lambda: 7):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.click_at(1, 1)
        assert info.value.code == "authority_stale"
        with _installed(grant, generation=lambda: 3, binding=lambda: 8):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.click_at(1, 1)
        assert info.value.code == "authority_displaced"
        with _installed(grant, generation=lambda: 3, binding=lambda: 7):
            backend.click_at(1, 1)
        assert native.input_verbs.count("click") == 1

    def test_environment_mismatch_refuses(self, native, monkeypatch):
        backend = _backend()
        grant = _grant()
        monkeypatch.setenv("DISPLAY", ":99")
        with _installed(grant):
            with pytest.raises(AuthorityRefusedError) as info:
                backend.click_at(1, 1)
        assert info.value.code == "environment_unqualified"
        assert native.xdotool == []

    def test_retired_grant_cannot_open_a_second_operation(self):
        ledger = authority.GrantLedger("s")
        grant = _grant(issuer_instance_id="s")
        with _installed(grant, ledger=ledger):
            pass
        with pytest.raises(AuthorityRefusedError) as info:
            ledger.open(grant, origin="session")
        assert info.value.code == "authority_consumed"


# ---------------------------------------------------------------------------
# 4b. material-operation binding: one tuple, not a pool of values
# ---------------------------------------------------------------------------


class TestMaterialOperationBinding:
    """A grant authorizes the admitted material OPERATION: every presented
    value must belong to ONE admitted tuple (the request's target and its
    values, a form field, a submit button). Values are never pooled across
    tuples, counts and positional arguments are bound like keywords, and a
    positional argument the worker cannot name refuses."""

    @pytest.fixture(autouse=True)
    def _isolated_worker(self, monkeypatch):
        monkeypatch.setattr(a11y_worker, "_BACKEND", None)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _backend())
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
        entered: List[Any] = []
        self.entered = entered
        for method in ("set_text", "toggle", "set_expanded", "click", "select_row"):
            monkeypatch.setattr(
                LinuxBackend, method,
                (lambda m: lambda self, *a, **k: entered.append((m, a, k)) or "atspi")(method),
                raising=False,
            )

    _FORM = {"mode": "best_effort", "fields": [
        {"query": {"name": "Field A", "role": "edit"}, "text": "ALPHA"},
        {"query": {"name": "Field B", "role": "edit"}, "text": "BETA"},
    ], "submit": {"button": {"name": "Save", "role": "button"}}}

    def _form_params(self, **kwargs):
        return worker_request_authority(
            _worker_params(method="set_text", args=[], kwargs=kwargs),
            operation="fill_form", request=self._FORM,
        )

    def _refused(self, params, code="authority_argument_mismatch"):
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(params)
        assert info.value.code == code, info.value
        assert self.entered == []
        return info.value

    def test_admitted_operations_are_one_tuple_per_target(self):
        bound = authority.effect_relevant_arguments("fill_form", self._FORM)
        tuples = authority.admitted_operations(bound)
        names = [authority.admitted_values(t, "name") for t in tuples]
        assert ["Field A"] in names and ["Field B"] in names and ["Save"] in names
        # No tuple carries both fields' texts: the pool is gone.
        assert all(len(authority.admitted_values(t, "text") or []) <= 1 for t in tuples)

    def test_cross_field_swap_is_refused_at_the_worker(self):
        """Field A's text into field B (and vice versa) presents values the
        grant admits - each for the OTHER field - and is refused before the
        backend runs. The straight writes pass."""
        assert a11y_worker._op_backend_call(self._form_params(name="Field A", role="edit", text="ALPHA")) == {"value": "atspi"}
        assert a11y_worker._op_backend_call(self._form_params(name="Field B", role="edit", text="BETA")) == {"value": "atspi"}
        self.entered.clear()
        exc = self._refused(self._form_params(name="Field A", role="edit", text="BETA"))
        assert exc.receipt["mismatch"]["argument"] == "text"
        self._refused(self._form_params(name="Field B", role="edit", text="ALPHA"))
        # The submit button's name is not a text target either.
        self._refused(self._form_params(name="Save", role="button", text="ALPHA"))

    def test_cross_field_swap_is_refused_at_the_editable_text_sink(self, monkeypatch):
        """The in-process sink presents the accessible it is about to write
        WITH the text, so the same swap refuses there too."""
        class _Acc:
            def __init__(self, name): self._name = name
            def get_name(self): return self._name
            def get_role_name(self): return "edit"

        written: List[Any] = []
        monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
        monkeypatch.setattr(_helpers, "Atspi", type("Atspi", (), {"EditableText": type("E", (), {
            "set_text_contents": staticmethod(lambda acc, text: written.append((acc._name, text)) or True)})}))
        grant = best_effort_grant("fill_form", self._FORM, context=admission_context())
        with _installed(grant):
            assert _helpers._editable_set_text(_Acc("Field A"), "ALPHA") is True
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._editable_set_text(_Acc("Field A"), "BETA")
            assert info.value.code == "authority_argument_mismatch"
            with pytest.raises(AuthorityRefusedError):
                _helpers._editable_set_text(_Acc("Field B"), "ALPHA")
        assert written == [("Field A", "ALPHA")]

    def test_submit_button_and_key_are_their_own_tuples(self):
        request = {"mode": "best_effort", "query": {"name": "Search", "role": "edit"}, "text": "hello",
                   "submit": {"button": {"name": "Go", "role": "button"}}}
        bound = authority.effect_relevant_arguments("type", request)
        assert authority.material_matches(bound, {"name": "Go", "role": "button", "action_name": "press"}) is None
        assert authority.material_matches(bound, {"name": "Search", "role": "edit", "text": "hello"}) is None
        assert authority.material_matches(bound, {"name": "Go", "role": "button", "text": "hello"}) is not None
        assert authority.material_matches(bound, {"name": "Search", "text": "Go"}) is not None
        keyed = authority.effect_relevant_arguments("type", {**request, "submit": {"key": "Return"}})
        assert authority.material_matches(keyed, {"key": "Return"}) is None
        assert authority.material_matches(keyed, {"key": "ctrl+v"}) is None  # mechanism chord
        assert authority.material_matches(keyed, {"key": "alt+F4"}) is not None

    def test_the_append_caret_chord_is_admitted_only_with_an_append(self):
        """An append sends its caret to the end of the value before it types;
        a replacement never needs that chord, so its grant does not carry it."""
        caret = {"key": authority.APPEND_CARET_KEY}
        request = {"mode": "best_effort", "query": {"name": "Search", "role": "edit"}, "text": "hello"}
        action = {"type": "enter_text", "name": "Search", "role": "edit", "text_value": "hello"}
        for bound in (
            authority.effect_relevant_arguments("type", {**request, "replace": False}),
            authority.effect_relevant_arguments("act", {"action": {**action, "replace": False}}),
        ):
            assert authority.material_matches(bound, caret) is None
        for bound in (
            authority.effect_relevant_arguments("type", request),
            authority.effect_relevant_arguments("type", {**request, "replace": True}),
            authority.effect_relevant_arguments("type", {**request, "replace": {"match": "he"}}),
            authority.effect_relevant_arguments("act", {"action": action}),
            authority.effect_relevant_arguments("act", {"action": {**action, "replace": True}}),
        ):
            assert authority.material_matches(bound, caret) is not None

    def test_the_button_press_key_is_admitted_only_where_a_button_is_pressed(self):
        """A GTK 3 push button is pressed with its keyboard focus and Space,
        so a request that presses a button admits Space - that one key, not
        any key - and a request that presses none admits no Space."""
        space = {"key": authority.BUTTON_PRESS_KEY}
        click = {"type": "click", "name": "Save", "role": "button"}
        for bound in (
            authority.effect_relevant_arguments("act", {"action": click}),
            authority.effect_relevant_arguments("act", {"action": {"type": "click_target", "target": "tree:7"}}),
            authority.effect_relevant_arguments("act", {"action": {**click, "type": "activate"}}),
            authority.effect_relevant_arguments("perform", {"plan": {"steps": [{"action": click}]}}),
        ):
            assert authority.material_matches(bound, space) is None
            assert authority.material_matches(bound, {"key": "ctrl+q"}) is not None
        named = {"mode": "best_effort", "query": {"name": "Name", "role": "edit"}, "text": "copy.txt"}
        saved = authority.effect_relevant_arguments(
            "type", {**named, "submit": {"button": {"name": "Save", "role": "button"}}})
        assert authority.material_matches(saved, space) is None
        for bound in (
            authority.effect_relevant_arguments("type", named),
            authority.effect_relevant_arguments("type", {**named, "submit": {"key": "Return"}}),
            authority.effect_relevant_arguments("act", {"action": {"type": "press_key", "key": "Return"}}),
        ):
            assert authority.material_matches(bound, space) is not None

    def test_a_key_press_count_is_bound_like_a_click_count(self, native):
        """press_key's repeat is material like a click's count: the key is
        pressed exactly as often as admitted, and a request for fewer presses
        - or for one, without repeat - refuses more before any key is sent."""
        backend = _backend()
        thrice = {"mode": "best_effort", "action": {"type": "press_key", "key": "Down", "repeat": 3}}
        with _installed(best_effort_grant("act", thrice, context=admission_context())):
            backend.press_key("Down", repeat=3)
            assert native.input_verbs.count("key") == 3
            with pytest.raises(AuthorityRefusedError):
                backend.press_key("Down", repeat=4)
        once = {"mode": "best_effort", "action": {"type": "press_key", "key": "Down"}}
        with _installed(best_effort_grant("act", once, context=admission_context())):
            with pytest.raises(AuthorityRefusedError):
                backend.press_key("Down", repeat=2)
        assert native.input_verbs.count("key") == 3

    def test_repeat_count_is_bound_at_the_cascade_and_refused_at_the_grammar(self, native):
        backend = _backend()
        with _installed(best_effort_grant("act", {"mode": "best_effort", "action": {"type": "click", "coords": [5, 5], "button": 1, "clicks": 1}}, context=admission_context())):
            backend.click_at(5, 5, clicks=1)
            assert native.input_verbs.count("click") == 1
            with pytest.raises(AuthorityRefusedError) as info:
                backend.click_at(5, 5, clicks=3)
            assert info.value.code == "authority_argument_mismatch"
            assert info.value.receipt["mismatch"]["argument"] == "clicks"
            with pytest.raises(ValueError, match="xdotool_bad_option"):
                _helpers._xdotool("click", "--repeat", "3", "1")
        assert native.input_verbs.count("click") == 1

    def test_positional_arguments_are_bound_by_name(self):
        """``toggle(True)`` under a ``checked: false`` admission changes the
        mutation's direction: the worker names the positional argument from
        the backend signature and refuses it; the admitted direction runs."""
        request = {"mode": "best_effort", "action": {"type": "toggle", "name": "Enabled", "role": "check box", "checked": False}}
        ok = worker_request_authority(_worker_params(method="toggle", args=[False], kwargs={"name": "Enabled", "role": "check box"}), request=request, action_type="toggle")
        assert a11y_worker._op_backend_call(ok) == {"value": "atspi"}
        assert self.entered == [("toggle", (False,), {"name": "Enabled", "role": "check box"})]
        self.entered.clear()
        flipped = worker_request_authority(_worker_params(method="toggle", args=[True], kwargs={"name": "Enabled", "role": "check box"}), request=request, action_type="toggle")
        exc = self._refused(flipped)
        assert exc.receipt["mismatch"]["argument"] == "checked"
        expander = {"mode": "best_effort", "action": {"type": "set_expanded", "name": "Details", "expanded": True}}
        wrong = worker_request_authority(_worker_params(method="set_expanded", args=[False], kwargs={"name": "Details"}), request=expander, action_type="set_expanded")
        self._refused(wrong)

    def test_every_mutating_method_names_its_positionals_and_excess_refuses(self):
        for method in sorted(a11y_worker._MUTATING_METHODS):
            names = a11y_worker._positional_names(method)
            assert isinstance(names, tuple), method
        # A positional argument the signature cannot name is never admitted unbound.
        excess = worker_request_authority(_worker_params(method="toggle", args=[False, "extra"], kwargs={}), action_type="toggle")
        self._refused(excess)
        assert a11y_worker._positional_names("set_text")[:2] == ("text", "automation_id")
        assert a11y_worker._positional_names("select_row") == ("where", "row_text", "row_index")

    def test_derived_material_is_bound_to_its_source_tuple(self, monkeypatch):
        """A derivation carries the tuple its admitted source came from and
        is admitted for that tuple only: text derived (exact copy) from
        field B's admitted text does not license writing it into field A -
        at the in-process sink and at the worker, which recomputes the
        binding from the request rather than trusting the sent row."""
        class _Acc:
            def __init__(self, name): self._name = name
            def get_name(self): return self._name
            def get_role_name(self): return "edit"

        written: List[Any] = []
        monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
        monkeypatch.setattr(_helpers, "Atspi", type("Atspi", (), {"EditableText": type("E", (), {
            "set_text_contents": staticmethod(lambda acc, text: written.append((acc._name, text)) or True)})}))
        grant = best_effort_grant("fill_form", self._FORM, context=admission_context())
        with _installed(grant) as context:
            row = authority.derive_material("text", "BETA", basis="exact", source="BETA")
            assert row["tuples"] == [1]  # field B's tuple only (index 0 is field A)
            appended = authority.derive_material("text", "!BETA", basis="append", source="BETA", before="!")
            assert appended["tuples"] == [1]
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._editable_set_text(_Acc("Field A"), "BETA")
            assert info.value.code == "authority_argument_mismatch"
            with pytest.raises(AuthorityRefusedError):
                _helpers._editable_set_text(_Acc("Field A"), "!BETA")
            assert _helpers._editable_set_text(_Acc("Field B"), "!BETA") is True
            # A source admitted by no tuple derives nothing.
            with pytest.raises(AuthorityRefusedError):
                authority.derive_material("text", "GAMMA", basis="exact", source="GAMMA")
        assert written == [("Field B", "!BETA")]
        # Worker boundary: the sent derivation names field A's tuple; the
        # worker recomputes it as field B's and refuses the swap. An append
        # row must additionally name a `before` this worker's OWN read
        # returned under this grant (a real read dispatch seeds it) - a
        # provenance the caller cannot describe into existence.
        grant = best_effort_grant("fill_form", self._FORM,
                                  context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID,
                                                            target_identity=dict(_WORKER_RECIPIENT)))
        forged = [{"key": "text", "value": "BETA", "basis": "exact", "source": "BETA", "tuples": [0]}]
        params = worker_request_authority(
            _worker_params(method="set_text", args=[], kwargs={"name": "Field A", "role": "edit", "text": "BETA"}),
            grant=grant,
        )
        params["derived_material"] = forged
        exc = self._refused(params)
        assert exc.receipt["mismatch"]["argument"] == "text"
        # The read resolves Field B's object, as the real ``_find_single``
        # records it (provenance binds to the instance read).
        field_b = {"bus_name": ":1.1", "object_path": "/field/B"}
        monkeypatch.setattr(LinuxBackend, "get_control_state",
                            lambda self, **k: authority.note_resolution(field_b) or {"value": "!"},
                            raising=False)
        a11y_worker._op_backend_call(worker_request_authority(
            _worker_params(method="get_control_state", args=[], kwargs={"name": "Field B", "role": "edit"}),
            grant=grant,
        ))
        admitted = worker_request_authority(
            _worker_params(method="set_text", args=[], kwargs={"name": "Field B", "role": "edit", "text": "!BETA"}),
            grant=grant,
        )
        admitted["derived_material"] = [{"key": "text", "value": "!BETA", "basis": "append",
                                         "source": "BETA", "before": "!"}]
        assert a11y_worker._op_backend_call(admitted) == {"value": "atspi"}


def test_positional_fallback_table_equals_the_real_backend_signatures():
    """The pinned positional table is a copy of the real signatures, for
    every allow-listed mutating method - a new or reordered parameter must
    land in both (the table decides when a backend wraps a method in
    ``*args``)."""
    import inspect

    for method in sorted(a11y_worker._MUTATING_METHODS):
        real = inspect.signature(getattr(LinuxBackend, method))
        names = tuple(
            p.name for p in real.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            and p.name != "self"
        )
        assert a11y_worker._POSITIONAL_FALLBACK[method] == names, method

# ---------------------------------------------------------------------------
# 5. worker boundary
# ---------------------------------------------------------------------------


class _Pipe:
    def __init__(self, lines):
        self.lines = list(lines)
        self.written: List[dict] = []

    def write(self, text):
        self.written.append(json.loads(text))

    def flush(self):
        pass


class _Proc:
    def __init__(self):
        self.stdin = None

    def poll(self):
        return None


class _FakeWorkerClient(A11yClient):
    """An A11yClient whose worker is a scripted reply queue."""

    def __init__(self, replies: List[Dict[str, Any]], *, instance: str = "worker-A"):
        super().__init__()
        self._proc = _Proc()
        self._proc.stdin = _Pipe([])
        self._worker_instance_id = instance
        self._generation = 1
        self._replies = list(replies)

    @property
    def alive(self) -> bool:
        return self._proc is not None

    def _queue_get(self, timeout):
        if not self._replies:
            return None
        reply = self._replies.pop(0)
        if reply is None:
            return None
        return json.dumps({"id": str(self._request_counter), **reply})

    def _terminate(self):
        pass

    def _spawn(self):
        self._generation += 1
        self._worker_instance_id = "worker-B"


#: Sentinel for "the request carries no operation_grant key at all" - the
#: never-defaulted case, distinct from an explicit null record.
_OMITTED = object()


def _reap_xvfb(proc: Optional[subprocess.Popen]) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


@pytest.fixture
def private_xvfb():
    """A private Xvfb on a free :2xx display; never the host display.

    Socket liveness alone cannot prove ownership: a concurrently running
    sibling suite can take the slot between the probe and the bind, and its
    socket then answers for a server we do not own. Xvfb exits when it
    cannot bind, so this fixture's own process staying alive IS the
    ownership proof; a slot whose spawn dies is skipped for the next one.
    """
    if shutil.which("Xvfb") is None:
        pytest.skip("Xvfb is required")
    display: Optional[str] = None
    proc: Optional[subprocess.Popen] = None
    for n in range(200, 300):
        candidate = f":{n}"
        if _display_socket_alive(candidate):
            continue
        proc = subprocess.Popen(
            ["Xvfb", candidate, "-screen", "0", "320x200x24", "-nolisten", "tcp"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break  # could not bind (slot taken): try the next display
            if _display_socket_alive(candidate):
                display = candidate
                break
            time.sleep(0.05)
        if display is not None and proc.poll() is None:
            break
        _reap_xvfb(proc)
        display, proc = None, None
    if display is None or proc is None or proc.poll() is not None:
        pytest.skip("no free :2xx display for a private Xvfb")
    try:
        yield display
    finally:
        _reap_xvfb(proc)


def _spawn_real_worker() -> A11yClient:
    """Start a REAL a11y worker subprocess, skipping cleanly when GI/AT-SPI
    or the accessibility bus is unavailable on this host."""
    try:
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi  # noqa: F401
    except Exception as exc:
        pytest.skip(f"GI/Atspi unavailable: {exc}")
    client = A11yClient()
    try:
        client.start()
    except WorkerError as exc:
        pytest.skip(f"real AT-SPI worker unavailable: {exc}")
    return client


@pytest.fixture
def real_worker():
    client = _spawn_real_worker()
    yield client
    client.stop()


class TestWorkerBoundary:
    def test_grant_crosses_intact_and_reads_carry_context_without_a_dispatch(self):
        """The mutating dispatch carries the grant and a fresh dispatch id;
        a read carries the grant as read context only - the worker records
        what its own reads return - and never a dispatch id, because a read
        consumes nothing and is retryable."""
        client = _FakeWorkerClient([{"status": "ok", "result": {"value": 1}, "execution": {}}] * 2)
        grant = _grant(worker_instance_id="worker-A", provider_instance_generation=1)
        with _installed(grant):
            client.backend_call("click", pid=1, window_id="0x1", mutating=True)
            client.backend_call("snapshot_tree", pid=1, window_id="0x1", mutating=False)
        mutating, read = client._proc.stdin.written
        assert authority.grant_from_wire(mutating["operation_grant"]) == grant
        assert mutating["dispatch_id"].startswith(grant.grant_id + ":")
        assert authority.grant_from_wire(read["operation_grant"]) == grant
        assert "dispatch_id" not in read and "plan_index" not in read

    def test_worker_does_not_reconstruct_authority_from_the_attachment(self, monkeypatch):
        monkeypatch.setattr(a11y_worker, "_BACKEND", None)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _backend())
        entered = []
        monkeypatch.setattr(LinuxBackend, "click", lambda self, *a, **k: entered.append(k) or "atspi", raising=False)
        params = _worker_params(window_id="0x400001", atspi_address={"bus_name": ":1.7", "object_path": "/a"})
        params["kwargs"]["mode"] = "best_effort"
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(params)
        assert info.value.code == "authority_missing"
        assert entered == []

    def test_restart_invalidates_the_old_grant_before_it_is_sent(self):
        client = _FakeWorkerClient([])
        grant = _grant(worker_instance_id="worker-A", provider_instance_generation=1)
        client._spawn()  # the worker was replaced: generation 2, instance B
        with _installed(grant):
            with pytest.raises(AuthorityRefusedError) as info:
                client.backend_call("click", pid=1, window_id="0x1", mutating=True)
        assert info.value.code in ("authority_stale", "authority_wrong_worker")
        assert client._proc.stdin.written == []

    def test_dead_worker_is_not_restarted_to_execute_an_old_grant(self):
        client = _FakeWorkerClient([])
        client._proc = None
        grant = _grant(worker_instance_id="worker-A", provider_instance_generation=1)
        with _installed(grant):
            with pytest.raises(AuthorityRefusedError) as info:
                client.backend_call("click", pid=1, window_id="0x1", mutating=True)
        assert info.value.code == "authority_wrong_worker"

    def test_lost_acknowledgement_marks_may_have_applied_and_refuses_replay(self):
        client = _FakeWorkerClient([None])
        grant = _grant(worker_instance_id="worker-A", provider_instance_generation=1)
        with _installed(grant) as context:
            with pytest.raises(WorkerError) as info:
                client.backend_call("click", pid=1, window_id="0x1", mutating=True)
            assert info.value.outcome == "unknown"
            assert context.remote_lost
            receipt = authority.build_receipt(
                decision=authority.AuthorizationDecision("best_effort", grant=grant),
                execution=context.execution, remote_effects=context.remote_effects,
                remote_lost=True, remote_lost_cause=context.remote_lost,
            )
        assert receipt["primary_outcome"] == "unknown_completion"
        assert receipt["retry_safe"] is False
        assert receipt["requested_mutation_applied"] is None
        assert receipt["effects"][-1]["outcome"] == "may_have_applied"
        assert len(client._proc.stdin.written) == 1

    def test_worker_effects_and_typed_refusals_cross_the_boundary(self):
        effects = [{"sequence": 1, "kind": "atspi.action", "role": "primary", "acknowledgement": "provider_reply", "outcome": "applied", "origin": "worker"}]
        client = _FakeWorkerClient([
            {"status": "ok", "result": {"value": "atspi"}, "execution": {}, "authority_effects": effects},
            {"status": "error", "error": "AuthorityRefusedError: no", "outcome": "not_applied", "execution": {},
             "refusal": {"code": "authority_effect_unlisted", "route": "", "receipt": {"effect": "pointer.button"}, "authority": True}},
        ])
        grant = _grant(worker_instance_id="worker-A", provider_instance_generation=1)
        with _installed(grant) as context:
            client.backend_call("click", pid=1, window_id="0x1", mutating=True)
            assert context.remote_effects == effects
            with pytest.raises(AuthorityRefusedError) as info:
                client.backend_call("click", pid=1, window_id="0x1", mutating=True)
        assert info.value.code == "authority_effect_unlisted"
        assert info.value.receipt == {"effect": "pointer.button"}

    def test_best_effort_requires_explicit_serialized_permission(self):
        client = _FakeWorkerClient([])
        with pytest.raises(AuthorityRefusedError) as info:
            client.backend_call("click", pid=1, window_id="0x1", mutating=True, kwargs={"mode": "best_effort"})
        assert info.value.code == "authority_missing"
        assert client._proc.stdin.written == []

    # -- real worker subprocess boundary ------------------------------------
    #
    # The in-process tests above script the worker. These two exercise the
    # production supervision: a real ``src.platform.a11y_worker`` subprocess
    # over the JSONL pipe. They restore the removed real-subprocess negatives
    # under the grant contract, plus the explicit best-effort
    # positive the old suite never had.

    def test_real_worker_backend_call_without_a_grant_refuses_before_dispatch(self, real_worker):
        """A mutating backend_call that carries no authority record is
        refused by the real worker over the wire, typed, before the backend
        method runs - an omitted record is never defaulted or injected on
        either side of the pipe, and a malformed one is never repaired."""
        for record in (_OMITTED, None, {}, {"mode": "best_effort"}, "grant"):
            expected = "authority_missing" if record in (_OMITTED, None) else "authority_malformed"
            for method, args, kwargs in (
                ("set_text", [], {"text": "x", "name": "__g1_absent__"}),
                ("drag", [1, 1, 2, 2], {}),
            ):
                body: Dict[str, Any] = {
                    "method": method, "pid": 1, "window_id": "0x1",
                    "args": args, "kwargs": kwargs,
                }
                if record is not _OMITTED:
                    body["operation_grant"] = record
                with request_scope() as scope:
                    with pytest.raises(AuthorityRefusedError) as info:
                        real_worker._call("backend_call", body, 10_000, read_only=False)
                    evidence = scope.evidence()
                assert info.value.code == expected, (record, method, info.value)
                assert info.value.outcome == "not_applied"
                # The worker's own recorder crossed the wire saying nothing
                # was dispatched: the refusal preceded every primitive.
                assert evidence.dispatched is False

    @pytest.mark.real_helper_domain
    def test_real_worker_best_effort_grant_crosses_and_merges_worker_effects(self, private_xvfb, monkeypatch):
        """The explicit best-effort positive: a grant admitted for the LIVE
        worker's instance and generation crosses the pipe, the worker
        executes the mutation and reports every effect with origin
        "worker", the parent merges them into its operation context, and
        the built receipt claims no exact recipient."""
        monkeypatch.setenv("DISPLAY", private_xvfb)
        client = _spawn_real_worker()
        try:
            # Safety proof for this test: the worker that will dispatch
            # inherited exactly the private display, never the host's.
            worker_env = dict(
                row.split("=", 1)
                for row in open(f"/proc/{client._proc.pid}/environ", "rb").read().decode().split("\x00")
                if "=" in row
            )
            assert worker_env.get("DISPLAY") == private_xvfb
            decision = authority.admit(
                "act",
                {"mode": "best_effort", "action": {"type": "click", "coords": [30, 30]}},
                admission_context(
                    worker_instance_id=client.worker_instance_id,
                    provider_instance_generation=client.generation,
                    # The grant binds the complete X11 recipient the dispatch
                    # names (recipient binding is not optional).
                    target_identity={"window_id": "0x400001", "pid": 4242},
                ),
            )
            assert decision.grant is not None
            with _installed(decision.grant, contained=True) as context:
                assert client.backend_call(
                    "click", pid=4242, window_id="0x400001",
                    kwargs={"coords": [30, 30]},
                    mutating=True,
                ) == "xdotool"
            rows = context.remote_effects
            assert rows, "the worker reply carried no authority effects"
            assert {row["origin"] for row in rows} == {"worker"}
            assert {"pointer.motion", "pointer.button"} <= {row["kind"] for row in rows}
            assert all(row["outcome"] == "applied" for row in rows)
            receipt = authority.build_receipt(
                decision=decision, execution=context.execution, remote_effects=rows)
            assert receipt["exact_recipient_claimed"] is False
            assert receipt["primary_outcome"] == "applied"
            # The dispatch went to the private Xvfb's X server: the worker's
            # xdotool subprocess answered exit 0 against DISPLAY=:2xx, so no
            # host display was ever addressed. (A pointer-position oracle is
            # deliberately absent: on this shared multi-suite host concurrent
            # Xvfb lifecycles make position reads flaky, and the contract
            # fact is the effect row the worker recorded, not geometry.)
        finally:
            client.stop()

    def test_worker_authority_does_not_persist_into_the_next_request(self, monkeypatch):
        """One authorized backend_call grants nothing to the next one: the
        worker installs authority per request, so a follow-up mutating
        request without its own grant refuses before the backend runs."""
        self._isolate_worker(monkeypatch)
        entered: List[Any] = []
        monkeypatch.setattr(LinuxBackend, "click", lambda self, *a, **k: entered.append(k) or "atspi", raising=False)
        granted = worker_request_authority(_worker_params())
        assert a11y_worker._op_backend_call(dict(granted)) == {"value": "atspi"}
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(_worker_params())
        assert info.value.code == "authority_missing"
        assert len(entered) == 1

    def test_read_only_worker_scope_cannot_input(self, monkeypatch):
        """A read-only worker request runs with NO authority installed: a
        backend method reached during it cannot perform native input."""
        self._isolate_worker(monkeypatch)

        def snapshot_with_input(self, **kwargs):
            _helpers._xdotool("click", "1")  # would be a real click if the read scope carried authority
            return {"controls": []}

        monkeypatch.setattr(LinuxBackend, "snapshot_tree", snapshot_with_input, raising=False)
        with pytest.raises(AuthorityRefusedError) as info:
            a11y_worker._op_backend_call(_worker_params(method="snapshot_tree"))
        assert info.value.code == "authority_missing"

    @staticmethod
    def _isolate_worker(monkeypatch):
        monkeypatch.setattr(a11y_worker, "_BACKEND", None)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _backend())
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))

    def test_worker_refuses_a_worker_that_publishes_no_instance(self, monkeypatch):
        client = A11yClient()
        monkeypatch.setattr(client, "_queue_get", lambda timeout: json.dumps({"status": "ok", "result": {"ready": True}}))
        monkeypatch.setattr(client, "_terminate", lambda: None)

        class _P:
            pid = 1
            stdin = _Pipe([])
            stdout = None
            stderr = None

            def poll(self):
                return None

        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: _P())
        monkeypatch.setattr(client, "_drain_stdout", lambda *a: None)
        monkeypatch.setattr(client, "_drain_stderr", lambda *a: None)
        with pytest.raises(WorkerError, match="worker_instance_id"):
            client._spawn_worker()


class _ScriptedProc:
    """A worker process as the client's supervision sees it: a request pipe
    and a lifetime that only ``terminate``/``kill`` end (``mortal=False``: a
    process whose exit is never observed)."""

    def __init__(self, *, mortal: bool = True) -> None:
        self.pid = 4343
        self.stdin = _Pipe([])
        self.stdin_closed = False
        self.stdin.close = self._close_stdin  # type: ignore[attr-defined]
        self.returncode: Optional[int] = None
        self.signals: List[str] = []
        self._mortal = mortal

    def _close_stdin(self) -> None:
        self.stdin_closed = True

    def poll(self) -> Optional[int]:
        return self.returncode

    def terminate(self) -> None:
        self.signals.append("SIGTERM")
        if self._mortal:
            self.returncode = -15

    def kill(self) -> None:
        self.signals.append("SIGKILL")
        if self._mortal:
            self.returncode = -9

    def wait(self, timeout: Optional[float] = None) -> int:
        if self.returncode is None:
            raise subprocess.TimeoutExpired("a11y-worker", timeout or 0)
        return self.returncode


class _ScriptedRetireClient(A11yClient):
    """The production client - its lock, round trip, reply boundary and
    termination - over a scripted worker that answers one reply (a dict
    envelope, a raw line, or ``None`` for no reply before the deadline)."""

    def __init__(self, reply: Any, *, proc: Optional[_ScriptedProc] = None) -> None:
        super().__init__()
        self._proc = proc or _ScriptedProc()  # type: ignore[assignment]
        self._worker_instance_id = "worker-A"
        self._generation = 1
        self._reply = reply
        self.spawned = 0

    def _queue_get(self, timeout):
        reply, self._reply = self._reply, None
        if reply is None or isinstance(reply, str):
            return reply
        return json.dumps({"id": str(self._request_counter), **reply})

    def _spawn(self):
        self.spawned += 1


class _Issuer(SessionAuthorityMixin):
    """The production issuer's retirement, bound to one worker client."""

    def __init__(self, client: Any) -> None:
        self.backend = type("_Backend", (), {"_a11y_client": client})()


class TestRetirementContainment:
    """The grant is consumed when the operation
    ends, so no worker executes a later request under it. Consumption at the
    worker is the ``retire_grant`` message; a live worker that cannot be
    shown to have retired the grant is terminated before it can serve
    another request, and the receipt says which of the two happened."""

    _ACK = {"status": "ok", "result": {"retired": True, "grant_id": "g-1"}}

    @pytest.mark.parametrize("reply, expected", [
        (_ACK, "confirmed"),
        ({"status": "error", "error": "RuntimeError: not processed", "outcome": "not_applied"}, "worker_terminated"),
        ({"status": "ok", "result": {"retired": False, "grant_id": "g-1"}}, "worker_terminated"),
        ({"status": "ok", "result": {"retired": True, "grant_id": "g-2"}}, "worker_terminated"),
        (None, "worker_terminated"),
        ("{not json", "worker_terminated"),
    ], ids=["acknowledged", "refused", "not-retired", "other-grant", "timed-out", "unreadable"])
    def test_unconfirmed_retirement_terminates_the_worker_and_is_never_replayed(self, reply, expected):
        client = _ScriptedRetireClient(reply)
        proc = client._proc
        assert client.retire_grant("g-1", worker_instance_id="worker-A") == expected
        # Exactly one retirement request reached the worker; a failure is
        # never replayed onto a replacement, and none is spawned here.
        assert [row["op"] for row in proc.stdin.written] == ["retire_grant"]
        assert client.spawned == 0
        if expected == "confirmed":
            assert proc.signals == [] and client.alive
            assert client.worker_instance_id == "worker-A"
        else:
            assert proc.signals and proc.stdin_closed and proc.poll() is not None
            assert client._proc is None and not client.alive
            assert client.worker_instance_id is None

    def test_an_unobservable_exit_is_reported_unreachable_and_the_worker_is_dropped(self):
        proc = _ScriptedProc(mortal=False)
        client = _ScriptedRetireClient({"status": "error", "error": "RuntimeError: x"}, proc=proc)
        assert client.retire_grant("g-1", worker_instance_id="worker-A") == "unreachable"
        assert proc.signals == ["SIGTERM", "SIGKILL"]
        assert proc.stdin_closed and client._proc is None
        assert client.spawned == 0

    def test_no_live_bound_worker_is_worker_gone_and_nothing_is_sent_or_terminated(self):
        other = _ScriptedRetireClient(self._ACK)
        assert other.retire_grant("g-1", worker_instance_id="worker-OLD") == "worker_gone"
        assert other._proc.stdin.written == [] and other._proc.signals == [] and other.alive
        dead = _ScriptedRetireClient(self._ACK)
        dead._proc.returncode = 0
        assert dead.retire_grant("g-1", worker_instance_id="worker-A") == "worker_gone"
        assert dead._proc.stdin.written == [] and dead.spawned == 0

    # -- N11(a): the production path over a REAL worker subprocess ---------

    @staticmethod
    def _refusing_python(tmp_path: Path) -> str:
        """What the client runs as its python: the real worker main loop
        with ONLY its ``retire_grant`` handler replaced by one that fails,
        so the worker stays alive and answers without retiring."""
        script = tmp_path / "refusing_worker.py"
        script.write_text(
            "import os, sys\n"
            "sys.path.insert(0, os.getcwd())\n"
            "from src.platform import a11y_worker as w\n"
            "def _refuse(params):\n"
            "    raise RuntimeError('retire_grant not processed')\n"
            "w._OPS['retire_grant'] = _refuse\n"
            "w.main()\n"
        )
        launcher = tmp_path / "refusing-python"
        launcher.write_text(f"#!/bin/sh\nexec {sys.executable} {script}\n")
        launcher.chmod(0o755)
        return str(launcher)

    _TARGET = {"window_id": "0x400001", "pid": 4242}

    def _admit(self, client: A11yClient) -> authority.AuthorizationDecision:
        decision = authority.admit(
            "act", {"mode": "best_effort", "action": {"type": "click", "coords": [30, 30]}},
            admission_context(worker_instance_id=client.worker_instance_id,
                              provider_instance_generation=client.generation,
                              target_identity=dict(self._TARGET)),
        )
        assert decision.grant is not None
        return decision

    def _operate(self, client: A11yClient) -> OperationAuthority:
        """One admitted operation: its dispatch runs in the worker (a real
        xdotool click on the private display)."""
        decision = self._admit(client)
        context = authority.ExecutionContext(
            grant=decision.grant, ledger=authority.GrantLedger(decision.grant.issuer_instance_id),
            origin="session", provider_generation=lambda: client.generation,
            binding_generation=lambda: None, environment=authority.environment_identity,
            provider_instance=lambda: client.worker_instance_id,
            # A real xdotool click in the worker runs in this operation's own
            # helper domain, reached over the worker's helper channel.
            helper_domain=helper_domain.process_supervisor().open_lifecycle(decision.grant),
        )
        with authority.executing(context):
            assert client.backend_call("click", pid=4242, window_id="0x400001",
                                       kwargs={"coords": [30, 30]}, mutating=True) == "xdotool"
        return OperationAuthority(decision, context, None, {}, {}, {})

    @staticmethod
    def _later_dispatch(client: A11yClient, grant: authority.OperationGrant) -> Any:
        """A later request presenting the ended operation's grant with a
        fresh dispatch id, straight to whatever worker the client reaches."""
        return client._call("backend_call", {
            "method": "click", "pid": 4242, "window_id": "0x400001", "args": [],
            "kwargs": {"coords": [30, 30]}, "operation_grant": grant.to_wire(),
            "dispatch_id": f"{grant.grant_id}:later",
        }, 10_000, read_only=False)

    @pytest.mark.real_helper_domain
    def test_confirmed_retirement_keeps_the_worker_and_consumes_the_grant(self, private_xvfb, monkeypatch):
        monkeypatch.setenv("DISPLAY", private_xvfb)
        client = _spawn_real_worker()
        try:
            pid, instance, generation = client._proc.pid, client.worker_instance_id, client.generation
            operation = self._operate(client)
            issuer = _Issuer(client)
            issuer._retire_operation(operation)
            assert operation.context.remote_retirement == "confirmed"
            assert (client._proc.pid, client.worker_instance_id, client.generation) == (pid, instance, generation)
            # Retirement runs once: a second pass sends nothing, changes nothing.
            sent = client._request_counter
            issuer._retire_operation(operation)
            assert client._request_counter == sent
            assert operation.context.remote_retirement == "confirmed"
            with pytest.raises(AuthorityRefusedError) as info:
                self._later_dispatch(client, operation.grant)
            assert info.value.code == "authority_consumed"
            # The same worker still serves a fresh admission.
            self._operate(client)
            assert client._proc.pid == pid
        finally:
            client.stop()

    @pytest.mark.real_helper_domain
    @pytest.mark.parametrize("failure", ["refused", "timed_out"])
    def test_unconfirmed_retirement_leaves_no_worker_that_executes_the_grant(
            self, private_xvfb, monkeypatch, tmp_path, failure):
        """N11(a): retire refused or timed out -> the bound worker is
        terminated -> a later dispatch under the old grant cannot execute;
        the replacement refuses it, and a fresh grant still executes."""
        monkeypatch.setenv("DISPLAY", private_xvfb)
        client = A11yClient(self._refusing_python(tmp_path) if failure == "refused" else None)
        try:
            client.start()
        except WorkerError as exc:
            pytest.skip(f"real AT-SPI worker unavailable: {exc}")
        try:
            old, instance, generation = client._proc, client.worker_instance_id, client.generation
            operation = self._operate(client)
            if failure == "timed_out":
                os.kill(old.pid, signal.SIGSTOP)
            issuer = _Issuer(client)
            issuer._retire_operation(operation)
            assert operation.context.remote_retirement == "worker_terminated"
            assert old.poll() is not None
            assert not client.alive and client.generation == generation
            sent = client._request_counter
            issuer._retire_operation(operation)
            assert client._request_counter == sent and not client.alive
            with pytest.raises(AuthorityRefusedError) as info:
                self._later_dispatch(client, operation.grant)
            assert info.value.code == "authority_wrong_worker"
            assert client.worker_instance_id not in (None, instance)
            self._operate(client)
        finally:
            client.stop()

    @pytest.mark.real_helper_domain
    @pytest.mark.parametrize("pause_at", ["reply", "containment", "release"])
    def test_unconfirmed_retirement_serializes_competing_dispatch(
            self, private_xvfb, monkeypatch, tmp_path, pause_at):
        """N-1: no request crosses to the old worker while unconfirmed
        retirement owns the client's serialization boundary.

        Three controlled states, each a point where a competing dispatch
        could otherwise be admitted:

        - ``reply``: the retirement request is written to the live old worker
          and its reply is not yet read (lock held);
        - ``containment``: the worker has refused and containment has not run
          (lock held);
        - ``release``: the retirement thread has just given the client lock
          back for the first time. A correct client has contained the worker
          by then, so the contender can only reach a replacement. A client
          that drops the lock after the refusal and re-takes it only to
          terminate leaves the old worker live and reachable here.

        ``reply`` and ``containment`` sample points inside the critical
        section: alone they cannot see a lock dropped and re-taken between
        them. ``release`` samples the boundary itself."""
        monkeypatch.setenv("DISPLAY", private_xvfb)
        client = A11yClient(self._refusing_python(tmp_path))
        try:
            client.start()
        except WorkerError as exc:
            pytest.skip(f"real AT-SPI worker unavailable: {exc}")
        paused, release, observed = threading.Event(), threading.Event(), threading.Event()
        # Set when the retirement thread parks or ends, whichever comes first:
        # a retirement that never holds the client lock cannot open the release
        # window, and must fail promptly rather than by waiting out a timeout.
        settled = threading.Event()
        sent, outcomes, errors = [], {}, []
        threads = []
        try:
            old, instance = client._proc, client.worker_instance_id
            operation = self._operate(client)
            real_lock, pipe = client._lock, old.stdin
            queue_get, terminate = client._queue_get, client._terminate

            def pause():
                paused.set()
                settled.set()
                assert release.wait(10), "retirement window was not released"

            def held_reply(timeout):
                if pause_at == "reply" and threading.current_thread() is retirement:
                    pause()
                return queue_get(timeout)

            def held_terminate():
                if pause_at == "containment" and threading.current_thread() is retirement:
                    pause()
                return terminate()

            class ObservedLock:
                # Preserve the actual RLock, including reentrancy. A failed
                # nonblocking acquisition gives a deterministic handshake:
                # the contender ran and found the serialization boundary held.
                # ``depth`` is written only by the retirement thread: it counts
                # that thread's holds so the ``release`` window parks only once
                # the shared lock is genuinely free, never on a nested exit.
                def __init__(self):
                    self.depth = 0

                def __enter__(self):
                    if threading.current_thread() is dispatch:
                        if real_lock.acquire(blocking=False):
                            return self
                        observed.set()
                    real_lock.acquire()
                    if threading.current_thread() is retirement:
                        self.depth += 1
                    return self

                def __exit__(self, *exc):
                    real_lock.release()
                    if threading.current_thread() is retirement:
                        self.depth -= 1
                        if pause_at == "release" and self.depth == 0 and not paused.is_set():
                            pause()

            class ObservedPipe:
                def write(self, line):
                    result = pipe.write(line)
                    sent.append(json.loads(line))
                    if threading.current_thread() is dispatch:
                        observed.set()
                    return result

                def __getattr__(self, name):
                    return getattr(pipe, name)

            def retire():
                try:
                    outcomes["retirement"] = client.retire_grant(
                        operation.grant.grant_id, worker_instance_id=instance)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    settled.set()

            def compete():
                try:
                    outcomes["dispatch"] = self._later_dispatch(client, operation.grant)
                except BaseException as exc:
                    outcomes["dispatch"] = exc

            retirement = threading.Thread(target=retire)
            dispatch = threading.Thread(target=compete)
            monkeypatch.setattr(client, "_lock", ObservedLock())
            monkeypatch.setattr(client, "_queue_get", held_reply)
            monkeypatch.setattr(client, "_terminate", held_terminate)
            monkeypatch.setattr(old, "stdin", ObservedPipe())
            threads.append(retirement)
            retirement.start()
            assert settled.wait(10), "retirement neither reached the controlled window nor finished"
            assert paused.is_set(), (
                "retirement finished without reaching the controlled window; for the release "
                "window that means it never held and then released the client lock")
            if pause_at != "release":
                # In the release window a correct client has already contained
                # the old worker; the crossing check below decides that, not a
                # precondition.
                assert old.poll() is None and client.worker_instance_id == instance
            before = list(sent)
            threads.append(dispatch)
            dispatch.start()
            if pause_at == "release":
                # The lock is free, so the contender running to completion is
                # the handshake; the timeout only bounds a broken run.
                dispatch.join(10)
            else:
                assert observed.wait(10), "contender reached neither the lock nor the request pipe"
            # If serialization is missing, or dropped before containment, the
            # contender acquires the real lock and writes to the still-live
            # old worker's stdin (recorded by the pipe observer) instead of
            # finding the boundary held or the worker contained. No
            # scheduler-delay assertion is used.
            assert sent == before, "competing dispatch reached the bound worker during retirement"
            if pause_at == "release":
                assert not dispatch.is_alive(), "contender did not complete once the client lock was free"
            release.set()
            for thread in threads:
                thread.join(10)
                assert not thread.is_alive(), "client operation did not finish"
            assert not errors
            assert outcomes["retirement"] == "worker_terminated"
            assert old.poll() is not None
            assert all(row["op"] == "retire_grant" for row in sent), (
                "a non-retirement request reached the old worker once the client lock was released")
            refused = outcomes["dispatch"]
            assert isinstance(refused, AuthorityRefusedError)
            assert refused.code == "authority_wrong_worker"
            assert client._proc.pid != old.pid and client.worker_instance_id not in (None, instance)
            with pytest.raises(AuthorityRefusedError) as info:
                self._later_dispatch(client, operation.grant)
            assert info.value.code == "authority_wrong_worker"
            # Serialization is not a blanket input ban: replacement authority
            # still reaches the real worker and executes its native click.
            self._operate(client)
        finally:
            release.set()
            for thread in threads:
                thread.join(10)
            client.stop()


# ---------------------------------------------------------------------------
# 6. sink enforcement - direct calls that bypass admission
# ---------------------------------------------------------------------------


class TestSinkEnforcement:
    #: One grammar-valid argv per mutating verb: the guard must refuse it
    #: without a grant BEFORE any subprocess. A new verb must add its row
    #: here, so the no-grant property is proven for the whole set.
    _MUTATING_ARGV = {
        "click": ("click", "1"),
        "mousedown": ("mousedown", "1"),
        "mouseup": ("mouseup", "1"),
        "mousemove": ("mousemove", "1", "2"),
        "key": ("key", "a"),
        "keydown": ("keydown", "Shift_L"),
        "keyup": ("keyup", "Shift_L"),
        "type": ("type", "--", "x"),
        "windowactivate": ("windowactivate", "0x123"),
        "windowfocus": ("windowfocus", "0x123"),
        "windowsize": ("windowsize", "0x123", "10", "20"),
        "windowmove": ("windowmove", "0x123", "10", "20"),
    }

    def test_xdotool_mutating_verbs_refuse_without_a_grant(self, native):
        assert set(self._MUTATING_ARGV) == set(_helpers._XDOTOOL_MUTATING_VERBS)
        for verb, argv in sorted(self._MUTATING_ARGV.items()):
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._xdotool(*argv)
            assert info.value.code == "authority_missing", verb
        assert native.xdotool == []
        # Reads are not effects.
        _helpers._xdotool("getactivewindow")
        assert native.xdotool == [("getactivewindow",)]

    def test_xdotool_refuses_a_kind_the_grant_does_not_list(self, native):
        with _installed(_grant(action_type="hover")):
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._xdotool("click", "1")
        assert info.value.code == "authority_effect_unlisted"
        assert native.xdotool == []

    def test_atspi_primitives_refuse_without_a_grant(self, monkeypatch):
        class _Enabled:
            def do_action(self, index):
                raise AssertionError("DoAction reached")

            def get_component(self):
                raise AssertionError("component reached")

        monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
        monkeypatch.setattr(_helpers, "_component_is_focused", lambda acc: False)
        monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
        monkeypatch.setattr(_helpers, "Atspi", object())
        for call in (
            lambda: _helpers._do_action(_Enabled(), 0),
            lambda: _helpers._editable_set_text(_Enabled(), "x"),
            lambda: _helpers._component_grab_focus(_Enabled()),
            lambda: _helpers._select_table_row(_Enabled(), 0),
        ):
            with pytest.raises(AuthorityRefusedError) as info:
                call()
            assert info.value.code == "authority_missing"

    def test_clipboard_restore_and_process_signals_refuse_without_a_grant(self, native):
        assert _helpers._restore_clipboard_text("previous") is False
        assert native.popen == []
        backend = _backend()
        backend._launch_pid = 99999
        backend._proc = None
        with pytest.raises(InputError):
            backend.close_app()
        with pytest.raises(AuthorityRefusedError) as info:
            backend.launch("true")
        assert info.value.code == "authority_missing"
        assert native.popen == []

    def test_windows_dispatch_leg_refuses_without_a_grant(self):
        from src.backends.win import _helpers as win_helpers

        with pytest.raises(AuthorityRefusedError) as info:
            win_helpers._dispatch_leg(True, "pyautogui.click", detail="click_at")
        assert info.value.code == "authority_missing"
        with _installed(_grant(action_type="hover")):
            with pytest.raises(AuthorityRefusedError) as info:
                win_helpers._dispatch_leg(True, "pyautogui.click", detail="click_at")
        assert info.value.code == "authority_effect_unlisted"
        with _installed(_grant()) as context:
            win_helpers._dispatch_leg(True, "pyautogui.click", detail="click_at")
        assert [e.kind for e in context.execution.effects] == ["pointer.button"]

    def test_unknown_effect_kind_is_never_permitted(self):
        with _installed(_grant()):
            with pytest.raises(AuthorityRefusedError) as info:
                authority.require_effect("pointer.teleport")
        assert info.value.code == "authority_effect_unlisted"

    def test_effect_budget_is_bounded(self):
        with _installed(_grant()):
            for _ in range(authority.BEST_EFFORT_MAX_EFFECTS):
                authority.require_effect(authority.POINTER_MOTION).applied()
            with pytest.raises(AuthorityRefusedError) as info:
                authority.require_effect(authority.POINTER_MOTION)
        assert info.value.code == "authority_effect_budget_exhausted"


# ---------------------------------------------------------------------------
# 7. evidence
# ---------------------------------------------------------------------------


class TestEvidence:
    def test_pre_effect_refusal_receipt(self, tmp_path):
        session = _session(tmp_path)
        response = session.process({"command": "act", "action": {"type": "click", "name": "x"}, "mode": "exact"})
        receipt = response["authorization"]
        assert receipt == {**receipt, "decision": "denied", "primary_outcome": "refused", "applied_prefix": [],
                           "uncertainty": None, "retry_safe": True, "requested_mutation_applied": False}
        assert receipt["denial"]["code"] == "route_unqualified"

    def test_applied_auxiliary_then_primary_refusal(self):
        grant = _grant(action_type="click")
        with _installed(grant) as context:
            authority.require_effect(authority.FOCUS_ACTIVATE, detail="windowactivate").applied()
            with pytest.raises(AuthorityRefusedError):
                authority.require_effect(authority.KEYBOARD_TEXT, detail="type")
        receipt = authority.build_receipt(
            decision=authority.AuthorizationDecision("best_effort", grant=grant), execution=context.execution,
        )
        assert [e["outcome"] for e in receipt["effects"]] == ["applied"]
        assert receipt["applied_prefix"] == [1]
        assert receipt["primary_outcome"] == "not_applied"
        assert receipt["retry_safe"] is False

    def test_partial_and_may_have_applied_from_a_timed_out_primitive(self, native):
        native.timeout_verbs.add("click")
        backend = _backend()
        grant = _grant()
        with _installed(grant) as context:
            with pytest.raises(subprocess.TimeoutExpired):
                backend.click_at(1, 1)
        outcomes = [(e.kind, e.outcome, e.cause) for e in context.execution.effects]
        assert outcomes[-1] == ("pointer.button", "may_have_applied", "xdotool timed out after invocation")
        assert all(o == "applied" for _k, o, _c in outcomes[:-1])
        receipt = authority.build_receipt(
            decision=authority.AuthorizationDecision("best_effort", grant=grant), execution=context.execution,
        )
        assert receipt["primary_outcome"] == "unknown_completion"
        assert receipt["uncertainty"]["cause"] == "xdotool timed out after invocation"
        assert receipt["retry_safe"] is False
        assert receipt["requested_mutation_applied"] is None

    def test_cancellation_leaves_open_permits_uncertain_and_prefix_intact(self):
        grant = _grant()
        ledger = authority.GrantLedger(grant.issuer_instance_id)
        context = authority.ExecutionContext(grant, ledger, "session", lambda: None, lambda: None, authority.environment_identity)
        with pytest.raises(KeyboardInterrupt):
            with authority.executing(context):
                authority.require_effect(authority.FOCUS_ACTIVATE).applied()
                authority.require_effect(authority.POINTER_BUTTON)  # dispatched, never acknowledged
                raise KeyboardInterrupt
        assert [e.outcome for e in context.execution.effects] == ["applied", "may_have_applied"]

    def test_evidence_is_monotonic(self):
        earlier = {"effects": [{"sequence": 1, "kind": "pointer.button", "role": "primary", "acknowledgement": "dispatch_only", "outcome": "may_have_applied"}],
                   "applied_prefix": [1], "retry_safe": False, "requested_mutation_applied": None}
        later = {"effects": [{"sequence": 1, "kind": "pointer.button", "role": "primary", "acknowledgement": "dispatch_only", "outcome": "not_applied"}],
                 "applied_prefix": [], "retry_safe": True, "requested_mutation_applied": False, "decision": "denied", "primary_outcome": "refused"}
        merged = authority.merge_receipts(earlier, later)
        assert merged["effects"][0]["outcome"] == "may_have_applied"
        assert merged["applied_prefix"] == [1]
        assert merged["retry_safe"] is False
        assert merged["requested_mutation_applied"] is None
        assert merged["primary_outcome"] == "refused"  # the later denial describes the remainder
        assert authority.merge_outcome("applied", "not_applied") == "applied"
        assert authority.merge_outcome("may_have_applied", "applied") == "applied"
        assert authority.merge_outcome("not_applied", "may_have_applied") == "may_have_applied"

    def test_session_receipt_carries_the_worker_lost_acknowledgement(self, tmp_path, monkeypatch):
        """A worker that answered nothing after a mutating write leaves the
        public receipt at unknown completion with the whole dispatch
        may-have-applied, and the response's outcome stays unknown."""
        backend = FakeBackend()
        session = _session(tmp_path, backend)

        def lose(*a, **k):
            context = authority.current_context()
            assert context is not None
            context.remote_lost = "worker_reply_timed_out"
            raise WorkerError("lost", outcome="unknown")

        backend.click = lose
        response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "best_effort", "observe": False})
        receipt = response["authorization"]
        assert receipt["primary_outcome"] == "unknown_completion"
        assert receipt["retry_safe"] is False
        assert receipt["requested_mutation_applied"] is None
        assert receipt["effects"][-1] == {**receipt["effects"][-1], "kind": "worker.dispatch", "outcome": "may_have_applied"}

    @staticmethod
    def _journal_rows(session: DesktopSession, kind: str) -> List[Dict[str, Any]]:
        path = session.output / "runjournal.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        return [row for row in rows if row.get("type") == kind]

    class _RetiringClient:
        """A live worker as the issuer sees it: bound at admission, told the
        retirement at the end of the operation."""

        def __init__(self, answer: Any = "confirmed") -> None:
            self.worker_instance_id = "worker-instance-1"
            self.generation = 1
            self.alive = True
            self.retired: List[str] = []
            self.retired_before_attach: Optional[bool] = None
            self._answer = answer

        def ensure_running(self) -> bool:
            return True

        def retire_grant(self, grant_id: str, *, worker_instance_id: Optional[str] = None) -> Any:
            self.retired.append(grant_id)
            if isinstance(self._answer, BaseException):
                raise self._answer
            return self._answer

    def test_public_receipt_and_journal_carry_the_retirement_outcome(self, tmp_path):
        """The protocol says the receipt records ``remote_retirement``: the
        grant is retired at the worker BEFORE the receipt is attached, so
        the public response and the journal row carry the actual outcome the
        client reported - ``confirmed``, ``worker_terminated`` (not
        acknowledged, so the bound worker was terminated), ``worker_gone``,
        ``unreachable`` - ``not_bound`` when no worker was bound, and
        ``unreachable`` whenever the client raised or answered something
        that is not an outcome, which the issuer cannot vouch for."""
        for client, expected in (
            (self._RetiringClient("confirmed"), "confirmed"),
            (self._RetiringClient("worker_terminated"), "worker_terminated"),
            (self._RetiringClient("worker_gone"), "worker_gone"),
            (self._RetiringClient("unreachable"), "unreachable"),
            (self._RetiringClient(WorkerError("pipe closed")), "unreachable"),
            (self._RetiringClient(True), "unreachable"),
            (None, "not_bound"),
        ):
            backend = FakeBackend()
            backend._a11y_client = client
            session = _session(tmp_path / expected / str(id(client)), backend)
            response = session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "best_effort", "observe": False})
            receipt = response["authorization"]
            assert receipt["remote_retirement"] == expected, receipt
            if client is not None:
                assert client.retired == [receipt["grant_id"]]
            rows = self._journal_rows(session, "dispatch_finished")
            assert rows and rows[-1]["authorization"] == receipt
            assert session.operation_authority_receipt() is None or session.operation_authority_receipt()["remote_retirement"] == expected

    def test_unwind_publishes_the_retirement_outcome_everywhere(self, tmp_path):
        """A cancellation after a real dispatch mark: the execution is closed
        naming the interruption, the grant is retired at the worker, and
        only then is the receipt frozen - so the exception's
        ``authorization``, the journal error row and
        ``operation_authority_receipt()`` all carry ``remote_retirement``
        and are one and the same receipt."""
        client = self._RetiringClient("confirmed")
        backend = FakeBackend()
        backend._a11y_client = client
        session = _session(tmp_path, backend)

        def interrupted(*a, **k):
            authority.require_effect(authority.ATSPI_ACTION, detail="DoAction")
            from src.platform.dispatch_scope import mark

            mark()
            raise KeyboardInterrupt

        backend.click = interrupted
        with pytest.raises(KeyboardInterrupt) as info:
            session.process({"command": "act", "action": {"type": "click", "name": "Full audit", "role": "button"}, "mode": "best_effort", "observe": False})
        receipt = info.value.authorization
        assert receipt["remote_retirement"] == "confirmed"
        assert receipt["interrupted"] == "KeyboardInterrupt interrupted the operation"
        assert receipt["primary_outcome"] == "unknown_completion"
        assert receipt["retry_safe"] is False
        assert client.retired == [receipt["grant_id"]]
        assert session.operation_authority_receipt() == receipt
        rows = self._journal_rows(session, "dispatch_finished")
        assert rows and rows[-1]["authorization"] == receipt
        assert rows[-1]["retry_safe"] is False

    def test_worker_interruption_finalizes_open_permits(self, monkeypatch):
        monkeypatch.setattr(a11y_worker, "_BACKEND", None)
        monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _backend())
        monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))

        def interrupted(self, *a, **k):
            authority.require_effect(authority.ATSPI_ACTION, detail="DoAction")
            raise KeyboardInterrupt

        monkeypatch.setattr(LinuxBackend, "click", interrupted, raising=False)
        params = worker_request_authority(_worker_params())
        with pytest.raises(KeyboardInterrupt):
            a11y_worker._op_backend_call(params)
        effects = a11y_worker._authority_effects(params)
        assert [(e["kind"], e["outcome"]) for e in effects] == [("atspi.action", "may_have_applied")]


# ---------------------------------------------------------------------------
# 8. cleanup
# ---------------------------------------------------------------------------


class TestCleanup:
    def test_owned_button_release_after_our_press_is_authorized(self, native):
        """The drag's own press acquires pointer.button:1; exactly that
        record authorizes the release, which is recorded as cleanup and
        consumes the ownership."""
        backend = _backend()
        with _installed(_grant(action_type="drag")) as context:
            backend.drag(1, 1, 5, 5)
        assert native.input_verbs[:2] == ["mousemove", "mousedown"]
        assert native.input_verbs[-1] == "mouseup"
        press = context.execution.effects[1]
        release = context.execution.effects[-1]
        assert (press.kind, press.role, press.resource) == ("pointer.button", "primary", "pointer.button:1")
        assert (release.kind, release.role, release.outcome) == ("pointer.button", "cleanup", "applied")
        assert release.resource == "pointer.button:1"
        assert context.execution.owned_resources("pointer.button") == {}

    def test_unowned_button_release_is_withheld(self, native):
        with _installed(_grant(action_type="drag")):
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._xdotool("mouseup", "1")
        assert info.value.code == "cleanup_unauthorized"
        assert native.xdotool == []

    def test_clipboard_restore_only_after_our_own_write(self, native, monkeypatch):
        """The paste path's write acquires the clipboard value it wrote; the
        restore releases exactly that value and only when the present state
        proves ownership: our own text, or a selection the server positively
        reports as unowned. A concurrent actor's text copy withholds
        (``cleanup_ownership_lost``); a foreign NON-TEXT clipboard (an
        image) withholds the same way and is preserved; a state that could
        not be read withholds as ``cleanup_ownership_unproven`` - inability
        to prove ownership is not proof of ownership."""
        backend = _backend()
        text = "long\n" * 60
        monkeypatch.setattr(_helpers, "_read_clipboard_text", lambda: text)

        def run(state, expected):
            monkeypatch.setattr(_helpers, "_clipboard_ownership_state", lambda: state)
            with _installed(_grant(action_type="type_text")) as context:
                assert backend.type_text(text=text) == expected
            return context

        context = run(text, "xclip_paste:clipboard_restored")
        kinds = [(e.kind, e.role) for e in context.execution.effects]
        assert kinds == [("clipboard.write", "primary"), ("keyboard.key", "primary"), ("clipboard.restore", "cleanup")]
        assert context.execution.effects[0].material == {"text": text}
        assert context.execution.owned["clipboard:clipboard"]["released"] is True
        context = run(authority.resource_unowned(), "xclip_paste:clipboard_restored")
        assert context.execution.owned["clipboard:clipboard"]["released"] is True
        for state, code in (
            ("CONCURRENT USER COPY", "cleanup_ownership_lost"),
            ({"format": "non-text", "formats": ["image/png"]}, "cleanup_ownership_lost"),
            (authority.ownership_unknown("xclip -o exited 1"), "cleanup_ownership_unproven"),
            (None, "cleanup_ownership_lost"),
        ):
            context = run(state, f"xclip_paste:clipboard_restore_withheld:{code}")
            assert context.execution.owned["clipboard:clipboard"]["released"] is False
        # Only the two proven scenarios' restores ever forked an xclip.
        assert len([p for p in native.popen if "-loops" not in p]) == 2

    # -- a restore writes back only the preimage it displaced --

    _PASTE = "long\n" * 60

    def _paste(self, native, monkeypatch, *, preimage, state=None, during_paste=None):
        """The production paste path (read the preimage, write and acquire,
        ctrl+v, restore) under a fresh ``type_text`` grant. ``state`` is the
        clipboard reading the restore sees (default: still our paste);
        ``during_paste`` runs at the ctrl+v primitive - after the acquisition
        and before the production restore, in the same execution."""
        monkeypatch.setattr(_helpers, "_read_clipboard_text", lambda: preimage)
        monkeypatch.setattr(_helpers, "_clipboard_ownership_state",
                            lambda: self._PASTE if state is None else state)

        def run(binary, cmd, **kwargs):
            if cmd[1:] == ["key", "ctrl+v"] and during_paste is not None:
                during_paste()
            return native.run(binary, cmd, **kwargs)

        monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", run)
        with _installed(_grant(action_type="type_text")) as context:
            method = _backend().type_text(text=self._PASTE)
        return method, context

    @staticmethod
    def _restored(native) -> List[str]:
        """The bytes every restore (an xclip without ``-loops``) received."""
        return [text for argv, text in native.xclip_writes if "-loops" not in argv]

    @pytest.mark.parametrize("preimage", ["previous", "", "ünï\ncødé\n"],
                             ids=["text", "empty_text", "multiline_unicode"])
    def test_restore_writes_back_exactly_the_acquired_preimage(self, native, monkeypatch, preimage):
        """The paste's write binds the text it displaced; the restore of
        exactly that text, ownership intact, is admitted, writes those bytes
        and consumes the ownership row. An empty text clipboard is a real
        preimage, not "nothing to restore"."""
        method, context = self._paste(native, monkeypatch, preimage=preimage)
        assert method == "xclip_paste:clipboard_restored"
        assert self._restored(native) == [preimage]
        assert (context.execution.effects[-1].kind, context.execution.effects[-1].outcome) == (
            authority.CLIPBOARD_RESTORE, authority.APPLIED)
        assert context.execution.owned["clipboard:clipboard"]["released"] is True

    @pytest.mark.parametrize("preimage, presented", [
        ("previous", "SUBSTITUTED"),
        ("previous", "PREVIOUS"),  # same length: content, not size, is bound
        ("previous", "previous "),  # byte-exact: a near miss is another payload
        ("previous", ""),  # an empty write replaces the preimage too
        ("", "SUBSTITUTED"),
    ], ids=["other_text", "same_length", "near_miss", "empty_for_text", "text_for_empty"])
    def test_a_substituted_restore_payload_refuses_and_writes_nothing(self, native, monkeypatch,
                                                                     preimage, presented):
        """Cleanup authority is not clipboard-write authority. After the
        acquisition, with ownership intact, a caller presenting any payload
        other than the acquired preimage is refused ``cleanup_unauthorized``
        before any xclip is forked; no restore row is recorded for it, and
        its refusal names no clipboard bytes. The ownership row survives, so
        the legitimate restore that follows still runs."""
        attempt: Dict[str, Any] = {}

        def substitute():
            attempt["returned"] = _helpers._restore_clipboard_text(presented)
            attempt["receipt"] = _helpers._clipboard_restore_receipt()
            attempt["rows"] = [e.kind for e in authority.current_context().execution.effects]
            attempt["writes"] = self._restored(native)

        method, _context = self._paste(native, monkeypatch, preimage=preimage, during_paste=substitute)
        assert attempt["returned"] is False
        assert attempt["receipt"]["code"] == "cleanup_unauthorized"
        assert attempt["writes"] == []
        assert authority.CLIPBOARD_RESTORE not in attempt["rows"]
        assert "SUBSTITUTED" not in attempt["receipt"]["detail"]
        assert "previous" not in attempt["receipt"]["detail"]
        assert method == "xclip_paste:clipboard_restored"
        assert self._restored(native) == [preimage]

    def test_without_a_text_preimage_no_restore_payload_is_authorized(self, native, monkeypatch):
        """A non-text or unreadable clipboard binds no preimage: the paste
        reports nothing to restore, and whatever a caller presents is
        refused - owning the pasted value is no licence to write something
        else in its place."""
        attempt: Dict[str, Any] = {}

        def substitute():
            attempt["returned"] = _helpers._restore_clipboard_text("SUBSTITUTED")
            attempt["code"] = _helpers._clipboard_restore_receipt()["code"]

        method, context = self._paste(native, monkeypatch, preimage=None, during_paste=substitute)
        assert attempt == {"returned": False, "code": "cleanup_unauthorized"}
        assert method == "xclip_paste:clipboard_restore_withheld:nothing_to_restore"
        assert self._restored(native) == []
        assert context.execution.owned["clipboard:clipboard"]["released"] is False

    def test_ownership_loss_withholds_even_the_acquired_preimage(self, native, monkeypatch):
        """A matching payload is necessary, never sufficient: another actor's
        copy after the acquisition withholds the restore of the exact
        preimage (``cleanup_ownership_lost``), nothing is written and the
        ownership row stays unreleased."""
        method, context = self._paste(native, monkeypatch, preimage="previous", state="CONCURRENT USER COPY")
        assert method == "xclip_paste:clipboard_restore_withheld:cleanup_ownership_lost"
        assert self._restored(native) == []
        assert authority.CLIPBOARD_RESTORE not in [e.kind for e in context.execution.effects]
        assert context.execution.owned["clipboard:clipboard"]["released"] is False

    def test_a_preimage_bound_by_one_operation_authorizes_no_restore_in_another(self, native, monkeypatch):
        """Binding is per acquisition, per execution. Operation A binds X and
        its restore is withheld (ownership lost), so A's row stays owned.
        Operation B - a fresh grant with its own acquisition of Z - cannot
        restore A's X although text, route and grant shape match; B's own
        restore of Z still runs. An operation that acquired nothing restores
        nothing."""
        method_a, context_a = self._paste(native, monkeypatch, preimage="X OF A", state="FOREIGN COPY")
        assert method_a == "xclip_paste:clipboard_restore_withheld:cleanup_ownership_lost"
        assert context_a.execution.owned["clipboard:clipboard"]["released"] is False
        attempt: Dict[str, Any] = {}

        def present_a():
            attempt["returned"] = _helpers._restore_clipboard_text("X OF A")
            attempt["code"] = _helpers._clipboard_restore_receipt()["code"]

        method_b, _context_b = self._paste(native, monkeypatch, preimage="Z OF B", during_paste=present_a)
        assert attempt == {"returned": False, "code": "cleanup_unauthorized"}
        assert method_b == "xclip_paste:clipboard_restored"
        with _installed(_grant(action_type="type_text")):
            assert _helpers._restore_clipboard_text("X OF A") is False
            assert _helpers._clipboard_restore_receipt()["code"] == "cleanup_unauthorized"
        assert self._restored(native) == ["Z OF B"]

    def test_the_guard_binds_a_clipboard_restore_to_the_acquired_preimage(self):
        """The guard itself, for any sink: an acquisition binds the displaced
        text, and a cleanup presenting its payload is admitted only for
        exactly that text, once. A refusal precedes any effect row and its
        receipt carries lengths, never bytes. An acquisition that bound no
        preimage admits no payload."""
        with _installed(_grant(action_type="type_text")) as context:
            write = authority.require_effect(authority.CLIPBOARD_WRITE, material={"text": "PASTED"})
            write.applied()
            write.acquired("clipboard", "clipboard", state="PASTED", preimage="USER TEXT")

            def restore(payload):
                return authority.require_effect(authority.CLIPBOARD_RESTORE, role=authority.CLEANUP,
                                                cleanup_of="clipboard", current_state="PASTED",
                                                restore_payload=payload)

            for presented in ("OTHER TEXT", "USER TEXT\n", None):
                with pytest.raises(AuthorityRefusedError) as info:
                    restore(presented)
                assert info.value.code == "cleanup_unauthorized"
                assert info.value.receipt["detail"] == "restore_payload_mismatch"
                assert info.value.receipt["acquired_preimage"] == {"type": "text", "length": 9}
                blob = json.dumps(info.value.receipt, default=str) + str(info.value)
                assert "USER TEXT" not in blob and "OTHER TEXT" not in blob
            assert [e.kind for e in context.execution.effects] == [authority.CLIPBOARD_WRITE]
            permit = restore("USER TEXT")
            permit.applied()
            permit.released()
            with pytest.raises(AuthorityRefusedError) as info:
                restore("USER TEXT")
            assert info.value.code == "cleanup_unauthorized"
        with _installed(_grant(action_type="type_text")):
            write = authority.require_effect(authority.CLIPBOARD_WRITE, material={"text": "PASTED"})
            write.applied()
            write.acquired("clipboard", "clipboard", state="PASTED")
            with pytest.raises(AuthorityRefusedError) as info:
                restore("USER TEXT")
            assert info.value.code == "cleanup_unauthorized"
            assert info.value.receipt["detail"] == "restore_payload_unbound"

    def test_router_modifier_release_is_owned_or_withheld(self, native, monkeypatch):
        """With nothing owned, nothing is released - a plain key press owns
        no modifier - and only a modifier this execution keydown'd is
        released and consumed."""
        backend = _backend()
        monkeypatch.setattr(InputRouter, "_held_modifier_keys", lambda self: [])
        router = InputRouter(backend=backend, a11y_client=None)
        with _installed(_grant(action_type="hover")):
            _value, receipt = router.dispatch_operation(action="hover", operation=lambda: backend.hover_at(1, 1))
        assert "modifier_release_withheld:no_owned_modifiers" in receipt.detail
        assert "keyup" not in native.input_verbs
        with _installed(_grant(action_type="press_key")):
            _value, receipt = router.dispatch_operation(
                action="press_key", operation=lambda: backend.press_key(key="a")
            )
        assert "modifier_release_withheld:no_owned_modifiers" in receipt.detail
        assert "keyup" not in native.input_verbs

        def _own_shift_down() -> str:
            _helpers._xdotool("keydown", "Shift_L", check=True)
            return "xdotool"

        with _installed(_grant(action_type="press_key")):
            _value, receipt = router.dispatch_operation(action="press_key", operation=_own_shift_down)
        assert "modifiers_released" in receipt.detail
        assert native.input_verbs[-2:] == ["keydown", "keyup"]
        assert native.xdotool[-1] == ("keyup", "Shift_L")

    def test_cleanup_conditions_are_rechecked_at_cleanup_time(self):
        """A cleanup listed by the grant is still refused when this execution
        did not acquire its cause. Ownership is judged at cleanup time, and
        one release consumes it: a second release of the same key refuses."""
        with _installed(_grant(action_type="type_text")):
            with pytest.raises(AuthorityRefusedError) as info:
                authority.require_effect(
                    authority.KEYBOARD_MODIFIER_RELEASE, role=authority.CLEANUP,
                    cleanup_of="Control_L",
                )
            assert info.value.code == "cleanup_unauthorized"
            key_permit = authority.require_effect(authority.KEYBOARD_KEY, detail="keydown Control_L")
            key_permit.applied()
            key_permit.acquired("keyboard.modifier", "Control_L")
            release = authority.require_effect(
                authority.KEYBOARD_MODIFIER_RELEASE, role=authority.CLEANUP,
                cleanup_of="Control_L",
            )
            release.applied()
            release.released()
            with pytest.raises(AuthorityRefusedError) as info:
                authority.require_effect(
                    authority.KEYBOARD_MODIFIER_RELEASE, role=authority.CLEANUP,
                    cleanup_of="Control_L",
                )
            assert info.value.code == "cleanup_unauthorized"


# ---------------------------------------------------------------------------
# 9. registry and wire contract
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_registry_is_deny_by_default_and_names_dependencies(self):
        for entry in authority.ROUTE_QUALIFICATIONS.values():
            assert entry.exact_status == authority.UNQUALIFIED
            assert entry.dependency
        assert authority.ROUTE_QUALIFICATIONS["x11.global_pointer"].best_effort is True
        assert authority.ROUTE_QUALIFICATIONS["x11.global_keyboard"].best_effort is True
        assert "AUTH-2" in authority.ROUTE_QUALIFICATIONS["atspi.action"].dependency

    @pytest.mark.parametrize("operation, action, route", [
        ("act", "click", "atspi.action"), ("act", "press_key", "x11.global_keyboard"),
        ("act", {"type": "click", "coords": [1, 1]}, "x11.global_pointer"),
        ("act", {"type": "click", "visual": "t.png"}, "x11.global_pointer"),
        ("act", "hover", "x11.global_pointer"), ("act", "drag", "x11.global_pointer"),
        ("act", "scroll", "x11.global_pointer"), ("type", None, "atspi.text"),
        ("recover", None, "x11.global_keyboard"), ("attach", None, "x11.window_management"),
        ("compositor_key", None, "compositor.keyboard"), ("compositor_click", None, "compositor.native_action"),
    ])
    def test_exact_route_resolution(self, operation, action, route):
        if isinstance(action, dict):
            assert authority.exact_route_for(operation, action["type"], action) == route
        else:
            assert authority.exact_route_for(operation, action) == route

    def test_grant_wire_round_trip_is_exact(self):
        grant = _grant(worker_instance_id="w", provider_instance_generation=2, binding_generation=3)
        wire = json.loads(json.dumps(grant.to_wire()))
        assert authority.grant_from_wire(wire) == grant
        assert set(wire) == set(authority._GRANT_FIELDS)

    def test_x11_native_has_no_effect_capable_primitive(self):
        assert not hasattr(x11_native, "checked_pointer_dispatch")
        assert not hasattr(x11_native, "pointer_route_refusal")
        for name in ("grab_server", "ungrab_server", "fake_motion", "fake_button", "active_pointer_grab", "passive_button_conflict"):
            assert not hasattr(x11_native.NativeX, name)
        assert not hasattr(LinuxBackend, "exact_pointer_dispatch")
        assert not hasattr(LinuxBackend, "refuse_exact_keyboard")
        assert not hasattr(LinuxBackend, "native_input_preflight")
        assert not hasattr(LinuxBackend, "native_modifier_cleanup_permitted")
        with pytest.raises(ModuleNotFoundError):
            __import__("src.platform.native_authority")


# ---------------------------------------------------------------------------
# 10. xdotool single-command grammar
# ---------------------------------------------------------------------------


class TestXdotoolGrammar:
    #: Every argv shape actually invoked under src/ and tests/ must parse:
    #: the grammar may never break a real call site.
    _CALL_SITE_SHAPES = [
        ("getmouselocation",),
        ("getmouselocation", "--shell"),
        ("getactivewindow",),
        ("getwindowname", "111"),
        ("getwindowpid", "111"),
        ("getwindowgeometry", "111"),
        ("getwindowgeometry", "--shell", "111"),
        ("search", "--pid", "123"),
        ("search", "--name", "^Log Diff$"),
        ("search", "--sync", "--onlyvisible", "--maxdepth", "3", "--name", "P"),
        ("mousemove", "1", "2"),
        ("mousemove", "--window", "0x1", "3", "4"),
        ("click", "1"),
        ("click", "5"),
        ("mousedown", "1"),
        ("mouseup", "1"),
        ("key", "a"),
        ("key", "ctrl+a"),
        ("key", "--delay", "10", "a"),
        ("keydown", "Shift_L"),
        ("keyup", "Shift_L"),
        ("type", "--", "hello world"),
        ("type", "earlier"),
        ("type", "--window", "0x1", "--", "x y"),
        ("windowactivate", "0x123"),
        ("windowfocus", "0x123"),
        ("windowsize", "0x400001", "800", "600"),
        ("windowmove", "0x1", "10", "20"),
        ("getwindowfocus",),
        ("getwindowfocus", "-f"),
        ("getdisplaygeometry",),
    ]

    def test_every_real_call_site_argv_shape_parses(self):
        for shape in self._CALL_SITE_SHAPES:
            parsed = _helpers._parse_xdotool(shape)
            assert parsed["verb"] == shape[0], shape

    def test_parsed_material_binds_what_will_actually_run(self):
        assert _helpers._parse_xdotool(("mousemove", "110", "110"))["effects"] == [
            {"material": {"coords": [110, 110]}}]
        assert _helpers._parse_xdotool(("click", "1"))["effects"] == [
            {"material": {"button": "1"}}]
        assert _helpers._parse_xdotool(("keydown", "Shift_L"))["effects"] == [
            {"material": {"key": "Shift_L"}, "detail": "xdotool keydown Shift_L",
             "acquire": ("keyboard.modifier", "Shift_L")}]
        assert _helpers._parse_xdotool(("keyup", "Shift_L"))["effects"] == [
            {"material": {"key": "Shift_L"}, "detail": "xdotool keyup Shift_L",
             "cleanup_of": "Shift_L"}]
        assert _helpers._parse_xdotool(("windowsize", "0x1", "800", "600"))["effects"] == [
            {"material": {"window_id": "0x1", "width": 800, "height": 600},
             "detail": "xdotool windowsize 0x1"}]
        with pytest.raises(ValueError, match="xdotool_command_chain_refused"):
            _helpers._parse_xdotool(("key", "a", "b"))
        assert _helpers._parse_xdotool(("getwindowfocus",))["kind"] is None

    def test_read_first_command_chain_is_refused_without_a_subprocess(self, native):
        with pytest.raises(ValueError, match="xdotool_command_chain_refused"):
            _helpers._xdotool("getwindowfocus", "key", "c", check=True)
        assert native.xdotool == []

    @pytest.mark.parametrize("argv, code", [
        (("getwindowfocus", "key", "c"), "xdotool_command_chain_refused"),
        (("getactivewindow", "key", "c"), "xdotool_command_chain_refused"),
        (("click", "1", "key", "c"), "xdotool_command_chain_refused"),
        (("search", "--name", "p", "windowactivate", "1"), "xdotool_command_chain_refused"),
        (("getwindowname", "1", "2"), "xdotool_command_chain_refused"),
        (("windowsize", "0x1", "10"), "xdotool_command_arity"),
        (("mousemove", "1"), "xdotool_command_arity"),
        (("type",), "xdotool_command_arity"),
        (("frobnicate", "x"), "xdotool_unknown_command"),
        (("windowminimize", "0x1"), "xdotool_unknown_command"),
        (("windowclose", "12345"), "xdotool_unknown_command"),
        (("windowkill", "12345"), "xdotool_unknown_command"),
        (("key", "windowclose"), "xdotool_command_chain_refused"),
        (("windowactivate", "0x1", "windowclose", "12345"), "xdotool_command_chain_refused"),
        (("key", "--clearmodifiers", "a"), "xdotool_bad_option"),
        (("search", "--maxdepth"), "xdotool_bad_option"),
        (("click", "--repeat", "3", "1"), "xdotool_bad_option"),
        (("key", "a", "mousemove", "350", "350"), "xdotool_command_chain_refused"),
        (("keydown", "a", "mousemove", "300", "300", "keyup", "a"), "xdotool_command_chain_refused"),
        (("keyup", "Shift_L", "click", "1"), "xdotool_command_chain_refused"),
        (("key", "type"), "xdotool_command_chain_refused"),
        (("key", "ctrl+exec"), "xdotool_command_chain_refused"),
        (("key", "a b"), "xdotool_bad_keystroke"),
        (("key", "-x"), "xdotool_bad_keystroke"),
    ])
    def test_bad_argv_is_refused_with_code_like_message(self, native, argv, code):
        with pytest.raises(ValueError, match=code):
            _helpers._xdotool(*argv)
        assert native.xdotool == []

    def test_text_data_is_never_parsed_as_commands_but_keys_are_one_keystroke(self):
        """``type`` is the one verb xdotool never chains out of, so verb
        words in its text are data. ``key``/``keydown``/``keyup`` are the
        opposite: xdotool stops at the first command word and RUNS it, so
        the grammar admits exactly one keystroke-shaped token and refuses
        anything that names a command."""
        parsed = _helpers._parse_xdotool(("type", "--", "key c windowactivate 5"))
        assert parsed["effects"] == [{"material": {"text": "key c windowactivate 5"}}]
        with pytest.raises(ValueError, match="xdotool_command_chain_refused"):
            _helpers._parse_xdotool(("key", "type", "c"))
        assert [e["material"] for e in _helpers._parse_xdotool(("key", "ctrl+shift+t"))["effects"]] == [
            {"key": "ctrl+shift+t"}]


# ---------------------------------------------------------------------------
# 10b. ICCCM WM_DELETE_WINDOW close request (fixed helper role)
# ---------------------------------------------------------------------------


class TestICCCMCloseRequest:
    """The close sink's own accounting, exercised with a non-delivering
    transport: the real ``_request_window_close`` runs and only the covered
    helper call is replaced by a completed process carrying the program's
    exact status lines. No launcher and no X traffic."""

    XID = 0x400001

    @staticmethod
    def _grant(xid: int = XID, *, now: Optional[float] = None) -> authority.OperationGrant:
        decision = authority.admit(
            "act", {"mode": "best_effort", "action": {"type": "close_window"}},
            admission_context(target_identity={"window_id": str(xid)}), now=now,
        )
        assert decision.grant is not None, decision.denial
        return decision.grant

    @staticmethod
    def _fake_helper(monkeypatch, stdout: str = "", *, raise_exc=None, calls=None):
        def run(binary, cmd, *, timeout, on_release):
            if calls is not None:
                calls.append((binary, list(cmd), timeout))
            on_release()
            if raise_exc is not None:
                raise raise_exc
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(_helpers, "_run_contained_helper", run)
        # The host trust scan is modeled explicitly: the non-delivering
        # runner may sit in a nested uid namespace where host-root inodes are
        # unmapped, so the scan's own refusal has a dedicated test below.
        monkeypatch.setattr(_icccm_close, "system_xlib_refusal", lambda: None)

    @staticmethod
    def _restriction(context) -> Optional[Dict[str, Any]]:
        restriction = context.execution.restriction
        return dict(restriction) if restriction is not None else None

    def test_the_role_is_registered_session_only_and_bounded(self):
        contract = helper_domain.process_supervisor().contract(_icccm_close.HELPER_NAME)
        assert contract is _helpers.ICCCM_CLOSE_HELPER_CONTRACT
        assert contract.session_only is True
        assert contract.command == "/usr/bin/python3"
        program = _icccm_close._PROGRAM
        _icccm_close.validate_argv(_icccm_close.helper_argv(self.XID, 1))
        for bad in (
            [contract.command, "-I", "-S", "-c", program, str(self.XID)],
            [contract.command, "-I", "-S", "-m", program, str(self.XID), "1"],
            [contract.command, "-S", "-I", "-c", program, str(self.XID), "1"],
            [contract.command, "-I", "-S", "-c", program + " ", str(self.XID), "1"],
            [contract.command, "-I", "-S", "-c", program, "0", "1"],
            [contract.command, "-I", "-S", "-c", program, str(self.XID), "0"],
            [contract.command, "-I", "-S", "-c", program, str(self.XID), "9" * 20],
            [contract.command, "-I", "-S", "-c", program, str(self.XID), "1", "extra"],
            [contract.command, "-I", "-S", "-c", program, "1\x00", "1"],
        ):
            with pytest.raises(ValueError):
                _icccm_close.validate_argv(bad)

    def test_a_worker_cannot_invoke_the_close_role_in_the_domain(self):
        grant = self._grant()
        supervisor = helper_domain.process_supervisor()
        lifecycle = supervisor.open_lifecycle(grant)
        try:
            argv = _icccm_close.helper_argv(self.XID, 1)
            with pytest.raises(AuthorityRefusedError) as info:
                lifecycle.run(_icccm_close.HELPER_NAME, argv, origin="worker",
                              timeout=1.0, on_release=lambda: None)
            assert info.value.code == "helper_contract_refused"
            assert lifecycle.certificate() is None
            assert lifecycle.state == helper_domain.OPEN
        finally:
            lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)

    def test_invalid_targets_are_refused_before_any_helper(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="CONFIRMED\n", calls=calls)
        for bad in (True, 0, -1, 0x100000000, "0x1", None, 1.5):
            with pytest.raises(InputError) as info:
                _helpers._request_window_close(bad)
            assert info.value.outcome == "not_applied"
        assert calls == []

    def test_no_grant_refuses_before_any_helper(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="CONFIRMED\n", calls=calls)
        with pytest.raises(AuthorityRefusedError) as info:
            _helpers._request_window_close(self.XID)
        assert info.value.code == "authority_missing"
        assert calls == []

    def test_worker_origin_is_refused_before_the_guard(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="CONFIRMED\n", calls=calls)
        with _installed(self._grant(), origin="worker"):
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._request_window_close(self.XID)
        assert info.value.code == "helper_contract_refused"
        assert calls == []

    def test_an_untrusted_system_xlib_path_refuses_before_the_helper(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="CONFIRMED\n", calls=calls)
        monkeypatch.setattr(
            _icccm_close, "system_xlib_refusal",
            lambda: "/usr/lib/python3/dist-packages/Xlib is writable by group or others",
        )
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "not_applied"
        assert context.execution.effects[-1].outcome == "not_applied"
        assert scope.evidence().primary is NO
        assert calls == []

    def test_an_expired_grant_refuses_before_any_helper(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="CONFIRMED\n", calls=calls)
        with _installed(self._grant(now=time.time() - 400.0), contained=True):
            with pytest.raises(AuthorityRefusedError) as info:
                _helpers._request_window_close(self.XID)
        assert info.value.code == "authority_expired"
        assert calls == []

    def test_the_sink_runs_only_the_embedded_program_on_the_grant_horizon(self, monkeypatch):
        calls: List[tuple] = []
        self._fake_helper(monkeypatch, stdout="ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\n",
                          calls=calls)
        with _installed(self._grant(), contained=True):
            assert _helpers._request_window_close(self.XID) is None
        assert len(calls) == 1
        binary, argv, timeout = calls[0]
        assert binary == _icccm_close.HELPER_NAME
        assert argv == _icccm_close.helper_argv(self.XID, int(argv[6]))
        assert argv[5] == str(self.XID)
        assert argv[6].isdigit()
        horizon = int(argv[6])
        assert time.monotonic_ns() < horizon <= (1 << 63) - 1
        # The horizon is the grant's remaining lifetime (300 s default), not
        # a relative 250 ms budget.
        assert horizon > time.monotonic_ns() + 30_000_000_000
        assert 2.0 <= timeout <= 10.0

    def test_shorter_plan_budget_survives_nested_dispatch_and_expires_without_send(self, monkeypatch):
        calls = []
        self._fake_helper(monkeypatch, stdout="ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\n", calls=calls)
        deadline = time.monotonic() + 2
        with confirmation_budget(deadline), confirmation_budget(deadline + 60), _installed(self._grant(), contained=True):
            _helpers._request_window_close(self.XID)
        assert len(calls) == 1 and int(calls[0][1][-1]) == int(deadline * 1_000_000_000)
        with confirmation_budget(time.monotonic() - 1), _installed(self._grant(), contained=True):
            with pytest.raises(AuthorityRefusedError):
                _helpers._request_window_close(self.XID)
        assert len(calls) == 1

    def test_a_confirmed_real_destroy_settles_the_request_applied(self, monkeypatch):
        self._fake_helper(monkeypatch, stdout="ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\n")
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                assert _helpers._request_window_close(self.XID) is None
        row = context.execution.effects[-1]
        assert (row.kind, row.outcome) == ("window.close", "applied")
        evidence = scope.evidence()
        assert evidence.primary is YES
        assert evidence.effect == "applied"
        assert evidence.unresolved_effects is False
        assert self._restriction(context) is None

    def test_a_positive_presend_refusal_is_not_applied_and_unmarked(self, monkeypatch):
        self._fake_helper(monkeypatch, stdout="PRESEND_REFUSED wm_delete_window_not_advertised\n")
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "not_applied"
        assert context.execution.effects[-1].outcome == "not_applied"
        evidence = scope.evidence()
        assert evidence.primary is NO
        assert evidence.effect == "not_applied"
        assert evidence.unresolved_effects is False
        assert self._restriction(context) is None

    def test_a_server_rejection_after_dispatch_is_unknown_not_zero_send(self, monkeypatch):
        self._fake_helper(monkeypatch, stdout="ABOUT_TO_SEND\nSERVER_REJECTED send_refused:BadWindow\n")
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        row = context.execution.effects[-1]
        assert (row.kind, row.outcome) == ("window.close", "not_applied")
        assert "BadWindow" in (row.cause or "")
        evidence = scope.evidence()
        assert evidence.primary is YES  # the SendEvent reached the server
        assert evidence.effect == "unknown"
        assert evidence.unresolved_effects is True
        restriction = self._restriction(context)
        assert restriction is not None and restriction["allow"] is None

    @pytest.mark.parametrize("stdout", [
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\nNOT_COMPLETED removal_unconfirmed\n",
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\n",
    ])
    def test_an_acknowledged_send_keeps_the_applied_request_row(self, monkeypatch, stdout):
        self._fake_helper(monkeypatch, stdout=stdout)
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        # The permit row is the acknowledged request; the requested close
        # itself is unconfirmed, so the scope's effect stays unknown.
        assert context.execution.effects[-1].outcome == "applied"
        evidence = scope.evidence()
        assert evidence.primary is YES
        assert evidence.effect == "unknown"
        assert evidence.unresolved_effects is True
        restriction = self._restriction(context)
        assert restriction is not None and restriction["allow"] is None

    @pytest.mark.parametrize("stdout", ["", "ABOUT_TO_SEND\n", "garbage\n",
                                        "ABOUT_TO_SEND\nCONFIRMED\n"])
    def test_no_legal_proof_of_a_send_is_ambiguous(self, monkeypatch, stdout):
        self._fake_helper(monkeypatch, stdout=stdout)
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        assert context.execution.effects[-1].outcome == "may_have_applied"
        evidence = scope.evidence()
        assert evidence.primary is UNKNOWN
        assert evidence.effect == "unknown"
        assert evidence.unresolved_effects is True
        restriction = self._restriction(context)
        assert restriction is not None and restriction["allow"] is None

    def test_exec_failure_is_a_proven_pre_exec_refusal(self, monkeypatch):
        self._fake_helper(monkeypatch, raise_exc=helper_domain.HelperExecFailed("execve: ENOENT"))
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "not_applied"
        assert context.execution.effects[-1].outcome == "not_applied"
        assert scope.evidence().primary is NO

    def test_domain_loss_is_not_proof_of_no_send(self, monkeypatch):
        self._fake_helper(monkeypatch, raise_exc=helper_domain.HelperDomainLost("lost"))
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        assert context.execution.effects[-1].outcome == "may_have_applied"
        assert scope.evidence().primary is UNKNOWN

    def test_timeout_without_output_is_not_proof_of_no_send(self, monkeypatch):
        exc = subprocess.TimeoutExpired(["vtcu"], 1.0, output=b"")
        self._fake_helper(monkeypatch, raise_exc=exc)
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        assert context.execution.effects[-1].outcome == "may_have_applied"
        assert scope.evidence().primary is UNKNOWN

    def test_timeout_preserves_an_acknowledged_prefix(self, monkeypatch):
        exc = subprocess.TimeoutExpired(
            ["vtcu"], 1.0, output=b"ABOUT_TO_SEND\nSERVER_ACCEPTED\n",
        )
        self._fake_helper(monkeypatch, raise_exc=exc)
        with request_scope() as scope:
            with _installed(self._grant(), contained=True) as context:
                with pytest.raises(InputError) as info:
                    _helpers._request_window_close(self.XID)
        assert info.value.outcome == "unknown"
        assert context.execution.effects[-1].outcome == "applied"
        evidence = scope.evidence()
        assert evidence.primary is YES
        assert evidence.effect == "unknown"
        assert evidence.unresolved_effects is True


class TestICCCMCloseOutputGrammar:
    """The exact status-line grammar. Anything but a legal sequence is not a
    refusal and not a confirmation; only an acknowledged prefix survives."""

    def test_legal_sequences(self):
        cases = {
            "PRESEND_REFUSED target_absent\n": ("presend_refused", False, False, "target_absent"),
            "ABOUT_TO_SEND\nSERVER_REJECTED send_refused:BadWindow\n":
                ("server_rejected", True, False, "send_refused:BadWindow"),
            "ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\n": ("confirmed", True, True, "confirmed"),
            "ABOUT_TO_SEND\nSERVER_ACCEPTED\nNOT_COMPLETED removal_unconfirmed\n":
                ("not_completed", True, True, "removal_unconfirmed"),
            "ABOUT_TO_SEND\nSERVER_ACCEPTED\n": (None, True, True, "no_verdict"),
            "ABOUT_TO_SEND\n": (None, True, False, "no_verdict"),
            "": (None, False, False, "no_verdict"),
        }
        for raw, expected in cases.items():
            parsed = _icccm_close.parse_output(raw)
            assert parsed["outcome"] == expected[0], raw
            assert parsed["about"] is expected[1], raw
            assert parsed["acknowledged"] is expected[2], raw
            assert parsed["detail"] == expected[3], raw
            assert parsed["valid"] is True, raw

    @pytest.mark.parametrize("raw", [
        "garbage\n",
        "PRESEND_REFUSED target_absent\nCONFIRMED\n",
        "ABOUT_TO_SEND\nABOUT_TO_SEND\n",
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\nSERVER_ACCEPTED\n",
        "ABOUT_TO_SEND\nCONFIRMED\n",
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\nCONFIRMED\n",
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\nSERVER_REJECTED nope\n",
        "ABOUT_TO_SEND\nSERVER_ACCEPTED\nNOT COMPLETED nope\n",
        "PRESEND_REFUSED two words\n",
    ])
    def test_illegal_sequences_fail_closed(self, raw):
        parsed = _icccm_close.parse_output(raw)
        assert parsed["valid"] is False
        assert parsed["outcome"] is None

    def test_an_acknowledged_prefix_survives_a_later_illegal_line(self):
        parsed = _icccm_close.parse_output("ABOUT_TO_SEND\nSERVER_ACCEPTED\nBOGUS\n")
        assert parsed["valid"] is False
        assert parsed["outcome"] is None
        assert parsed["acknowledged"] is True

    def test_confirmed_without_acknowledgement_is_not_a_confirmation(self):
        parsed = _icccm_close.parse_output("ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\nCONFIRMED\n")
        assert parsed["outcome"] is None
        assert parsed["acknowledged"] is True
        assert parsed["valid"] is False


# ---------------------------------------------------------------------------
# 11. provider-reply interpretation
# ---------------------------------------------------------------------------


class TestProviderReplySinks:
    class _States:
        def get_state_set(self):
            return None  # _is_accessible_enabled: no live states, never disabled

    def test_do_action_false_records_not_applied_naming_the_reply(self):
        class _Refusing(TestProviderReplySinks._States):
            def get_n_actions(self):
                return 1

            def get_action_name(self, index):
                return "press"

            def do_action(self, index):
                return False

        with _installed(_grant(action_type="click")) as context:
            with pytest.raises(ActionRefusedError):
                _helpers._do_action(_Refusing(), 0)
        row = context.execution.effects[-1]
        assert (row.kind, row.role, row.outcome) == ("atspi.action", "primary", "not_applied")
        assert "DoAction returned False" in (row.cause or "")
        assert row.material.get("action_name") == "press"

    def test_do_action_true_is_applied_with_target_material(self):
        class _Working(TestProviderReplySinks._States):
            def get_n_actions(self):
                return 1

            def get_action_name(self, index):
                return "press"

            def get_name(self):
                return "OK"

            def get_role_name(self):
                return "push button"

            def do_action(self, index):
                return True

        with _installed(_grant(action_type="click")) as context:
            assert _helpers._do_action(_Working(), 0) is True
        row = context.execution.effects[-1]
        assert (row.kind, row.outcome) == ("atspi.action", "applied")
        assert row.material == {"name": "OK", "role": "push button", "action_name": "press"}

    @staticmethod
    def _fake_atspi(monkeypatch, set_text_contents, grab_focus):
        import types

        stub = types.SimpleNamespace(
            EditableText=types.SimpleNamespace(set_text_contents=set_text_contents),
            Component=types.SimpleNamespace(grab_focus=grab_focus),
        )
        monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
        monkeypatch.setattr(_helpers, "Atspi", stub)

    def test_editable_set_text_false_is_declined(self, monkeypatch):
        self._fake_atspi(monkeypatch, lambda acc, text: False, None)
        with _installed(_grant(action_type="set_text")) as context:
            assert _helpers._editable_set_text(object(), "hello") is False
        row = context.execution.effects[-1]
        assert (row.kind, row.outcome) == ("atspi.text", "not_applied")
        assert "set_text_contents returned False" in (row.cause or "")
        assert row.material == {"text": "hello"}

    def test_editable_set_text_true_is_applied(self, monkeypatch):
        self._fake_atspi(monkeypatch, lambda acc, text: True, None)
        with _installed(_grant(action_type="set_text")) as context:
            assert _helpers._editable_set_text(object(), "hello") is True
        row = context.execution.effects[-1]
        assert (row.kind, row.outcome) == ("atspi.text", "applied")

    def test_component_grab_focus_false_is_declined(self, monkeypatch):
        self._fake_atspi(monkeypatch, None, lambda acc: False)
        acc = TestProviderReplySinks._States()
        with _installed(_grant(action_type="activate")) as context:
            assert _helpers._component_grab_focus(acc) is False
        rows = [e for e in context.execution.effects if e.kind == "atspi.focus"]
        assert rows and rows[-1].outcome == "not_applied"
        assert "Component.grab_focus returned False" in (rows[-1].cause or "")

    def test_component_grab_focus_true_is_applied(self, monkeypatch):
        self._fake_atspi(monkeypatch, None, lambda acc: True)
        acc = TestProviderReplySinks._States()
        with _installed(_grant(action_type="activate")) as context:
            assert _helpers._component_grab_focus(acc) is False  # readback still unfocused
        rows = [e for e in context.execution.effects if e.kind == "atspi.focus"]
        assert rows and rows[-1].outcome == "applied"

    def test_set_text_legacy_setcontents_is_guarded_and_interpreted(self, monkeypatch, native):
        """Tier 1b (legacy ``Text.setContents``) is its own guarded sink with
        material and interpreted reply: no grant refuses before the write; a
        void provider reply is recorded as may-have-applied, never applied."""
        calls = []

        class _TextIface:
            def setContents(self, text):
                calls.append(text)
                return None  # void reply: uninterpretable

        class _Acc:
            def get_text(self):
                return _TextIface()

        backend = _backend()
        monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: _Acc())
        monkeypatch.setattr(
            LinuxBackend, "_text_write_receipt",
            lambda self, acc, text, method: {"method": method, "control_state": {}},
        )
        with pytest.raises(AuthorityRefusedError) as info:
            backend.set_text(text="x", name="field")
        assert info.value.code == "authority_missing"
        assert calls == []
        with _installed(_grant(action_type="set_text")) as context:
            result = backend.set_text(text="x", name="field")
        assert calls == ["x"]
        row = [e for e in context.execution.effects if e.kind == "atspi.text"][-1]
        assert row.outcome == "may_have_applied"
        assert row.material == {"text": "x"}
        assert result["method"] == "atspi_text"


# ---------------------------------------------------------------------------
# 12. live sink proofs on a private Xvfb (never the host display)
# ---------------------------------------------------------------------------


@pytest.mark.real_helper_domain
class TestLiveSinkEnforcement:
    """The refusals that matter most are the ones where a fake cannot testify:
    no subprocess may run, foreign-held state must survive VT-CU. These run
    against a private Xvfb only (the ``private_xvfb`` fixture above); each
    skips cleanly when the tool it needs is not installed."""

    @pytest.fixture(autouse=True)
    def _on_private_display(self, private_xvfb, monkeypatch):
        if shutil.which("xdotool") is None:
            pytest.skip("xdotool is required")
        pytest.importorskip("Xlib")
        self._display = private_xvfb
        monkeypatch.setenv("DISPLAY", private_xvfb)
        monkeypatch.setenv("XAUTHORITY", "/dev/null")

    def _xlib(self):
        from Xlib import display as xlib_display

        return xlib_display.Display(self._display)

    def _focused_event_window(self, conn):
        """A mapped window with input focus and key/button masks: whatever
        synthetic input the server routes, this window receives it."""
        from Xlib import X

        win = conn.screen().root.create_window(
            10, 10, 100, 100, 0, X.CopyFromParent,
            event_mask=(
                X.KeyPressMask | X.KeyReleaseMask
                | X.ButtonPressMask | X.ButtonReleaseMask
            ),
        )
        win.map()
        conn.set_input_focus(win, X.RevertToParent, X.CurrentTime)
        conn.sync()
        return win

    @staticmethod
    def _drain_input_events(conn) -> List[Any]:
        from Xlib import X

        conn.sync()
        events = []
        while conn.pending_events():
            event = conn.next_event()
            if event.type in (X.KeyPress, X.KeyRelease, X.ButtonPress, X.ButtonRelease):
                events.append(event)
        return events

    def test_chain_refusal_raises_before_any_subprocess(self):
        """No grant, and a read-leading chain: the grammar refuses BEFORE any
        subprocess exists, so no key event reaches the server. The positive
        control behind it proves the observation could have seen one."""
        from Xlib import X

        conn = self._xlib()
        self._focused_event_window(conn)
        with pytest.raises(ValueError, match="xdotool_command_chain_refused"):
            _helpers._xdotool("getwindowfocus", "key", "c", check=True)
        assert self._drain_input_events(conn) == []
        with _installed(_grant(action_type="press_key"), contained=True):
            _helpers._xdotool("key", "c", check=True)
        types = [event.type for event in self._drain_input_events(conn)]
        assert X.KeyPress in types and X.KeyRelease in types
        conn.close()

    def test_keyboard_grant_cannot_move_the_pointer_through_a_key_chain(self):
        """xdotool's own parser chains on command words: ``key a mousemove
        350 350`` presses ``a`` and then moves the pointer (the positive
        control below proves the binary does exactly that on this server).
        Under a keyboard grant the sink refuses the argv before any
        subprocess, so the pointer stays where it was and nothing is
        recorded as applied; the same holds for a ``keydown`` chain that
        would corrupt modifier ownership with an in-chain ``keyup``."""
        conn = self._xlib()
        root = conn.screen().root
        self._focused_event_window(conn)
        root.warp_pointer(100, 100)
        conn.sync()

        def pointer():
            conn.sync()
            query = root.query_pointer()
            return (query.root_x, query.root_y)

        assert pointer() == (100, 100)
        with _installed(_grant(action_type="press_key")) as context:
            for argv in (
                ("key", "a", "mousemove", "350", "350"),
                ("keydown", "a", "mousemove", "300", "300", "keyup", "a"),
                ("key", "mousemove"),
                ("key", "ctrl+exec"),
            ):
                with pytest.raises(ValueError, match="xdotool_command_chain_refused"):
                    _helpers._xdotool(*argv, check=True)
            assert context.execution.effects == []
            assert context.execution.owned_resources("keyboard.modifier") == {}
        assert pointer() == (100, 100)
        assert self._drain_input_events(conn) == []
        # Positive control: the binary itself chains, which is why the
        # grammar must refuse rather than trust the argv as data. The
        # private screen is small, so the target stays inside it.
        subprocess.run(
            ["xdotool", "key", "a", "mousemove", "150", "120"],
            check=True, capture_output=True, timeout=10,
        )
        assert pointer() == (150, 120)
        conn.close()

    def test_foreign_control_survives_admitted_key_and_withheld_release(self):
        """A Control held by a foreign xtest client is not VT-CU's: after an
        admitted plain `key a`, the router releases nothing, reports the held
        modifier read-only, and Control is still held afterwards."""
        from Xlib import X, XK
        from Xlib.ext import xtest

        foreign = self._xlib()
        conn = self._xlib()
        self._focused_event_window(conn)
        control_kc = foreign.keysym_to_keycode(XK.string_to_keysym("Control_L"))
        xtest.fake_input(foreign, X.KeyPress, control_kc)
        foreign.sync()
        router = InputRouter(backend=_backend(), a11y_client=None)
        assert router._held_modifier_keys() == ["Control_L"]  # sanity: actually held
        with _installed(_grant(action_type="press_key"), contained=True):
            _value, receipt = router.dispatch_operation(
                action="press_key", operation=lambda: _backend().press_key(key="a")
            )
        assert "modifier_release_withheld:no_owned_modifiers" in receipt.detail
        assert "held=Control_L" in receipt.detail
        assert "Control_L" in router._held_modifier_keys()  # STILL held
        xtest.fake_input(foreign, X.KeyRelease, control_kc)
        foreign.sync()
        conn.close()
        foreign.close()

    def test_owned_modifier_release_after_own_keydown(self):
        """The positive cleanup: this execution's own keydown'd modifier is
        released, and nothing else."""
        from Xlib import X, XK
        from Xlib.ext import xtest

        foreign = self._xlib()
        conn = self._xlib()
        self._focused_event_window(conn)
        control_kc = foreign.keysym_to_keycode(XK.string_to_keysym("Control_L"))
        xtest.fake_input(foreign, X.KeyPress, control_kc)
        foreign.sync()
        backend = _backend()
        router = InputRouter(backend=backend, a11y_client=None)

        def _own_shift() -> str:
            _helpers._xdotool("keydown", "Shift_L", check=True)
            return "xdotool"

        with _installed(_grant(action_type="press_key"), contained=True) as context:
            _value, receipt = router.dispatch_operation(action="press_key", operation=_own_shift)
        assert "modifiers_released" in receipt.detail
        held = router._held_modifier_keys()
        assert "Shift_L" not in held  # ours was released
        assert "Control_L" in held  # the foreign one was left alone
        xtest.fake_input(foreign, X.KeyRelease, control_kc)
        foreign.sync()
        conn.close()
        foreign.close()

    def test_concurrent_clipboard_copy_survives_the_restore(self):
        """An admitted write owns the value it wrote. A copy another actor
        took in the meantime withholds the restore (nothing is written) and
        the concurrent copy is still what the clipboard holds."""
        if shutil.which("xclip") is None:
            pytest.skip("xclip is required")
        with _installed(_grant(action_type="type_text")):
            permit = authority.require_effect(
                authority.CLIPBOARD_WRITE, detail="xclip -loops 1",
                material={"text": "OWNED"},
            )
            proc = subprocess.Popen(
                ["xclip", "-selection", "clipboard", "-loops", "1"],
                stdin=subprocess.PIPE, text=True,
            )
            proc.stdin.write("OWNED")
            proc.stdin.close()
            permit.acquired("clipboard", "clipboard", state="OWNED")
            permit.applied()
            ours = self._await_clipboard_owner(lambda window: window != 0)
            external = subprocess.Popen(
                ["xclip", "-selection", "clipboard", "-loops", "10"],
                stdin=subprocess.PIPE, text=True,
            )
            external.stdin.write("CONCURRENT USER COPY")
            external.stdin.close()
            # The concurrent copy counts once the X server names another owner
            # (oracle timing, not candidate behaviour): until then the
            # clipboard is still the admitted write's, and the restore is
            # refused for a different reason.
            self._await_clipboard_owner(lambda window: window not in (0, ours))
            assert _helpers._restore_clipboard_text("ORIGINAL") is False
            assert _helpers._clipboard_restore_receipt()["code"] == "cleanup_ownership_lost"
            readback = subprocess.run(
                ["xclip", "-selection", "clipboard", "-o"],
                capture_output=True, text=True, timeout=5,
            )
            assert readback.stdout == "CONCURRENT USER COPY"

    def _await_clipboard_owner(self, wanted, timeout: float = 10.0) -> int:
        """The window that owns CLIPBOARD (0: nobody) once ``wanted`` accepts
        it; the test fails if it never does."""
        conn = self._xlib()
        try:
            clipboard = conn.intern_atom("CLIPBOARD")
            deadline = time.monotonic() + timeout
            while True:
                owner = conn.get_selection_owner(clipboard)
                window = getattr(owner, "id", owner)
                if wanted(window):
                    return window
                assert time.monotonic() < deadline, f"the CLIPBOARD owner stayed {window:#x} for {timeout} s"
                time.sleep(0.02)
        finally:
            conn.close()

    def _own_clipboard(self, value: str, preimage: Optional[str] = None):
        permit = authority.require_effect(
            authority.CLIPBOARD_WRITE, detail="xclip -loops 1", material={"text": value},
        )
        proc = subprocess.Popen(
            ["xclip", "-selection", "clipboard", "-loops", "1"],
            stdin=subprocess.PIPE, text=True,
        )
        proc.stdin.write(value)
        proc.stdin.close()
        permit.acquired("clipboard", "clipboard", state=value, preimage=preimage)
        permit.applied()
        time.sleep(0.2)
        return proc

    def test_foreign_non_text_clipboard_survives_the_restore(self):
        """A non-text clipboard another actor owns (an image) is not the text
        we wrote: the restore is withheld as ownership lost, nothing is
        written, and the image bytes are still what the clipboard serves."""
        if shutil.which("xclip") is None:
            pytest.skip("xclip is required")
        png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        with _installed(_grant(action_type="type_text")):
            self._own_clipboard("OWNED")
            external = subprocess.Popen(
                ["xclip", "-selection", "clipboard", "-t", "image/png", "-loops", "10"],
                stdin=subprocess.PIPE,
            )
            external.stdin.write(png)
            external.stdin.close()
            time.sleep(0.3)
            state = _helpers._clipboard_ownership_state()
            assert isinstance(state, dict) and state.get("format") == "non-text"
            assert "image/png" in state["formats"]
            assert _helpers._restore_clipboard_text("ORIGINAL") is False
            assert _helpers._clipboard_restore_receipt()["code"] == "cleanup_ownership_lost"
            readback = subprocess.run(
                ["xclip", "-selection", "clipboard", "-t", "image/png", "-o"],
                capture_output=True, timeout=5,
            )
            assert readback.stdout == png
            external.kill()

    def test_unowned_selection_is_proven_and_restored(self):
        """After our ``-loops 1`` owner served its paste and exited, the X
        server reports no selection owner: that is a positive reading. A
        restore presenting anything but the acquired preimage is refused and
        the real selection stays unowned - nothing was written; the preimage
        itself restores and releases the ownership row."""
        if shutil.which("xclip") is None:
            pytest.skip("xclip is required")
        with _installed(_grant(action_type="type_text")) as context:
            self._own_clipboard("OWNED", preimage="ORIGINAL")
            # Serve the single paste so the owner exits.
            subprocess.run(["xclip", "-selection", "clipboard", "-o"], capture_output=True, timeout=5)
            time.sleep(0.3)
            assert _helpers._x11_clipboard_has_owner() is False
            assert _helpers._clipboard_ownership_state() == authority.resource_unowned()
            assert _helpers._restore_clipboard_text("SUBSTITUTED") is False
            assert _helpers._clipboard_restore_receipt()["code"] == "cleanup_unauthorized"
            time.sleep(0.3)
            assert _helpers._x11_clipboard_has_owner() is False
            assert context.execution.owned["clipboard:clipboard"]["released"] is False
            assert _helpers._restore_clipboard_text("ORIGINAL") is True
            assert context.execution.owned["clipboard:clipboard"]["released"] is True
            # The restore's xclip forks and serves the selection; wait for
            # it to own the selection before reading back (oracle timing,
            # not candidate behaviour).
            for _ in range(50):
                if _helpers._x11_clipboard_has_owner():
                    break
                time.sleep(0.05)
            readback = subprocess.run(
                ["xclip", "-selection", "clipboard", "-o"], capture_output=True, text=True, timeout=5,
            )
            assert readback.stdout == "ORIGINAL"

    def test_unreadable_clipboard_state_withholds_the_restore(self, monkeypatch):
        """When neither the owner nor the targets can be read, ownership is
        unknown - and unknown is not ours: the restore is withheld as
        ``cleanup_ownership_unproven``, no xclip is forked, and the owned
        row stays unreleased so the hazard is visible in the receipt."""
        if shutil.which("xclip") is None:
            pytest.skip("xclip is required")
        with _installed(_grant(action_type="type_text")) as context:
            self._own_clipboard("OWNED")
            monkeypatch.setattr(_helpers, "_x11_clipboard_has_owner", lambda: None)
            monkeypatch.setattr(_helpers, "_clipboard_targets", lambda: None)
            assert authority.is_ownership_unknown(_helpers._clipboard_ownership_state())
            forks: List[Any] = []
            real_popen = subprocess.Popen
            monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: forks.append(a) or real_popen(*a, **k))
            assert _helpers._restore_clipboard_text("ORIGINAL") is False
            assert _helpers._clipboard_restore_receipt()["code"] == "cleanup_ownership_unproven"
            assert forks == []
            assert context.execution.owned["clipboard:clipboard"]["released"] is False
            assert context.execution.owned_resources("clipboard") != {}
