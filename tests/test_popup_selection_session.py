"""Receipt-scoped popup selection: click + coords + popup_capture_id.

Covers the session-side contract only (token mint/consume/validate, executor
routing through the native authority, MCP surface preservation). Native
dispatch internals belong to the popup selection slice's own tests.
"""

import io
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import numpy as np
import pytest

from src.platform.contracts import CoordinateAuthorityError, InputError
from src.script.executor import Executor
from src.script.jsonl import TraceLogger

from tests.authority_helpers import best_effort_operation
from .test_session import FakeBackend, _session


FRAME_SHA = "a" * 64
RECEIPT = {
    "parent_native_id": "0x123",
    "parent_title": "VulcansTrace",
    "binding_generation": 0,
    "relationship": "gtk4_popover_of_frame",
    "state": "mapped",
    "errors": [],
    "popup_native_id": "0x400017",
    "parent_pid": 4242,
    "provider_object_path": "/org/gtk/window/0x123",
    "atspi_menu_path": (0, 3, 1),
    "popup_geometry": (100, 100, 200, 300),
}


class FakeAuthority:
    """Stands in for the native popup-selection authority."""

    def __init__(
        self,
        error: Optional[Exception] = None,
        receipt: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.dispatch_calls: List[Any] = []
        self.close_calls = 0
        self._error = error
        self._receipt = receipt or {
            "applied": True,
            "outcome": "applied",
            "method": "xtest_exact_drawable",
            "popup_native_id": "0x400017",
        }

    def dispatch(self, *, x: int, y: int) -> Dict[str, Any]:
        self.dispatch_calls.append((x, y))
        if self._error is not None:
            raise self._error
        return {**self._receipt, "x": x, "y": y}

    def close(self) -> None:
        self.close_calls += 1


def _capture_outcome(tmp_path, ok: bool = True):
    """A successful receipt-gated popup capture outcome, persisted like observe."""
    from src.session_popup_capture import PopupCaptureOutcome

    out_dir = tmp_path / "obs"
    out_dir.mkdir(parents=True, exist_ok=True)
    outcome = PopupCaptureOutcome(
        ok=ok,
        image=np.zeros((300, 200, 3), dtype=np.uint8),
        receipt=dict(RECEIPT),
        capture={
            "frame_sha256": FRAME_SHA,
            "frame_size": [200, 300],
            "coordinate_space": "window_pixels",
        },
    )
    return outcome, out_dir


def _patch_native(monkeypatch, authority: FakeAuthority) -> Dict[str, Any]:
    """Force the native slice to arm the given fake authority."""
    import src.backends.linux.popup_selection as native

    calls: Dict[str, Any] = {}
    monkeypatch.setattr(native, "can_arm_popup_selection", lambda backend: True)

    def _arm(backend, receipt, frame_sha256):
        calls["backend"] = backend
        calls["receipt"] = receipt
        calls["frame_sha256"] = frame_sha256
        return authority

    monkeypatch.setattr(native, "arm_popup_selection", _arm)
    return calls


def _capture_evidence(session, tmp_path, monkeypatch, authority=None):
    """Run the observe-side capture+arm step; returns (projection, arm calls)."""
    outcome, out_dir = _capture_outcome(tmp_path)
    monkeypatch.setattr(
        "src.session_popup_capture.capture_owned_popup", lambda *a, **k: outcome
    )
    calls = (
        _patch_native(monkeypatch, authority)
        if authority is not None
        else {}
    )
    projection = session._capture_popup_evidence(
        out_dir,
        window={"window_id": "0x123"},
        popups=[{"node_id": "native:popup-a"}],
    )
    return projection, calls


# ── Observe side: token advertisement ─────────────────────────────────




def test_capture_without_armable_native_slice_issues_no_token(
    tmp_path, monkeypatch
):
    session = _session(tmp_path)
    import src.backends.linux.popup_selection as native

    monkeypatch.setattr(native, "can_arm_popup_selection", lambda backend: False)
    projection, _ = _capture_evidence(session, tmp_path, monkeypatch)

    assert projection["status"] == "ok"  # pixels stay valid evidence
    assert "capture_id" not in projection
    assert projection["limitations"][0]["code"] == "popup_selection_unavailable"
    assert session._popup_selection is None
    session.close()




def test_attach_replacement_disposes_authority(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority = FakeAuthority()
    projection, _ = _capture_evidence(session, tmp_path, monkeypatch, authority)
    session.attach(title="VulcansTrace")
    refused = _popup_act(session, projection["capture_id"])
    assert refused["outcome"] == "not_applied"
    assert authority.dispatch_calls == []
    assert authority.close_calls >= 1
    session.close()


# ── Act side: token validation and dispatch ───────────────────────────


def _popup_act(session, capture_id, **overrides):
    retry = overrides.pop("retry", None)
    action = {
        "type": "click",
        "coords": {"x": 10, "y": 20},
        "popup_capture_id": capture_id,
    }
    action.update(overrides)
    return session.act(action, settle=0, observe=False, retry=retry)


def test_act_clicks_popup_local_through_native_authority(tmp_path, monkeypatch):
    session = _session(tmp_path)
    backend = session.backend
    authority = FakeAuthority()
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )
    capture_id = projection["capture_id"]

    result = _popup_act(session, capture_id)

    assert result["status"] == "ok"
    assert authority.dispatch_calls == [(10, 20)]  # popup-local, untranslated
    assert backend.click_at_calls == []  # parent coordinate path untouched
    assert result["popup_dispatch"]["applied"] is True
    assert result["coords"] == [10, 20]
    assert session._popup_selection is None  # token consumed
    assert authority.close_calls == 1
    # Journaled through the common executor path.
    entries = [
        json.loads(line)
        for line in session.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert entries[-1]["action"] == "click"
    assert entries[-1]["status"] == "ok"
    assert entries[-1]["detail"]["popup_dispatch"]["applied"] is True
    session.close()


def test_act_refuses_token_consumed_by_earlier_observation(
    tmp_path, monkeypatch
):
    session = _session(tmp_path)
    authority = FakeAuthority()
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )
    stale_capture_id = projection["capture_id"]
    # A later observation replaces the popup evidence.
    _capture_evidence(session, tmp_path, monkeypatch, FakeAuthority())

    result = _popup_act(session, stale_capture_id)

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == "unknown_popup_capture_id"
    assert authority.dispatch_calls == []
    session.close()


def test_act_refuses_token_issued_by_another_session(tmp_path, monkeypatch):
    session = _session(tmp_path / "first")
    other = _session(tmp_path / "second")
    authority = FakeAuthority()
    _capture_evidence(session, tmp_path / "first", monkeypatch, authority)
    foreign, _ = _capture_evidence(
        other, tmp_path / "second", monkeypatch, FakeAuthority()
    )
    result = _popup_act(session, foreign["capture_id"])
    assert result["refusal"]["code"] == "unknown_popup_capture_id"
    assert result["outcome"] == "not_applied"
    assert authority.dispatch_calls == []
    other.close()
    session.close()


def test_act_token_is_single_use_even_on_refusal(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority = FakeAuthority()
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )
    capture_id = projection["capture_id"]

    refused = _popup_act(
        session, capture_id, coords={"x": 5000, "y": 20}
    )
    assert refused["refusal"]["code"] == "popup_coords_out_of_bounds"
    assert authority.close_calls == 1  # disposed with the consumed token
    assert authority.dispatch_calls == []

    replay = _popup_act(session, capture_id, coords={"x": 10, "y": 20})
    assert replay["refusal"]["code"] == "unknown_popup_capture_id"
    assert authority.dispatch_calls == []
    session.close()


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"name": "Save As…"}, "conflicting_locators"),
        ({"relative": False}, "conflicting_coordinate_mode"),
        ({"display_generation": 3}, "caller_frame_data_refused"),
        ({"button": "right"}, "unsupported_popup_click_variant"),
        ({"click_count": 2}, "unsupported_popup_click_variant"),
        ({"retry": {"max": 2}}, "popup_retry_refused"),
        ({"coords": {"x": 10.5, "y": 20}}, "popup_coords_not_integer"),
        ({"coords": {"x": -1, "y": 20}}, "popup_coords_out_of_bounds"),
        ({"retry": {"max": "invalid"}}, "popup_retry_refused"),
        ({"frame_sha256": FRAME_SHA}, "unsupported_popup_fields"),
    ],
)
def test_act_refusal_matrix_consumes_token_without_dispatch(
    tmp_path, monkeypatch, overrides, code
):
    session = _session(tmp_path)
    authority = FakeAuthority()
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )
    capture_id = projection["capture_id"]

    result = _popup_act(session, capture_id, **overrides)

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == code
    assert authority.dispatch_calls == []
    assert authority.close_calls == 1  # consumed even on refusal
    assert session.backend.click_at_calls == []
    session.close()


def test_act_native_unknown_outcome_is_never_replayed(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority = FakeAuthority(
        error=InputError("press sent, release failed", outcome="unknown")
    )
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )
    capture_id = projection["capture_id"]

    with pytest.MonkeyPatch.context() as m:
        m.setattr("src.vision.ocr.list_text", lambda *a, **k: [])
        result = _popup_act(session, capture_id)

    assert result["status"] == "error"
    assert result["outcome"] == "unknown"  # partial dispatch: no replay
    assert "flake_retry" not in result
    assert result.get("retries", 0) == 0
    assert authority.dispatch_calls == [(10, 20)]  # exactly one dispatch
    assert session.backend.click_at_calls == []
    session.close()


def test_act_native_predispatch_refusal_is_not_applied(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority = FakeAuthority(
        error=CoordinateAuthorityError(
            "popup_occluded", "another surface stacks above the popup"
        )
    )
    (projection, _) = _capture_evidence(
        session, tmp_path, monkeypatch, authority
    )

    result = _popup_act(session, projection["capture_id"])

    assert result["status"] == "error"
    assert result["outcome"] == "not_applied"
    assert "stacks above" in result["error"]
    assert session.backend.click_at_calls == []
    session.close()


def test_executor_refuses_popup_token_without_live_authority(tmp_path):
    """Direct/script paths can never dispatch a popup token as parent coords."""
    backend = FakeBackend()
    logger = TraceLogger(output=str(tmp_path / "trace.jsonl"))
    executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    executor._backend = backend

    ok = executor._run_one(
        {
            "type": "click",
            "coords": {"x": 1, "y": 2},
            "popup_capture_id": "popup_capture_" + "c" * 32,
        },
        0,
    )

    assert ok is False
    assert backend.click_at_calls == []




def test_refused_capture_has_no_token_and_no_authority(tmp_path, monkeypatch):
    """A refused capture never mints a token or arms an authority."""
    from src.session_popup_capture import PopupCaptureOutcome

    session = _session(tmp_path)
    outcome = PopupCaptureOutcome(
        ok=False,
        limitations=[
            {
                "code": "popup_capture_refused",
                "reason": "popup_stale",
                "message": "identity drifted",
            }
        ],
    )
    monkeypatch.setattr(
        "src.session_popup_capture.capture_owned_popup", lambda *a, **k: outcome
    )
    projection = session._capture_popup_evidence(
        tmp_path / "obs",
        window={"window_id": "0x123"},
        popups=[{"node_id": "native:popup-a"}],
    )
    assert projection["status"] == "refused"
    assert "capture_id" not in projection
    assert session._popup_selection is None
    session.close()


def test_null_popup_token_never_falls_back_to_screen_coordinates(tmp_path):
    session = _session(tmp_path)
    result = _popup_act(session, None)
    assert result["outcome"] == "not_applied"
    assert result["refusal"]["code"] == "invalid_popup_capture_id"
    assert session.backend.click_at_calls == []
    session.close()


def test_predispatch_policy_refusal_disposes_consumed_authority(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority = FakeAuthority()
    projection, _ = _capture_evidence(session, tmp_path, monkeypatch, authority)
    monkeypatch.setattr(
        session, "_act_once",
        lambda *args, **kwargs: {"status": "risk_policy_blocked", "outcome": "not_applied"},
    )
    result = _popup_act(session, projection["capture_id"])
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert authority.dispatch_calls == []
    assert authority.close_calls >= 1
    session.close()


# ── Attach: the authority survives only an attach that changed nothing ───
#
# Contract: the retained popup-selection authority survives an attach only
# when the binding it was captured against was not replaced AND the attach
# produced no external desktop side effect. Every retirement is named in
# `popup_authority_retired {retired, reason, message}` - on the result, or on
# the exception when the attach raises - and the reason says what happened.


def _armed(session, tmp_path, monkeypatch, authority=None):
    authority = authority or FakeAuthority()
    projection, _ = _capture_evidence(session, tmp_path, monkeypatch, authority)
    return authority, projection["capture_id"]


def _missing_exe(session):
    def missing(exe, **_kwargs):
        raise FileNotFoundError(exe)

    session.backend.launch = missing
    return session.attach(exe="no-such-program", launch_wait=0)


def _selector_not_found(session):
    def no_window(**_selector):
        raise RuntimeError("Window not found (title='Other')")

    session.backend.find_window = no_window
    return session.attach(title="Other")


def _launch_binds_no_window(session):
    session.backend.launch = lambda _exe, **_kwargs: 14212

    def no_window(**_selector):
        raise RuntimeError("Window not found (pid=14212)")

    session.backend.find_window = no_window
    return session.attach(exe="featherpad", launch_wait=0)


def _activation_then_title_mismatch(session):
    """The bind dispatches window activation, then its own check fails."""
    from src.platform import dispatch_scope

    def switch_window(window_id=None, active=False, **_selector):
        dispatch_scope.mark("xdotool windowactivate")
        return "xdotool:windowfocus"

    session.backend.switch_window = switch_window
    return session.attach(window_id="0x123", title="Not The Title")


def _bind_transport_lost(session):
    """The worker lost its witness mid-bind: a primitive may have run."""
    from src.platform import dispatch_scope

    def lost(**_selector):
        dispatch_scope.mark_unknown("worker transport lost")
        raise RuntimeError("AT-SPI worker transport lost")

    session.backend.find_window = lost
    return session.attach(title="Other")


def _assert_dead(session, authority, token):
    refused = _popup_act(session, token)
    assert refused["error"] == "unknown_popup_capture_id"
    assert refused["outcome"] == "not_applied"
    assert authority.dispatch_calls == []
    assert session.backend.click_at_calls == []


@pytest.mark.parametrize(
    "fail",
    [_missing_exe, _selector_not_found],
    ids=["missing-executable-nothing-launched", "selector-failure-no-launch"],
)
def test_an_attach_that_changed_nothing_keeps_the_authority_for_one_use(
    tmp_path, monkeypatch, fail
):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    refused = fail(session)

    assert refused["attached"] is False
    assert "popup_authority_retired" not in refused
    assert authority.close_calls == 0
    # Every existing use-time check still passes, so exactly one click lands.
    first = _popup_act(session, token)
    assert first["status"] == "ok"
    assert authority.dispatch_calls == [(10, 20)]
    replay = _popup_act(session, token)
    assert replay["error"] == "unknown_popup_capture_id"
    assert authority.dispatch_calls == [(10, 20)]
    session.close()


def test_an_attach_raising_before_any_primitive_keeps_the_authority(
    tmp_path, monkeypatch
):
    """No launch and no dispatched primitive: the failure provably preceded
    any desktop side effect, so there is nothing to retire and nothing named."""
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    def broken(**_selector):
        raise ValueError("selector could not be evaluated")

    session.backend.find_window = broken
    with pytest.raises(ValueError) as caught:
        session.attach(title="Other")

    assert not hasattr(caught.value, "popup_authority_retired")
    assert _popup_act(session, token)["status"] == "ok"
    assert authority.dispatch_calls == [(10, 20)]
    session.close()


@pytest.mark.parametrize(
    ("fail", "reason"),
    [
        (lambda s: s.attach(title="VulcansTrace"), "attachment_replaced"),
        (_launch_binds_no_window, "attach_launched_process"),
        (_activation_then_title_mismatch, "attach_dispatched_desktop_action"),
        (_bind_transport_lost, "attach_side_effect_unresolved"),
    ],
    ids=[
        "successful-bind-replaces-binding",
        "warm-launch-binds-no-window",
        "activation-dispatched-then-bind-failed",
        "bind-transport-lost",
    ],
)
def test_an_attach_that_replaced_or_touched_the_desktop_retires_and_names_it(
    tmp_path, monkeypatch, fail, reason
):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    result = fail(session)

    retired = result["popup_authority_retired"]
    assert retired["retired"] is True
    assert retired["reason"] == reason
    assert "re-capturing the popup" in retired["message"]
    # Only a completed bind may claim a replacement.
    assert (result.get("attached") is True) == (reason == "attachment_replaced")
    assert authority.close_calls == 1
    _assert_dead(session, authority, token)
    session.close()


@pytest.mark.parametrize(
    ("fail", "exc_type", "reason"),
    [
        (PermissionError("not executable"), PermissionError, "attach_side_effect_unresolved"),
        (KeyboardInterrupt(), KeyboardInterrupt, "attach_side_effect_unresolved"),
    ],
    ids=["launch-raised", "launch-cancelled"],
)
def test_a_launch_that_may_have_begun_retires_and_the_exception_names_it(
    tmp_path, monkeypatch, fail, exc_type, reason
):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    def launch(_exe, **_kwargs):
        raise fail

    session.backend.launch = launch
    with pytest.raises(exc_type) as caught:
        session.attach(exe="/opt/tool", launch_wait=0)

    retired = caught.value.popup_authority_retired
    assert retired["retired"] is True
    assert retired["reason"] == reason
    _assert_dead(session, authority, token)
    session.close()


def test_a_bind_that_dispatched_then_raised_names_the_action_on_the_exception(
    tmp_path, monkeypatch
):
    from src.platform import dispatch_scope

    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    def activated_then_broke(**_selector):
        dispatch_scope.mark("xdotool windowactivate")
        raise ValueError("adoption failed after activation")

    session.backend.find_window = activated_then_broke
    with pytest.raises(ValueError) as caught:
        session.attach(title="Other")

    assert caught.value.popup_authority_retired["reason"] == (
        "attach_dispatched_desktop_action"
    )
    _assert_dead(session, authority, token)
    session.close()


@pytest.mark.parametrize(
    "tamper",
    ["wrong_parent", "wrong_generation", "native_refusal", "foreign_token"],
)
def test_a_surviving_token_still_meets_every_use_time_check(
    tmp_path, monkeypatch, tamper
):
    """Surviving an attach grants nothing the capture did not: the session
    gate (parent, generation, issuing session) and the native recheck
    (frame, association, lifetime watch) still decide the click."""
    native_error = CoordinateAuthorityError(
        "popup_binding_stale", "association or frame changed since capture"
    )
    session = _session(tmp_path)
    authority, token = _armed(
        session,
        tmp_path,
        monkeypatch,
        FakeAuthority(error=native_error) if tamper == "native_refusal" else None,
    )
    _selector_not_found(session)
    assert session._popup_selection is not None

    if tamper == "wrong_parent":
        session.backend.window_id = "0x999"
    elif tamper == "wrong_generation":
        session.backend.window_generation = 1
    elif tamper == "foreign_token":
        token = "popup_capture_" + "0" * 32

    result = _popup_act(session, token)

    assert result["outcome"] == "not_applied"
    assert result["status"] != "ok"
    assert session.backend.click_at_calls == []
    if tamper == "native_refusal":
        assert authority.dispatch_calls == [(10, 20)]  # reached, refused natively
    else:
        assert authority.dispatch_calls == []
    session.close()


def test_a_raised_retirement_is_published_by_the_typed_client(
    tmp_path, monkeypatch
):
    from src.sdk.client import InProcessClient
    from src.sdk.contracts import Request

    session = _session(tmp_path)
    _armed(session, tmp_path, monkeypatch)

    def launch(_exe, **_kwargs):
        raise PermissionError("not executable")

    session.backend.launch = launch
    response = InProcessClient(session).process(
        Request(command="attach", args={"exe": "/opt/tool", "launch_wait": 0, "mode": "best_effort"})
    )

    assert response.ok is False
    retired = response.error.details["popup_authority_retired"]
    assert retired["reason"] == "attach_side_effect_unresolved"
    session.close()


def test_a_cancelled_attach_still_names_its_retirement_on_the_jsonl_frame(
    tmp_path, monkeypatch
):
    from src.sdk.client import InProcessClient, serve_jsonl

    session = _session(tmp_path)
    _armed(session, tmp_path, monkeypatch)

    def launch(_exe, **_kwargs):
        raise KeyboardInterrupt()

    session.backend.launch = launch
    out = io.StringIO()
    request = {"command": "attach", "exe": "/opt/tool", "launch_wait": 0, "id": "1", "mode": "best_effort"}
    with pytest.raises(KeyboardInterrupt):
        serve_jsonl(InProcessClient(session), io.StringIO(json.dumps(request) + "\n"), out)

    frames = [json.loads(line) for line in out.getvalue().splitlines()]
    wire = [frame for frame in frames if frame.get("event") != "ready"][0]
    assert wire["ok"] is False
    # A failed frame carries error details in `result` (`response_to_wire`).
    assert wire["result"]["popup_authority_retired"]["reason"] == (
        "attach_side_effect_unresolved"
    )


@pytest.mark.parametrize("fail", [PermissionError("not executable"), KeyboardInterrupt()])
def test_a_raised_retirement_reaches_the_mcp_agent(tmp_path, monkeypatch, fail):
    from src.mcp_server import McpSessionServer
    from src.sdk.client import InProcessClient

    session = _session(tmp_path)
    _armed(session, tmp_path, monkeypatch)

    def launch(_exe, **_kwargs):
        raise fail

    session.backend.launch = launch
    call = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "attach", "arguments": {"exe": "/opt/tool", "launch_wait": 0, "mode": "best_effort"}},
    })
    out = io.StringIO()
    server = McpSessionServer(InProcessClient(session), tool_surface="agent")
    if isinstance(fail, Exception):
        server.serve(io.StringIO(call + "\n"), out)
    else:
        with pytest.raises(type(fail)):
            server.serve(io.StringIO(call + "\n"), out)
    session.close()

    payloads = [
        json.loads(block["text"])
        for line in out.getvalue().splitlines()
        for block in (json.loads(line).get("result") or {}).get("content", [])
        if block.get("type") == "text"
    ]
    assert payloads[-1]["popup_authority_retired"]["reason"] == (
        "attach_side_effect_unresolved"
    )


# ── Launch is dispatch: the Class-2 envelope and the settlement agree ──────
#
# Process creation is the requested mutation of a launch (the Windows
# CreateProcessW contract). These drive the REAL Linux ``launch`` bound onto
# the session backend, with only ``subprocess.Popen`` replaced, so the
# published ``dispatched``/``execution`` come from the backend's own marks.


def _real_linux_launch(session, monkeypatch, popen):
    import subprocess
    import types

    from src.backends.linux.windows import WindowMixin

    def fake_popen(args, **kwargs):
        if "env" not in kwargs:  # xdotool helpers, not the app launch
            raise AssertionError("unexpected helper Popen")
        return popen(args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    session.backend.launch = types.MethodType(WindowMixin.launch, session.backend)


def _envelope(payload):
    execution = payload["execution"]
    return payload["dispatched"], execution["primary"]["dispatched"], execution["retry_safe"]


def test_a_launch_that_never_execd_is_a_known_zero_and_keeps_the_authority(
    tmp_path, monkeypatch
):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    def missing(args, **_kwargs):
        raise FileNotFoundError(args[0])

    _real_linux_launch(session, monkeypatch, missing)
    with best_effort_operation("launch"):
        refused = session.attach(exe="no-such-program", launch_wait=0)

    assert refused["error"] == "launch_target_not_found"
    # Invoked, with a known zero effect: dispatched, and still retry-safe.
    assert _envelope(refused) == (True, True, True)
    assert refused["execution"]["primary"]["effect"] == "not_applied"
    assert "popup_authority_retired" not in refused
    assert _popup_act(session, token)["status"] == "ok"
    session.close()


@pytest.mark.parametrize(
    "fail",
    [KeyboardInterrupt(), MemoryError()],
    ids=["launch-cancelled", "launch-raised-non-oserror"],
)
def test_a_launch_that_may_have_begun_is_dispatched_and_never_retry_safe(
    tmp_path, monkeypatch, fail
):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    def interrupted(_args, **_kwargs):
        raise fail

    _real_linux_launch(session, monkeypatch, interrupted)
    with pytest.raises(type(fail)) as caught:
        with best_effort_operation("launch"):
            # A real, resolvable target, so the launch actually
            # reaches the spawn boundary. The sink now proves resolvability
            # BEFORE crossing, and this test is about the crossing itself
            # having may have begun - not about a program that was never
            # there.
            session.attach(exe="/bin/sh", launch_wait=0)

    evidence = caught.value.execution_evidence.to_dict()
    assert caught.value.dispatched is True
    assert evidence["primary"]["dispatched"] is True
    assert evidence["retry_safe"] is False
    assert caught.value.popup_authority_retired["reason"] == (
        "attach_side_effect_unresolved"
    )
    _assert_dead(session, authority, token)
    session.close()


def test_a_confirmed_launch_is_dispatched_and_never_retry_safe(tmp_path, monkeypatch):
    session = _session(tmp_path)
    authority, token = _armed(session, tmp_path, monkeypatch)

    class Proc:
        pid = 14212

        def poll(self):
            return None

    _real_linux_launch(session, monkeypatch, lambda _a, **_k: Proc())

    def no_window(**_selector):
        raise RuntimeError("Window not found (pid=14212)")

    session.backend.find_window = no_window
    with best_effort_operation("launch"):
        refused = session.attach(exe="featherpad", launch_wait=0)
    assert _envelope(refused) == (True, True, False)
    assert refused["popup_authority_retired"]["reason"] == "attach_launched_process"
    _assert_dead(session, authority, token)
    session.close()


def test_preflight_and_bind_paths_keep_their_dispatch_facts(tmp_path, monkeypatch):
    """No launch: a pre-flight refusal and a selector failure stay a known NO;
    a successful bind replaces the binding without inventing a dispatch; an
    ordinary desktop primitive is still YES and retires the authority."""
    session = _session(tmp_path)
    _armed(session, tmp_path, monkeypatch)

    preflight = session.attach(exe="x", pid=99)
    assert preflight["error"] == "invalid_request"
    assert "popup_authority_retired" not in preflight

    missing_window = _selector_not_found(session)
    # A known NO publishes as False/absent, never as a scoped YES.
    assert missing_window.get("dispatched", False) is False
    assert (missing_window.get("execution") or {}).get("retry_safe", True) is True
    assert "popup_authority_retired" not in missing_window

    session.close()

    session = _session(tmp_path / "a")
    _armed(session, tmp_path / "a", monkeypatch)
    replaced = session.attach(title="VulcansTrace")
    assert replaced["attached"] is True
    assert replaced["popup_authority_retired"]["reason"] == "attachment_replaced"
    session.close()

    session = _session(tmp_path / "b")
    _armed(session, tmp_path / "b", monkeypatch)
    touched = _activation_then_title_mismatch(session)
    assert touched["dispatched"] is True
    assert touched["popup_authority_retired"]["reason"] == (
        "attach_dispatched_desktop_action"
    )
    session.close()
