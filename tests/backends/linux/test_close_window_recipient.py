"""M1-R recipient checks through the real close permit and dispatch accounting.

The final transport is non-delivering. Installed-wheel fixture lanes separately
witness the actual server traffic, toolkit response and surface lifecycle.
"""
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest

from src.backends.linux import _helpers
from src.backends.linux.windows import WindowMixin
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import request_scope
from tests.authority_helpers import best_effort_operation


@pytest.fixture
def sink(monkeypatch):
    backend = WindowMixin()
    backend._window_id = 17
    backend._native_window_pid = 4100
    facts = SimpleNamespace(live="live", pid=4100, probes=[], requests=[])
    state = SimpleNamespace(stdout="ABOUT_TO_SEND\nSERVER_ACCEPTED\nCONFIRMED\n")
    monkeypatch.setattr(_helpers, "_x11_window_liveness", lambda wid: facts.probes.append(wid) or facts.live)
    monkeypatch.setattr(backend, "_window_pid", lambda wid: facts.pid)
    # This transport never opens a display or executes Python. Supply the
    # installed-host prerequisite separately from the grant under test; the
    # paired headless test namespace does not map the distro files' owner.
    close_role = getattr(_helpers, "_icccm_close", None)
    if close_role is not None:
        monkeypatch.setattr(close_role, "system_xlib_refusal", lambda: None)

    def transport(role, argv, *, timeout, on_release):
        facts.requests.append((role, argv[-2]))
        on_release()
        return CompletedProcess(argv, 0, state.stdout, "")

    monkeypatch.setattr(_helpers, "_run_contained_helper", transport)
    return backend, facts, state


@pytest.mark.parametrize(("live", "recorded", "current"), [
    ("absent", 4100, 4100), ("inconclusive", 4100, 4100),
    ("live", None, 4100), ("live", 4100, None), ("live", 0, 0),
    ("live", 4100, 4200),
], ids=["vanished", "unreadable", "missing-adoption-pid", "missing-live-pid", "zero-pid", "different-process"])
def test_unproven_close_never_reaches_sink(sink, live, recorded, current):
    backend, facts, _state = sink
    facts.live, backend._native_window_pid, facts.pid = live, recorded, current
    with best_effort_operation(action_type="close_window"), request_scope() as scope:
        with pytest.raises(InputError) as error:
            backend.close_window()
        assert error.value.outcome == "not_applied" and scope.evidence().dispatched is False
    assert facts.requests == [] and facts.probes == [17]


@pytest.mark.parametrize(("watched", "status", "pid"), [
    (17, "destroyed", 4100), (17, "unknown", 4100), (19, "continuous", None),
], ids=["stale-watch", "unknown-watch", "watch-on-other-surface"])
def test_pid_cannot_override_lost_watch_or_borrow_another_watch(sink, watched, status, pid):
    backend, facts, _state = sink
    backend._anchor_watch_requested = {watched}
    backend._anchor_watch = SimpleNamespace(status=lambda xid: status)
    backend._native_window_pid = facts.pid = pid
    with best_effort_operation(action_type="close_window"), pytest.raises(InputError) as error:
        backend.close_window()
    assert error.value.outcome == "not_applied" and facts.requests == []


@pytest.mark.parametrize("selector", [None, 0, -1, "seventeen", ""], ids=[
    "missing", "zero", "negative", "non-numeric", "empty-string",
])
def test_malformed_selector_is_refused_before_any_probe_or_request(sink, selector):
    backend, facts, _state = sink
    backend._window_id = selector
    with best_effort_operation(action_type="close_window"), request_scope() as scope:
        with pytest.raises(InputError) as error:
            backend.close_window()
        assert error.value.outcome == "not_applied" and scope.evidence().dispatched is False
    assert facts.probes == [] and facts.requests == []


def test_unrelated_disappearance_is_never_attributed_to_a_close(sink):
    """The window was already gone: no request and no applied claim."""
    backend, facts, _state = sink
    facts.live = "absent"
    with best_effort_operation(action_type="close_window"), request_scope() as scope:
        with pytest.raises(InputError) as error:
            backend.close_window()
        assert error.value.outcome == "not_applied" and scope.evidence().dispatched is False
    assert facts.requests == [] and facts.probes == [17]


@pytest.mark.parametrize("watched", [False, True], ids=["adopted-pid", "continuous-watch-no-pid"])
def test_close_of_current_recipient_returns_only_confirmed_removal(sink, watched):
    backend, facts, _state = sink
    if watched:
        backend._anchor_watch_requested = {17}
        backend._anchor_watch = SimpleNamespace(status=lambda xid: "continuous")
        backend._native_window_pid = facts.pid = None
    with best_effort_operation(action_type="close_window") as ctx, request_scope() as scope:
        backend.close_window()
        assert scope.evidence().dispatched is True
        assert [(e.kind, e.outcome) for e in ctx.execution.effects] == [("window.close", "applied")]
    assert facts.requests == [("icccm_close", "17")] and facts.probes == [17]


@pytest.mark.parametrize(("output", "outcome", "dispatched", "effect"), [
    ("PRESEND_REFUSED wm_protocols_absent\n", "not_applied", False, "not_applied"),
    ("", "unknown", None, "may_have_applied"),
    ("ABOUT_TO_SEND\n", "unknown", None, "may_have_applied"),
    ("ABOUT_TO_SEND\nSERVER_ACCEPTED\n", "unknown", True, "applied"),
    ("ABOUT_TO_SEND\nSERVER_ACCEPTED\nNOT_COMPLETED removal_unconfirmed\n", "unknown", True, "applied"),
    ("ABOUT_TO_SEND\nSERVER_ACCEPTED\nPRESEND_REFUSED impossible\n", "unknown", True, "applied"),
], ids=["unsupported", "no-release-output", "ambiguous-send", "lost-readback", "still-present", "corrupt-tail"])
def test_noncompletion_keeps_exactly_the_known_dispatch(sink, output, outcome, dispatched, effect):
    backend, facts, state = sink
    state.stdout = output
    with best_effort_operation(action_type="close_window") as ctx, request_scope() as scope:
        with pytest.raises(InputError) as err:
            backend.close_window()
        assert err.value.outcome == outcome
        assert scope.evidence().dispatched is dispatched
        assert [(e.kind, e.outcome) for e in ctx.execution.effects] == [("window.close", effect)]
    assert facts.requests == [("icccm_close", "17")]


def test_no_grant_refuses_before_the_transport(sink):
    backend, facts, _ = sink
    with request_scope() as scope, pytest.raises(AuthorityRefusedError) as err:
        backend.close_window()
    assert err.value.outcome == "not_applied" and scope.evidence().dispatched is False
    assert not facts.requests
