"""One regression per blocker observed against a rejected build.

That build was rejected because the contract compared
execution facts of different scopes. Each test here names one observed
blocker, drives the shipped production route, and is written so it RUNS on
the rejected tree as well as this one: no symbol introduced by the repair is
imported at module scope, so a failure here is a behavioural difference, not
an ImportError.

Every case fails against that build and passes only with the repair.
"""

from __future__ import annotations

from typing import Any

import pytest

from src.platform.dispatch_scope import request_scope
from tests.authority_helpers import worker_request_authority


# -- blocker 1: worker method-entry accounting ------------------------------


def test_worker_target_miss_before_any_primitive_is_not_dispatch(monkeypatch):
    """Entering a mutating worker method was counted as dispatch.

    A `click` whose target lookup misses invokes nothing, and a target miss
    is the most common mutating failure there is. The rejected tree
    incremented its counter on method entry, so that miss reported YES over
    an untouched desktop.
    """
    from src.platform import a11y_worker

    class _Backend:
        def click(self, *_a: Any, **_k: Any) -> None:
            raise RuntimeError("No control found matching name='Save'")

    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: _Backend())
    monkeypatch.setattr(a11y_worker, "_pause_events_for_fresh_read", lambda b: False)
    monkeypatch.setattr(a11y_worker, "_resume_events_after_read", lambda b, p: None)

    with request_scope() as scope:
        with pytest.raises(RuntimeError):
            # A complete recipient: a recipient-less mutation is refused
            # before the method is entered, and this test needs it entered.
            params = {"method": "click", "pid": 4242, "window_id": "0x400001", "args": [], "kwargs": {}}
            worker_request_authority(params, operation="act", action_type="click")
            a11y_worker._op_backend_call(params)
        # The repaired worker records nothing for a method it merely entered.
        verdict = scope.verdict()

    assert getattr(a11y_worker, "_DISPATCH_COUNT", 0) == 0, (
        "method entry was counted as a primitive invocation"
    )
    assert verdict is False


# -- blocker 2: companion error envelope discarded the evidence -------------


@pytest.mark.parametrize("value", [True, None])
def test_companion_error_frame_keeps_its_execution_evidence(value):
    """`_wire_to_response` read only `error` and `result`.

    The envelope's dispatch fact was dropped on the floor, `ErrorPayload`
    had nowhere to put it, and the MCP projection then defaulted the
    missing key to "not dispatched" - turning a companion failure that is
    KNOWN to have executed into a silent NO.
    """
    from src.sdk.stdio_process_client import StdioProcessClient

    wire = {
        "id": "7",
        "ok": False,
        "protocol": 11,
        "error": {"type": "RuntimeError", "message": "companion died"},
        "dispatched": value,
    }
    response = StdioProcessClient._wire_to_response(wire)
    assert response.error is not None
    assert "dispatched" in response.error.details, (
        "the error envelope discarded the execution evidence"
    )
    assert response.error.details["dispatched"] is value


# -- blocker 3: projection failure asserted a dispatch it never measured ----


def test_projection_failure_does_not_invent_a_dispatch():
    """`_target_reference_projection_failure` hardcoded `dispatched: True`.

    A serialization failure downstream of execution cannot rewrite
    execution history: a refusal that never reached a primitive was told it
    had touched the desktop.
    """
    from src.mcp_server import _target_reference_projection_failure

    value = {"status": "error", "dispatched": False, "outcome": "not_applied"}
    result = _target_reference_projection_failure(
        "act", {"action": {}}, value, ValueError("cannot serialize")
    )
    assert result.get("dispatched") is False, (
        "a formatter failure overwrote a measured NO with a confident YES"
    )


# -- blocker 4: an invoked primitive with a known zero effect ---------------


def test_invoked_primitive_with_zero_effect_is_publishable():
    """`not_applied` was read as a claim that nothing was dispatched.

    Windows SendInput accepts a batch and reports zero insertions: the
    invocation is KNOWN and the effect is a KNOWN zero. The rejected tree
    refused to publish that pair, so the backend had to relabel it
    `unknown` - manufacturing world-uncertainty, and a terminal stop with
    it, out of a keystroke that provably did nothing.
    """
    from src.mcp_agent_results import _finalize_agent_mutation_result

    projected = _finalize_agent_mutation_result(
        "act",
        {
            "status": "error",
            "dispatched": True,
            "outcome": "not_applied",
            "postcondition": {"checks": []},
        },
    )
    assert projected["postcondition"]["mutation_outcome"] == "not_applied"
    assert projected["dispatched"] is True


# -- blocker 5: auxiliary activity invalidated a primary refusal ------------


def test_auxiliary_recovery_does_not_falsify_a_primary_refusal():
    """A recovery Escape made the whole request read as a possible write.

    The requested mutation was refused before reaching a primitive; the
    recovery really landed. Both are true, and the payload must be able to
    say so. The rejected tree saw one request-wide YES beside a refusal
    label and raised `contract_self_violation`.
    """
    from src.mcp_agent_results import _finalize_agent_mutation_result

    projected = _finalize_agent_mutation_result(
        "act",
        {
            "status": "refused",
            "refusal": {"code": "target_inconclusive"},
            "dispatched": True,
            "outcome": "not_applied",
            "execution": {
                "primary": {"dispatched": False, "effect": "not_applied"},
                "auxiliary": {"dispatched": True},
                "unresolved_effects": False,
            },
            "postcondition": {"checks": []},
        },
    )
    post = projected["postcondition"]
    assert post["terminal"] is False, (
        "a primary refusal was made terminal by someone else's recovery"
    )
    assert post.get("requires_fresh_target") is True, (
        "recovery moved the desktop; the target must be revalidated"
    )


# -- blocker 6: malformed worker outer reply collapsed to NO ----------------


def test_malformed_worker_outer_reply_preserves_unknown(monkeypatch):
    """A non-object reply reached `response.get(...)` and raised.

    The AttributeError unwound past every merge site, so the request ended
    with no evidence at all - which reads as a known NO over a worker that
    may well have dispatched.
    """
    from src.platform import a11y_client
    from src.platform.contracts import WorkerError

    client = a11y_client.A11yClient.__new__(a11y_client.A11yClient)
    client._proc = type(
        "P",
        (),
        {
            "stdin": type(
                "S", (), {"write": lambda self, d: None, "flush": lambda self: None}
            )(),
            "poll": lambda self: None,
        },
    )()
    client._generation = 3
    client._request_counter = 0
    client._request_focus_journal = lambda: None
    client._terminate = lambda: None
    client._diagnostic = lambda message: message
    monkeypatch.setattr(client, "_queue_get", lambda timeout: "[1, 2, 3]")

    with request_scope() as scope:
        with pytest.raises(WorkerError):
            client._call_once(
                "backend_call", {"method": "click"}, 10, read_only=False
            )
        verdict = scope.verdict()

    assert verdict is None, "a lost witness collapsed to a known NO"


# -- blocker 7: retry permission derived from the request-wide fact ---------


def test_retry_permission_is_not_derived_from_the_request_wide_fact():
    """One boolean cannot answer "may I replay the requested mutation?".

    Here the requested mutation never ran (safe to retry in principle) but
    an auxiliary leg left an unresolved side effect, so a blind replay is
    prohibited. The rejected tree had no way to see the second fact.
    """
    from src.mcp_agent_results import _finalize_agent_mutation_result

    projected = _finalize_agent_mutation_result(
        "act",
        {
            "status": "error",
            "dispatched": True,
            "outcome": "not_applied",
            "execution": {
                "primary": {"dispatched": False, "effect": "not_applied"},
                "auxiliary": {"dispatched": True},
                "unresolved_effects": True,
            },
            "postcondition": {"checks": []},
        },
    )
    assert projected["postcondition"]["retry_allowed"] is False, (
        "an unresolved relevant effect did not prohibit a blind retry"
    )
