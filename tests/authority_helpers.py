"""Test helpers for the exact-authority contract.

Public commands carry an explicit ``mode``; a backend primitive exercised
directly in a unit test runs under an installed best-effort grant, exactly
as the session would install one for it. Nothing here weakens the contract:
``best_effort_operation`` performs the same admission the session does and
installs the same execution context, so a sink still refuses whatever the
grant does not list.
"""

from __future__ import annotations

import contextlib
from typing import Any, Dict, Iterator, Mapping, Optional

from src.platform import authority

BEST_EFFORT = {"mode": "best_effort"}
EXACT = {"mode": "exact"}


def with_mode(request: Mapping[str, Any], mode: str = "best_effort") -> Dict[str, Any]:
    """A copy of ``request`` with the explicit mode set."""
    return {**request, "mode": mode}


def admission_context(**overrides: Any) -> authority.AdmissionContext:
    facts: Dict[str, Any] = dict(
        issuer_instance_id="test-session",
        worker_instance_id=None,
        provider_instance_generation=None,
        binding_generation=None,
        target_generation=None,
        target_identity={},
        anchor_context={},
        environment=authority.environment_identity(),
    )
    facts.update(overrides)
    return authority.AdmissionContext(**facts)


def best_effort_grant(
    operation: str = "act",
    request: Optional[Mapping[str, Any]] = None,
    *,
    action_type: str = "click",
    context: Optional[authority.AdmissionContext] = None,
) -> authority.OperationGrant:
    """Admit one best-effort operation and return its grant."""
    body: Dict[str, Any] = dict(request or {})
    if operation == "act" and "action" not in body:
        body["action"] = {"type": action_type}
    body.setdefault("mode", "best_effort")
    decision = authority.admit(operation, body, context or admission_context())
    assert decision.grant is not None, decision.denial
    return decision.grant


@contextlib.contextmanager
def best_effort_operation(
    operation: str = "act",
    request: Optional[Mapping[str, Any]] = None,
    *,
    action_type: str = "click",
    ledger: Optional[authority.GrantLedger] = None,
    context: Optional[authority.AdmissionContext] = None,
    origin: str = "session",
) -> Iterator[authority.ExecutionContext]:
    """Run the body under an installed best-effort grant for ``operation``.

    Yields the execution context so a test can read the effects the sinks
    recorded (``context.execution.effects``).
    """
    ledger = ledger or authority.GrantLedger("test-session")
    facts = context or admission_context(issuer_instance_id=ledger.instance_id)
    grant = best_effort_grant(operation, request, action_type=action_type, context=facts)
    execution = authority.ExecutionContext(
        grant=grant,
        ledger=ledger,
        origin=origin,
        provider_generation=lambda: facts.provider_instance_generation,
        binding_generation=lambda: facts.binding_generation,
        environment=authority.environment_identity,
    )
    with authority.executing(execution):
        yield execution
    ledger.retire(grant.grant_id)


_DISPATCH_COUNTER = {"n": 0}


def worker_request_authority(
    params: Dict[str, Any],
    *,
    operation: str = "act",
    action_type: str = "click",
    request: Optional[Mapping[str, Any]] = None,
    grant: Optional[authority.OperationGrant] = None,
) -> Dict[str, Any]:
    """Put a valid grant + fresh dispatch id on a direct worker request.

    Mirrors what :meth:`A11yClient._attach_operation_grant` does for a
    mutating call: the grant binds the live worker instance
    (``src.platform.a11y_worker._WORKER_INSTANCE_ID`` in-process). Returns
    ``params`` for chaining.
    """
    from src.platform import a11y_worker

    if grant is None:
        # Admission binds the recipient the session is attached to, and the
        # worker requires the dispatch to name exactly that recipient
        # (``authority.recipient_violation``): mirror it from the request.
        intended = {
            key: params[key] for key in authority.RECIPIENT_FIELDS
            if params.get(key) not in (None, "")
        }
        if request is None and operation == "act":
            # The default grant admits the operation the request presents
            # (its selector and values): tests of OTHER properties must not
            # trip the closed-world ingress; tests of material
            # binding pass an explicit ``request``.
            request = {"action": {"type": action_type, **dict(params.get("kwargs") or {})}}
        grant = best_effort_grant(
            operation, request, action_type=action_type,
            context=admission_context(
                worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=intended,
            ),
        )
    _DISPATCH_COUNTER["n"] += 1
    params["operation_grant"] = grant.to_wire()
    params["dispatch_id"] = f"{grant.grant_id}:{_DISPATCH_COUNTER['n']}"
    return params


def assert_published_never_dispatched(reply: Mapping[str, Any], surface: str) -> None:
    """A refused act's MCP reply says the act never reached the desktop, so
    its identical retry is safe, in the words of the surface it came over.

    The full surface carries the scoped ``execution`` receipt. The agent
    surface drops a settled receipt (the session journal keeps it) and says
    the same in its postcondition: the mutation ``not_applied``, its retry
    allowed, nothing terminal. A receipt the agent reply does carry must
    say the same.
    """
    from src.mcp_agent_results import _never_dispatched

    if surface == "agent":
        postcondition = reply["postcondition"]
        assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
            "not_applied", True, False)
    if surface == "full" or "execution" in reply:
        execution = reply["execution"]
        assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
        assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
            False, True, None)
        assert _never_dispatched(reply) is True


def live_execution(
    live: Mapping[str, Any], durable: Mapping[str, Any], surface: str
) -> Optional[Mapping[str, Any]]:
    """The live MCP reply's ``execution`` receipt, or ``None`` where the
    agent surface dropped a settled one.

    The agent surface drops a receipt only once it is settled - every leg's
    dispatch known, no effect unresolved - and the session journal keeps it
    whole (``durable``). An unsettled receipt is never dropped: without it
    the reply would read as NO over a YES or an UNKNOWN the journal recorded.
    """
    if surface == "agent" and "execution" not in live:
        assert durable["unresolved_effects"] is False
        assert all(durable[leg]["dispatched"] is not None for leg in ("primary", "auxiliary"))
        return None
    assert live.get("execution"), f"the live {surface} MCP result dropped the execution evidence"
    return live["execution"]
