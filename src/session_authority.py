"""Operation admission at the public command boundary (layer 1).

Every effectful public command is admitted here before it dispatches:
its explicit ``mode`` is read (omission refuses ``mode_required``), the
shared policy in :mod:`src.platform.authority` chooses the route, checks
qualification and either issues an immutable :class:`OperationGrant` or a
typed denial. A granted operation runs with its grant installed as the
ambient authority every effect sink validates against; a denied one never
reaches a sink. Both produce an ``authorization`` receipt on the response
that keeps the decision apart from the execution outcome and records every
effect the sinks admitted, monotonically.

The session itself is the *issuer*: its ledger holds each grant's
execution for the operation's duration and retires it at the end, so a
grant cannot be presented to a second operation.
"""

from __future__ import annotations

import contextlib
import dataclasses
import uuid
import copy
from typing import Any, Dict, Iterator, List, Mapping, NamedTuple, Optional, Union

from .platform import authority
from .platform import helper_domain
from .platform.contracts import AuthorityRefusedError
from .session_common import close_single_shot
from .session_exact_binding import pending_close_refusal

#: Commands that select a new window: their grant binds no attachment
#: generation, because changing it is their purpose.
_SELECTING_COMMANDS = frozenset({"attach", "activate", "launch"})

#: The retirement outcomes a worker client reports (``A11yClient.retire_grant``);
#: anything else is an outcome the issuer cannot vouch for: ``unreachable``.
_REMOTE_RETIREMENT_OUTCOMES = frozenset({"confirmed", "worker_gone", "worker_terminated", "unreachable"})


class _SelectionRefusal(NamedTuple):
    """Why the issuer cannot bind a selection replacement: the denial and,
    for a reference that names no single retained node, its request path and
    reference - so the refusal carries the resolver's own guidance."""

    denial: authority.Denial
    path: Optional[str] = None
    reference: Optional[Mapping[str, Any]] = None


def _node_selection_projections(scene: Mapping[str, Any], node_id: str, node: Mapping[str, Any],
                                operation: Mapping[str, Any]) -> list:
    """Selection fields of ONE resolved node, in both forms a dispatch
    presents them: the retained target map's selector (a ``target`` id's
    native selector) and the semantic binding the act path lifts from the
    node. Every value is a property of that single node, so admitting
    either spelling never admits another element."""
    from .scene import build_scene_targets
    from .session_act import _bind_semantic_selector

    projections: list = []
    try:
        retained = build_scene_targets(dict(scene)).get(node_id) or {}
    except Exception:
        retained = {}
    selector = retained.get("selector") if isinstance(retained, Mapping) else None
    if isinstance(selector, Mapping):
        projections.append({k: copy.deepcopy(v) for k, v in selector.items()
                            if k in authority.ELEMENT_SELECTOR_FIELDS})
    handle = operation.get("handle")
    query = handle.get("query") if isinstance(handle, Mapping) else operation.get("query")
    semantic: Dict[str, Any] = {"type": str(operation.get("type") or "click")}
    _bind_semantic_selector(semantic, dict(query) if isinstance(query, Mapping) else {}, node)
    projections.append({k: v for k, v in semantic.items() if k in authority.ELEMENT_SELECTOR_FIELDS})
    projections = [p for p in projections if p]
    # The object instance the scene's walk read for this node
    # joins the binding (issuer-only; no dispatch presents it). Without it
    # the binding names a slot, and the worker refuses it as unprovable.
    instance = node.get(authority.ATSPI_OBJECT_KEY)
    if projections and authority.object_identity(instance) is not None:
        projections[0][authority.ATSPI_OBJECT_KEY] = copy.deepcopy(dict(instance))
    return projections


class OperationAuthority:
    """One public operation's admission, execution context and receipt."""

    def __init__(self, decision: authority.AuthorizationDecision, context: Optional[authority.ExecutionContext],
                 refusal: Optional[Dict[str, Any]], intended_target: Mapping[str, Any],
                 environment: Mapping[str, Any], provider: Mapping[str, Any]) -> None:
        self.decision = decision
        self.context = context
        self.refusal = refusal
        self._intended_target = dict(intended_target)
        self._environment = dict(environment)
        self._provider = dict(provider)
        self.interrupted: Optional[str] = None
        #: The receipt finalized when the operation unwound (cancellation,
        #: error) - authorization and effect provenance preserved for the
        #: exception and the journal after the context is cleared.
        self.final_receipt: Optional[Dict[str, Any]] = None
        #: Whether the grant has been retired (locally and at the worker).
        #: Retirement happens BEFORE any receipt is published, so the
        #: receipt every surface carries already says ``remote_retirement``.
        self.retired = False

    @property
    def grant(self) -> Optional[authority.OperationGrant]:
        return self.decision.grant

    def receipt(self, response: Any) -> Dict[str, Any]:
        """The receipt for ``response``. The response's own ``outcome`` is
        the operation's verdict on the requested mutation: ``applied`` and
        ``not_applied`` decide it, an explicit ``unknown`` is unknown, and
        a response that says nothing leaves it unspecified - which the
        receipt never promotes to completion from effect rows alone."""
        if self.final_receipt is not None and response is None:
            return dict(self.final_receipt)
        applied: Any = authority.UNSPECIFIED
        if isinstance(response, Mapping):
            outcome = response.get("outcome")
            if outcome == "applied":
                applied = True
            elif outcome == "not_applied":
                applied = False
            elif outcome == "unknown":
                applied = None
            elif response.get("status") in ("refused",):
                applied = False
        context = self.context
        return authority.build_receipt(
            decision=self.decision,
            execution=context.execution if context is not None else None,
            remote_effects=list(context.remote_effects) if context is not None else (),
            remote_lost=bool(context is not None and context.remote_lost),
            remote_lost_cause=context.remote_lost if context is not None else None,
            requested_mutation_applied=applied,
            intended_target=self._intended_target,
            environment=self._environment,
            provider=self._provider,
            interrupted=self.interrupted,
            remote_retirement=context.remote_retirement if context is not None else None,
            helper_domain=helper_domain.receipt_certificate(
                context.helper_domain_certificate if context is not None else None),
        )

    def finalize(self, cause: str) -> Dict[str, Any]:
        """Close the execution (open permits become ``may_have_applied``)
        and freeze the receipt with its grant identity, route/mode, known
        effects, applied prefix, uncertainty and retry safety - before the
        operation context is cleared, so an unwind publishes it intact."""
        self.interrupted = cause
        if self.context is not None and self.context.execution is not None:
            self.context.execution.close(f"{cause}_without_acknowledgement")
        self.final_receipt = self.receipt(None) if self.final_receipt is None else self.final_receipt
        return dict(self.final_receipt)

    def attach(self, response: Any) -> Any:
        """Write the receipt onto a dict response, merging monotonically with
        any receipt an inner layer already published."""
        if isinstance(response, dict):
            receipt = self.receipt(response)
            response["authorization"] = authority.merge_receipts(response.get("authorization"), receipt)
            # The public verdict is never weaker than the effect
            # evidence the receipt carries.
            effects = response["authorization"].get("effects") or ()
            if response.get("outcome") == "not_applied":
                response["outcome"] = authority.monotonic_outcome("not_applied", effects)
            # `type` publishes its verdict on `enter` (the agent
            # surface reads it there). Its preparation - window activation,
            # reveal, focus - is AUXILIARY by ownership, but an applied one
            # is still an effect: never a clean `not_applied` beside it.
            enter = response.get("enter")
            if isinstance(enter, dict) and enter.get("outcome") == "not_applied":
                enter["outcome"] = authority.monotonic_outcome("not_applied", effects)
        return response


def refusal_envelope(denial: authority.Denial, *, requested_mode: Optional[str]) -> Dict[str, Any]:
    """The public refusal shape for a denied admission: nothing dispatched."""
    next_hint = {
        authority.MODE_REQUIRED: "Repeat the same request with mode: \"best_effort\" to run the legacy "
                                 "automation cascade with no exact-recipient claim, or mode: \"exact\" "
                                 "to require an individually qualified route.",
        authority.MODE_INVALID: "mode must be exactly \"exact\" or \"best_effort\".",
        authority.ROUTE_UNQUALIFIED: "No route is qualified for exact execution on this build. Start a "
                                     "new operation with mode: \"best_effort\" if best-effort automation "
                                     "is acceptable; this operation does not downgrade.",
        authority.PROTECTED_DELEGATION_REFUSED: "This session is governed by a protected scope and starts no "
                                                "process: no mode, field or token changes that. Reach an "
                                                "application that is already running through windows and its "
                                                "attach object, without exe.",
        authority.PROTECTED_SELECTION_REFUSED: "This session is governed by a protected scope whose state cannot "
                                               "be relied on, so it enters no selection replacement: no mode, "
                                               "field or token changes that.",
    }.get(denial.code, "Start a new operation; this one was refused before any effect.")
    return {
        "status": "refused",
        "outcome": "not_applied",
        "error": denial.code,
        "refusal": {
            "code": denial.code,
            "message": denial.message,
            "requested_mode": requested_mode,
            "retryable": False,
            **({"route_id": denial.route_id} if denial.route_id else {}),
            **({"qualification": denial.qualification} if denial.qualification else {}),
        },
        "next": {"command": None, "reason": next_hint},
    }


#: Who can end a session - and with it the AT-SPI worker its backend runs -
#: which is what the guidance of a lasting worker refusal has to name: the
#: caller holding the session (``close`` stops its backend's worker), or the
#: daemon hosting it, whose peers' ``close`` ends only their own connection.
SESSION_OWNER_CALLER = "caller"
SESSION_OWNER_DAEMON = "daemon"

_WORKER_REPLACEMENT = {
    SESSION_OWNER_CALLER: (
        "Closing this session stops the worker - for every session sharing this session's backend too, each "
        "of which then has to be closed as well - and a session opened afterwards starts a new worker with a "
        "new channel; a JSONL or MCP server ends with its session, so whoever started it has to start a new one."
    ),
    SESSION_OWNER_DAEMON: (
        "A daemon owns this session and its worker: a peer's close or reconnect ends only that peer's "
        "connection, and no daemon request replaces the worker. The daemon's operator has to stop the daemon "
        "- the daemon command closes its session, and with it the worker, as SIGINT stops it - and start a new "
        "one; peers then connect to the new daemon."
    ),
}


def lasting_refusal_guidance(receipt: Any, *, owner: str = SESSION_OWNER_CALLER) -> Optional[str]:
    """The guidance a LASTING covered-helper refusal publishes - what broke
    and that it recurs (:func:`helper_domain.lasting_refusal_reason`), then
    the one action that replaces the worker for this session's ``owner`` -
    or ``None`` when the refusal is not lasting."""
    reason = helper_domain.lasting_refusal_reason(receipt)
    return None if reason is None else f"{reason} {_WORKER_REPLACEMENT[owner]}"


def sink_refusal_envelope(exc: AuthorityRefusedError, *, dispatched: Optional[bool],
                          owner: str = SESSION_OWNER_CALLER) -> Dict[str, Any]:
    """An effect sink refused inside an admitted operation. Before any
    dispatch it is the safe not-applied refusal; after one, earlier effects
    stand and the outcome is unknown, and the refusal rides under
    ``later_refusal`` - it describes the remainder that was not run, never
    the pre-dispatch ``refusal`` label a post-dispatch result must not wear.
    ``owner`` is who owns the session the refusal is published
    from (:data:`SESSION_OWNER_CALLER`, :data:`SESSION_OWNER_DAEMON`)."""
    if dispatched is False:
        # A lasting refusal (the worker's helper channel is absent or broken)
        # recurs for any new operation too: its reason says what must change,
        # never "fresh admission".
        reason = (lasting_refusal_guidance(exc.receipt, owner=owner)
                  or "This route refused before any effect; a new operation needs fresh admission.")
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": {"code": exc.code, "message": str(exc), "retryable": False, "receipt": dict(exc.receipt)},
            "next": {"command": None, "reason": reason},
        }
    return {
        "status": "error",
        "outcome": "unknown",
        "error": exc.code,
        "retry_allowed": False,
        "later_refusal": {
            "code": exc.code,
            "message": f"an effect sink refused ({exc.code}) after this operation had already produced "
                       "effects; the earlier effects stand and the remainder was not run",
            "after_dispatch": True,
            "receipt": dict(exc.receipt),
        },
    }


def admit_standalone(
    operation: str,
    request: Mapping[str, Any],
    ledger: authority.GrantLedger,
    *,
    target_identity: Optional[Mapping[str, Any]] = None,
    provider: Optional[Mapping[str, Any]] = None,
) -> OperationAuthority:
    """Admit one operation outside a :class:`DesktopSession` (the MCP
    compositor tools run on their own broker session). Same policy, same
    grant, same receipt; the host process is the issuer and the executor.

    Recipient classification: a standalone grant is BROKER-scoped.
    Its recipient authority is the broker's own single-use token/target
    (recorded in ``target_identity``), never an AT-SPI attachment, so it can
    never drive a recipient-bound worker mutation: it names no worker
    instance (the worker refuses ``authority_wrong_worker``), and its
    ``intended`` carries no recipient identity (the worker would refuse
    ``recipient_malformed``/``recipient_unbound`` even if it named one)."""
    environment = authority.environment_identity()
    facts = authority.AdmissionContext(
        issuer_instance_id=ledger.instance_id,
        worker_instance_id=None,
        provider_instance_generation=None,
        binding_generation=None,
        target_generation=None,
        target_identity=dict(target_identity or {}),
        anchor_context={},
        environment=environment,
    )
    decision = authority.admit(operation, request, facts)
    provider_facts = dict(provider or {})
    if decision.grant is None:
        assert decision.denial is not None
        return OperationAuthority(
            decision, None, refusal_envelope(decision.denial, requested_mode=decision.requested_mode),
            facts.target_identity, environment, provider_facts,
        )
    context = authority.ExecutionContext(
        grant=decision.grant,
        ledger=ledger,
        origin="session",
        provider_generation=lambda: None,
        binding_generation=lambda: None,
        environment=authority.environment_identity,
    )
    return OperationAuthority(decision, context, None, facts.target_identity, environment, provider_facts)


class SessionAuthorityMixin:
    """Hold the session's issuer identity and ledger; admit each operation."""

    backend: Any
    _authority_ledger: Optional[authority.GrantLedger] = None
    _session_instance_id: Optional[str] = None
    _last_operation_authority: Optional[OperationAuthority] = None
    _current_operation_authority: Optional[OperationAuthority] = None
    #: The protected-selection designation: written once, by
    #: the trusted initializer (:meth:`_establish_protected_selection`), before
    #: the session takes any request. No command writes either; a session that
    #: never ran the initializer was never governed.
    _protected_selection_governed: bool = False
    _protected_selection_designation: Optional[authority.ProtectedSelectionDesignation] = None
    #: Who can end this session, and with it its backend's AT-SPI worker: the
    #: caller holding it (:data:`SESSION_OWNER_CALLER`) unless the daemon that
    #: hosts it says otherwise (``DaemonServer`` sets :data:`SESSION_OWNER_DAEMON`).
    #: The guidance of a lasting worker refusal is addressed to that owner.
    session_owner: str = SESSION_OWNER_CALLER

    def _lasting_refusal_guidance(self, receipt: Any) -> Optional[str]:
        """This session's guidance for a lasting worker refusal, addressed
        to its owner; ``None`` when the refusal is not lasting."""
        return lasting_refusal_guidance(receipt, owner=self.session_owner)

    def _sink_refusal_envelope(self, exc: AuthorityRefusedError, *,
                               dispatched: Optional[bool]) -> Dict[str, Any]:
        """:func:`sink_refusal_envelope` for this session, its guidance
        addressed to its owner."""
        return sink_refusal_envelope(exc, dispatched=dispatched, owner=self.session_owner)

    # -- identity ------------------------------------------------------------

    def _authority_instance(self) -> authority.GrantLedger:
        ledger = getattr(self, "_authority_ledger", None)
        if ledger is None:
            instance = getattr(self, "_session_instance_id", None) or uuid.uuid4().hex
            self._session_instance_id = instance
            ledger = authority.GrantLedger(instance)
            self._authority_ledger = ledger
        return ledger

    def _establish_protected_selection(self, resource: Any) -> None:
        """Trusted initialization only (``DesktopSession.__init__``, before the
        session exists to take a request): govern this session with the
        designation of ``resource``, minted together with this issuer's own
        identity and kept for the session's lifetime. Raises ``ValueError``,
        recording no designation, for anything but the finite scope's typed
        resource; for a second designation (an established one is never
        replaced); and once the issuer exists - it is created by the first
        admission, so a designation never arrives after effectful input."""
        if getattr(self, "_protected_selection_governed", False) is not False \
                or getattr(self, "_protected_selection_designation", None) is not None:
            raise ValueError("protected_selection: this session is already governed; its designation is never "
                             "replaced, renewed or removed")
        if getattr(self, "_authority_ledger", None) is not None:
            raise ValueError("protected_selection: a designation is established only at trusted initialization, "
                             "before this session's issuer exists to admit any operation")
        designation = authority.establish_protected_selection(
            resource, issuer_instance_id=self._authority_instance().instance_id)
        self._protected_selection_designation = designation
        self._protected_selection_governed = True

    def _protected_selection_state(self) -> authority.ProtectedSelectionState:
        """This session's protected-selection state, read without side effects
        (reading creates no issuer identity). A designation this session's
        issuer did not mint, a missing or malformed one, or one whose session
        has closed is ``invalid`` - never ungoverned. Read once per admission
        (:meth:`_admit_operation`): process delegation and an unreliable
        state's replacement are refused there, and a restricting state rides
        with every admitted operation to the Windows primitive guard."""
        ledger = getattr(self, "_authority_ledger", None)
        return authority.protected_selection_state(
            getattr(self, "_protected_selection_governed", False),
            getattr(self, "_protected_selection_designation", None),
            issuer_instance_id=getattr(ledger, "instance_id", None),
            closed=getattr(self, "closed", False) is not False,
        )

    def _a11y_client_facts(self, *, ensure_live: bool = False) -> Dict[str, Any]:
        client = getattr(self.backend, "_a11y_client", None)
        if client is None:
            return {"worker_instance_id": None, "generation": None}
        if ensure_live:
            ensure = getattr(client, "ensure_running", None)
            if callable(ensure):
                ensure()
        instance = getattr(client, "worker_instance_id", None)
        # No live worker at admission binds no provider: the grant then
        # names no worker (so no worker executes it) and no generation (a
        # later spawn is not a replacement of a provider it never had).
        return {
            "worker_instance_id": instance,
            "generation": getattr(client, "generation", None) if instance is not None else None,
        }

    def _intended_target_identity(self) -> Dict[str, Any]:
        """The recipient every worker dispatch of the operation must name
        exactly (``authority.recipient_violation``): the frame's D-Bus
        address is its identity, the root/path only its position."""
        backend = self.backend
        identity: Dict[str, Any] = {}
        for key, attr in (
            ("window_id", "_window_id"), ("pid", "_pid"), ("atspi_root", "_atspi_root"),
            ("atspi_path", "_atspi_path"), ("atspi_title", "_atspi_window_title"),
            ("atspi_address", "_atspi_frame_address"),
        ):
            value = getattr(backend, attr, None)
            if value is not None and value != "":
                if isinstance(value, (list, tuple)):
                    value = list(value)
                elif isinstance(value, dict):
                    value = dict(value)
                identity[key] = value
        if "window_id" not in identity:
            value = getattr(backend, "window_id", None)
            if value is not None:
                identity["window_id"] = value
        return identity

    def _admission_context(self, command: str, request: Mapping[str, Any]) -> authority.AdmissionContext:
        # Bind the worker that will answer: a dead worker is respawned here,
        # before the grant exists, so a restart after admission is the only
        # generation change a sink can meet - and it refuses that one.
        facts = self._a11y_client_facts(ensure_live=True)
        epoch = int(getattr(self, "_attachment_epoch", 0))
        selecting = command in _SELECTING_COMMANDS or (
            command == "act" and bool(getattr(self, "_is_target_selection", lambda _a: False)(request.get("action")))
        )
        binding_state = getattr(self, "exact_binding_state", lambda: None)()
        anchor: Dict[str, Any] = {"exact_binding": binding_state, "attachment_epoch": epoch}
        popup_token = self._popup_worker_token(command, request)
        if popup_token is not None:
            anchor["popup_worker_token"] = popup_token
        return authority.AdmissionContext(
            issuer_instance_id=self._authority_instance().instance_id,
            worker_instance_id=facts["worker_instance_id"],
            provider_instance_generation=facts["generation"],
            binding_generation=None if selecting else epoch,
            target_generation=None,
            target_identity=self._intended_target_identity(),
            anchor_context=anchor,
            environment=authority.environment_identity(),
        )

    def _popup_worker_token(self, command: str, request: Mapping[str, Any]) -> Optional[str]:
        """The worker slot token of the LIVE popup capture an ``act`` names by
        ``popup_capture_id``, or ``None``. Pinned into the grant so the worker
        admits a popup dispatch only for exactly that armed slot: a token is
        worker state, but WHICH slot a grant may consume is the issuer's to
        fix, never the dispatch's to choose."""
        action = request.get("action") if command == "act" else None
        capture_id = action.get("popup_capture_id") if isinstance(action, Mapping) else None
        record = getattr(self, "_popup_selection", None)
        if not isinstance(capture_id, str) or not isinstance(record, dict) or record.get("capture_id") != capture_id:
            return None
        token = getattr(record.get("authority"), "watch_token", None)
        return token if isinstance(token, str) and token else None

    # -- reference binding at admission ----------------------

    def _bind_references_for_admission(self, command: str, request: Mapping[str, Any],
                                       unresolved: Optional[list] = None) -> Mapping[str, Any]:
        """The request as admitted. First every caller-written
        ``reference_binding`` is removed at any depth: a binding is issuer
        state, never request input. Then every reference-addressed operation
        (``target``/``query``/``handle``, including a submit button named by
        a target id) gets a ``reference_binding``: the accessible-selection
        fields of exactly ONE node the issuer resolves from its retained scene
        NOW, before the grant exists. For a reference tuple that binding is
        the ONLY owner of selection (:func:`authority.admitted_values`), so a
        dispatch can present only the resolved element's selector. A
        reference that does not resolve to one node is appended (by its
        request path, with the operation) to ``unresolved``;
        :meth:`_admit_operation` refuses the operation then."""
        if not isinstance(request, Mapping):
            return request
        bound = authority.strip_reference_bindings(copy.deepcopy(dict(request)))
        misses: list = unresolved if unresolved is not None else []

        def bind(operation: Any, path: str) -> None:
            if not self._bind_one_reference(operation):
                misses.append((path, operation))

        def bind_submit(container: Dict[str, Any], path: str) -> None:
            submit = container.get("submit")
            if not isinstance(submit, dict):
                return
            button = submit.get("button")
            if isinstance(button, str) and button:
                # ``admitted_operations`` makes a bare button id the tuple
                # ``{"target": id}``: bind it as that reference.
                button = submit["button"] = {"target": button}
            if isinstance(button, dict) and not any(
                button.get(key) not in (None, "", {}) for key in ("target", "query", "handle")
            ):
                # A bare {name, role, ...} button is a query spelling: bind
                # the node it names NOW, so the submit's locators are the
                # issuer's binding, never dispatch-resolved addressing a
                # plain selector tuple does not admit. One that names no
                # node of the retained scene keeps the plain tuple: the
                # submit stage resolves it against the POST-entry scene,
                # because entering text can rename the very button it
                # submits.
                original = copy.deepcopy(dict(button))
                candidate: Dict[str, Any] = {"query": original}
                if self._bind_one_reference(candidate):
                    submit["button"] = candidate
                else:
                    submit["button"] = original
                button = submit["button"]
            bind(button, path + ".submit.button")

        if command == "act":
            bind(bound.get("action"), "request.action")
        elif command == "scroll_into_view":
            if self._frame_bound_recipient():
                # An exact AT-SPI frame binding claims no native window, so
                # its scroll is an object-addressed worker effect on the node
                # this reference names (no wheel exists for it). That node is
                # bound like any other reference, and the worker proves its
                # position and object instance before scrolling. Opportunistic:
                # an unresolved reference keeps the handler's own verdict and,
                # unbound, admits no locator. A native-window binding scrolls
                # by wheel and is admitted exactly as before.
                self._bind_one_reference(bound)
        elif command == "recover":
            # Issuer state only, like every binding: never request input.
            bound.pop("dismissals", None)
            if self._frame_bound_recipient() and bound.get("dismiss", True) is not False:
                dismissals = self._bind_recover_dismissals()
                if dismissals:
                    bound["dismissals"] = dismissals
        elif command == "type":
            bind(bound, "request")
            bind_submit(bound, "request")
        elif command == "fill_form":
            for index, field in enumerate(bound.get("fields") or []):
                bind(field, f"request.fields[{index}]")
            bind_submit(bound, "request")
        elif command == "perform":
            plan = bound.get("plan")
            steps = plan.get("steps") if isinstance(plan, dict) else None
            for index, step in enumerate(steps if isinstance(steps, list) else []):
                if isinstance(step, dict):
                    bind(step.get("action"), f"request.plan.steps[{index}].action")
                    on_error = step.get("on_error")
                    if isinstance(on_error, dict):
                        bind(on_error.get("action"), f"request.plan.steps[{index}].on_error.action")
        return bound

    def _frame_bound_recipient(self) -> bool:
        """Whether the binding is an exact AT-SPI frame with no native window."""
        identity = self._intended_target_identity()
        return ("window_id" not in identity and identity.get("atspi_root") is not None
                and identity.get("atspi_path") is not None)

    #: Dialog-dismissal buttons one ``recover`` may bind.
    _RECOVER_DISMISSAL_LIMIT = 8

    def _bind_recover_dismissals(self) -> list:
        """The dismissal button of every dialog the retained scene shows.

        On a frame binding no keystroke can reach the window (keyboard input
        needs a native window the binding does not claim), so ``recover``
        dismisses a dialog INSIDE the exactly bound frame - or the bound
        frame itself when it is the dialog - through that dialog's own
        ``Cancel`` (else ``Close``) button. Which node that is belongs to
        the issuer: resolved here, from the scene, before the grant exists,
        and bound with its object instance like any reference. ``recover``
        can then present only these nodes, and the worker proves each before
        the press. A dialog with no single such button binds nothing and is
        reported remaining."""
        from .session_act import _dialog_dismissal_button

        scene = getattr(self, "scene", None)
        nodes = scene.get("nodes") if isinstance(scene, dict) else None
        if not isinstance(nodes, dict):
            return []
        bound: list = []
        buttons = set()
        for node_id in sorted(str(key) for key in nodes):
            node = nodes.get(node_id)
            if not isinstance(node, dict) or not isinstance(node.get("dialog"), dict):
                continue
            button = _dialog_dismissal_button(scene, node_id).get("button")
            if not button or button in buttons:
                continue
            operation: Dict[str, Any] = {"target": button}
            if self._bind_one_reference(operation):
                buttons.add(button)
                bound.append(operation)
            if len(bound) >= self._RECOVER_DISMISSAL_LIMIT:
                break
        return bound

    def _reference_unresolved_response(self, command: str, path: str, operation: Any,
                                       denial: authority.Denial) -> Dict[str, Any]:
        """The public response for a reference admission could not bind.
        Before any grant exists nothing ran, so it is certainly not applied;
        it answers with the resolver's own verdict (``ambiguous``, absent...),
        the candidates a ``type`` can write to, and the admission denial - the
        same guidance the handler gave before admission refused first. With
        no observation at all it raises the handler's own ``ScriptError``."""
        from .scene import resolve_query
        from .script.schema import ScriptError

        scene = getattr(self, "scene", None)
        handle = operation.get("handle") if isinstance(operation, Mapping) else None
        query = handle.get("query") if isinstance(handle, Mapping) else (
            operation.get("query") if isinstance(operation, Mapping) else None)
        target = operation.get("target") if isinstance(operation, Mapping) else None
        if not isinstance(scene, dict) and isinstance(query, Mapping):
            raise ScriptError(
                f"Session '{command}' query requires an observation first "
                "(call observe() before addressing a query-resolved control)"
            )
        if isinstance(query, Mapping) and isinstance(scene, dict):
            try:
                resolution: Dict[str, Any] = dict(resolve_query(scene, dict(query), getattr(self, "_previous_targets", None)))
            except Exception as exc:  # the resolver's refusal is the verdict
                resolution = {"status": "error", "error": str(exc)}
        else:
            resolution = {"status": "not_found", "target": target,
                          "message": f"target {target!r} is not in the retained scene; re-observe"}
        response: Dict[str, Any] = {
            "status": "error",
            "outcome": "not_applied",
            "error": resolution.get("error") or resolution.get("status"),
            "resolution": resolution,
            # No grant was issued. Recorded as the admission's own fact, not a
            # ``refusal``: the pinned public shape of an unresolved query is
            # the resolver's error, which a caller may correct and resend.
            "admission": {"granted": False, "reason": "reference_unresolved", "path": path,
                          "denial": denial.to_dict()},
        }
        if command == "act" and isinstance(operation, Mapping):
            response["action"] = copy.deepcopy(dict(operation))
        if command == "type" and isinstance(scene, dict) and resolution.get("matches"):
            from .session_act import _writable_disambiguation

            writable = _writable_disambiguation(scene, resolution)
            if writable:
                response["editable_candidates"] = writable
        return response

    def _bind_one_reference(self, operation: Any) -> bool:
        """Bind ``operation``'s reference in place; ``False`` only when it
        IS reference-addressed and names no single retained node."""
        if not isinstance(operation, dict):
            return True
        if not any(operation.get(key) not in (None, "", {}) for key in ("target", "query", "handle")):
            return True
        node_id = self._resolve_reference_node(operation)
        scene = getattr(self, "scene", None)
        nodes = (scene or {}).get("nodes") if isinstance(scene, dict) else None
        node = nodes.get(node_id) if isinstance(nodes, dict) and node_id is not None else None
        if not isinstance(node, dict):
            return False
        binding = _node_selection_projections(scene, node_id, node, operation)
        if not binding:
            return False
        operation[authority.REFERENCE_BINDING_KEY] = binding
        return True

    def _resolve_reference_node(self, operation: Mapping[str, Any]) -> Optional[str]:
        """The ONE retained-scene node this reference names, by the same rules
        the act path applies (a pinned id wins while it still matches its
        query; otherwise the query resolves), or ``None``."""
        from .scene import resolve_query

        scene = getattr(self, "scene", None)
        if not isinstance(scene, dict):
            return None
        nodes = scene.get("nodes") or {}
        handle = operation.get("handle")
        query = handle.get("query") if isinstance(handle, dict) else operation.get("query")
        target = operation.get("target")
        if isinstance(target, str) and target in nodes:
            node = nodes.get(target) or {}
            if not isinstance(query, Mapping):
                return target
            q_name = str(query.get("name") or "").strip().casefold()
            q_role = str(query.get("role") or "").strip().casefold()
            if (not q_name or q_name == str(node.get("name") or "").strip().casefold()) and (
                not q_role or q_role == str(node.get("role") or "").strip().casefold()
            ):
                return target
        if not isinstance(query, Mapping):
            return None
        try:
            resolution = resolve_query(scene, dict(query), getattr(self, "_previous_targets", None))
        except Exception:
            return None
        if not isinstance(resolution, Mapping) or resolution.get("status") != "resolved":
            return None
        node_id = resolution.get("node_id")
        return str(node_id) if node_id is not None else None

    # -- selection replacement binding at admission ---------------------

    def _bind_selection_replacement(self, command: str, request: Mapping[str, Any]
                                    ) -> Union[None, Dict[str, Any], _SelectionRefusal]:
        """The issuer's binding of a request's selection-replacement clause.

        ``None`` when the request carries no clause - or one that admission
        refuses on its shape alone. Otherwise the target T (the click's own
        reference), the container C and every member of the complete initial
        selection S0 the caller expressly named are each resolved, by the same
        rules the act path applies, to exactly ONE node of the retained scene
        and bound by that node's Windows UIA identity (pid, hwnd, runtime id)
        and semantics (name, role). The caller's assertion is checked against
        the issuer's own observation, never taken as proof: the elements are
        distinct and of one process; T and S0 lie inside C; every S0 member is
        selected there, T is not, and nothing else inside C is. Any failure is
        a :class:`_SelectionRefusal`; no binding is ever widened or invented."""
        clause, _ = authority.selection_replacement_clause(command, request)
        if clause is None:
            return None
        key = authority.SELECTION_REPLACEMENT_KEY
        action = request["action"]
        scene = getattr(self, "scene", None)
        nodes = scene.get("nodes") if isinstance(scene, dict) else None

        def refused(reason: str, detail: str) -> _SelectionRefusal:
            return _SelectionRefusal(authority.Denial(
                authority.AUTHORITY_TARGET_MISMATCH,
                f"selection_replacement:{reason}: {detail}; nothing was dispatched"))

        references = [("request.action", authority.selection_target_reference(action)),
                      (f"request.action.{key}.container", clause["container"])]
        references += [(f"request.action.{key}.initial_selection[{index}]", member)
                       for index, member in enumerate(clause["initial_selection"])]
        bound: List[Dict[str, Any]] = []
        for path, reference in references:
            assert reference is not None  # the clause interpretation proved every reference
            node_id = self._resolve_reference_node(reference) if isinstance(nodes, dict) else None
            node = nodes.get(node_id) if isinstance(nodes, dict) and node_id is not None else None
            if not isinstance(node, dict):
                return _SelectionRefusal(authority.Denial(
                    authority.AUTHORITY_TARGET_MISMATCH,
                    f"selection_replacement:reference_unresolved: {path} names no single element in the "
                    "retained scene, so the issuer cannot bind it; re-observe, then name one current element"),
                    path, reference)
            identity = authority.selection_identity_key(node.get("uia_identity"))
            if identity is None:
                return refused("node_unbindable", f"{path} resolves to {node_id!r}, which carries no well-formed "
                               "Windows UIA identity; a selection replacement binds Windows elements only")
            provider_name = node.get("provider_name")
            bound.append({
                "reference": copy.deepcopy(dict(reference)),
                "node": str(node_id),
                "uia_identity": {"pid": identity[0], "hwnd": identity[1], "runtime_id": list(identity[2])},
                "name": provider_name if isinstance(provider_name, str) else str(node.get("name") or ""),
                "role": str(node.get("role") or ""),
            })
        assert isinstance(nodes, dict)
        target, container, members = bound[0], bound[1], bound[2:]
        identities = [authority.selection_identity_key(peer["uia_identity"]) for peer in bound]
        if len(set(identities)) != len(identities) or len({peer["node"] for peer in bound}) != len(bound):
            return refused("identity_conflict", "the target, the container and the initial members do not "
                           "resolve to distinct elements")
        if len({identity[0] for identity in identities if identity is not None}) != 1:
            return refused("identity_conflict", "the target, the container and the initial members do not all "
                           "belong to one process")

        def inside(node_id: str, ancestor: str) -> bool:
            seen: set[str] = set()
            parent = (nodes.get(node_id) or {}).get("parent_id")
            while isinstance(parent, str) and parent not in seen:
                if parent == ancestor:
                    return True
                seen.add(parent)
                parent = (nodes.get(parent) or {}).get("parent_id")
            return False

        def selected(node_id: str) -> bool:
            state = (nodes.get(node_id) or {}).get("state")
            return isinstance(state, dict) and state.get("selected") is True

        outside = [peer["node"] for peer in (target, *members) if not inside(peer["node"], container["node"])]
        if outside:
            return refused("scene_contradicts_membership", f"{outside} lie outside container "
                           f"{container['node']!r} in the retained scene")
        if selected(target["node"]):
            return refused("scene_contradicts_prestate", f"the target {target['node']!r} is already selected in "
                           "the retained scene")
        named = {peer["node"] for peer in members}
        unselected = sorted(node_id for node_id in named if not selected(node_id))
        if unselected:
            return refused("scene_contradicts_prestate", f"initial members {unselected} are not selected in the "
                           "retained scene")
        others = sorted(str(node_id) for node_id in nodes if node_id not in named and selected(str(node_id))
                        and inside(str(node_id), container["node"]))
        if others:
            return refused("scene_contradicts_prestate", f"the retained scene also shows {others} selected in the "
                           "container, so the initial selection named is not complete")
        return {
            "schema": authority.SELECTION_REPLACEMENT_SCHEMA,
            "effect": {"kind": authority.UIA_SELECTION, "method": authority.SELECTION_REPLACEMENT_METHOD},
            "container": container,
            "target": target,
            "initial_selection": members,
        }

    def _selection_admission_refusal(self, command: str, request: Mapping[str, Any], refusal: _SelectionRefusal,
                                     mode: Optional[str], facts: authority.AdmissionContext,
                                     provider: Mapping[str, Any]) -> OperationAuthority:
        """The public response for a selection replacement the issuer could not
        bind: nothing was granted, so nothing ran. An unresolved reference
        answers with the resolver's own verdict, like any reference admission."""
        decision = authority.AuthorizationDecision(requested_mode=mode, denial=refusal.denial)
        if refusal.path is not None and refusal.reference is not None:
            response = self._reference_unresolved_response(command, refusal.path, refusal.reference, refusal.denial)
            action = request.get("action")
            if isinstance(action, Mapping):
                response["action"] = authority.strip_reference_bindings(copy.deepcopy(dict(action)))
        else:
            response = refusal_envelope(refusal.denial, requested_mode=mode)
        return OperationAuthority(decision, None, response, facts.target_identity, facts.environment, dict(provider))

    # -- admission -----------------------------------------------------------

    def _pre_admission_refusal(self, request: Mapping[str, Any], denial: authority.Denial,
                               response: Optional[Dict[str, Any]] = None) -> OperationAuthority:
        """Deny from issuer state alone: no live worker, reference binding or grant."""
        mode, _ = authority.parse_mode(request)
        decision = authority.AuthorizationDecision(requested_mode=mode, denial=denial)
        facts = self._a11y_client_facts()
        provider = {"worker_instance_id": facts["worker_instance_id"], "generation": facts["generation"],
                    "issuer_instance_id": self._authority_instance().instance_id}
        return OperationAuthority(decision, None, response or refusal_envelope(denial, requested_mode=mode),
                                  self._intended_target_identity(), authority.environment_identity(), provider)

    def _admit_operation(self, command: str, request: Mapping[str, Any]) -> OperationAuthority:
        # A session its protected-selection designation
        # restricts never delegates process execution. Decided first, from the
        # issuer's own state and the request alone - before the worker is
        # ensured, a reference bound or a grant issued - and every grant it
        # issues otherwise withholds process.launch.
        protection = self._protected_selection_state()
        delegation = authority.protected_delegation_denial(protection, command, request)
        if delegation is not None:
            return self._pre_admission_refusal(request, delegation)
        # Unreliable protection enters no selection replacement;
        # a valid designation leaves the clause to the issuer below, exactly
        # as an ungoverned session does - it neither grants nor withdraws it.
        replacement = authority.protected_replacement_denial(protection, command, request)
        if replacement is not None:
            return self._pre_admission_refusal(request, replacement)
        if request.get("mode") == authority.OperationMode.BEST_EFFORT:
            refused = pending_close_refusal(self, command, request.get("action") if command == "act" else request)
            if refused is not None:
                denial = authority.Denial(refused["error"], refused["refusal"]["message"])
                return self._pre_admission_refusal(request, denial, refused)
        withheld = (authority.PROTECTED_SCOPE_WITHHELD_EFFECTS if protection.restricts
                    else authority.NO_WITHHELD_EFFECTS)
        ledger = self._authority_instance()
        context_facts = self._admission_context(command, request)
        unresolved: list = []
        admitted_request = self._bind_references_for_admission(command, request, unresolved)
        provider = {
            "worker_instance_id": context_facts.worker_instance_id,
            "generation": context_facts.provider_instance_generation,
            "issuer_instance_id": context_facts.issuer_instance_id,
        }
        mode, mode_denial = authority.parse_mode(admitted_request)
        if mode_denial is None and mode == authority.OperationMode.BEST_EFFORT:
            # The issuer is the only party that can bind a selection
            # replacement; admission refuses the clause without its binding.
            selection = self._bind_selection_replacement(command, admitted_request)
            if isinstance(selection, _SelectionRefusal):
                return self._selection_admission_refusal(command, request, selection, mode, context_facts, provider)
            if selection is not None:
                context_facts = dataclasses.replace(context_facts, anchor_context={
                    **context_facts.anchor_context, authority.SELECTION_REPLACEMENT_KEY: selection})
        decision = authority.admit(command, admitted_request, context_facts, withheld_effects=withheld)
        if decision.grant is not None and unresolved:
            # A reference the issuer cannot bind to ONE retained node names no
            # element the grant could fix, so no grant is issued at all: the
            # dispatch must never be the one to choose. The
            # refusal still carries the resolver's own guidance.
            path, operation = unresolved[0]
            denial = authority.Denial(
                authority.AUTHORITY_TARGET_MISMATCH,
                "reference_unresolved: " + ", ".join(p for p, _ in unresolved) + " names no single element "
                "in the retained scene, so admission cannot bind its target; re-observe, then address one "
                "current element (a tree: id from observe/brief, a query that resolves, or a find handle)",
            )
            decision = authority.AuthorizationDecision(requested_mode=decision.requested_mode, denial=denial)
            return OperationAuthority(
                decision, None, self._reference_unresolved_response(command, path, operation, denial),
                context_facts.target_identity, context_facts.environment, provider,
            )
        if decision.grant is None:
            assert decision.denial is not None
            return OperationAuthority(
                decision, None, refusal_envelope(decision.denial, requested_mode=decision.requested_mode),
                context_facts.target_identity, context_facts.environment, provider,
            )

        def live_generation() -> Optional[int]:
            # The grant bound the AT-SPI worker supervisor's generation. A
            # restart or replacement of that provider ends the operation's
            # authority as a whole: parent-side sinks
            # (xdotool, xclip, process signals) judge it too, so no
            # remaining effect continues past the provider the grant named.
            return self._a11y_client_facts()["generation"]

        def live_provider_instance() -> Optional[str]:
            return self._a11y_client_facts()["worker_instance_id"]

        def live_binding() -> Optional[int]:
            return int(getattr(self, "_attachment_epoch", 0))

        grant = decision.grant

        def revoke_remote(facts: Mapping[str, Any]) -> Dict[str, Any]:
            return self._revoke_remote_grant(grant, facts)

        context = authority.ExecutionContext(
            grant=grant,
            ledger=ledger,
            origin="session",
            provider_generation=live_generation,
            binding_generation=live_binding,
            environment=authority.environment_identity,
            provider_instance=live_provider_instance,
            # The restriction rides with the operation, never
            # the grant; the Windows primitive guard decides every input by it.
            protected_selection=protection if protection.restricts else None,
            # A cancellation of this request revokes the grant where the
            # worker it names can still execute it.
            remote_revoker=revoke_remote if grant.worker_instance_id is not None else None,
            # The operation-owned helper domain its covered helpers (xdotool
            # effect helpers) run in, parent-side and worker-side alike;
            # materialized at the first one, disposed at retirement.
            helper_domain=helper_domain.process_supervisor().open_lifecycle(grant),
        )
        return OperationAuthority(decision, context, None, context_facts.target_identity,
                                  context_facts.environment, provider)

    def _retire_remote_grant(self, operation: OperationAuthority) -> None:
        """Tell the worker the grant is retired, so a fresh dispatch id on
        the same record refuses there too. The outcome is recorded
        on the receipt: ``confirmed``, ``not_bound`` (no worker was bound),
        ``worker_gone`` (the bound worker is no longer live, so none holds
        it), ``worker_terminated`` (not confirmed, so the bound worker was
        terminated before serving another request) or ``unreachable`` (not
        confirmed and the bound worker's exit was not established)."""
        grant, context = operation.grant, operation.context
        if grant is None or context is None:
            return
        if grant.worker_instance_id is None:
            context.remote_retirement = "not_bound"
            return
        client = getattr(self.backend, "_a11y_client", None)
        retire = getattr(client, "retire_grant", None)
        if client is None or not callable(retire):
            context.remote_retirement = "not_bound"
            return
        if getattr(client, "worker_instance_id", None) != grant.worker_instance_id:
            context.remote_retirement = "worker_gone"
            return
        try:
            outcome = retire(grant.grant_id, worker_instance_id=grant.worker_instance_id)
        except Exception:
            outcome = None
        context.remote_retirement = (
            outcome if isinstance(outcome, str) and outcome in _REMOTE_RETIREMENT_OUTCOMES else "unreachable")

    def _revoke_remote_grant(self, grant: authority.OperationGrant, facts: Mapping[str, Any]) -> Dict[str, Any]:
        """Revoke ``grant`` in the worker it names, because its request was
        cancelled. Called from the cancellation's own thread
        (:meth:`authority.Revocation.revoke`) while the operation may be
        blocked on that very worker, so it goes through the client's
        out-of-band revocation channel, never its request pipe. Sent once,
        never replayed, no worker spawned. The outcome uses the retirement
        vocabulary: ``confirmed`` (the bound worker acknowledged: none of its
        sinks admits a further effect of the grant), ``not_bound``,
        ``worker_gone``, ``worker_terminated`` (not acknowledged, so the bound
        worker was terminated: a dispatch in flight there is lost and reported
        ``may_have_applied``, never clean) or ``unreachable`` (not
        acknowledged, and its exit not observed)."""
        client = getattr(self.backend, "_a11y_client", None)
        revoke = getattr(client, "revoke_grant", None)
        if grant.worker_instance_id is None or client is None or not callable(revoke):
            return {"outcome": "not_bound"}
        try:
            answer = revoke(grant.grant_id, facts, worker_instance_id=grant.worker_instance_id)
        except Exception:
            answer = None
        if isinstance(answer, Mapping) and answer.get("outcome") in _REMOTE_RETIREMENT_OUTCOMES:
            return dict(answer)
        return {"outcome": "unreachable"}

    def _cancelled_admission_refusal(self, request: Mapping[str, Any],
                                     facts: Mapping[str, Any]) -> OperationAuthority:
        """A request whose cancellation was accepted before its operation was
        admitted: no grant is issued, so nothing runs and nothing
        claims it did. Built from reads only, like a pre-admission refusal."""
        mode, _ = authority.parse_mode(request)
        reason = facts.get("reason") if isinstance(facts.get("reason"), str) and facts.get("reason") else "cancelled"
        denial = authority.Denial(
            authority.AUTHORITY_REVOKED,
            f"this request was cancelled ({reason}) before its operation was admitted: no grant was issued and "
            "nothing was dispatched",
        )
        decision = authority.AuthorizationDecision(requested_mode=mode, denial=denial)
        worker = self._a11y_client_facts()
        provider = {"worker_instance_id": worker["worker_instance_id"], "generation": worker["generation"],
                    "issuer_instance_id": self._authority_instance().instance_id}
        return OperationAuthority(decision, None, refusal_envelope(denial, requested_mode=mode),
                                  self._intended_target_identity(), authority.environment_identity(), provider)

    def _retire_operation(self, operation: OperationAuthority) -> None:
        """Retire the grant locally and at the worker, once. Runs before the
        receipt is built on every path (normal return, refusal, unwind), so
        the published ``remote_retirement`` is the actual outcome. Between
        the two, the operation's helper domain is disposed - so the receipt
        also carries its closure certificate."""
        if operation.retired or operation.context is None or operation.grant is None:
            return
        operation.retired = True
        operation.context.ledger.retire(operation.grant.grant_id)
        self._close_helper_domain(operation)
        self._retire_remote_grant(operation)

    @staticmethod
    def _close_helper_domain(operation: OperationAuthority) -> None:
        """Dispose the operation's helper domain under supervisor lifecycle
        authority (``operation_retired``) - never the grant's, which is
        retired or revoked by now and stays so - and keep its certificate.
        A closure that raises is reported ``unproven``, never confirmed."""
        context = operation.context
        lifecycle = context.helper_domain if context is not None else None
        if context is None or lifecycle is None:
            return
        try:
            context.helper_domain_certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        except Exception as exc:
            context.helper_domain_certificate = {
                "protocol": helper_domain.PROTOCOL, "scope": helper_domain.CERTIFICATE_SCOPE,
                "status": helper_domain.UNPROVEN, "owner": dict(getattr(lifecycle, "owner", {}) or {}),
                "epoch": getattr(lifecycle, "epoch", None),
                **helper_domain.CERTIFICATE_NON_CLAIMS,
                "reasons": [f"closure raised {type(exc).__name__}: {exc}"],
            }

    def _dispose_helper_domains(self) -> None:
        """Session close: dispose every helper domain this session's issuer
        still owns (an operation still running on another thread) under
        supervisor lifecycle authority ``session_closed``. Its operation keeps
        its own receipt; a helper refused or lost to the disposal says so."""
        ledger = getattr(self, "_authority_ledger", None)
        supervisor = helper_domain.existing_process_supervisor()
        if ledger is None or supervisor is None:
            return
        try:
            supervisor.close_owned_by(ledger.instance_id, helper_domain.CAUSE_SESSION_CLOSED)
        except Exception:
            pass

    @contextlib.contextmanager
    def _operation_authority(self, command: str, request: Mapping[str, Any]) -> Iterator[Optional[OperationAuthority]]:
        """Open the single-operation close latch. Retiring a grant ends this
        latch, not the backend's protection of an unresolved native recipient."""
        with close_single_shot():
            with self._admitted_operation_authority(command, request) as operation:
                yield operation

    @contextlib.contextmanager
    def _admitted_operation_authority(self, command: str, request: Mapping[str, Any]) -> Iterator[Optional[OperationAuthority]]:
        """Admit ``command`` if it is effectful. Yields ``None`` for a
        read; otherwise the admission, with the grant installed for the
        body when granted. Retires the grant on exit - locally and at the
        worker - whatever happened, BEFORE the caller attaches the receipt
        (``operation.attach`` runs after this context closes), so the
        public response, the journal and the exception all carry the
        retirement outcome. An unwind (error, cancellation) closes the
        execution naming the interruption, retires, then finalizes the
        receipt and carries it on the exception as ``authorization``."""
        if not authority.requires_mode(command, request):
            yield None
            return
        # A cancellation accepted for this request before admission issues no
        # grant; one accepted later reaches the operation through
        # ``authority.executing``, which binds it to the request's revocation.
        revocation = authority.current_revocation()
        cancelled = revocation.revoked if revocation is not None else None
        operation = (self._cancelled_admission_refusal(request, cancelled) if cancelled is not None
                     else self._admit_operation(command, request))
        self._current_operation_authority = operation
        self._last_operation_authority = operation
        try:
            if operation.context is None:
                yield operation
                return
            try:
                with authority.executing(operation.context):
                    try:
                        yield operation
                    except BaseException as exc:
                        # Closed while the execution is still open, so the
                        # permits it leaves uncertain name the interruption,
                        # not a generic close; then retired, so the receipt
                        # frozen next carries the retirement outcome.
                        cause = f"{type(exc).__name__} interrupted the operation"
                        operation.interrupted = cause
                        if operation.context.execution is not None:
                            operation.context.execution.close(f"{cause}_without_acknowledgement")
                        self._retire_operation(operation)
                        receipt = operation.finalize(cause)
                        try:
                            setattr(exc, "authorization", receipt)
                            # An unwind that applied or may have
                            # applied an effect is never ``not_applied``.
                            if getattr(exc, "outcome", None) == "not_applied":
                                setattr(exc, "outcome", authority.monotonic_outcome(
                                    "not_applied", receipt.get("effects") or ()))
                        except Exception:
                            pass
                        raise
            finally:
                self._retire_operation(operation)
        finally:
            self._current_operation_authority = None

    def operation_authority_receipt(self) -> Optional[Dict[str, Any]]:
        """The in-flight operation's receipt so far, or - once it unwound -
        the receipt finalized at the unwind, so a journal row written after
        the context was cleared still carries the grant and its effects."""
        operation = getattr(self, "_current_operation_authority", None)
        if operation is None:
            operation = getattr(self, "_last_operation_authority", None)
            if operation is None or operation.final_receipt is None:
                return None
            return dict(operation.final_receipt)
        return operation.receipt(None)
