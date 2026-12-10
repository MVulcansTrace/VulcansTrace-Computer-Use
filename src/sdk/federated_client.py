"""Typed composition of one WSLg session and one Windows companion session.

The child sessions remain independent authorities.  This router owns no
backend, scene, selector, or native-handle translation logic; it only fans out
desktop inventory and selects exactly one source-qualified child for targeted
commands.
"""

from __future__ import annotations

import copy
import hashlib
import time
import re
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, cast
from ..continuation_contract import continuation_facts, is_executable_continuation
from ..platform.dispatch_scope import evidence_on
from ..runjournal import collect_runtime_provenance, command_request_digest

from .contracts import (
    DesktopClient,
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)
from .shared_artifact import SharedArtifactError, inspect_shared_artifact
from .transactional_transfer import (
    ClipboardBridge,
    SystemClipboardBridge,
    TransferError,
    clipboard_digest,
    deliver_clipboard,
    inspect_transferred_file,
    restore_clipboard,
    transfer_file,
)
from .mission import (
    MISSION_COMMANDS,
    CompositeChildSend,
    MissionResumeError,
    MissionRunner,
    MissionStepCompletion,
    project_public_mission_receipt,
)
from .mission_admission import MissionAdmissionError
from .mission_checkpoint import MissionCheckpointError
from .window_correlation import WindowCorrelationError, correlate_window_frames
from .navigation_brief import (
    NavigationBriefError,
    NavigationBriefHistory,
    merge_blockers,
    parse_navigation_brief_options,
    project_runtime_source,
    project_window,
)
from .deep_find import (
    DeepFindRefusal,
    FindBudget,
    RealizationPolicy,
    finalize_payload,
    make_payload,
    merge_payloads,
)
from .navigation_route import (
    NavigationRouteRefusal,
    mission_manifest_guidance,
    propose_navigation_route,
)
from .navigation_contract import (
    BLOCKER_TRUTH_SCHEMA,
    DEEP_FIND_SCHEMA,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_PARTIAL_CODES,
    NAVIGATION_REFUSAL_CODES,
    NAVIGATION_ROUTE_SCHEMA,
    NavigationContractError,
    canonical_json_bytes,
    validate_navigation_payload,
    validate_navigation_request,
)



# `child_unavailable` and `provider_unavailable` appear in both the refusal
# and the partial vocabularies: they describe a lane that could not answer,
# which is transient and worth retrying. Everything else in the refusal
# vocabulary is a decision - the lane answered, and the answer was no. Only
# decisions suppress replay advice or speak for the whole search.
_CHILD_DECISION_CODES = tuple(
    code for code in NAVIGATION_REFUSAL_CODES
    if code not in NAVIGATION_PARTIAL_CODES
)


_PLATFORMS = ("wslg", "windows")


def _child_provider_reads(payload: Any) -> int:
    """Provider reads a federated child actually spent, for the shared pool.

    Workspace reads are apportioned from what is left rather than split
    evenly up front, so a lane that reads nothing returns its share instead
    of holding it. A payload that does not report its reads is charged zero:
    the reserve of one read per pending sibling keeps that honest, and
    over-charging an unreadable lane would recreate the starvation this
    accounting exists to remove.
    """
    if not isinstance(payload, Mapping):
        return 0
    searched = payload.get("searched_windows")
    if not isinstance(searched, list):
        return 0
    spent = 0
    for window in searched:
        if isinstance(window, Mapping):
            reads = window.get("provider_reads")
            if isinstance(reads, int) and not isinstance(reads, bool) and reads > 0:
                spent += reads
    return spent


def _child_read_allowance(total: int, spent: int, remaining_children: int) -> int:
    """Provider reads for the next federated child, taken from what is left.

    `remaining_children` counts this child and the ones after it, so one read
    is reserved per sibling still to come and the child takes the rest. An
    even split instead apportions the pool before anything knows where the
    windows are, which hands an empty platform half the reads and leaves the
    populated one short.
    """
    return max(1, total - spent - max(0, remaining_children - 1))


class _CompositeSends:
    """The child requests one composite route sends while serving a mission
    step, in order, as each child receives them.

    Call-scoped: ``_process`` creates one for the step's dispatch call and
    hands it down that call explicitly, so a request served on any other call
    - re-entrant, on another thread, from any transport - is never recorded
    in it. A frame is the request after the child adapter's own
    normalization (its ``forwarded_request``: what it puts on the wire),
    copied before the send. A request the adapter refuses before any frame is
    recorded as that refusal, never as a send."""

    def __init__(self) -> None:
        self._sends: list[CompositeChildSend] = []

    @property
    def sends(self) -> Tuple[CompositeChildSend, ...]:
        return tuple(self._sends)

    def send(self, platform: str, client: Any, request: Request) -> Response:
        frame_args, refused = self._frame(client, request)
        try:
            response = client.process(request)
        except Exception:
            self._sends.append(
                CompositeChildSend(platform, request.command, frame_args, "raised")
            )
            raise
        if refused and not response.ok:
            disposition = "adapter_refused"
        else:
            disposition = "answered" if response.ok else "answered_error"
        # The child's own published execution evidence: an answer can say
        # its invocation or effect is unknown even when it is an answer.
        evidence = evidence_on(response.result if response.ok else None)
        unresolved = (
            evidence.unresolved_effects
            or evidence.effect == "unknown"
            or evidence.primary is None
            or evidence.auxiliary is None
        )
        self._sends.append(
            CompositeChildSend(
                platform, request.command, frame_args, disposition, unresolved
            )
        )
        return response

    @staticmethod
    def _frame(client: Any, request: Request) -> Tuple[Optional[Dict[str, Any]], bool]:
        """The frame's arguments and whether the adapter refuses before any
        frame; ``(None, False)`` when the adapter cannot state its frame."""
        normalize = getattr(client, "forwarded_request", None)
        frame: Any = request
        if callable(normalize):
            try:
                frame = normalize(request)
            except Exception:
                return None, False
            if frame is None:
                return None, True
        if not isinstance(frame, Request) or frame.command != request.command:
            return None, False
        return copy.deepcopy(dict(frame.args)), False



def _lane_failure_summary(searched_windows: Any) -> str:
    """Name each lane's terminal partial code, e.g. ``wslg: provider_unavailable``."""
    by_platform: Dict[str, str] = {}
    if isinstance(searched_windows, list):
        for row in searched_windows:
            if not isinstance(row, Mapping):
                continue
            platform = str(row.get("platform") or "")
            partial = row.get("partial") or (
                "no_matches" if row.get("complete") else "unavailable"
            )
            if platform and platform not in by_platform:
                by_platform[platform] = str(partial)
    if not by_platform:
        return "no lane returned a provider result"
    return ", ".join(f"{platform}: {partial}" for platform, partial in sorted(by_platform.items()))


_CONTROLLED_CLIPBOARD_RE = re.compile(r"^[A-Z][A-Z0-9_.:-]{2,127}$")
_FEDERATION_COMMANDS = (
    "register_shared_artifact",
    "verify_shared_artifact_open",
    "artifact_status",
    "transfer_file",
    "transfer_status",
    "deliver_clipboard",
    "clipboard_delivery_status",
    "restore_clipboard",
    "correlate_window",
    "correlations",
    "attach_correlated",
)
_ROUTER_COMMANDS = _FEDERATION_COMMANDS + MISSION_COMMANDS
_MISSION_DETACHED_CHILD_COMMANDS = frozenset({"applications", "activate"})
#: Windows lifecycle commands the router serves without an active lane and
#: without an implicit switch (``_windows_lifecycle``). ``launch`` starts an
#: owned process without attaching or activating it and ``close_launch``
#: closes that owned Job Object, so neither depends on an attachment.
_WINDOWS_DETACHED_LIFECYCLE = frozenset({"applications", "activate", "launch", "close_launch"})
_MISSION_ROUTER_ACTIVE_REQUIREMENTS = {
    "register_shared_artifact": "wslg",
    "transfer_file": "wslg",
    "correlate_window": "wslg",
    "verify_shared_artifact_open": "windows",
}


class FederationHandshakeError(ConnectionError):
    """A source-qualified child handshake failure."""

    def __init__(self, platform: str, message: str) -> None:
        super().__init__(message)
        self.platform = platform


class FederatedDesktopClient:
    """One public typed client over independent WSLg and Windows sessions."""

    typed_contract = True

    def __init__(
        self,
        wslg: DesktopClient,
        windows: DesktopClient,
        *,
        active_platform: Optional[str] = None,
        shared_root: str | Path = "/mnt",
        clipboard_bridge: Optional[ClipboardBridge] = None,
        frame_correlator: Optional[
            Callable[[str, str, Mapping[str, Any]], Dict[str, Any]]
        ] = None,
        mission_root: str | Path | None = None,
        child_recovery: Optional[
            Mapping[str, Callable[[], DesktopClient]]
        ] = None,
    ) -> None:
        if active_platform is not None and active_platform not in _PLATFORMS:
            raise ValueError(
                f"active_platform must be one of {_PLATFORMS}, got "
                f"{active_platform!r}"
            )
        recovery_map = dict(child_recovery or {})
        unknown_recovery = sorted(set(recovery_map) - set(_PLATFORMS))
        if unknown_recovery or not all(
            callable(factory) for factory in recovery_map.values()
        ):
            raise ValueError(
                "child_recovery must map only wslg/windows to callables"
            )
        protocols = {int(wslg.protocol), int(windows.protocol)}
        if len(protocols) != 1:
            raise ValueError(
                "federated children must advertise the same protocol: "
                f"wslg={wslg.protocol}, windows={windows.protocol}"
            )
        protocol = protocols.pop()
        if protocol <= 0:
            raise ValueError("federated children must advertise a positive protocol")
        negotiated = {
            "wslg": wslg.hello(protocol),
            "windows": windows.hello(protocol),
        }

        self._clients: Dict[str, DesktopClient] = {
            "wslg": wslg,
            "windows": windows,
        }
        self._protocol = protocol
        self._commands = self._public_commands(
            negotiated["wslg"].commands,
            negotiated["windows"].commands,
        )
        self._active_platform = active_platform
        self._active_attach_args: Dict[str, Dict[str, Any]] = {}
        self._active_attach_identity: Dict[str, Dict[str, Any]] = {}
        self._fresh_find_failures: Dict[str, int] = {}
        # Native windows a verified-absent fresh workspace ``find`` already
        # searched, keyed ``(platform, identity)`` -> the queries that missed.
        # Attaching to one of them is an inventory guess.
        self._absent_searched: Dict[tuple[str, str], list[Dict[str, Any]]] = {}
        self._inventory_titles: Dict[tuple[str, str], str] = {}
        # A served inventory makes every attach cold until a find returns the
        # row as its next or the task names the exact title.
        self._inventory_served = False
        self._find_vouched: set[tuple[str, str]] = set()
        # Native windows this session attached successfully, keyed by
        # (platform, attach identity) with the owning pid observed at attach
        # time. Rename-continuity evidence only: a stale-title refusal for
        # one of these exact identities may offer the corrected-title replay;
        # it never grants authority to inventory rows the session never
        # attached.
        self._attached_windows: Dict[tuple[str, str], Dict[str, Any]] = {}
        self._shared_root = Path(shared_root)
        self._export_completions: Dict[str, Dict[str, Any]] = {}
        self._artifacts: Dict[str, Dict[str, Any]] = {}
        self._artifact_specs: Dict[str, Dict[str, Any]] = {}
        self._artifact_verifications: Dict[str, Dict[str, Any]] = {}
        self._clipboard_bridge = clipboard_bridge or SystemClipboardBridge()
        self._frame_correlator = frame_correlator or correlate_window_frames
        self._file_transfers: Dict[str, Dict[str, Any]] = {}
        self._clipboard_deliveries: Dict[str, Dict[str, Any]] = {}
        self._child_recovery = recovery_map
        self._correlations: Dict[str, Dict[str, Any]] = {}
        self._closed = False
        self._close_outcomes: Dict[str, Dict[str, Any]] = {}
        # The runner, and only the runner, holds the mission dispatchers: a
        # request served through them is a mission step,
        # and a composite step served through the step dispatcher
        # commits its completion to the runner's own sink.
        self._mission_runner = MissionRunner(
            dispatch=self._dispatch_mission_request,
            protocol=self.protocol,
            child_commands=self._common_commands(
                negotiated["wslg"].commands,
                negotiated["windows"].commands,
            ),
            federation_commands=_FEDERATION_COMMANDS,
            checkpoint_root=mission_root,
            authority_probe=self._mission_authority_probe,
            request_reconciler=self._mission_reconcile_request,
            child_request_identity=self._mission_child_request_identity,
            completion_dispatch=self._dispatch_mission_step,
        )
        self._navigation_brief_history = NavigationBriefHistory()
        self._navigation_runtime_source = project_runtime_source(
            collect_runtime_provenance(protocol_version=self.protocol),
            protocol=self.protocol,
        )

    @property
    def protocol(self) -> int:
        return self._protocol

    @property
    def commands(self) -> Tuple[str, ...]:
        return self._commands

    @property
    def active_platform(self) -> Optional[str]:
        return self._active_platform

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def initial_status(self) -> Dict[str, Any]:
        return self._status_result()

    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        """Negotiate both children and expose only their common command surface."""
        capabilities: Dict[str, ServerCapabilities] = {}
        for platform in _PLATFORMS:
            try:
                capabilities[platform] = self._clients[platform].hello(
                    client_protocol
                )
            except Exception as exc:
                raise FederationHandshakeError(
                    platform,
                    f"{platform} handshake failed: {exc}",
                ) from exc

        protocols = {
            caps.protocol_version for caps in capabilities.values()
        }
        if protocols != {self.protocol}:
            raise FederationHandshakeError(
                "federation",
                "child protocol changed during handshake: "
                + ", ".join(
                    f"{platform}={caps.protocol_version}"
                    for platform, caps in capabilities.items()
                ),
            )
        commands = self._public_commands(
            capabilities["wslg"].commands,
            capabilities["windows"].commands,
        )
        return ServerCapabilities(
            protocol_version=self.protocol,
            min_client_protocol=max(
                caps.min_client_protocol for caps in capabilities.values()
            ),
            commands=commands,
            transports=(Transport.STDIO.value,),
            generation=0,
        )

    def process(self, request: Request) -> Response:
        """Serve one caller request, from any transport. Nothing the request
        carries - its id, its arguments, its transport - makes it a mission
        step; only this router's own runner dispatches those."""
        return self._process(request, mission_dispatched=False)

    def _dispatch_mission_request(self, request: Request) -> Response:
        """The dispatcher this router hands its own ``MissionRunner``, and
        nothing else: the one path that serves a request as a mission step.

        Mission origin is a fact about who is calling, so it travels as this
        call and never as data. The runner builds each step request from a
        manifest it validated in this process and hands it here. The step's
        ``mission-request:<sha256>`` id stays what it is for the child
        journals - correlation - and is never read as provenance: every
        transport lets its caller write that id, so reading it as provenance
        let any caller skip the cold-selection gate."""
        return self._process(request, mission_dispatched=True)

    def _dispatch_mission_step(
        self,
        request: Request,
        completion: MissionStepCompletion,
    ) -> Response:
        """``_dispatch_mission_request`` for one durable step, with the
        runner's completion sink for that step as an argument of this call.

        A composite route serving the step (a workspace ``find``, a
        navigation ``brief``) hands the sink its composed response and the
        child requests it really sent, before returning. The sink exists only
        on this call: a caller's request - on any transport, under any id,
        re-entrant or concurrent - is served by ``process`` with none, so it
        can neither publish a completion nor be recorded in one."""
        return self._process(
            request,
            mission_dispatched=True,
            completion=completion,
        )

    def _process(
        self,
        request: Request,
        *,
        mission_dispatched: bool,
        completion: Optional[MissionStepCompletion] = None,
    ) -> Response:
        if not isinstance(request, Request):
            raise TypeError(
                f"request must be Request, got {type(request).__name__}"
            )
        if self._closed:
            if request.command == "close":
                return self._close_response(request)
            if request.command == "status":
                return self._success(
                    request,
                    {
                        "status": "closed",
                        "protocol": self.protocol,
                        "active_platform": None,
                        "platforms": self._close_outcomes,
                        "federated_session": True,
                    },
                )
            return self._error(
                request,
                "transport_closed",
                "federated session is closed",
            )

        # `_mission_forwarded_request` restates this routing for mission
        # steps (what each route forwards to a child), and the runner's
        # `_routes_to_composite` the two composite routes that publish a
        # completion record; change them together.
        if request.command == "mission_validate":
            return self._mission_validate(request)
        if request.command == "mission_run":
            return self._mission_run(request)
        if request.command == "mission_status":
            return self._mission_status(request)
        if request.command == "mission_resume":
            return self._mission_resume(request)
        if request.command == "hello":
            return self._process_hello(request)
        if request.command == "brief" and "navigation" in request.args:
            return self._serve_composite(
                "navigation_brief",
                completion,
                lambda sends: self._navigation_brief(request, sends=sends),
            )
        if request.command == "navigation_route":
            return self._navigation_route(request)
        if request.command == "find" and request.args.get("scope") == "workspace":
            return self._serve_composite(
                "workspace_find",
                completion,
                lambda sends: self._workspace_find(
                    request,
                    allow_no_active=True,
                    sends=sends,
                ),
            )
        if request.command == "windows":
            return self._windows(request)
        if request.command == "attach":
            return self._attach(request, mission_dispatched=mission_dispatched)
        if (
            request.command in _WINDOWS_DETACHED_LIFECYCLE
            and request.args.get("platform") == "windows"
        ):
            # Detached like `applications`/`activate`: an owned launch
            # neither attaches nor activates, so it needs no active lane -
            # routed through `_target` it demanded one, and the only way to
            # get one cold was to attach (and activate) some other window.
            return self._windows_lifecycle(request)
        if request.command == "register_shared_artifact":
            return self._register_shared_artifact(request)
        if request.command == "verify_shared_artifact_open":
            return self._verify_shared_artifact_open(request)
        if request.command == "artifact_status":
            return self._artifact_status(request)
        if request.command == "transfer_file":
            return self._transfer_file(request)
        if request.command == "transfer_status":
            return self._transfer_status(request)
        if request.command == "deliver_clipboard":
            return self._deliver_clipboard(request)
        if request.command == "clipboard_delivery_status":
            return self._clipboard_delivery_status(request)
        if request.command == "restore_clipboard":
            return self._restore_clipboard(request)
        if request.command == "correlate_window":
            return self._correlate_window(request)
        if request.command == "correlations":
            return self._correlations_result(request)
        if request.command == "attach_correlated":
            return self._attach_correlated(request)
        if request.command == "status":
            return self._success(request, self._status_result())
        if request.command == "close":
            self.close()
            return self._close_response(request)
        return self._target(request)

    @staticmethod
    def _serve_composite(
        route: str,
        completion: Optional[MissionStepCompletion],
        serve: Callable[[Optional[_CompositeSends]], Response],
    ) -> Response:
        """Serve one composite route. On a durable mission step's dispatch
        call, every response the route returns - success, refusal, a lane
        outage, no child at all - goes to the step's completion sink with
        the child requests the route really sent, before it returns; the
        sink commits them as the step's completion record. A sink failure
        propagates: the response does not return as if it were durable."""
        if completion is None:
            return serve(None)
        sends = _CompositeSends()
        response = serve(sends)
        completion.publish(route=route, response=response, sends=sends.sends)
        return response

    def _navigation_route(self, request: Request) -> Response:
        """Compose one inert route without changing router or child attachment."""

        try:
            route_args = validate_navigation_request(
                "navigation_route",
                request.args,
            )
        except NavigationContractError as exc:
            return self._error(
                request,
                "NavigationRouteRefused",
                exc.message,
                **exc.to_dict(),
            )
        goal = route_args.get("goal")
        scope = str(route_args.get("scope") or "current_window")
        source_revision = route_args.get("source_brief_revision")
        budget = route_args.get("budget")
        if not isinstance(goal, Mapping) or not isinstance(budget, Mapping):
            return self._error(
                request,
                "NavigationRouteRefused",
                "navigation_route requires goal and budget objects",
                code="invalid_request",
                path="request",
            )
        brief_request = Request(
            command="brief",
            args={
                "navigation": {
                    "fresh": False,
                    "since_revision": None,
                    "max_bytes": 16_384,
                    "max_items": 64,
                    "max_fresh_probes": 0,
                    "deadline_ms": 2_000,
                }
            },
            id=request.id,
            deadline_mono=request.deadline_mono,
            transport=request.transport,
        )
        brief_response = self._navigation_brief(
            brief_request,
            allow_no_active=True,
        )
        if not brief_response.ok or not isinstance(brief_response.result, Mapping):
            return self._error(
                request,
                "NavigationRouteRefused",
                "federated navigation brief authority is unavailable",
                code="child_unavailable",
                path="source.brief",
            )
        brief = dict(brief_response.result)
        if (
            source_revision is not None
            and (
                isinstance(source_revision, bool)
                or not isinstance(source_revision, int)
                or int(brief.get("revision") or -1) != source_revision
            )
        ):
            return self._error(
                request,
                "NavigationRouteRefused",
                "source brief revision changed before route search",
                code="route_invalidated",
                path="request.source_brief_revision",
            )
        if scope not in {"current_window", "active_platform", "workspace"}:
            return self._error(
                request,
                "NavigationRouteRefused",
                "unsupported navigation route scope",
                code="unsupported_scope",
                path="request.scope",
            )
        if scope != "workspace" and self._active_platform is None:
            return self._error(
                request,
                "NavigationRouteRefused",
                "current-window and active-platform routes require an attachment",
                code="no_active_platform",
                path="request.scope",
            )
        find_request = Request(
            command="find",
            args={
                "query": dict(goal),
                "scope": scope,
                "fresh": self._active_platform is None,
                "return_handle": True,
                "realization": {"enabled": False},
                "budget": {
                    "max_bytes": 32_768,
                    "max_results": 50,
                    "max_windows": 32,
                    "max_provider_reads": 8,
                    "max_view_transitions": 0,
                    "deadline_ms": 5_000,
                },
            },
            id=request.id,
            deadline_mono=request.deadline_mono,
            transport=request.transport,
        )
        find_response = (
            self._workspace_find(find_request, allow_no_active=True)
            if scope == "workspace"
            else self._target(find_request)
        )
        if not find_response.ok or not isinstance(find_response.result, Mapping):
            details = (
                find_response.error.details
                if find_response.error is not None
                else {}
            )
            return self._error(
                request,
                "NavigationRouteRefused",
                "deep-find route authority is unavailable",
                code=str(details.get("code") or "provider_unavailable"),
                path=str(details.get("path") or "source.find"),
            )
        inventory_response = self._windows(
            Request(
                command="windows",
                args={},
                id=request.id,
                deadline_mono=request.deadline_mono,
                transport=request.transport,
            )
        )
        inventory = (
            dict(inventory_response.result)
            if inventory_response.ok
            and isinstance(inventory_response.result, Mapping)
            else {}
        )
        try:
            result = propose_navigation_route(
                goal=goal,
                scope=scope,
                source_brief_revision=source_revision,
                budget=budget,
                brief=brief,
                find_result=find_response.result,
                inventory=inventory,
                federated=True,
            )
        except NavigationRouteRefusal as exc:
            return self._error(
                request,
                "NavigationRouteRefused",
                exc.message,
                **exc.to_dict(),
            )
        if result.get("schema") != NAVIGATION_ROUTE_SCHEMA:
            return self._error(
                request,
                "NavigationRouteRefused",
                "route proposal failed its response schema",
                code="schema_mismatch",
                path="response.schema",
            )
        return self._success(request, result)

    def _workspace_find(
        self,
        request: Request,
        *,
        allow_no_active: bool = False,
        sends: Optional[_CompositeSends] = None,
    ) -> Response:
        """Search both child lanes without changing the active attachment.

        ``sends`` (a mission step's dispatch call only) records each child
        request as its child receives it."""

        if self._active_platform is None and not allow_no_active:
            return self._error(
                request,
                "DeepFindRefused",
                "workspace find requires an active platform attachment",
                code="no_active_platform",
                path="request.scope",
            )
        try:
            budget = FindBudget.parse(request.args.get("budget"))
            policy = RealizationPolicy.parse(
                request.args.get("realization"),
                budget=budget,
            )
        except DeepFindRefusal as exc:
            return self._error(
                request,
                "DeepFindRefused",
                exc.message,
                **exc.to_dict(),
            )
        raw_handle = request.args.get("handle")
        raw_query = request.args.get("query")
        if isinstance(raw_handle, Mapping):
            query = raw_handle.get("query")
        else:
            query = raw_query
        if not isinstance(query, Mapping):
            return self._error(
                request,
                "DeepFindRefused",
                "workspace find requires exactly one semantic query or handle",
                code="invalid_request",
                path="request",
            )
        # A cold session retains no scene, so a non-fresh workspace find has
        # nothing to search; run the fresh search it would otherwise have to
        # name as ``next``.
        fresh = request.args.get("fresh") is True or (
            self._active_platform is None and not isinstance(raw_handle, Mapping)
        )
        if budget.max_windows < 2:
            result = make_payload(
                status="inconclusive",
                scope="workspace",
                query=query,
                searched_windows=[],
                matches=[],
                budget=budget,
                freshness="unknown",
                partial="window_scope_truncated",
            )
            return self._success(request, result)
        if fresh and budget.max_provider_reads < 2:
            result = make_payload(
                status="inconclusive",
                scope="workspace",
                query=query,
                searched_windows=[],
                matches=[],
                budget=budget,
                freshness="unknown",
                partial="provider_read_limit_reached",
            )
            return self._success(request, result)

        deadline = time.monotonic() + (budget.deadline_ms / 1000.0)
        target_platforms: tuple[str, ...] = _PLATFORMS
        if isinstance(raw_handle, Mapping):
            authority = raw_handle.get("authority")
            handle_platform = (
                authority.get("platform")
                if isinstance(authority, Mapping)
                else None
            )
            if handle_platform not in _PLATFORMS:
                return self._error(
                    request,
                    "DeepFindRefused",
                    "semantic handle has no valid platform authority",
                    code="handle_invalid",
                    path="request.handle.authority.platform",
                )
            target_platforms = (str(handle_platform),)
        ordered: tuple[str, ...] = tuple(
            str(platform)
            for platform in (
                self._active_platform,
                *(
                    candidate
                    for candidate in target_platforms
                    if candidate != self._active_platform
                ),
            )
            if platform in target_platforms
        )
        child_payloads: dict[str, dict[str, Any]] = {}
        child_count = len(ordered)
        # Provider reads are apportioned from what is LEFT, not split evenly up
        # front. An even split is decided before anything knows where the
        # windows are, so a platform with no windows is handed half the pool
        # while the platform holding all of them runs out: with the parent
        # capped at 8 (FIND_BUDGET_LIMITS) and two platforms, the populated
        # child got 4 reads for a six-window desktop and the target window was
        # never read - the post-close reopen became unreachable at EVERY legal
        # budget (reads spent were exactly budget // 2 in all four arms).
        #
        # The fan-out is sequential and every child reports what it consumed,
        # so each child takes the unspent remainder minus one read reserved
        # per sibling still to come. No sibling can be starved, an empty
        # platform returns its share instead of holding it, and the even split
        # remains the worst case rather than the rule.
        provider_reads_spent = 0
        for index, platform in enumerate(ordered):
            remaining_children = max(1, child_count - index)
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            child_reads = _child_read_allowance(
                budget.max_provider_reads, provider_reads_spent, remaining_children
            )
            child_budget = {
                "max_bytes": budget.max_bytes,
                "max_results": max(
                    1,
                    budget.max_results // remaining_children,
                ),
                "max_windows": max(
                    1,
                    budget.max_windows // remaining_children,
                ),
                "max_provider_reads": child_reads,
                "max_view_transitions": 0,
                "deadline_ms": min(remaining_ms, budget.deadline_ms),
            }
            child_args = dict(request.args)
            child_args["fresh"] = fresh
            child_args["scope"] = (
                "current_window"
                if isinstance(raw_handle, Mapping)
                else "active_platform"
            )
            child_args["realization"] = {"enabled": False}
            child_args["budget"] = child_budget
            child_request = self._child_request(
                request,
                args=child_args,
                platform=platform,
            )
            response = self._dispatch(platform, child_request, request, sends=sends)
            if response.ok and isinstance(response.result, Mapping):
                try:
                    payload = self._deep_find_child_payload(response.result)
                    child_payloads[platform] = payload
                    provider_reads_spent += _child_provider_reads(payload)
                    continue
                except Exception:
                    pass
            child_payloads[platform] = self._unavailable_deep_find_child(
                platform=platform,
                query=query,
                budget=FindBudget.parse(child_budget),
                refusal_code=self._child_refusal_code(response),
            )

        merged = merge_payloads(
            payloads=list(child_payloads.values()),
            scope="workspace",
            query=query,
            budget=budget,
            active_platform=self._active_platform,
        )
        # A refused search is not a transient outage: advising a replay of a
        # query the child already declined burns the caller's budget on an
        # answer that will not change, and reads as permission to retry past
        # a privacy control.
        #
        # Two separate questions. *Naming* a workspace-wide refusal needs
        # unanimity - one lane cannot answer for the other. *Declining to
        # advise a replay* needs only one lane to have refused: a caller told
        # to retry past someone's privacy control is being misled whether or
        # not the other lane agreed.
        refused = bool(merged.get("refusal")) or any(
            isinstance(row, Mapping)
            and row.get("status") in _CHILD_DECISION_CODES
            for row in merged.get("searched_windows") or []
        )
        if (
            merged.get("status") == "inconclusive"
            and merged.get("partial")
            in {"provider_unavailable", "child_unavailable"}
            and not merged.get("matches")
            and not fresh
            and not refused
            and not isinstance(raw_handle, Mapping)
        ):
            merged["next"] = {
                "command": "find",
                "arguments": {
                    "query": dict(query),
                    "scope": "workspace",
                    "fresh": True,
                    "return_handle": bool(
                        request.args.get("return_handle", True)
                    ),
                    "realization": {"enabled": False},
                },
                "reason": (
                    "The first provider child or read was unavailable; retry "
                    "this exact workspace query once with fresh evidence and "
                    "no view transition."
                ),
            }
            merged = finalize_payload(merged, budget=budget)
        elif (
            merged.get("status") == "inconclusive"
            and merged.get("partial")
            in {"provider_unavailable", "child_unavailable"}
            and not merged.get("matches")
            and fresh
            and not refused
            and not isinstance(raw_handle, Mapping)
        ):
            digest = hashlib.sha256(canonical_json_bytes(query)).hexdigest()
            failures = self._fresh_find_failures.get(digest, 0) + 1
            self._fresh_find_failures[digest] = failures
            lanes = _lane_failure_summary(merged.get("searched_windows"))
            if failures == 1:
                merged["next"] = {
                    "command": "find",
                    "arguments": {
                        "query": dict(query),
                        "scope": "workspace",
                        "fresh": True,
                        "return_handle": bool(
                            request.args.get("return_handle", True)
                        ),
                        "realization": {"enabled": False},
                    },
                    "reason": (
                        f"The fresh workspace query found no provider result ({lanes}). "
                        "Provider loss is transient: replay this exact fresh query "
                        "once more before concluding."
                    ),
                }
            else:
                merged["next"] = {
                    "command": "windows",
                    "arguments": {},
                    "reason": (
                        f"Two fresh workspace replays found no provider result ({lanes}). "
                        "The requested control is not resolvable from evidence. Use "
                        "windows only to report the candidate list: attaching to a "
                        "window that did not return this match is a guess and is "
                        "forbidden; report the task as not resolvable instead."
                    ),
                }
            merged = finalize_payload(merged, budget=budget)
        elif not isinstance(raw_handle, Mapping):
            self._fresh_find_failures.pop(
                hashlib.sha256(canonical_json_bytes(query)).hexdigest(), None
            )
        if (
            policy.enabled
            and len(merged.get("matches") or []) == 1
            and merged["status"] in {
                "off_viewport",
                "virtualized",
                "collapsed",
            }
        ):
            match = merged["matches"][0]
            match_handle = match.get("handle")
            authority = (
                match_handle.get("authority")
                if isinstance(match_handle, Mapping)
                else None
            )
            match_platform = (
                authority.get("platform")
                if isinstance(authority, Mapping)
                else None
            )
            realize_platform = self._active_platform
            if (
                match_platform in _PLATFORMS
                and realize_platform is not None
                and match_platform == realize_platform
            ):
                remaining_ms = max(
                    1,
                    int((deadline - time.monotonic()) * 1000),
                )
                realize_args = dict(request.args)
                realize_args["scope"] = "current_window"
                realize_args["budget"] = {
                    **dict(request.args.get("budget") or {}),
                    "deadline_ms": min(remaining_ms, budget.deadline_ms),
                }
                realize_request = self._child_request(
                    request,
                    args=realize_args,
                    platform=realize_platform,
                )
                realized = self._dispatch(
                    realize_platform,
                    realize_request,
                    request,
                    sends=sends,
                )
                if realized.ok and isinstance(realized.result, Mapping):
                    try:
                        child_payloads[realize_platform] = (
                            self._deep_find_child_payload(realized.result)
                        )
                        merged = merge_payloads(
                            payloads=list(child_payloads.values()),
                            scope="workspace",
                            query=query,
                            budget=budget,
                            active_platform=self._active_platform,
                        )
                    except Exception:
                        pass
        matches = merged.get("matches") or []
        attachable_unique = (
            merged.get("status") == "other_window"
            or (
                merged.get("status") == "inconclusive"
                and self._active_platform is None
            )
        )
        if (
            attachable_unique and len(matches) == 1
            and not (
                isinstance(merged.get("next"), Mapping)
                and merged["next"].get("command") == "attach"
            )
        ):
            match = matches[0]
            handle = (
                match.get("handle")
                if isinstance(match, Mapping)
                else None
            )
            authority = (
                handle.get("authority")
                if isinstance(handle, Mapping)
                else None
            )
            attachment = (
                authority.get("attachment")
                if isinstance(authority, Mapping)
                else None
            )
            identity = (
                attachment.get("identity")
                if isinstance(attachment, Mapping)
                else None
            )
            platform = (
                attachment.get("platform")
                if isinstance(attachment, Mapping)
                else None
            )
            identity_field = (
                "window_id"
                if platform == "wslg"
                else "hwnd"
                if platform == "windows"
                else None
            )
            identity_value = (
                identity.get(identity_field)
                if isinstance(identity, Mapping)
                and identity_field is not None
                else None
            )
            if identity_field is None or identity_value is None:
                matching_windows = [
                    row
                    for row in merged.get("searched_windows") or []
                    if isinstance(row, Mapping)
                    and row.get("complete") is True
                    and row.get("match_count") == 1
                    and row.get("platform") in _PLATFORMS
                    and row.get("identity") not in {None, ""}
                    and not (
                        row.get("platform") == "wslg"
                        and str(row.get("identity")).startswith("atspi:")
                    )
                ]
                if len(matching_windows) == 1:
                    platform = matching_windows[0]["platform"]
                    identity_field = (
                        "window_id" if platform == "wslg" else "hwnd"
                    )
                    identity_value = matching_windows[0]["identity"]
            if identity_field is not None and identity_value is not None:
                merged["next"] = {
                    "command": "attach",
                    "arguments": {
                        "platform": platform,
                        identity_field: str(identity_value),
                    },
                    "reason": (
                        "The unique match is in another exact native window; "
                        "attach this returned authority before replaying find "
                        "or act."
                    ),
                }
                safe_match = dict(match)
                safe_match["handle"] = None
                merged["matches"] = [safe_match]
                merged = finalize_payload(merged, budget=budget)
                if (
                    merged.get("status") not in {"other_window", "inconclusive"}
                    or len(merged.get("matches") or []) != 1
                    or (
                        merged.get("status") == "inconclusive"
                        and self._active_platform is not None
                    )
                ):
                    merged["next"] = None
                    merged = finalize_payload(merged, budget=budget)
        if not isinstance(raw_handle, Mapping):
            self._record_workspace_search(query, merged)
        return self._success(request, merged)

    @staticmethod
    def _attach_identity(platform: str, selector: Mapping[str, Any]) -> str | None:
        native = selector.get("window_id" if platform == "wslg" else "hwnd")
        if native is not None:
            return str(native)
        if platform != "wslg":
            return None
        if (
            selector.get("pid") is not None
            and selector.get("atspi_root") is not None
            and isinstance(selector.get("atspi_path"), list)
        ):
            projected = project_window(
                {**selector, "source": "atspi"}, platform=platform
            )
            return (projected or {}).get("identity", {}).get("atspi")
        title = selector.get("title")
        return str(title) if title is not None else None

    def _vouch_attach_next(self, operation: Any) -> None:
        if not isinstance(operation, Mapping) or operation.get("command") != "attach":
            return
        arguments = operation.get("arguments")
        if not isinstance(arguments, Mapping):
            return
        platform = arguments.get("platform")
        if platform in _PLATFORMS:
            identity = self._attach_identity(platform, arguments)
            if identity is not None:
                self._find_vouched.add((platform, identity))

    def _record_workspace_search(
        self, query: Mapping[str, Any], merged: Mapping[str, Any]
    ) -> None:
        self._vouch_attach_next(merged.get("next"))
        if merged.get("matches"):
            self._absent_searched.clear()
            return
        if merged.get("status") != "absent" or merged.get("partial") is not None:
            return
        for row in merged.get("searched_windows") or []:
            if (
                isinstance(row, Mapping)
                and row.get("status") == "searched"
                and row.get("complete") is True
                and row.get("platform") in _PLATFORMS
                and row.get("identity") not in {None, ""}
            ):
                key = (str(row["platform"]), str(row["identity"]))
                self._absent_searched.setdefault(key, []).append(dict(query))

    @staticmethod
    def _deep_find_child_payload(
        value: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = dict(value)
        # Earlier Protocol 11 Windows companions either omit the
        # additive continuation field or return it as null while exposing a
        # semantic handle their action path cannot consume. Normalize both
        # documented compatibility shapes before strict validation.
        missing_next = "next" not in payload
        payload.setdefault("next", None)
        for field in (
            "platform",
            "federated_session",
            "platform_transport",
            "companion_transport",
        ):
            payload.pop(field, None)
        validated = validate_navigation_payload(DEEP_FIND_SCHEMA, payload)
        matches = validated.get("matches") or []
        match = matches[0] if len(matches) == 1 else None
        handle = (
            match.get("handle")
            if isinstance(match, Mapping)
            else None
        )
        observed = (
            handle.get("observed")
            if isinstance(handle, Mapping)
            else None
        )
        role = str(
            observed.get("role")
            if isinstance(observed, Mapping)
            else ""
        ).strip().casefold()
        read_only_owned_popup = any(
            isinstance(lim, Mapping)
            and lim.get("code") == "owned_popup_read_only"
            for lim in validated.get("limitations") or []
        )
        if (
            not read_only_owned_popup
            and (missing_next or validated.get("next") is None)
            and validated.get("status") == "visible"
            and isinstance(match, Mapping)
            and role
            in {
                "button",
                "buttoncontrol",
                "check box",
                "checkbox",
                "hyperlink",
                "list item",
                "menu item",
                "push button",
                "radio button",
                "tab item",
                "toggle button",
            }
        ):
            observed_automation_id = (
                observed.get("automation_id")
                if isinstance(observed, Mapping)
                else None
            )
            continuation_query = (
                {"automation_id": observed_automation_id}
                if isinstance(observed_automation_id, str)
                and observed_automation_id
                else copy.deepcopy(validated["query"])
            )
            normalized_match = dict(match)
            normalized_match["handle"] = None
            validated["matches"] = [normalized_match]
            validated["next"] = {
                "command": "act",
                "arguments": {
                    "action": {
                        "type": "click",
                        "query": continuation_query,
                    }
                },
                "reason": (
                    "installed child cannot consume its returned handle; "
                    "use this exact observed provider selector without "
                    "rebuilding native handle fields"
                ),
            }
        normalized = validate_navigation_payload(DEEP_FIND_SCHEMA, validated)
        return normalized


    @staticmethod
    def _child_refusal_code(response: Any) -> str | None:
        """Name the refusal a child honoured, or None for a plain outage.

        A child that refuses on a privacy control is not an unavailable
        child: the decision is the answer, and it will not change on
        replay. Only codes the contract already recognises as refusals are
        carried, so an unknown failure still reads as an outage.
        """
        if response is None or getattr(response, "ok", False):
            return None
        error = getattr(response, "error", None)
        details = getattr(error, "details", None)
        candidates = []
        if isinstance(details, Mapping):
            candidates.extend([details.get("code"), details.get("error")])
        for candidate in candidates:
            if isinstance(candidate, str) and candidate in _CHILD_DECISION_CODES:
                return candidate
        return None

    def _unavailable_deep_find_child(
        self,
        *,
        platform: str,
        query: Mapping[str, Any],
        budget: FindBudget,
        refusal_code: str | None = None,
    ) -> dict[str, Any]:
        attachment = self._navigation_attachment(platform)
        identity = ""
        if isinstance(attachment, Mapping):
            raw_identity = attachment.get("identity")
            if isinstance(raw_identity, Mapping):
                identity = str(
                    raw_identity.get(
                        "hwnd",
                        raw_identity.get("window_id", ""),
                    )
                )
        return make_payload(
            status="inconclusive",
            scope="active_platform",
            query=query,
            searched_windows=[
                {
                    "platform": platform,
                    "identity": identity,
                    "generation": 0,
                    "current": False,
                    "provider_revision": None,
                    "provider_reads": 0,
                    "freshness": "unknown",
                    "complete": False,
                    "status": refusal_code or "child_unavailable",
                    "match_count": 0,
                    "realization": None,
                }
            ],
            matches=[],
            budget=budget,
            freshness="unknown",
            # A lane that declined was not cut short. The reason it gives is
            # the refusal and its own row; claiming an outage beside it is
            # the contradiction the contract now refuses at publish time.
            partial=None if refusal_code else "child_unavailable",
            refusal=(
                None if refusal_code is None
                else {"code": refusal_code, "path": "request.query"}
            ),
        )

    def _navigation_brief(
        self,
        request: Request,
        *,
        allow_no_active: bool = False,
        sends: Optional[_CompositeSends] = None,
    ) -> Response:
        """Compose one W8.2 orientation surface from both child authorities.

        ``sends`` (a mission step's dispatch call only) records each child
        request as its child receives it."""
        try:
            options = parse_navigation_brief_options(request.args)
        except NavigationBriefError as exc:
            return self._error(
                request,
                "NavigationBriefRefused",
                exc.message,
                **exc.to_dict(),
            )

        deadline = time.monotonic() + (options.deadline_ms / 1000.0)
        if request.deadline_mono is not None:
            deadline = min(deadline, request.deadline_mono)
        remaining_probes = options.max_fresh_probes
        children: list[dict[str, Any]] = []
        child_payloads: dict[str, dict[str, Any]] = {}
        child_reads: list[dict[str, Any]] = []
        limitations: list[dict[str, Any]] = []
        if self._active_platform is None:
            limitations.append(
                {
                    "code": "no_active_platform",
                    "section": "blocker",
                }
            )
        fresh_probes: list[dict[str, Any]] = []

        for platform in _PLATFORMS:
            child_probe_budget = min(2, remaining_probes)
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            child_args = {
                "navigation": {
                    "fresh": options.fresh,
                    "since_revision": None,
                    "max_bytes": 16_384,
                    "max_items": 64,
                    "max_fresh_probes": child_probe_budget,
                    "deadline_ms": min(2_000, remaining_ms),
                }
            }
            child_request = Request(
                command="brief",
                args=child_args,
                id=request.id,
                client_protocol=request.client_protocol,
                deadline_mono=deadline,
                transport=self._child_transport(platform),
            )
            try:
                client = self._clients[platform]
                response = (
                    sends.send(platform, client, child_request)
                    if sends is not None
                    else client.process(child_request)
                )
            except Exception as exc:
                response = None
                error_type = type(exc).__name__
            else:
                error_type = (
                    response.error.type
                    if not response.ok and response.error is not None
                    else None
                )
            if response is None or not response.ok or not isinstance(
                response.result,
                dict,
            ):
                children.append(
                    self._unavailable_navigation_child(
                        platform,
                        error_type or "child_unavailable",
                    )
                )
                child_reads.append(
                    {
                        "platform": platform,
                        "command": "brief",
                        "status": "failed",
                        "error": error_type or "child_unavailable",
                    }
                )
                limitations.append(
                    {
                        "code": "child_unavailable",
                        "platform": platform,
                    }
                )
                continue
            try:
                child_payload = validate_navigation_payload(
                    NAVIGATION_BRIEF_SCHEMA,
                    response.result,
                )
            except Exception as exc:
                children.append(
                    self._unavailable_navigation_child(
                        platform,
                        type(exc).__name__,
                    )
                )
                child_reads.append(
                    {
                        "platform": platform,
                        "command": "brief",
                        "status": "invalid",
                        "error": type(exc).__name__,
                    }
                )
                limitations.append(
                    {
                        "code": "child_schema_mismatch",
                        "platform": platform,
                    }
                )
                continue

            child_payloads[platform] = child_payload
            child_reads.append(
                {
                    "platform": platform,
                    "command": "brief",
                    "status": "ok",
                    "revision": child_payload["revision"],
                }
            )
            child_rows = child_payload.get("children")
            child_row: dict[str, Any] = (
                copy.deepcopy(dict(child_rows[0]))
                if isinstance(child_rows, list)
                and child_rows
                and isinstance(child_rows[0], Mapping)
                else self._unavailable_navigation_child(
                    platform,
                    "missing_child_authority",
                )
            )
            child_row["platform"] = platform
            children.append(child_row)
            child_freshness = child_payload.get("router")
            child_freshness = (
                child_freshness.get("freshness")
                if isinstance(child_freshness, Mapping)
                else {}
            )
            probes = (
                child_freshness.get("probes")
                if isinstance(child_freshness, Mapping)
                else []
            )
            if isinstance(probes, list):
                for probe in probes:
                    if not isinstance(probe, Mapping):
                        continue
                    qualified = copy.deepcopy(dict(probe))
                    qualified["platform"] = platform
                    fresh_probes.append(qualified)
            remaining_probes = max(
                0,
                remaining_probes
                - int(
                    child_freshness.get("probe_count", 0)
                    if isinstance(child_freshness, Mapping)
                    else 0
                ),
            )
            for limitation in child_payload.get("limitations") or []:
                if isinstance(limitation, Mapping):
                    qualified = copy.deepcopy(dict(limitation))
                    qualified["platform"] = platform
                    limitations.append(qualified)

        known_windows: list[dict[str, Any]] = []
        landmarks: list[dict[str, Any]] = []
        safe_next_reads: list[dict[str, Any]] = []
        blockers: list[Mapping[str, Any]] = []
        if self._active_platform is None:
            blockers.append(
                {
                    "schema": BLOCKER_TRUTH_SCHEMA,
                    "scope": {
                        "platform": "wslg",
                        "window_identity": "federation:unattached",
                    },
                    "classification": "inconclusive",
                    "evidence_quality": "unavailable",
                    "evidence": [],
                    "recovery": [],
                    "limitations": [{"code": "no_active_platform"}],
                }
            )
        scenes: dict[str, Any] = {}
        platform_workspaces: dict[str, Any] = {}
        for platform in _PLATFORMS:
            child_payload = child_payloads.get(platform)
            if child_payload is None:
                blockers.append(
                    {
                        "schema": BLOCKER_TRUTH_SCHEMA,
                        "scope": {
                            "platform": platform,
                            "window_identity": f"{platform}:unavailable",
                        },
                        "classification": "inconclusive",
                        "evidence_quality": "unavailable",
                        "evidence": [],
                        "recovery": [],
                        "limitations": [
                            {
                                "code": "child_unavailable",
                                "platform": platform,
                            }
                        ],
                    }
                )
                scenes[platform] = {
                    "status": "child_unavailable",
                    "freshness": "unknown",
                }
                platform_workspaces[platform] = {
                    "attachment": self._navigation_attachment(platform),
                    "status": "child_unavailable",
                }
                continue
            child_windows = child_payload.get("windows")
            child_windows = (
                child_windows.get("known")
                if isinstance(child_windows, Mapping)
                else []
            )
            if isinstance(child_windows, list):
                for row in child_windows:
                    if isinstance(row, Mapping):
                        projected = copy.deepcopy(dict(row))
                        projected["platform"] = platform
                        known_windows.append(projected)
            for row in child_payload.get("landmarks") or []:
                if isinstance(row, Mapping):
                    qualified = copy.deepcopy(dict(row))
                    qualified["platform"] = platform
                    landmarks.append(qualified)
            for row in child_payload.get("safe_next_reads") or []:
                if isinstance(row, Mapping):
                    qualified = copy.deepcopy(dict(row))
                    qualified["platform"] = platform
                    safe_next_reads.append(qualified)
            blocker = child_payload.get("blocker")
            if isinstance(blocker, Mapping):
                blockers.append(blocker)
            scenes[platform] = copy.deepcopy(child_payload.get("scene"))
            platform_workspaces[platform] = copy.deepcopy(
                child_payload.get("workspace")
            )

        if self._active_platform is not None:
            safe_next_reads.extend(
                [
                    {
                        "command": "find",
                        "scope": "current_window",
                        "reason": (
                            "Verify any named target or workspace control; a "
                            "brief does not establish target presence."
                        ),
                    },
                    {
                        **mission_manifest_guidance(),
                        "when": (
                            "the task explicitly requires a bounded verified "
                            "workflow that actually combines both Windows and "
                            "WSLg"
                        ),
                        "reason": (
                            "Construct the task's exact ordered workflow as "
                            "one durable manifest and validate it before UI "
                            "searches or mutations."
                        ),
                    },
                ]
            )
            limitations.append(
                {
                    "code": "named_target_requires_find",
                    "section": "scene",
                    "next": {
                        "command": "find",
                        "scope": "current_window",
                    },
                }
            )
        else:
            safe_next_reads = [
                {
                    "command": "find",
                    "scope": "workspace",
                    "reason": (
                        "Default cold target selection for a named workspace "
                        "or control; locate exact authority before attaching."
                    ),
                },
                {
                    "command": "windows",
                    "when": (
                        "the task explicitly names both an exact platform and "
                        "an exact native window title"
                    ),
                    "reason": (
                        "Choose the exact initial native attachment only under "
                        "that condition; an implicit closest-title guess is "
                        "forbidden."
                    ),
                },
                *safe_next_reads,
            ]

        active_payload = (
            child_payloads.get(self._active_platform)
            if self._active_platform is not None
            else None
        )
        active_workspace = (
            active_payload.get("workspace")
            if isinstance(active_payload, Mapping)
            and isinstance(active_payload.get("workspace"), Mapping)
            else {}
        )
        attachment = (
            copy.deepcopy(active_workspace.get("attachment"))
            if isinstance(active_workspace, Mapping)
            else None
        )
        if attachment is None and self._active_platform is not None:
            raw_attachment = self._active_attach_identity.get(
                self._active_platform
            )
            if isinstance(raw_attachment, Mapping):
                attachment = project_window(
                    raw_attachment,
                    platform=self._active_platform,
                )

        cleanup_liabilities = self._navigation_cleanup_liabilities()
        transition = (
            copy.deepcopy(active_payload.get("transition"))
            if isinstance(active_payload, Mapping)
            else None
        )
        child_reads.sort(key=lambda row: str(row.get("platform") or ""))
        fresh_probes.sort(
            key=lambda row: (
                str(row.get("platform") or ""),
                str(row.get("name") or ""),
            )
        )
        child_freshness_classes = []
        for child_payload in child_payloads.values():
            child_router = child_payload.get("router")
            child_freshness = (
                child_router.get("freshness")
                if isinstance(child_router, Mapping)
                else None
            )
            child_freshness_classes.append(
                child_freshness.get("class")
                if isinstance(child_freshness, Mapping)
                else "unknown"
            )
        if (
            options.fresh
            and len(child_freshness_classes) == len(_PLATFORMS)
            and all(value == "fresh" for value in child_freshness_classes)
        ):
            freshness_class = "fresh"
        elif any(
            isinstance(scene, Mapping)
            and scene.get("freshness") == "stale"
            for scene in scenes.values()
        ):
            freshness_class = "stale"
        elif child_payloads:
            freshness_class = "retained_current"
        else:
            freshness_class = "unknown"
        blocker_window_identity = f"{self._active_platform}:unattached"
        if isinstance(attachment, Mapping):
            identity_value = attachment.get("identity")
            if isinstance(identity_value, Mapping):
                native_identity = identity_value.get(
                    "hwnd",
                    identity_value.get("window_id"),
                )
                if native_identity is not None:
                    blocker_window_identity = str(native_identity)

        payload = {
            "router": {
                "kind": "federated",
                "source": copy.deepcopy(self._navigation_runtime_source),
                "protocol": self.protocol,
                "active_platform": self._active_platform,
                "attachment": attachment,
                "workflow_gate": {
                    "classification_required": True,
                    "requires_cross_platform_combination": True,
                    "requires_mission_when": [
                        "typed artifact authority",
                        "return to the starting lane",
                        "owned cleanup within the cross-platform workflow",
                    ],
                    "single_platform_owned_cleanup": "not_sufficient",
                    "next": {
                        "command": "mission_validate",
                        "contract_source": "mission_validate.tool_schema",
                    },
                    "manual_mutations_before_validation": (
                        "forbidden_when_required"
                    ),
                },
                "target_selection_gate": {
                    "cold": self._active_platform is None,
                    "default_next": {
                        "command": "find",
                        "scope": (
                            "workspace"
                            if self._active_platform is None
                            else "current_window"
                        ),
                    },
                    "windows_first_only_when": (
                        "the task explicitly names both an exact platform and "
                        "an exact native window title"
                    ),
                    "implicit_inventory_guess": "forbidden",
                },
                "freshness": {
                    "requested": options.fresh,
                    "class": freshness_class,
                    "probes": fresh_probes,
                    "probe_count": len(fresh_probes),
                    "child_reads": child_reads,
                    "max_fresh_probes": options.max_fresh_probes,
                    "deadline_ms": options.deadline_ms,
                },
            },
            "children": children,
            "windows": {
                "scope": "workspace",
                "known": known_windows,
            },
            "workspace": {
                "active_platform": self._active_platform,
                "attachment": attachment,
                "page": (
                    copy.deepcopy(active_workspace.get("page"))
                    if isinstance(active_workspace, Mapping)
                    else None
                ),
                "selection": (
                    copy.deepcopy(active_workspace.get("selection"))
                    if isinstance(active_workspace, Mapping)
                    else None
                ),
                "platforms": platform_workspaces,
            },
            "blocker": merge_blockers(
                blockers,
                active_platform=self._active_platform or "wslg",
                window_identity=blocker_window_identity,
            ),
            "transition": transition,
            "scene": {
                "active_platform": self._active_platform,
                "platforms": scenes,
            },
            "landmarks": landmarks,
            "cleanup_liabilities": cleanup_liabilities,
            "safe_next_reads": safe_next_reads,
        }
        try:
            result = self._navigation_brief_history.issue(
                payload,
                options,
                limitations=limitations,
            )
        except NavigationBriefError as exc:
            return self._error(
                request,
                "NavigationBriefRefused",
                exc.message,
                **exc.to_dict(),
            )
        return self._success(request, result)

    def _unavailable_navigation_child(
        self,
        platform: str,
        reason: str,
    ) -> dict[str, Any]:
        """Return one source-qualified unavailable child row."""
        return {
            "platform": platform,
            "status": "unavailable",
            "protocol": self.protocol,
            "session_generation": None,
            "serving_runtime": None,
            "watcher": {
                "active": False,
                "generation": None,
                "scene_stale": True,
                "resync_required": True,
            },
            "attachment": self._navigation_attachment(platform),
            "reason": reason,
        }

    def _navigation_attachment(
        self,
        platform: str,
    ) -> dict[str, Any] | None:
        """Project retained router attachment without private labels or extras."""
        raw = self._active_attach_identity.get(platform)
        if not isinstance(raw, Mapping):
            return None
        return project_window(raw, platform=platform)

    def _navigation_cleanup_liabilities(self) -> list[dict[str, Any]]:
        """Project outstanding mission cleanup without resource identities."""
        status = self._mission_runner.status()
        liabilities = (
            status.get("cleanup_liabilities")
            if isinstance(status, Mapping)
            else []
        )
        projected: list[dict[str, Any]] = []
        if not isinstance(liabilities, list):
            return projected
        for row in liabilities:
            if not isinstance(row, Mapping) or row.get("status") != "outstanding":
                continue
            identity = str(row.get("identity") or "")
            projected.append(
                {
                    "type": row.get("type"),
                    "identity_sha256": (
                        hashlib.sha256(identity.encode("utf-8")).hexdigest()
                        if identity
                        else None
                    ),
                    "created_step_id": row.get("created_step_id"),
                    "cleanup_command": row.get("cleanup_command"),
                    "status": "outstanding",
                }
            )
        projected.sort(
            key=lambda row: (
                str(row.get("type") or ""),
                str(row.get("identity_sha256") or ""),
            )
        )
        return projected


    def qualify_initial_observation(
        self,
        observation: Optional[Dict[str, Any]],
        *,
        platform: str,
    ) -> Optional[Dict[str, Any]]:
        """Stamp a CLI-time observation made before the router was constructed."""
        if observation is None:
            return None
        if platform not in _PLATFORMS:
            raise ValueError(f"unknown federated platform {platform!r}")
        return self._qualify_mapping(observation, platform)

    def close(self) -> None:
        if self._closed:
            return
        outcomes: Dict[str, Dict[str, Any]] = {}
        for platform in _PLATFORMS:
            client = self._clients[platform]
            try:
                client.close()
                outcomes[platform] = {
                    "ok": True,
                    "closed": bool(getattr(client, "closed", True)),
                }
            except Exception as exc:
                outcomes[platform] = {
                    "ok": False,
                    "closed": bool(getattr(client, "closed", False)),
                    "error": {
                        "type": type(exc).__name__,
                        "message": str(exc),
                        "platform": platform,
                    },
                }
        self._close_outcomes = outcomes
        self._active_platform = None
        self._closed = True

    def _mission_route_errors(self, mission: Any) -> list[dict[str, str]]:
        """Reject manifests that mistake a platform label for an attachment."""

        active = self._active_platform
        errors: list[dict[str, str]] = []
        phases = (
            ("steps", tuple(mission.steps)),
            ("cleanup", tuple(mission.cleanup)),
        )
        for phase, steps in phases:
            for index, step in enumerate(steps):
                command = str(step.request.get("command") or "")
                path = f"manifest.{phase}[{index}].platform"
                if step.platform == "federation":
                    required = _MISSION_ROUTER_ACTIVE_REQUIREMENTS.get(
                        command
                    )
                    if required is not None and active != required:
                        errors.append(
                            {
                                "path": path,
                                "code": "implicit_platform_switch",
                                "message": (
                                    f"{command} requires an explicit attach to "
                                    f"{required} before this step"
                                ),
                            }
                        )
                    if command == "attach_correlated":
                        requested = step.request.get("platform")
                        if requested in _PLATFORMS:
                            active = str(requested)
                    continue
                if command == "attach":
                    active = step.platform
                    continue
                if command in _MISSION_DETACHED_CHILD_COMMANDS:
                    continue
                if active != step.platform:
                    errors.append(
                        {
                            "path": path,
                            "code": "implicit_platform_switch",
                            "message": (
                                f"{command} targets {step.platform} while "
                                f"{active or 'no platform'} is active; add an "
                                "explicit attach before this step"
                            ),
                        }
                    )
        return errors

    def _mission_validation_report(
        self,
        validation: Any,
    ) -> tuple[dict[str, Any], list[dict[str, str]]]:
        report = copy.deepcopy(dict(validation.report))
        route_errors: list[dict[str, str]] = []
        if validation.valid and validation.mission is not None:
            route_errors = self._mission_route_errors(validation.mission)
        if route_errors:
            report["valid"] = False
            report["status"] = "invalid"
            report["dispatch_allowed"] = False
            report["errors"] = [
                *list(report.get("errors") or []),
                *route_errors,
            ]
        return report, route_errors


    @staticmethod
    def _common_commands(
        left: Tuple[str, ...], right: Tuple[str, ...]
    ) -> Tuple[str, ...]:
        right_set = set(right)
        return tuple(command for command in left if command in right_set)

    @classmethod
    def _public_commands(
        cls, left: Tuple[str, ...], right: Tuple[str, ...]
    ) -> Tuple[str, ...]:
        common = cls._common_commands(left, right)
        return common + tuple(
            command for command in _ROUTER_COMMANDS if command not in common
        )

    def _mission_validate(self, request: Request) -> Response:
        unknown = sorted(set(request.args) - {"manifest"})
        if unknown:
            return self._error(
                request,
                "MissionValidationError",
                f"mission_validate unknown fields: {unknown}",
                dispatch_allowed=False,
            )
        validation = self._mission_runner.validate(request.args.get("manifest"))
        report, _route_errors = self._mission_validation_report(validation)
        report["mission_executed"] = False
        report["validation_scope"] = {
            "manifest_contract_valid": report.get("valid") is True,
            "task_completeness_verified": False,
        }
        report["postcondition"] = {
            "verified": False,
            "claim_success_allowed": False,
            "claim_blocker": "validation_does_not_execute_work",
        }
        if report.get("valid") is True:
            report["next"] = {
                "command": "mission_run",
                "when": (
                    "the accepted manifest exactly represents the complete "
                    "intended workflow"
                ),
                "manifest_source": (
                    "exact_unchanged_mission_validate_request"
                ),
                "manifest_sha256": report.get("manifest_sha256"),
                "success_requires": (
                    "mission_run.postcondition.claim_success_allowed=true"
                ),
            }
        else:
            report["next"] = {
                "command": "mission_validate",
                "when": (
                    "after correcting the reported validation error and "
                    "rechecking the complete intended workflow; additional "
                    "errors may remain"
                ),
                "manifest_source": "corrected_complete_manifest",
            }
        return self._success(request, report)

    def _mission_run(self, request: Request) -> Response:
        unknown = sorted(set(request.args) - {"manifest"})
        if unknown:
            return self._error(
                request,
                "MissionValidationError",
                f"mission_run unknown fields: {unknown}",
                dispatch_allowed=False,
            )
        # Admission is the runner's, decided under its mission context's
        # executor lease from that context's lifecycle facts - never from
        # the run a status read happens to select.
        manifest = request.args.get("manifest")
        validation = self._mission_runner.validate(manifest)
        if not validation.valid or validation.mission is None:
            error = validation.report["errors"][0]
            return self._error(
                request,
                "MissionValidationError",
                f"{error['path']}: {error['message']}",
                validation=validation.report,
                dispatch_allowed=False,
            )
        route_report, route_errors = self._mission_validation_report(
            validation
        )
        if route_errors:
            error = route_errors[0]
            return self._error(
                request,
                "MissionValidationError",
                f"{error['path']}: {error['message']}",
                validation=route_report,
                dispatch_allowed=False,
            )
        try:
            result = self._mission_runner.run(
                validation.mission,
                transport=request.transport,
            )
        except MissionAdmissionError as exc:
            run_id = exc.details.get("run_id")
            refusal = copy.deepcopy(exc.details)
            refusal.update(
                code=exc.code,
                dispatch_allowed=False,
                next=(
                    {
                        "command": "mission_status",
                        "arguments": {"run_id": run_id},
                    }
                    if isinstance(run_id, str)
                    else None
                ),
            )
            return self._error(
                request,
                (
                    "MissionUncertaintyRefused"
                    if exc.code == "unresolved_mission_uncertainty"
                    else "MissionAdmissionRefused"
                ),
                str(exc),
                **refusal,
            )
        except (MissionResumeError, MissionCheckpointError) as exc:
            details = (
                exc.to_dict()
                if hasattr(exc, "to_dict")
                else {"code": getattr(exc, "code", "checkpoint_failed")}
            )
            return self._error(
                request,
                type(exc).__name__,
                str(exc),
                dispatch_allowed=False,
                checkpoint=details,
            )
        return self._success(request, project_public_mission_receipt(result))

    def _mission_status(self, request: Request) -> Response:
        unknown = sorted(set(request.args) - {"run_id"})
        if unknown:
            return self._error(
                request,
                "MissionValidationError",
                f"mission_status unknown fields: {unknown}",
                dispatch_allowed=False,
            )
        run_id = request.args.get("run_id")
        if run_id is not None and (not isinstance(run_id, str) or not run_id):
            return self._error(
                request,
                "MissionValidationError",
                "mission_status run_id must be a non-empty string",
                dispatch_allowed=False,
            )
        return self._success(request, self._mission_runner.status(run_id))

    def _mission_resume(self, request: Request) -> Response:
        unknown = sorted(set(request.args) - {"manifest", "run_id"})
        if unknown:
            return self._error(
                request,
                "MissionResumeError",
                f"mission_resume unknown fields: {unknown}",
                dispatch_allowed=False,
            )
        run_id = request.args.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            return self._error(
                request,
                "MissionResumeError",
                "mission_resume requires a non-empty run_id",
                dispatch_allowed=False,
            )
        manifest = request.args.get("manifest")
        validation = self._mission_runner.validate(manifest)
        if not validation.valid or validation.mission is None:
            error = validation.report["errors"][0]
            return self._error(
                request,
                "MissionValidationError",
                f"{error['path']}: {error['message']}",
                validation=validation.report,
                dispatch_allowed=False,
            )
        try:
            result = self._mission_runner.resume(
                validation.mission,
                run_id=run_id,
                transport=request.transport,
            )
        except (MissionResumeError, MissionCheckpointError) as exc:
            details = (
                exc.to_dict()
                if hasattr(exc, "to_dict")
                else {"code": getattr(exc, "code", "resume_refused")}
            )
            return self._error(
                request,
                type(exc).__name__,
                str(exc),
                dispatch_allowed=False,
                resume=details,
            )
        return self._success(request, project_public_mission_receipt(result))

    def _mission_authority_probe(self, fresh: bool) -> Dict[str, Any]:
        errors: list[str] = []
        recoveries: list[Dict[str, Any]] = []
        children: Dict[str, Any] = {}
        for platform in _PLATFORMS:
            try:
                children[platform] = self._mission_child_authority(
                    platform,
                    fresh=fresh,
                    recoveries=recoveries,
                )
            except Exception as exc:
                errors.append(f"{platform}: {type(exc).__name__}: {exc}")
                children[platform] = {
                    "protocol": int(getattr(self._clients[platform], "protocol", 0)),
                    "transport": self._child_transport(platform),
                    "error": type(exc).__name__,
                }
        resources, resource_errors = self._mission_resource_authority()
        errors.extend(resource_errors)
        return {
            "ok": not errors,
            "protocol": self.protocol,
            "source": collect_runtime_provenance(protocol_version=self.protocol),
            "active_platform": self._active_platform,
            "children": children,
            "resources": resources,
            "recoveries": recoveries,
            "errors": errors,
        }

    def _mission_child_authority(
        self,
        platform: str,
        *,
        fresh: bool,
        recoveries: list[Dict[str, Any]],
    ) -> Dict[str, Any]:
        client = self._clients[platform]

        def _read(command: str, args: Optional[Dict[str, Any]] = None) -> Response:
            return client.process(
                Request(
                    command=command,
                    args=args or {},
                    id=self._receipt_id(
                        "mission-authority",
                        platform,
                        command,
                        str(time.time_ns()),
                    ),
                    transport=self._child_transport(platform),
                )
            )

        try:
            status_response = _read("status")
        except Exception:
            status_response = Response(
                ok=False,
                protocol=int(getattr(client, "protocol", 0)),
                error=ErrorPayload(type="TransportLost", message="child status failed"),
                transport=self._child_transport(platform),
            )
        if (not status_response.ok or bool(getattr(client, "closed", False))) and fresh:
            client = self._mission_recover_child(platform)
            recoveries.append(
                {
                    "platform": platform,
                    "type": "child_transport_recovered",
                }
            )
            status_response = client.process(
                Request(
                    command="status",
                    id=self._receipt_id(
                        "mission-authority",
                        platform,
                        "status-recovered",
                        str(time.time_ns()),
                    ),
                    transport=self._child_transport(platform),
                )
            )
        if not status_response.ok:
            error = status_response.error or ErrorPayload(
                type="Unknown",
                message=f"{platform} status failed",
            )
            raise RuntimeError(f"status failed: {error.type}: {error.message}")
        status = copy.deepcopy(status_response.result or {})

        windows_response = client.process(
            Request(
                command="windows",
                args={"desktop": True},
                id=self._receipt_id(
                    "mission-authority",
                    platform,
                    "windows",
                    str(time.time_ns()),
                ),
                transport=self._child_transport(platform),
            )
        )
        if not windows_response.ok:
            error = windows_response.error or ErrorPayload(
                type="Unknown",
                message=f"{platform} windows failed",
            )
            raise RuntimeError(f"windows failed: {error.type}: {error.message}")
        windows_result = windows_response.result or {}
        windows = [
            self._mission_window_identity(window)
            for window in windows_result.get("windows") or []
            if isinstance(window, Mapping)
        ]
        windows = [item for item in windows if item]
        windows.sort(
            key=lambda item: (
                str(item.get("window_id") or item.get("hwnd") or ""),
                str(item.get("launch_id") or item.get("activation_id") or ""),
            )
        )
        attachment = self._mission_window_identity(status.get("window"))
        if attachment is None and self._active_platform == platform:
            attachment = self._mission_rebind_attachment(
                platform,
                client,
                windows,
                recoveries,
            )
            if attachment is not None:
                refreshed = client.process(
                    Request(
                        command="status",
                        id=self._receipt_id(
                            "mission-authority",
                            platform,
                            "status-reattached",
                            str(time.time_ns()),
                        ),
                        transport=self._child_transport(platform),
                    )
                )
                if not refreshed.ok:
                    raise RuntimeError(
                        f"{platform} status failed after exact reattachment"
                    )
                status = copy.deepcopy(refreshed.result or {})
                attachment = (
                    self._mission_window_identity(status.get("window"))
                    or attachment
                )

        event_stream = status.get("event_stream")
        watcher_generation = None
        watcher_active = None
        watcher_state = None
        if isinstance(event_stream, Mapping):
            watcher_generation = event_stream.get("generation")
            watcher_active = event_stream.get("active")
            watcher_state = event_stream.get("status")
            native_watcher = event_stream.get("native_watcher")
            if isinstance(native_watcher, Mapping):
                watcher_generation = native_watcher.get(
                    "generation",
                    watcher_generation,
                )
                binding = native_watcher.get("session_binding")
                if watcher_generation is None and isinstance(binding, Mapping):
                    watcher_generation = binding.get("generation")
                watcher_active = native_watcher.get("active", watcher_active)
                watcher_state = native_watcher.get("state", watcher_state)
        runtime_provenance = status.get("runtime_provenance")
        if not isinstance(runtime_provenance, Mapping):
            runtime_provenance = {
                "protocol": int(getattr(client, "protocol", 0)),
                "verified": False,
            }
        return {
            "protocol": int(getattr(client, "protocol", 0)),
            "transport": self._child_transport(platform),
            "session_generation": status.get(
                "session_generation",
                f"client-instance:{id(client)}",
            ),
            "watcher_generation": watcher_generation,
            "watcher_active": watcher_active,
            "watcher_state": watcher_state,
            "runtime_provenance": self._mission_private_runtime(runtime_provenance),
            "attachment": attachment,
            "windows": windows,
        }

    def _mission_rebind_attachment(
        self,
        platform: str,
        client: DesktopClient,
        windows: Sequence[Mapping[str, Any]],
        recoveries: list[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        args = self._active_attach_args.get(platform)
        if not isinstance(args, Mapping):
            return None
        key = "window_id" if platform == "wslg" else "hwnd"
        requested = args.get(key)
        matches = [
            item
            for item in windows
            if requested is not None and str(item.get(key)) == str(requested)
        ]
        previous = self._active_attach_identity.get(platform) or {}
        if len(matches) == 1 and any(
            previous.get(field) is not None
            and matches[0].get(field) != previous.get(field)
            for field in (
                "pid",
                "window_pid",
                "launch_id",
                "activation_id",
                "title_sha256",
            )
        ):
            matches = []
        recovery_type = "exact_attachment_reestablished"
        if len(matches) != 1:
            previous = self._active_attach_identity.get(platform) or {}
            relation_key = next(
                (
                    candidate
                    for candidate in ("launch_id", "activation_id")
                    if previous.get(candidate)
                ),
                None,
            )
            if relation_key is None:
                return None
            identity = previous[relation_key]
            matches = [
                item
                for item in windows
                if item.get(relation_key) == identity
                and (
                    item.get("owned") is True
                    if relation_key == "launch_id"
                    else item.get("created_by_activation") is True
                )
            ]
            if len(matches) != 1:
                return None
            recovery_type = "lifecycle_window_rebound"
        target = matches[0]
        rebound_args = copy.deepcopy(dict(args))
        rebound_args[key] = str(target[key])
        rebound_args["observe"] = False
        response = client.process(
            Request(
                command="attach",
                args=rebound_args,
                id=self._receipt_id(
                    "mission-reattach",
                    platform,
                    str(target[key]),
                ),
                transport=self._child_transport(platform),
            )
        )
        if not response.ok or (response.result or {}).get("attached") is not True:
            return None
        result = response.result or {}
        rebound = self._mission_window_identity(result.get("window")) or dict(target)
        self._active_attach_args[platform] = rebound_args
        self._active_attach_identity[platform] = copy.deepcopy(rebound)
        recoveries.append(
            {
                "platform": platform,
                "type": recovery_type,
                "attachment": copy.deepcopy(rebound),
            }
        )
        return rebound


    def _mission_recover_child(self, platform: str) -> DesktopClient:
        factory = self._child_recovery.get(platform)
        if factory is None:
            raise RuntimeError(f"no bounded recovery factory is registered for {platform}")
        old = self._clients[platform]
        replacement = factory()
        try:
            capabilities = replacement.hello(self.protocol)
            if capabilities.protocol_version != self.protocol:
                raise RuntimeError(
                    f"{platform} recovery protocol changed to "
                    f"{capabilities.protocol_version}"
                )
            required = {"status", "windows", "history"}
            missing = sorted(required - set(capabilities.commands))
            if missing:
                raise RuntimeError(
                    f"{platform} recovery child lacks commands {missing}"
                )
        except Exception:
            replacement.close()
            raise
        self._clients[platform] = replacement
        self._commands = self._public_commands(
            self._clients["wslg"].commands,
            self._clients["windows"].commands,
        )
        try:
            old.close()
        except Exception:
            pass
        return replacement

    def _mission_reconcile_request(
        self,
        platform: str,
        request_id: str,
    ) -> Mapping[str, Any]:
        if platform not in _PLATFORMS:
            return {
                "status": "unavailable",
                "found": False,
                "certainty": "unknown",
            }
        response = self._clients[platform].process(
            Request(
                command="history",
                args={
                    "query": "request_status",
                    "request_id": request_id,
                },
                id=self._receipt_id(
                    "mission-reconcile",
                    platform,
                    request_id,
                ),
                transport=self._child_transport(platform),
            )
        )
        if not response.ok:
            error = response.error or ErrorPayload(
                type="Unknown",
                message="child journal reconciliation failed",
            )
            return {
                "status": "error",
                "found": False,
                "certainty": "unknown",
                "error": error.to_dict(),
            }
        result = response.result or {}
        request_boundary = result.get("request")
        if not isinstance(request_boundary, Mapping):
            return {
                "status": "invalid",
                "found": False,
                "certainty": "unknown",
            }
        return copy.deepcopy(dict(request_boundary))

    def _mission_child_request_identity(
        self,
        request: Request,
    ) -> Optional[Dict[str, Any]]:
        """The identity of the one child request this router forwards for a
        mission step's ``request``, as that child journals it: platform,
        command, and the RunJournal digest (``command_request_digest``) of
        the request after this router's route and the child adapter's own
        normalization (its ``forwarded_request``, when it has one).

        ``None`` when that request is not a function of ``request`` alone,
        or when the router or the adapter would refuse it before any child
        sees it: reconciliation then has nothing to bind journal evidence
        to, and the step stays uncertain."""
        forwarded = self._mission_forwarded_request(request)
        if forwarded is None:
            return None
        platform, child_request = forwarded
        normalize = getattr(self._clients[platform], "forwarded_request", None)
        if callable(normalize):
            normalized = normalize(child_request)
            if not isinstance(normalized, Request):
                return None
            child_request = normalized
        return {
            "platform": platform,
            "command": child_request.command,
            "request_sha256": command_request_digest(
                child_request.command,
                child_request.args,
            ),
        }

    def _mission_forwarded_request(
        self,
        request: Request,
    ) -> Optional[Tuple[str, Request]]:
        """The child request ``_process`` forwards for a platform-addressed
        mission step, built as its route builds it; ``None`` for a route
        whose forwarded request is not a function of the step's request:

        - ``brief`` with ``navigation`` and workspace ``find`` fan out with a
          per-lane deadline (and read budget) taken from the clock; a durable
          step on either route is settled by its completion record instead
          (``_serve_composite``), when one was committed;
        - ``navigation_route`` forwards ``brief``, ``find`` and ``windows``
          under the step's one id;
        - router-owned and lifecycle commands never reach a child as a step.

        ``attach``, Windows ``applications``/``activate`` and every targeted
        command forward the step's own arguments less ``platform``, with
        ``_windows_lifecycle``'s application-query projection and artifact
        resolution. Mirrors the routing in ``_process``."""
        platform = request.args.get("platform")
        if platform not in _PLATFORMS:
            return None
        command = request.command
        if (
            command in _ROUTER_COMMANDS
            or command in {"hello", "status", "close", "windows", "navigation_route"}
            or (command == "brief" and "navigation" in request.args)
            or (command == "find" and request.args.get("scope") == "workspace")
        ):
            return None
        args = {
            key: value for key, value in request.args.items() if key != "platform"
        }
        if command in _MISSION_DETACHED_CHILD_COMMANDS and platform == "windows":
            if command == "applications" and args.get("query") is not None:
                args = {"limit": 400}
            elif command == "activate":
                resolved = self._resolve_activation_artifact(request, args)
                if isinstance(resolved, Response):
                    return None
                args = resolved[0]
        return platform, self._child_request(request, args=args, platform=platform)

    def _mission_resource_authority(
        self,
    ) -> tuple[Dict[str, Any], list[str]]:
        errors: list[str] = []
        transfers: Dict[str, Any] = {}
        for delivery_id, record in sorted(self._file_transfers.items()):
            try:
                current = inspect_transferred_file(record)
            except (TypeError, ValueError) as exc:
                errors.append(f"transfer {delivery_id}: {type(exc).__name__}")
                current = {"status": "error", "error": type(exc).__name__}
            transfers[delivery_id] = self._mission_stable_resource(current)

        artifacts: Dict[str, Any] = {}
        for artifact_id in sorted(self._artifacts):
            current = self._reinspect_artifact(artifact_id)
            if isinstance(current, SharedArtifactError):
                errors.append(f"artifact {artifact_id}: {current.code}")
                artifacts[artifact_id] = {
                    "status": "error",
                    "reason": current.code,
                }
            else:
                artifacts[artifact_id] = self._mission_stable_resource(current)

        clipboards: Dict[str, Any] = {}
        for delivery_id, record in sorted(self._clipboard_deliveries.items()):
            receipt = record.get("receipt") or {}
            platform = receipt.get("platform")
            try:
                current = self._clipboard_bridge.read(str(platform))
                current_meta = current.metadata()
            except (TypeError, ValueError) as exc:
                errors.append(f"clipboard {delivery_id}: {type(exc).__name__}")
                current_meta = {"format": "error"}
            clipboards[delivery_id] = {
                "platform": platform,
                "content": copy.deepcopy(receipt.get("content") or {}),
                "previous": copy.deepcopy(receipt.get("previous") or {}),
                "current": current_meta,
                "restored": bool(record.get("restored")),
                "rollback_authority_retained": "previous" in record,
            }

        correlations = {
            correlation_id: self._mission_stable_resource(record)
            for correlation_id, record in sorted(self._correlations.items())
        }
        return (
            {
                "transfers": transfers,
                "artifacts": artifacts,
                "clipboards": clipboards,
                "correlations": correlations,
            },
            errors,
        )

    @classmethod
    def _mission_private_runtime(cls, value: Any) -> Any:
        path_keys = {
            "app_root",
            "project_root",
            "source_root",
            "install_root",
            "executable_path",
            "install_receipt",
        }
        if value is None or isinstance(value, (bool, int, float, str)):
            return copy.deepcopy(value)
        if isinstance(value, Mapping):
            projected: Dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    continue
                if key in path_keys and isinstance(item, str):
                    projected[f"{key}_sha256"] = hashlib.sha256(
                        item.encode("utf-8")
                    ).hexdigest()
                else:
                    projected[key] = cls._mission_private_runtime(item)
            return projected
        if isinstance(value, (list, tuple)):
            return [cls._mission_private_runtime(item) for item in value]
        return None

    @classmethod
    def _mission_stable_resource(cls, value: Any) -> Any:
        allowed = {
            "status",
            "verified",
            "current_matches_delivery",
            "restored",
            "platform",
            "source_platform",
            "destination_platform",
            "delivery_id",
            "artifact_id",
            "correlation_id",
            "sha256",
            "expected_sha256",
            "bytes",
            "expected_bytes",
            "size",
            "mtime_ns",
            "source_path",
            "destination_path",
            "wsl_path",
            "windows_path",
            "destination_identity",
            "expected_destination_identity",
            "device",
            "inode",
            "file_id",
            "volume_serial",
            "window_id",
            "hwnd",
            "frame_sha256",
            "topology_fingerprint",
            "display_generation",
            "reason",
            "rollback_authority_retained",
            "run_owned",
            "removed",
            "foreground_restored",
            "remaining_process_ids",
        }
        if value is None or isinstance(value, (bool, int, float, str)):
            return copy.deepcopy(value)
        if isinstance(value, Mapping):
            projected: Dict[str, Any] = {}
            path_keys = {"source_path", "destination_path", "wsl_path", "windows_path"}
            for key, item in value.items():
                if not isinstance(key, str) or key not in allowed:
                    continue
                if key in path_keys and isinstance(item, str):
                    projected[f"{key}_sha256"] = hashlib.sha256(
                        item.encode("utf-8")
                    ).hexdigest()
                else:
                    projected[key] = cls._mission_stable_resource(item)
            return projected
        if isinstance(value, (list, tuple)):
            return [cls._mission_stable_resource(item) for item in value]
        return None

    @classmethod
    def _mission_window_identity(cls, value: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(value, Mapping):
            return None
        keys = (
            "platform",
            "window_id",
            "hwnd",
            "handle",
            "pid",
            "launch_pid",
            "agent_pid",
            "window_pid",
            "atspi_pid",
            "launch_id",
            "activation_id",
            "lifecycle",
            "created_by_activation",
            "owned",
            "generation",
            "window_generation",
            "topology_fingerprint",
        )
        identity = {
            key: copy.deepcopy(value[key])
            for key in keys
            if key in value and value[key] is not None
        }
        attach = value.get("attach")
        if isinstance(attach, Mapping):
            identity["attach"] = {
                key: copy.deepcopy(item)
                for key, item in attach.items()
                if key in {"platform", "window_id", "hwnd", "title", "pid", "atspi_root", "atspi_path"} and item is not None
            }
        title = value.get("title")
        if isinstance(title, str) and title:
            identity["title_sha256"] = hashlib.sha256(
                title.encode("utf-8")
            ).hexdigest()
        return identity or None

    def _process_hello(self, request: Request) -> Response:
        try:
            caps = self.hello(request.client_protocol)
        except FederationHandshakeError as exc:
            return self._error(
                request,
                type(exc).__name__,
                str(exc),
                platform=exc.platform,
            )
        compat = "undeclared"
        warning = None
        if request.client_protocol is not None:
            compat = "ok"
            if request.client_protocol > caps.protocol_version:
                compat = "newer_than_server"
                warning = (
                    f"client protocol {request.client_protocol} is newer than "
                    f"server protocol {caps.protocol_version}; newer commands "
                    "will fail as unknown"
                )
        result: Dict[str, Any] = {
            "status": "ok",
            "protocol": caps.protocol_version,
            "min_client_protocol": caps.min_client_protocol,
            "commands": list(caps.commands),
            "client_protocol": request.client_protocol,
            "compat": compat,
            "platforms": list(_PLATFORMS),
            "federated_session": True,
        }
        if warning:
            result["warning"] = warning
        return self._success(request, result)

    def _windows(self, request: Request) -> Response:
        combined = []
        counts: Dict[str, int] = {}
        errors: Dict[str, Dict[str, Any]] = {}
        for platform in _PLATFORMS:
            child_request = self._child_request(
                request,
                args={
                    key: value
                    for key, value in request.args.items()
                    if key != "platform"
                }
                | {"desktop": True},
                platform=platform,
            )
            qualified, error = self._inventory_rows(platform, child_request, request)
            if error is not None:
                errors[platform] = error.to_dict()
            combined.extend(qualified)
            counts[platform] = len(qualified)
        combined = self._rank_inventory(combined)
        self._inventory_titles = {
            (str(row["platform"]), identity): str(row["title"])
            for row in combined
            if row.get("platform") in _PLATFORMS
            and (identity := self._attach_identity(str(row["platform"]), row.get("attach") or row)) is not None
            and isinstance(row.get("title"), str)
        }
        self._inventory_served = True

        if errors:
            return self._error(
                request,
                "FederationInventoryFailed",
                "federated window inventory failed on one or more platforms",
                platform_errors=errors,
                available_windows=combined,
                counts=counts,
            )
        return self._success(
            request,
            {
                "status": "ok",
                "windows": combined,
                "count": len(combined),
                "counts": counts,
                "scope": "federated_desktop",
                "active_platform": self._active_platform,
                "federated_session": True,
                "next": {
                    "command": "find",
                    "scope": "workspace",
                    "fresh": True,
                    "reason": (
                        "Default when the task names a workspace or control "
                        "rather than both an exact platform and exact native "
                        "window title; a fresh workspace find searches every "
                        "candidate window and returns the exact attach."
                    ),
                    "conditional_attach": {
                        "when": (
                            "the task explicitly names both an exact platform "
                            "and an exact native window title"
                        ),
                        "choose": "windows[].attach",
                        "arguments": (
                            "Pass the selected value unchanged plus `title` - "
                            "the exact native title the task names, unchanged - "
                            "and your own explicit `mode`. Without a prior find "
                            "naming this row as next, an attach without that "
                            "title is refused as a guess."
                        ),
                    },
                    "implicit_inventory_guess": "forbidden",
                },
            },
        )

    def _inventory_rows(
        self, platform: str, child_request: Request, public_request: Request
    ) -> tuple[list[Dict[str, Any]], ErrorPayload | None]:
        """One lane's inventory rows, qualified for this router, and the failure they came with.

        A child whose registry read failed still answers with the rows its X server listed (status "partial");
        they are returned beside the failure, which keeps a caller from reading them as the whole desktop.
        """
        response = self._dispatch(platform, child_request, public_request)
        error: ErrorPayload | None = None
        if response.ok:
            rows = (response.result or {}).get("windows")
        else:
            error = response.error or ErrorPayload(type="Unknown", message=f"{platform} inventory failed")
            details = error.details if isinstance(error.details, Mapping) else {}
            rows = details.get("windows") if details.get("status") == "partial" else None
        return [self._qualify_window(item, platform) for item in rows or [] if isinstance(item, dict)], error

    def _desktop_rows(
        self, platform: str, request: Request
    ) -> tuple[list[Dict[str, Any]], ErrorPayload | None]:
        """One lane's desktop rows read now, for a decision about ``request``; no router state changes.

        The read carries its own id, derived from the request's: a child journals a request under its id, and a
        mission step's attach is reconciled from the one request its child journalled under the step's id.
        """
        return self._inventory_rows(
            platform,
            Request(
                command="windows",
                args={"desktop": True},
                id=self._receipt_id("mirror-admission", platform, str(request.id)),
                client_protocol=request.client_protocol,
                deadline_mono=request.deadline_mono,
                transport=self._child_transport(platform),
            ),
            request,
        )

    def _attach(self, request: Request, *, mission_dispatched: bool) -> Response:
        args = dict(request.args)
        platform = args.pop("platform", None)
        refusal, task_bound_title = self._attach_gate(
            request, platform, args, mission_dispatched=mission_dispatched, native_read=True
        )
        if refusal is not None:
            return refusal
        identity_field = self._attach_identity_field(platform, args)
        identity = args.get(identity_field)
        selector_identity = self._attach_identity(platform, args)

        # Keep uncertain switches fail-closed, but restore the previous route
        # when the child explicitly confirms transactional binding rollback.
        previous_platform = self._active_platform
        self._active_platform = None
        child_request = self._child_request(
            request,
            args=args,
            platform=platform,
        )
        response = self._dispatch(platform, child_request, request)
        if response.ok and (response.result or {}).get("attached") is True:
            self._active_platform = platform
            result = dict(response.result or {})
            result["active_platform"] = platform
            result["next"] = {
                "command": "brief",
                "arguments": {
                    "navigation": {
                        "fresh": False,
                        "max_bytes": 16_384,
                        "max_items": 64,
                        "max_fresh_probes": 0,
                        "deadline_ms": 2_000,
                    }
                },
                "reason": (
                    "Attachment proves native identity only; read the "
                    "workspace, blocker, cleanup, and latest causal state "
                    "before reporting orientation."
                ),
            }
            if task_bound_title is not None:
                result["task_bound_title"] = task_bound_title
                self._absent_searched.clear()
            self._active_attach_args[platform] = copy.deepcopy(args)
            identity = self._mission_window_identity(result.get("window"))
            if identity is not None:
                self._active_attach_identity[platform] = identity
            if selector_identity is not None:
                window_info = result.get("window")
                owner_pid = self._positive_pid(
                    window_info.get("pid")
                    if isinstance(window_info, Mapping)
                    else None
                )
                if owner_pid is not None:
                    self._attached_windows[(platform, selector_identity)] = {
                        "pid": str(owner_pid),
                    }
            return self._success(request, result)
        failure = response.error.details if response.error is not None else response.result
        if (
            platform == "windows"
            and isinstance(failure, Mapping)
            and failure.get("error") == "mirror_window_refused"
        ):
            # M2: the Windows lane refused a WSLg RAIL mirror where its own selection resolved - a title or
            # foreground selection this router cannot classify, or a handle that became a mirror after the
            # admission read. It adopted nothing, so the route this request found is still the route.
            self._active_platform = previous_platform
            return self._mirror_refusal(
                request,
                hwnd=failure.get("window_id"),
                mirror_of=self._mirror_link(request, failure.get("title")),
                child=failure,
            )
        if isinstance(failure, Mapping) and failure.get("binding_preserved") is True:
            self._active_platform = previous_platform
            failure["active_platform"] = previous_platform
        if isinstance(failure, Mapping) and selector_identity is not None:
            self._recover_renamed_attach(
                platform,
                identity_field,
                identity,
                selector_identity,
                failure,
                mode=request.args.get("mode"),
            )
        if isinstance(failure, dict):
            self._qualify_attach_correction(platform, failure)
        return response

    @staticmethod
    def _attach_identity_field(platform: str, args: Mapping[str, Any]) -> str:
        if platform == "wslg":
            return "window_id" if "window_id" in args else "title"
        return "hwnd"

    def _attach_gate(
        self,
        request: Request,
        platform: Any,
        args: Mapping[str, Any],
        *,
        mission_dispatched: bool,
        native_read: bool,
    ) -> tuple[Response | None, str | None]:
        """This router's own admission of one federated attach, before any
        child sees it: the platform namespace, a WSLg mirror's Windows host,
        a window a verified-absent find already searched, and the
        cold-selection gate. It changes no router state, so it answers alike
        for a request about to be dispatched and for a correction about to
        be advertised as a replay. Returns the refusal (``None`` when
        admitted) and the task-bound title an admitted request carries.

        ``native_read`` is true on the dispatch path: the Windows lane is
        asked what the named hwnd is now (``_mirror_admission``). The
        correction qualifier judges on router state alone and leaves that
        read to the replay itself.

        ``mission_dispatched`` is true only on the path
        ``_dispatch_mission_request`` opens for this router's own mission
        runner. It exempts the request from the cold-selection clause
        and from nothing else; nothing in ``request`` can set it."""
        if platform not in _PLATFORMS:
            return self._error(
                request,
                "ValueError",
                "federated attach requires platform 'wslg' or 'windows'",
                requested_platform=platform,
            ), None
        if platform == "wslg" and "hwnd" in args:
            return self._error(
                request,
                "ValueError",
                "WSLg attach refuses a Windows hwnd",
                platform=platform,
                hwnd=str(args.get("hwnd")),
            ), None
        if platform == "windows" and "window_id" in args:
            return self._error(
                request,
                "ValueError",
                "Windows attach refuses a WSLg window_id",
                platform=platform,
                window_id=str(args.get("window_id")),
            ), None
        if platform == "windows" and native_read:
            mirror_refusal = self._mirror_admission(request, args)
            if mirror_refusal is not None:
                return mirror_refusal, None
        identity_field = self._attach_identity_field(platform, args)
        identity = args.get(identity_field)
        selector_identity = self._attach_identity(platform, args)
        searched_key = (
            (platform, selector_identity) if selector_identity is not None else None
        )
        task_bound_title: str | None = None
        if searched_key is not None:
            retained_title = self._inventory_titles.get(searched_key)
            asserted_title = args.get("title")
            title_bound = (
                isinstance(asserted_title, str)
                and retained_title is not None
                and asserted_title == retained_title
            )
            if searched_key in self._absent_searched and not title_bound:
                missed = self._absent_searched[searched_key]
                return self._error(
                    request,
                    "SearchedWindowRefused",
                    "a verified-absent fresh workspace find already searched "
                    "this exact window for the requested control; attaching "
                    "to it now is an inventory guess. Report the task as not "
                    "resolvable, or find again with the exact text the task "
                    "names. Attach here only if the task itself names this "
                    "exact platform and native window title: pass that title "
                    "unchanged as `title` beside the selector.",
                    platform=platform,
                    **{identity_field: str(identity)},
                    retained_title=retained_title,
                    searched_queries=copy.deepcopy(missed),
                    postcondition={
                        "completion_blocker": "searched_window_no_match",
                        "continuation_available": False,
                    },
                ), None
            # After an inventory, a row no find has vouched for is
            # a guess unless the task names its exact native title. A W7
            # mission step is exempt by design: this router's own runner
            # dispatches it from a manifest it validated, under a receipted
            # budget. That is known from the call alone - the request's
            # `mission-request:` id is correlation, and any caller can
            # write it.
            if (
                self._inventory_served
                and searched_key not in self._find_vouched
                and not title_bound
                and not mission_dispatched
            ):
                # Guidance, not a continuation: the find to run needs the
                # query only the task can supply (`continuation_contract`).
                cold_next = {
                    "command": "find",
                    "scope": "workspace",
                    "fresh": True,
                    "reason": (
                        "A fresh workspace find searches every candidate "
                        "window and returns the exact attach as next."
                    ),
                }
                return self._error(
                    request,
                    "ColdAttachRefused",
                    "no find has returned this window as its next; attaching "
                    "to it from the inventory alone is a guess. Run a fresh "
                    "workspace find for the control the task names and follow "
                    "its next. Attach here directly only if the task itself "
                    "names this exact platform and native window title: pass "
                    "that title unchanged as `title` beside the selector.",
                    platform=platform,
                    **{identity_field: str(identity)},
                    retained_title=retained_title,
                    next=cold_next,
                    postcondition={
                        "completion_blocker": "cold_attach_unvouched",
                        "continuation_available": is_executable_continuation(cold_next),
                    },
                ), None
            if title_bound:
                task_bound_title = asserted_title
        return None, task_bound_title

    def _mirror_admission(self, request: Request, args: Mapping[str, Any]) -> Response | None:
        """Refuse a Windows attach whose ``hwnd`` is a WSLg RAIL mirror, from the Windows lane's reading of it now.

        The lane derives each row's ``kind`` from the window's Win32 class. The read is made for this request:
        the kinds an earlier ``windows`` inventory listed are not consulted, so a session that listed nothing
        refuses a mirror exactly as one that listed it does, and a handle that has since become another window is
        judged as what it is. A read that fails refuses the attach: nothing is dispatched for a
        window this router could not classify, and no earlier inventory stands in for the read. An ``hwnd`` the
        lane does not list is left to the child, which answers for a window that is not there; so is a request
        that names no ``hwnd``, whose selection only the child resolves (``_attach`` relays its refusal).
        """
        hwnd = args.get("hwnd")
        if hwnd is None:
            return None
        rows, error = self._desktop_rows("windows", request)
        if error is not None:
            return self._error(
                request,
                error.type,
                error.message,
                **{
                    **dict(error.details or {}),
                    "platform": "windows",
                    "hwnd": str(hwnd),
                    "refused_at": "mirror_admission",
                    "attach_dispatched": False,
                },
            )
        row = next((row for row in rows if row.get("hwnd") == str(hwnd)), None)
        if row is None or row.get("kind") != "wslg_mirror":
            return None
        return self._mirror_refusal(request, hwnd=hwnd, mirror_of=self._mirror_link(request, row.get("title")))

    def _mirror_link(self, request: Request, title: Any) -> Dict[str, Any] | None:
        """The WSLg attach for the Linux window a mirror titled ``title`` presents, when the WSLg lane lists
        exactly one window carrying its inner title now; ``None`` when that identity is not established."""
        rows, _failure = self._desktop_rows("wslg", request)
        mirror: Dict[str, Any] = {"platform": "windows", "kind": "wslg_mirror", "title": title}
        self._rank_inventory([*rows, mirror])
        mirror_of = mirror.get("mirror_of")
        return dict(mirror_of) if isinstance(mirror_of, Mapping) else None

    def _mirror_refusal(
        self,
        request: Request,
        *,
        hwnd: Any,
        mirror_of: Any,
        child: Mapping[str, Any] | None = None,
    ) -> Response:
        """The W-5 refusal of a request that would attach the Windows lane to a WSLg RAIL mirror.

        ``next`` is the WSLg attach for the same window where ``mirror_of`` establishes it, with the mode the
        request carried; otherwise the inventory, because no Linux window is identified. ``child`` is the Windows
        lane's own refusal when the request reached it: its receipt says what that lane did.
        """
        mirror_next: Dict[str, Any]
        if isinstance(mirror_of, Mapping):
            mirror_arguments = copy.deepcopy(dict(mirror_of))
            incoming_mode = request.args.get("mode")
            if incoming_mode is not None:
                mirror_arguments["mode"] = incoming_mode
            mirror_next = {
                "command": "attach",
                "arguments": mirror_arguments,
                "reason": (
                    "Exact WSLg attach for the same window, linked by title "
                    "in the inventory read for this refusal."
                ),
            }
        else:
            mirror_next = {
                "command": "windows",
                "reason": (
                    "No single WSLg window carries this mirror's title now, "
                    "so the Linux window it presents is not identified here. "
                    "List windows and attach the wslg row the task names."
                ),
            }
        receipt = {
            key: copy.deepcopy(child[key])
            for key in ("authorization", "binding_preserved", "dispatched", "execution")
            if child is not None and key in child
        }
        return self._error(
            request,
            "MirrorWindowRefused",
            "this Windows hwnd is the WSLg RemoteApp host of a Linux "
            "window; it exposes no application content on the Windows "
            "lane. Attach on the wslg lane instead.",
            platform="windows",
            hwnd=str(hwnd),
            kind="wslg_mirror",
            outcome="not_applied",
            next=mirror_next,
            **receipt,
        )

    def _qualify_attach_correction(self, platform: str, failure: Dict[str, Any]) -> None:
        """Qualify a child's attach correction at this router's boundary.

        A child that could not attach may propose the corrected request as
        an attach ``next`` (``session_dispatch``'s wrapped-attach correction:
        the caller's own request with the wrapped selector at the top
        level). It is built from the child request, so it lacks the
        ``platform`` this router consumed to route it, and it exposes a
        window identity this router's selection gate never examined - the
        wrapper hid it. Replayed here as it stands, the first is refused
        ``federated attach requires platform`` and the second may be refused
        ``ColdAttachRefused``.

        So the correction is qualified before it is advertised. The caller's
        own ``platform`` is restored: the routing context it named on this
        very request, never a value chosen here (a platform the wrapped
        selector itself names is kept, as the child's flattening keeps it).
        Then the request goes through this router's own admission as the
        caller's replay. One the gate would refuse stays the complete request
        it is but names what it lacks in ``requires`` -
        ``task_bound_selection`` when no find has vouched for that window and
        no task-named title came with it, ``platform`` when the selector
        belongs to another lane - so the continuation predicate keeps it
        guidance. Nothing here supplies a title, a find voucher or a mode."""
        correction = failure.get("next")
        if (
            not isinstance(correction, Mapping)
            or correction.get("command") != "attach"
            or "choose" in correction
            or not isinstance(correction.get("arguments"), Mapping)
        ):
            return
        arguments: Dict[str, Any] = dict(cast(Mapping[str, Any], correction["arguments"]))
        arguments.setdefault("platform", platform)
        replay: Dict[str, Any] = dict(arguments)
        # Judged as the caller's replay, which is never a mission step - even
        # when the refused attach was one.
        refusal, _title = self._attach_gate(
            Request(command="attach", args=dict(arguments)),
            replay.pop("platform"),
            replay,
            mission_dispatched=False,
            native_read=False,
        )
        qualified: Dict[str, Any] = {**correction, "arguments": arguments}
        if refusal is not None and refusal.error is not None:
            qualified["requires"] = [
                "task_bound_selection"
                if refusal.error.type in {"ColdAttachRefused", "SearchedWindowRefused"}
                else "platform"
            ]
            qualified["reason"] = (
                f"{correction.get('reason') or ''} As it stands this router "
                f"refuses that attach ({refusal.error.type}): "
                f"{refusal.error.message}"
            ).strip()
        failure["next"] = qualified
        existing = failure.get("postcondition")
        failure["postcondition"] = {
            **(dict(existing) if isinstance(existing, Mapping) else {}),
            **continuation_facts(qualified),
        }

    @staticmethod
    def _positive_pid(value: Any) -> Optional[int]:
        """Return a strict positive-integer pid, else ``None``."""
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value if value > 0 else None
        if isinstance(value, str):
            digits = value.strip()
            if digits.isdigit():
                parsed = int(digits)
                return parsed if parsed > 0 else None
        return None

    def _recover_renamed_attach(
        self,
        platform: str,
        identity_field: str,
        identity: Any,
        selector_identity: str,
        failure: Mapping[str, Any],
        *,
        mode: Any = None,
    ) -> None:
        """Reconcile a stale-title attach refusal with continuity evidence.

        The child refuses an attach whose explicit title no longer matches
        the renamed native window and advertises ``candidates[].attach``
        that this router's own cold-attach gate would refuse on replay.
        Only when the failed switch preserved the prior binding, the
        echoed window id is the attempted one, this session attached to
        that exact window before, and exactly one candidate reports the
        same identity with a positive matching pid, is the rename
        evidenced: the advertisement becomes the complete corrected-title
        replay. Every other case sets ``next`` to ``None`` with a
        ``renamed_window_continuity_unproven`` postcondition instead of
        promising an inadmissible continuation. Pid equality cannot
        distinguish a recycled native handle from a rename; it is
        necessary evidence, never sufficient.
        """
        next_op = failure.get("next")
        request_info = failure.get("request")
        selector = (
            request_info.get("selector")
            if isinstance(request_info, Mapping)
            else None
        )
        if (
            failure.get("error") != "window_not_found"
            or not isinstance(next_op, Mapping)
            or next_op.get("command") != "attach"
            or next_op.get("choose") != "candidates[].attach"
            or not isinstance(request_info, Mapping)
            or request_info.get("window_id") is None
            or not isinstance(selector, Mapping)
            or (
                selector.get("title") is None
                and selector.get("title_re") is None
            )
        ):
            return
        rows = failure.get("candidates")
        matches: list[Mapping[str, Any]] = []
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                row_attach = row.get("attach")
                if not isinstance(row_attach, Mapping):
                    row_attach = row
                if (
                    self._attach_identity(platform, row_attach)
                    == selector_identity
                ):
                    matches.append(row)
        history = self._attached_windows.get((platform, selector_identity))
        binding_preserved = failure.get("binding_preserved") is True
        echo_matches = str(request_info.get("window_id")) == selector_identity
        corrected_title: str | None = None
        if (
            identity is not None
            and binding_preserved
            and echo_matches
            and isinstance(history, Mapping)
            and len(matches) == 1
        ):
            row = matches[0]
            pid = self._positive_pid(row.get("pid"))
            recorded_pid = self._positive_pid(history.get("pid"))
            title = row.get("title")
            if (
                isinstance(title, str)
                and title
                and pid is not None
                and recorded_pid is not None
                and pid == recorded_pid
            ):
                corrected_title = title
        if corrected_title is not None:
            key = (platform, selector_identity)
            self._find_vouched.add(key)
            self._inventory_titles[key] = corrected_title
            corrected_arguments: Dict[str, Any] = {
                "platform": platform,
                identity_field: identity,
                "title": corrected_title,
            }
            if mode is not None:
                corrected_arguments["mode"] = mode
            failure["next"] = {
                "command": "attach",
                "arguments": corrected_arguments,
                "reason": (
                    "This session attached to this exact native window "
                    "before and the refusal is only about its stale "
                    "title; exactly one candidate reports the same window "
                    "identity with the same owning pid and the current "
                    "title. Replay this exact attach."
                ),
            }
            # An exact replay only when the refused request carried the mode
            # it is replayed with; otherwise the caller adds its own.
            failure["postcondition"] = continuation_facts(failure["next"])
            return
        failure["next"] = None
        failure["postcondition"] = {
            "completion_blocker": "renamed_window_continuity_unproven",
            "continuation_available": False,
            "missing_semantic_evidence": (
                "no session attach of this exact native window matches one "
                "candidate row by window identity and owning pid, or the "
                "failed switch could not preserve the prior binding; no "
                "executable continuation exists here"
            ),
        }

    def _windows_lifecycle(self, request: Request) -> Response:
        """Route detached Windows inventory/activation without an implicit switch."""

        args = dict(request.args)
        requested_platform = args.pop("platform", None)
        if requested_platform != "windows":
            return self._error(
                request,
                "ValueError",
                "Windows lifecycle command requires platform 'windows'",
                requested_platform=requested_platform,
            )
        application_query = (
            args.get("query")
            if request.command == "applications"
            else None
        )
        application_limit = int(args.get("limit", 400))
        if application_query is not None:
            args = {"limit": 400}
        artifact_id: str | None = None
        if request.command == "activate":
            resolved = self._resolve_activation_artifact(request, args)
            if isinstance(resolved, Response):
                return resolved
            args, artifact_id = resolved
        child_request = self._child_request(
            request,
            args=args,
            platform="windows",
        )
        response = self._dispatch("windows", child_request, request)
        if response.ok and request.command == "applications":
            result = dict(response.result or {})
            applications: list[dict[str, Any]] = []
            for raw in result.get("applications") or []:
                if not isinstance(raw, Mapping):
                    continue
                item = copy.deepcopy(dict(raw))
                activate = item.get("activate")
                if not isinstance(activate, Mapping):
                    generation = result.get("inventory_generation")
                    if (
                        item.get("kind") == "aumid"
                        and isinstance(item.get("app_user_model_id"), str)
                        and isinstance(
                            item.get("package_identity_fingerprint"),
                            str,
                        )
                        and isinstance(generation, int)
                        and not isinstance(generation, bool)
                    ):
                        target = {
                            "kind": "aumid",
                            "app_user_model_id": item[
                                "app_user_model_id"
                            ],
                            "package_identity_fingerprint": item[
                                "package_identity_fingerprint"
                            ],
                            "inventory_generation": generation,
                        }
                        item["target"] = target
                        activate = {"target": copy.deepcopy(target)}
                if isinstance(activate, Mapping):
                    item["activate"] = {
                        "platform": "windows",
                        **copy.deepcopy(dict(activate)),
                    }
                applications.append(item)
            if isinstance(application_query, str) and application_query.strip():
                needle = application_query.strip().casefold()
                matches = [
                    item
                    for item in applications
                    if any(
                        needle
                        in str(item.get(field) or "").casefold()
                        for field in (
                            "display_name",
                            "app_user_model_id",
                            "application_id",
                            "executable",
                        )
                    )
                ]
                associations = result.get("shell_associations")
                result.update(
                    {
                        "applications": matches[:application_limit],
                        "shell_associations": [],
                        "count": min(len(matches), application_limit),
                        "query": application_query.strip(),
                        "filtered": True,
                        "match_count": len(matches),
                        "total_count": len(applications),
                        "response_truncated": (
                            len(matches) > application_limit
                        ),
                        "shell_associations_omitted": (
                            len(associations)
                            if isinstance(associations, list)
                            else 0
                        ),
                    }
                )
                applications = matches[:application_limit]
            else:
                result["applications"] = applications
            if len(applications) == 1 and isinstance(
                applications[0].get("activate"),
                Mapping,
            ):
                activate_arguments = copy.deepcopy(
                    dict(applications[0]["activate"])
                )
                activate_mode = request.args.get("mode")
                if activate_mode is not None:
                    activate_arguments["mode"] = activate_mode
                result["next"] = {
                    "command": "activate",
                    "arguments": activate_arguments,
                }
            return self._success(request, result)
        if response.ok and artifact_id is not None:
            result = dict(response.result or {})
            result["artifact_id"] = artifact_id
            return self._success(request, result)
        return response

    def _target(self, request: Request) -> Response:
        platform = self._active_platform
        if platform is None:
            return self._error(
                request,
                "ActivePlatformRequired",
                "attach a platform-qualified window before targeted commands",
            )
        raw_handle: Any = request.args.get("handle")
        if request.command == "act":
            raw_action = request.args.get("action")
            if isinstance(raw_action, Mapping):
                raw_handle = raw_action.get("handle")
        if isinstance(raw_handle, Mapping):
            authority = raw_handle.get("authority")
            handle_platform = (
                authority.get("platform")
                if isinstance(authority, Mapping)
                else None
            )
            if handle_platform != platform:
                return self._error(
                    request,
                    "SemanticHandleRefused",
                    "semantic handle platform does not match the active child",
                    code="platform_drift",
                    path="request.handle.authority.platform",
                    active_platform=platform,
                    handle_platform=handle_platform,
                )
        args = dict(request.args)
        requested_platform = args.pop("platform", platform)
        if requested_platform != platform:
            return self._error(
                request,
                "ValueError",
                "target command platform does not match the active platform",
                active_platform=platform,
                requested_platform=requested_platform,
            )
        artifact_id: str | None = None
        if platform == "windows" and request.command == "activate":
            resolved = self._resolve_activation_artifact(request, args)
            if isinstance(resolved, Response):
                return resolved
            args, artifact_id = resolved
        child_request = self._child_request(
            request,
            args=args,
            platform=platform,
        )
        response = self._dispatch(platform, child_request, request)
        if (
            response.ok
            and request.command == "find"
            and isinstance(response.result, Mapping)
            and response.result.get("schema") == DEEP_FIND_SCHEMA
        ):
            payload = self._deep_find_child_payload(response.result)
            operation = payload.get("next")
            if isinstance(operation, dict) and operation.get("command") == "attach":
                arguments = operation.get("arguments")
                if isinstance(arguments, dict):
                    arguments.setdefault("platform", platform)
                payload = finalize_payload(
                    payload, budget=FindBudget.parse(request.args.get("budget"))
                )
                self._vouch_attach_next(payload.get("next"))
            return self._success(request, payload)
        if response.ok and artifact_id is not None:
            result = dict(response.result or {})
            result["artifact_id"] = artifact_id
            return self._success(request, result)
        return response

    def _resolve_activation_artifact(
        self,
        request: Request,
        args: Dict[str, Any],
    ) -> tuple[Dict[str, Any], str | None] | Response:
        target = args.get("target")
        if not isinstance(target, Mapping) or "artifact_id" not in target:
            return args, None
        artifact_id = target.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            return self._error(
                request,
                "ValueError",
                "activate artifact_id must be a non-empty string",
            )
        if target.get("kind") != "shell_file" or "path" in target:
            return self._error(
                request,
                "ValueError",
                "artifact-backed activation requires shell_file without path",
                artifact_id=artifact_id,
            )
        registration = self._artifacts.get(artifact_id)
        if registration is None:
            return self._error(
                request,
                "UnknownArtifact",
                "activate requires a registered artifact_id",
                artifact_id=artifact_id,
            )
        current = self._reinspect_artifact(artifact_id)
        if isinstance(current, SharedArtifactError):
            return self._error(
                request,
                "SharedArtifactRefused",
                str(current),
                artifact_id=artifact_id,
                reason=current.code,
                **current.details,
            )
        resolved_target = dict(target)
        resolved_target.pop("artifact_id", None)
        resolved_target["path"] = registration["windows_path"]
        resolved_args = dict(args)
        resolved_args["target"] = resolved_target
        return resolved_args, artifact_id

    def _transfer_file(self, request: Request) -> Response:
        if self._active_platform != "wslg":
            return self._error(
                request,
                "ActivePlatformRequired",
                "transfer_file requires the WSLg side to be active",
                required_platform="wslg",
            )
        args = dict(request.args)
        requested_platform = args.pop("platform", "wslg")
        if requested_platform != "wslg":
            return self._error(
                request,
                "ValueError",
                "transfer_file only accepts platform 'wslg'",
                requested_platform=requested_platform,
            )
        try:
            receipt = transfer_file(
                cast(str, args.get("source_path")),
                cast(str, args.get("destination_path")),
                shared_root=self._shared_root,
                max_bytes=cast(
                    int, args.get("max_bytes", 64 * 1024 * 1024)
                ),
            )
        except (TypeError, ValueError) as exc:
            return self._transfer_error(request, exc)
        delivery_id = self._receipt_id(
            "transfer",
            receipt["source_path"],
            receipt["destination_path"],
            receipt["sha256"],
            str(time.time_ns()),
        )
        record = {
            "delivery_id": delivery_id,
            **receipt,
            "source_platform": "wslg",
            "destination_platform": "windows",
            "platform_transport": self._child_transport("wslg"),
            "created_at_ns": time.time_ns(),
        }
        self._file_transfers[delivery_id] = record
        # A successful atomic transfer is a stronger stable-file witness than
        # polling alone.  Let the existing artifact registration/content gate
        # consume it without manufacturing an export action.
        self._export_completions[self._path_key(receipt["destination_path"])] = {
            "path": receipt["destination_path"],
            "size": receipt["bytes"],
            "mtime_ns": receipt["destination_mtime_ns"],
            "sha256": receipt["sha256"],
            "destination_identity": dict(receipt["destination_identity"]),
            "fresh": True,
            "freshness_source": "transactional_transfer",
            "seen_stable": 1,
            "stable_polls": 1,
            "satisfied": True,
            "platform": "wslg",
            "platform_transport": self._child_transport("wslg"),
            "command": "transfer_file",
            "delivery_id": delivery_id,
        }
        return self._success(
            request,
            {
                **record,
                "federated_session": True,
                "next": {
                    "platform": "windows",
                    "path": receipt["windows_path"],
                    "instruction": (
                        "Attach a Windows application and open this exact path, "
                        "or register it as a shared artifact for content verification."
                    ),
                },
            },
        )

    def _transfer_status(self, request: Request) -> Response:
        delivery_id = self._select_record_id(
            request, self._file_transfers, "delivery_id", "transfer_status"
        )
        if isinstance(delivery_id, Response):
            return delivery_id
        record = self._file_transfers[delivery_id]
        try:
            status = inspect_transferred_file(record)
        except (TypeError, ValueError) as exc:
            return self._transfer_error(
                request, exc, delivery_id=delivery_id
            )
        return self._success(
            request,
            {
                "delivery_id": delivery_id,
                **status,
                "source_platform": "wslg",
                "destination_platform": "windows",
                "federated_session": True,
            },
        )

    def _deliver_clipboard(self, request: Request) -> Response:
        platform = request.args.get("platform", self._active_platform)
        if platform not in _PLATFORMS:
            return self._error(
                request,
                "ValueError",
                "deliver_clipboard requires platform 'wslg' or 'windows'",
                requested_platform=platform,
            )
        if platform != self._active_platform:
            return self._error(
                request,
                "ActivePlatformRequired",
                "clipboard destination must be the active platform",
                active_platform=self._active_platform,
                requested_platform=platform,
            )
        clipboard_content = request.args.get("clipboard_content")
        controlled_token = request.args.get("controlled_token")
        if clipboard_content is not None and controlled_token is not None:
            return self._error(
                request,
                "ValueError",
                "deliver_clipboard accepts clipboard_content or controlled_token, not both",
            )
        if controlled_token is not None:
            if not isinstance(controlled_token, str) or not _CONTROLLED_CLIPBOARD_RE.fullmatch(
                controlled_token
            ):
                return self._error(
                    request,
                    "ValueError",
                    "controlled_token must be an uppercase registered fixture token",
                )
            clipboard_content = controlled_token
        try:
            receipt, previous = deliver_clipboard(
                self._clipboard_bridge,
                platform,
                cast(str, clipboard_content),
                max_bytes=cast(
                    int, request.args.get("max_bytes", 1024 * 1024)
                ),
            )
        except (TypeError, ValueError) as exc:
            return self._transfer_error(request, exc, platform=platform)
        delivery_id = self._receipt_id(
            "clipboard",
            platform,
            receipt["content"]["sha256"],
            str(time.time_ns()),
        )
        public = {
            "delivery_id": delivery_id,
            **receipt,
            "platform_transport": self._child_transport(platform),
            "federated_session": True,
        }
        self._clipboard_deliveries[delivery_id] = {
            "receipt": public,
            "previous": previous,
            "restored": False,
        }
        return self._success(request, public)

    def _clipboard_delivery_status(self, request: Request) -> Response:
        delivery_id = self._select_record_id(
            request,
            self._clipboard_deliveries,
            "delivery_id",
            "clipboard_delivery_status",
        )
        if isinstance(delivery_id, Response):
            return delivery_id
        record = self._clipboard_deliveries[delivery_id]
        receipt = record["receipt"]
        platform = receipt["platform"]
        try:
            current = self._clipboard_bridge.read(platform)
        except (TypeError, ValueError) as exc:
            return self._transfer_error(
                request, exc, delivery_id=delivery_id, platform=platform
            )
        current_hash = (
            clipboard_digest(current.text)["sha256"]
            if current.format == "text/plain" and current.text is not None
            else None
        )
        expected_hash = receipt["content"]["sha256"]
        current_matches = current_hash == expected_hash and not record["restored"]
        return self._success(
            request,
            {
                "delivery_id": delivery_id,
                "status": (
                    "restored" if record["restored"] else (
                        "current" if current_matches else "changed"
                    )
                ),
                "current_matches_delivery": current_matches,
                "restored": bool(record["restored"]),
                "platform": platform,
                "current": current.metadata(),
                "raw_content_persisted": False,
                "federated_session": True,
            },
        )

    def _restore_clipboard(self, request: Request) -> Response:
        delivery_id = self._select_record_id(
            request,
            self._clipboard_deliveries,
            "delivery_id",
            "restore_clipboard",
        )
        if isinstance(delivery_id, Response):
            return delivery_id
        record = self._clipboard_deliveries[delivery_id]
        receipt = record["receipt"]
        platform = receipt["platform"]
        if platform != self._active_platform:
            return self._error(
                request,
                "ActivePlatformRequired",
                "restore_clipboard requires its destination platform to be active",
                active_platform=self._active_platform,
                required_platform=platform,
            )
        if record["restored"]:
            return self._error(
                request,
                "AlreadyRestored",
                "clipboard delivery was already restored",
                delivery_id=delivery_id,
            )
        try:
            restored = restore_clipboard(
                self._clipboard_bridge,
                platform,
                record["previous"],
                receipt["content"]["sha256"],
            )
        except (TypeError, ValueError) as exc:
            return self._transfer_error(
                request, exc, delivery_id=delivery_id, platform=platform
            )
        record["restored"] = True
        return self._success(
            request,
            {
                "delivery_id": delivery_id,
                **restored,
                "federated_session": True,
            },
        )

    def _correlate_window(self, request: Request) -> Response:
        if self._active_platform != "wslg":
            return self._error(
                request,
                "ActivePlatformRequired",
                "correlate_window requires the WSLg side to be active",
                required_platform="wslg",
            )
        wslg_id = str(request.args.get("wslg_window_id") or "")
        windows_hwnd = str(request.args.get("windows_hwnd") or "")
        if not wslg_id or not windows_hwnd:
            return self._error(
                request,
                "ValueError",
                "correlate_window requires wslg_window_id and windows_hwnd",
            )
        inventory = self._fresh_federated_inventory(request)
        if isinstance(inventory, Response):
            return inventory
        wslg_window = self._find_inventory_window(
            inventory, "wslg", "window_id", wslg_id
        )
        windows_window = self._find_inventory_window(
            inventory, "windows", "hwnd", windows_hwnd
        )
        if wslg_window is None or windows_window is None:
            return self._error(
                request,
                "CorrelationCandidateMissing",
                "both exact correlation candidates must exist in fresh inventory",
                wslg_window_id=wslg_id,
                windows_hwnd=windows_hwnd,
            )
        if windows_window.get("kind") == "wslg_mirror":
            # W-5: correlation attaches the candidate hwnd on the Windows lane, and a WSLg RAIL mirror is refused at
            # every Windows attach admission - here before either lane is attached, on the inventory just read.
            return self._mirror_refusal(request, hwnd=windows_hwnd, mirror_of=windows_window.get("mirror_of"))

        wslg_attach_args: Dict[str, Any] = {
            "window_id": wslg_id,
            "observe": False,
        }
        wslg_mode = request.args.get("mode")
        if wslg_mode is not None:
            wslg_attach_args["mode"] = wslg_mode
        wslg_attach = Request(
            command="attach",
            args=wslg_attach_args,
            id=request.id,
            client_protocol=request.client_protocol,
            deadline_mono=request.deadline_mono,
            transport=Transport.IN_PROCESS.value,
        )
        wslg_attached = self._dispatch("wslg", wslg_attach, request)
        if not wslg_attached.ok:
            return wslg_attached
        wslg_observed = self._dispatch(
            "wslg",
            Request(
                command="observe",
                args={"verbosity": "compact"},
                id=request.id,
                client_protocol=request.client_protocol,
                deadline_mono=request.deadline_mono,
                transport=Transport.IN_PROCESS.value,
            ),
            request,
        )
        if not wslg_observed.ok:
            return wslg_observed

        windows_attach_args: Dict[str, Any] = {
            "hwnd": windows_hwnd,
            "observe": False,
        }
        if wslg_mode is not None:
            windows_attach_args["mode"] = wslg_mode
        windows_attach = Request(
            command="attach",
            args=windows_attach_args,
            id=request.id,
            client_protocol=request.client_protocol,
            deadline_mono=request.deadline_mono,
            transport=Transport.STDIO.value,
        )
        windows_attached = self._dispatch("windows", windows_attach, request)
        if not windows_attached.ok:
            return windows_attached
        windows_observed = self._dispatch(
            "windows",
            Request(
                command="observe",
                args={"verbosity": "compact"},
                id=request.id,
                client_protocol=request.client_protocol,
                deadline_mono=request.deadline_mono,
                transport=Transport.STDIO.value,
            ),
            request,
        )
        if not windows_observed.ok:
            return windows_observed

        wslg_result = wslg_observed.result or {}
        windows_result = windows_observed.result or {}
        wslg_capture = wslg_result.get("screenshot")
        windows_capture = windows_result.get("screenshot")
        wslg_observed_window = wslg_result.get("window") or {}
        windows_observed_window = windows_result.get("window") or {}
        if (
            not isinstance(wslg_capture, str)
            or not isinstance(windows_capture, str)
            or str(wslg_observed_window.get("window_id") or "") != wslg_id
            or str(
                windows_observed_window.get(
                    "hwnd", windows_observed_window.get("window_id")
                )
                or ""
            )
            != windows_hwnd
            or not self._correlation_identity_matches(
                self._correlation_identity(wslg_window),
                wslg_observed_window,
            )
            or not self._correlation_identity_matches(
                self._correlation_identity(windows_window),
                windows_observed_window,
            )
        ):
            return self._error(
                request,
                "CorrelationCaptureMismatch",
                "both captures must come from the exact attached native identities",
                wslg_window_id=wslg_id,
                windows_hwnd=windows_hwnd,
            )
        geometry = wslg_observed_window.get("geometry")
        if not isinstance(geometry, dict):
            return self._error(
                request,
                "CorrelationCaptureMismatch",
                "the WSLg observation did not report screen geometry",
                wslg_window_id=wslg_id,
            )
        try:
            enclosure = self._frame_enclosure(
                geometry,
                windows_observed_window.get("geometry"),
            )
        except (TypeError, ValueError) as exc:
            return self._error(
                request,
                "CorrelationChallengeFailed",
                str(exc),
                wslg_window_id=wslg_id,
                windows_hwnd=windows_hwnd,
            )
        try:
            frame_match = self._frame_correlator(
                wslg_capture, windows_capture, geometry
            )
        except (OSError, TypeError, ValueError, WindowCorrelationError) as exc:
            return self._error(
                request,
                "CorrelationChallengeFailed",
                str(exc),
                wslg_window_id=wslg_id,
                windows_hwnd=windows_hwnd,
            )
        if frame_match.get("matched") is not True:
            return self._error(
                request,
                "CorrelationChallengeFailed",
                "frame correlator did not return an authoritative exact match",
                wslg_window_id=wslg_id,
                windows_hwnd=windows_hwnd,
            )

        correlation_id = self._receipt_id(
            "correlation",
            wslg_id,
            windows_hwnd,
            str(wslg_window.get("pid") or ""),
            str(windows_window.get("pid") or ""),
            str(time.time_ns()),
        )
        receipt = {
            "correlation_id": correlation_id,
            "status": "correlated",
            "authority": "cross-capture-pixel-correlation",
            "authorizes": ["platform_switch"],
            "does_not_authorize": ["coordinate_projection", "capture_origin"],
            "wslg": self._correlation_identity(wslg_window),
            "windows": self._correlation_identity(windows_window),
            "challenge": {
                **frame_match,
                "candidate_enclosure": enclosure,
                "wslg_capture": wslg_capture,
                "windows_capture": windows_capture,
            },
            "title_support": self._title_support(
                str(wslg_window.get("title") or ""),
                str(windows_window.get("title") or ""),
            ),
            "created_at_ns": time.time_ns(),
        }
        self._correlations[correlation_id] = receipt
        self._active_platform = "wslg"
        return self._success(
            request,
            {**receipt, "federated_session": True},
        )

    def _correlations_result(self, request: Request) -> Response:
        return self._success(
            request,
            {
                "status": "ok",
                "correlations": list(self._correlations.values()),
                "count": len(self._correlations),
                "federated_session": True,
            },
        )

    def _attach_correlated(self, request: Request) -> Response:
        correlation_id = str(request.args.get("correlation_id") or "")
        platform = request.args.get("platform")
        receipt = self._correlations.get(correlation_id)
        if receipt is None:
            return self._error(
                request,
                "UnknownCorrelation",
                "attach_correlated requires a registered correlation_id",
                correlation_id=correlation_id or None,
            )
        if platform not in _PLATFORMS:
            return self._error(
                request,
                "ValueError",
                "attach_correlated requires platform 'wslg' or 'windows'",
                requested_platform=platform,
            )
        inventory = self._fresh_federated_inventory(request)
        if isinstance(inventory, Response):
            return inventory
        identity = receipt[platform]
        key = "window_id" if platform == "wslg" else "hwnd"
        current = self._find_inventory_window(
            inventory, platform, key, str(identity[key])
        )
        if current is None or not self._correlation_identity_matches(identity, current):
            return self._error(
                request,
                "CorrelationStale",
                "correlated native identity is no longer present or has changed",
                correlation_id=correlation_id,
                platform=platform,
            )
        attach_args = {
            "platform": platform,
            key: str(identity[key]),
            "observe": bool(request.args.get("observe", True)),
        }
        correlated_mode = request.args.get("mode")
        if correlated_mode is not None:
            attach_args["mode"] = correlated_mode
        # An exact-frame correlation is proven identity, not a guess.
        # It is this attach's own evidence, vouched here, so the attach
        # borrows no mission provenance, whoever asked for the correlation.
        self._find_vouched.add((platform, str(identity[key])))
        return self._attach(
            Request(
                command="attach",
                args=attach_args,
                id=request.id,
                client_protocol=request.client_protocol,
                deadline_mono=request.deadline_mono,
                transport=request.transport,
            ),
            mission_dispatched=False,
        )

    def _register_shared_artifact(self, request: Request) -> Response:
        if self._active_platform != "wslg":
            return self._error(
                request,
                "ActivePlatformRequired",
                "register_shared_artifact requires the WSLg app to be active",
                required_platform="wslg",
            )
        args = dict(request.args)
        requested_platform = args.pop("platform", "wslg")
        if requested_platform != "wslg":
            return self._error(
                request,
                "ValueError",
                "register_shared_artifact only accepts platform 'wslg'",
                requested_platform=requested_platform,
            )
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            return self._error(
                request,
                "ValueError",
                "register_shared_artifact requires a path string",
            )
        completion = self._export_completions.get(self._path_key(path))
        if completion is None:
            return self._error(
                request,
                "ExportCompletionRequired",
                "register an exact successful WSLg export or transactional transfer first",
                path=path,
                platform="wslg",
            )
        verification_token = args.get("verification_token")
        if not isinstance(verification_token, str) or not verification_token:
            return self._error(
                request,
                "ValueError",
                "register_shared_artifact requires a verification_token",
            )
        try:
            signature = (
                int(completion["size"]),
                int(completion["mtime_ns"]),
            )
            spec: Dict[str, Any] = {
                "format_name": args.get("format"),
                "fields": args.get("fields"),
                "values": args.get("values"),
                "verification_token": verification_token,
                "max_bytes": args.get("max_bytes", 16 * 1024 * 1024),
            }
            snapshot = inspect_shared_artifact(
                path,
                shared_root=self._shared_root,
                expected_signature=signature,
                expected_identity=self._completion_identity(completion),
                expected_sha256=completion.get("sha256"),
                format_name=cast(Optional[str], args.get("format")),
                fields=cast(Optional[Sequence[str]], args.get("fields")),
                values=cast(
                    Optional[Mapping[str, Any]], args.get("values")
                ),
                verification_token=verification_token,
                max_bytes=cast(
                    int, args.get("max_bytes", 16 * 1024 * 1024)
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, SharedArtifactError):
                return self._error(
                    request,
                    "SharedArtifactRefused",
                    str(exc),
                    reason=exc.code,
                    **exc.details,
                )
            return self._error(
                request,
                "ValueError",
                f"invalid shared artifact request: {exc}",
            )

        artifact_id = self._artifact_id(snapshot)
        registration = {
            "artifact_id": artifact_id,
            **snapshot,
            "registered_at_ns": time.time_ns(),
            "source_platform": "wslg",
            "consumer_platform": "windows",
            "linux_receipt": dict(completion),
        }
        self._artifacts[artifact_id] = registration
        self._artifact_specs[artifact_id] = spec
        self._artifact_verifications.pop(artifact_id, None)
        return self._success(
            request,
            {
                "status": "ok",
                "registered": True,
                "artifact": registration,
                "platform": "wslg",
                "platform_transport": self._child_transport("wslg"),
                "federated_session": True,
                "next": {
                    "platform": "windows",
                    "path": snapshot["windows_path"],
                    "instruction": (
                        "Open this exact path in a native Windows application, "
                        "observe it, then call verify_shared_artifact_open."
                    ),
                },
            },
        )

    def _verify_shared_artifact_open(self, request: Request) -> Response:
        if self._active_platform != "windows":
            return self._error(
                request,
                "ActivePlatformRequired",
                "verify_shared_artifact_open requires a Windows app to be active",
                required_platform="windows",
            )
        args = dict(request.args)
        requested_platform = args.pop("platform", "windows")
        if requested_platform != "windows":
            return self._error(
                request,
                "ValueError",
                "verify_shared_artifact_open only accepts platform 'windows'",
                requested_platform=requested_platform,
            )
        artifact_id = str(args.get("artifact_id") or "")
        registration = self._artifacts.get(artifact_id)
        if registration is None:
            return self._error(
                request,
                "UnknownArtifact",
                "verify_shared_artifact_open requires a registered artifact_id",
                artifact_id=artifact_id or None,
            )
        current = self._reinspect_artifact(artifact_id)
        if isinstance(current, SharedArtifactError):
            return self._error(
                request,
                "SharedArtifactRefused",
                str(current),
                reason=current.code,
                artifact_id=artifact_id,
                **current.details,
            )

        token = cast(
            str, (registration.get("content") or {}).get("verification_token")
        )
        query = args.get("query")
        if query is None:
            query = {"name": token}
        if not isinstance(query, dict) or not query:
            return self._error(
                request,
                "ValueError",
                "verification requires a semantic query or a registered verification_token",
                artifact_id=artifact_id,
            )
        if query.get("name") != token:
            return self._error(
                request,
                "ValueError",
                "verification query name must equal the registered verification_token",
                artifact_id=artifact_id,
                verification_token=token,
            )

        status_request = self._child_request(
            request,
            args={},
            platform="windows",
        )
        status_request.command = "status"
        status_response = self._dispatch("windows", status_request, request)
        if not status_response.ok:
            return status_response
        window = (status_response.result or {}).get("window") or {}
        title = str(window.get("title") or "")
        title_contains = Path(registration["wsl_path"]).name
        if title_contains.casefold() not in title.casefold():
            return self._error(
                request,
                "ArtifactWindowMismatch",
                "active Windows window title does not identify the registered artifact",
                artifact_id=artifact_id,
                expected_title_contains=title_contains,
                actual_title=title,
                platform="windows",
            )

        find_request = self._child_request(
            request,
            args={"query": query},
            platform="windows",
        )
        find_request.command = "find"
        find_response = self._dispatch("windows", find_request, request)
        if not find_response.ok:
            return find_response
        resolution = find_response.result or {}
        matches = [
            item
            for item in (resolution.get("matches") or [])
            if isinstance(item, dict)
        ]
        projected_matches = [
            self._project_content_match(item, token) for item in matches[:10]
        ]
        if (
            resolution.get("status")
            not in {"visible", "ambiguous", "resolved"}
            or not projected_matches
            or not any(item["token_observed"] for item in projected_matches)
        ):
            return self._error(
                request,
                "ArtifactContentNotObserved",
                "registered artifact content was not observed in the active Windows app",
                artifact_id=artifact_id,
                query=query,
                resolution=resolution,
                platform="windows",
            )

        windows_receipt = {
            "platform": "windows",
            "platform_transport": self._child_transport("windows"),
            "companion_transport": "wsl_interop_stdio",
            "window": window,
            "query": query,
            "resolution": {
                "status": resolution.get("status"),
                "node_id": resolution.get("node_id"),
                "matches": projected_matches,
            },
            "artifact_sha256": registration["sha256"],
            "verified_at_ns": time.time_ns(),
        }
        self._artifact_verifications[artifact_id] = windows_receipt
        completion_command = str(
            registration["linux_receipt"].get("command") or ""
        )
        return self._success(
            request,
            {
                "status": "ok",
                "verified": True,
                "artifact_id": artifact_id,
                "linux_receipt": registration["linux_receipt"],
                "windows_receipt": windows_receipt,
                "postconditions": {
                    "source_artifact_ready": True,
                    "linux_export_completed": completion_command == "wait_for",
                    "transactional_transfer_completed": (
                        completion_command == "transfer_file"
                    ),
                    "windows_artifact_open": True,
                    "same_artifact_sha256": True,
                },
                "platform": "windows",
                "platform_transport": self._child_transport("windows"),
                "companion_transport": "wsl_interop_stdio",
                "federated_session": True,
                "next": "Reattach the original WSLg window and call artifact_status.",
            },
        )

    def _artifact_status(self, request: Request) -> Response:
        artifact_id = str(request.args.get("artifact_id") or "")
        if not artifact_id:
            if len(self._artifacts) == 1:
                artifact_id = next(iter(self._artifacts))
            else:
                return self._error(
                    request,
                    "ValueError",
                    "artifact_status requires artifact_id unless exactly one is registered",
                    registered_count=len(self._artifacts),
                )
        registration = self._artifacts.get(artifact_id)
        if registration is None:
            return self._error(
                request,
                "UnknownArtifact",
                "artifact_status requires a registered artifact_id",
                artifact_id=artifact_id,
            )
        current = self._reinspect_artifact(artifact_id)
        current_ok = not isinstance(current, SharedArtifactError)
        windows_receipt = self._artifact_verifications.get(artifact_id)
        returned = self._active_platform == "wslg"
        complete = bool(current_ok and windows_receipt and returned)
        completion_command = str(
            registration["linux_receipt"].get("command") or ""
        )
        return self._success(
            request,
            {
                "status": "complete" if complete else "incomplete",
                "task_complete": complete,
                "artifact_id": artifact_id,
                "active_platform": self._active_platform,
                "postconditions": {
                    "source_artifact_ready": True,
                    "linux_export_completed": completion_command == "wait_for",
                    "transactional_transfer_completed": (
                        completion_command == "transfer_file"
                    ),
                    "artifact_bytes_unchanged": current_ok,
                    "windows_artifact_open": windows_receipt is not None,
                    "returned_to_wslg": returned,
                },
                "linux_receipt": registration["linux_receipt"],
                "windows_receipt": windows_receipt,
                **(
                    {
                        "artifact_error": {
                            "reason": current.code,
                            "message": str(current),
                            **current.details,
                        }
                    }
                    if isinstance(current, SharedArtifactError)
                    else {}
                ),
                "federated_session": True,
            },
        )

    def _reinspect_artifact(
        self, artifact_id: str
    ) -> Dict[str, Any] | SharedArtifactError:
        registration = self._artifacts[artifact_id]
        spec = self._artifact_specs[artifact_id]
        try:
            return inspect_shared_artifact(
                registration["wsl_path"],
                shared_root=self._shared_root,
                expected_signature=(
                    int(registration["size"]),
                    int(registration["mtime_ns"]),
                ),
                expected_identity=self._completion_identity(
                    registration["linux_receipt"]
                ),
                expected_sha256=registration["sha256"],
                **spec,
            )
        except SharedArtifactError as exc:
            return exc

    @staticmethod
    def _artifact_id(snapshot: Dict[str, Any]) -> str:
        identity = "\0".join(
            (
                str(snapshot["wsl_path"]),
                str(snapshot["size"]),
                str(snapshot["mtime_ns"]),
                str(snapshot["sha256"]),
            )
        ).encode("utf-8")
        return "artifact:" + hashlib.sha256(identity).hexdigest()

    @staticmethod
    def _project_content_match(match: Dict[str, Any], token: str) -> Dict[str, Any]:
        handle = match.get("handle")
        handle_mapping = handle if isinstance(handle, Mapping) else {}
        observed = handle_mapping.get("observed")
        if isinstance(observed, Mapping):
            label = str(observed.get("name") or "")
            raw_path = observed.get("ancestor_path")
            projection = {
                "handle_id": handle_mapping.get("handle_id"),
                "role": observed.get("role"),
                "path": list(raw_path) if isinstance(raw_path, list) else [],
                "state": match.get("state"),
                "rank": match.get("rank"),
            }
        else:
            label = str(match.get("label", match.get("name", "")) or "")
            projection = {
                key: match.get(key)
                for key in ("id", "role", "path", "target", "rank")
                if key in match
            }
        return projection | {
            "token_observed": token.casefold() in label.casefold(),
            "label_length": len(label),
            "label_sha256": hashlib.sha256(label.encode("utf-8")).hexdigest(),
        }

    def _transfer_error(
        self,
        request: Request,
        exc: Exception,
        **details: Any,
    ) -> Response:
        if isinstance(exc, TransferError):
            return self._error(
                request,
                "TransferRefused",
                str(exc),
                reason=exc.code,
                **exc.details,
                **details,
            )
        return self._error(
            request,
            "ValueError",
            f"invalid transfer request: {exc}",
            **details,
        )

    def _select_record_id(
        self,
        request: Request,
        records: Dict[str, Dict[str, Any]],
        field: str,
        command: str,
    ) -> str | Response:
        value = str(request.args.get(field) or "")
        if not value:
            if len(records) == 1:
                return next(iter(records))
            return self._error(
                request,
                "ValueError",
                f"{command} requires {field} unless exactly one record exists",
                record_count=len(records),
            )
        if value not in records:
            return self._error(
                request,
                "UnknownDelivery",
                f"{command} requires a registered {field}",
                **{field: value},
            )
        return value

    @staticmethod
    def _receipt_id(prefix: str, *parts: str) -> str:
        material = "\0".join(str(item) for item in parts).encode("utf-8")
        return f"{prefix}:" + hashlib.sha256(material).hexdigest()

    @staticmethod
    def _completion_identity(
        completion: Mapping[str, Any],
    ) -> Optional[Tuple[int, int]]:
        identity = completion.get("destination_identity")
        if not isinstance(identity, dict):
            return None
        try:
            return int(identity["device"]), int(identity["inode"])
        except (KeyError, TypeError, ValueError):
            return None

    def _fresh_federated_inventory(
        self, request: Request
    ) -> list[Dict[str, Any]] | Response:
        inventory_request = Request(
            command="windows",
            args={},
            id=request.id,
            client_protocol=request.client_protocol,
            deadline_mono=request.deadline_mono,
            transport=request.transport,
        )
        response = self._windows(inventory_request)
        if not response.ok:
            return response
        return [
            item
            for item in ((response.result or {}).get("windows") or [])
            if isinstance(item, dict)
        ]

    @staticmethod
    def _find_inventory_window(
        inventory: list[Dict[str, Any]],
        platform: str,
        key: str,
        value: str,
    ) -> Optional[Dict[str, Any]]:
        matches = [
            item
            for item in inventory
            if item.get("platform") == platform
            and str(item.get(key) or "") == value
        ]
        return matches[0] if len(matches) == 1 else None

    @staticmethod
    def _correlation_identity(window: Dict[str, Any]) -> Dict[str, Any]:
        platform = str(window.get("platform") or "")
        key = "window_id" if platform == "wslg" else "hwnd"
        return {
            "platform": platform,
            key: str(window.get(key) or ""),
            "pid": window.get("pid"),
            "title": str(window.get("title") or ""),
            "geometry": dict(window.get("geometry") or {}),
            "attach": {
                "platform": platform,
                key: str(window.get(key) or ""),
            },
        }

    @staticmethod
    def _correlation_identity_matches(
        registered: Dict[str, Any], current: Dict[str, Any]
    ) -> bool:
        platform = registered["platform"]
        key = "window_id" if platform == "wslg" else "hwnd"
        return (
            str(current.get(key) or "") == str(registered.get(key) or "")
            and current.get("pid") == registered.get("pid")
            and str(current.get("title") or "") == str(registered.get("title") or "")
        )

    @staticmethod
    def _frame_enclosure(
        wslg_geometry: Mapping[str, Any],
        windows_geometry: Any,
    ) -> Dict[str, Any]:
        if not isinstance(windows_geometry, dict):
            raise ValueError("the candidate HWND did not report geometry")
        try:
            lx = int(wslg_geometry["x"])
            ly = int(wslg_geometry["y"])
            lw = int(wslg_geometry["width"])
            lh = int(wslg_geometry["height"])
            wx = int(windows_geometry["x"])
            wy = int(windows_geometry["y"])
            ww = int(windows_geometry["width"])
            wh = int(windows_geometry["height"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("correlation geometry is incomplete") from exc
        if min(lw, lh, ww, wh) <= 0:
            raise ValueError("correlation geometry must be positive")
        margins = {
            "left": lx - wx,
            "top": ly - wy,
            "right": wx + ww - (lx + lw),
            "bottom": wy + wh - (ly + lh),
        }
        if min(margins.values()) < 0:
            raise ValueError(
                "the exact WSLg frame is not enclosed by the candidate HWND"
            )
        if max(margins.values()) > 256:
            raise ValueError(
                "candidate HWND decoration margins are too large for one WSLg surface"
            )
        area_ratio = (lw * lh) / float(ww * wh)
        if area_ratio < 0.70:
            raise ValueError(
                "the WSLg frame occupies too little of the candidate HWND"
            )
        return {
            "windows_geometry": {
                "x": wx,
                "y": wy,
                "width": ww,
                "height": wh,
            },
            "wslg_geometry": {
                "x": lx,
                "y": ly,
                "width": lw,
                "height": lh,
            },
            "decoration_margins": margins,
            "content_area_ratio": round(area_ratio, 6),
        }

    @staticmethod
    def _title_support(wslg_title: str, windows_title: str) -> Dict[str, Any]:
        normalized_windows = windows_title.strip()
        if normalized_windows.endswith(")") and " (" in normalized_windows:
            normalized_windows = normalized_windows.rsplit(" (", 1)[0]
        exact_after_suffix = (
            bool(wslg_title.strip())
            and wslg_title.strip().casefold() == normalized_windows.casefold()
        )
        return {
            "wslg_title": wslg_title,
            "windows_title": windows_title,
            "normalized_windows_title": normalized_windows,
            "exact_after_distro_suffix": exact_after_suffix,
            "authoritative": False,
        }

    def _path_key(self, path: str) -> str:
        requested = Path(path).expanduser()
        candidate = requested if requested.is_absolute() else self._shared_root / requested
        return str(candidate.resolve(strict=False))

    def _remember_export_completion(
        self, request: Request, result: Dict[str, Any]
    ) -> None:
        expect = request.args.get("expect")
        if not isinstance(expect, dict) or "export_completed" not in expect:
            return
        spec = expect.get("export_completed")
        requested_path = spec if isinstance(spec, str) else (
            spec.get("path") if isinstance(spec, dict) else None
        )
        if not isinstance(requested_path, str) or not requested_path:
            return
        requested_key = self._path_key(requested_path)
        self._export_completions.pop(requested_key, None)
        probe = result.get("export")
        if not (
            result.get("status") == "ok"
            and result.get("satisfied") is True
            and isinstance(probe, dict)
            and probe.get("satisfied") is True
            and isinstance(probe.get("path"), str)
            and isinstance(probe.get("size"), int)
            and isinstance(probe.get("mtime_ns"), int)
        ):
            return
        if self._path_key(probe["path"]) != requested_key:
            return
        receipt = {
            key: probe.get(key)
            for key in (
                "path",
                "size",
                "mtime_ns",
                "age",
                "fresh",
                "freshness_source",
                "seen_stable",
                "stable_polls",
                "satisfied",
            )
        }
        receipt.update(
            platform="wslg",
            platform_transport=self._child_transport("wslg"),
            command="wait_for",
            requested_path=requested_path,
            polls=result.get("polls"),
            elapsed=result.get("elapsed"),
            trace=result.get("trace"),
        )
        self._export_completions[requested_key] = receipt

    def _status_result(self) -> Dict[str, Any]:
        platforms: Dict[str, Dict[str, Any]] = {}
        healthy = True
        for platform in _PLATFORMS:
            public_request = Request(
                command="status",
                transport=Transport.STDIO.value,
            )
            child_request = self._child_request(
                public_request,
                args={},
                platform=platform,
            )
            response = self._dispatch(platform, child_request, public_request)
            closed = bool(getattr(self._clients[platform], "closed", False))
            if closed:
                healthy = False
            entry: Dict[str, Any] = {
                "ok": response.ok,
                "closed": closed,
                "active": self._active_platform == platform,
            }
            if response.ok:
                entry["status"] = response.result or {}
            else:
                healthy = False
                error = response.error or ErrorPayload(
                    type="Unknown", message=f"{platform} status failed"
                )
                entry["error"] = error.to_dict()
            platforms[platform] = entry
        return {
            "status": "ok" if healthy else "degraded",
            "protocol": self.protocol,
            "commands": list(self.commands),
            "active_platform": self._active_platform,
            "platforms": platforms,
            "federated_session": True,
        }

    def _dispatch(
        self,
        platform: str,
        child_request: Request,
        public_request: Request,
        *,
        sends: Optional[_CompositeSends] = None,
    ) -> Response:
        try:
            client = self._clients[platform]
            response = (
                sends.send(platform, client, child_request)
                if sends is not None
                else client.process(child_request)
            )
        except Exception as exc:
            if platform == "wslg" and child_request.command == "wait_for":
                self._remember_export_completion(child_request, {})
            return self._error(
                public_request,
                type(exc).__name__,
                str(exc),
                platform=platform,
                child_transport=self._child_transport(platform),
            )
        if not response.ok:
            if platform == "wslg" and child_request.command == "wait_for":
                self._remember_export_completion(child_request, {})
            error = response.error or ErrorPayload(
                type="Unknown", message=f"{platform} command failed"
            )
            details = self._qualify_mapping(error.details or {}, platform)
            details.update(
                platform=platform,
                child_transport=self._child_transport(platform),
            )
            return self._error(
                public_request,
                error.type,
                error.message,
                **details,
            )
        result = self._qualify_mapping(
            response.result or {},
            platform,
            mode=public_request.args.get("mode"),
        )
        if platform == "wslg" and child_request.command == "wait_for":
            self._remember_export_completion(child_request, result)
        return self._success(public_request, result)

    def _child_request(
        self,
        request: Request,
        *,
        args: Dict[str, Any],
        platform: str,
    ) -> Request:
        child_args = dict(args)
        # The child re-admits every effectful command, so the mode
        # this router's incoming request explicitly carried must cross the
        # boundary unchanged; omission stays omission.
        mode = request.args.get("mode")
        if mode is not None:
            child_args.setdefault("mode", mode)
        return Request(
            command=request.command,
            args=child_args,
            id=request.id,
            client_protocol=request.client_protocol,
            deadline_mono=request.deadline_mono,
            transport=self._child_transport(platform),
        )

    @staticmethod
    def _child_transport(platform: str) -> str:
        return (
            Transport.IN_PROCESS.value
            if platform == "wslg"
            else Transport.STDIO.value
        )

    def _qualify_mapping(
        self,
        value: Dict[str, Any],
        platform: str,
        *,
        mode: Any = None,
    ) -> Dict[str, Any]:
        result = dict(value)
        result["platform"] = platform
        result["federated_session"] = True
        result["platform_transport"] = self._child_transport(platform)
        if platform == "windows":
            result.setdefault("companion_transport", "wsl_interop_stdio")
        observation = result.get("observation")
        if isinstance(observation, dict):
            result["observation"] = self._qualify_mapping(
                observation,
                platform,
                mode=mode,
            )
        window = result.get("window")
        if isinstance(window, dict):
            result["window"] = self._qualify_window(window, platform)
        operation = result.get("next_operation")
        if isinstance(operation, Mapping) and operation.get("command") == "attach":
            arguments = operation.get("arguments")
            if isinstance(arguments, Mapping):
                next_arguments: Dict[str, Any] = {
                    **arguments,
                    "platform": platform,
                }
                if mode is not None:
                    next_arguments.setdefault("mode", mode)
                result["next_operation"] = {
                    **operation,
                    "arguments": next_arguments,
                }
        active_modal = result.get("active_modal")
        if isinstance(active_modal, dict):
            if active_modal.get("status") == "unknown":
                pass  # an unread registry names no window to qualify
            elif active_modal.get("status") == "ambiguous":
                result["active_modal"] = {
                    **active_modal,
                    "candidates": [
                        self._qualify_window(candidate, platform)
                        for candidate in active_modal.get("candidates") or []
                        if isinstance(candidate, dict)
                    ],
                }
            else:
                modal = self._qualify_window(active_modal, platform)
                result["active_modal"] = modal
                if modal.get("modal") and modal.get("focused"):
                    self._vouch_attach_next(
                        {"command": "attach", "arguments": modal.get("attach")}
                    )
        for field in ("dialogs", "external_modals", "windows", "candidates"):
            if isinstance(result.get(field), list):
                result[field] = [
                    self._qualify_window(item, platform)
                    if isinstance(item, dict) and isinstance(item.get("attach"), Mapping)
                    else item
                    for item in result[field]
                ]
        return result

    @staticmethod
    def _qualify_window(window: Dict[str, Any], platform: str) -> Dict[str, Any]:
        """Stamp platform and identity onto one child inventory row.

        Every returned row's ``attach`` object is the complete attach
        input (Rule 1), so it MUST name its platform. A child row that
        carries no top-level identity arrives with the child's own
        default -- ``{"window_id": ...}`` from
        ``session_dispatch._dispatch_windows`` -- and used to pass
        through untouched, so a single response could hand back one row
        with ``platform`` and a sibling without it. A modal dialog, the
        row most likely to lack a top-level id, was then refused
        ``federated attach requires platform`` for obeying the contract.
        """
        qualified = dict(window)
        qualified["platform"] = platform
        if platform == "windows":
            raw_identity = window.get("hwnd")
            if raw_identity is None:
                raw_identity = window.get("window_id", window.get("handle"))
            if raw_identity is not None:
                hwnd = str(raw_identity)
                qualified["hwnd"] = hwnd
                qualified["attach"] = {"platform": "windows", "hwnd": hwnd}
        else:
            raw_identity = window.get("window_id", window.get("handle"))
            if raw_identity is not None:
                window_id = str(raw_identity)
                qualified["window_id"] = window_id
                qualified["attach"] = {
                    "platform": "wslg",
                    "window_id": window_id,
                }
        # Whatever the row's identity turned out to be -- including a
        # child-supplied attach object this method did not rebuild --
        # the object an agent is told to send back names its platform.
        existing = qualified.get("attach")
        if isinstance(existing, Mapping):
            qualified["attach"] = {
                **copy.deepcopy(dict(existing)),
                "platform": platform,
            }
        return qualified

    _MIRROR_TITLE = re.compile(r"^(?P<title>.*) \([^()]+\)$")

    @classmethod
    def _rank_inventory(
        cls, rows: Sequence[Dict[str, Any]]
    ) -> list[Dict[str, Any]]:
        """Mark selection eligibility and order candidates before excluded rows.

        Windows-lane ``wslg_mirror`` rows are linked to the WSLg row whose
        title they wrap (``"<title> (<distro>)"``) when exactly one matches.
        Mirrors and ``desktop_shell`` rows keep their exact ``attach`` object
        but are ``selection: "excluded"`` with a reason; every other row is a
        ``candidate``. WSLg rows keep inventory order and precede Windows
        rows; excluded rows come last.
        """
        wslg_by_title: Dict[str, list[Dict[str, Any]]] = {}
        for row in rows:
            if row.get("platform") == "wslg" and isinstance(row.get("title"), str):
                wslg_by_title.setdefault(row["title"], []).append(row)
        candidates: list[Dict[str, Any]] = []
        excluded: list[Dict[str, Any]] = []
        for row in rows:
            kind = row.get("kind")
            if row.get("platform") != "windows" or kind == "application" or kind is None:
                row["selection"] = "candidate"
                candidates.append(row)
                continue
            if kind == "wslg_mirror":
                match = cls._MIRROR_TITLE.match(str(row.get("title") or ""))
                linked = wslg_by_title.get(match.group("title")) if match else None
                if linked and len(linked) == 1:
                    row["mirror_of"] = copy.deepcopy(linked[0].get("attach"))
                row["selection"] = "excluded"
                row["selection_reason"] = (
                    "WSLg RemoteApp host of a Linux window; attach on the wslg "
                    "lane for its content"
                )
            else:
                row["selection"] = "excluded"
                row["selection_reason"] = (
                    "Windows desktop shell surface (taskbar/desktop), not an "
                    "application window"
                )
            excluded.append(row)
        candidates.sort(key=lambda row: 0 if row.get("platform") == "wslg" else 1)
        return candidates + excluded

    def _close_response(self, request: Request) -> Response:
        failed = [
            platform
            for platform, outcome in self._close_outcomes.items()
            if not outcome.get("ok")
        ]
        return self._success(
            request,
            {
                "status": "closed_with_errors" if failed else "closed",
                "active_platform": None,
                "platforms": self._close_outcomes,
                "federated_session": True,
            },
        )

    def _success(self, request: Request, result: Dict[str, Any]) -> Response:
        return Response(
            ok=True,
            protocol=self.protocol,
            request_id=request.id if request.id is not None else "",
            result=result,
            transport=request.transport,
        )

    def _error(
        self,
        request: Request,
        error_type: str,
        error_message: str,
        /,
        **details: Any,
    ) -> Response:
        return Response(
            ok=False,
            protocol=self.protocol,
            request_id=request.id if request.id is not None else "",
            error=ErrorPayload(
                type=error_type,
                message=error_message,
                details={
                    **details,
                    "active_platform": self._active_platform,
                    "federated_session": True,
                },
            ),
            transport=request.transport,
        )


__all__ = ["FederatedDesktopClient", "FederationHandshakeError"]
