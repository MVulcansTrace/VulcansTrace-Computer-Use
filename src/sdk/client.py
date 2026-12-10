"""In-process typed client over ``DesktopSession``.

The desktop session already speaks a request/response protocol:
``DesktopSession.process(dict) -> dict`` (``src/session.py``). This module
is the typed facade — it wraps one session and
exposes the ``Request``/``Response``/``ServerCapabilities`` contract from
``src/sdk/contracts.py``. Dispatch and journaling happen inside
``session.process()``, **unchanged**; this adapter only projects the dict
result onto the typed envelopes.

The stdio transport (``serve()``), MCP server, replay harness, and daemon use
this typed boundary internally while preserving their external JSON wire
formats. Equivalence is proven by ``tests/sdk/test_client.py``.
"""

from __future__ import annotations
import copy
import time

from typing import Any, Dict, Optional, Protocol, TextIO, Tuple, Union, runtime_checkable

from ..platform.dispatch_scope import (
    EMPTY_EVIDENCE,
    attach_execution_evidence,
    begin_request_scope,
    end_request_scope,
    evidence_on,
    execution_evidence_of,
    publish_execution,
)
from .contracts import (
    DesktopClient,
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)

#: Response statuses the ``serve()`` loop treats as ``ok=False``
#: (``src/session.py:1220-1226``).  A dispatch that returns one of these is
#: a domain-level failure (action did not achieve its expectation), not a
#: transport error — the typed client mirrors that distinction exactly.
#: ``refused`` is the exact-authority verdict: the operation was
#: denied before any effect, so it is a definitive ``ok=False`` whose
#: ``error.code`` names the denial (``route_unqualified``, ``mode_required``,
#: ...) — never a transport error and never retried as best-effort.
_ERROR_STATUSES = frozenset(
    {"error", "action_failed", "expectation_failed", "failed", "partial", "refused"}
)

#: Statuses whose result carries a domain ``error``/``refusal`` code and a
#: definitive not-retryable verdict. These keep the session result attached
#: on the response: the refusal receipt and authorization decision ARE the
#: detail a caller needs.
_CODED_ERROR_STATUSES = frozenset({"refused", "error"})


@runtime_checkable
class _Dispatchable(Protocol):
    """The session surface the typed client depends on.

    Kepts deliberately narrow: ``process`` (dispatch + journal), ``_hello``
    (version negotiation), ``close`` (teardown), and the two protocol
    constants.  Replay's existing ``_Dispatchable`` is the same shape.
    """

    PROTOCOL_VERSION: int
    COMMANDS: tuple

    def process(self, request: Dict[str, Any]) -> Dict[str, Any]: ...

    def _hello(self, request: Dict[str, Any]) -> Dict[str, Any]: ...

    def close(self) -> None: ...


def _to_dispatch_dict(request: Request) -> Dict[str, Any]:
    """Project a typed ``Request`` onto the flat dict ``process()`` expects.

    ``process()`` reads ``command`` and the command-specific args from one
    dict (``src/session.py:923``); ``id`` and ``client_protocol`` ride
    along for correlation and handshake.  This is the inverse of the
    ``serve()`` loop's ``json.loads`` → ``process`` path.
    """
    dispatch: Dict[str, Any] = {"command": request.command, **request.args}
    if request.id is not None:
        dispatch["id"] = request.id
    if request.client_protocol is not None:
        dispatch["client_protocol"] = request.client_protocol
    dispatch["transport"] = request.transport
    return dispatch


class InProcessClient:
    """Typed facade over one ``DesktopSession``.

    Construction is cheap (no copy of session state).  ``process`` and
    ``hello`` project the session's dict results onto the typed envelopes;
    ``close`` delegates.  The wrapped session is exposed via ``session``
    for setup/teardown (attach, scenario_start) that is not part of the
    dispatch contract.
    """

    typed_contract = True

    def __init__(self, session: _Dispatchable) -> None:
        self._session = session

    @property
    def session(self) -> _Dispatchable:
        """The wrapped session (for setup/teardown outside the contract)."""
        return self._session

    @property
    def protocol(self) -> int:
        return int(getattr(self._session, "PROTOCOL_VERSION", 0))

    @property
    def commands(self) -> Tuple[str, ...]:
        return tuple(getattr(self._session, "COMMANDS", ()))

    @property
    def closed(self) -> bool:
        return bool(getattr(self._session, "closed", False))

    def process(self, request: Request) -> Response:
        """Dispatch one typed request and return one typed response."""
        if not isinstance(request, Request):
            raise TypeError(f"request must be Request, got {type(request).__name__}")
        dispatch = _to_dispatch_dict(request)
        try:
            result = self._session.process(dispatch)
        except BaseException as exc:  # noqa: BLE001 — mirrors serve()'s broad catch
            # `BaseException`: a cancellation raised after a real write is
            # exactly the case whose live envelope must not go missing. The
            # journal already has it; without this the caller saw nothing
            # at all, which reads as a known NO.
            # The session attached its immutable snapshot to this exception
            # before unwinding, and this is the hop that used to throw the
            # exception away: `ErrorPayload` has no dispatch field, so the
            # MCP projection downstream rebuilt a receipt with no dispatch
            # keys at all - which the contract reads as a known NO, over a
            # desktop the raising command may really have written to. The
            # journal knew; the live surface did not. Details carry it now.
            details: Dict[str, Any] = {}
            evidence = execution_evidence_of(exc)
            if evidence is not None and not evidence.is_empty():
                details["dispatched"] = evidence.dispatched
                details["execution"] = evidence.to_dict()
            # A raising `attach` may already have retired the popup-selection
            # authority. The retirement rides the exception exactly as the
            # evidence does, and is published beside it, never dropped.
            retired = getattr(exc, "popup_authority_retired", None)
            if isinstance(retired, dict):
                details["popup_authority_retired"] = dict(retired)
            # The operation's receipt, frozen when it unwound (grant, mode,
            # route, effects, applied prefix, uncertainty, retry safety), rides
            # the exception the same way; the journal already records it, and a
            # caller is owed the same authorization evidence for the request.
            receipt = getattr(exc, "authorization", None)
            if isinstance(receipt, dict):
                details["authorization"] = copy.deepcopy(receipt)
            if not isinstance(exc, Exception):
                # Cancellation is never swallowed into a receipt. The
                # snapshot is re-attached (so no frame above can lose it)
                # and the interrupt continues; `serve_jsonl` emits the
                # envelope for it before re-raising in turn.
                if evidence is not None:
                    attach_execution_evidence(exc, evidence)
                raise
            return Response(
                ok=False,
                protocol=self.protocol,
                request_id=request.id if request.id is not None else "",
                error=ErrorPayload(
                    type=type(exc).__name__,
                    message=str(exc),
                    details=details,
                ),
                transport=request.transport,
            )
        status = result.get("status") if isinstance(result, dict) else None
        if isinstance(status, str) and status in _ERROR_STATUSES:
            # A refused/errored session result names its own denial code and
            # verdict, and the result IS the detail (refusal receipt,
            # authorization decision, attach candidates) — keep it attached
            # instead of burying it in error.details alone.
            coded = status in _CODED_ERROR_STATUSES
            code: Optional[str] = None
            if coded and isinstance(result, dict):
                code = result.get("error") if result.get("error") else None
                refusal = result.get("refusal")
                if not code and isinstance(refusal, dict):
                    code = refusal.get("code")
            return Response(
                ok=False,
                protocol=self.protocol,
                request_id=request.id if request.id is not None else "",
                result=result if (coded and isinstance(result, dict)) else None,
                error=ErrorPayload(
                    type="Refused" if status == "refused" else "ActionFailed",
                    message=self._failure_message(dispatch, result),
                    details=result if isinstance(result, dict) else None,
                    code=code,
                    retryable=False if coded else None,
                ),
                transport=request.transport,
            )
        return Response(
            ok=True,
            protocol=self.protocol,
            request_id=request.id if request.id is not None else "",
            result=result if isinstance(result, dict) else {"value": result},
            transport=request.transport,
        )

    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        """Run the version handshake; return advertised capabilities."""
        result = self._session._hello({"client_protocol": client_protocol})
        return ServerCapabilities(
            protocol_version=result["protocol"],
            min_client_protocol=result["min_client_protocol"],
            commands=tuple(result.get("commands", ())),
            transports=(Transport.IN_PROCESS.value,),
            generation=0,
        )

    def close(self) -> None:
        """Delegate to the wrapped session's teardown."""
        self._session.close()

    def _failure_message(
        self, dispatch: Dict[str, Any], result: Dict[str, Any]
    ) -> str:
        """Extract the human-readable failure message (mirrors ``serve()``)."""
        entry = result.get("trace_entry")
        if isinstance(entry, dict) and entry.get("error"):
            return str(entry["error"])
        if result.get("error"):
            return str(result["error"])
        diagnose = getattr(self._session, "_diagnose_silent_failure", None)
        if callable(diagnose):
            try:
                return str(diagnose(dispatch, result)) or "action failed"
            except Exception:  # noqa: BLE001 — diagnosis must never mask the failure
                pass
        return "action failed"


def response_to_wire(response: Response) -> Dict[str, Any]:
    """Project a typed ``Response`` onto the ``serve()`` wire envelope.

    Success: ``{id, ok: true, result: {...}, protocol}``.
    Failure: ``{id, ok: false, error: {type, message, code?, retryable?},
    result?: {...}, protocol}``.  A refused/errored session result keeps
    ``ok`` false on the wire and still carries the session result (its
    refusal receipt and authorization decision) as ``result``; ``code`` and
    ``retryable`` ride the error object when the verdict named them.
    """
    wire: Dict[str, Any] = {
        "id": response.request_id,
        "ok": response.ok,
        "protocol": response.protocol,
    }
    if response.ok:
        wire["result"] = response.result
    else:
        err = response.error or ErrorPayload(type="Unknown", message="unknown error")
        error_field: Dict[str, Any] = {"type": err.type, "message": err.message}
        if err.code is not None:
            error_field["code"] = err.code
        if err.retryable is not None:
            error_field["retryable"] = err.retryable
        wire["error"] = error_field
        if response.result is not None:
            wire["result"] = response.result
        elif err.details:
            wire["result"] = err.details
    return wire


def response_evidence(response: Response):
    """The execution evidence a typed response already carries.

    For a proxy lane the answering process is somewhere else, so this is the
    ONLY witness: the caller's own scope measured nothing because nothing
    happened here. Both sides are read, because a domain failure carries its
    facts in ``error.details`` and a success carries them in ``result`` -
    and a cancellation, a deadline and a lost witness each arrive as one of
    those two shapes.
    """
    evidence = EMPTY_EVIDENCE
    if isinstance(response.result, dict):
        evidence = evidence.merged(evidence_on(response.result))
    if response.error is not None and isinstance(response.error.details, dict):
        evidence = evidence.merged(evidence_on(response.error.details))
    return evidence


def serve_jsonl(
    client: Union[InProcessClient, DesktopClient],
    input_stream: TextIO,
    output_stream: TextIO,
    *,
    initial_status: Optional[Dict[str, Any]] = None,
    initial_observation: Optional[Dict[str, Any]] = None,
) -> None:
    """Serve newline-JSON requests through the typed client (transport).

    A transport sibling of ``DesktopSession.serve()``: emits a ``ready``
    envelope, reads newline-delimited JSON requests, dispatches each
    through ``client.process``, and writes one ``response_to_wire`` line
    per request.  Stops on ``close`` or EOF; closes the client in
    ``finally``.  The wire output is byte-equivalent to ``serve()`` for the
    same input — asserted by ``tests/sdk/test_client.py``.
    """
    write = getattr(getattr(client, "session", None), "_write_response", None)

    def _emit(envelope: Dict[str, Any]) -> None:
        if callable(write):
            write(output_stream, envelope)
        else:
            import json

            output_stream.write(json.dumps(envelope) + "\n")
            output_stream.flush()

    _emit(
        {
            "event": "ready",
            "ok": True,
            "protocol": client.protocol,
            "result": {"status": initial_status, "observation": initial_observation},
        }
    )
    try:
        for raw_line in input_stream:
            t_line = time.monotonic()
            if not raw_line.strip():
                continue
            command = None
            request_id = None
            # Each request is its own dispatch scope on the companion side.
            # The caller cannot see this process's ContextVar, so whatever
            # crossed the boundary here has to travel back on the wire.
            dispatch, dispatch_token = begin_request_scope()
            try:
                import json

                payload = json.loads(raw_line)
                if isinstance(payload, dict):
                    request_id = payload.get("id")
                command = payload.get("command") if isinstance(payload, dict) else None
                if not isinstance(command, str) or not command:
                    raise ValueError("request must name a command")
                args = {
                    k: v
                    for k, v in (payload.items() if isinstance(payload, dict) else [])
                    if k not in ("command", "id", "client_protocol")
                }
                request = Request(
                    command=command,
                    args=args,
                    id=request_id,
                    client_protocol=(
                        payload.get("client_protocol")
                        if isinstance(payload, dict)
                        else None
                    ),
                    transport=Transport.STDIO.value,
                )
                t_parsed = time.monotonic()
                response = client.process(request)
                t_dispatched = time.monotonic()
            except BaseException as exc:  # noqa: BLE001 — mirrors serve()'s broad catch
                t_parsed = t_dispatched = None
                # `BaseException`, because a cancellation after a real write
                # must still produce its frame. It is re-raised below, after
                # the envelope carrying the evidence has been emitted.
                interrupted = None if isinstance(exc, Exception) else exc
                # An exception raised after platform activity carries its own
                # immutable snapshot; join it so the frame cannot report less
                # than the raiser measured.
                carried = execution_evidence_of(exc)
                if carried is not None:
                    dispatch.merge_evidence(
                        carried, method=str(command or "request"), origin="exception"
                    )
                retired = getattr(exc, "popup_authority_retired", None)
                response = Response(
                    ok=False,
                    protocol=client.protocol,
                    request_id=request_id if request_id is not None else "",
                    error=ErrorPayload(
                        type=type(exc).__name__,
                        message=str(exc),
                        details=(
                            {"popup_authority_retired": dict(retired)}
                            if isinstance(retired, dict)
                            else {}
                        ),
                    ),
                    transport=Transport.STDIO.value,
                )
            else:
                interrupted = None
            finally:
                end_request_scope(dispatch_token)
            wire = response_to_wire(response)
            # The answering process may be another one entirely (a daemon
            # socket, a companion pipe), and then THIS scope measured
            # nothing: the request's only witness is the evidence that came
            # back on the response. Stamping the local snapshot over it
            # published `dispatched: false` on the envelope while the very
            # same frame carried `primary: true, effect: applied` inside
            # `result` - one frame contradicting itself, and a remote
            # UNKNOWN collapsed to a local known NO.
            #
            # So the remote facts are decoded and joined into the request
            # scope first (the remote's own "primary" is the mutation THIS
            # caller asked for, so it is filed under the caller's
            # ownership), and the envelope is then published from the join
            # rather than assigned from the local half.
            remote = response_evidence(response)
            if not remote.is_empty():
                dispatch.merge_evidence(
                    remote, method=str(command or "request"), origin="proxy"
                )
            evidence = dispatch.evidence().merged(remote)
            publish_execution(wire, evidence, force=True)
            # The inner result is republished from the SAME join, so the
            # envelope and the payload it carries cannot disagree. Skipped
            # when nothing at all was measured, so an all-NO read frame
            # does not grow two keys whose absence already reads as NO.
            inner = wire.get("result")
            if isinstance(inner, dict) and not evidence.is_empty():
                publish_execution(inner, evidence, force=True)
            t_wire = time.monotonic()
            if command == "observe" and t_parsed is not None:
                # Protocol-span receipts: parse = json.loads + Request build; dispatch = the whole
                # typed process() span (bundle + post work live inside);
                # wire = response_to_wire serialization. Emit (stdout
                # write of one ~13KB line) is measured externally by the
                # harness end-to-end per line.
                wire["protocol_timing"] = {
                    "parse_ms": round((t_parsed - t_line) * 1000.0, 3),
                    "dispatch_ms": round(
                        (t_dispatched - t_parsed) * 1000.0, 3
                    ),
                    "wire_ms": round((t_wire - t_dispatched) * 1000.0, 3),
                }
            _emit(wire)
            if interrupted is not None:
                # The frame is on the wire; the interrupt continues.
                raise interrupted
            if response.ok and isinstance(payload, dict) and payload.get("command") == "close":
                break
    finally:
        client.close()
