"""Client for the local daemon's Unix-socket transport.

Connects to the mode-0600 Unix socket the ``DaemonServer`` binds under
``XDG_RUNTIME_DIR``, performs the ``hello`` handshake, and speaks the typed
runtime contract over newline-JSON frames.  Mirrors the server's framing
exactly (``response_to_wire`` shape).  Detects stale generations after a
daemon restart and refuses rather than silently re-resolving.
"""

from __future__ import annotations

import json
import socket
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from ..platform.dispatch_scope import mark_unknown
from .contracts import (
    ErrorPayload,
    Request,
    Response,
    SdkRefusalReason,
    ServerCapabilities,
    Transport,
)


#: Sentinel distinguishing "envelope carried no mark" from an explicit UNKNOWN.
_NO_MARK = object()


class DaemonClient:
    """One connection to a running ``DaemonServer``.

    Usage::

        client = DaemonClient()
        caps = client.handshake(client_protocol=10)
        resp = client.request(Request(command="status"))
        client.close()

    The socket is ``AF_UNIX`` only; the client refuses any non-local
    address (remote networking stays disabled).
    """

    typed_contract = True

    def __init__(
        self,
        socket_path: Optional[Path] = None,
        *,
        timeout: float = 30.0,
    ) -> None:
        import os

        if socket_path is None:
            rd = os.environ.get("XDG_RUNTIME_DIR")
            if not rd:
                raise RuntimeError("XDG_RUNTIME_DIR is not set")
            socket_path = Path(rd) / "vtcu" / "daemon.sock"
        self._socket_path = Path(socket_path)
        self._timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._generation: Optional[int] = None
        self._caps: Optional[ServerCapabilities] = None

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    @property
    def generation(self) -> Optional[int]:
        return self._generation

    @property
    def capabilities(self) -> Optional[ServerCapabilities]:
        return self._caps

    @property
    def protocol(self) -> int:
        return self._caps.protocol_version if self._caps else 10

    @property
    def commands(self) -> Tuple[str, ...]:
        return self._caps.commands if self._caps else ()

    @property
    def closed(self) -> bool:
        return self._sock is None
    # ── connection ──────────────────────────────────────────────────────

    def connect(self) -> None:
        """Open the Unix socket.  Raises if the socket is absent or not a socket."""
        if self._sock is not None:
            raise RuntimeError("already connected")
        if not self._socket_path.exists():
            raise FileNotFoundError(f"daemon socket not found: {self._socket_path}")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._timeout)
        sock.connect(str(self._socket_path))
        self._sock = sock

    def handshake(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        """Connect (if needed) and run the ``hello`` negotiation.

        Raises ``ConnectionError`` if the daemon's generation has advanced
        past a previously observed generation (stale-generation refusal).
        """
        if self._sock is None:
            self.connect()
        resp = self._send({"command": "hello", "client_protocol": client_protocol})
        if not resp["ok"]:
            raise ConnectionError(
                f"handshake refused: {resp.get('error', {}).get('type')}: "
                f"{resp.get('error', {}).get('message')}"
            )
        result = resp["result"]
        gen = result.get("generation", 0)
        if self._generation is not None and gen != self._generation:
            raise ConnectionError(
                f"stale generation: client bound to {self._generation}, "
                f"daemon at {gen} (restart invalidated the binding)"
            )
        self._generation = gen
        self._caps = ServerCapabilities(
            protocol_version=result["protocol_version"],
            min_client_protocol=result["min_client_protocol"],
            commands=tuple(result.get("commands", ())),
            transports=(Transport.UNIX_SOCKET.value,),
            generation=gen,
        )
        return self._caps
    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        """Alias for handshake() to satisfy the DesktopClient protocol."""
        return self.handshake(client_protocol)

    def process(self, request: Request) -> Response:
        """Dispatch a typed Request over the daemon socket."""
        if not isinstance(request, Request):
            raise TypeError(f"request must be Request, got {type(request).__name__}")
        return self.request(request)

    def request(self, request: Request) -> Response:
        """Send one typed request; return the typed response."""
        if self._sock is None:
            raise RuntimeError("not connected — call handshake() first")
        payload: Dict[str, Any] = {"command": request.command, **request.args}
        if request.id is not None:
            payload["id"] = request.id
        if request.client_protocol is not None:
            payload["client_protocol"] = request.client_protocol
        if request.deadline_mono is not None:
            payload["deadline_mono"] = request.deadline_mono
        wire = self._send(payload)
        return self._wire_to_response(wire)

    def cancel(self, request_id: Union[str, int], *, reason: str = "client_cancelled") -> Dict[str, Any]:
        """Signal cancellation for an in-flight request on another connection.

        The request being cancelled may have the primary connection blocked in
        synchronous desktop dispatch, so cancellation deliberately uses a
        short-lived side connection.  The returned control receipt only says
        whether the signal found an active request; the original request's
        response carries the authoritative cancellation outcome.
        """
        if (
            isinstance(request_id, bool)
            or not isinstance(request_id, (str, int))
            or request_id == ""
        ):
            raise ValueError("request_id must be a non-empty string or an integer")
        if not isinstance(reason, str):
            raise ValueError("reason must be a str")
        control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        control.settimeout(self._timeout)
        try:
            control.connect(str(self._socket_path))
            payload = {
                "command": "__cancel",
                "id": f"cancel-{uuid.uuid4().hex}",
                "request_id": request_id,
                "reason": reason,
            }
            control.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = bytearray()
            while b"\n" not in buf:
                chunk = control.recv(65536)
                if not chunk:
                    raise ConnectionError("daemon closed the cancellation connection")
                buf.extend(chunk)
            wire = json.loads(buf.split(b"\n", 1)[0].decode("utf-8", "replace"))
            if not wire.get("ok"):
                raise RuntimeError(f"cancellation failed: {wire.get('error')}")
            return wire.get("result", {})
        finally:
            control.close()

    def meta(self, command: str) -> Dict[str, Any]:
        """Send a meta-command (``__health``/``__readiness``/``__version``/``__metrics``).

        These do not require a handshake; they query daemon state directly.
        """
        if self._sock is None:
            self.connect()
        resp = self._send({"command": command})
        if not resp["ok"]:
            raise RuntimeError(f"{command} failed: {resp.get('error')}")
        return resp["result"]

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._send_raw({"command": "close"})
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # ── internals ───────────────────────────────────────────────────────

    def _send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self._send_raw(payload)
        wire = self._recv()
        # Identity, exactly as the stdio companion enforces it. A frame left
        # on the socket by an earlier request would otherwise be accepted as
        # THIS request's answer, and its execution evidence read as ours -
        # evidence about a mutation we did not make.
        expected = payload.get("id", "")
        actual = wire.get("id", "")
        if expected != "" and actual != expected:
            mark_unknown()
            raise ConnectionError(
                "daemon response id mismatch: "
                f"expected {expected!r}, got {actual!r}"
            )
        return wire

    def _send_raw(self, payload: Dict[str, Any]) -> None:
        assert self._sock is not None
        data = (json.dumps(payload, default=str) + "\n").encode("utf-8")
        try:
            self._sock.sendall(data)
        except OSError:
            # `sendall` may fail having already delivered part - or all - of
            # the frame, so the daemon may have acted on it. The write
            # beginning destroys the knowledge that nothing ran; it does not
            # establish that nothing ran, which is what a silent NO claimed.
            mark_unknown()
            raise

    def _recv(self) -> Dict[str, Any]:
        assert self._sock is not None
        buf = bytearray()
        while True:
            try:
                chunk = self._sock.recv(65536)
            except OSError:
                # The request was fully written; the daemon may have acted
                # before the socket failed. A mutating leg cannot be
                # established either way and must not collapse to a known NO.
                mark_unknown()
                raise
            if not chunk:
                mark_unknown()
                raise ConnectionError("daemon closed the connection")
            buf.extend(chunk)
            if b"\n" in chunk:
                break
        line = buf.split(b"\n", 1)[0].decode("utf-8", "replace")
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            mark_unknown()
            raise ConnectionError("daemon emitted malformed JSON")
        if not isinstance(value, dict):
            # Validated BEFORE any member access, so a non-object frame
            # cannot unwind past the merge above and leave the request with
            # no evidence at all.
            mark_unknown()
            raise ConnectionError("daemon emitted a non-object frame")
        return value

    @staticmethod
    def _wire_to_response(wire: Dict[str, Any]) -> Response:
        ok = wire.get("ok", False)
        protocol = wire.get("protocol", 0)
        request_id = wire.get("id", "")
        transport = Transport.UNIX_SOCKET.value
        # The envelope's execution facts belong to the REQUEST, so they are
        # lifted onto whichever side of the response survives - exactly as
        # the stdio lane does. Without this the daemon lane published
        # strictly weaker evidence than its sibling for the same failure.
        execution = wire.get("execution")
        dispatched = wire.get("dispatched", _NO_MARK)

        def _carry(payload: Any) -> Dict[str, Any]:
            carried = dict(payload) if isinstance(payload, dict) else {}
            if isinstance(execution, dict):
                carried.setdefault("execution", execution)
            if dispatched is True or dispatched is None:
                carried["dispatched"] = dispatched
            elif dispatched is False:
                carried.setdefault("dispatched", False)
            return carried

        if ok:
            result = wire.get("result")
            return Response(
                ok=True,
                protocol=protocol,
                request_id=request_id,
                result=_carry(result) if isinstance(result, dict) else result,
                transport=transport,
            )
        # A failed SESSION result crosses as the envelope's ``result``
        # (``response_to_wire``): its refusal and receipt, the authorization
        # decision, ``retry_allowed`` and ``next`` - and the error carries the
        # verdict's own ``code`` and ``retryable``. A refusal of the daemon's
        # own (cancellation, deadline, transport) carries ``error.details``
        # instead; no frame carries both. Either is decoded as the in-process
        # client produced it: the detail on ``error.details``, and on
        # ``result`` too when the verdict was coded. Rebuilding the error from
        # type and message alone handed the peer a failure without the
        # refusal it had to act on or the statement that it is not retryable.
        err = wire.get("error")
        err = err if isinstance(err, dict) else {}
        body = wire.get("result")
        own = err.get("details")
        details = _carry(own if isinstance(own, dict) else body if isinstance(body, dict) else {})
        code = err.get("code") if isinstance(err.get("code"), str) else None
        retryable = err.get("retryable") if isinstance(err.get("retryable"), bool) else None
        coded = code is not None or retryable is not None
        return Response(
            ok=False,
            protocol=protocol,
            request_id=request_id,
            result=details if coded and isinstance(body, dict) and not isinstance(own, dict) else None,
            error=ErrorPayload(
                type=str(err.get("type") or "Unknown"),
                message=str(err.get("message") or ""),
                details=details,
                code=code,
                retryable=retryable,
            ),
            transport=transport,
        )
