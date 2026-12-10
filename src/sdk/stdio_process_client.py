"""Typed client for a child process serving the canonical JSONL protocol.

The local daemon is intentionally AF_UNIX-only.  A child process connected by
private inherited stdin/stdout needs no listener and no new wire contract: it
already speaks the frames emitted by :func:`src.sdk.client.serve_jsonl`.

This client owns exactly one child and serializes requests over its pipes.  It
consumes the child's initial ``ready`` event, performs the ordinary ``hello``
handshake, and projects response frames onto the existing SDK dataclasses.
"""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from typing import Any, Dict, Optional, Sequence, TextIO, Tuple

from .contracts import (
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)
from ..platform.dispatch_scope import (
    NO,
    UNKNOWN,
    ExecutionEvidence,
    merge_evidence,
    merge_marks,
)

#: Replies from this lane carry their dispatch fact in the envelope field
#: ``dispatched`` (NO=False / YES=True / UNKNOWN=None); the caller-side join
#: merges it because ContextVars do not cross the child-process boundary.
_COMPANION_ORIGIN = "windows_companion"
#: Sentinel distinguishing "reply carried no mark" from an explicit UNKNOWN.
_NO_DISPATCH_MARK = object()


def _merge_dispatch(dispatched: Optional[bool], *, method: str) -> None:
    """Join one companion-lane dispatch fact into the ambient request scope.

    A no-op when no request scope is active, so bare transports and
    handshakes outside a mutating request record nothing.
    """
    merge_marks(dispatched, method=method, origin=_COMPANION_ORIGIN)


_EOF = object()


class StdioProcessClient:
    """One typed desktop connection over an owned child process's stdio."""

    typed_contract = True

    def __init__(
        self,
        argv: Sequence[str],
        *,
        startup_timeout: float = 20.0,
        request_timeout: float = 30.0,
        stderr: Optional[TextIO] = None,
    ) -> None:
        if not argv or not all(isinstance(item, str) and item for item in argv):
            raise ValueError("argv must contain non-empty strings")
        if startup_timeout <= 0 or request_timeout <= 0:
            raise ValueError("stdio process timeouts must be positive")
        self._argv = tuple(argv)
        self._startup_timeout = float(startup_timeout)
        self._request_timeout = float(request_timeout)
        self._stderr = stderr
        self._process: Optional[subprocess.Popen[str]] = None
        self._reader: Optional[threading.Thread] = None
        self._lines: queue.Queue[Any] = queue.Queue()
        self._request_lock = threading.Lock()
        self._ready: Optional[Dict[str, Any]] = None
        self._caps: Optional[ServerCapabilities] = None
        self._close_sent = False
        self._returncode: Optional[int] = None
        self._ever_started = False
        self._poisoned = False

    @property
    def argv(self) -> Tuple[str, ...]:
        return self._argv

    @property
    def ready(self) -> Optional[Dict[str, Any]]:
        return dict(self._ready) if self._ready is not None else None

    @property
    def initial_status(self) -> Optional[Dict[str, Any]]:
        ready = self._ready or {}
        result = ready.get("result") or {}
        status = result.get("status") if isinstance(result, dict) else None
        return dict(status) if isinstance(status, dict) else None

    @property
    def protocol(self) -> int:
        if self._caps is not None:
            return self._caps.protocol_version
        if self._ready is not None:
            value = self._ready.get("protocol", 0)
            return int(value) if isinstance(value, int) else 0
        return 0

    @property
    def commands(self) -> Tuple[str, ...]:
        if self._caps is not None:
            return self._caps.commands
        status = self.initial_status or {}
        commands = status.get("commands") or ()
        return tuple(item for item in commands if isinstance(item, str))

    @property
    def closed(self) -> bool:
        process = self._process
        return process is None or process.poll() is not None

    @property
    def returncode(self) -> Optional[int]:
        process = self._process
        return process.poll() if process is not None else self._returncode

    def start(self) -> Dict[str, Any]:
        """Launch the child and consume its mandatory initial ready frame."""
        if self._ever_started:
            raise RuntimeError("stdio process client cannot be restarted")
        self._ever_started = True
        process = subprocess.Popen(
            list(self._argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        if process.stdin is None or process.stdout is None:
            process.terminate()
            raise RuntimeError("stdio child did not expose both protocol pipes")
        self._process = process
        self._reader = threading.Thread(
            target=self._read_stdout,
            args=(process.stdout,),
            name="vtcu-stdio-client-reader",
            daemon=True,
        )
        self._reader.start()
        try:
            ready = self._receive(self._startup_timeout)
            if ready.get("event") != "ready" or ready.get("ok") is not True:
                raise ConnectionError(
                    "stdio child did not emit a successful ready event"
                )
            protocol = ready.get("protocol")
            if isinstance(protocol, bool) or not isinstance(protocol, int):
                raise ConnectionError("stdio child ready event omitted protocol")
            self._ready = ready
            return dict(ready)
        except Exception:
            self._abort()
            raise

    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        if self._process is None:
            self.start()
        payload: Dict[str, Any] = {"command": "hello"}
        if client_protocol is not None:
            payload["client_protocol"] = client_protocol
        wire = self._send(payload)
        if not wire.get("ok"):
            error = wire.get("error") or {}
            raise ConnectionError(
                "stdio handshake refused: "
                f"{error.get('type', 'Unknown')}: {error.get('message', '')}"
            )
        result = wire.get("result") or {}
        self._caps = ServerCapabilities(
            protocol_version=int(result.get("protocol", wire.get("protocol", 0))),
            min_client_protocol=int(result.get("min_client_protocol", 0)),
            commands=tuple(result.get("commands") or ()),
            transports=(Transport.STDIO.value,),
            generation=0,
        )
        return self._caps

    def process(self, request: Request) -> Response:
        if not isinstance(request, Request):
            # A request that was never built cannot have crossed the
            # boundary: record the known NO rather than silence.
            _merge_dispatch(NO, method="<invalid-request>")
            raise TypeError(
                f"request must be Request, got {type(request).__name__}"
            )
        if self._poisoned:
            # Refused before anything reached the child.
            _merge_dispatch(NO, method=request.command)
            raise ConnectionError("stdio protocol is closed")
        if self._process is None:
            try:
                self.start()
            except Exception:
                # The child never became ready, so no request reached it.
                _merge_dispatch(NO, method=request.command)
                raise
        payload: Dict[str, Any] = {"command": request.command, **request.args}
        if request.id is not None:
            payload["id"] = request.id
        if request.client_protocol is not None:
            payload["client_protocol"] = request.client_protocol
        if request.deadline_mono is not None:
            payload["deadline_mono"] = request.deadline_mono
        wire = self._send(payload)
        if request.command == "close" and wire.get("ok"):
            self._close_sent = True
            self._poisoned = True
        return self._wire_to_response(wire)

    def close(self) -> None:
        """Close the protocol, then reap only the child this client owns."""
        process = self._process
        if process is None:
            return
        if process.poll() is None and not self._close_sent:
            try:
                with self._request_lock:
                    self._write({"command": "close"})
                    self._close_sent = True
                    self._receive(min(2.0, self._request_timeout))
            except Exception:
                pass
        try:
            if process.stdin is not None:
                process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            self._terminate_and_wait(process)
        self._returncode = process.poll()
        if self._returncode is not None:
            self._process = None
        self._poisoned = True

    def _read_stdout(self, stream: TextIO) -> None:
        try:
            for line in stream:
                self._lines.put(line)
        finally:
            self._lines.put(_EOF)

    def _send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        # ``hello`` is handshake, never a desktop dispatch: its loss points
        # record nothing rather than an UNKNOWN no input could justify.
        dispatch_method = (
            str(payload["command"]) if payload.get("command") != "hello" else None
        )
        with self._request_lock:
            try:
                self._write(payload, dispatch_method=dispatch_method)
                response = self._receive(
                    self._request_timeout, dispatch_method=dispatch_method
                )
                ok = response.get("ok")
                protocol = response.get("protocol")
                if not isinstance(ok, bool):
                    if dispatch_method is not None:
                        # The request was fully written and the child
                        # answered; the unreadable reply leaves the
                        # invocation unestablished.
                        _merge_dispatch(UNKNOWN, method=dispatch_method)
                    raise ConnectionError("stdio response omitted boolean ok")
                if isinstance(protocol, bool) or not isinstance(protocol, int):
                    if dispatch_method is not None:
                        _merge_dispatch(UNKNOWN, method=dispatch_method)
                    raise ConnectionError("stdio response omitted integer protocol")
                if not ok and not isinstance(response.get("error"), dict):
                    if dispatch_method is not None:
                        _merge_dispatch(UNKNOWN, method=dispatch_method)
                    raise ConnectionError(
                        "stdio error response omitted an error object"
                    )
                expected_id = payload.get("id", "")
                actual_id = response.get("id", "")
                if actual_id != expected_id:
                    if dispatch_method is not None:
                        _merge_dispatch(UNKNOWN, method=dispatch_method)
                    raise ConnectionError(
                        "stdio response id mismatch: "
                        f"expected {expected_id!r}, got {actual_id!r}"
                    )
                if dispatch_method is not None:
                    # Join the companion's explicit evidence, if the reply
                    # carried it. Recorded here, BEFORE _abort below can
                    # terminate the only witness on any later failure. The
                    # scoped snapshot is preferred; the bare existential mark
                    # is the compatibility path for a peer that sends only it.
                    evidence = ExecutionEvidence.from_dict(response.get("execution"))
                    if evidence is not None:
                        merge_evidence(
                            evidence,
                            method=dispatch_method,
                            origin=_COMPANION_ORIGIN,
                        )
                    else:
                        mark = response.get("dispatched", _NO_DISPATCH_MARK)
                        if mark is True or mark is False or mark is None:
                            _merge_dispatch(mark, method=dispatch_method)
                return response
            except Exception:
                self._abort()
                raise

    def _write(
        self,
        payload: Dict[str, Any],
        *,
        dispatch_method: Optional[str] = None,
    ) -> None:
        process = self._process
        if (
            self._poisoned
            or process is None
            or process.stdin is None
            or process.poll() is not None
        ):
            if dispatch_method is not None:
                # Refused before a single byte was written.
                _merge_dispatch(NO, method=dispatch_method)
            raise ConnectionError("stdio child is not running")
        try:
            process.stdin.write(json.dumps(payload, default=str) + "\n")
            process.stdin.flush()
        except OSError:
            if dispatch_method is not None:
                # The write began; the child may have consumed some or all
                # of the frame before the pipe failed.
                _merge_dispatch(UNKNOWN, method=dispatch_method)
            raise

    def _receive(
        self,
        timeout: float,
        *,
        dispatch_method: Optional[str] = None,
    ) -> Dict[str, Any]:
        def _mark_unknown() -> None:
            if dispatch_method is not None:
                _merge_dispatch(UNKNOWN, method=dispatch_method)

        try:
            item = self._lines.get(timeout=timeout)
        except queue.Empty as exc:
            # The request was fully written; the child may have acted
            # before the answer deadline passed.
            _mark_unknown()
            raise TimeoutError(
                f"stdio child did not answer within {timeout:.1f}s"
            ) from exc
        if item is _EOF:
            _mark_unknown()
            process = self._process
            code = process.poll() if process is not None else self._returncode
            raise ConnectionError(
                f"stdio child closed the protocol stream (exit={code})"
            )
        try:
            value = json.loads(item)
        except json.JSONDecodeError as exc:
            _mark_unknown()
            raise ConnectionError("stdio child emitted malformed JSON") from exc
        if not isinstance(value, dict):
            _mark_unknown()
            raise ConnectionError("stdio child emitted a non-object frame")
        return value

    def _abort(self) -> None:
        """Poison and reap the child without sending another protocol frame."""
        process = self._process
        if process is None:
            return
        self._close_sent = True
        self._poisoned = True
        try:
            if process.stdin is not None:
                process.stdin.close()
        except OSError:
            pass
        if process.poll() is None:
            self._terminate_and_wait(process)
        self._returncode = process.poll()
        if self._returncode is not None:
            self._process = None

    @staticmethod
    def _terminate_and_wait(process: subprocess.Popen[str]) -> None:
        """Bound cleanup while tolerating a child that exits concurrently."""
        try:
            process.terminate()
        except OSError:
            pass
        try:
            process.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            # The child is already isolated behind owned pipes. Preserve the
            # caller's original protocol failure if the OS cannot reap it.
            pass

    @staticmethod
    def _wire_to_response(wire: Dict[str, Any]) -> Response:
        # The envelope's execution facts belong to the REQUEST, not to the
        # payload, so they must be lifted onto whichever side of the response
        # survives. Dropping them here is how a companion error that is known
        # to have executed arrived at MCP as a silent NO: `ErrorPayload` has
        # no dispatch field, and the projection below defaults a missing key
        # to "not dispatched".
        execution = wire.get("execution")
        dispatched = wire.get("dispatched", _NO_DISPATCH_MARK)
        def _carry(payload: Dict[str, Any]) -> Dict[str, Any]:
            if isinstance(execution, dict):
                payload.setdefault("execution", execution)
            if dispatched is True or dispatched is None:
                # YES survives on error; UNKNOWN survives as UNKNOWN. A
                # known NO is left to the established absent-key reading so
                # no artificial record is minted.
                payload["dispatched"] = dispatched
            elif dispatched is False:
                payload.setdefault("dispatched", False)
            return payload

        if wire.get("ok"):
            result = wire.get("result")
            if not isinstance(result, dict):
                result = {"value": result}
            return Response(
                ok=True,
                protocol=int(wire.get("protocol", 0)),
                request_id=wire.get("id", ""),
                result=_carry(result),
                transport=Transport.STDIO.value,
            )
        error = wire.get("error") or {}
        details = wire.get("result")
        return Response(
            ok=False,
            protocol=int(wire.get("protocol", 0)),
            request_id=wire.get("id", ""),
            error=ErrorPayload(
                type=str(error.get("type") or "Unknown"),
                message=str(error.get("message") or ""),
                details=_carry(details if isinstance(details, dict) else {}),
            ),
            transport=Transport.STDIO.value,
        )
