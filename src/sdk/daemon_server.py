"""Local same-user daemon over a mode-0600 Unix socket.

The daemon is a long-lived same-user process that serves the typed runtime
contract over a Unix-domain socket under ``XDG_RUNTIME_DIR``. It
hosts one ``DesktopSession`` (via the ``InProcessClient``) and
dispatches newline-JSON request frames through it, mirroring the ``serve()``
stdio loop over a different transport.

Design rules:

- **Local only.** The socket is ``AF_UNIX`` under ``XDG_RUNTIME_DIR``; it
  binds no TCP port and accepts no network connection. Mode
  ``0600``, same-user ownership, verified on bind and on every accept;
  drift is detected and refused.
- **Negotiate before dispatch.** A desktop-capable command dispatched before
  a successful ``hello`` is refused ``version_mismatch``.
- **Serialize native input.** One dispatch lock serializes all dispatch
  (``DesktopSession`` is not thread-safe).
- **Health ≠ readiness.** ``__health`` reports process liveness (pid,
  uptime, socket); ``__readiness`` reports desktop readiness (session
  attached and responsive). They are distinct.
- **Generation-stamped.** The version file records the runtime generation;
  a client that handshakes at generation N is refused ``stale_generation``
  after a restart advances the generation.

The framing is newline-delimited JSON with a bounded max-line-length guard
(consistent with ``serve()``). Malformed frames produce a
typed refusal and drop the frame, never the connection.
"""

from __future__ import annotations

import json
import fcntl
import os
import selectors
import socket
import socketserver
import stat
import struct
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from ..platform import authority as _authority
from ..session_authority import SESSION_OWNER_DAEMON
from ..platform.dispatch_scope import (
    NO,
    begin_request_scope,
    end_request_scope,
    evidence_on,
)
from .client import InProcessClient, _ERROR_STATUSES, response_to_wire
from .contracts import (
    CancellationOutcome,
    CancellationReceipt,
    CancellationToken,
    ErrorPayload,
    Request,
    Response,
    SdkRefusal,
    SdkRefusalReason,
    Transport,
)

#: Maximum size of one request frame (bytes).  Oversized frames refuse
#: ``backpressure`` and drop — they never allocate unbounded buffers.
MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB

#: How long ``stop()`` waits for the request being dispatched before it
#: reports that dispatch did not drain.
_DRAIN_TIMEOUT_S = 5.0

#: How long ``__readiness`` waits for the dispatch lock before answering
#: from the last read.
_READINESS_WAIT_S = 0.25

#: Commands that are safe to run without the dispatch lock (pure reads of
#: immutable state).  The conservative choice is to serialize
#: all dispatch; this set is reserved for the read/mutation split
#: and currently routes everything through the lock.
_READ_ONLY_COMMANDS: frozenset = frozenset()


def _default_runtime_dir() -> Path:
    """The per-user runtime dir (``$XDG_RUNTIME_DIR``), per the L6 convention."""
    rd = os.environ.get("XDG_RUNTIME_DIR")
    if not rd:
        raise RuntimeError(
            "XDG_RUNTIME_DIR is not set; the daemon requires a per-user "
            "runtime directory (the L6/scenario convention)"
        )
    return Path(rd)


def _refusal_response(
    refusal: SdkRefusal,
    *,
    protocol: int,
    request_id: Any = "",
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a wire envelope for a fail-closed refusal."""
    error: Dict[str, Any] = {"type": refusal.reason, "message": refusal.detail}
    if details:
        error["details"] = details
    return {
        "id": request_id,
        "ok": False,
        "protocol": protocol,
        "error": error,
    }


class _DaemonHandler(socketserver.StreamRequestHandler):
    """One connected client's request loop (one thread per connection)."""

    def handle(self) -> None:
        daemon: "DaemonServer" = self.server.daemon  # type: ignore[attr-defined]
        peer_refusal = daemon._authorize_peer(self.connection)
        if peer_refusal is not None:
            try:
                self.wfile.write(
                    (json.dumps(peer_refusal, default=str) + "\n").encode("utf-8")
                )
                self.wfile.flush()
            except OSError:
                pass
            return
        negotiated = False
        client_generation: Optional[int] = None
        try:
            for raw in self.rfile:
                line = raw if isinstance(raw, str) else raw.decode("utf-8", "replace")
                if not line.strip():
                    continue  # skip blank lines — serve() does the same
                response, negotiated_now = daemon._handle_frame(
                    line, negotiated, client_generation
                )
                if negotiated_now is not None:
                    negotiated = True
                    client_generation = negotiated_now
                try:
                    self.wfile.write(
                        (json.dumps(response, default=str) + "\n").encode("utf-8")
                    )
                    self.wfile.flush()
                except OSError:
                    break  # client gone — connection lifetime over
                if response.get("ok") and response.get("result", {}).get("__close"):
                    break
        except OSError:
            pass  # connection reset/EOF mid-read — clean thread exit


#: The serving loop's selector, chosen as ``socketserver`` chooses its own.
_LOOP_SELECTOR = (
    selectors.PollSelector if hasattr(selectors, "PollSelector") else selectors.SelectSelector
)


class _ThreadingUnixServer(socketserver.ThreadingUnixStreamServer):
    """A threaded Unix-socket server whose ``shutdown()`` wakes its own loop.

    ``socketserver``'s loop notices ``shutdown()`` only when its
    ``poll_interval`` select times out, so stopping an idle daemon waited up
    to half a second.  This loop also waits on a private socketpair that
    ``shutdown()`` writes after requesting shutdown.  The pair is created and
    closed with the listening socket and is never connected to it, so a
    wakeup is never accepted, read as a frame or dispatched.  ``shutdown()``
    still returns only after the loop has exited, and the unchanged poll
    interval still bounds a wakeup that could not be written.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._shutdown_requested = False
        self._loop_exited = threading.Event()
        # Serializes every use of the pair against closing it, so no I/O can
        # reach a descriptor number that close() has released.
        self._wakeup_lock = threading.Lock()
        reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self._wakeup_reader, self._wakeup_writer = reader, writer
        try:
            reader.setblocking(False)
            writer.setblocking(False)
            super().__init__(*args, **kwargs)
        except BaseException:
            reader.close()
            writer.close()
            raise

    def serve_forever(self, poll_interval: Optional[float] = 0.5) -> None:
        """``BaseServer.serve_forever`` with the wakeup reader also watched.

        One ready connection is handled per iteration, then
        ``service_actions()``, exactly as before; a readable wakeup reader
        only ends the wait.  Completion is signalled after the loop exits.
        """
        self._loop_exited.clear()
        try:
            with _LOOP_SELECTOR() as selector:
                selector.register(self, selectors.EVENT_READ)
                selector.register(self._wakeup_reader, selectors.EVENT_READ)
                while not self._shutdown_requested:
                    ready = selector.select(poll_interval)
                    # shutdown() requested during select(): exit immediately.
                    if self._shutdown_requested:
                        break
                    for key, _events in ready:
                        if key.fileobj is self:
                            self._handle_ready_connection()
                        else:  # only a wakeup left over from an earlier loop
                            with self._wakeup_lock:
                                try:
                                    self._wakeup_reader.recv(64)
                                except BlockingIOError:
                                    pass
                    self.service_actions()
        finally:
            self._shutdown_requested = False
            self._loop_exited.set()

    def _handle_ready_connection(self) -> None:
        """Accept and hand off one connection the selector reported ready.

        The steps of ``socketserver``'s own loop, through its public hooks.
        """
        try:
            request, client_address = self.get_request()
        except OSError:
            return
        if not self.verify_request(request, client_address):
            self.shutdown_request(request)
            return
        try:
            self.process_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
            self.shutdown_request(request)
        except BaseException:
            self.shutdown_request(request)
            raise

    def shutdown(self) -> None:
        """Stop the loop now; block until it has exited, as before."""
        with self._wakeup_lock:
            self._shutdown_requested = True
            try:
                self._wakeup_writer.send(b"\0")
            except OSError:
                # A full buffer is already readable, and a closed pair means
                # server_close() ran, which follows the end of serving.  Either
                # way the request stands: the loop re-checks it after every
                # wait, at most one poll interval apart.
                pass
        self._loop_exited.wait()

    def server_close(self) -> None:
        """Close the listening socket, then the wakeup pair."""
        try:
            super().server_close()
        finally:
            with self._wakeup_lock:
                self._wakeup_reader.close()
                self._wakeup_writer.close()


class DaemonServer:
    """A local same-user daemon hosting one ``DesktopSession`` over a Unix socket.

    Construction does not bind; call ``start()`` (background) or
    ``serve_forever()`` (foreground).  ``stop()`` tears down gracefully.
    """

    def __init__(
        self,
        session: Any,
        *,
        runtime_dir: Optional[Path] = None,
        generation: int = 1,
        socket_name: str = "daemon.sock",
        max_in_flight: int = 8,
    ) -> None:
        self._client = InProcessClient(session)
        self._session = session
        # From here on the daemon owns this session: a peer's ``close`` ends
        # only its own connection (``_handle_frame``), so guidance the session
        # publishes about replacing its worker must name the daemon's
        # operator, never a peer's close and reconnect.
        try:
            session.session_owner = SESSION_OWNER_DAEMON
        except (AttributeError, TypeError):
            pass  # a session object whose owner cannot be set keeps saying its own
        self._generation = int(generation)
        self._namespace = Path(runtime_dir) if runtime_dir else _default_runtime_dir()
        self._namespace = self._namespace / "vtcu"
        self._sock_path = self._namespace / socket_name
        self._pid_path = self._namespace / "daemon.pid"
        self._version_path = self._namespace / "daemon.version"
        self._lock_path = self._namespace / "daemon.lock"
        self._lock_file: Optional[Any] = None
        self._owns_runtime_files = False
        #: One thread at a time runs session code: every dispatched request,
        #: every readiness read, and the hand-over to teardown
        #: (:meth:`_quiesce`). ``DesktopSession`` is not thread-safe, and
        #: the X11 libraries it reads through abort when displays are opened,
        #: queried and closed on several threads at once.
        self._dispatch_lock = threading.Lock()
        #: Set under ``_dispatch_lock`` when the daemon stops: no request and
        #: no readiness read touches the session from then on.
        self._stopping = False
        #: The last readiness read under the lock, answered while the lock
        #: is busy: ``(ready, detail)``.
        self._last_readiness: Optional[Tuple[bool, str]] = None
        self._server: Optional[_ThreadingUnixServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started_at = 0.0
        self._served = 0
        self._refusals: Dict[str, int] = {}
        self._max_in_flight = max(1, int(max_in_flight))
        self._in_flight = 0
        self._in_flight_lock = threading.Lock()
        self._cancel_tokens: Dict[Any, CancellationToken] = {}
        #: One authority revocation per in-flight request, beside its token:
        #: ``__cancel`` revokes the grant of the operation the request is
        #: executing, not only the request's bookkeeping.
        self._revocations: Dict[Any, _authority.Revocation] = {}
        self._request_phases: Dict[Any, str] = {}
        self._cancel_lock = threading.Lock()

    # ── properties ──────────────────────────────────────────────────────

    @property
    def socket_path(self) -> Path:
        return self._sock_path

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def is_serving(self) -> bool:
        return self._server is not None

    @property
    def protocol(self) -> int:
        return self._client.protocol

    # ── lifecycle ───────────────────────────────────────────────────────

    def start(self) -> None:
        """Bind the socket and start serving in a background thread."""
        if self._server is not None:
            raise RuntimeError("daemon already started")
        self._namespace.mkdir(parents=True, exist_ok=True)
        os.chmod(self._namespace, 0o700)
        self._acquire_instance_lock()
        try:
            self._prepare_socket_path()
            self._server = _ThreadingUnixServer(
                str(self._sock_path), _DaemonHandler
            )
            self._owns_runtime_files = True
            self._server.daemon = self  # type: ignore[attr-defined]
            os.chmod(self._sock_path, 0o600)  # mode 0600, same-user only
            self._write_runtime_files()
            self._started_at = time.monotonic()
            self._stopping = False
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="vtcu-daemon",
                daemon=True,
            )
            self._thread.start()
        except Exception:
            self._cleanup()
            raise

    def serve_forever(self) -> None:
        """Bind and serve in the foreground (blocks until ``stop()``)."""
        if self._server is not None:
            raise RuntimeError("daemon already started")
        self._namespace.mkdir(parents=True, exist_ok=True)
        os.chmod(self._namespace, 0o700)
        self._acquire_instance_lock()
        try:
            self._prepare_socket_path()
            self._server = _ThreadingUnixServer(str(self._sock_path), _DaemonHandler)
            self._owns_runtime_files = True
            self._server.daemon = self  # type: ignore[attr-defined]
            os.chmod(self._sock_path, 0o600)
            self._write_runtime_files()
            self._started_at = time.monotonic()
            self._stopping = False
            self._server.serve_forever()
        finally:
            # The loop has ended (stop(), or an interruption of the serving
            # thread): handler threads of connections still open are not
            # joined, so dispatch is handed over before the caller can tear
            # the session down. stop() reports the outcome.
            server = self._server
            if server is not None:
                server.server_close()
            self._quiesce(_DRAIN_TIMEOUT_S)
            self._cleanup()

    def stop(self, drain_timeout: float = _DRAIN_TIMEOUT_S) -> bool:
        """Graceful teardown: stop accepting, drain, remove runtime files.

        Returns whether dispatch is quiescent. ``True``: no request is
        running against the session and none will start - every later frame
        is refused ``transport_closed`` - so the caller may close the
        session. ``False``: a request was still being dispatched after
        ``drain_timeout`` seconds; later ones are refused all the same, but
        that one is still using the session on its handler thread, and a
        caller that closes the session now races it (the two off-lock
        paths). Calling ``stop`` again waits again.
        """
        server, thread = self._server, self._thread
        if server is not None:
            server.shutdown()
            server.server_close()
            if thread is not None:
                thread.join(timeout=5.0)
        drained = self._quiesce(drain_timeout)
        self._cleanup()
        return drained

    def _quiesce(self, timeout: float) -> bool:
        """Hand dispatch over to teardown: wait for the request holding the
        dispatch lock, then mark the daemon stopping under that lock."""
        if not self._dispatch_lock.acquire(timeout=max(0.0, timeout)):
            # Refuse what has not started; the running request is the
            # caller's to wait for (``False``).
            self._stopping = True
            return False
        try:
            self._stopping = True
        finally:
            self._dispatch_lock.release()
        return True

    def _cleanup(self) -> None:
        self._server = None
        self._thread = None
        if self._owns_runtime_files:
            for p in (self._sock_path, self._pid_path, self._version_path):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            self._owns_runtime_files = False
        if self._lock_file is not None:
            try:
                if self._lock_path.exists():
                    self._lock_path.unlink()
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
                self._lock_file.close()
            except OSError:
                pass
            self._lock_file = None

    def _acquire_instance_lock(self) -> None:
        lock_file = open(self._lock_path, "a+", encoding="utf-8")  # noqa: SIM115
        os.chmod(self._lock_path, 0o600)
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            lock_file.close()
            raise RuntimeError(
                f"another daemon owns runtime namespace {self._namespace}"
            ) from exc
        self._lock_file = lock_file

    def _prepare_socket_path(self) -> None:
        """Remove only a proven-stale socket while holding the instance lock."""
        if not self._sock_path.exists():
            return
        try:
            pid_data = json.loads(self._pid_path.read_text())
            prior_pid = int(pid_data.get("pid", 0))
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            prior_pid = 0
        if prior_pid > 0:
            try:
                os.kill(prior_pid, 0)
            except (OSError, ProcessLookupError):
                pass
            else:
                raise RuntimeError(
                    f"live daemon pid {prior_pid} still owns {self._sock_path}"
                )
        self._sock_path.unlink()

    def _write_runtime_files(self) -> None:
        self._pid_path.write_text(
            json.dumps({"pid": os.getpid(), "generation": self._generation})
        )
        self._version_path.write_text(
            json.dumps(
                {
                    "protocol": self.protocol,
                    "generation": self._generation,
                    "commands": list(self._client.commands),
                }
            )
        )
        os.chmod(self._pid_path, 0o600)
        os.chmod(self._version_path, 0o600)

    # ── frame handling ──────────────────────────────────────────────────

    def _handle_frame(
        self, line: str, negotiated: bool, client_generation: Optional[int]
    ) -> Tuple[Dict[str, Any], Optional[int]]:
        """Process one request frame; return (wire_response, new_generation_or_None).

        ``new_generation`` is non-None only when this frame was a successful
        ``hello`` (so the handler marks the connection negotiated).
        """
        line = line.strip()
        if not line:
            return self._refuse(SdkRefusalReason.TRANSPORT_CLOSED, "empty frame"), None
        if len(line.encode("utf-8")) > MAX_FRAME_BYTES:
            return (
                self._refuse(SdkRefusalReason.BACKPRESSURE, "frame too large"),
                None,
            )
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            return (
                self._refuse(
                    SdkRefusalReason.TRANSPORT_CLOSED, f"malformed frame: {exc}"
                ),
                None,
            )
        if not isinstance(payload, dict):
            return (
                self._refuse(SdkRefusalReason.TRANSPORT_CLOSED, "frame not a JSON object"),
                None,
            )
        command = payload.get("command")
        request_id = payload.get("id", "")
        if not isinstance(command, str) or not command:
            return (
                self._refuse(
                    SdkRefusalReason.UNKNOWN_COMMAND,
                    "frame must name a command",
                    request_id=(
                        request_id
                        if not isinstance(request_id, bool)
                        and isinstance(request_id, (str, int))
                        else ""
                    ),
                ),
                None,
            )
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
            return (
                self._refuse(
                    SdkRefusalReason.TRANSPORT_CLOSED,
                    "request id must be a string or integer",
                ),
                None,
            )
        # ── meta-commands (no handshake required) ───────────────────────
        if command == "__health":
            return self._health(request_id), None
        permission_detail = self._permission_drift_detail()
        if permission_detail:
            return (
                self._refuse(
                    SdkRefusalReason.PERMISSION_DRIFT,
                    permission_detail,
                    request_id=request_id,
                ),
                None,
            )
        if command == "__readiness":
            return self._readiness(request_id), None
        if command == "__version":
            return self._version(request_id), None
        if command == "__metrics":
            return self._metrics(request_id), None
        if command == "__cancel":
            return self._cancel(payload, request_id), None
        # ── handshake ────────────────────────────────────────────────────
        if command == "hello":
            return self._handshake(payload, request_id)
        # ── desktop-capable dispatch requires prior negotiation ──────────
        if not negotiated:
            return (
                self._refuse(
                    SdkRefusalReason.VERSION_MISMATCH,
                    "negotiate (hello) before dispatch",
                    request_id=request_id,
                ),
                None,
            )
        if client_generation != self._generation:
            return (
                self._refuse(
                    SdkRefusalReason.STALE_GENERATION,
                    (
                        f"connection bound to generation {client_generation}; "
                        f"daemon is generation {self._generation}"
                    ),
                    request_id=request_id,
                ),
                None,
            )
        # ── close is connection-scoped; daemon session stays alive ───────
        if command == "close":
            # ``close`` is connection-scoped on a multi-client daemon. A
            # client disconnect must not close the daemon-owned DesktopSession
            # out from under other negotiated peers.
            return {
                "id": request_id,
                "ok": True,
                "protocol": self.protocol,
                "result": {
                    "status": "ok",
                    "closing": True,
                    "__close": True,
                },
            }, None
        # One daemon request is one scope, created HERE so it outlives the
        # command and is still readable when the envelope is stamped below.
        # The session's own `request_scope` joins it rather than creating a
        # second one that dies before the wire is written.
        scope, token = begin_request_scope()
        try:
            wire = self._dispatch(
                payload, request_id, Transport.UNIX_SOCKET.value
            )
            # Stamped HERE and not at `_dispatch`'s tail, because the
            # cancellation and deadline paths return early: a cancel that
            # arrives AFTER `self._client.process` dispatched was emitting
            # an evidence-free refusal over a desktop that had really been
            # touched, which is the one shape a client must never read as
            # a safe no-op.
            return self._stamp_execution(wire, scope), None
        finally:
            end_request_scope(token)

    @staticmethod
    def _stamp_execution(wire: Dict[str, Any], scope: Any) -> Dict[str, Any]:
        """Join measured evidence onto the envelope, never overwriting it."""
        if not isinstance(wire, dict) or scope is None:
            return wire
        evidence = scope.evidence().merged(evidence_on(wire))
        if evidence.is_empty() and wire.get("dispatched", NO) is NO:
            return wire
        wire["dispatched"] = evidence.dispatched
        wire["execution"] = evidence.to_dict()
        return wire

    def _handshake(
        self, payload: Dict[str, Any], request_id: Any
    ) -> Tuple[Dict[str, Any], Optional[int]]:
        cp = payload.get("client_protocol")
        try:
            caps = self._client.hello(cp)
        except Exception as exc:  # ProtocolError for below-minimum
            return (
                self._refuse(
                    SdkRefusalReason.VERSION_MISMATCH,
                    str(exc),
                    request_id=request_id,
                ),
                None,
            )
        self._served += 1
        return (
            {
                "id": request_id,
                "ok": True,
                "protocol": self.protocol,
                "result": {
                    **caps.to_dict(),
                    "generation": self._generation,
                },
            },
            self._generation,
        )

    def _dispatch(
        self, payload: Dict[str, Any], request_id: Any, transport: str
    ) -> Dict[str, Any]:
        command = payload.get("command", "")
        deadline_mono = payload.get("deadline_mono")
        if deadline_mono is not None and (
            isinstance(deadline_mono, bool)
            or not isinstance(deadline_mono, (int, float))
        ):
            return self._refuse(
                SdkRefusalReason.TRANSPORT_CLOSED,
                "deadline_mono must be a number",
                request_id=request_id,
            )
        deadline = float(deadline_mono) if deadline_mono is not None else None
        args = {
            k: v
            for k, v in payload.items()
            if k not in ("command", "id", "client_protocol", "deadline_mono")
        }
        # ── deadline pre-check: an already-expired deadline refuses
        # before acquiring the dispatch lock — never start work that cannot
        # finish in time.
        if deadline is not None:
            if time.monotonic() >= deadline:
                return self._cancellation_refusal(
                    SdkRefusalReason.DEADLINE_EXCEEDED,
                    CancellationReceipt(
                        outcome=CancellationOutcome.CANCELLED.value,
                        reason="deadline_exceeded",
                        detail="request deadline elapsed before desktop dispatch",
                    ),
                    request_id=request_id,
                    command=command,
                )
        # ── backpressure cap: refuse when in-flight saturates, rather
        # than queuing unbounded work.
        with self._in_flight_lock:
            if self._in_flight >= self._max_in_flight:
                return self._refuse(
                    SdkRefusalReason.BACKPRESSURE,
                    f"in-flight cap reached ({self._max_in_flight})",
                    request_id=request_id,
                )
            self._in_flight += 1
        token_key = (
            request_id
            if request_id not in ("", None)
            else f"anonymous-{uuid.uuid4().hex}"
        )
        token = CancellationToken()
        revocation = _authority.Revocation()
        with self._cancel_lock:
            if token_key in self._cancel_tokens:
                with self._in_flight_lock:
                    self._in_flight -= 1
                return self._refuse(
                    SdkRefusalReason.BACKPRESSURE,
                    f"duplicate in-flight request id: {request_id}",
                    request_id=request_id,
                )
            self._cancel_tokens[token_key] = token
            self._revocations[token_key] = revocation
            self._request_phases[token_key] = "queued"
        try:
            request = Request(
                command=command,
                args=args,
                id=request_id if request_id != "" else None,
                deadline_mono=deadline,
                transport=transport,
            )
            with self._dispatch_lock:
                if self._stopping:
                    return self._refuse(
                        SdkRefusalReason.TRANSPORT_CLOSED,
                        "the daemon is stopping; the request was not dispatched",
                        request_id=request_id,
                    )
                if token.is_cancelled:
                    receipt = token.record_outcome(
                        CancellationOutcome.CANCELLED.value,
                        reason=token.cancel_reason,
                        detail="cancelled while queued; desktop dispatch did not start",
                    )
                    return self._cancellation_refusal(
                        SdkRefusalReason.CANCELLED,
                        receipt,
                        request_id=request_id,
                        command=command,
                    )
                if deadline is not None and time.monotonic() >= deadline:
                    receipt = token.record_outcome(
                        CancellationOutcome.CANCELLED.value,
                        reason="deadline_exceeded",
                        detail="deadline elapsed while queued; desktop dispatch did not start",
                    )
                    return self._cancellation_refusal(
                        SdkRefusalReason.DEADLINE_EXCEEDED,
                        receipt,
                        request_id=request_id,
                        command=command,
                    )
                with self._cancel_lock:
                    self._request_phases[token_key] = "dispatching"
                # The request's revocation is ambient for exactly this
                # synchronous dispatch: an operation admitted inside it binds
                # to it, so a cancellation accepted from another connection
                # revokes that operation's grant at its sinks
                # instead of only relabelling the response afterwards.
                with _authority.revocation_scope(revocation):
                    response = self._client.process(request)
                if token.is_cancelled:
                    receipt = token.record_outcome(
                        CancellationOutcome.COMPLETED.value,
                        reason=token.cancel_reason,
                        detail="cancel signal arrived during desktop dispatch",
                    )
                    return self._cancellation_refusal(
                        SdkRefusalReason.CANCELLED,
                        receipt,
                        request_id=request_id,
                        command=command,
                        response=response,
                        # Idempotent: joins the canceller's revocation (and
                        # waits for its remote confirmation), so the envelope
                        # and the ``__cancel`` reply report one outcome.
                        revocation=revocation.revoke(token.cancel_reason),
                    )
                if deadline is not None and time.monotonic() >= deadline:
                    receipt = token.record_outcome(
                        CancellationOutcome.INDETERMINATE.value,
                        reason="deadline_exceeded",
                        detail=(
                            "deadline elapsed during desktop dispatch; desktop outcome "
                            "must be reconciled from a fresh observation"
                        ),
                    )
                    return self._cancellation_refusal(
                        SdkRefusalReason.DEADLINE_EXCEEDED,
                        receipt,
                        request_id=request_id,
                        command=command,
                        response=response,
                    )
                token.record_outcome(CancellationOutcome.COMPLETED.value)
        finally:
            with self._cancel_lock:
                self._cancel_tokens.pop(token_key, None)
                self._revocations.pop(token_key, None)
                self._request_phases.pop(token_key, None)
            with self._in_flight_lock:
                self._in_flight -= 1
        if response.ok:
            self._served += 1
        else:
            reason = (response.error.type if response.error else "unknown") or "unknown"
            self._refusals[reason] = self._refusals.get(reason, 0) + 1
        # The envelope is stamped once, in `_handle_frame`, so that the
        # early-return cancellation paths are covered by the same rule.
        return response_to_wire(response)

    def _cancel(self, payload: Dict[str, Any], request_id: Any) -> Dict[str, Any]:
        target_id = payload.get("request_id")
        reason = payload.get("reason", "client_cancelled")
        if (
            isinstance(target_id, bool)
            or not isinstance(target_id, (str, int))
            or target_id == ""
        ):
            return self._refuse(
                SdkRefusalReason.TRANSPORT_CLOSED,
                "__cancel requires a non-empty string or integer request_id",
                request_id=request_id,
            )
        if not isinstance(reason, str):
            return self._refuse(
                SdkRefusalReason.TRANSPORT_CLOSED,
                "cancellation reason must be a string",
                request_id=request_id,
            )
        with self._cancel_lock:
            token = self._cancel_tokens.get(target_id)
            revocation = self._revocations.get(target_id)
            phase = self._request_phases.get(target_id, "not_found")
            if token is not None:
                token.cancel(reason)
        # Outside the registry lock, on this connection's own thread: the
        # request's dispatch is never waited for. Revocation ends the grant of
        # the operation the request is executing at every sink - here first,
        # then in the worker it names - before ``accepted`` is answered, so a
        # caller that reads ``accepted: true`` knows no further effect of the
        # request is admitted (or reads which remote outcome stood in for that).
        result: Dict[str, Any] = {
            "accepted": token is not None,
            "request_id": target_id,
            "phase": phase,
        }
        if token is not None and revocation is not None:
            result["revocation"] = revocation.revoke(reason)
        return {
            "id": request_id,
            "ok": True,
            "protocol": self.protocol,
            "result": result,
        }

    # ── meta-command responses ──────────────────────────────────────────

    def _health(self, request_id: Any) -> Dict[str, Any]:
        return {
            "id": request_id,
            "ok": True,
            "protocol": self.protocol,
            "result": {
                "status": "alive",
                "pid": os.getpid(),
                "uptime_s": round(time.monotonic() - self._started_at, 3),
                "socket": str(self._sock_path),
                "socket_mode_ok": self._socket_mode_ok(),
                "permission_detail": self._permission_drift_detail(),
                "generation": self._generation,
            },
        }

    def _readiness(self, request_id: Any) -> Dict[str, Any]:
        """Desktop readiness: the session is open and attached to a window.

        Read under the dispatch lock, like every other use of the session.
        Answered outside it, this read ran ``session.status()`` - and with
        it the exact binding's X11 liveness read - on the connection's own
        thread while another thread dispatched a request or tore the
        session down. While a request holds the lock the
        answer is the last one read, marked ``busy``; it is never read
        concurrently.
        """
        result: Dict[str, Any] = {"generation": self._generation}
        if not self._dispatch_lock.acquire(timeout=_READINESS_WAIT_S):
            known = self._last_readiness
            result.update(
                ready=bool(known and known[0]),
                busy=True,
                detail=(
                    "a request is being dispatched; "
                    + (
                        f"last read: {known[1]}"
                        if known is not None
                        else "readiness has not been read yet"
                    )
                ),
            )
        else:
            try:
                ready, detail = self._read_readiness()
                self._last_readiness = (ready, detail)
            finally:
                self._dispatch_lock.release()
            result.update(ready=ready, detail=detail)
        return {"id": request_id, "ok": True, "protocol": self.protocol, "result": result}

    def _read_readiness(self) -> Tuple[bool, str]:
        """``(ready, detail)`` from the session (dispatch lock held)."""
        if self._stopping:
            return False, "the daemon is stopping"
        if getattr(self._session, "closed", False):
            return False, "session closed"
        try:
            status = self._session.status()
        except Exception as exc:  # noqa: BLE001
            return False, f"session error: {exc}"
        attached = status.get("attached")
        if attached is None:
            # ``DesktopSession.status()`` reports the attached window, not a
            # flag: the same test the ``windows`` command applies.
            window = status.get("window")
            attached = isinstance(window, dict) and bool(
                window.get("window_id") or window.get("handle") or window.get("title")
            )
        if attached:
            return True, "ready"
        return False, "session not attached to a window"

    def _version(self, request_id: Any) -> Dict[str, Any]:
        return {
            "id": request_id,
            "ok": True,
            "protocol": self.protocol,
            "result": {
                "protocol": self.protocol,
                "generation": self._generation,
                "commands": list(self._client.commands),
                "min_client_protocol": 1,
            },
        }

    def _metrics(self, request_id: Any) -> Dict[str, Any]:
        with self._in_flight_lock:
            in_flight = self._in_flight
        return {
            "id": request_id,
            "ok": True,
            "protocol": self.protocol,
            "result": {
                "served": self._served,
                "in_flight": in_flight,
                "refusals": dict(self._refusals),
                "uptime_s": round(time.monotonic() - self._started_at, 3),
            },
        }

    # ── helpers ─────────────────────────────────────────────────────────

    def _refuse(
        self,
        reason: SdkRefusalReason,
        detail: str,
        request_id: Any = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        self._refusals[reason.value] = self._refusals.get(reason.value, 0) + 1
        return _refusal_response(
            SdkRefusal(reason=reason.value, detail=detail, request_id=request_id),
            protocol=self.protocol,
            request_id=request_id,
            details=details,
        )

    def _cancellation_refusal(
        self,
        reason: SdkRefusalReason,
        receipt: CancellationReceipt,
        *,
        request_id: Any,
        command: str,
        response: Any = None,
        revocation: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        writer = getattr(self._session, "_runjournal", None)
        if writer is not None and hasattr(writer, "record_transport_reconciliation"):
            writer.record_transport_reconciliation(
                request_id=request_id,
                command=command,
                transport=Transport.UNIX_SOCKET.value,
                refusal_reason=reason.value,
                receipt=receipt.to_dict(),
            )
        details: Dict[str, Any] = {"cancellation": receipt.to_dict()}
        # The discarded response is a witness in its own right. For an
        # out-of-process client the desktop work happened over there, so its
        # facts never touched this process's scope and dropping the response
        # dropped them with it - a cancel after a real write reading as a
        # request that never ran. Either SIDE may hold them: a failed
        # response carries its facts in `error.details`, not in `result`.
        error = getattr(response, "error", None)
        for source in (
            getattr(response, "result", None),
            getattr(error, "details", None),
        ):
            carried = evidence_on(source)
            if not carried.is_empty():
                details["dispatched"] = carried.dispatched
                details["execution"] = carried.to_dict()
                break
        # The operation's own receipt is the known prefix kept
        # across cancellation: every effect it admitted, each with the outcome
        # its sink established (applied, declined, may_have_applied), and the
        # retry safety derived from them. The cancellation envelope replaces the
        # response, so it carries that receipt rather than dropping it.
        for source in (
            getattr(response, "result", None),
            getattr(error, "details", None),
        ):
            authorization = source.get("authorization") if isinstance(source, dict) else None
            if isinstance(authorization, dict):
                details["authorization"] = authorization
                break
        if revocation is not None:
            details["revocation"] = revocation
        return self._refuse(
            reason,
            receipt.detail or receipt.reason or reason.value,
            request_id=request_id,
            details=details,
        )

    def _peer_credentials(self, connection: socket.socket) -> Tuple[int, int, int]:
        if not hasattr(socket, "SO_PEERCRED"):
            raise OSError("SO_PEERCRED is unavailable on this platform")
        raw = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        return struct.unpack("3i", raw)

    def _authorize_peer(self, connection: socket.socket) -> Optional[Dict[str, Any]]:
        try:
            pid, uid, gid = self._peer_credentials(connection)
        except OSError as exc:
            return self._refuse(
                SdkRefusalReason.UNAUTHORIZED,
                f"could not prove Unix peer credentials: {exc}",
            )
        if uid != os.getuid():
            return self._refuse(
                SdkRefusalReason.UNAUTHORIZED,
                f"peer uid {uid} does not match daemon uid {os.getuid()}",
            )
        return None

    def _permission_drift_detail(self) -> str:
        try:
            namespace = self._namespace.stat()
            if not stat.S_ISDIR(namespace.st_mode):
                return "runtime namespace is no longer a directory"
            if stat.S_IMODE(namespace.st_mode) != 0o700:
                return (
                    "runtime namespace mode drifted: expected 0700, got "
                    f"{stat.S_IMODE(namespace.st_mode):04o}"
                )
            if namespace.st_uid != os.getuid():
                return (
                    f"runtime namespace uid drifted: expected {os.getuid()}, "
                    f"got {namespace.st_uid}"
                )
            st = self._sock_path.stat()
            if not stat.S_ISSOCK(st.st_mode):
                return "daemon socket path is no longer a Unix socket"
            if stat.S_IMODE(st.st_mode) != 0o600:
                return (
                    "daemon socket mode drifted: expected 0600, got "
                    f"{stat.S_IMODE(st.st_mode):04o}"
                )
            if st.st_uid != os.getuid():
                return (
                    f"daemon socket uid drifted: expected {os.getuid()}, got {st.st_uid}"
                )
        except OSError as exc:
            return f"daemon socket boundary unavailable: {exc}"
        return ""

    def _socket_mode_ok(self) -> bool:
        return not self._permission_drift_detail()
