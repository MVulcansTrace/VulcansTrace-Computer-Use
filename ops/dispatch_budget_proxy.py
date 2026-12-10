"""Bounded MCP stdio or Unix-socket relay for fresh real-agent collections.

Only admitted ``tools/call`` requests reach the child. Protocol notifications and
response IDs pass through unchanged; neither partial lines nor a blocked child
can extend the task deadline. The deadline covers idle waiting, partial input
lines, and any in-flight write or response wait. No task arguments or response
bodies are logged. The relay rejects malformed MCP input with a JSON-RPC parse
error instead of crashing, and terminates the child process group on every exit
path so nested profile proxies cannot leak after the relay dies.

Every JSONL evidence row and the terminal receipt carry the originating
``collection_id`` so post-hoc audits can rebind dispatch proof to the exact
collector run that produced it.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import socket as _socket
import tempfile
from pathlib import Path
import queue
import select
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Mapping, Sequence, TextIO

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from ops.budget_proxy_evidence import is_task_mutation
from src.sdk.navigation_contract import canonical_json_bytes
from src.mcp_agent_results import _result_outcomes, _strongest_mutation_outcome

PROXY_SCHEMA = "vtcu.real_agent_budget_proxy/2"
ADMISSION_SCHEMA = "vtcu.real_agent_budget_proxy_event/2"
MAX_LOG_BYTES = 1_500_000

_POST_STOP_READ_TOOLS = frozenset({
    "windows", "status", "brief", "observe", "latest_state", "get_node",
    "by_role", "by_label", "children_of", "ancestor_path", "changed_since",
    "events", "watch_status", "wait_for", "wait_delta", "navigation_route",
    "mission_status", "mission_validate",
    # Native reads stay available after a stop; both native input verbs spend
    # mutation budget and remain forbidden after an unknown outcome.
    "compositor_windows", "compositor_capture", "compositor_actions",
})


def _post_stop_read(tool: str, arguments: Mapping[str, Any]) -> bool:
    if tool == "find":
        realization = arguments.get("realization")
        return realization is None or (
            isinstance(realization, Mapping)
            and realization.get("enabled", False) is False
        )
    return tool in _POST_STOP_READ_TOOLS


def _task_stop_reason(
    tool: str, arguments: Mapping[str, Any], response: Mapping[str, Any],
) -> str | None:
    """Inspect decision fields, never recursively interpret UI text as policy."""
    mutation = is_task_mutation(tool, arguments)
    result = response.get("result")
    if "error" in response or not isinstance(result, Mapping):
        return "unknown_mutation" if mutation else None
    bodies = []
    structured = result.get("structuredContent")
    if "structuredContent" in result:
        if not isinstance(structured, Mapping):
            return "malformed_tool_result" if mutation else None
        bodies.append(structured)
    if "content" in result:
        content = result["content"]
        if not isinstance(content, list):
            return "malformed_tool_result" if mutation else None
        text = "\n".join(
            row["text"] for row in content
            if isinstance(row, Mapping) and row.get("type") == "text"
            and isinstance(row.get("text"), str)
        )
        try:
            body = json.loads(text.removeprefix("Error: "))
        except (ValueError, TypeError):
            return "malformed_tool_result" if mutation else None
        if not isinstance(body, Mapping):
            return "malformed_tool_result" if mutation else None
        bodies.append(body)
    if not bodies:
        bodies.append(result)  # Legacy direct JSON tool results.
    outcomes = []
    for body in bodies:
        condition = body.get("postcondition")
        condition = condition if isinstance(condition, Mapping) else {}
        if body.get("terminal") is True or condition.get("terminal") is True:
            return "terminal_result"
        explicit = [
            value for value in (
                condition.get("mutation_outcome"), body.get("outcome"),
                body.get("mission_outcome"),
            ) if isinstance(value, str) and value
        ]
        outcomes.extend(explicit or _result_outcomes(tool, body))
        if tool == "find" and isinstance(body.get("searched_windows"), list):
            for surface in body["searched_windows"]:
                realization = surface.get("realization") if isinstance(surface, Mapping) else None
                dispatch = realization.get("dispatch") if isinstance(realization, Mapping) else None
                if isinstance(dispatch, Mapping) and dispatch.get("outcome") in {"unknown", "ambiguous"}:
                    return "unknown_mutation"
    if mutation:
        if any(value in {"unknown", "ambiguous"} for value in outcomes):
            return "unknown_mutation"
        if "not_applied" in outcomes and any(
            value in {"applied", "verified", "reconciled_applied"} for value in outcomes
        ):
            return "conflicting_mutation_outcomes"
        if result.get("isError") is True and _strongest_mutation_outcome(outcomes) is None:
            return "unknown_mutation"
    return None


def _resolve_proxy_command(
    *, repo: Path, config: Mapping[str, Any], max_requests: int,
    max_mutations: int, deadline_monotonic: float, started_monotonic: float,
    log_path: Path, receipt_path: Path, collection_id: str,
) -> dict[str, Any]:
    if (not isinstance(deadline_monotonic, (int, float))
            or not isinstance(started_monotonic, (int, float))
            or isinstance(deadline_monotonic, bool)
            or isinstance(started_monotonic, bool)
            or not math.isfinite(float(deadline_monotonic))
            or not math.isfinite(float(started_monotonic))
            or float(deadline_monotonic) <= float(started_monotonic)):
        raise ValueError(
            "deadline and started monotonic values must be finite floats with "
            "deadline strictly later than started"
        )
    if not isinstance(collection_id, str) or not collection_id:
        raise ValueError("collection_id is required and must be a non-empty string")
    servers = config.get("mcpServers")
    if not isinstance(servers, Mapping) or not isinstance(servers.get("vtcu"), Mapping):
        raise ValueError("mcp config must define a stdio mcpServers.vtcu entry")
    inner = servers["vtcu"]
    command, arguments = inner.get("command"), inner.get("args", [])
    if (not isinstance(command, str) or not command or not isinstance(arguments, list)
            or not all(isinstance(arg, str) for arg in arguments)):
        raise ValueError("vtcu entry requires a command and an array of string arguments")
    wrapped = dict(inner)
    wrapped.update({
        "command": sys.executable,
        "args": [str(repo/"ops/dispatch_budget_proxy.py"),
                 "--max-requests", str(max_requests), "--max-mutations", str(max_mutations),
                 "--deadline-monotonic", repr(deadline_monotonic),
                 "--started-monotonic", repr(started_monotonic),
                 "--log", str(log_path), "--receipt", str(receipt_path),
                 "--collection-id", collection_id,
                 "--", command, *arguments],
    })
    return {**config, "mcpServers": {**servers, "vtcu": wrapped}}


class BudgetExceeded(RuntimeError):
    """A request cannot be admitted under the registered budget."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class BudgetGate:
    """One atomic admission counter shared by all calls, not model turns.

    The counters live for the lifetime of the relay process. A multi-call
    model turn is a sequence of ``tools/call`` requests on the same JSON-RPC
    session; each call increments the counters and the next call observes the
    running totals. ``max_requests=0`` and ``max_mutations=0`` are valid
    budgets that refuse every mutation-capable call on the first contact.
    """

    def __init__(
        self, *, max_requests: int, max_mutations: int,
        deadline_monotonic: float, started_monotonic: float,
    ) -> None:
        if any(isinstance(value, bool) or not isinstance(value, int) or value < 0
               for value in (max_requests, max_mutations)):
            raise ValueError("request and mutation limits must be nonnegative integers")
        if (not math.isfinite(deadline_monotonic) or not math.isfinite(started_monotonic)
                or deadline_monotonic <= started_monotonic):
            raise ValueError("deadline must be finite and later than the original task start")
        self.max_requests, self.max_mutations = max_requests, max_mutations
        self.deadline_monotonic, self.started_monotonic = deadline_monotonic, started_monotonic
        self._lock = threading.Lock()
        self._requests = self._mutations = self._refusals = 0
        self._task_stopped = False

    def stop_task(self) -> bool:
        """Latch once for this collection; no request can reset task authority."""
        with self._lock:
            if self._task_stopped:
                return False
            self._task_stopped = True
            return True

    def reserve(self, *, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        mutation = is_task_mutation(tool, arguments)
        with self._lock:
            if time.monotonic() >= self.deadline_monotonic:
                reason = "deadline_exceeded"
            elif self._requests >= self.max_requests:
                reason = "max_requests"
            elif mutation and self._mutations >= self.max_mutations:
                reason = "max_mutations"
            elif self._task_stopped and not _post_stop_read(tool, arguments):
                reason = "task_stopped"
            else:
                reason = None
            if reason is not None:
                self._refusals += 1
                raise BudgetExceeded(reason)
            self._requests += 1
            self._mutations += int(mutation)
            return {"request_count": self._requests, "mutation_count": self._mutations,
                    "mutation": mutation, "post_stop_read": _post_stop_read(tool, arguments)}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"request_count": self._requests, "mutation_count": self._mutations,
                    "refusal_count": self._refusals, "task_stopped": self._task_stopped}

class JsonlEventLog:
    """Bounded, collection-bound request hashes and admission decisions."""

    def __init__(self, path: Path, collection_id: str) -> None:
        if not isinstance(collection_id, str) or not collection_id:
            raise ValueError("JsonlEventLog requires a non-empty collection_id")
        self.collection_id = collection_id
        path.parent.mkdir(parents=True, exist_ok=True)
        self._stream = path.open("xb")
        self._bytes = 0
        self.truncated = False

    def write(self, value: Mapping[str, Any]) -> None:
        payload = canonical_json_bytes({"schema": ADMISSION_SCHEMA,
                                        "collection_id": self.collection_id, **value})+b"\n"
        if self._bytes+len(payload) > MAX_LOG_BYTES:
            self.truncated = True
            return
        self._stream.write(payload)
        self._stream.flush()
        self._bytes += len(payload)

    def close(self) -> None:
        self._stream.close()


def _lines(
    stream: TextIO, destination: queue.Queue,
    disconnected: threading.Event | None = None,
) -> None:
    # A socket shares its nonblocking flag between read/write views. Wait for
    # readiness rather than mistaking EAGAIN for client EOF.
    try:
        descriptor = stream.fileno()
        buffer = b""
        while True:
            select.select([descriptor], [], [])
            try:
                chunk = os.read(descriptor, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                destination.put(line)
        if buffer:
            destination.put(buffer)
    except (OSError, ValueError):
        pass
    finally:
        if disconnected is not None:
            disconnected.set()
        destination.put(None)




def _write_json(stream: TextIO, value: Mapping[str, Any], *, deadline: float | None = None) -> None:
    """Write one JSON line; honour ``deadline`` against the absolute clock.

    A blocked parent stdout (the agent's MCP read loop paused) must not let a
    single refused response extend the original task deadline. We write to the
    underlying file descriptor with deadline-bounded ``select`` waits; on
    timeout we drop the write and let the caller observe the deadline.
    """
    payload = memoryview(canonical_json_bytes(value)+b"\n")
    raw = getattr(stream, "buffer", stream)
    descriptor = raw.fileno()
    os.set_blocking(descriptor, False)
    while payload:
        if deadline is not None:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError("deadline_exceeded")
            if not select.select([], [descriptor], [], remaining)[1]:
                raise TimeoutError("deadline_exceeded")
        try:
            written = os.write(descriptor, payload)
        except BlockingIOError:
            if deadline is None:
                raise
            continue
        payload = payload[written:]


def _safe_write(stream: TextIO, value: Mapping[str, Any]) -> None:
    """Best-effort terminal receipt: never wait or extend a dispatch deadline."""
    try:
        _write_json(stream, value)
    except OSError:
        pass


def _tool_failure(request: Mapping[str, Any], reason: str, *, dispatched: bool) -> dict[str, Any]:
    """Never describe a possibly dispatched write as safe to retry."""
    body = {
        "status": "error",
        "error_code": "task_stopped" if reason == "task_stopped" else "dispatch_budget_exhausted",
        "error": reason,
        "outcome": "unknown" if dispatched else "not_applied",
        "child_dispatched": dispatched,
        "terminal": True,
        "retry_allowed": False,
    }
    return {"jsonrpc": "2.0", "id": request.get("id"), "result": {
        "isError": True, "structuredContent": body,
        "content": [{"type": "text", "text": canonical_json_bytes(body).decode()}],
    }}


def _parse_error_envelope(request_id: Any, *, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _send_child(child: subprocess.Popen, request: Mapping[str, Any], deadline: float) -> None:
    payload = memoryview(canonical_json_bytes(request)+b"\n")
    descriptor = child.stdin.fileno()
    while payload:
        remaining = deadline-time.monotonic()
        if remaining <= 0 or not select.select([], [descriptor], [], remaining)[1]:
            raise TimeoutError("deadline_exceeded")
        if time.monotonic() >= deadline:
            raise TimeoutError("deadline_exceeded")
        try:
            written = os.write(descriptor, payload)
        except BlockingIOError:
            continue
        payload = payload[written:]

def _close_child(child: subprocess.Popen, *, graceful: bool) -> tuple[int | None, bool]:
     """Close the child and kill surviving members of this relay-owned group."""
     child.stdin.close()
     if graceful:
         try:
             child.wait(timeout=5)
         except subprocess.TimeoutExpired:
             pass
     try:
         os.killpg(child.pid, signal.SIGTERM)
     except ProcessLookupError:
         return child.wait(), False
     try:
         child.wait(timeout=2)
     except subprocess.TimeoutExpired:
         pass
     # A reaped leader does not imply its descendants exited, including when
     # one ignores SIGTERM. Always finish the group, not just the leader PID.
     try:
         os.killpg(child.pid, signal.SIGKILL)
     except ProcessLookupError:
         pass
     return child.wait(timeout=2), True


def _interrupted(signum: int, frame: Any) -> None:
    raise InterruptedError("proxy_terminated")


def serve_proxy(
    *, max_requests: int, max_mutations: int, deadline_monotonic: float,
    started_monotonic: float, log_path: Path, receipt_path: Path,
    child_command: Sequence[str], collection_id: str,
    socket_path: Path | None = None, ready_fd: int | None = None,
    input_stream: TextIO = sys.stdin, output_stream: TextIO = sys.stdout,
) -> int:
    """Record one bounded session independently of its disposable host transport."""
    gate = BudgetGate(max_requests=max_requests, max_mutations=max_mutations,
                      deadline_monotonic=deadline_monotonic, started_monotonic=started_monotonic)
    if not child_command or not isinstance(collection_id, str) or not collection_id:
        raise ValueError("child MCP command and collection_id are required")
    log = JsonlEventLog(log_path, collection_id)
    child = None
    server = connection = transport = None
    pending = admission = None
    dispatched = False
    request_sha256 = None
    reason = "stream_closed"
    handlers = {}
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGTERM, signal.SIGINT):
            handlers[signum] = signal.signal(signum, _interrupted)
    try:
        child = subprocess.Popen(list(child_command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=None, start_new_session=True)
        os.set_blocking(child.stdin.fileno(), False)
        if socket_path is not None:
            server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            server.bind(str(socket_path))
            server.listen(1)
            if ready_fd is not None:
                os.write(ready_fd, canonical_json_bytes({"child_pid": child.pid})+b"\n")
                os.close(ready_fd)
                ready_fd = None
            remaining = deadline_monotonic-time.monotonic()
            if remaining <= 0:
                raise TimeoutError("deadline_exceeded")
            server.settimeout(remaining)
            connection, _ = server.accept()
            server.close()
            server = None
            connection.setblocking(False)
            transport = connection.makefile("rwb", buffering=0)
            input_stream = output_stream = transport
        requests, responses = queue.Queue(maxsize=8), queue.Queue(maxsize=8)
        disconnected = threading.Event()
        threading.Thread(target=_lines, args=(input_stream, requests, disconnected), daemon=True).start()
        threading.Thread(target=_lines, args=(child.stdout, responses), daemon=True).start()
        while True:
            remaining = deadline_monotonic-time.monotonic()
            if remaining <= 0:
                reason = "deadline_exceeded"
                break
            try:
                line = requests.get(timeout=min(remaining, .1))
            except queue.Empty:
                try:
                    notification = responses.get_nowait()
                except queue.Empty:
                    continue
                if notification is None:
                    reason = "child_disconnected"
                    break
                try:
                    _write_json(output_stream, json.loads(notification), deadline=deadline_monotonic)
                except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
                    log.write({"kind": "malformed_child_notification"})
                continue
            if line is None:
                break
            if not line.strip():
                continue
            try:
                request = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                _write_json(output_stream, _parse_error_envelope(
                    None, code=-32700, message="invalid JSON"), deadline=deadline_monotonic)
                log.write({"kind": "malformed_request", "reason": "parse_error"})
                continue
            if not isinstance(request, dict):
                _write_json(output_stream, _parse_error_envelope(
                    None, code=-32600, message="top-level JSON must be an object"), deadline=deadline_monotonic)
                log.write({"kind": "malformed_request", "reason": "not_an_object"})
                continue
            params = request.get("params") or {}
            is_tool = request.get("method") == "tools/call"
            if is_tool and (
                "id" not in request or not isinstance(params, dict)
                or not isinstance(params.get("name"), str)
                or not isinstance(params.get("arguments", {}), dict)
                or "command" in params.get("arguments", {})
            ):
                if "id" in request:
                    _write_json(output_stream, _parse_error_envelope(
                        request["id"], code=-32602, message="invalid tools/call parameters"),
                        deadline=deadline_monotonic)
                log.write({"kind": "malformed_request", "reason": "invalid_tool_parameters"})
                continue
            admission = None
            request_sha256 = hashlib.sha256(canonical_json_bytes(request)).hexdigest()
            if is_tool:
                try:
                    admission = gate.reserve(tool=params["name"], arguments=params.get("arguments") or {})
                except BudgetExceeded as exc:
                    log.write({"kind": "refusal", "reason": exc.reason, "child_dispatched": False,
                               "request_sha256": request_sha256})
                    if gate.stop_task():
                        log.write({"kind": "task_stop", "reason": "budget_refusal",
                                   "request_sha256": request_sha256})
                    _write_json(output_stream, _tool_failure(request, exc.reason, dispatched=False),
                                deadline=deadline_monotonic)
                    continue
                log.write({"kind": "admission", **admission, "child_dispatched": False,
                           "request_sha256": request_sha256})
            pending = request
            if time.monotonic() >= deadline_monotonic:
                raise TimeoutError("deadline_exceeded")
            dispatched = True  # A partial write may already have escaped.
            _send_child(child, request, deadline_monotonic)
            if admission is not None:
                log.write({"kind": "dispatched", "request_sha256": request_sha256,
                           "child_dispatched": True})
                admission = None
            if "id" in request:
                while True:
                    remaining = deadline_monotonic-time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("deadline_exceeded")
                    try:
                        response = responses.get(timeout=min(remaining, .1))
                    except queue.Empty:
                        if disconnected.is_set():
                            raise BrokenPipeError("transport_disconnected")
                        continue
                    if response is None:
                        raise BrokenPipeError("child_disconnected")
                    try:
                        decoded = json.loads(response)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        log.write({"kind": "malformed_child_response"})
                        continue
                    if not isinstance(decoded, dict):
                        raise ValueError("MCP child returned a non-object response")
                    matched = (
                        "method" not in decoded and type(decoded.get("id")) is type(request["id"])
                        and decoded.get("id") == request["id"]
                    )
                    if is_tool and matched:
                        stop_reason = _task_stop_reason(
                            params["name"], params.get("arguments") or {}, decoded,
                        )
                        if stop_reason is not None and gate.stop_task():
                            log.write({"kind": "task_stop", "reason": stop_reason,
                                       "request_sha256": request_sha256})
                    _write_json(output_stream, decoded, deadline=deadline_monotonic)
                    if matched:
                        break
            pending, dispatched = None, False
    except TimeoutError:
        reason = "deadline_exceeded"
        if pending is not None and pending.get("method") == "tools/call":
            _safe_write(output_stream, _tool_failure(pending, reason, dispatched=dispatched))
    except InterruptedError:
        reason = ("shutdown_requested" if pending is None and time.monotonic() < deadline_monotonic
                  else "proxy_terminated")
    except (BrokenPipeError, OSError):
        reason = "transport_disconnected"
    except (ValueError, TypeError):
        reason = "protocol_error"
        raise
    finally:
        for signum in handlers:
            signal.signal(signum, signal.SIG_IGN)
        if admission is not None:
            log.write({"kind": "admission_failed", "request_sha256": request_sha256,
                       "child_dispatched": None if dispatched else False})
        return_code, forced = (
            _close_child(child, graceful=reason in {"stream_closed", "shutdown_requested"})
            if child is not None else (None, False)
        )
        log.write({"kind": "termination", "reason": reason, "forced": forced})
        log.close()
        receipt = {"schema": PROXY_SCHEMA, "collection_id": collection_id, **gate.snapshot(),
                   "max_requests": max_requests, "max_mutations": max_mutations,
                   "started_monotonic": started_monotonic, "deadline_monotonic": deadline_monotonic,
                   "termination_reason": reason, "child_return_code": return_code,
                   "forced": forced, "log_truncated": log.truncated,
                   "inflight_outcome": "unknown" if pending is not None and dispatched else None,
                   "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest()}
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = receipt_path.with_suffix(receipt_path.suffix+".tmp")
        temporary.write_bytes(canonical_json_bytes(receipt)+b"\n")
        temporary.replace(receipt_path)
        if connection is not None:
            with contextlib.suppress(OSError):
                connection.shutdown(_socket.SHUT_RDWR)
            transport.close()
            connection.close()
        if server is not None:
            server.close()
        if socket_path is not None:
            socket_path.unlink(missing_ok=True)
        if ready_fd is not None:
            os.close(ready_fd)
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    return 0 if return_code == 0 and not forced else 1


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__)
    if arguments[:1] == ["--connect"]:
        parser.add_argument("--connect", type=Path, required=True)
        parser.add_argument("--deadline-monotonic", type=float, required=True)
        args = parser.parse_args(arguments)
        return _connect_stdio(args.connect, args.deadline_monotonic)
    parser.add_argument("--max-requests", type=int, required=True)
    parser.add_argument("--max-mutations", type=int, required=True)
    parser.add_argument("--deadline-monotonic", type=float, required=True)
    parser.add_argument("--started-monotonic", type=float, required=True)
    parser.add_argument("--collection-id", required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--socket-path", type=Path)
    parser.add_argument("--ready-fd", type=int)
    parser.add_argument("child_command", nargs=argparse.REMAINDER)
    args = parser.parse_args(arguments)
    command = args.child_command[1:] if args.child_command[:1] == ["--"] else args.child_command
    return serve_proxy(max_requests=args.max_requests, max_mutations=args.max_mutations,
                       deadline_monotonic=args.deadline_monotonic, started_monotonic=args.started_monotonic,
                       log_path=args.log, receipt_path=args.receipt, child_command=command,
                       collection_id=args.collection_id, socket_path=args.socket_path, ready_fd=args.ready_fd)


def _connect_stdio(path: Path, deadline: float) -> int:
    """Disposable, bounded byte transport; it owns no serving process."""
    with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as connection:
        connection.connect(str(path))
        incoming, outgoing = bytearray(), bytearray()
        stdin_open = socket_open = True
        write_closed = False
        source, sink, peer = sys.stdin.fileno(), sys.stdout.fileno(), connection.fileno()
        for descriptor in (source, sink, peer):
            os.set_blocking(descriptor, False)
        try:
            while time.monotonic() < deadline:
                if not stdin_open and not incoming and not write_closed:
                    connection.shutdown(_socket.SHUT_WR)
                    write_closed = True
                if not socket_open and not outgoing:
                    return 0
                readers = ([source] if stdin_open and socket_open and len(incoming) < 65536 else [])
                if socket_open and len(outgoing) < 65536:
                    readers.append(peer)
                writers = ([peer] if incoming and socket_open else []) + ([sink] if outgoing else [])
                readable, writable, _ = select.select(readers, writers, [], max(0, deadline-time.monotonic()))
                for descriptor in readable:
                    chunk = os.read(descriptor, 65536)
                    if descriptor == source:
                        stdin_open = bool(chunk)
                        incoming.extend(chunk)
                    else:
                        socket_open = bool(chunk)
                        outgoing.extend(chunk)
                for descriptor in writable:
                    data = incoming if descriptor == peer else outgoing
                    written = os.write(descriptor, data)
                    del data[:written]
        except (BrokenPipeError, ConnectionResetError):
            return 1
    return 1




class ManagedBudgetProxy:
    """Own the recorder outside the host tree; publish before oracle/cleanup."""

    def __init__(
        self, *, config: Mapping[str, Any], work_root: Path,
        environment: Mapping[str, str], deadline_monotonic: float,
    ) -> None:
        servers = config["mcpServers"]
        inner = servers["vtcu"]
        arguments = list(inner["args"])
        separator = arguments.index("--")
        self._prefix, self._child = arguments[:separator], arguments[separator:]
        self.collection_id = self._prefix[self._prefix.index("--collection-id")+1]
        if float(self._prefix[self._prefix.index("--deadline-monotonic")+1]) != deadline_monotonic:
            raise ValueError("managed deadline differs from the original budget")
        self._config, self._inner = config, inner
        self._environment = {**environment, **inner.get("env", {})}
        self._work_root = work_root
        self._deadline = deadline_monotonic
        self._temporary = tempfile.TemporaryDirectory(prefix="vtcu-budget-")
        self._socket_path = Path(self._temporary.name)/"proxy.sock"
        self.receipt_path = work_root/"budget-proxy-receipt.json"
        self._process = None
        self._child_pid = None
        self._closed = False

    @property
    def config(self) -> dict[str, Any]:
        entry = {**self._inner, "command": sys.executable,
                 "args": [str(Path(__file__).resolve()), "--connect", str(self._socket_path),
                          "--deadline-monotonic", repr(self._deadline)]}
        return {**self._config, "mcpServers": {**self._config["mcpServers"], "vtcu": entry}}

    @property
    def pids(self) -> dict[str, int | None]:
        """The OS processes this proxy owns, for a caller's teardown record.

        `start` uses `start_new_session=True`, so neither of these is in the
        caller's process group and neither dies with it: a round driver that
        is killed from outside strands them both, still holding the lane's
        socket. The round's teardown manifest needs the numbers, and reading
        them off the privates from another module is how that quietly breaks.
        """
        return {"proxy": self._process.pid if self._process is not None else None,
                "proxy_child": self._child_pid}

    def start(self) -> None:
        if self._closed:
            raise RuntimeError("a closed collection cannot restart")
        if self._process is not None:
            return
        reader, writer = os.pipe()
        try:
            self._process = subprocess.Popen(
                [self._inner["command"], *self._prefix,
                 "--socket-path", str(self._socket_path), "--ready-fd", str(writer), *self._child],
                cwd=self._inner.get("cwd") or self._work_root,
                env=self._environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                pass_fds=(writer,), start_new_session=True,
            )
            os.close(writer)
            writer = None
            remaining = min(5.0, self._deadline-time.monotonic())
            if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                raise RuntimeError("budget proxy readiness deadline exceeded")
            payload = os.read(reader, 4096)
            if not payload:
                raise RuntimeError("budget proxy exited before readiness")
            self._child_pid = json.loads(payload)["child_pid"]
        except BaseException:
            self.close()
            raise
        finally:
            os.close(reader)
            if writer is not None:
                os.close(writer)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        process = self._process
        if process is not None:
            if process.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)
            # A killed recorder cannot clean its separately grouped MCP child.
            # This PID came only from our private startup pipe, not host input.
            if not self.receipt_path.exists() and self._child_pid is not None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self._child_pid, signal.SIGKILL)
        self._temporary.cleanup()

if __name__ == "__main__":
    raise SystemExit(main())
