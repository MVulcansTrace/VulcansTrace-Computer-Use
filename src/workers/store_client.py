"""Owner-side client of the protected-storage broker (cell mode only).

The product's cell-mode slot and evidence paths name protected objects only
through this client: there is no direct-write fallback in a cell.  A broker
that is absent, refuses, or is lost mid-operation produces a typed refusal
before effects or a truthful uncertainty after them — never a silent retry of
an operation that may have landed, and never an adoption of authority the
caller cannot re-prove.

Deployment facts (the cell profile): the store lives at
``/var/lib/vtcu`` and the broker serves ``/run/vtcu/store.sock``.  A cell
whose broker is not running refuses every protected operation
(``storage_broker_unavailable``); it does not fall back to the unprivileged
legacy posture, which makes no D4/C1 claim.
"""

from __future__ import annotations

import array
import json
import os
import socket
import struct
import stat
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..cell_a2 import cell_required

__all__ = [
    "STORE_ROOT", "POOL_SPELLING", "EVIDENCE_SPELLING", "SOCKET_PATH",
    "StoreClientError", "StoreClient", "owner_client", "reset_owner_client",
    "broker_mode", "verify_store_ancestry",
]

STORE_ROOT = "/var/lib/vtcu"
POOL_SPELLING = STORE_ROOT + "/pool"
EVIDENCE_SPELLING = STORE_ROOT + "/evidence"
SOCKET_PATH = "/run/vtcu/store.sock"
_REQUEST_TIMEOUT_S = 120.0
_MAX_MESSAGE_BYTES = 1 << 20


class StoreClientError(RuntimeError):
    """One broker refusal or loss, with the broker's code and any effects.

    ``code`` is the broker's stable token, or a client-side one:
    ``storage_broker_unavailable`` (no connection), ``broker_lost`` (the
    connection died mid-operation), ``broker_timeout`` (no reply in time).
    The integration maps these to the product's typed refusals; effects, when
    present, say what the broker recorded it left.
    """

    def __init__(self, code: str, detail: str, *, errno_: Optional[int] = None,
                 effects: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.errno = errno_
        self.effects = effects or {}


def broker_mode() -> bool:
    """Protected storage is mandatory in a cell; the legacy path is non-cell only."""
    return cell_required()


def _store_component_problem(name: str, st: os.stat_result, current: str,
                             attested: Optional[Dict[str, Any]]) -> Optional[str]:
    """One ancestry component's judgment: real, private, and (if attested) the
    broker's object.  Separated from the walk so the identity binding is
    directly testable without a root-owned filesystem."""
    if not stat.S_ISDIR(st.st_mode):
        return f"store ancestor {name} is not a directory"
    if st.st_mode & 0o022:
        return f"store ancestor {name} is writable by group or other"
    if attested:
        for kind in ("pool", "meta", "evidence"):
            info = attested.get(kind)
            if info and current == info["spelling"] and [st.st_dev, st.st_ino] != info["identity"]:
                return f"store directory {name} is not the broker-attested object"
    return None


def verify_store_ancestry(spelling: str, broker_uid: int, *,
                          attested: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Why ``spelling``'s ancestry cannot carry protected names, or ``None``.

    A static DAC property, not a time-of-check race: every ancestor must be a
    real directory no untrusted principal can write (no group/other write).
    Ownership of the store's own directories is **attested by the broker**,
    which judges true uids in the init user namespace: inside the owner's
    user namespace foreign uids (root, the storage principal) are unmapped
    and stat as the overflow uid, so a local uid comparison cannot judge them
    there.  The owner instead binds each attested store directory's spelling
    to its attested ``(dev, ino)`` identity; the broker's startup invariant
    and its per-operation checks carry the ownership fact itself.
    """
    trimmed = spelling.rstrip("/")
    if not trimmed.startswith("/") or os.path.normpath(trimmed) != trimmed:
        return "the store location is not an absolute normalized path"
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    current = ""
    try:
        for depth, name in enumerate(trimmed.split("/")[1:]):
            current = f"{current}/{name}"
            try:
                child = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except OSError as exc:
                return f"store ancestor {name} cannot be held without following a link: {exc.strerror or exc}"
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            problem = _store_component_problem(name, st, current, attested)
            if problem is not None:
                return problem
    finally:
        os.close(fd)
    return None


class StoreClient:
    """One enrolled connection to the broker, shared by the owner's threads."""

    def __init__(self, socket_path: str = SOCKET_PATH, *, timeout: float = _REQUEST_TIMEOUT_S) -> None:
        self._socket_path = socket_path
        self._timeout = timeout
        self._lock = threading.Lock()
        self._socket: Optional[socket.socket] = None
        self._enrollment: Optional[str] = None
        self.broker_uid: Optional[int] = None
        self.protocol: Optional[int] = None
        self.store_status: Optional[Dict[str, Any]] = None
        self._lost = False
        self._connect()

    # ── connection ──────────────────────────────────────────────────

    def _connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        sock.settimeout(self._timeout)
        try:
            sock.connect(self._socket_path)
        except OSError as exc:
            sock.close()
            raise StoreClientError(
                "storage_broker_unavailable",
                f"the protected-storage broker at {self._socket_path} is unavailable: {exc.strerror or exc}",
                errno_=exc.errno,
            ) from exc
        self._socket = sock
        self._enrollment = None
        response = self._round({"op": "ENROLL"})
        self._enrollment = response["enrollment"]
        self.broker_uid = response.get("broker_uid")
        self.protocol = response.get("protocol")
        self.store_status = self._round({"op": "STATUS", "enrollment": self._enrollment})

    def close(self) -> None:
        with self._lock:
            if self._socket is not None:
                self._socket.close()
                self._socket = None
            self._enrollment = None

    # ── request plumbing ────────────────────────────────────────────

    def _send(self, request: Dict[str, Any], fds: Sequence[int]) -> None:
        assert self._socket is not None
        payload = json.dumps(request, sort_keys=True).encode("utf-8")
        if len(payload) > _MAX_MESSAGE_BYTES:
            raise StoreClientError("protocol_error", "the request exceeds the broker message cap")
        try:
            if fds:
                ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]
                self._socket.sendmsg([payload], ancillary)
            else:
                self._socket.sendall(payload)
        except socket.timeout as exc:
            raise StoreClientError("broker_timeout", "the broker send timed out") from exc
        except OSError as exc:
            raise StoreClientError("broker_lost", f"the broker connection was lost on send: {exc.strerror or exc}",
                                   errno_=exc.errno) from exc

    def _receive(self) -> Dict[str, Any]:
        assert self._socket is not None
        try:
            data = self._socket.recv(_MAX_MESSAGE_BYTES)
        except socket.timeout as exc:
            raise StoreClientError("broker_timeout", "the broker did not reply in time") from exc
        except OSError as exc:
            raise StoreClientError("broker_lost", f"the broker connection was lost: {exc.strerror or exc}",
                                   errno_=exc.errno) from exc
        if not data:
            raise StoreClientError("broker_lost", "the broker closed the connection")
        try:
            response = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise StoreClientError("protocol_error", f"the broker reply is not JSON: {exc}") from exc
        if not isinstance(response, dict):
            raise StoreClientError("protocol_error", "the broker reply is not an object")
        return response

    def _round(self, request: Dict[str, Any], fds: Sequence[int] = ()) -> Dict[str, Any]:
        """One send/receive pair; a lost connection is never retried here."""
        self._send(request, fds)
        response = self._receive()
        if response.get("ok"):
            return response
        error = response.get("error") or {}
        raise StoreClientError(
            error.get("code", "protocol_error"),
            error.get("detail", "the broker refused without a reason"),
            errno_=error.get("errno"),
            effects=error.get("effects"),
        )

    def _receive_fds(self) -> Tuple[Dict[str, Any], List[int]]:
        """One reply that may carry descriptors (GRANT_SLOT_FD)."""
        assert self._socket is not None
        try:
            data, ancdata, flags, _ = self._socket.recvmsg(
                _MAX_MESSAGE_BYTES, socket.CMSG_SPACE(4 * 32))
        except socket.timeout as exc:
            raise StoreClientError("broker_timeout", "the broker did not reply in time") from exc
        except OSError as exc:
            raise StoreClientError("broker_lost", f"the broker connection was lost: {exc.strerror or exc}",
                                   errno_=exc.errno) from exc
        fds: List[int] = []
        for level, ctype, cdata in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                count = len(cdata) // 4
                fds.extend(struct.unpack(f"{count}i", cdata[: count * 4]))
        if not data or flags & getattr(socket, "MSG_CTRUNC", 0):
            for fd in fds:
                os.close(fd)
            raise StoreClientError("broker_lost", "the broker reply was empty or its descriptors truncated")
        try:
            response = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            for fd in fds:
                os.close(fd)
            raise StoreClientError("protocol_error", f"the broker reply is not JSON: {exc}") from exc
        if not isinstance(response, dict):
            for fd in fds:
                os.close(fd)
            raise StoreClientError("protocol_error", "the broker reply is not an object")
        return response, fds

    def _round_fds(self, request: Dict[str, Any], fds: Sequence[int] = ()) -> Tuple[Dict[str, Any], List[int]]:
        """One send/receive pair returning granted descriptors; loss is never retried."""
        self._send(request, fds)
        response, got = self._receive_fds()
        if response.get("ok"):
            return response, got
        for fd in got:
            os.close(fd)
        error = response.get("error") or {}
        raise StoreClientError(
            error.get("code", "protocol_error"),
            error.get("detail", "the broker refused without a reason"),
            errno_=error.get("errno"),
            effects=error.get("effects"),
        )

    def request(self, op: str, fds: Sequence[int] = (), **fields: Any) -> Dict[str, Any]:
        """One operation under the enrollment lock (no descriptors returned)."""
        return self._request(op, fds, fields, with_fds=False)

    def grant_slot_fd(self, slot_id: str, declaration: Dict[str, Any]) -> Tuple[Dict[str, Any], List[int]]:
        """Request the broker-granted slot/root/x11/run descriptors for this authority.

        Returns the response and the received descriptors; the caller owns and
        closes them. The broker binds the grant to the kernel-attested control
        flock holder, so a process that does not hold the slot's control lock
        never receives a descriptor into the per-slot content roots.
        """
        return self._request("GRANT_SLOT_FD", (), {"slot_id": slot_id, "declaration": declaration},
                             with_fds=True)

    def _request(self, op: str, fds: Sequence[int], fields: Dict[str, Any], *,
                 with_fds: bool) -> Any:
        """One operation under the enrollment lock.

        A connection lost mid-operation is never retried — its outcome is
        uncertain and the caller records that.  The *next* operation on this
        client re-proves from scratch: a fresh connection and enrollment (the
        broker may have restarted); registrations revoked by the restart stay
        revoked until the slot authority re-proves them, never silently
        adopted.  A stale enrollment on a live connection is re-proven and the
        request retried once: the broker rejected it before any effect.
        """
        round_fn = self._round_fds if with_fds else self._round
        with self._lock:
            if self._socket is None or self._enrollment is None:
                raise StoreClientError("storage_broker_unavailable", "this store client is closed")
            if self._lost:
                try:
                    self._socket.close()
                except OSError:
                    pass
                self._socket = None
                self._lost = False
                self._connect()
            request = {"op": op, "enrollment": self._enrollment, **fields}
            try:
                return round_fn(request, fds)
            except StoreClientError as exc:
                if exc.code in ("broker_lost", "broker_timeout"):
                    self._lost = True
                    raise
                if exc.code != "enrollment_stale":
                    raise
                # Re-prove, never adopt: a new enrollment on a new connection.
                try:
                    if self._socket is not None:
                        self._socket.close()
                except OSError:
                    pass
                self._socket = None
                self._connect()
                request["enrollment"] = self._enrollment
                return round_fn(request, fds)

    # ── operations ──────────────────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        return self.request("STATUS")

    def ensure_control(self, slot_id: str) -> Dict[str, Any]:
        return self.request("ENSURE_CONTROL", slot_id=slot_id)

    def establish_slot(self, slot_id: str, declaration: Dict[str, Any], *, create: bool) -> Dict[str, Any]:
        return self.request("ESTABLISH_SLOT", slot_id=slot_id, declaration=declaration, create=create)

    def publish_slot(self, slot_id: str, stage_name: str, staging_identity: List[int]) -> Dict[str, Any]:
        return self.request("PUBLISH_SLOT", slot_id=slot_id, stage_name=stage_name,
                            staging_identity=staging_identity)

    def reap_stages(self, slot_id: str) -> Dict[str, Any]:
        return self.request("REAP_STAGES", slot_id=slot_id)

    def write_record(self, slot_id: str, record: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("WRITE_RECORD", slot_id=slot_id, record=record)

    def register_slot(self, slot_id: str, declaration: Dict[str, Any], control_fd: int) -> Dict[str, Any]:
        return self.request("REGISTER_SLOT", fds=(control_fd,), slot_id=slot_id, declaration=declaration)

    def deregister_slot(self, slot_id: str, slot_token: str) -> Dict[str, Any]:
        return self.request("DEREGISTER_SLOT", slot_id=slot_id, slot_token=slot_token)

    def ensure_route(self, slot_id: str, slot_token: str, parts: Sequence[str]) -> Dict[str, Any]:
        return self.request("ENSURE_ROUTE", slot_id=slot_id, slot_token=slot_token, parts=list(parts))

    def publish(self, route_id: str, slot_token: str, leaf: str,
                expected: Optional[List[int]], memfd: int) -> Dict[str, Any]:
        return self.request("PUBLISH", fds=(memfd,), route_id=route_id, slot_token=slot_token,
                            leaf=leaf, expected=expected)

    def unlink_staging(self, route_id: str, slot_token: str, staging: str,
                       expected: List[int]) -> Dict[str, Any]:
        return self.request("UNLINK_STAGING", route_id=route_id, slot_token=slot_token,
                            staging=staging, expected=expected)

    def wipe_roots(self, slot_id: str, slot_token: str, names: Sequence[str], *,
                   preserve_x11: bool = True) -> Dict[str, Any]:
        return self.request("WIPE_ROOTS", slot_id=slot_id, slot_token=slot_token,
                            names=list(names), preserve_x11=preserve_x11)


_client_lock = threading.Lock()
_client: Optional[StoreClient] = None


def owner_client() -> StoreClient:
    """This owner process's enrolled broker connection (lazy, one per process).

    A failed connection raises ``storage_broker_unavailable``; the caller
    refuses the operation.  There is no cached fallback and no second client
    that could hold a different enrollment.
    """
    global _client
    with _client_lock:
        if _client is None:
            _client = StoreClient(SOCKET_PATH)
        return _client


def reset_owner_client() -> None:
    """Close and forget this process's client (shutdown and test seams)."""
    global _client
    with _client_lock:
        if _client is not None:
            _client.close()
            _client = None
