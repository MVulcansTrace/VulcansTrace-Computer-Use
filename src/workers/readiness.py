"""Readiness evidence of one envelope start: credential pairing, bus round-trip, cross-phase attestation.

Readiness clauses R1-R5, as implemented by ``WorkerRuntime.start``:

* **R1** - the display's access control is credited only from three timestamped legs on the same display and
  credential: an authorized client answers (positive), a client without the envelope's credential is refused by
  the X server with an authorization rejection (negative), and an authorized client answers again (positive).  A
  negative leg earns credit only when its stderr carries one of the server's own authorization-rejection reasons
  (``AUTH_REJECTIONS``): a missing display, a broken transport or a failed tool is ``unverified``, never credit.
* **R2** - a session bus is ready only after its address line names the expected socket, its daemon is pinned and
  alive, and one authenticated round-trip (SASL ``EXTERNAL`` and the ``Hello`` call) completes against a socket
  whose peer is that very daemon (``SO_PEERCRED`` pid equal to the pinned pid, its pidfd still live afterwards).
* **R3** - one record carries the identity contract of the start (owner, domain, display and the session bus, or the
  bus declared not applicable with its reason), how each required identity was established (checkpoints that name
  what is established and what is still pending - never a silent omission), and every phase observed against the
  complete set, all in one runtime epoch.  No phase is credited before every required identity is established, a
  phase compares the complete set, and any divergence refuses.
* **R4/R5** - publication is fenced under the runtime's lifecycle lock (``WorkerRuntime``), and a required owner
  found dead at any phase or establishment checkpoint refuses, naming the phase and the identity.

The record is published inside the receipts' existing free-form ``identity`` evidence (``readiness``): no receipt
field or version is added, and nothing here interprets it on read.  Standard library only.
"""

from __future__ import annotations

import os
import socket
import struct
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "AUTH_REJECTIONS",
    "BusRoundTripFailed",
    "ReadinessAttestation",
    "bus_round_trip",
    "classify_negative_leg",
    "parse_bus_address",
    "process_identity",
]

#: The reasons an X server sends when it refuses a client for its credential (Xlib prints them verbatim, one per
#: line, before ``unable to open display``).  Observed on this host: no credential -> the first; a wrong cookie ->
#: the second.  The third is the same refusal from older servers.  Nothing else earns negative-leg credit.
AUTH_REJECTIONS = (
    "Authorization required, but no authorization protocol specified",
    "Invalid MIT-MAGIC-COOKIE-1 key",
    "No protocol specified",
)


def classify_negative_leg(returncode: int, stderr: str) -> Tuple[bool, str, str]:
    """``(credit, classification, signature)`` for the unauthenticated display leg.

    ``credit`` only for a refused client whose stderr carries an X server authorization rejection.  A client that
    connected is ``accepted`` (access control not enforced); any other failure - an absent display, a refused
    transport, a tool that could not run - is ``unverified`` with what it printed, never credit.
    """
    if returncode == 0:
        return False, "accepted", ""
    for line in (stderr or "").splitlines():
        if line.strip() in AUTH_REJECTIONS:
            return True, "auth_rejected", line.strip()
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    if any("unable to open display" in line for line in lines):
        return False, "transport_failure", lines[-1]
    return False, "tool_failure", lines[-1] if lines else f"exit {returncode} with no diagnostic"


def parse_bus_address(line: str, expected_path: str) -> Tuple[str, str]:
    """``(guid, problem)`` for a bus address line: the guid of a ``unix:path=<expected_path>`` address, or why not."""
    text = (line or "").strip()
    if not text.startswith("unix:"):
        return "", f"the bus address {text!r} is not a unix address"
    fields: Dict[str, str] = {}
    for part in text[len("unix:"):].split(","):
        key, sep, value = part.partition("=")
        if not sep or key in fields:
            return "", f"the bus address {text!r} is malformed"
        fields[key] = value
    if fields.get("path") != expected_path:
        return "", f"the bus address names {fields.get('path')!r}, not the envelope's socket {expected_path!r}"
    guid = fields.get("guid", "")
    if len(guid) != 32 or any(char not in "0123456789abcdef" for char in guid):
        return "", f"the bus address {text!r} carries no server guid"
    return guid, ""


def process_identity(pid: Optional[int]) -> Optional[List[int]]:
    """``[pid, start ticks]`` of a live (non-zombie) process, or ``None``: a pid alone never names a process."""
    if pid is None:
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    fields = raw[raw.rindex(b")") + 2:].split()
    if fields[0] in (b"Z", b"X"):
        return None
    return [pid, int(fields[19])]


class BusRoundTripFailed(OSError):
    """The authenticated bus round-trip did not complete; ``transcript`` says how far it got."""

    def __init__(self, detail: str, transcript: Dict[str, Any]) -> None:
        super().__init__(detail)
        self.transcript = transcript


_MAX_MESSAGE = 1 << 16
_HELLO_SERIAL = 1


def _hello() -> bytes:
    """The ``org.freedesktop.DBus.Hello`` method call (little endian, serial 1, no body)."""
    fields = ((1, "o", "/org/freedesktop/DBus"), (6, "s", "org.freedesktop.DBus"),
              (2, "s", "org.freedesktop.DBus"), (3, "s", "Hello"))
    array = bytearray()
    for code, signature, value in fields:
        while (16 + len(array)) % 8:
            array += b"\0"
        array += bytes([code, len(signature)]) + signature.encode("ascii") + b"\0"
        while (16 + len(array)) % 4:
            array += b"\0"
        encoded = value.encode("ascii")
        array += struct.pack("<I", len(encoded)) + encoded + b"\0"
    message = bytearray(b"l\x01\x00\x01") + struct.pack("<II", 0, _HELLO_SERIAL)
    message += struct.pack("<I", len(array)) + array
    while len(message) % 8:
        message += b"\0"
    return bytes(message)


def _recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the bus did not answer in time")
        sock.settimeout(remaining)
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("the bus closed the connection")
        data += chunk
    return bytes(data)


def _recv_line(sock: socket.socket, deadline: float) -> bytes:
    data = bytearray()
    while not data.endswith(b"\r\n"):
        if len(data) > 4096:
            raise ConnectionError("the bus sent an overlong authentication line")
        data += _recv_exact(sock, 1, deadline)
    return bytes(data[:-2])


def _header_fields(blob: bytes, little: bool) -> Dict[int, Any]:
    """Header fields (code -> value) of the types a bus daemon sends; unknown signatures are a protocol error."""
    order = "<" if little else ">"
    fields: Dict[int, Any] = {}
    offset = 16
    end = len(blob)
    while offset < end:
        while offset % 8:
            offset += 1
        if offset >= end:
            break
        code = blob[offset]
        length = blob[offset + 1]
        signature = blob[offset + 2:offset + 2 + length].decode("ascii")
        offset += 3 + length
        if signature in ("s", "o"):
            while offset % 4:
                offset += 1
            (size,) = struct.unpack_from(order + "I", blob, offset)
            fields[code] = blob[offset + 4:offset + 4 + size].decode("utf-8", "replace")
            offset += 5 + size
        elif signature == "u":
            while offset % 4:
                offset += 1
            (fields[code],) = struct.unpack_from(order + "I", blob, offset)
            offset += 4
        elif signature == "g":
            size = blob[offset]
            fields[code] = blob[offset + 1:offset + 1 + size].decode("ascii")
            offset += 2 + size
        elif signature == "y":
            fields[code] = blob[offset]
            offset += 1
        else:
            raise ConnectionError(f"the bus sent an unexpected header field signature {signature!r}")
    return fields


def bus_round_trip(dir_fd: int, name: str, expected_pid: int, *, timeout: float) -> Dict[str, Any]:
    """Connect to ``name`` in the directory ``dir_fd`` and complete one authenticated bus round-trip.

    The socket's peer must be ``expected_pid`` (``SO_PEERCRED``, the pid in this process's namespace): a socket a
    payload put in the daemon's place never passes.  Authentication is SASL ``EXTERNAL`` with this process's uid;
    the round-trip is the ``Hello`` call and its method return.  Returns the transcript; raises
    ``BusRoundTripFailed`` (carrying the partial transcript) for anything else, including a timeout.
    """
    deadline = time.monotonic() + timeout
    transcript: Dict[str, Any] = {"socket": name, "expected_peer_pid": expected_pid,
                                  "t_start_mono": time.monotonic()}
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    try:
        try:
            sock.settimeout(max(0.0, deadline - time.monotonic()))
            sock.connect(f"/proc/self/fd/{dir_fd}/{name}")
            pid, uid, gid = struct.unpack("3i", sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            transcript["peer"] = {"pid": pid, "uid": uid, "gid": gid}
            if pid != expected_pid:
                raise BusRoundTripFailed(
                    f"the bus socket's peer is process {pid}, not the pinned bus daemon {expected_pid}", transcript)
            sock.sendall(b"\0AUTH EXTERNAL " + str(os.getuid()).encode("ascii").hex().encode("ascii") + b"\r\n")
            answer = _recv_line(sock, deadline)
            transcript["auth_reply"] = answer.decode("ascii", "replace")
            if not answer.startswith(b"OK "):
                raise BusRoundTripFailed(f"the bus refused authentication ({transcript['auth_reply']!r})",
                                         transcript)
            transcript["auth_guid"] = answer[3:].decode("ascii", "replace").strip()
            sock.sendall(b"BEGIN\r\n" + _hello())
            for _ in range(16):
                fixed = _recv_exact(sock, 16, deadline)
                little = fixed[0:1] == b"l"
                if fixed[0:1] not in (b"l", b"B"):
                    raise BusRoundTripFailed("the bus sent a message with an unknown byte order", transcript)
                order = "<" if little else ">"
                body_length, _serial, fields_length = struct.unpack_from(order + "III", fixed, 4)
                if body_length > _MAX_MESSAGE or fields_length > _MAX_MESSAGE:
                    raise BusRoundTripFailed("the bus sent an oversized message", transcript)
                header_end = 16 + fields_length
                padded = header_end + (-header_end % 8)
                rest = _recv_exact(sock, padded - 16 + body_length, deadline)
                blob = fixed + rest
                fields = _header_fields(blob[:header_end], little)
                kind = fixed[1]
                if fields.get(5) != _HELLO_SERIAL:
                    continue  # a signal (NameAcquired) or anything not answering the Hello call
                if kind == 3:
                    raise BusRoundTripFailed(f"the bus answered Hello with an error ({fields.get(4)!r})", transcript)
                if kind != 2:
                    raise BusRoundTripFailed(f"the bus answered Hello with message type {kind}", transcript)
                body = blob[padded:padded + body_length]
                unique = ""
                if fields.get(8) == "s" and len(body) >= 4:
                    (size,) = struct.unpack_from(order + "I", body, 0)
                    unique = body[4:4 + size].decode("utf-8", "replace")
                transcript.update(hello_reply=unique, sender=fields.get(7, ""), t_end_mono=time.monotonic())
                if not unique.startswith(":"):
                    raise BusRoundTripFailed("the bus answered Hello without a unique name", transcript)
                return transcript
            raise BusRoundTripFailed("the bus did not answer the Hello call", transcript)
        except BusRoundTripFailed:
            raise
        except (OSError, ValueError, struct.error, IndexError) as exc:
            raise BusRoundTripFailed(f"the bus round-trip failed ({exc})", transcript) from exc
    finally:
        sock.close()


class ReadinessAttestation:
    """One start's required identity contract, how it was established, and every phase observed against it.

    ``declare`` fixes the contract before anything is established: each role's required members, or that the role
    does not apply (and why).  ``establish`` binds a role's identity once, only with every declared member present,
    and records the checkpoint with what is established so far and what is still pending; ``complete_contract``
    closes establishment only when no declared role is pending.  ``observe``/``fail`` record a phase against the
    complete required set and never credit one before it is complete; the first role that is gone or differs
    refuses, naming the phase and the member.  ``evidence`` is the record published in the receipt's ``identity``
    evidence; it attests only a complete contract whose five phases were each credited once, in order.
    """

    PHASES = ("display_positive", "display_negative", "display_confirm", "bus_round_trip", "publication")
    #: How refusals name a required role and its members: the identity that died, never only its slot in the table.
    ROLE_NAMES = {"display": "Xvfb", "bus": "session bus", "owner": "owner", "domain": "domain"}
    MEMBER_NAMES = {"keeper": "keeper", "init": "sandbox init", "daemon": "daemon", "socket": "X11 socket",
                    "process": "process", "lifetime_thread": "lifetime thread", "slot": "slot root",
                    "slot_id": "slot id", "record": "record"}

    def __init__(self) -> None:
        self.epoch = uuid.uuid4().hex
        self.t_epoch_mono = time.monotonic()
        #: role -> {"members": [...]} or {"not_applicable": reason}, fixed before anything is established.
        self.contract: Dict[str, Dict[str, Any]] = {}
        self.required: Dict[str, Any] = {}
        self.establishment: List[Dict[str, Any]] = []
        self.complete = False
        self.t_complete_mono: Optional[float] = None
        self.phases: List[Dict[str, Any]] = []
        self.refusal: Optional[Dict[str, Any]] = None

    def declare(self, role: str, members: Tuple[str, ...] = (), *, not_applicable: Optional[str] = None) -> None:
        """Declare one role of the contract, once, before any identity is established."""
        if self.required or self.establishment or self.complete:
            raise RuntimeError("the identity contract is declared before anything is established")
        if role in self.contract:
            raise RuntimeError(f"the role {role!r} is already declared")
        if not_applicable is not None:
            self.contract[role] = {"not_applicable": not_applicable}
        elif members:
            self.contract[role] = {"members": list(members)}
        else:
            raise ValueError(f"the role {role!r} needs its required members or the reason it does not apply")

    def pending(self) -> List[str]:
        """Declared roles whose identity is not established yet (a role that does not apply is never pending)."""
        return [role for role, terms in self.contract.items() if "members" in terms and role not in self.required]

    def _checkpoint(self, role: str, **facts: Any) -> Dict[str, Any]:
        record = {"checkpoint": role, "epoch": self.epoch, "t_mono": time.monotonic(), **facts}
        self.establishment.append(record)
        return record

    def establish(self, role: str, identity: Any) -> Optional[str]:
        """Bind ``role``'s identity once, with every declared member present; the refusal detail otherwise."""
        terms = self.contract.get(role)
        if terms is None or "members" not in terms:
            raise RuntimeError(f"{role!r} is not a declared, applicable role")
        if self.complete or role in self.required:
            raise RuntimeError(f"the identity of {role!r} is established once, before the contract completes")
        missing = [member for member in terms["members"]
                   if not isinstance(identity, dict) or identity.get(member) is None]
        if missing:
            name = self.ROLE_NAMES.get(role, role)
            members = ", ".join(f"{name} {self.MEMBER_NAMES.get(member, member)}" for member in missing)
            self._checkpoint(role, established=False, identity=identity, missing=missing, pending=self.pending())
            return self._refuse_establishment(
                role, f"the {members} {'is' if len(missing) == 1 else 'are'} not available, so the required"
                      f" {name} identity cannot be established")
        self.required[role] = identity
        self._checkpoint(role, established=True, identity=identity, pending=self.pending())
        return None

    def refuse_establishment(self, role: str, detail: str, **facts: Any) -> str:
        """Record an establishment checkpoint that failed before ``role``'s identity could be bound."""
        self._checkpoint(role, established=False, refused=detail, pending=self.pending(), **facts)
        return self._refuse_establishment(role, detail)

    def _refuse_establishment(self, role: str, detail: str) -> str:
        text = f"readiness phase establishment ({role}): {detail}"
        if self.refusal is None:
            self.refusal = {"phase": "establishment", "role": role, "detail": text,
                            "established": sorted(self.required), "pending": self.pending()}
        return text

    def complete_contract(self) -> Optional[str]:
        """Close establishment: ``None`` once every declared role is established, the refusal detail otherwise."""
        pending = self.pending()
        if pending:
            return self.refuse_establishment(
                pending[0], "the identity contract is incomplete: " + ", ".join(pending) + " not established")
        self.complete = True
        self.t_complete_mono = time.monotonic()
        self._checkpoint("complete", established=True, roles=sorted(self.required), pending=[])
        return None

    def _divergence(self, observed: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The first required role whose observed identity is gone or differs, naming every member that is.

        A launch whose daemon died usually takes its keeper and sandbox init with it (the keeper mirrors the
        daemon's end), so the refusal names each gone member - the daemon among them, by the identity pinned
        before its release - never only the first one in the table.
        """
        for role, identity in self.required.items():
            seen = observed.get(role)
            if seen == identity:
                continue
            name = self.ROLE_NAMES.get(role, role)
            what = f"the required {name} owner {_brief(identity)} is gone"
            if isinstance(identity, dict) and isinstance(seen, dict):
                gone: List[str] = []
                changed: List[str] = []
                for member, value in identity.items():
                    now = seen.get(member)
                    if now == value:
                        continue
                    label = self.MEMBER_NAMES.get(member, member)
                    if now is None:
                        gone.append(f"{label} {value[0] if isinstance(value, list) and value else value}")
                    else:
                        changed.append(f"the {name} {label} is now {now}, not the required {value}")
                parts = [f"the {name} {_series(gone)} {'is' if len(gone) == 1 else 'are'} gone"] if gone else []
                parts.extend(changed)
                if parts:
                    what = "; ".join(parts)
            elif seen is not None:
                what = f"the {name} owner is now {_brief(seen)}, not the required {_brief(identity)}"
            return {"role": role, "required": identity, "observed": seen, "what": what}
        return None

    def _incomplete(self, phase: str, failure: str = "", **facts: Any) -> str:
        """A phase reached before the contract was complete is refused, never credited against a partial set."""
        why = ("the required identity contract is not complete (pending: " + (", ".join(self.pending()) or "none")
               + "); no phase is credited before it is")
        return self.refuse(phase, why if not failure else f"{why} ({failure})", **facts)

    def observe(self, phase: str, observed: Dict[str, Any], **facts: Any) -> Optional[str]:
        """Record ``phase``; the refusal detail when a required identity is gone or diverges, else ``None``."""
        if not self.complete:
            return self._incomplete(phase, **facts)
        divergent = self._divergence(observed)
        self.phases.append({"phase": phase, "epoch": self.epoch, "t_mono": time.monotonic(),
                            "required_roles": sorted(self.required), "observed": observed,
                            "equal": divergent is None, **facts})
        if divergent is None:
            return None
        detail = f"readiness phase {phase}: {divergent['what']}"
        if self.refusal is None:
            self.refusal = {"phase": phase, "role": divergent["role"], "required": divergent["required"],
                            "observed": divergent["observed"], "detail": detail}
        return detail

    def fail(self, phase: str, failure: str, observed: Dict[str, Any], **facts: Any) -> str:
        """Record a phase whose own check failed; a required owner found gone is named first.

        A leg that fails because its owner died (an absent display, a vanished bus) is attributed to that owner,
        with the leg's own failure kept beside it, rather than to the leg.
        """
        if not self.complete:
            return self._incomplete(phase, failure, **facts)
        divergent = self._divergence(observed)
        detail = failure if divergent is None else f"{divergent['what']} ({failure})"
        text = f"readiness phase {phase}: {detail}"
        self.phases.append({"phase": phase, "epoch": self.epoch, "t_mono": time.monotonic(),
                            "required_roles": sorted(self.required), "observed": observed,
                            "equal": divergent is None, "refused": failure, **facts})
        if self.refusal is None:
            self.refusal = {"phase": phase, "role": None if divergent is None else divergent["role"],
                            "detail": text}
        return text

    def refuse(self, phase: str, detail: str, **facts: Any) -> str:
        """Record a phase that failed before any identity could be observed; returns the refusal detail."""
        text = f"readiness phase {phase}: {detail}"
        self.phases.append({"phase": phase, "epoch": self.epoch, "t_mono": time.monotonic(), "equal": None,
                            "refused": detail, **facts})
        if self.refusal is None:
            self.refusal = {"phase": phase, "role": None, "detail": text}
        return text

    def not_applicable(self, phase: str, reason: str) -> None:
        """Record a phase the contract makes inapplicable (its role was declared not applicable, with ``reason``)."""
        self.phases.append({"phase": phase, "epoch": self.epoch, "t_mono": time.monotonic(), "equal": None,
                            "not_applicable": reason})

    def attested(self) -> bool:
        """A complete contract, no refusal, and the five phases each credited once, in order, on the full set."""
        if self.refusal is not None or not self.complete:
            return False
        if [phase.get("phase") for phase in self.phases] != list(self.PHASES):
            return False
        roles = sorted(self.required)
        for phase in self.phases:
            if "not_applicable" in phase:
                if phase["phase"] != "bus_round_trip" or "not_applicable" not in self.contract.get("bus", {}):
                    return False
            elif phase.get("equal") is not True or phase.get("required_roles") != roles:
                return False
        return True

    def evidence(self) -> Dict[str, Any]:
        return {"epoch": self.epoch, "t_epoch_mono": self.t_epoch_mono, "contract": self.contract,
                "required": self.required, "establishment": self.establishment, "complete": self.complete,
                "t_complete_mono": self.t_complete_mono, "phases": self.phases, "refusal": self.refusal,
                "attested": self.attested()}


def _brief(identity: Any) -> str:
    if isinstance(identity, dict):
        parts = []
        for key in ("daemon", "init", "keeper", "process", "slot"):
            value = identity.get(key)
            if value:
                parts.append(f"{key} {value[0] if isinstance(value, list) else value}")
        return "(" + ", ".join(parts) + ")" if parts else repr(identity)
    return repr(identity)


def _series(items: List[str]) -> str:
    """``a``, ``a and b``, ``a, b and c``."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
