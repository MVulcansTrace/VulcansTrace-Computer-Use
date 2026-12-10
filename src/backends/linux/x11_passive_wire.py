"""Minimal raw X11 protocol client for the passive selection witness.

One socket, one connection, and a deliberately tiny allowlist of core
requests - just enough to arm StructureNotify on one window, read that
window's attributes and its title, and round-trip a barrier. Read-only
and bounded where a general binding (libX11/XCB) is neither. This module
exists because the witness's guarantees are about *bounded* behaviour:
every socket wait carries a deadline, every packet read is size-capped,
the internal receive buffer is bounded, and the request set cannot grow.
libX11 would give none of that: its queue drain is unbounded, its waits
are unbounded, and sharing one ``Display*`` between its internal
buffering and our own socket reads would corrupt both streams.

Allowlisted core requests (X protocol, Appendix B encodings):
ChangeWindowAttributes (2), GetWindowAttributes (3), InternAtom (16),
GetProperty (20), GetInputFocus (43). Nothing that alters a window's
visible state, reaches another client, or could move input: no grabs,
no SendEvent, no focus/map/raise/move, no KillClient, no extension
requests. The event mask is the only window attribute this module ever
writes, and the only value it ever writes into that mask is
StructureNotify - the same passive watch AnchorWatch selects.

Bounds (trial bounds, disclosed as such; not owner production SLOs):

- Every socket wait is bounded by the caller's absolute deadline; a
  breach is :class:`X11WireTimeout`. A read that times out may have
  stopped mid-packet, so the stream position is then uncertain: the
  caller must treat the connection as dead for good. The witness holds
  exactly one connection and never reconnects.
- The receive buffer never holds more than :data:`_MAX_BUFFERED` bytes
  and no reply longer than :data:`_MAX_REPLY_ADDITIONAL` additional
  bytes is accepted; more is a protocol breach, never a truncation.
- The lifetime request count is capped (:data:`_MAX_REQUESTS`), which
  also keeps the 16-bit sequence numbers from ever wrapping, so every
  sequence comparison here is exact.
- Nothing is claimed about the server's own event queue growth, its
  resource limits, or its behaviour under a slow reader. Those bounds
  are not demonstrated here; only this process's are.

Server identity is attested by the kernel, not by the protocol:
:func:`peer_credentials_of` reads ``SO_PEERCRED`` from a connected
socket's descriptor. A foreign descriptor is only ever read (and its
address family), never closed, owned, or written to.
"""

from __future__ import annotations

import ctypes
import os
import select
import socket
import stat
import struct
import time
from ctypes import CDLL, c_int, c_uint, byref, create_string_buffer
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple, Union

#: Every reply, error and event packet is a 32-byte prefix plus,
#: for replies, ``length`` additional 4-byte units.
_PACKET_PREFIX = 32
_PROTOCOL_MAJOR = 11

_OP_CHANGE_WINDOW_ATTRIBUTES = 2
_OP_GET_WINDOW_ATTRIBUTES = 3
_OP_INTERN_ATOM = 16
_OP_GET_PROPERTY = 20
_OP_GET_INPUT_FOCUS = 43

_EVENT_DESTROY_NOTIFY = 17
_ERROR_BAD_WINDOW = 3

#: ChangeWindowAttributes LISTofVALUE positions: the event mask is bit
#: 11 of the value-mask; StructureNotifyMask is bit 17.
_CW_EVENT_MASK = 1 << 11
_STRUCTURE_NOTIFY_MASK = 1 << 17

_XAUTHORITY_LOCAL = 256   # FamilyLocal: address is the hostname string
_XAUTHORITY_WILD = 65535  # FamilyWild
_COOKIE_NAME = b"MIT-MAGIC-COOKIE-1"
_XAUTHORITY_MAX_BYTES = 65536
_MAX_COOKIE_ENTRIES = 1024

#: A setup reply declares its additional length; a real server's is a
#: few KiB. Anything larger is refused, never read.
_MAX_SETUP_ADDITIONAL = 65536
#: Our largest reply is a bounded GetProperty (<= 256 value bytes).
_MAX_REPLY_ADDITIONAL = 4096
#: Largest request this module builds (ChangeWindowAttributes, 16 bytes).
_MAX_REQUEST_BYTES = 64
#: Lifetime request cap: bounds total server traffic and keeps the
#: 16-bit sequence numbers from ever wrapping, so sequence checks stay
#: exact (32768 < 2**16). Generous enough for a long trial of many
#: checkpoints; exhaustion is fail-closed, never a silent reset.
_MAX_REQUESTS = 32768

#: One shared examination budget per checkpoint (enroll, read, advance):
#: every packet the connection examines - replies, errors, events,
#: across barrier, probe, atom, title and queued reads alike - counts
#: against it, enforced BEFORE the packet is parsed or appended, and
#: exceeding it closes the connection for good. At most 128 examined;
#: anything queued beyond that is permanent uncertainty, never a
#: silent drop and never an unbounded drain.
PACKET_BUDGET_PER_CHECKPOINT = 128
#: Receive-buffer cap. The setup reply may legitimately reach 64 KiB,
#: hence the slack over the packet caps above.
_MAX_BUFFERED = 65536 + _MAX_REQUEST_BYTES * 4

_SOCKADDR_BUFFER = 128  # >= sizeof(struct sockaddr_un) == 110


class X11WireError(RuntimeError):
    """The connection failed (closed, reset, unreadable, breached)."""


class X11WireTimeout(X11WireError):
    """A bounded wait outlived the caller's deadline."""


class X11ProtocolBreach(X11WireError):
    """The server's byte stream violated the protocol this module speaks."""


class X11SetupRefused(X11WireError):
    """No usable local X11 socket, or the server refused the setup."""


@dataclass(frozen=True)
class PeerCredentials:
    """``SO_PEERCRED`` of one connected socket: the peer process as the
    kernel measured it when the connection was established."""

    pid: int
    uid: int
    gid: int


@dataclass(frozen=True)
class WireErrorReport:
    """One error packet the server sent, attributed by sequence number."""

    code: int
    #: The failing resource (for Window errors, the window number).
    bad_id: int
    minor_opcode: int
    major_opcode: int
    seq: int


_LIBC: Optional[CDLL] = None


def _libc() -> CDLL:
    global _LIBC
    if _LIBC is None:
        lib = CDLL(None, use_errno=True)
        lib.getsockopt.argtypes = [c_int, c_int, c_int, ctypes.c_void_p,
                                   ctypes.POINTER(c_uint)]
        lib.getsockopt.restype = c_int
        lib.getsockname.argtypes = [c_int, ctypes.c_void_p,
                                    ctypes.POINTER(c_uint)]
        lib.getsockname.restype = c_int
        _LIBC = lib
    return _LIBC


def peer_credentials_of(fd: int) -> Optional[PeerCredentials]:
    """Kernel credentials of the socket's peer, or ``None`` when the
    kernel cannot attribute it (wrong descriptor, foreign family,
    unnamed peer). ``SOL_SOCKET``=1 and ``SO_PEERCRED``=17 on Linux."""
    lib = _libc()
    cred = ctypes.c_uint * 3
    value = cred()
    length = c_uint(ctypes.sizeof(value))
    if lib.getsockopt(int(fd), 1, 17, ctypes.byref(value), byref(length)) != 0:
        return None
    if length.value != ctypes.sizeof(value):
        return None
    pid, uid, gid = (int(v) for v in value)
    if pid <= 0:
        # The kernel did not name a process: not verifiable, refuse.
        return None
    return PeerCredentials(pid=pid, uid=uid, gid=gid)


def socket_domain(fd: int) -> Optional[int]:
    """The descriptor's address family, or ``None`` when unreadable.
    Only the family field is read out of the address buffer, in native
    (x86_64 little-endian) byte order - the trial's platform; nothing
    else about the address is interpreted."""
    lib = _libc()
    buf = create_string_buffer(_SOCKADDR_BUFFER)
    length = c_uint(_SOCKADDR_BUFFER)
    if lib.getsockname(int(fd), ctypes.byref(buf), byref(length)) != 0:
        return None
    return int.from_bytes(bytes(buf[:2]), "little")


def local_display_sockets(display: str) -> Tuple[List[bytes], int]:
    """Socket paths for a *local* ``DISPLAY``, plus the display number.

    Accepted forms: ``:N``, ``:N.M``, ``unix:N...``, ``local:N...``.
    Anything with a host part (``host:N``, ``localhost:0``, ``tcp/...``)
    is refused: a remote server's identity cannot be attested by
    ``SO_PEERCRED``, and this module refuses rather than guess.
    Returns the concrete ``/tmp/.X11-unix/X<n>`` path first, then the
    Linux abstract-socket spelling, the same two paths libX11 tries.
    Paths are ``bytes``: an abstract socket is named by a byte string
    whose first byte is NUL and is not NUL-terminated, which only the
    ``bytes`` spelling expresses (a ``str`` would truncate at the NUL).
    """
    text = str(display).strip()
    if text.startswith(":"):
        rest = text[1:]
    elif text.startswith("unix:") or text.startswith("local:"):
        rest = text.split(":", 1)[1]
    else:
        raise X11SetupRefused(
            f"DISPLAY {display!r} is not a local display; a passive witness "
            "attests the server by SO_PEERCRED, which only a local socket "
            "supports"
        )
    number_text = rest.split(".", 1)[0]
    if not number_text.isdigit():
        raise X11SetupRefused(f"unreadable display number in {display!r}")
    number = int(number_text)
    if number > 65535:
        raise X11SetupRefused(f"display number out of range in {display!r}")
    concrete = f"/tmp/.X11-unix/X{number}".encode("ascii", "strict")
    return [concrete, b"\0" + concrete], number


def magic_cookie(display_number: int) -> Tuple[bytes, bytes]:
    """Read the private cell's matching Xauthority record, or refuse setup.

    Xau files use a big-endian family followed by four independently
    length-prefixed strings. This format is independent of X11 wire byte order.
    No absent, ambiguous or truncated credential falls back to anonymous X11.
    """
    path = os.environ.get("XAUTHORITY")
    if not path:
        raise X11SetupRefused("the proof cell supplied no Xauthority file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise X11SetupRefused("the Xauthority file is not private and owned")
        raw = f.read(_XAUTHORITY_MAX_BYTES + 1)
    if len(raw) > _XAUTHORITY_MAX_BYTES:
        raise X11SetupRefused("the Xauthority file exceeds the proof limit")
    pos = 0
    def word() -> int:
        nonlocal pos
        if pos + 2 > len(raw):
            raise X11SetupRefused("incomplete Xauthority record")
        value, = struct.unpack_from(">H", raw, pos)
        pos += 2
        return value

    def field() -> bytes:
        nonlocal pos
        length = word()
        start = pos
        pos += length
        if pos > len(raw):
            raise X11SetupRefused("incomplete Xauthority field")
        return raw[start:pos]

    hostname = os.fsencode(socket.gethostname())
    number = str(display_number).encode("ascii")
    match = None
    for _ in range(_MAX_COOKIE_ENTRIES):
        if pos == len(raw):
            break
        family = word()
        address, display, name, data = field(), field(), field(), field()
        if (display != number or name != _COOKIE_NAME or
                not ((family == _XAUTHORITY_LOCAL and address == hostname)
                     or family == _XAUTHORITY_WILD)):
            continue
        if len(data) != 16 or (match is not None and match != data):
            raise X11SetupRefused("unusable or ambiguous private Xauthority record")
        match = data
    if pos != len(raw) or match is None:
        raise X11SetupRefused("no verified private Xauthority record for this display")
    return _COOKIE_NAME, match


class MinimalX11Client:
    """One connection, the allowlisted requests, and bounded reads.

    Construction connects only. :meth:`peer_credentials` then attests
    the server *before* :meth:`handshake` sends anything, so a witness
    can refuse a foreign server before speaking protocol to it. Every
    method takes an absolute ``time.monotonic()`` deadline; any wait
    past it raises :class:`X11WireTimeout`, which the caller must treat
    as fatal for the connection (see the module docstring). There is no
    retry, no reconnect, and no way to send a request outside the
    allowlist.
    """

    def __init__(self, paths: Sequence[str], deadline: float) -> None:
        self._sock: Optional[socket.socket] = None
        self._buffer = bytearray()
        self._seq = 0
        self._sent = 0
        self._dead = False
        self._examined = 0
        last_error: Optional[OSError] = None
        for path in paths:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(max(deadline - self._now(), 0.05))
                sock.connect(path)
            except OSError as exc:
                last_error = exc
                sock.close()
                continue
            self._sock = sock
            break
        if self._sock is None:
            raise X11SetupRefused(
                f"no local X11 socket for DISPLAY ({last_error})"
            )

    # -- plumbing ------------------------------------------------------

    @staticmethod
    def _now() -> float:
        return time.monotonic()

    @property
    def fileno(self) -> int:
        if self._sock is None:
            raise X11WireError("the witness connection is closed")
        return self._sock.fileno()

    @property
    def closed(self) -> bool:
        return self._sock is None

    @property
    def sequence(self) -> int:
        """Requests sent so far on this connection (never wraps: the
        lifetime request cap is far below 2**16)."""
        return self._seq

    def begin_checkpoint(self) -> None:
        """Start one checkpoint's shared packet-examination budget. The
        witness is single-locked, so at most one checkpoint is active on
        a connection at any time."""
        self._examined = 0

    def close(self) -> None:
        """Close the socket; safe to repeat."""
        sock, self._sock = self._sock, None
        self._buffer = bytearray()
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _fail(self, message: str) -> None:
        # A dead stream is dead for good; the socket is released so a
        # latched witness holds no descriptor.
        self._dead = True
        self.close()
        raise X11WireError(message)

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - self._now()
        if remaining <= 0 or self._dead:
            raise X11WireTimeout("reader deadline exceeded")
        return remaining

    def _fill(self, deadline: float) -> None:
        """Wait (bounded) for readable and read once into the buffer."""
        remaining = self._remaining(deadline)
        assert self._sock is not None
        try:
            readable, _, _ = select.select([self._sock], [], [], remaining)
            if not readable:
                raise X11WireTimeout("reader deadline exceeded")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(4096)
        except X11WireTimeout:
            raise
        except TimeoutError:
            raise X11WireTimeout("reader deadline exceeded")
        except OSError as exc:
            self._fail(f"X11 socket read failed: {exc}")
        if not chunk:
            # Terminal EOF at once: a half-closed socket returns b"" on
            # every recv and would spin this reader readable-until-
            # deadline; fail closed instead of waiting out the clock.
            self._fail("the X server closed the connection (EOF)")
        self._buffer += chunk
        if len(self._buffer) > _MAX_BUFFERED:
            self._fail("X11 receive buffer exceeded its bound")

    def _recv_exact(self, count: int, deadline: float, what: str) -> bytes:
        while len(self._buffer) < count:
            self._fill(deadline)
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        if len(out) != count:
            self._fail(f"short {what} read")
        return out

    def _send_all(self, data: bytes, deadline: float) -> None:
        assert self._sock is not None
        total = 0
        while total < len(data):
            remaining = self._remaining(deadline)
            try:
                self._sock.settimeout(remaining)
                sent = self._sock.send(data[total:])
                if sent <= 0:
                    self._fail("the X server stopped accepting writes "
                               "(send == 0)")
                total += sent
            except X11WireTimeout:
                raise
            except TimeoutError:
                raise X11WireTimeout("writer deadline exceeded")
            except OSError as exc:
                self._fail(f"X11 socket write failed: {exc}")

    def _begin_request(self, size: int, deadline: float) -> int:
        if self._sent >= _MAX_REQUESTS:
            self._fail("lifetime request budget exhausted")
        if size > _MAX_REQUEST_BYTES:
            self._fail("request size outside this module's allowlist")
        self._sent += 1
        self._seq += 1
        return self._seq

    def _read_packet(
        self, deadline: float
    ) -> Tuple[int, int, bytes]:
        """One packet: ``(first byte, sequence, whole payload)``.

        ``first == 1`` is a reply (additional length read from the
        prefix), ``first == 0`` an error, anything else an event (the
        SendEvent flag is that byte's high bit). Bounded by the deadline
        and the reply-size cap; a breach closes the connection. The
        checkpoint's shared examination budget is enforced before the
        packet is parsed: the 129th examination closes the connection
        (``_fail``), so neither this module's memory nor the witness's
        evidence can grow past the bound."""
        if self._examined >= PACKET_BUDGET_PER_CHECKPOINT:
            self._fail(
                f"more than {PACKET_BUDGET_PER_CHECKPOINT} packets were "
                "examined in one checkpoint; the excess is permanent "
                "uncertainty and the connection is closed"
            )
        if not self._buffer:
            self._fill(deadline)
        first = self._buffer[0]
        if first == 1:
            while len(self._buffer) < 8:
                self._fill(deadline)
            additional = int.from_bytes(self._buffer[4:8], "little") * 4
            if additional > _MAX_REPLY_ADDITIONAL:
                self._fail("reply additional data exceeds the bound")
            total = _PACKET_PREFIX + additional
        else:
            total = _PACKET_PREFIX
        payload = self._recv_exact(total, deadline, "packet")
        seq = struct.unpack_from("<H", payload, 2)[0]
        self._examined += 1
        return first, seq, payload

    @staticmethod
    def _declared_additional(payload: bytes, what: str) -> int:
        declared = struct.unpack_from("<I", payload, 4)[0] * 4
        if declared != len(payload) - _PACKET_PREFIX:
            raise X11ProtocolBreach(f"{what} declared length disagrees")
        return declared

    # -- attestation and setup ----------------------------------------

    def peer_credentials(self) -> Optional[PeerCredentials]:
        return peer_credentials_of(self.fileno)

    def handshake(self, name: bytes, data: bytes, deadline: float) -> None:
        """Send the connection setup and validate the server's reply.
        No window is created and no state is changed: setup establishes
        the byte stream this module's allowlist rides on."""
        if len(name) > 0xFFFF or len(data) > 0xFFFF:
            raise X11SetupRefused("authorization lengths out of range")
        request = struct.pack(
            "<BBHHHHH", 0x6C, 0, _PROTOCOL_MAJOR, 0, len(name), len(data), 0
        )
        request += name + b"\0" * (-len(name) % 4)
        request += data + b"\0" * (-len(data) % 4)
        self._send_all(request, deadline)
        head = self._recv_exact(8, deadline, "setup reply")
        success = head[0]
        if success == 0:
            reason_len = head[1]
            reason = self._recv_exact(reason_len, deadline, "setup reason")
            raise X11SetupRefused(
                "X server refused the connection: "
                + reason.decode("latin-1", "replace")
            )
        if success == 2:
            raise X11SetupRefused("X server demands further authentication")
        if success != 1:
            raise X11ProtocolBreach(f"setup first byte {success:#x}")
        major, minor = struct.unpack_from("<HH", head, 2)
        if major != _PROTOCOL_MAJOR:
            raise X11SetupRefused(f"protocol major version {major}")
        additional = struct.unpack_from("<H", head, 6)[0] * 4
        if not _PACKET_PREFIX <= additional <= _MAX_SETUP_ADDITIONAL:
            raise X11ProtocolBreach(f"setup additional length {additional}")
        body = self._recv_exact(additional, deadline, "setup body")
        # body[0:4] release, [8:12] resource-id-mask, [18:20] maximum
        # request length: none of these are relied on (this module
        # allocates no resource ids and sends only tiny requests);
        # recorded only for the sanity floor below.
        if len(body) < _PACKET_PREFIX:
            raise X11ProtocolBreach("setup body shorter than its fixed part")

    # -- the allowlisted requests --------------------------------------

    def select_structure_notify(self, window: int, deadline: float) -> int:
        """ChangeWindowAttributes with value-mask = event-mask and
        StructureNotifyMask. No reply; errors surface in the next read
        (the witness barriers right after and judges them there).
        Returns the request's sequence number."""
        seq = self._begin_request(_MAX_REQUEST_BYTES, deadline)
        request = struct.pack(
            "<BBHIII",
            _OP_CHANGE_WINDOW_ATTRIBUTES, 0, 4, window,
            _CW_EVENT_MASK, _STRUCTURE_NOTIFY_MASK,
        )
        self._send_all(request, deadline)
        return seq

    def _call(
        self,
        build,
        deadline: float,
        what: str,
    ) -> Tuple[Union[dict, int, WireErrorReport], List[Tuple[int, int, bytes]]]:
        """Send a reply-expecting request and read until its reply or
        its own error. Other packets seen on the way (events, errors of
        earlier no-reply requests) are returned uninterpreted, in stream
        order, for the caller's evidence policy."""
        seq = self._begin_request(0, deadline)  # size checked by builders
        request = build(seq)
        self._send_all(request, deadline)
        others: List[Tuple[int, int, bytes]] = []
        expected = seq & 0xFFFF
        while True:
            first, pseq, payload = self._read_packet(deadline)
            if first == 1:
                if pseq != expected:
                    self._fail(f"{what} reply sequence {pseq} != {expected}")
                return self._parse(what, payload), others
            if first == 0:
                if pseq == expected:
                    return self._error_report(payload), others
                others.append((first, pseq, payload))
                continue
            others.append((first, pseq, payload))

    def get_window_attributes(
        self, window: int, deadline: float
    ) -> Tuple[Union[dict, WireErrorReport], List[Tuple[int, int, bytes]]]:
        def build(_seq: int) -> bytes:
            return struct.pack("<BBHI", _OP_GET_WINDOW_ATTRIBUTES, 0, 2, window)

        return self._call(build, deadline, "GetWindowAttributes")

    def intern_atom(
        self, name: str, deadline: float
    ) -> Tuple[Union[int, WireErrorReport], List[Tuple[int, int, bytes]]]:
        encoded = name.encode("utf-8")
        padded = (-len(encoded)) % 4

        def build(_seq: int) -> bytes:
            request = struct.pack(
                "<BBHHH", _OP_INTERN_ATOM, 1,
                (8 + len(encoded) + padded) // 4, len(encoded), 0,
            )
            return request + encoded + b"\0" * padded

        return self._call(build, deadline, "InternAtom")

    def get_property(
        self, window: int, atom: int, long_length: int, deadline: float
    ) -> Tuple[Union[dict, WireErrorReport], List[Tuple[int, int, bytes]]]:
        def build(_seq: int) -> bytes:
            # delete=False, type=AnyPropertyType, long-offset=0.
            return struct.pack(
                "<BBHIIIII", _OP_GET_PROPERTY, 0, 6, window, atom, 0, 0,
                long_length,
            )

        return self._call(build, deadline, "GetProperty")

    def get_input_focus(
        self, deadline: float
    ) -> Tuple[Union[int, WireErrorReport], List[Tuple[int, int, bytes]]]:
        """The barrier: a request whose reply proves the server has
        processed everything sent before it. No state is touched."""
        def build(_seq: int) -> bytes:
            return struct.pack("<BBH", _OP_GET_INPUT_FOCUS, 0, 1)

        return self._call(build, deadline, "GetInputFocus")

    def _parse(
        self, what: str, payload: bytes
    ) -> Union[dict, int]:
        if what == "GetWindowAttributes":
            self._declared_additional(payload, what)
            # Fixed 32-byte prefix + reply length 3 units (12 bytes).
            # Field offsets verified against Appendix B: map-state at 26,
            # all-event-masks at 32, your-event-masks at 36.
            if len(payload) != _PACKET_PREFIX + 12:
                raise X11ProtocolBreach(
                    "GetWindowAttributes reply is not 44 bytes"
                )
            return {
                "map_state": payload[26],
                "all_event_masks": struct.unpack_from("<I", payload, 32)[0],
                "your_event_masks": struct.unpack_from("<I", payload, 36)[0],
            }
        if what == "InternAtom":
            self._declared_additional(payload, what)
            return struct.unpack_from("<I", payload, 8)[0]
        if what == "GetProperty":
            self._declared_additional(payload, what)
            fmt = payload[1]
            type_atom = struct.unpack_from("<I", payload, 8)[0]
            bytes_after = struct.unpack_from("<I", payload, 12)[0]
            units = struct.unpack_from("<I", payload, 16)[0]
            if fmt == 0:
                if units:
                    raise X11ProtocolBreach("GetProperty format-0 with value")
                return {"type_atom": 0, "format": 0, "bytes_after": bytes_after,
                        "value": b""}
            if fmt not in (8, 16, 32):
                raise X11ProtocolBreach(f"GetProperty format {fmt}")
            length = units * (fmt // 8)
            if _PACKET_PREFIX + length + (-length % 4) != len(payload):
                raise X11ProtocolBreach("GetProperty value length disagrees")
            return {"type_atom": type_atom, "format": fmt,
                    "bytes_after": bytes_after,
                    "value": payload[_PACKET_PREFIX:_PACKET_PREFIX + length]}
        if what == "GetInputFocus":
            self._declared_additional(payload, what)
            return struct.unpack_from("<I", payload, 8)[0]
        raise X11ProtocolBreach(f"unknown reply kind {what}")

    @staticmethod
    def _error_report(payload: bytes) -> WireErrorReport:
        code = payload[1]
        # Error packet body: failing resource CARD32 at 4, minor opcode
        # CARD16 at 8, major opcode CARD8 at 10.
        bad_id, minor, major = struct.unpack_from("<IHB", payload, 4)
        seq = struct.unpack_from("<H", payload, 2)[0]
        return WireErrorReport(code=code, bad_id=bad_id, minor_opcode=minor,
                               major_opcode=major, seq=seq)

    def read_packets(
        self, deadline: float, grace: float
    ) -> Tuple[List[Tuple[int, int, bytes]], bool]:
        """Read queued packets until idle for ``grace`` (also bounded by
        the deadline) or the checkpoint's shared packet budget is spent.
        ``truncated`` reports packets still pending at the budget - the
        caller's cue for permanent uncertainty, never a silent drop. A
        stray reply here (this module always reads its own replies
        inline) is a breach.
        """
        packets: List[Tuple[int, int, bytes]] = []
        while self._examined < PACKET_BUDGET_PER_CHECKPOINT:
            if not self._buffer:
                remaining = deadline - self._now()
                if remaining <= 0:
                    raise X11WireTimeout("reader deadline exceeded")
                assert self._sock is not None
                try:
                    readable, _, _ = select.select(
                        [self._sock], [], [], min(grace, remaining)
                    )
                except OSError as exc:
                    self._fail(f"X11 socket wait failed: {exc}")
                if not readable:
                    return packets, False
                self._fill(deadline)
            first, pseq, payload = self._read_packet(deadline)
            if first == 1:
                self._fail("stray reply with no request outstanding")
            packets.append((first, pseq, payload))
        # The budget is spent exactly: another packet may be mid-flight,
        # so probe with the same grace a drain would use before calling
        # it done.
        if self._buffer or self._sock is None:
            return packets, True
        try:
            readable, _, _ = select.select(
                [self._sock], [], [], min(grace, self._remaining(deadline))
            )
        except OSError:
            return packets, True  # cannot prove the queue drained
        return packets, bool(readable)
