"""Kernel-attested passive lifetime witness for one X11 window ID.

This module is the native half of the owner-approved isolated
passive-selection proof on Linux/X11. It watches exactly one window ID
on exactly one dedicated, continuously held X connection and answers
one question honestly: is the window object that answered at enrollment
still the one this connection observes - and if not, was its death
*positively witnessed* on this very connection, so a later occupant of
the same number may be recognised as a different, new window.

Why an XID alone proves nothing, and what is required to prove a reuse.
A window ID names a window object only until that object is destroyed;
the server then frees the number for reuse, and an existence probe on a
reused number answers for a different object. The only evidence that
survives destruction is a continuous, unbroken observation stream on
one connection: a StructureNotify selection armed before the death, and
a ``DestroyNotify`` the *server* delivered about *that very window* -
the notification's event and window fields both naming the enrolled
ID, and the SendEvent flag (the type byte's high bit) clear, because a
synthetic notification is another client's claim and is evidence of
nothing. That is the same discipline ``AnchorWatch`` applies; this
module keeps it and adds a reuse path: after a positively witnessed
death, a GetInputFocus barrier (a request whose reply proves the server
has processed everything sent before it), and a probe that finds a
window holding the number again, the witness re-arms its selection on
that window and only then calls it a new occupant of the next
generation. A generation, once destroyed, never becomes live again
except through :meth:`LifetimeWitness.advance`; nothing a property or
attribute read says can resurrect it.

Kernel attestation of the server. Both the caller's existing anchor
connection (:class:`~backends.linux.x11_native.AnchorWatch`, via the
read-only ``connection_fd()``) and this witness's own new connection
are attested by ``SO_PEERCRED`` - the kernel's record of the peer
process at connection establishment. :func:`anchor_peer` captures the
anchor's peer; the witness constructor refuses unless its own
connection attests the *same* peer (equal pid, uid, gid, and, when
procfs discloses it, the same process start time, so a reused pid
cannot pass). A peer the kernel cannot name, a non-unix socket, or any
mismatch is a refusal, never a guess. What this attestation proves is
same-process-as-the-anchor and nothing more: it does not identify the
executable, its ``-auth`` file, or its display/bus wiring - the CLI
preflight pins those at launch, and the witness's role is only to
require that enrollment happened on that same pinned server.

Passive only. The requests this module sends (through
:mod:`~backends.linux.x11_passive_wire`) are ChangeWindowAttributes
with event-mask = StructureNotify - the selection ``AnchorWatch``
makes, which changes nothing another client sees - plus the read-only
GetWindowAttributes, InternAtom (only-if-exists), GetProperty and
GetInputFocus. No grabs, no input, no focus, no map/raise, no
SendEvent, no KillClient, no extension requests, and no PID inference
about window owners: kernel credentials are read for the *server
connection's* peer alone, because attestation requires it, never to
attribute a window to a process.

Uncertainty is terminal. A read that cannot complete - a deadline
breach, a closed or reset connection, a protocol byte outside what
this module speaks, a destruction notification that names the enrolled
window without proving its death, a queue beyond the examined bound -
latches the witness ``unknown`` for good and closes its connection.
``unknown`` never reverts, the connection is never re-established
(there is exactly one, held for the witness's whole life), and no
later read reports a state this connection did not earn.

Bounds (trial bounds for the private proof; not owner production SLOs,
and server-side behaviour is not demonstrated here):

- one window ID, one connection, one enrollment of the original
  occupant per witness; at most ``MAX_ENROLLED_OCCUPANTS`` (16)
  occupants including that original one - at most 15 advances, the
  session layer's declared budget, refused permanently on exhaustion.
  An advance attempt that merely refuses (the occupant not yet dead,
  or the number not yet reused) spends no occupant slot: attempts are
  bounded instead by the per-attempt deadline and by the lifetime
  request cap, and any ambiguity fails the witness closed for good;
- every socket wait bounded by the witness deadline (clamped to
  ``[_MIN_DEADLINE, _MAX_DEADLINE]`` seconds); every checkpoint
  (:meth:`~LifetimeWitness.read`, ``advance``, the enrollment) shares
  one examination budget of 128 packets - replies, errors and events
  alike, enforced in the wire module before a packet is parsed or
  appended - and latches permanent
  uncertainty on any excess - no claim is made about queues of 128 or
  more events;
- bounded memory: fixed receive-buffer and reply-size caps in the wire
  module, titles read in at most ``_TITLE_LONGS`` 4-byte units with
  ``bytes_after`` required to be zero (a longer title is unreadable,
  never truncated);
- a lifetime request cap (32768) bounds total server traffic and keeps
  sequence numbers from ever wrapping, so every sequence check is
  exact.

Not demonstrated / not claimed: the server's event-queue growth, its
resource limits, or its behaviour under a slow reader; identity across
a socket relay or a foreign pid namespace (on WSLg/XWayland relays
``SO_PEERCRED`` may name nothing - the witness then refuses, which is
the contract); fork or a free-threaded interpreter; and any deployment
or qualification claim - this is the isolated proof's native piece,
nothing else.
"""

from __future__ import annotations

import math
import numbers
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import x11_passive_wire as wire

__all__ = [
    "PeerIdentity",
    "anchor_peer",
    "LifetimeWitness",
    "X11WitnessError",
    "PeerIdentityUnavailable",
    "EnrollmentRefused",
    "MAX_ENROLLED_OCCUPANTS",
]

#: Default per-operation deadline, clamped by ``_MIN_DEADLINE`` and
#: ``_MAX_DEADLINE``. Generous for a local server; a breach is terminal.
_DEFAULT_DEADLINE_SECONDS = 5.0
_MIN_DEADLINE = 0.05
_MAX_DEADLINE = 60.0

#: Grace a drain waits for a packet that is already in flight; queued
#: events arrive within microseconds of the barrier's reply. The
#: per-checkpoint examination bound itself - 128 packets, replies and
#: errors included, enforced before a packet is parsed or appended -
#: lives in the wire module (``PACKET_BUDGET_PER_CHECKPOINT``) and is
#: spent across barrier, probe, atom, title and queued reads alike.
_DRAIN_GRACE = 0.05

#: The trial's declared occupant budget, shared verbatim with the
#: session layer through this one exported constant: exactly up to 16
#: enrolled occupants including the initial A, i.e. at most 15
#: advances. The 17th enrollment (a 16th advance) is refused
#: permanently - fail closed, never a silent reset of the budget.
MAX_ENROLLED_OCCUPANTS = 16
_MAX_ADVANCES = MAX_ENROLLED_OCCUPANTS - 1

#: A title is read in at most this many 4-byte units (256 bytes) with
#: ``bytes_after`` required to be zero: longer titles are unreadable,
#: never truncated.
_TITLE_LONGS = 64

_EVENT_DESTROY_NOTIFY = 17
_ERROR_BAD_WINDOW = 3
_STRUCTURE_NOTIFY_MASK = 1 << 17
_XA_WM_NAME = 39
_XA_STRING = 31

#: The events a StructureNotify selection on one window can deliver
#: (X.h codes). Anything else on this connection is outside what the
#: selection can produce and is treated as a protocol breach.
_STRUCTURE_EVENT_CODES = frozenset({17, 18, 19, 21, 22, 24, 26})


class X11WitnessError(RuntimeError):
    """The witness refused or is terminally uncertain; callers fail
    closed. Never a transient condition."""


class PeerIdentityUnavailable(X11WitnessError):
    """The kernel could not attest the server behind a connection."""


class EnrollmentRefused(X11WitnessError):
    """Occupant A could not be enrolled honestly; nothing was observed."""


class _EnrollmentRejected(EnrollmentRefused):
    """Internal: a policy refusal raised inside the enrollment flow."""


@dataclass(frozen=True)
class PeerIdentity:
    """The local X server's process identity, as the kernel attests it.

    ``pid``/``uid``/``gid`` come from ``SO_PEERCRED`` on a connected
    socket; ``starttime`` is the process's start time in clock ticks
    from ``/proc/<pid>/stat`` (field 22), read at capture time, or
    ``None`` when procfs does not disclose it. Identity is the full
    4-tuple: equal objects attest the same server process, and a pid
    reused between capture and enrollment is refused whenever either
    side read a start time. Machine-comparable: ``creds`` is the
    3-tuple, ``identity`` the full 4-tuple the CLI preflight stores.
    """

    pid: int
    uid: int
    gid: int
    starttime: Optional[int]

    @property
    def creds(self) -> Tuple[int, int, int]:
        return (self.pid, self.uid, self.gid)

    @property
    def identity(self) -> Tuple[int, int, int, Optional[int]]:
        return (self.pid, self.uid, self.gid, self.starttime)


def _proc_starttime(pid: int) -> Optional[int]:
    """The process's start time in clock ticks, or ``None`` when procfs
    does not disclose it (field 22 of ``/proc/<pid>/stat``; the comm
    field may contain spaces or parentheses, so parsing starts after
    its closing parenthesis)."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as handle:
            raw = handle.read(4096)
    except (OSError, ValueError):
        return None
    close = raw.rfind(b")")
    if close < 0:
        return None
    fields = raw[close + 2:].split()
    if len(fields) < 20:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def anchor_peer(anchor_watch) -> PeerIdentity:
    """The peer identity of the X server behind a live ``AnchorWatch``.

    Reads the watch's connection descriptor through its read-only
    ``connection_fd()`` and attests the peer with ``SO_PEERCRED``; only
    a local unix socket whose peer the kernel names is acceptable.
    Refuses - :class:`PeerIdentityUnavailable`, never a guess - when
    the watch holds no live connection, the socket is not unix-family,
    the kernel cannot attribute the peer, or the descriptor is
    unreadable. The descriptor itself is only ever read; it is never
    owned, written, or closed here.
    """
    getter = getattr(anchor_watch, "connection_fd", None)
    if not callable(getter):
        raise PeerIdentityUnavailable(
            "the anchor watch exposes no connection_fd() to attest"
        )
    fd = getter()
    if fd is None:
        raise PeerIdentityUnavailable(
            "the anchor watch holds no live connection to attest"
        )
    domain = wire.socket_domain(fd)
    if domain != socket.AF_UNIX:
        raise PeerIdentityUnavailable(
            "the anchor's connection is not a local unix socket "
            f"(family {domain}); its server cannot be attested"
        )
    creds = wire.peer_credentials_of(fd)
    if creds is None:
        raise PeerIdentityUnavailable(
            "the kernel did not attribute the anchor's connection peer"
        )
    return PeerIdentity(
        pid=creds.pid,
        uid=creds.uid,
        gid=creds.gid,
        starttime=_proc_starttime(creds.pid),
    )


class LifetimeWitness:
    """Continuous passive witness of one X11 window ID's occupants.

    The constructor enrolls the window present *now* (occupant A,
    generation 0) on one dedicated connection to the same local server
    the caller's anchor watch was attested on: it verifies the server's
    kernel credentials against ``peer`` *before* any protocol byte is
    sent, arms StructureNotify on the window, and probes it with
    GetWindowAttributes - a reply proves the selection was processed
    and reflects ``your-event-masks``; a genuine ``DestroyNotify``
    queued in the same breath is kept as an honest ``destroyed`` state,
    and anything ambiguous (the number naming no window, the selection
    not reflected, the server refusing setup) refuses the enrollment
    (:class:`EnrollmentRefused`) rather than guess. Resources of a
    refused enrollment are closed before the refusal is raised.

    :meth:`read` is a checkpoint: it barriers the connection, examines
    the queued events under the evidence rules of the module docstring,
    samples the occupant's title over the same connection, and returns
    ``{'state': 'live'|'destroyed'|'unknown', 'window_id': int,
    'title': str|None, 'generation': int}``. ``live`` means this
    connection has observed the enrolled occupant of the current
    generation continuously and no server-delivered destruction of its
    window was delivered; ``destroyed`` means such a notification was
    positively witnessed - the latch never clears and the generation
    never decreases; ``unknown`` is the terminal latch described in the
    module docstring and never reverts. ``title`` is the occupant's
    ``_NET_WM_NAME`` (UTF-8) or ``WM_NAME`` (STRING) when it publishes
    one and it decodes exactly, ``""`` when it publishes none, and
    ``None`` when it is unreadable - including when the occupant is not
    live, since then nothing current can be sampled.

    :meth:`advance` consumes a positively witnessed death: it refuses
    (:class:`X11WitnessError`) while the current occupant is still live
    with no genuine direct ``DestroyNotify`` of its own latched here -
    a refusal that spends no occupant slot (it is bounded instead by
    the checkpoint deadline and the wire's lifetime request cap, and
    any ambiguity fails the witness closed for good). Otherwise the
    current generation's death is positively witnessed: a GetInputFocus
    barrier proves the dead generation's events have all been
    delivered, a probe asks whether the number is held again, and a
    window answering there cannot be the one whose death this
    connection witnessed, so - and only so - it is a new occupant. The
    witness marks the new generation after that ordered barrier and
    positive probe, arms its selection on the successor, verifies the
    selection in the server's answer, and only then reports it live;
    every packet from the marking on is attributed to the new
    generation, and the retired generation's death remains the separate
    fact that licensed the enrollment. When no window holds the number,
    the witness stays ``destroyed`` at this generation with the budget
    unspent. At most :data:`MAX_ENROLLED_OCCUPANTS` occupants (16,
    including the original) ever exist per witness - 15 advances - and
    the 17th enrollment is refused permanently, fail closed.

    :meth:`close` releases the connection; idempotent, terminal first
    (the same discipline as ``AnchorWatch.close``): from its first
    statement on, :meth:`read` answers ``unknown`` and
    :meth:`advance` refuses. A closed or latched witness never touches
    the server again, and there is no way to open a second connection.

    Thread-safety: every public method serialises on one re-entrant
    lock; reads do not interleave.
    """

    def __init__(
        self,
        window_id: int,
        peer: PeerIdentity,
        *,
        deadline: float = _DEFAULT_DEADLINE_SECONDS,
    ) -> None:
        if isinstance(window_id, bool) or not isinstance(window_id, int):
            raise TypeError("window_id must be an int")
        # A WINDOW is a 32-bit value whose top three bits are zero.
        if not 0 < window_id < (1 << 29):
            raise ValueError(f"window_id {window_id} is not a valid XID")
        if not isinstance(peer, PeerIdentity):
            raise TypeError("peer must be a PeerIdentity from anchor_peer()")
        if isinstance(deadline, bool) or not isinstance(deadline, numbers.Real):
            raise TypeError("deadline must be a number of seconds")
        if not math.isfinite(float(deadline)):
            raise ValueError("deadline must be finite")
        self._deadline_seconds = float(
            min(max(float(deadline), _MIN_DEADLINE), _MAX_DEADLINE)
        )
        self._window_id = window_id
        self._peer = peer
        self._lock = threading.RLock()
        self._closed = False
        self._failed = False
        self._failure_reason = ""
        self._generation = 0
        #: Public liveness of the CURRENT generation's occupant: True
        #: only while this connection's armed, verified selection is
        #: continuous with no witnessed death. Only the enrollment probe
        #: and a verified advance ever set it back to True, so no
        #: attribute, property, or title read can resurrect an older
        #: occupant.
        self._live = True
        #: A genuine direct DestroyNotify for the CURRENT generation's
        #: window that no advance has consumed yet. True implies not
        #: live; it is cleared only by the advance that spends it.
        #: Synthetic, ambiguous, truncated, or unreadable evidence never
        #: reaches this latch (``_consume`` refuses all of those into
        #: terminal unknown instead).
        self._death_latch = False
        self._advances = 0
        self._atoms: Dict[str, Optional[int]] = {}

        display = os.environ.get("DISPLAY")
        if not display:
            raise EnrollmentRefused("DISPLAY is not set; no server to attest")
        try:
            paths, number = wire.local_display_sockets(display)
        except wire.X11WireError as exc:
            raise EnrollmentRefused(str(exc)) from exc
        cookie = wire.magic_cookie(number)
        try:
            self._client = wire.MinimalX11Client(
                paths, time.monotonic() + self._deadline_seconds
            )
        except wire.X11WireError as exc:
            raise EnrollmentRefused(
                f"no witness connection to the local server: {exc}"
            ) from exc
        try:
            creds = self._client.peer_credentials()
            if creds is None:
                raise _EnrollmentRejected(
                    "the kernel did not attest this connection's server peer; "
                    "same-server enrollment cannot be proven"
                )
            observed = PeerIdentity(
                pid=creds.pid,
                uid=creds.uid,
                gid=creds.gid,
                starttime=_proc_starttime(creds.pid),
            )
            # The full four-field identity, compared on the held socket:
            # creds AND the asserted process start time. The kernel pins
            # a unix socket's peer for the connection's lifetime, so one
            # verification before the first protocol byte is exact for
            # the whole life of this connection; an asserted start time
            # must be observed equal (an unreadable procfs at enrollment
            # refuses - fail closed), and None passes only when neither
            # side could read one.
            if (observed.creds != peer.creds
                    or observed.starttime != peer.starttime):
                raise _EnrollmentRejected(
                    "server identity mismatch on the held socket: the "
                    f"anchor attested (creds={peer.creds}, "
                    f"starttime={peer.starttime}) but this connection "
                    f"attests (creds={observed.creds}, "
                    f"starttime={observed.starttime})"
                )
            self._client.handshake(
                cookie[0], cookie[1], time.monotonic() + self._deadline_seconds
            )
            self._enroll()
        except _EnrollmentRejected:
            self._client.close()
            raise
        except wire.X11WireError as exc:
            self._client.close()
            raise EnrollmentRefused(
                f"the witness connection failed during enrollment: {exc}"
            ) from exc
        except BaseException:
            self._client.close()
            raise

    # -- public surface -------------------------------------------------

    @property
    def peer(self) -> PeerIdentity:
        """The server identity this witness verified at enrollment."""
        return self._peer

    def read(self) -> Dict[str, object]:
        """A passive checkpoint of the current occupant; never raises,
        never reports a state the connection did not earn (class
        docstring for the exact dictionary)."""
        with self._lock:
            if self._closed or self._failed:
                return self._dict("unknown")
            deadline = time.monotonic() + self._deadline_seconds
            self._client.begin_checkpoint()
            try:
                self._barrier(deadline)
                self._drain(deadline)
                title = (None if self._failed or not self._live
                         else self._sample_title(deadline))
                if not self._live:
                    # The sampler's own packet batch may have carried the
                    # occupant's genuine death; its bytes are then not a
                    # live occupant's metadata and the state is not live.
                    title = None
            except wire.X11WireError as exc:
                self._fail(f"connection failed during read: {exc}")
                return self._dict("unknown")
            except BaseException:
                self._fail("read interrupted mid-stream; the connection's "
                           "position is uncertain")
                raise
            if self._failed:
                return self._dict("unknown")
            return self._dict("live" if self._live else "destroyed", title)

    def advance(self) -> Dict[str, object]:
        """Report the next generation's occupant, consuming one
        positively witnessed death (class docstring). Refuses with
        :class:`X11WitnessError` while the current occupant is still
        live with no genuine direct ``DestroyNotify`` of its own latched
        here - a refusal that spends no occupant slot - and permanently
        once the occupant budget (``MAX_ENROLLED_OCCUPANTS`` including
        the original, i.e. at most 15 advances) is exhausted, or when
        the witness is closed or terminally unknown."""
        with self._lock:
            if self._closed:
                raise X11WitnessError("this witness is closed")
            if self._failed:
                raise X11WitnessError(
                    f"this witness is terminally unknown ({self._failure_reason})"
                )
            if self._advances >= _MAX_ADVANCES:
                # The declared occupant budget is spent; the 17th
                # enrolled occupant is refused permanently - fail
                # closed, never a silent reset of the budget.
                raise X11WitnessError(
                    f"occupant budget exhausted "
                    f"({MAX_ENROLLED_OCCUPANTS} enrolled occupants "
                    f"including the initial one, i.e. {_MAX_ADVANCES} "
                    f"advances)"
                )
            deadline = time.monotonic() + self._deadline_seconds
            self._client.begin_checkpoint()
            try:
                if self._live:
                    # The death may have happened since the last
                    # checkpoint; observe it here or refuse.
                    self._barrier(deadline)
                    self._drain(deadline)
                    if self._live:
                        raise X11WitnessError(
                            "advance refused: this connection has witnessed "
                            "no genuine direct destruction of the current "
                            "occupant"
                        )
                # Gate passed: ``_live`` is False only through a genuine,
                # positively witnessed death of the current generation.
                # This transition spends the latch; the retired
                # generation's death remains the separate fact that
                # licenses what follows.
                self._death_latch = False
                # Barrier the dead generation: everything its death
                # could deliver has arrived before the number is probed.
                self._barrier(deadline)
                self._drain(deadline)
                if self._failed:
                    return self._dict("unknown")
                if self._death_latch:
                    # A destroy delivered with no armed selection: the
                    # protocol cannot produce it, so it is attributed to
                    # nothing and ends the witness.
                    self._fail("destruction evidence arrived outside any "
                               "armed selection")
                    return self._dict("unknown")
                reply, packets = self._client.get_window_attributes(
                    self._window_id, deadline
                )
                self._consume(packets)
                if self._failed or self._death_latch:
                    if not self._failed:
                        self._fail("destruction evidence arrived outside "
                                   "any armed selection")
                    return self._dict("unknown")
                if isinstance(reply, wire.WireErrorReport):
                    if (reply.code == _ERROR_BAD_WINDOW
                            and reply.bad_id == self._window_id):
                        # Nobody holds the number: stay destroyed at this
                        # generation with the budget unspent; a later
                        # attempt may still find a successor.
                        return self._dict("destroyed")
                    self._fail("unexpected error probing the window number "
                               "after a witnessed death")
                    return self._dict("unknown")
                # A window object holds the number again. This connection
                # witnessed the previous object's genuine destruction and
                # never reconnected, so this is a different window: the
                # successor. Mark the new generation HERE - after the
                # ordered old-generation barrier and the positive
                # presence probe, BEFORE any further request touches the
                # window - so every packet from now on is evidence about
                # this generation.
                self._generation += 1
                self._advances += 1
                self._live = False
                self._death_latch = False
                self._client.select_structure_notify(self._window_id, deadline)
                self._barrier(deadline)
                self._drain(deadline)
                if self._failed:
                    return self._dict("unknown")
                verify, packets = self._client.get_window_attributes(
                    self._window_id, deadline
                )
                self._consume(packets)
                if self._failed:
                    return self._dict("unknown")
                if isinstance(verify, wire.WireErrorReport):
                    if self._death_latch:
                        # Its own DestroyNotify reached this connection,
                        # which only an armed selection receives.
                        return self._dict("destroyed")
                    self._fail("the successor died unwitnessed between the "
                               "presence probe and the selection taking "
                               "effect")
                    return self._dict("unknown")
                if not (verify["your_event_masks"] & _STRUCTURE_NOTIFY_MASK):
                    self._fail("the server's answer does not reflect this "
                               "connection's selection on the successor")
                    return self._dict("unknown")
                if self._death_latch:
                    # It died after arming, before verification: the
                    # generation was enrolled and honestly destroyed.
                    return self._dict("destroyed")
                self._live = True
                title = self._sample_title(deadline)
                if self._failed:
                    return self._dict("unknown")
                if not self._live:
                    # The sampler's own packet batch carried this
                    # generation's death: no live release, and none of a
                    # dying occupant's bytes presented as a live one's.
                    return self._dict("destroyed")
                return self._dict("live", title)
            except X11WitnessError:
                raise
            except wire.X11WireError as exc:
                self._fail(f"connection failed during advance: {exc}")
                return self._dict("unknown")
            except BaseException:
                self._fail("advance interrupted mid-stream")
                raise

    def close(self) -> None:
        """Release the witness's connection; idempotent, terminal first.
        Safe to repeat, also after an attempt that raised."""
        with self._lock:
            self._closed = True
            if self._client is not None:
                self._client.close()

    # -- internals -------------------------------------------------------

    def _dict(self, state: str, title: Optional[str] = None) -> Dict[str, object]:
        return {
            "state": state,
            "window_id": self._window_id,
            "title": title,
            "generation": self._generation,
        }

    def _fail(self, reason: str) -> None:
        # Terminal, and the connection goes with it: a latched witness
        # holds no descriptor and can never reconnect.
        if not self._failed:
            self._failed = True
            self._failure_reason = reason
        if self._client is not None:
            self._client.close()

    def _enroll(self) -> None:
        deadline = time.monotonic() + self._deadline_seconds
        self._client.begin_checkpoint()
        self._client.select_structure_notify(self._window_id, deadline)
        reply, packets = self._client.get_window_attributes(
            self._window_id, deadline
        )
        self._consume(packets)
        if self._failed:
            raise _EnrollmentRejected(
                f"the connection breached during the enrollment probe "
                f"({self._failure_reason})"
            )
        if isinstance(reply, wire.WireErrorReport):
            if self._death_latch:
                # A genuine direct DestroyNotify for this very window was
                # delivered after the selection was armed: an honest
                # destroyed state, not a refusal.
                return
            if (reply.code == _ERROR_BAD_WINDOW
                    and reply.bad_id == self._window_id):
                raise _EnrollmentRejected(
                    "the window number named no window when the enrollment "
                    "probe answered; whether it died before the selection "
                    "took effect is unprovable, so occupant A cannot be "
                    "enrolled honestly"
                )
            raise _EnrollmentRejected(
                f"unexpected error {reply.code} probing the window"
            )
        if not (reply["your_event_masks"] & _STRUCTURE_NOTIFY_MASK):
            raise _EnrollmentRejected(
                "the server's answer does not reflect this connection's "
                "StructureNotify selection; continuity of observation is "
                "unprovable"
            )
        self._barrier(deadline)
        if self._failed:
            raise _EnrollmentRejected(
                f"the connection breached after enrollment ({self._failure_reason})"
            )
        self._drain(deadline)
        if self._failed:
            raise _EnrollmentRejected(
                f"the connection breached after enrollment ({self._failure_reason})"
            )

    def _barrier(self, deadline: float) -> None:
        focus, packets = self._client.get_input_focus(deadline)
        self._consume(packets)
        if self._failed:
            return
        if isinstance(focus, wire.WireErrorReport):
            if not self._death_latch:
                self._fail("the barrier request errored without a latched "
                           "death to explain it")
            return
        # A GetInputFocus reply proves the server processed every request
        # sent before it; nothing further is needed from its value.

    def _drain(self, deadline: float) -> None:
        packets, truncated = self._client.read_packets(deadline, _DRAIN_GRACE)
        self._consume(packets)
        if truncated and not self._failed:
            self._fail(
                f"more than {wire.PACKET_BUDGET_PER_CHECKPOINT} packets were "
                "queued in one checkpoint; the budget was spent and the "
                "excess is permanent uncertainty"
            )

    def _consume(self, packets: List[Tuple[int, int, bytes]]) -> None:
        """Apply the evidence policy to packets that are no request's own
        reply. In stream order: a sequence outside this connection's
        request sequence (zero - before the enrollment selection was
        even processed nothing can be delivered to us, for there is no
        selection and no client can target us - or ahead of the requests
        sent, which never wrap) is a breach; an error packet is
        explained only by an already-latched death (requests racing a
        witnessed destruction); a synthetic notification (type byte's
        high bit) is another client's claim and is evidence of nothing;
        a server ``DestroyNotify`` proves death only when its event and
        window fields both name the enrolled ID; the selection's other
        structure events are change, not death; anything else is outside
        what a StructureNotify selection can produce."""
        for first, seq, payload in packets:
            if self._failed:
                return
            # Sequence numbers never wrap (the wire module caps the
            # request count far below 2**16), so these comparisons are
            # exact.
            if seq == 0 or seq > self._client.sequence:
                self._fail("a packet arrived outside this connection's "
                           "request sequence")
                return
            if first == 1:
                self._fail("a reply arrived with no matching request")
                return
            if first == 0:
                if self._death_latch:
                    continue
                self._fail(f"protocol error {payload[1]} while the occupant "
                           "was live")
                return
            if first & 0x80:
                continue
            code = first & 0x7F
            if code == _EVENT_DESTROY_NOTIFY:
                event_window, window = struct.unpack_from("<II", payload, 4)
                if event_window == window == self._window_id:
                    # Server-delivered death of the armed window itself.
                    # Nothing ambiguous, synthetic, truncated, unreadable,
                    # or out-of-sequence can reach this branch: every
                    # other packet shape above is refused into terminal
                    # unknown, never into a death.
                    self._live = False
                    self._death_latch = True
                    continue
                self._fail("a destruction notification that proves nothing "
                           "about the enrolled window")
                return
            if code in _STRUCTURE_EVENT_CODES:
                continue
            self._fail(f"event code {code} outside the StructureNotify set")
            return

    def _interned(self, name: str, deadline: float) -> Optional[int]:
        """The atom for ``name``, or ``None`` when the server never
        interned it; interned once per witness (only-if-exists)."""
        if name in self._atoms:
            return self._atoms[name]
        atom, packets = self._client.intern_atom(name, deadline)
        self._consume(packets)
        if self._failed:
            return None
        if isinstance(atom, wire.WireErrorReport):
            self._fail("interning an atom failed")
            return None
        value = None if atom == 0 else int(atom)
        self._atoms[name] = value
        return value

    def _sample_title(self, deadline: float) -> Optional[str]:
        """The current occupant's title, sampled over this connection
        with bounded reads (module docstring). ``None`` when the
        occupant is not live, the properties are unreadable, or the
        bytes do not decode exactly; ``""`` when none is published. A
        packet batch that latches this occupant's own death stops the
        sampling at once, so no dying occupant's bytes are decoded and
        none can later be paired with a ``live`` state."""
        if self._failed or not self._live:
            return None
        net_wm_name = self._interned("_NET_WM_NAME", deadline)
        utf8_string = self._interned("UTF8_STRING", deadline)
        if self._failed:
            return None
        for atom, is_utf8 in ((net_wm_name, True), (_XA_WM_NAME, False)):
            if not atom:
                continue
            prop, packets = self._client.get_property(
                self._window_id, atom, _TITLE_LONGS, deadline
            )
            self._consume(packets)
            if self._failed or self._death_latch:
                return None
            if isinstance(prop, wire.WireErrorReport):
                # A BadWindow here without a latched death would mean an
                # occupant died unwitnessed; either way this is not a
                # state to decode a title from.
                self._fail("property error while the occupant was live")
                return None
            if prop["bytes_after"]:
                return None
            type_atom, fmt = prop["type_atom"], prop["format"]
            if fmt != 8:
                if fmt == 0 and type_atom == 0:
                    continue
                return None
            value: bytes = prop["value"]
            if is_utf8 and utf8_string and type_atom == utf8_string:
                try:
                    return value.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            if type_atom == _XA_STRING:
                return value.decode("latin-1")
            try:
                return value.decode("ascii")
            except UnicodeDecodeError:
                return None
        return ""
