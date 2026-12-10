"""The destruction watch under an interruption inside its queue read.

Live, on a private display: a bound window was destroyed and the server
gave its XID to a new window. A ``KeyboardInterrupt`` landed after the
``DestroyNotify`` had been taken off the watch's connection and before the
watch recorded it. The notification was gone, the next read found an empty
queue and answered ``continuous``, and a public click reached the new
window through the old binding.

The model here is the X connection only: a queue of events that
``XNextEvent`` removes for good. Everything above it - ``AnchorWatch``,
``watch_native_anchor``, ``native_window_liveness`` - is the real code. An
event that was taken and not recorded must never be followed by
``continuous``, whatever the interruption is and however often it repeats.
"""

from __future__ import annotations

import ctypes
from typing import List, Optional, Tuple

import pytest

from src.backends.linux import _helpers, x11_native
from src.backends.linux import LinuxBackend

A, B = 0x200001, 0x200002
_CONFIGURE_NOTIFY = 22


class _Server:
    """What outlives a connection: the events selected windows produce."""

    def __init__(self) -> None:
        self.connections: List["_Conn"] = []
        self.interrupt: Optional[BaseException] = None  # raised once, after a dequeue
        self.interrupt_close: Optional[BaseException] = None  # raised once, in close
        self.interrupt_closed: Optional[BaseException] = None  # raised once, after a close took effect
        self.used_after_close: List[str] = []  # library calls on a closed connection

    def emit(self, kind: int, window: int) -> None:
        for conn in self.connections:
            if not conn.closed and window in conn.selected:
                conn.queue.append((kind, window))


class _Xlib:
    def __init__(self, conn: "_Conn") -> None:
        self._conn = conn

    def _used(self, call: str) -> None:
        # The real library dereferences its display: a call on a closed one
        # is the end of the process, recorded here.
        if self._conn.closed:
            self._conn.server.used_after_close.append(call)

    def XSelectInput(self, _dpy, window, _mask) -> int:
        self._used("XSelectInput")
        self._conn.selected.add(int(window))
        return 1

    def XSync(self, _dpy, _discard) -> int:
        self._used("XSync")
        return 1

    def XPending(self, _dpy) -> int:
        self._used("XPending")
        return len(self._conn.queue)

    def XNextEvent(self, _dpy, ref) -> int:
        kind, window = self._conn.queue.pop(0)  # gone from the connection for good
        event = ref._obj
        ctypes.c_int.from_buffer(event).value = kind
        # The delivered structure, not just the affected window: no
        # ``SendEvent`` flag, and a notification the server delivered about
        # the watched window names it in the selection's window too.
        ctypes.c_int.from_buffer(event, x11_native._SEND_EVENT_OFFSET).value = 0
        event[4] = window
        event[5] = window
        pending, self._conn.server.interrupt = self._conn.server.interrupt, None
        if pending is not None:
            raise pending
        return 0


class _Conn:
    def __init__(self, server: _Server) -> None:
        self.server = server
        self.dpy = object()
        self.x11 = _Xlib(self)
        self.selected: set = set()
        self.queue: List[Tuple[int, int]] = []
        self.closed = False
        server.connections.append(self)

    def _trap(self):
        import contextlib

        @contextlib.contextmanager
        def trap():
            yield []

        return trap()

    def attributes(self, _window):
        return object()

    def close(self) -> None:
        pending, self.server.interrupt_close = self.server.interrupt_close, None
        if pending is not None:
            raise pending
        self.closed = True
        self.dpy = None
        pending, self.server.interrupt_closed = self.server.interrupt_closed, None
        if pending is not None:
            raise pending


@pytest.fixture
def server(monkeypatch):
    server = _Server()
    monkeypatch.setattr(x11_native, "NativeX", lambda: _Conn(server))
    return server


def test_an_uninterrupted_destruction_is_latched_for_good(server):
    watch = x11_native.AnchorWatch()
    assert watch.watch(A) is True
    assert watch.status(A) == "continuous"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.status(A) == "destroyed"
    assert watch.status(A) == "destroyed"  # the reused number never revives it


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_a_destruction_taken_but_not_recorded_never_reads_continuous(server, interruption):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = interruption("after the event left the queue")
    with pytest.raises(interruption):  # the interruption itself is preserved
        watch.status(A)
    assert server.connections[0].queue == []  # the notification is gone
    for _ in range(3):
        assert watch.status(A) == "unknown"


def test_an_interrupted_read_of_an_unrelated_event_is_unsettled_too(server):
    """The watch cannot know what the rest of an unfinished read held."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(_CONFIGURE_NOTIFY, A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    assert watch.status(A) == "unknown"


def test_every_window_on_the_interrupted_connection_loses_continuity(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    watch.watch(B)
    server.emit(x11_native._DESTROY_NOTIFY, B)
    server.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    assert watch.status(A) == "unknown"
    assert watch.status(B) == "unknown"


def test_a_second_interruption_while_abandoning_changes_nothing(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt("first")
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    server.interrupt_close = KeyboardInterrupt("second, while the connection is discarded")
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    assert watch.status(A) == "unknown"
    assert watch.status(A) == "unknown"


def test_a_connection_whose_discard_was_interrupted_keeps_its_owner_until_closed(server):
    """Detached first, the interrupted close left an open
    connection nothing named. It stays named until it is closed."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt("first")
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    second = KeyboardInterrupt("second, while the connection is discarded")
    server.interrupt_close = second
    with pytest.raises(KeyboardInterrupt) as raised:
        watch.status(A)
    assert raised.value is second
    (conn,) = server.connections
    assert not conn.closed and watch._conn is conn  # open, and owned
    assert watch.status(A) == "unknown"
    assert conn.closed and watch._conn is None


def test_close_finishes_a_discard_that_was_interrupted(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.interrupt = KeyboardInterrupt()
    server.emit(_CONFIGURE_NOTIFY, A)
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    server.interrupt_close = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    watch.close()
    assert server.connections[0].closed
    assert watch.status(A) == "unknown"


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_a_close_interrupted_after_the_display_closed_leaves_a_watch_that_reaches_no_display(
        server, interruption):
    """The display was closed, the interruption landed
    before the watch forgot the connection, and the watch still looked
    usable. The next read handed the closed display to the library."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    assert watch.status(A) == "continuous"
    stop = interruption("after the display closed, before the watch recorded it")
    server.interrupt_closed = stop
    with pytest.raises(interruption) as raised:
        watch.close()
    assert raised.value is stop
    (conn,) = server.connections
    assert conn.closed and watch._conn is conn  # the retained state: closed, and still named
    assert watch.status(A) == "unknown"
    assert watch.watch(B) is False  # no new connection either: the watch is over
    assert watch.status(B) == "unknown"
    assert server.used_after_close == [] and len(server.connections) == 1
    watch.close()
    assert watch._conn is None
    assert watch.status(A) == "unknown" and server.used_after_close == []


def test_a_close_interrupted_before_the_display_closed_is_finished_by_its_repeat(server):
    """The other side of the same statement: the connection's own close
    raised before it closed anything. The watch is over all the same, the
    open connection stays named, and the repeat closes it."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.interrupt_close = KeyboardInterrupt("on the way into the close")
    with pytest.raises(KeyboardInterrupt):
        watch.close()
    (conn,) = server.connections
    assert not conn.closed and watch._conn is conn  # open, and owned
    assert watch.status(A) == "unknown" and watch.watch(A) is False
    watch.close()
    assert conn.closed and watch._conn is None and server.used_after_close == []


def test_a_destruction_latched_before_the_close_is_still_reported_after_it(server):
    """Closing ends continuity, not history: ``destroyed`` was proven."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.status(A) == "destroyed"
    watch.close()
    assert watch.status(A) == "destroyed" and server.used_after_close == []


def test_a_recorded_destruction_survives_a_later_interrupted_read(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    watch.watch(B)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.status(A) == "destroyed"
    server.emit(_CONFIGURE_NOTIFY, B)
    server.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        watch.status(B)
    assert watch.status(A) == "destroyed"
    assert watch.status(B) == "unknown"


def test_a_deliberate_new_watch_proves_continuity_only_from_then_on(server):
    """After an unsettled read a new binding is watched on a fresh
    connection: the old one, and whatever it still held, is discarded."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.emit(_CONFIGURE_NOTIFY, A)  # still queued when the read is cut
    server.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        watch.status(A)
    assert watch.watch(A) is True
    old, new = server.connections
    assert old.closed and not new.closed
    assert watch.status(A) == "continuous"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.status(A) == "destroyed"


def _backend(monkeypatch) -> LinuxBackend:
    monkeypatch.setattr(_helpers, "_x11_window_liveness", lambda _wid: "live")
    return LinuxBackend.__new__(LinuxBackend)


def test_the_existence_probe_cannot_answer_for_an_unsettled_watch(server, monkeypatch):
    """The reused XID exists - the probe says ``live`` - and the binding
    still does not continue."""
    backend = _backend(monkeypatch)
    assert backend.watch_native_anchor(A) is True
    assert backend.native_window_liveness(A) == "live"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        backend.native_window_liveness(A)
    assert backend.native_window_liveness(A) == "inconclusive"
    assert backend.native_window_liveness(A) == "inconclusive"


def test_a_watch_request_interrupted_before_the_watch_exists_is_not_a_bare_probe(monkeypatch):
    backend = _backend(monkeypatch)

    def interrupted():
        raise KeyboardInterrupt("while the watch is being created")

    monkeypatch.setattr(x11_native, "AnchorWatch", interrupted)
    with pytest.raises(KeyboardInterrupt):
        backend.watch_native_anchor(A)
    assert backend.native_window_liveness(A) == "inconclusive"


def test_liveness_after_an_interrupted_shutdown_is_inconclusive_not_a_read_of_a_closed_display(
        server, monkeypatch):
    """The backend's shutdown is stopped inside the watch's close; the
    liveness read that used to follow it reaches no display, and running
    the shutdown again finishes it."""
    backend = _backend(monkeypatch)
    assert backend.watch_native_anchor(A) is True
    server.interrupt_closed = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        backend.close_platform_services()
    assert backend._anchor_watch is not None  # still named: its teardown is unfinished
    assert backend.native_window_liveness(A) == "inconclusive"
    assert server.used_after_close == []
    backend.close_platform_services()
    assert backend._anchor_watch is None
    assert backend.native_window_liveness(A) == "inconclusive"  # bound once, never a bare probe
    assert server.used_after_close == []
