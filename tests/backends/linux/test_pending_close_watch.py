"""The close record's own destruction watch.

The model here is the X connection only: a queue of events that
``XNextEvent`` removes for good, the selection each connection made, and the
fields a wire event carries. ``AnchorWatch``, ``CloseRecord`` and
``PendingCloseTable`` are the real code.

What these tests freeze:

* a record retires only on a genuine, direct, non-synthetic ``DestroyNotify``
  for the window it was armed on - never on a synthetic event, never on a
  notification that names another window, never on an interrupted read;
* a synthetic event is no evidence either way: it does not end the record's
  watch, so the original's own destruction still retires it afterwards,
  and it never repairs a watch that was actually interrupted;
* an in-flight record is never retired by observation;
* each record owns its own watch, so one attempt's evidence never stands in
  for another's, and a reused XID is not the monitored original;
* one record's witness never clears another record, also for the same
  recipient, and an arm-time verdict is never re-read into continuity;
* every dropped record closes *and* releases its watch, so the descriptor
  bound is the record bound, and an attempt beyond that bound is refused
  before it is sent.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import List, Optional, Tuple

import pytest

from src.backends.linux import LinuxBackend, pending_close, x11_native
from src.backends.linux.pending_close import CloseCustodyLimit, PendingCloseTable
from src.backends.linux.windows import WindowMixin

A, B, C = 0x200001, 0x200002, 0x200003
_CONFIGURE_NOTIFY = 22


class _Server:
    """What outlives a connection: the events selected windows produce."""

    def __init__(self) -> None:
        self.connections: List["_Conn"] = []
        self.interrupt: Optional[BaseException] = None  # raised once, after a dequeue
        #: Windows whose attributes this server refuses to read.
        self.unreadable: set = set()

    def emit(self, kind: int, window: int, *, send_event: bool = False,
             event_window: Optional[int] = None, affected: Optional[int] = None) -> None:
        """The server delivers an event to every connection watching ``window``."""
        for conn in self.connections:
            if not conn.closed and window in conn.selected:
                conn.queue.append((
                    kind,
                    window if event_window is None else event_window,
                    window if affected is None else affected,
                    send_event,
                ))

    def deliver(self, conn: "_Conn", kind: int, event_window: int, affected: int,
                *, send_event: bool = False) -> None:
        """Deliver one event to exactly one connection (a stale watch)."""
        if not conn.closed:
            conn.queue.append((kind, event_window, affected, send_event))


class _Xlib:
    def __init__(self, conn: "_Conn") -> None:
        self._conn = conn

    def XSelectInput(self, _dpy, window, _mask) -> int:
        self._conn.selected.add(int(window))
        return 1

    def XSync(self, _dpy, _discard) -> int:
        return 1

    def XPending(self, _dpy) -> int:
        return len(self._conn.queue)

    def XNextEvent(self, _dpy, ref) -> int:
        kind, event_window, affected, send_event = self._conn.queue.pop(0)
        event = ref._obj
        ctypes.c_int.from_buffer(event).value = kind
        # ``XAnyEvent.send_event`` is an ``int`` in the slot after ``serial``.
        ctypes.c_int.from_buffer(event, x11_native._SEND_EVENT_OFFSET).value = 1 if send_event else 0
        event[4] = event_window   # the window the notification is about
        event[5] = affected       # the affected window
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
        self.queue: List[Tuple[int, int, int, bool]] = []
        self.closed = False
        server.connections.append(self)

    def _trap(self):
        import contextlib

        @contextlib.contextmanager
        def trap():
            yield []

        return trap()

    def attributes(self, window):
        return None if window in self.server.unreadable else object()

    def close(self) -> None:
        self.closed = True
        self.dpy = None


@pytest.fixture
def server(monkeypatch):
    server = _Server()
    monkeypatch.setattr(x11_native, "NativeX", lambda: _Conn(server))
    return server


def _table() -> Tuple[PendingCloseTable, dict]:
    mapping: dict = {}
    return PendingCloseTable(mapping), mapping


def _armed(table: PendingCloseTable, recipient: int, *, origin: Optional[int] = None):
    record = table.new_record(recipient, recipient if origin is None else origin)
    assert table.arm_watch(record) is True
    record.inflight = False
    return record


# -- AnchorWatch: what counts as a witness ---------------------------------


def test_a_genuine_direct_destruction_is_a_witness(server):
    watch = x11_native.AnchorWatch()
    assert watch.watch(A) is True
    assert watch.witness(A) == "continuous"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.witness(A) == "destroyed"
    assert watch.witness(A) == "destroyed"  # a later reuse never revives it


@pytest.mark.parametrize(("event_window", "affected"), [
    (B, A),  # a substructure notification: the event names another window
    (A, B),  # the affected window is not the watched one
], ids=["event-is-other-window", "affected-is-other-window"])
def test_a_server_notification_that_proves_nothing_is_never_a_witness(
        server, event_window, affected):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A, event_window=event_window, affected=affected)
    assert watch.witness(A) == "unproven"
    assert watch.witness(A) == "unproven"


@pytest.mark.parametrize(("event_window", "affected"), [
    (None, None),  # delivered for the watched window, naming it
    (B, A),        # its fields are its author's: any window may be named
    (A, B),
    (B, B),
], ids=["names-target", "event-other", "affected-other", "both-other"])
def test_a_synthetic_notification_is_neither_a_witness_nor_a_gap(
        server, event_window, affected):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    watch.watch(B)
    server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True,
                event_window=event_window, affected=affected)
    assert watch.witness(A) == "continuous"
    assert watch.witness(B) == "continuous"
    # The selection is intact: the window's own destruction is still read.
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.witness(A) == "destroyed"
    assert watch.witness(B) == "continuous"


def test_a_synthetic_notification_never_repairs_an_interrupted_read(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(_CONFIGURE_NOTIFY, A)
    server.interrupt = KeyboardInterrupt("after an event left the queue")
    with pytest.raises(KeyboardInterrupt):
        watch.witness(A)
    for conn in server.connections:
        server.deliver(conn, x11_native._DESTROY_NOTIFY, A, A, send_event=True)
    assert watch.witness(A) == "unknown"
    assert watch.witness(A) == "unknown"


def test_status_keeps_its_own_verdict_next_to_the_witness(server):
    """The attachment's verdict is unchanged: any notification naming the XID
    ends an exact binding. The record's witness reads proof, and a synthetic
    notification is none."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True)
    assert watch.status(A) == "destroyed"
    assert watch.witness(A) == "continuous"


def test_an_unproven_notification_taints_both_windows_it_names(server):
    """Neither the delivery target nor the claimed window may read continuous."""
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    watch.watch(B)
    server.emit(x11_native._DESTROY_NOTIFY, B, event_window=A, affected=B)
    assert watch.witness(B) == "unproven"
    assert watch.witness(A) == "unproven"


def test_a_recorded_destruction_does_not_survive_an_interrupted_read(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert watch.witness(A) == "destroyed"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt("the second notification was taken")
    with pytest.raises(KeyboardInterrupt):
        watch.witness(A)
    # The watch no longer holds the window on a live connection, so nothing
    # it remembered is trusted: neither "destroyed" nor "continuous".
    assert watch.witness(A) == "unproven"


def test_an_interrupted_read_is_unknown_and_never_a_witness(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = KeyboardInterrupt("after the event left the queue")
    with pytest.raises(KeyboardInterrupt):
        watch.witness(A)
    assert watch.witness(A) == "unknown"
    assert watch.status(A) == "unknown"


def test_an_unrelated_notification_changes_nothing(server):
    watch = x11_native.AnchorWatch()
    watch.watch(A)
    server.emit(_CONFIGURE_NOTIFY, A)
    assert watch.witness(A) == "continuous"
    assert watch.status(A) == "continuous"


# -- records: retirement ---------------------------------------------------


def test_a_genuine_destruction_retires_only_its_own_record(server):
    table, mapping = _table()
    first = _armed(table, A)
    second = _armed(table, B)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == [second]
    assert mapping == {second.record_id: second}
    assert first.retired is True and second.retired is False
    # Only the retired record's own watch was closed.
    assert server.connections[0].closed is True
    assert server.connections[1].closed is False


def test_a_synthetic_destruction_never_retires_a_record(server):
    table, mapping = _table()
    record = _armed(table, A)
    for _ in range(3):
        server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True)
        assert table.records() == [record]
    assert mapping[record.record_id] is record
    assert record.retired is False and server.connections[0].closed is False


@pytest.mark.parametrize("order", ["synthetic-then-read", "same-read", "genuine-first"])
def test_the_original_s_own_destruction_retires_after_synthetic_claims(server, order):
    """A1: another client's claim must not hold a record for the backend's life."""
    table, mapping = _table()
    record = _armed(table, A)
    if order == "genuine-first":
        server.emit(x11_native._DESTROY_NOTIFY, A)
    server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True)
    if order == "synthetic-then-read":
        assert table.records() == [record]
        assert record.continuity == "continuous"
    if order != "genuine-first":
        server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == []
    assert mapping == {} and record.retired is True
    assert server.connections[0].closed is True


def test_a_synthetic_claim_at_the_arm_does_not_end_the_watch(server):
    table, _mapping = _table()
    record = table.new_record(A, A)
    real = x11_native.AnchorWatch.watch

    def watch_then_claim(self, window):
        armed = real(self, window)
        server.emit(x11_native._DESTROY_NOTIFY, window, send_event=True)
        return armed

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(x11_native.AnchorWatch, "watch", watch_then_claim)
        assert table.arm_watch(record) is True
    record.inflight = False
    assert record.continuity == "continuous"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == []


def test_a_synthetic_claim_releases_no_other_record(server):
    """Delivered on A's watch and naming B: neither record moves, and each
    still retires only on its own window's destruction."""
    table, mapping = _table()
    first = _armed(table, A)
    second = _armed(table, B)
    third = _armed(table, B)
    server.deliver(server.connections[0], x11_native._DESTROY_NOTIFY, B, B, send_event=True)
    server.deliver(server.connections[1], x11_native._DESTROY_NOTIFY, A, A, send_event=True)
    assert table.records() == [first, second, third]
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == [second, third]
    assert first.retired is True and second.retired is False and third.retired is False
    server.emit(x11_native._DESTROY_NOTIFY, B)
    assert table.records() == [] and mapping == {}


@pytest.mark.parametrize("gap", ["interrupted-read", "closed-watch", "indirect-notification"])
def test_a_synthetic_claim_never_repairs_a_gapped_record(server, gap):
    table, mapping = _table()
    record = _armed(table, A)
    if gap == "interrupted-read":
        server.emit(_CONFIGURE_NOTIFY, A)
        server.interrupt = KeyboardInterrupt("during the record's read")
        with pytest.raises(KeyboardInterrupt):
            table.records()
    elif gap == "closed-watch":
        record.watch.close()
        assert table.records() == [record]
    else:
        server.emit(x11_native._DESTROY_NOTIFY, A, event_window=A, affected=B)
        assert table.records() == [record]
    assert record.continuity == "unknown"
    for conn in server.connections:
        server.deliver(conn, x11_native._DESTROY_NOTIFY, A, A, send_event=True)
    assert table.records() == [record]
    for conn in server.connections:
        server.deliver(conn, x11_native._DESTROY_NOTIFY, A, A)
    assert table.records() == [record]
    assert mapping[record.record_id] is record and record.retired is False


def test_repeated_synthetic_claims_grow_no_custody(server):
    """Records, watches and the unproven/genuine recorders stay as they were;
    every claim is read off the connection instead of queuing behind a watch
    nobody reads any more."""
    table, mapping = _table()
    record = _armed(table, A)
    watch = record.watch
    for round_ in range(50):
        for _ in range(200):
            server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True, affected=A + (round_ % 2))
        assert table.records() == [record]
    assert len(mapping) == 1 and len(server.connections) == 1
    assert server.connections[0].queue == []
    assert watch._unproven == set() and watch._genuine == set()
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == []


@pytest.mark.parametrize(("event_window", "affected"), [
    (B, A), (A, B), (B, B),
], ids=["event-other", "affected-other", "both-other"])
def test_a_notification_about_another_window_never_retires_a_record(
        server, event_window, affected):
    table, _mapping = _table()
    record = _armed(table, A)
    server.deliver(server.connections[0], x11_native._DESTROY_NOTIFY, event_window, affected)
    assert table.records() == [record]


def test_an_in_flight_record_is_never_retired_by_observation(server):
    table, mapping = _table()
    record = table.new_record(A, A)
    table.arm_watch(record)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    # The sender has not returned: its own accounting owns this interval.
    assert table.records() == [record]
    assert mapping[record.record_id] is record
    # Once it settles unresolved, the same witness retires it.
    record.inflight = False
    assert table.records() == []


def test_an_interrupted_read_keeps_the_record(server):
    table, mapping = _table()
    record = _armed(table, A)
    server.emit(x11_native._DESTROY_NOTIFY, A)
    server.interrupt = SystemExit("during the record's read")
    with pytest.raises(SystemExit):
        table.records()
    assert mapping[record.record_id] is record
    # The gap is permanent: the same record is still held, and a genuine
    # destruction delivered after it retires nothing.
    assert record.continuity == "unknown"
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == [record]


def test_a_record_whose_watch_was_never_armed_stays_fenced(server):
    table, mapping = _table()
    server.unreadable.add(A)  # the window cannot be read, so no watch can be held
    record = table.new_record(A, A)
    assert table.arm_watch(record) is False
    record.inflight = False
    assert record.watch is None
    # The watch that could not be armed was closed at once: no descriptor.
    assert server.connections[0].closed is True
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == [record]
    assert mapping[record.record_id] is record


def test_drop_removes_only_the_record_it_names_and_releases_its_watch(server):
    table, mapping = _table()
    first = _armed(table, A)
    second = _armed(table, A)
    first_conn, second_conn = server.connections
    assert table.drop(first) is True
    assert mapping == {second.record_id: second}
    assert first.watch is None and first_conn.closed is True
    assert second_conn.closed is False
    assert table.drop(first) is False
    assert mapping == {second.record_id: second}


# -- reused XID ------------------------------------------------------------


def test_a_reused_xid_is_not_the_monitored_original(server):
    table, mapping = _table()
    original = _armed(table, A)
    old_watch, old_conn = original.watch, server.connections[0]
    server.emit(x11_native._DESTROY_NOTIFY, A)
    assert table.records() == []
    assert old_conn.closed is True  # the retired record released its watch

    later = table.new_record(A, A)
    assert table.arm_watch(later) is True
    later.inflight = False
    # A new attempt cannot borrow the latched destruction of the original.
    assert later.watch is not old_watch
    assert later.watch.witness(A) == "continuous"
    assert len(server.connections) == 2
    assert table.records() == [later]
    assert mapping[later.record_id] is later


@pytest.mark.parametrize("evidence", ["witnessed", "synthetic", "unproven", "none"])
def test_a_number_is_watched_again_only_after_its_window_was_witnessed_destroyed(server, evidence):
    """A relaunched app's window can hold the number of a destroyed one.
    Only a witnessed destruction proves the number names another window;
    a forged or indirect notification never frees it."""
    watch = x11_native.AnchorWatch()
    assert watch.watch(A) is True
    if evidence == "witnessed":
        server.emit(x11_native._DESTROY_NOTIFY, A)
    elif evidence == "synthetic":
        server.emit(x11_native._DESTROY_NOTIFY, A, send_event=True)
    elif evidence == "unproven":
        server.emit(x11_native._DESTROY_NOTIFY, A, event_window=B, affected=A)

    rewatched = watch.rewatch(A)

    assert rewatched is (evidence == "witnessed")
    if not rewatched:
        assert watch.status(A) == ("continuous" if evidence == "none" else "destroyed")
        return
    assert watch.status(A) == "continuous" and watch.witness(A) == "continuous"
    server.emit(x11_native._DESTROY_NOTIFY, A)  # the new window's own end
    assert watch.witness(A) == "destroyed"


# -- several attempts ------------------------------------------------------


def test_repeated_attempts_each_hold_their_own_watch(server):
    table, mapping = _table()
    first = _armed(table, A)
    second = _armed(table, A)
    assert first.watch is not second.watch
    assert len(server.connections) == 2
    assert set(mapping) == {first.record_id, second.record_id}


def test_a_later_attempt_s_witness_never_clears_an_earlier_gapped_record(server):
    table, mapping = _table()
    first = _armed(table, A)
    second = _armed(table, A)
    first.watch.close()  # the earlier attempt's observation is lost
    server.emit(x11_native._DESTROY_NOTIFY, A)
    # Only the record whose own watch saw the destruction retires.
    assert table.records() == [first]
    assert mapping == {first.record_id: first}
    assert second.retired is True and first.retired is False


class _Watch:
    """A record's own watch whose verdict the test chooses."""

    def __init__(self, state: str = "continuous") -> None:
        self.state = state
        self.closed = False
        self.close_error: Optional[BaseException] = None

    def watch(self, window):
        return True

    def witness(self, window):
        return self.state

    def close(self):
        if self.close_error is not None:
            raise self.close_error
        self.closed = True


def _stub_table(watch: _Watch):
    mapping: dict = {}
    table = PendingCloseTable(mapping, watch_factory=lambda: watch)
    record = table.new_record(A, A)
    table.arm_watch(record)
    record.inflight = False
    return table, mapping, record


def test_an_unproven_arm_never_becomes_retirable_later():
    """The arm-time verdict is the record's continuity for good."""
    watch = _Watch("unproven")
    table, mapping, record = _stub_table(watch)
    assert record.continuity == "unproven"
    watch.state = "destroyed"  # a later lifetime's positive event cannot retire it
    assert table.records() == [record]
    assert mapping[record.record_id] is record


def test_an_interrupted_release_keeps_the_record_fenced():
    """The record owns its watch until the close has returned."""
    watch = _Watch()
    table, mapping, record = _stub_table(watch)
    watch.close_error = KeyboardInterrupt("during the release")
    with pytest.raises(KeyboardInterrupt):
        table.drop(record)
    assert mapping[record.record_id] is record
    assert record.retired is False and record.watch is watch
    assert table.records() == [record]

    watch.close_error = None
    assert table.drop(record) is True
    assert mapping == {}
    assert record.watch is None and watch.closed is True


# -- bounds and release ----------------------------------------------------


def test_the_record_bound_refuses_before_anything_is_sent(server, monkeypatch):
    monkeypatch.setattr(pending_close, "MAX_RECORDS", 2)
    table, mapping = _table()
    _armed(table, A)
    _armed(table, B)
    # Neither a new recipient nor a repeated attempt on a fenced one may be
    # sent: this backend cannot watch another close.
    with pytest.raises(CloseCustodyLimit):
        table.new_record(C, C)
    with pytest.raises(CloseCustodyLimit):
        table.new_record(A, A)
    assert len(mapping) == 2 and len(server.connections) == 2


def test_dropping_a_record_frees_its_slot_and_descriptor(server, monkeypatch):
    monkeypatch.setattr(pending_close, "MAX_RECORDS", 1)
    table, mapping = _table()
    first = _armed(table, A)
    with pytest.raises(CloseCustodyLimit):
        table.new_record(B, B)
    assert table.drop(first) is True
    assert mapping == {} and server.connections[0].closed is True
    second = _armed(table, B)
    assert len(server.connections) == 2
    assert mapping == {second.record_id: second}


# -- disposal --------------------------------------------------------------


def test_close_releases_every_watch_and_record(server):
    table, mapping = _table()
    record = _armed(table, A)
    assert len(server.connections) == 1
    table.close()
    assert mapping == {}
    assert record.watch is None and server.connections[0].closed is True
    assert table.records() == []
    # Repeatable, and a later attempt starts from a clean table.
    table.close()
    assert table.records() == []


# -- the backend surface ---------------------------------------------------


def test_the_backend_reads_the_same_records_and_retires_on_the_witness():
    watch = _Watch()
    table, mapping, record = _stub_table(watch)
    backend = WindowMixin()
    backend._pending_close_store = table
    backend._pending_native_closes = mapping
    assert backend.pending_close_records() == [record]
    watch.state = "destroyed"
    assert backend.pending_close_records() == [] and mapping == {}
    assert watch.closed is True


def test_a_backend_without_custody_holds_nothing():
    backend = WindowMixin()
    assert backend._pending_native_closes is None
    assert backend.pending_close_records() == []


def test_backend_close_disposes_the_custody():
    watch = _Watch()
    table, mapping, record = _stub_table(watch)
    fake = SimpleNamespace(
        _pending_close_store=table,
        _pending_native_closes=mapping,
        _atspi=True,
        _retire_scene_cache_authority=lambda: None,
    )
    LinuxBackend.close_platform_services(fake)
    assert mapping == {} and watch.closed is True
    assert record.watch is None
    assert fake._pending_close_store is None and fake._pending_native_closes is None
    assert table.records() == []
