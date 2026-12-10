"""Who owns a NativeX connection's socket, at every moment of its life.

Nothing here is modelled. A private ``Xvfb`` is the server, ``NativeX`` and
``AnchorWatch`` are the real ctypes code, and the descriptors are read from
``/proc/self/fd`` as (number, socket inode). Every test states the same
contract about the physical socket: after whatever happened it is closed, or
the next ordinary connection closes it - and nothing that was not this
module's is ever closed.

A connection being *discarded*. A destruction-watch read was
interrupted, and the abandonment that follows was interrupted in turn between
``conn, self._conn = self._conn, None`` and ``conn.close()``. The X socket
stayed open, no attribute named the connection, and nothing could close it.

A connection whose *constructor failed*. It was interrupted after
``XOpenDisplay``, its cleanup was interrupted in turn before
``XCloseDisplay``, and once the exceptions were dropped the object was
collected while its socket stayed open.

A connection being *acquired*. A real ``SIGINT`` arrived while
libX11 was inside ``XOpenDisplay``; the interpreter raised it when the call
returned, before the returned pointer was stored anywhere, and the socket
had no owner from its first moment.

A connection being *handed over*. The constructor had taken the
connection out of custody as its last statement; an interruption right
after, and a second one before its cleanup could close the display, left a
socket no caller had received and custody no longer held.

*Concurrent* settlement. A settlement working
from a snapshot taken while another thread's constructor was running closed
that connection after it had reached its caller; two cleanups of one
connection both decided it was still open and both closed it.

A connection being *closed*. The close took the pointer out
of its record and then called ``XCloseDisplay``. CPython 3.14 runs audit hooks
inside every ctypes call, before the library function; a real ``SIGINT``
delivered in such a hook aborted the call after the pointer had left the
record. The socket stayed open and nothing named it: not the handle, whose
``dpy`` already read ``None``, not a retry, not a later connection.

The same close, stopped by an allocation instead. The pointer
was taken by the closing call's own argument conversion; the interpreter then
failed to allocate the converted argument, libX11 was never entered, the
failure was read as "already closed" and the close returned normally with the
socket open and nothing naming it.

An interruption is raised at a chosen bytecode boundary or line start of
``x11_native`` (``sys.monitoring``), every one in turn where the test says
"any" - a sample by default, all of them under ``VTCU_CUSTODY_SWEEP=all``.
These are model controls that choose a site. The tests that are evidence of
signal delivery use a real ``SIGINT``: one sent while ``XOpenDisplay`` is
waiting for the server, and those raised inside an audit hook on the way
into the closing call, each in a process of its own because an audit hook
cannot be removed. The tests that are evidence of a failed allocation use
the interpreter's own allocator hook (``_testcapi.set_nomemory``), one
refused allocation per process.

Skipped when ``Xvfb`` is unavailable.
"""

from __future__ import annotations

import contextlib
import ctypes
import gc
import importlib.util
import inspect
import json
import linecache
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import types
from typing import Dict, Iterator, List, Optional, Tuple

import pytest

from src.backends.linux import x11_native

if not shutil.which("Xvfb"):
    pytest.skip("Xvfb is required", allow_module_level=True)

_DISPLAY = ":198"
#: More line events than any function swept by line executes: the highest
#: indexes never fire and are the uninterrupted controls.
_LINES = range(0, 12)
#: ``all`` sweeps every bytecode boundary instead of a sample (evidence runs).
_SWEEP_ALL = os.environ.get("VTCU_CUSTODY_SWEEP") == "all"

bytecode_boundaries = pytest.mark.skipif(
    not hasattr(sys, "monitoring"), reason="bytecode-boundary interruptions need sys.monitoring")


@pytest.fixture(scope="module")
def root() -> Iterator[int]:
    # ``-noreset``: an X server regenerates itself whenever its last client
    # leaves, and a client that connects meanwhile can be refused. These
    # tests leave the server without a client thousands of times.
    server = subprocess.Popen(
        ["Xvfb", _DISPLAY, "-screen", "0", "640x480x24", "-nolisten", "tcp", "-noreset"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    previous = os.environ.get("DISPLAY")
    os.environ["DISPLAY"] = _DISPLAY
    try:
        for _ in range(200):
            try:
                with x11_native.connect() as conn:
                    window = conn.root
                break
            except x11_native.X11Unavailable as unavailable:
                refusal = unavailable
                time.sleep(0.05)
        else:
            raise RuntimeError(f"no connection to Xvfb: {refusal}")
        yield window
    finally:
        server.terminate()
        server.wait(timeout=5)
        if previous is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = previous


def _sockets() -> Dict[int, int]:
    """Every open socket of this process: descriptor number -> inode."""
    found: Dict[int, int] = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            status = os.fstat(int(name))
        except OSError:
            continue
        if stat.S_ISSOCK(status.st_mode):
            found[int(name)] = status.st_ino
    return found


def _opened(before: Dict[int, int]) -> Dict[int, int]:
    return {fd: ino for fd, ino in _sockets().items() if before.get(fd) != ino}


def _number(conn: x11_native.NativeX) -> int:
    """The descriptor number of an open connection, asked of its display."""
    return int(conn.x11.XConnectionNumber(conn.dpy))


@contextlib.contextmanager
def _interrupt(function, where, interruption: BaseException) -> Iterator[Dict[str, bool]]:
    """Raise ``interruption`` once inside ``function``: at the ``where``-th
    line it executes (0 is its first), or - ``where`` a string - at the
    first executed line whose source contains it."""
    code = function.__code__
    state = {"fired": False}
    count = [-1]

    def line(frame, event, _arg):
        if event == "line" and not state["fired"]:
            count[0] += 1
            if isinstance(where, str):
                hit = where in linecache.getline(code.co_filename, frame.f_lineno)
            else:
                hit = count[0] == where
            if hit:
                state["fired"] = True
                raise interruption
        return line

    def call(frame, event, _arg):
        if event == "call" and frame.f_code is code and not state["fired"]:
            return line
        return None

    previous = sys.gettrace()
    sys.settrace(call)
    try:
        yield state
    finally:
        sys.settrace(previous)


def _product_code() -> List[types.CodeType]:
    """Every code object compiled from ``x11_native``'s source."""
    source = x11_native.__file__
    found: Dict[types.CodeType, None] = {}

    def add(code: object) -> None:
        if isinstance(code, types.CodeType) and code.co_filename == source and code not in found:
            found[code] = None
            for constant in code.co_consts:
                add(constant)

    members = list(vars(x11_native).values())
    for member in list(members):
        if inspect.isclass(member) and member.__module__ == x11_native.__name__:
            members.extend(vars(member).values())
    for member in members:
        for function in (member, getattr(member, "fget", None), getattr(member, "__wrapped__", None)):
            add(getattr(function, "__code__", None))
    return list(found)


#: The library loaders take a lock, and an interruption while a lock is being
#: taken is a different question from who owns a socket: they are cut by
#: their own test, not by every sweep.
_LOADERS = [x11_native._libs.__code__, x11_native._xres.__code__]
_CODE = [code for code in _product_code() if code not in _LOADERS]
_TOOL = 4
_SET_HANDLED = ctypes.pythonapi.PyErr_SetHandledException
_SET_HANDLED.argtypes = [ctypes.py_object]
_SET_HANDLED.restype = None


@contextlib.contextmanager
def _watching(callback, unit: str, code: List[types.CodeType]) -> Iterator[None]:
    """Call ``callback`` before every instruction (or at every line start)
    of ``code``, on whichever thread runs it."""
    monitoring = sys.monitoring
    event = monitoring.events.INSTRUCTION if unit == "instruction" else monitoring.events.LINE
    monitoring.use_tool_id(_TOOL, "x11-native-interruptions")
    monitoring.register_callback(_TOOL, event, callback)
    for each in code:
        monitoring.set_local_events(_TOOL, each, event)
    try:
        yield
    finally:
        for each in code:
            monitoring.set_local_events(_TOOL, each, 0)
        monitoring.register_callback(_TOOL, event, None)
        monitoring.free_tool_id(_TOOL)


@contextlib.contextmanager
def _cut(*schedule: Tuple[int, BaseException], unit: str = "instruction",
         once: Optional[list] = None, code: List[types.CodeType] = _CODE,
         ) -> Iterator[List[BaseException]]:
    """Raise interruptions at bytecode boundaries (``unit="line"``: at line
    starts) of ``x11_native`` (of ``code``).

    ``schedule`` is ``(skip, interruption)`` pairs. The first interruption is
    raised at the ``skip``-th boundary this thread reaches from here on (0:
    the very next one) - or, given ``once``, from the moment that list is no
    longer empty - the second ``skip`` boundaries after the first was
    raised, and so on. Yields the interruptions raised so far.

    A raise at an instruction no real signal stops at (the ``POP_EXCEPT``
    that ends a handler) can leave this thread's handled exception stale; it
    is cleared on the way out so that no later exception inherits it."""
    waiting = list(schedule)
    raised: List[BaseException] = []
    countdown = [waiting[0][0]]
    thread = threading.get_ident()

    def boundary(_code, _where):
        if not waiting or threading.get_ident() != thread or (once is not None and not once):
            return
        if countdown[0]:
            countdown[0] -= 1
            return
        interruption = waiting.pop(0)[1]
        raised.append(interruption)
        if waiting:
            countdown[0] = waiting[0][0]
        raise interruption

    try:
        with _watching(boundary, unit, code):
            yield raised
    finally:
        if sys.exception() is not None:
            _SET_HANDLED(None)


def _boundaries(scenario, unit: str = "instruction", code: List[types.CodeType] = _CODE) -> int:
    """How many boundaries of ``x11_native`` (of ``code``) ``scenario`` reaches."""
    counted = [0]

    def boundary(_code, _where):
        counted[0] += 1

    with _watching(boundary, unit, code):
        scenario()
    return counted[0]


def _sample(total: int, samples: int) -> List[int]:
    """Boundary indexes to cut at: all of them, or - unless the evidence
    sweep is asked for - ``samples`` spread evenly, first and last included."""
    if _SWEEP_ALL or total <= samples:
        return list(range(total))
    step = (total - 1) / (samples - 1)
    return sorted({round(index * step) for index in range(samples)})


def _chain(exception: Optional[BaseException]) -> List[BaseException]:
    found: List[BaseException] = []
    while exception is not None and exception not in found:
        found.append(exception)
        exception = exception.__context__
    return found


def _release(*exceptions: Optional[BaseException]) -> None:
    """Drop what an escaped exception keeps alive: its traceback's frames
    (the constructor's ``self`` among their locals) and its context. After
    this only an owner the product keeps can still hold the display."""
    for exception in exceptions:
        for link in _chain(exception):
            traceback = link.__traceback__
            while traceback is not None:
                with contextlib.suppress(RuntimeError):
                    traceback.tb_frame.clear()
                traceback = traceback.tb_next
            link.__traceback__ = None
        for link in _chain(exception):
            link.__context__ = None


def _the_next_connection_leaves(before: Dict[int, int], root: int) -> None:
    """The contract: one more ordinary connection, and every socket this
    module opened since ``before`` is physically closed - nothing else."""
    with x11_native.connect() as conn:
        assert conn.attributes(root) is not None
    del conn
    assert _sockets() == before


def _unsettled_watch(window: int) -> x11_native.AnchorWatch:
    """A watch whose queue read was interrupted after it began."""
    watch = x11_native.AnchorWatch()
    assert watch.watch(window) is True
    assert watch.status(window) == "continuous"
    # The queue read lives in ``_drain`` (shared by ``status`` and
    # ``witness``); the interrupt still lands after ``_unsettled`` was set.
    with _interrupt(x11_native.AnchorWatch._drain, "XSync(", KeyboardInterrupt("read")):
        with pytest.raises(KeyboardInterrupt):
            watch.status(window)
    assert watch._unsettled is True
    return watch


# -- a connection being discarded -------------------------------


@pytest.mark.parametrize("index", _LINES)
def test_an_abandonment_interrupted_at_any_line_never_orphans_the_socket(root, index):
    before = _sockets()
    watch = _unsettled_watch(root)
    (owned,) = _opened(before).items()  # the watch's one X socket

    interruption = KeyboardInterrupt(f"abandonment line {index}")
    with _interrupt(x11_native.AnchorWatch._abandon_unsettled, index, interruption) as cut:
        try:
            verdict: Optional[str] = watch.status(root)
        except KeyboardInterrupt as raised:
            assert raised is interruption  # the original, not a replacement
            verdict = None
    assert cut["fired"] is (verdict is None)

    if dict([owned]).items() <= _sockets().items():
        # Still open: then something must still be able to close it.
        assert watch._conn is not None and watch._conn.dpy
    else:
        assert verdict is None or watch._conn is None

    assert watch.status(root) == "unknown"  # fail closed, as before
    assert _sockets() == before  # physically closed, nothing else touched
    assert watch._conn is None and watch._unsettled is False

    # A deliberate new watch works and is released by close.
    assert watch.watch(root) is True
    assert watch.status(root) == "continuous"
    assert len(_opened(before)) == 1
    watch.close()
    assert _sockets() == before


@pytest.mark.parametrize("index", _LINES)
def test_close_after_an_interrupted_abandonment_releases_the_socket(root, index):
    before = _sockets()
    watch = _unsettled_watch(root)
    with _interrupt(x11_native.AnchorWatch._abandon_unsettled, index, KeyboardInterrupt()):
        with contextlib.suppress(KeyboardInterrupt):
            watch.status(root)
    watch.close()
    assert _sockets() == before
    assert watch.status(root) == "unknown"


def test_a_short_lived_connection_is_closed_when_its_body_is_interrupted(root):
    before = _sockets()
    interruption = KeyboardInterrupt("body")
    with pytest.raises(KeyboardInterrupt) as raised:
        with x11_native.connect() as conn:
            assert conn.attributes(root) is not None
            raise interruption
    assert raised.value is interruption
    assert _sockets() == before


# -- close: interrupted, repeated, and after its number was reused -------------


@bytecode_boundaries
def test_a_close_interrupted_at_any_boundary_can_be_repeated(root):
    before = _sockets()
    for index in range(4096):
        conn = x11_native.NativeX()
        (owned,) = _opened(before).items()
        interruption = KeyboardInterrupt(f"close boundary {index}")
        with _cut((index, interruption)) as raised:
            try:
                conn.close()
            except KeyboardInterrupt as escaped:
                assert escaped is interruption
        if dict([owned]).items() <= _sockets().items():
            assert conn.dpy  # open, and the object still says so
        else:
            assert conn.dpy is None
        conn.close()
        conn.close()
        assert conn.dpy is None
        assert _sockets() == before
        if not raised:
            break
    assert index >= 8  # the close has that many boundaries, and all were cut


@bytecode_boundaries
def test_a_repeated_close_leaves_a_descriptor_that_reused_the_number_alone(root):
    """The display was closed and the interruption landed before the close
    returned. The number now belongs to someone else's socket."""
    before = _sockets()
    for index in range(4096):  # find the boundary right after the physical close
        conn = x11_native.NativeX()
        number = _number(conn)
        with _cut((index, KeyboardInterrupt())) as raised:
            with contextlib.suppress(KeyboardInterrupt):
                conn.close()
        if raised and number not in _sockets():
            break
        assert raised, "the close finished before any boundary followed its physical close"
        conn.close()
    stranger, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    moved = stranger.fileno() != number
    try:
        if moved:
            os.dup2(stranger.fileno(), number)
        inode = os.fstat(number).st_ino
        for _ in range(3):
            conn.close()
        assert conn.dpy is None
        _the_next_connection_leaves(_sockets(), root)
        assert os.fstat(number).st_ino == inode  # not closed on its owner
        os.write(number, b"still mine")
        assert peer.recv(32) == b"still mine"
    finally:
        if moved:
            os.close(number)
        stranger.close()
        peer.close()
    assert _sockets() == before


# -- construction: one interruption -------------------------------------------


def test_a_construction_interrupted_at_every_line_closes_the_display(root):
    """One interruption, at each line the constructor executes in turn: the
    display is closed there and then, not left for a later connection."""
    before = _sockets()
    swept = 0
    for index in range(64):
        interruption = KeyboardInterrupt(f"construction line {index}")
        conn = None
        with _interrupt(x11_native.NativeX.__init__, index, interruption) as cut:
            try:
                conn = x11_native.NativeX()
            except KeyboardInterrupt as raised:
                assert raised is interruption  # the original, not a replacement
        if not cut["fired"]:
            conn.close()
            break
        swept += 1
        assert conn is None
        assert _sockets() == before, f"line event {index} left a socket"
    assert swept >= 15  # the whole body after the open was reached
    assert _sockets() == before


@bytecode_boundaries
def test_a_construction_interrupted_at_any_boundary_leaves_no_socket_behind(root):
    """One interruption at each bytecode boundary of a construction, the
    ones around ``XOpenDisplay`` and around the return to the caller among
    them (instruction form): no line starts there."""
    before = _sockets()
    total = _boundaries(_construct_and_close)
    assert _sockets() == before
    fired = 0
    for index in range(total):
        interruption = KeyboardInterrupt(f"construction boundary {index}")
        conn = escaped = None
        with _cut((index, interruption)) as raised:
            try:
                conn = x11_native.NativeX()
            except KeyboardInterrupt as caught:
                escaped = caught
        if not raised:
            conn.close()
            conn = None
            continue
        fired += 1
        assert conn is None
        assert escaped is interruption  # the original, not a replacement
        escaped = None
        _release(interruption)
        _the_next_connection_leaves(before, root)
    assert fired >= 40  # the construction has that many boundaries after its open


class _SlowHandshake:
    """A TCP front for the private display that withholds the server's first
    reply and, while libX11 is waiting for it, sends this process ``SIGINT``.

    The interpreter's handler runs when ``XOpenDisplay`` returns: the
    ``KeyboardInterrupt`` is raised at the first bytecode boundary after the
    display was opened."""

    def __init__(self, display: str) -> None:
        # The server's abstract socket: it exists wherever the server runs,
        # also where /tmp/.X11-unix cannot be written.
        self.target = f"\0/tmp/.X11-unix/X{display.lstrip(':')}"
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.display = f"127.0.0.1:{self.listener.getsockname()[1] - 6000}"
        self.sent_at: Optional[float] = None
        self.replied_at: Optional[float] = None
        self.requests_after_reply = 0
        self._sockets: List[socket.socket] = [self.listener]
        self._threads = [threading.Thread(target=self._serve, daemon=True)]
        self._threads[0].start()

    def _serve(self) -> None:
        try:
            client, _ = self.listener.accept()
        except OSError:
            return
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sockets += [client, server]
        try:
            server.connect(self.target)
            up = threading.Thread(target=self._pump, args=(client, server, True), daemon=True)
            self._threads.append(up)
            up.start()
            time.sleep(0.1)  # libX11 has sent its setup request and waits
            self.sent_at = time.monotonic()
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.3)  # the signal is pending when the reply arrives
            self.replied_at = time.monotonic()
            self._pump(server, client, False)
        finally:
            # Whatever went wrong here, libX11 is not left waiting for it.
            with contextlib.suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)

    def _pump(self, source: socket.socket, sink: socket.socket, upward: bool) -> None:
        try:
            while True:
                chunk = source.recv(65536)
                if not chunk:
                    break
                if upward and self.replied_at is not None:
                    self.requests_after_reply += 1
                sink.sendall(chunk)
        except OSError:
            pass
        finally:
            for end in (source, sink):
                with contextlib.suppress(OSError):
                    end.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        for end in self._sockets:
            with contextlib.suppress(OSError):
                end.shutdown(socket.SHUT_RDWR)
            end.close()
        for thread in self._threads:
            thread.join(10)


def test_a_signal_pending_across_the_open_leaves_no_socket_behind(root, monkeypatch):
    """With a real signal: nothing instruments the product."""
    before = _sockets()
    relay = _SlowHandshake(_DISPLAY)
    try:
        monkeypatch.setenv("DISPLAY", relay.display)
        escaped = None
        try:
            x11_native.NativeX()
        except KeyboardInterrupt as caught:
            escaped = caught
        monkeypatch.setenv("DISPLAY", _DISPLAY)
        assert escaped is not None, "the signal did not interrupt the construction"
        # The display really was opened under the pending signal: libX11 went
        # on talking to the server after the withheld reply.
        assert relay.sent_at is not None and relay.replied_at is not None
        assert relay.sent_at < relay.replied_at
        assert relay.requests_after_reply > 0
        escaped = None
        gc.collect()
        with x11_native.connect() as conn:  # the next ordinary connection
            assert conn.attributes(root) is not None
        del conn
    finally:
        relay.close()
    assert _sockets() == before


@bytecode_boundaries
def test_an_interruption_while_the_libraries_are_fetched_does_not_stall_later_connections(root):
    """Every connection begins by fetching the loaded libraries, and settles
    what earlier ones left right after. An interruption there must not leave
    the loader's lock held: every later connection would wait on it forever,
    and nothing would be settled again."""
    before = _sockets()
    total = _boundaries(x11_native._libs, code=_LOADERS)
    assert total
    for index in range(total):
        with _cut((index, KeyboardInterrupt()), code=_LOADERS), contextlib.suppress(KeyboardInterrupt):
            x11_native._libs()
        made: List[x11_native.NativeX] = []
        later = threading.Thread(target=lambda: made.append(x11_native.NativeX()), daemon=True)
        later.start()
        later.join(10)
        stalled = not made
        if stalled:  # let the stalled thread, and the rest of this session, go on
            x11_native._LIBS_LOCK.release()
            later.join(10)
        made.pop().close()
        assert not stalled, "a later connection waited on the library lock"
    assert _sockets() == before


# -- construction: its cleanup interrupted too ---------------------------------


def _construct_and_close() -> None:
    x11_native.NativeX().close()


def _two_interruptions(root, before, unit: str, firsts: List[int], gaps) -> Tuple[int, int]:
    """Cut a construction at each of ``firsts`` and again ``gap`` boundaries
    later, for each gap until the second no longer lands. After every pair
    the next ordinary connection leaves nothing behind. Returns how many
    constructions were cut once and how many twice."""
    once = twice = 0
    for index in firsts:
        for gap in gaps:
            first = KeyboardInterrupt(f"construction {unit} {index}")
            second = KeyboardInterrupt(f"{gap} {unit}s later")
            conn = escaped = None
            with _cut((index, first), (gap, second), unit=unit) as raised:
                try:
                    conn = x11_native.NativeX()
                except KeyboardInterrupt as caught:
                    escaped = caught
            if not raised:
                conn.close()
                conn = None
                break
            assert conn is None
            assert escaped is raised[-1]  # the interruption itself, not a replacement
            if len(raised) == 2 and unit == "line":
                # Neither is lost: the later one arrives, the first is in its context.
                assert first in _chain(escaped)
            escaped = None
            _release(first, second)
            _the_next_connection_leaves(before, root)
            if len(raised) == 1:
                once += 1
                break  # what follows the first has no boundary this far out
            twice += 1
    return once, twice


@bytecode_boundaries
def test_two_interruptions_at_any_lines_leave_no_socket_behind_and_both_arrive(root):
    """The first interruption at any line of a construction, the second at
    any line of what follows it - the cleanup, when there is one. The later
    interruption propagates, the first is its context (directly, or behind
    the cleanup's own handled exception), neither is suppressed."""
    before = _sockets()
    total = _boundaries(_construct_and_close, "line")
    once, twice = _two_interruptions(root, before, "line", list(range(total)), range(4096))
    assert twice >= 40 and once >= 10


@bytecode_boundaries
def test_two_interruptions_at_any_boundaries_leave_no_socket_behind(root):
    """The same at bytecode boundaries, where no line starts:
    the pair (after the open, before the close), the pair (after
    the constructor's last statement, before the close)."""
    before = _sockets()
    total = _boundaries(_construct_and_close)
    gaps = range(4096) if _SWEEP_ALL else (*range(0, 12), *range(12, 96, 5))
    once, twice = _two_interruptions(root, before, "instruction", _sample(total, 60), gaps)
    assert twice >= 100 and once >= 10


def _fail_once(monkeypatch, name: str, interruption: BaseException, at_failure=None) -> list:
    """The constructor's next call of libX11 ``name`` raises ``interruption``
    instead (after ``at_failure()``, with the display still open); later
    calls reach the library. Returns a list that is empty until it did."""
    x11, _ = x11_native._libs()
    real = getattr(x11, name)
    failed: list = []

    def call(*_args):
        setattr(x11, name, real)
        if at_failure is not None:
            at_failure()
        failed.append(interruption)
        raise interruption

    monkeypatch.setattr(x11, name, call)
    return failed


def _abandon(monkeypatch, before: Dict[int, int]) -> Dict[int, int]:
    """A failed construction whose cleanup was interrupted at its first
    line: one open socket no caller holds. Returns it."""
    first, second = KeyboardInterrupt("construction"), KeyboardInterrupt("cleanup")
    failed = _fail_once(monkeypatch, "XDefaultRootWindow", first)
    escaped = None
    with _cut((0, second), unit="line", once=failed) as raised:
        try:
            x11_native.NativeX()
        except KeyboardInterrupt as caught:
            escaped = caught
    assert raised == [second] and escaped is second and escaped.__context__ is first
    escaped = None
    _release(first, second)
    left = _opened(before)
    assert len(left) == 1  # nothing closed it
    return left


@bytecode_boundaries
def test_the_later_cleanup_may_be_interrupted_again_and_again(root, monkeypatch):
    """The connection that finds an abandoned display is interrupted too, at
    each boundary in turn: the display is closed by then or is still there,
    the same socket, for the next connection - which may be interrupted as
    well."""
    before = _sockets()
    left: Dict[int, int] = {}
    survived = 0
    for index in range(4096):
        if not left:
            left = _abandon(monkeypatch, before)
        again = KeyboardInterrupt(f"later cleanup {index}")
        made = None
        with _cut((index, again)) as raised:
            try:
                made = x11_native.NativeX()  # the next ordinary connection
            except KeyboardInterrupt as caught:
                assert caught is again
        if made is not None:
            made.close()
            made = None
        _release(again)
        now = _opened(before)
        if left.items() <= now.items():
            survived += bool(raised)  # still open, the same socket
        if now != left:
            # Closed - or the interrupted connection left its own display as
            # well: one uninterrupted connection closes whatever there is.
            _the_next_connection_leaves(before, root)
            left = {}
        if not raised:
            break
    assert survived >= 3  # it outlived that many interrupted cleanups
    if left:
        _the_next_connection_leaves(before, root)
    assert _sockets() == before


@bytecode_boundaries
def test_cleanup_repeated_after_the_number_was_reused_spares_its_new_owner(root, monkeypatch):
    """The constructor's cleanup closed the display and was interrupted
    before it returned. An unrelated socket then takes the number. Whatever
    repeats the cleanup must not close it."""
    before = _sockets()
    for gap in range(4096):  # find the boundary right after the physical close
        display: Dict[int, int] = {}
        first, second = KeyboardInterrupt("construction"), KeyboardInterrupt("after the close")
        failed = _fail_once(monkeypatch, "XDefaultRootWindow", first,
                            at_failure=lambda: display.update(_opened(before)))
        with _cut((gap, second), once=failed) as raised:
            with contextlib.suppress(KeyboardInterrupt):
                x11_native.NativeX()
        _release(first, second)
        if raised and _sockets() == before:
            break
        assert raised, "the cleanup finished before any boundary followed its physical close"
        _the_next_connection_leaves(before, root)
    (number,) = display  # the descriptor number the closed display had

    stranger, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    moved = stranger.fileno() != number
    try:
        if moved:
            os.dup2(stranger.fileno(), number)
        inode = os.fstat(number).st_ino
        held = _sockets()
        for _ in range(3):
            _the_next_connection_leaves(held, root)
            x11_native.settle_abandoned()
        assert os.fstat(number).st_ino == inode  # not closed on its new owner
        os.write(number, b"still mine")
        assert peer.recv(32) == b"still mine"
    finally:
        if moved:
            os.close(number)
        stranger.close()
        peer.close()
    assert _sockets() == before


# -- hand-over to the caller ---------------------------------------------------


@bytecode_boundaries
def test_a_connection_its_caller_holds_is_never_settled_away(root, monkeypatch):
    """Later connections and settlements - an abandoned display among what
    they find - leave a connection alone while its caller holds it."""
    before = _sockets()
    held = x11_native.NativeX()
    (mine,) = _opened(before).items()
    _abandon(monkeypatch, _sockets())
    for _ in range(3):
        with x11_native.connect() as conn:
            assert conn.attributes(root) is not None
        del conn
        x11_native.settle_abandoned()
        assert _opened(before) == dict([mine])  # only the caller's, still open
        assert held.attributes(root) is not None  # and still usable
    held.close()
    assert _sockets() == before


def test_a_connection_its_caller_dropped_is_closed_by_the_next_one(root):
    before = _sockets()
    dropped = x11_native.NativeX()
    assert len(_opened(before)) == 1
    del dropped
    gc.collect()
    _the_next_connection_leaves(before, root)


# -- threads -------------------------------------------------------------------


def test_a_connection_another_thread_is_still_constructing_is_left_alone(root, monkeypatch):
    """Closing what a failed constructor left must not reach a display whose
    constructor is merely still running elsewhere."""
    before = _sockets()
    x11, _ = x11_native._libs()
    real = x11.XDefaultRootWindow
    entered, proceed = threading.Event(), threading.Event()

    def slow(dpy):
        if threading.current_thread() is not threading.main_thread():
            entered.set()
            assert proceed.wait(10)
        return real(dpy)

    monkeypatch.setattr(x11, "XDefaultRootWindow", slow)
    made = []
    worker = threading.Thread(target=lambda: made.append(x11_native.NativeX()))
    worker.start()
    try:
        assert entered.wait(10)
        constructing = _opened(before)
        assert len(constructing) == 1
        with x11_native.connect() as conn:
            assert conn.attributes(root) is not None
        assert _opened(before) == constructing  # still open, untouched
    finally:
        proceed.set()
        worker.join(10)
    (conn,) = made
    assert conn.attributes(root) is not None  # and usable: nothing closed it
    conn.close()
    assert _sockets() == before


def test_a_settlement_that_began_during_a_construction_spares_the_finished_connection(
        root, monkeypatch):
    """A settlement looks at what is in custody while another
    thread's constructor is running, and is held up there. The constructor
    finishes and its caller has the connection. The settlement then resumes
    with what it saw before."""
    before = _sockets()
    x11, _ = x11_native._libs()
    real = x11.XDefaultRootWindow
    constructing, finish = threading.Event(), threading.Event()
    looked, resume = threading.Event(), threading.Event()

    def slow(dpy):
        if threading.current_thread() is builder:
            constructing.set()
            assert finish.wait(10)
        return real(dpy)

    monkeypatch.setattr(x11, "XDefaultRootWindow", slow)
    made: List[x11_native.NativeX] = []
    failures: List[BaseException] = []

    def settle() -> None:
        code = x11_native.settle_abandoned.__code__
        lines = [0]

        def local(frame, event, _arg):
            if event == "line":
                lines[0] += 1
                if lines[0] == 2:  # its first look at custody is behind it
                    looked.set()
                    assert resume.wait(10)
            return local

        sys.settrace(lambda frame, event, _arg: local if frame.f_code is code else None)
        try:
            x11_native.settle_abandoned()
        except BaseException as failure:  # noqa: BLE001 - reported by the test thread
            failures.append(failure)
        finally:
            sys.settrace(None)
            looked.set()

    builder = threading.Thread(target=lambda: made.append(x11_native.NativeX()))
    settler = threading.Thread(target=settle)
    builder.start()
    try:
        assert constructing.wait(10)
        settler.start()
        assert looked.wait(10)
    finally:
        finish.set()
        builder.join(10)
    (conn,) = made  # handed over: this test is its caller now
    (mine,) = _opened(before).items()
    resume.set()
    settler.join(10)
    assert not settler.is_alive() and not failures
    assert _opened(before) == dict([mine])  # the caller's socket is still open
    assert conn.dpy and conn.attributes(root) is not None  # and its display usable
    conn.close()
    assert _sockets() == before


#: Unmodified product, real threads, no hook. Four threads construct, read
#: and close; two more settle in a tight loop; several ask one connection to
#: close at the same moment; a caller's connection is read throughout. The
#: short switch interval multiplies the interleavings.
#:
#: The caller's connection is also what keeps this churn clear of a separate
#: limit of the library: ``XShapeQueryExtension`` running
#: while other threads open and close displays aborts in libXext, with
#: libX11/libXext alone and no product code, and does not when one display
#: that made the query stays open throughout (the
#: mechanism inside libXext is not established). That is not a question of
#: who owns which socket, and is kept out here.
_CHURN = r"""
import sys, threading
from src.backends.linux import x11_native

sys.setswitchinterval(1e-5)
rounds = int(sys.argv[1])
failures, stop = [], threading.Event()
held = x11_native.NativeX()

def guarded(body):
    def run():
        try:
            body()
        except BaseException as failure:
            failures.append(repr(failure))
            stop.set()
    return threading.Thread(target=run)

def read_held():
    while not stop.is_set():
        assert held.dpy and held.attributes(held.root) is not None

def settle():
    while not stop.is_set():
        x11_native.settle_abandoned()

def churn():
    for _ in range(rounds):
        with x11_native.connect() as conn:
            assert conn.attributes(conn.root) is not None

def close_together():
    for _ in range(rounds // 4):
        conn = x11_native.NativeX()
        go = threading.Barrier(3)
        closers = [guarded(lambda: (go.wait(10), conn.close())) for _ in range(3)]
        for closer in closers:
            closer.start()
        for closer in closers:
            closer.join(20)
        assert conn.dpy is None

side = [guarded(read_held), guarded(settle), guarded(settle)]
work = [guarded(churn) for _ in range(4)] + [guarded(close_together)]
for thread in side + work:
    thread.start()
for thread in work:
    thread.join(240)
stop.set()
for thread in side:
    thread.join(20)
assert not failures, failures
assert held.attributes(held.root) is not None
held.close()
assert x11_native.settle_abandoned() == 0
"""


def test_connections_churned_and_settled_by_several_threads_keep_their_owners(root):
    """Without instrumentation, in a process of
    its own: a wrong close there is a crash of that process, not of this one."""
    before = _sockets()
    package_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(x11_native.__file__)))))
    done = subprocess.run(
        [sys.executable, "-c", _CHURN, "400"],
        env={**os.environ, "DISPLAY": _DISPLAY, "PYTHONPATH": package_parent},
        cwd=package_parent, capture_output=True, text=True, timeout=300,
    )
    assert done.returncode == 0, (done.returncode, done.stderr[-2000:])
    assert _sockets() == before


# -- a real signal inside an audit hook, on the way into the close


#: One scenario per process. The hook is the interpreter's own facility
#: (``sys.addaudithook``); for the ctypes call that closes a display it does
#: what the scenario armed - raises a real ``SIGINT`` against this thread,
#: whose handler runs there, inside the hook, or sleeps so that other
#: threads run between the hook and the library call. Which call that is,
#: is learnt by watching one close, not taken from the product. What is
#: reported is physical: the socket's inode among this process's
#: descriptors, and what the handle's ``dpy`` resolves to when libX11 is
#: asked.
_HOOKED = r'''
import contextlib, ctypes, gc, json, os, signal, socket, stat, sys, threading, time, traceback
from typing import List, Optional
from src.backends.linux import x11_native

{slow_handshake}

signal.signal(signal.SIGINT, signal.default_int_handler)
scenario = sys.argv[1]
x11, _ = x11_native._libs()
number = ctypes.CDLL("libX11.so.6").XConnectionNumber
number.argtypes, number.restype = [ctypes.c_void_p], ctypes.c_int
armed, report, calls, closing = [], {}, [], None

def hook(event, args):
    if event == "ctypes.call_function":
        calls.append(args[0])
        if args[0] == closing and armed:
            armed.pop()()

def interrupt():
    signal.raise_signal(signal.SIGINT)

def sockets():
    found = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            status = os.fstat(int(name))
        except OSError:
            continue
        if stat.S_ISSOCK(status.st_mode):
            found.add(status.st_ino)
    return found

def inode(conn):
    return os.fstat(number(conn.dpy)).st_ino

def inside_the_hook(interruption):
    return "hook" in [frame.name for frame in traceback.extract_tb(interruption.__traceback__)]

def release():
    sys.last_exc = sys.last_value = sys.last_traceback = None
    for _ in range(3):
        gc.collect()

def the_next_connection():
    conn = x11_native.NativeX()
    readable = conn.attributes(conn.root) is not None
    conn.close()
    return readable

sys.addaudithook(hook)
# The one foreign call a close makes is the call that closes.
learner = x11_native.NativeX()
del calls[:]
learner.close()
closing, = calls or [None]
del learner
before = sockets()

if scenario == "caller":
    conn = x11_native.NativeX()
    target = inode(conn)
    armed.append(interrupt)
    try:
        conn.close()
    except KeyboardInterrupt as interruption:
        report["interrupted_in_hook"] = inside_the_hook(interruption)
        del interruption
    report["open_after_interruption"] = target in sockets()
    report["named_after_interruption"] = bool(conn.dpy) and inode(conn) == target
    conn.close()
    report["open_after_retry"] = target in sockets()
    report["dpy_after_retry"] = conn.dpy
    conn.close()

elif scenario == "connect":
    seen = []
    def body():
        with x11_native.connect() as conn:
            seen.append(inode(conn))
            conn.attributes(conn.root)
            armed.append(interrupt)
    try:
        body()
    except KeyboardInterrupt as interruption:
        report["interrupted_in_hook"] = inside_the_hook(interruption)
        del interruption
    release()
    report["open_after_interruption"] = seen[0] in sockets()
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = seen[0] in sockets()

elif scenario == "settlement":
    dropped = x11_native.NativeX()
    target = inode(dropped)
    del dropped
    release()
    armed.append(interrupt)
    try:
        x11_native.NativeX().close()
    except KeyboardInterrupt as interruption:
        report["interrupted_in_hook"] = inside_the_hook(interruption)
        del interruption
    release()
    report["open_after_interruption"] = target in sockets()
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = target in sockets()

elif scenario == "constructor":
    # The first signal is pending across XOpenDisplay; the second is raised
    # in the hook of the close the failed constructor's cleanup makes.
    display = os.environ["DISPLAY"]
    relay = _SlowHandshake(display)
    os.environ["DISPLAY"] = relay.display
    armed.append(interrupt)
    try:
        x11_native.NativeX()
    except KeyboardInterrupt as interruption:
        first = interruption.__context__
        report["interrupted_in_hook"] = inside_the_hook(interruption)
        report["first_in_context"] = isinstance(first, KeyboardInterrupt) and not inside_the_hook(first)
        del interruption, first
    os.environ["DISPLAY"] = display
    report["opened_under_the_pending_signal"] = relay.requests_after_reply > 0
    release()
    opened = sockets() - before - {os.fstat(end.fileno()).st_ino for end in relay._sockets}
    report["open_after_interruption"] = len(opened)
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = len(opened & sockets())
    relay.close()

elif scenario == "closers":
    # One closer is interrupted in the hook; the others are held there
    # while it happens, then go on into the library.
    failures = []
    def action():
        if threading.current_thread() is threading.main_thread():
            interrupt()
        time.sleep(0.002)
    def close(conn, go):
        try:
            go.wait(10)
            conn.close()
        except BaseException as failure:
            failures.append(repr(failure))
    interrupted = left_open = 0
    for _ in range(int(sys.argv[2])):
        conn = x11_native.NativeX()
        target = inode(conn)
        go = threading.Barrier(3)
        others = [threading.Thread(target=close, args=(conn, go)) for _ in range(2)]
        armed.extend([action] * 3)
        for other in others:
            other.start()
        try:
            go.wait(10)
            conn.close()
        except KeyboardInterrupt:
            interrupted += 1
        for other in others:
            other.join(20)
        del armed[:]
        conn.close()
        left_open += target in sockets() or conn.dpy is not None
    report.update(interrupted=interrupted, left_open=left_open, failures=failures)

elif scenario == "pointer":
    conn = x11_native.NativeX()
    target = inode(conn)
    try:
        x11.XCloseDisplay(conn.dpy)
        report["refused"] = False
    except ctypes.ArgumentError:
        report["refused"] = True
    report["open_after_the_call"] = target in sockets()
    if report["open_after_the_call"]:  # else the display is gone: nothing more may touch it
        report["readable_after_the_call"] = conn.attributes(conn.root) is not None
        conn.close()

release()
report["settled"] = x11_native.settle_abandoned()
report["left"] = len(sockets() - before)
print(json.dumps(report))
'''


def _isolated(script: str, *arguments: str) -> Dict[str, object]:
    """Run ``script`` in a process of its own; its last line is its report."""
    package_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(x11_native.__file__)))))
    done = subprocess.run(
        [sys.executable, "-c", script, *arguments],
        env={**os.environ, "DISPLAY": _DISPLAY, "PYTHONPATH": package_parent},
        cwd=package_parent, capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, (done.returncode, done.stderr[-2000:])
    return json.loads(done.stdout.splitlines()[-1])


def _hooked(scenario: str, *arguments: str) -> Dict[str, object]:
    return _isolated(_HOOKED.replace("{slow_handshake}", inspect.getsource(_SlowHandshake)),
                     scenario, *arguments)


#: The interpreter must raise an audit event inside the ordinary ctypes call
#: for a hook to run there: CPython 3.14 does, 3.11 to 3.13 do not.
audited_calls = pytest.mark.skipif(
    sys.version_info < (3, 14),
    reason="CPython before 3.14 raises no ctypes.call_function event on the ordinary foreign call")


@audited_calls
def test_a_close_interrupted_inside_an_audit_hook_is_finished_by_its_retry(root):
    """The caller's ``close`` is interrupted on its way into libX11. The
    display is still open, the handle still names it, and the retry the
    contract allows closes it."""
    seen = _hooked("caller")
    assert seen["interrupted_in_hook"]
    assert seen["open_after_interruption"], "the interrupted call closed the display after all"
    assert seen["named_after_interruption"], "open, and the handle no longer names it"
    assert not seen["open_after_retry"] and seen["dpy_after_retry"] is None
    assert (seen["settled"], seen["left"]) == (0, 0)


@audited_calls
@pytest.mark.parametrize("scenario", ["connect", "settlement"])
def test_a_close_nobody_can_retry_interrupted_inside_an_audit_hook_is_settled_later(root, scenario):
    """The close is ``connect()``'s own, or a settlement's: no caller holds a
    handle to retry with. The display stays open and owned, and the next
    ordinary connection closes it."""
    seen = _hooked(scenario)
    assert seen["interrupted_in_hook"]
    assert seen["open_after_interruption"], "the interrupted call closed the display after all"
    assert seen["next_connection_readable"]
    assert not seen["open_after_next_connection"]
    assert (seen["settled"], seen["left"]) == (0, 0)


@audited_calls
def test_a_failed_constructor_whose_cleanup_is_interrupted_inside_an_audit_hook_is_settled_later(root):
    """Two real signals: one pending across ``XOpenDisplay``, one in the
    hook of the close its cleanup makes. The second escapes with the first
    in its context, and the display it opened is closed by the next
    connection."""
    seen = _hooked("constructor")
    assert seen["opened_under_the_pending_signal"]
    assert seen["interrupted_in_hook"] and seen["first_in_context"]
    assert seen["open_after_interruption"] == 1, "the interrupted cleanup closed the display after all"
    assert seen["next_connection_readable"]
    assert seen["open_after_next_connection"] == 0
    assert (seen["settled"], seen["left"]) == (0, 0)


@audited_calls
def test_closers_held_inside_an_audit_hook_close_the_display_once(root):
    """Three threads ask one connection to close; a hook holds each of them
    between the interpreter's audit and the library call, and interrupts one
    with a real signal. A display closed twice is a crash of that process."""
    seen = _hooked("closers", "60")
    assert seen["failures"] == []
    assert seen["interrupted"] == 60
    assert (seen["left_open"], seen["settled"], seen["left"]) == (0, 0, 0)


def test_the_library_close_cannot_be_called_on_a_pointer(root):
    """Only a display's own record can be closed: the pointer a caller reads
    from ``dpy`` closes nothing, so no path can close a connection someone
    else still holds by presenting a copy of its pointer."""
    seen = _hooked("pointer")
    assert seen["refused"]
    assert seen["open_after_the_call"] and seen["readable_after_the_call"]
    assert (seen["settled"], seen["left"]) == (0, 0)


# -- an allocation the interpreter cannot make ------------------


#: One refused allocation per process: ``set_nomemory(index, index + 1)`` makes
#: the interpreter's own allocator return NULL exactly once, for allocation
#: number ``index`` counted from the statement that arms it (0 is the next
#: one). It is armed by the last statement before the product call and
#: removed by the first one after it. What is reported is physical, as above.
_STARVED = r'''
import contextlib, ctypes, gc, json, os, stat, sys
import _testcapi
from src.backends.linux import x11_native

scenario, index = sys.argv[1], int(sys.argv[2])
stop = index + 1
arm, disarm = _testcapi.set_nomemory, _testcapi.remove_mem_hooks
x11, _ = x11_native._libs()
number = ctypes.CDLL("libX11.so.6").XConnectionNumber
number.argtypes, number.restype = [ctypes.c_void_p], ctypes.c_int
report, failure = {}, None

def sockets():
    found = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            status = os.fstat(int(name))
        except OSError:
            continue
        if stat.S_ISSOCK(status.st_mode):
            found.add(status.st_ino)
    return found

def inode(conn):
    return os.fstat(number(conn.dpy)).st_ino

def release(*exceptions):
    for exception in exceptions:
        while exception is not None:
            traceback = exception.__traceback__
            while traceback is not None:
                with contextlib.suppress(RuntimeError):
                    traceback.tb_frame.clear()
                traceback = traceback.tb_next
            exception.__traceback__ = None
            link, exception = exception, exception.__context__
            link.__context__ = None
    sys.last_exc = sys.last_value = sys.last_traceback = None
    for _ in range(3):
        gc.collect()

def the_next_connection():
    conn = x11_native.NativeX()
    readable = conn.attributes(conn.root) is not None
    conn.close()
    return readable

before = sockets()

if scenario == "caller":
    conn = x11_native.NativeX()
    target = inode(conn)
    try:
        arm(index, stop)
        conn.close()
        disarm()
    except BaseException as caught:
        disarm()
        failure = caught
    report["returned"] = failure is None
    release(failure)
    report["open_after_the_attempt"] = target in sockets()
    # Asked of libX11 only while the socket is provably open.
    report["named_after_the_attempt"] = (
        report["open_after_the_attempt"] and bool(conn.dpy) and inode(conn) == target)
    conn.close()
    report["open_after_retry"] = target in sockets()
    report["dpy_after_retry"] = conn.dpy

elif scenario == "settlement":
    dropped = x11_native.NativeX()
    target = inode(dropped)
    del dropped
    release()
    try:
        arm(index, stop)
        x11_native.settle_abandoned()
        disarm()
    except BaseException as caught:
        disarm()
        failure = caught
    report["returned"] = failure is None
    release(failure)
    report["open_after_the_attempt"] = target in sockets()
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = target in sockets()

elif scenario == "constructor":
    # The constructor fails after XOpenDisplay; the allocation is refused in
    # the cleanup that follows.
    first = KeyboardInterrupt("construction")
    real = x11.XDefaultRootWindow
    opened = set()
    def failing(_dpy):
        x11.XDefaultRootWindow = real
        opened.update(sockets() - before)
        arm(index, stop)
        raise first
    x11.XDefaultRootWindow = failing
    try:
        x11_native.NativeX()
        disarm()
    except BaseException as caught:
        disarm()
        failure = caught
    report["returned"] = failure is None
    release(failure, first)
    report["opened"] = len(opened)
    report["open_after_the_attempt"] = len(opened & sockets())
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = len(opened & sockets())

elif scenario == "acquisition":
    made = []
    try:
        arm(index, stop)
        made.append(x11_native.NativeX())
        disarm()
    except BaseException as caught:
        disarm()
        failure = caught
    report["returned"] = failure is None
    release(failure)
    opened = sockets() - before
    report["open_after_the_attempt"] = len(opened)
    if made:
        report["named_after_the_attempt"] = inode(made[0]) in opened
        made.pop().close()
    report["next_connection_readable"] = the_next_connection()
    report["open_after_next_connection"] = len(opened & sockets())

release()
report["settled"] = x11_native.settle_abandoned()
report["left"] = len(sockets() - before)
print(json.dumps(report))
'''

starvation = pytest.mark.skipif(
    importlib.util.find_spec("_testcapi") is None,
    reason="refusing one allocation needs CPython's _testcapi")


def _starved(scenario: str, count: int) -> List[Dict[str, object]]:
    """One process per refused allocation, numbers 0 to ``count - 1``."""
    return [_isolated(_STARVED, scenario, str(index)) for index in range(count)]


def _the_sweep_covered_the_step(seen: List[Dict[str, object]]) -> None:
    """Some attempt was stopped by its refused allocation, and the last
    index lies past the step: that attempt ran with nothing refused."""
    assert not all(each["returned"] for each in seen), "no refused allocation stopped the step"
    assert seen[-1]["returned"], "the sweep ended before the allocations of the step did"


@starvation
def test_a_close_refused_an_allocation_closes_the_display_or_still_owns_it(root):
    """A caller's ``close`` with each of its allocations refused in turn. It
    never returns with the display open; when it raises with the display
    open, the handle still names it and the retry closes it."""
    swept = _starved("caller", 8)
    for index, seen in enumerate(swept):
        if seen["returned"]:
            assert not seen["open_after_the_attempt"], f"{index}: close() returned, the display is open"
        elif seen["open_after_the_attempt"]:
            assert seen["named_after_the_attempt"], f"{index}: open, and the handle no longer names it"
        assert not seen["open_after_retry"] and seen["dpy_after_retry"] is None, index
        assert (seen["settled"], seen["left"]) == (0, 0), index
    _the_sweep_covered_the_step(swept)


@starvation
def test_a_settlement_refused_an_allocation_leaves_the_display_to_the_next_connection(root):
    """Nobody holds a handle to retry with: whatever the refused allocation
    did to the settlement, the next ordinary connection closes the display."""
    swept = _starved("settlement", 12)
    for index, seen in enumerate(swept):
        if seen["returned"]:
            assert not seen["open_after_the_attempt"], f"{index}: settled, and the display is open"
        assert seen["next_connection_readable"], index
        assert not seen["open_after_next_connection"], f"{index}: still open after the next connection"
        assert (seen["settled"], seen["left"]) == (0, 0), index
    _the_sweep_covered_the_step(swept)


@starvation
def test_a_failed_constructor_whose_cleanup_is_refused_an_allocation_is_settled_later(root):
    """The constructor failed with its display open, and its cleanup's close
    could not allocate: the display is closed there or by the next
    connection."""
    swept = _starved("constructor", 8)
    for index, seen in enumerate(swept):
        assert not seen["returned"], index  # the constructor's own failure always arrives
        assert seen["opened"] == 1, index
        assert seen["next_connection_readable"], index
        assert seen["open_after_next_connection"] == 0, f"{index}: still open after the next connection"
        assert (seen["settled"], seen["left"]) == (0, 0), index
    assert any(seen["open_after_the_attempt"] for seen in swept), \
        "no refused allocation stopped the cleanup's close"
    assert not swept[-1]["open_after_the_attempt"], "the sweep ended before the cleanup's allocations did"


@starvation
def test_a_construction_refused_an_allocation_leaves_no_socket_behind(root):
    """Acquisition, with each allocation of a whole construction refused in
    turn - those the interpreter makes on its way out of ``XOpenDisplay``
    among them. A display that was opened is held by its caller or is
    closed, there or by the next connection."""
    swept = _starved("acquisition", 96)
    for index, seen in enumerate(swept):
        if seen["returned"]:
            assert seen["open_after_the_attempt"] == 1 and seen["named_after_the_attempt"], index
        assert seen["next_connection_readable"], index
        assert seen["open_after_next_connection"] == 0, f"{index}: still open after the next connection"
        assert (seen["settled"], seen["left"]) == (0, 0), index
    _the_sweep_covered_the_step(swept)
