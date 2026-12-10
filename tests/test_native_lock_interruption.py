"""An interruption while ``x11_native`` takes one of its locks does not stop
the thread it interrupted (L-LOCK).

A ``with lock:`` can be stopped after the lock was acquired and before the
block that releases it is entered; the lock then stays held by a thread that
has left. A signal's ``KeyboardInterrupt`` is raised in the main thread, and
in the JSONL session, the MCP server and the one-shot commands the main
thread is the thread that reads the display: with a plain ``Lock`` its next
liveness read - or its next connection - waited on its own stranded lock
forever.

The locks are re-entrant now, and ``_xres()`` takes none once the library is
loaded (as ``_libs()`` already did), so the interrupted thread goes on. What
this does *not* claim: another thread still waits on a lock stranded by a
thread that is gone.

The interruption is raised at every bytecode boundary of the function in
turn (``sys.monitoring``); the watch runs over a model connection, as in
``test_anchor_watch_interruption.py``. No display is needed.
"""

from __future__ import annotations

import contextlib
import ctypes
import sys
import threading
from typing import Callable, List

import pytest

from src.backends.linux import x11_native

pytestmark = pytest.mark.skipif(
    not hasattr(sys, "monitoring"), reason="bytecode-boundary interruptions need sys.monitoring")

A = 0x200001
_TOOL = 4
_WAIT_S = 10.0


class _Xlib:
    def XSelectInput(self, *_arguments) -> int:
        return 1

    def XSync(self, *_arguments) -> int:
        return 1

    def XPending(self, *_arguments) -> int:
        return 0


class _Conn:
    def __init__(self) -> None:
        self.dpy: object = object()
        self.x11 = _Xlib()

    @contextlib.contextmanager
    def _trap(self):
        yield []

    def attributes(self, _window):
        return object()

    def close(self) -> None:
        self.dpy = None


@contextlib.contextmanager
def _instructions(code, callback):
    monitoring = sys.monitoring
    monitoring.use_tool_id(_TOOL, "x11-native-lock-interruptions")
    monitoring.register_callback(_TOOL, monitoring.events.INSTRUCTION, callback)
    monitoring.set_local_events(_TOOL, code, monitoring.events.INSTRUCTION)
    try:
        yield
    finally:
        monitoring.set_local_events(_TOOL, code, 0)
        monitoring.register_callback(_TOOL, monitoring.events.INSTRUCTION, None)
        monitoring.free_tool_id(_TOOL)


def _boundaries(code, scenario: Callable[[], object]) -> int:
    counted = [0]

    def boundary(_code, _where):
        counted[0] += 1

    with _instructions(code, boundary):
        scenario()
    return counted[0]


def _interrupted_at(code, index: int, scenario: Callable[[], object]) -> None:
    """Run ``scenario`` on this thread with a ``KeyboardInterrupt`` raised
    at its ``index``-th bytecode boundary inside ``code``."""
    left = [index]
    fired = [False]
    thread = threading.get_ident()

    def boundary(_code, _where):
        if fired[0] or threading.get_ident() != thread:
            return
        if left[0]:
            left[0] -= 1
            return
        fired[0] = True
        raise KeyboardInterrupt("at a bytecode boundary")

    try:
        with _instructions(code, boundary), contextlib.suppress(KeyboardInterrupt):
            scenario()
    finally:
        if sys.exception() is not None:  # a raise at a handler's last instruction
            clear = ctypes.pythonapi.PyErr_SetHandledException
            clear.argtypes, clear.restype = [ctypes.py_object], None
            clear(None)


def _stalled(code, make: Callable[[], object], first: Callable[[object], object],
             then: Callable[[object], object], lock_of: Callable[[object], object]) -> List[int]:
    """The boundaries of ``first`` at which an interruption leaves the same
    thread's ``then`` waiting. One worker thread makes every attempt, as one
    thread makes every call of a session; this thread only watches it."""
    total = _boundaries(code, lambda: first(make()))
    assert total
    stalled: List[int] = []
    reached = [threading.Event() for _ in range(total)]
    current: List[object] = [None]

    def work() -> None:
        for index in range(total):
            subject = current[0] = make()
            _interrupted_at(code, index, lambda: first(subject))
            then(subject)
            _drop(lock_of(subject))  # what an interruption left held, this thread gives back
            reached[index].set()

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    for index in range(total):
        if not reached[index].wait(_WAIT_S):
            stalled.append(index)
            with contextlib.suppress(RuntimeError):
                lock_of(current[0]).release()  # once; a plain lock: let the worker go on
            assert reached[index].wait(_WAIT_S), "the worker did not resume"
    worker.join(_WAIT_S)
    return stalled


def _drop(lock) -> None:
    """Release ``lock`` for as long as the calling thread may."""
    with contextlib.suppress(RuntimeError):
        while True:
            lock.release()


@pytest.fixture
def watch(monkeypatch) -> Callable[[], x11_native.AnchorWatch]:
    monkeypatch.setattr(x11_native, "NativeX", _Conn)

    def make() -> x11_native.AnchorWatch:
        made = x11_native.AnchorWatch()
        assert made.watch(A)
        return made

    return make


@pytest.mark.parametrize("method, call", [
    ("status", lambda w: w.status(A)),
    ("watch", lambda w: w.watch(A)),
    ("close", lambda w: w.close()),
])
def test_a_watch_interrupted_at_any_boundary_still_answers_the_thread_it_interrupted(watch, method, call):
    """After the interruption the same thread reads liveness again and
    closes the watch; neither waits on the watch's own lock."""
    code = getattr(x11_native.AnchorWatch, method).__code__
    stalled = _stalled(code, watch, call,
                       lambda w: (w.status(A), w.close()),
                       lambda w: w._lock)
    assert stalled == [], f"the interrupted thread then waited on the watch's lock: boundaries {stalled}"


@pytest.mark.parametrize("loaded", [True, False])
def test_the_resource_library_fetched_under_an_interruption_does_not_stall_its_thread(monkeypatch, loaded):
    """``_xres()`` runs on every ownership read. ``loaded``: the every-call
    path, which takes no lock; otherwise its first load, under the loader
    lock."""
    x11_native._xres()  # whatever it is on this host: a library, or absent
    if not loaded:
        def make() -> None:
            monkeypatch.setattr(x11_native, "_XRES", None)
    else:
        def make() -> None:
            return None
    stalled = _stalled(x11_native._xres.__code__, make,
                       lambda _none: x11_native._xres(),
                       lambda _none: x11_native._xres(),
                       lambda _none: x11_native._LIBS_LOCK)
    assert stalled == [], f"the interrupted thread then waited on the loader lock: boundaries {stalled}"
