"""Lock custody: an interruption never leaves a lock held that no frame will release.

CPython delivers an asynchronous exception - the ``KeyboardInterrupt`` of the
default ``SIGINT`` handler - only at the main thread's eval-breaker check
points: a Python function's ``RESUME``, a loop's ``JUMP_BACKWARD``, and right
after a call to C code returns.  ``with lock:`` therefore has a window no
handler covers.  The lock's builtin ``__enter__`` returns holding it, the
check that follows that ``CALL`` raises, and the ``with`` statement's
protected range - which begins at the next instruction - never calls
``__exit__``.  An explicit ``lock.acquire()`` followed by ``try:`` has the same
window.  Measured on CPython 3.14.4 with the GIL (``lock_strand_probe``): real
``SIGINT`` left a ``threading.Lock`` held after 212 of 887 interrupted
sections and a ``threading.RLock`` holding a level after 230 of 886, every
one at that ``CALL``.  A re-entrant lock only hides the strand from the
thread that holds it: the level stays counted, so every other thread waits
on it forever, and nothing ever releases it.

Custody decides every release in one C-level call whose only check point
comes after it has released:

* For a re-entrant lock the release is derived from the lock's own owner
  record.  Before the acquisition, the calling thread's recursion count is
  read (``depth``) and a one-shot C pipeline is built -
  ``deque(map(release, compress(repeat(lock, 1), map(gt,
  starmap(lock._recursion_count, ...), repeat(depth, 1)))), 0)`` - that
  releases one level exactly when this thread holds more than ``depth``.
  Whatever stops the acquisition, the lock itself says whether it was taken.
* A plain lock has no owner record, so its acquisition and the record of it
  are one C call - ``taken.extend(map(acquire, repeat(lock, 1)))`` - and the
  one-shot release releases iff ``taken`` records a success.  This relies on
  CPython's lock acquisition never raising after it acquired (it returns
  ``PyBool_FromLong`` once acquired; an interrupted wait acquires nothing).

``CustodyLock`` is a re-entrant lock whose ``__enter__`` releases, before it
raises, the level an interruption kept it from handing over, so a ``with``
statement over it is safe at every eval-breaker check point; its
``__exit__`` is the builtin release, which checks only after it has
released.  A Python trace function (a debugger's, a coverage tracer's)
moves real delivery: the handler runs at the tracer's own check point and
the ``KeyboardInterrupt`` surfaces in the traced frame at the instruction
being traced.  Three line starts of a ``with`` block are covered by no
handler - the ``return`` of ``__enter__`` after the acquisition, a ``try:``
opening directly inside the block (its ``NOP`` falls in a gap of CPython
3.14's exception table) and the block's exit line, where ``__exit__``'s
arguments are loaded before the call - so ``with`` leaves a level held
there under a line tracer as under the trace-hook model (measured by
``teardown_window_probe``).
``holding(lock, fn, ...)`` runs ``fn`` holding the lock and calls the release
inside the protected range and again in ``finally``: no single raise at
*any* instruction - the trace-hook model, which includes real delivery
under a tracer - leaves the lock held.  Every lock of this package that a
teardown holds (``stop()``, ``revoke()``, ``shutdown()``, dispatch
completion, and what they call) is taken through ``holding``; the dispatch
gates are the reserved finisher's handoff, acquired off the signal thread.
``with`` over a ``CustodyLock`` remains in operations that are no teardown
(claim, heartbeat, reset, lease release, admission and the reap an
operation's own outcome triggers, dispatch planning, reads), safe for
delivery at check points only.  Locks inside the standard library
(``Popen``'s waitpid lock, ``logging``'s) are outside this module's reach.
``holding_within`` is the bounded form (a try-lock when ``timeout`` is
``0``) for a lock a caller must never wait on forever.

This is a statement about holds, not about the protected state: an
interruption inside a section still stops the section where it lands, and
the section's own code decides what that leaves.

Not covered: free-threaded builds; a lock held across ``fork()``; Python code
a C call runs while it holds a lock (none here).  Plain ``threading.Lock``
cannot be subclassed, so a lock that must stay non-re-entrant (the
diagnostic journal's) is held through ``holding``/``holding_within`` only.
"""

from __future__ import annotations

import _thread
from collections import deque
from functools import partial
from itertools import compress, repeat, starmap
from operator import gt
from typing import Any, Callable, List, Tuple, TypeVar

__all__ = ["CustodyLock", "holding", "holding_within"]

_T = TypeVar("_T")

_RLOCK = _thread.RLock
_LOCK = _thread.LockType
_R_ACQUIRE = _RLOCK.acquire
_R_RELEASE = _RLOCK.release
_R_COUNT = _RLOCK._recursion_count
_L_ACQUIRE = _LOCK.acquire
_L_RELEASE = _LOCK.release
_deque = deque
_partial = partial
_compress = compress
_repeat = repeat
_starmap = starmap
_map = map
_iter = iter
_gt = gt


def _require_c_constituents() -> None:
    """Every link of a release decision is C code, so none of them is a check point.

    A Python function anywhere in a release chain would put a ``RESUME``
    between the decision and the release - the window this module closes.
    """
    for name, value in (
        ("deque", _deque), ("partial", _partial), ("compress", _compress), ("repeat", _repeat),
        ("starmap", _starmap), ("map", _map), ("iter", _iter), ("gt", _gt),
        ("RLock.acquire", _R_ACQUIRE), ("RLock.release", _R_RELEASE), ("RLock._recursion_count", _R_COUNT),
        ("lock.acquire", _L_ACQUIRE), ("lock.release", _L_RELEASE),
    ):
        if type(value).__name__ not in ("type", "builtin_function_or_method", "method_descriptor"):
            raise RuntimeError(f"lock custody constituent {name} is not C code: {value!r}")


_require_c_constituents()


def _level_release(lock: Any) -> Callable[[], Any]:
    """One C-level call releasing one level of ``lock`` iff this thread then holds more than it does now.

    Built before the acquisition, from the calling thread's current
    recursion count; one-shot - a second call releases nothing.
    """
    depth = _R_COUNT(lock)
    return _partial(_deque, _map(_R_RELEASE, _compress(
        _repeat(lock, 1), _map(_gt, _starmap(_partial(_R_COUNT, lock), _repeat((), 1)), _repeat(depth, 1)),
    )), 0)


def _recorded_release(lock: Any, taken: List[bool]) -> Callable[[], Any]:
    """One C-level call releasing plain ``lock`` once iff ``taken`` records its acquisition (one-shot)."""
    return _partial(_deque, _map(_L_RELEASE, _compress(_repeat(lock, 1), _iter(taken))), 0)


def _custody(lock: Any, taken: List[bool]) -> Tuple[Callable[..., bool], Callable[[], Any]]:
    """The builtin acquisition of ``lock`` and its one-shot release; any other kind of lock is refused."""
    if isinstance(lock, _RLOCK):
        return _R_ACQUIRE, _level_release(lock)
    if type(lock) is _LOCK:
        return _L_ACQUIRE, _recorded_release(lock, taken)
    raise TypeError(f"lock custody holds only builtin locks, not {type(lock).__name__}")


class CustodyLock(_RLOCK):  # type: ignore[misc]
    """A re-entrant lock no interruption can leave held: ``with`` over it is safe at every check point.

    ``__enter__`` releases the level an interruption kept it from handing
    over before it raises; one delivered while it waits takes nothing.
    ``__exit__`` is the builtin release.  Otherwise exactly
    ``threading.RLock``: the same owner, count and re-entrance semantics.
    """

    __slots__ = ()

    def __enter__(self) -> bool:
        release = _level_release(self)
        try:
            _R_ACQUIRE(self)
        except BaseException:
            release()
            raise
        return True


def holding(lock: Any, fn: Callable[..., _T], /, *args: Any, **kwargs: Any) -> _T:
    """``fn(*args, **kwargs)`` holding ``lock``; the hold is released exactly once, whatever interrupts.

    The release runs inside the protected range when ``fn`` returns, and
    again (a no-op once it ran) in ``finally``, so a raise before any
    instruction of this frame, or at any check point of ``fn``, never leaves
    the hold behind.  ``fn``'s exception propagates after the release.
    """
    taken: List[bool] = []
    acquire, release = _custody(lock, taken)
    try:
        taken.extend(_map(acquire, _repeat(lock, 1)))
        result = fn(*args, **kwargs)
        release()
    finally:
        release()
    return result


def holding_within(
    lock: Any, timeout: float, fn: Callable[..., _T], /, *args: Any, **kwargs: Any,
) -> Tuple[bool, _T | None]:
    """``holding`` with a bounded wait: ``(False, None)`` without calling ``fn`` when not acquired in time.

    ``timeout`` ``0`` is a try-lock.  Never waits longer than ``timeout``
    seconds for the lock; ``fn`` runs unbounded once it is held.
    """
    taken: List[bool] = []
    acquire, release = _custody(lock, taken)
    try:
        taken.extend(_map(acquire, _repeat(lock, 1), _repeat(True, 1), _repeat(timeout, 1)))
        if not taken[0]:
            return False, None
        result = fn(*args, **kwargs)
        release()
    finally:
        release()
    return True, result
