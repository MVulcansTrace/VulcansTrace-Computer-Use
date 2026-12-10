"""A teardown begun from a signal handler, on the very thread it interrupts.

``stop()`` and ``revoke()`` take the runtime's lifecycle lock to begin.  That lock is re-entrant, and CPython runs a
signal's Python handler on the main thread at that thread's next interpreter check point - so a handler that calls
``stop()`` while the main thread is inside a step the lock protects re-enters the lock and completes the whole
teardown in the middle of that step.  These helpers put a real ``SIGUSR1`` at a chosen point of such a step:

* ``TeardownFromAHandler`` installs the handler - it calls the runtime's real public teardown, once - and keeps what
  it observed and returned;
* ``signal_inside`` is a trace function that raises the signal at the *n*-th trace event (a call, a line, a return)
  inside calls of one function, so a sweep over *n* lands the handler at every such event of the step;
* ``signal_at`` is a profile function that raises it at one C call the step makes from bytecode - the nearest
  point before a write that a trace function cannot reach.

Each hook removes itself before it raises the signal, so the handler's teardown and everything after it run
unhooked.  Tests using them must run on the main thread (pytest's own), where handlers run.
"""

from __future__ import annotations

import signal
import sys
import threading
from typing import Any, Callable, Dict, Optional, Tuple

from src.workers.sandbox_birth import SandboxGate


def on_stack(frame: Any, name: str) -> bool:
    """Whether a function named ``name`` is executing on ``frame``'s stack."""
    while frame is not None:
        if frame.f_code.co_name == name:
            return True
        frame = frame.f_back
    return False


def gate_on_stack(frame: Any) -> Optional[SandboxGate]:
    """The gate whose method is executing on ``frame``'s stack, if any."""
    while frame is not None:
        candidate = frame.f_locals.get("self")
        if isinstance(candidate, SandboxGate):
            return candidate
        frame = frame.f_back
    return None


class TeardownFromAHandler:
    """A ``SIGUSR1`` handler that calls ``runtime``'s real ``stop()`` or ``revoke()`` once, where the signal lands.

    ``before()`` is called first and its value kept in ``saw`` (what the interrupted step had done so far);
    ``after()`` once the teardown returned (what a handler that reports its teardown goes on to do).  ``receipt`` is
    what the teardown returned; an exception it raised propagates into the interrupted code.
    """

    def __init__(self, runtime: Any, teardown: str, *, before: Optional[Callable[[], Any]] = None,
                 after: Optional[Callable[[], None]] = None) -> None:
        self._runtime, self._teardown, self._before, self._after = runtime, teardown, before, after
        self.ran = False
        self.thread: Optional[threading.Thread] = None
        self.saw: Any = None
        self.receipt: Any = None
        self._previous: Any = None

    def __enter__(self) -> "TeardownFromAHandler":
        self._previous = signal.signal(signal.SIGUSR1, self._handle)
        return self

    def __exit__(self, *_exc: Any) -> None:
        signal.signal(signal.SIGUSR1, self._previous)

    def _handle(self, _signum: int, _frame: Any) -> None:
        if self.ran:
            return
        self.ran = True
        self.thread = threading.current_thread()
        if self._before is not None:
            self.saw = self._before()
        self.receipt = getattr(self._runtime, self._teardown)()
        if self._after is not None:
            self._after()


def signal_inside(extent: str, index: int, *, depth: Optional[int] = None,
                  only: Optional[Tuple[str, ...]] = None) -> Tuple[Callable[..., Any], Dict[str, Any]]:
    """``(trace function, state)``: raise one ``SIGUSR1`` at the ``index``-th trace event inside calls of ``extent``.

    Events are counted in ``extent``'s own frame and in the frames it calls (``depth`` bounds how deep: 1 is the
    frame itself, 2 adds what it calls directly; ``None`` is everything; ``only`` keeps, of the frames it calls,
    those of the functions named).  ``state["delivered"]`` says whether the step had that many events; a run in
    which it stays false ran undisturbed, and ends a sweep.
    """
    state: Dict[str, Any] = {"events": 0, "level": 0, "delivered": False}

    def tick() -> None:
        if state["events"] == index:
            state["delivered"] = True
            sys.settrace(None)
            signal.raise_signal(signal.SIGUSR1)  # the handler runs here, before the traced instruction does
        state["events"] += 1

    def local(frame: Any, event: str, _arg: Any) -> Any:
        if state["delivered"]:
            return None
        tick()
        if event == "return":
            state["level"] -= 1
        return local

    def trace(frame: Any, _event: str, _arg: Any) -> Any:
        if state["delivered"] or (not state["level"] and frame.f_code.co_name != extent):
            return None
        if depth is not None and state["level"] >= depth:
            return None
        if only is not None and state["level"] and frame.f_code.co_name not in only:
            return None
        state["level"] += 1
        tick()
        return local

    return trace, state


def signal_at(match: Callable[[Any, Any], bool]) -> Tuple[Callable[..., Any], list]:
    """``(profile function, fired)``: raise one ``SIGUSR1`` at the first C call for which ``match(frame, callee)``.

    A profile function sees the C calls bytecode makes (``c_call``) before they run, which a trace function does
    not: this is the last point before a write made by a C function at which a handler can be made to run.
    ``fired`` receives the callee's name once.
    """
    fired: list = []

    def profile(frame: Any, event: str, arg: Any) -> None:
        if event == "c_call" and not fired and match(frame, arg):
            fired.append(getattr(arg, "__name__", repr(arg)))
            sys.setprofile(None)
            signal.raise_signal(signal.SIGUSR1)

    return profile, fired
