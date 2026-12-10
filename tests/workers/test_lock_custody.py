"""DP-10 lock custody: no interruption leaves a lock held that no frame will release.

``src/workers/lock_custody.py`` holds every lock of the worker teardown
paths.  These tests establish its guarantee against three kinds of
interruption, and each test says which it uses:

* **real SIGINT, contended handoff** - a holder thread keeps the lock while
  the main thread blocks acquiring it, then releases it and sends ``SIGINT``
  to the main thread with ``signal.pthread_kill``: the main thread wakes
  holding the lock with the signal pending at the check point that follows
  the acquisition - the window ``with lock:`` leaves open.  The handler is
  ``signal.default_int_handler``.  The same schedule is applied to a plain
  ``threading.Lock`` and ``threading.RLock`` as controls: they must strand,
  or the schedule proves nothing;
* **post-call model** - the builtin acquisition takes the lock, then the
  call raises (a raise the interpreter delivers right after a C call);
* **every-instruction model** - a trace hook raises once before each
  instruction of the named frames, which real delivery never does at a
  non-check-point instruction: a stronger model control, never evidence of
  signal delivery.
"""

from __future__ import annotations

import dis
import gc
import signal
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

import pytest

import src.workers.lock_custody as lock_custody_module
from src.workers.lock_custody import CustodyLock, holding, holding_within
from tests.workers.test_dp10_teardown import _free, _handoff, _held

_PRIMITIVE_FILE = lock_custody_module.__file__


def _with(lock: Any) -> Callable[[], None]:
    def section() -> None:
        with lock:
            pass
    return section


def _raise(exc: BaseException) -> None:
    raise exc


class TestRealSigint:
    TRIALS = 40

    def test_the_handoff_signal_strands_builtin_locks_and_never_a_custody_hold(self):
        """Real SIGINT, contended handoff.  Controls first: a plain and a re-entrant builtin lock, entered by
        ``with``, are left held when the signal is checked as the acquisition returns.  Then every custody
        form under the same schedule: never held afterwards, and the signal still propagates."""
        strands: Dict[str, int] = {}
        for name, factory in (("threading.Lock", threading.Lock), ("threading.RLock", threading.RLock)):
            strands[name] = 0
            for _ in range(self.TRIALS):
                lock = factory()
                _handoff(lock, _with(lock))
                if _held(lock):
                    strands[name] += 1
                    _free(lock)
        assert strands["threading.Lock"] > 0 and strands["threading.RLock"] > 0, (
            f"the schedule never reached the window, so it proves nothing: {strands}"
        )
        forms: Dict[str, Callable[[Any], Callable[[], Any]]] = {
            "with CustodyLock": _with,
            "holding(CustodyLock)": lambda lock: lambda: holding(lock, lambda: None),
            "holding_within(CustodyLock)": lambda lock: lambda: holding_within(lock, 30.0, lambda: None),
        }
        for name, form in forms.items():
            landings: List[Optional[str]] = []
            for _ in range(self.TRIALS):
                lock = CustodyLock()
                landings.append(_handoff(lock, form(lock)))
                assert not _held(lock), f"{name} left the lock held: {landings[-1]}"
                assert lock.acquire(False), "another acquisition is refused"
                lock.release()
            assert any(landings), f"no signal landed inside {name}: {landings}"

    def test_a_plain_lock_held_through_custody_is_never_stranded(self):
        """Real SIGINT, contended handoff, on a plain (non-re-entrant) lock held through ``holding`` and
        ``holding_within`` - the diagnostic journal's form."""
        for form in (
            lambda lock: lambda: holding(lock, lambda: None),
            lambda lock: lambda: holding_within(lock, 30.0, lambda: None),
        ):
            for _ in range(self.TRIALS):
                lock = threading.Lock()
                _handoff(lock, form(lock))
                assert not lock.locked()

    def test_a_waiting_thread_takes_the_lock_once_the_holder_is_interrupted(self):
        """Real SIGINT to the main thread while it holds a custody lock inside ``holding``: the section
        stops where the signal lands, the hold is released, and a thread waiting for the lock gets it."""
        lock = CustodyLock()
        entered = threading.Event()
        got: List[float] = []

        def waiter() -> None:
            entered.wait()
            started = time.monotonic()
            if lock.acquire(True, 10.0):
                got.append(time.monotonic() - started)
                lock.release()

        def section() -> None:
            entered.set()
            time.sleep(5.0)

        main = threading.main_thread().ident
        assert main is not None
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        thread = threading.Thread(target=waiter, daemon=True)
        timer = threading.Timer(0.2, signal.pthread_kill, (main, signal.SIGINT))
        try:
            thread.start()
            timer.start()
            with pytest.raises(KeyboardInterrupt):
                holding(lock, section)
        finally:
            timer.cancel()
            thread.join(10.0)
            signal.signal(signal.SIGINT, previous)
        assert got and got[0] < 5.0, "the waiter never got the lock an interrupted holder took"


class TestPostCallModel:
    def test_a_raise_right_after_the_builtin_acquisition_takes_nothing(self, monkeypatch):
        """Post-call model: the builtin acquisition takes the lock, then the call raises - the custody form
        releases exactly that level before the interruption propagates, for ``with``, ``holding`` and
        ``holding_within``; an enclosing level of the same thread is kept."""
        real = lock_custody_module._R_ACQUIRE
        caller = threading.get_ident()

        def acquire_then_raise(lock: Any, *args: Any) -> bool:
            took = real(lock, *args)
            if threading.get_ident() != caller:
                # ``_R_ACQUIRE`` is module-wide, and product threads reach it:
                # the sandbox lifetime janitor takes ``holding`` in its
                # ``_shutdown`` (``src/workers/sandbox_birth.py``). Injecting
                # the raise on that thread raised where nothing guards it, so
                # pytest reported PytestUnhandledThreadExceptionWarning while
                # this test passed - an instrument artefact, not a custody
                # result. Only the thread under test is interrupted.
                return took
            assert took
            raise KeyboardInterrupt("post-call model")

        forms: List[Callable[[Any], Callable[[], Any]]] = [
            _with,
            lambda lock: lambda: holding(lock, lambda: None),
            lambda lock: lambda: holding_within(lock, 1.0, lambda: None),
        ]
        monkeypatch.setattr(lock_custody_module, "_R_ACQUIRE", acquire_then_raise)
        for form in forms:
            lock = CustodyLock()
            with pytest.raises(KeyboardInterrupt):
                form(lock)()
            assert not _held(lock)
            outer = CustodyLock()
            assert real(outer)                         # an enclosing level this thread holds
            with pytest.raises(KeyboardInterrupt):
                form(outer)()
            assert _held(outer) == 1, "the enclosing level was released with the interrupted one"
            outer.release()


def _sweep(section: Callable[[], Any], functions: Set[str], files: Set[str], check: Callable[[str], None]) -> int:
    """Every-instruction model: count the named frames' instructions, then raise once before each.

    ``check(site)`` runs after every trial, outside the hook.  Returns how many
    instructions were swept.
    """
    counted = [0]

    def count(frame: Any, event: str, arg: Any) -> Any:
        if event == "opcode":
            counted[0] += 1
        return count

    def counting(frame: Any, event: str, arg: Any) -> Any:
        if frame.f_code.co_name in functions and frame.f_code.co_filename in files:
            frame.f_trace = count
            frame.f_trace_opcodes = True
            return count
        return None

    sys.settrace(counting)
    try:
        section()
    finally:
        sys.settrace(None)
    for target in range(1, counted[0] + 1):
        seen = [0]
        fired: List[str] = []

        def local(frame: Any, event: str, arg: Any) -> Any:
            if event == "opcode" and not fired:
                seen[0] += 1
                if seen[0] == target:
                    op = next(ins.opname for ins in dis.get_instructions(frame.f_code) if ins.offset == frame.f_lasti)
                    fired.append(f"{frame.f_code.co_name}:{frame.f_lasti}:{op}")
                    raise KeyboardInterrupt("every-instruction model")
            return local

        def call(frame: Any, event: str, arg: Any) -> Any:
            if frame.f_code.co_name in functions and frame.f_code.co_filename in files and not fired:
                frame.f_trace = local
                frame.f_trace_opcodes = True
                return local
            return None

        gc.collect()
        sys.settrace(call)
        try:
            section()
        except KeyboardInterrupt:
            pass
        finally:
            sys.settrace(None)
        assert fired, f"instruction {target} of {counted[0]} was never reached"
        check(fired[0])
    return counted[0]


class TestEveryInstructionModel:
    def test_holding_releases_its_hold_whatever_instruction_is_interrupted(self):
        """Every-instruction model over ``holding``/``holding_within`` and the section they call, on a
        custody lock and a plain lock: after every single raise the lock is free (the release ran exactly
        once), and an enclosing level the same thread holds survives every one."""
        here = __file__

        def body() -> int:
            value = 1
            return value + 1

        for lock in (CustodyLock(), threading.Lock()):
            def free_after(site: str, lock: Any = lock) -> None:
                assert not _held(lock), f"held after a raise at {site}"

            for call in (lambda: holding(lock, body), lambda: holding_within(lock, 5.0, body)):
                assert _sweep(call, {"holding", "holding_within", "body"}, {_PRIMITIVE_FILE, here}, free_after) > 20
            if isinstance(lock, CustodyLock):
                lock.acquire()                         # an enclosing level of this thread

                def outer_kept(site: str, lock: Any = lock) -> None:
                    assert _held(lock) == 1, f"the enclosing level was released by a raise at {site}"

                _sweep(lambda: holding(lock, body), {"holding", "body"}, {_PRIMITIVE_FILE, here}, outer_kept)
                lock.release()


class TestSemantics:
    def test_holding_runs_the_section_under_the_lock_and_returns_its_result(self):
        lock = CustodyLock()
        assert holding(lock, lambda a, b=0: (_held(lock), a + b), 2, b=3) == (1, 5)
        assert not _held(lock)
        with pytest.raises(ValueError, match="section failed"):
            holding(lock, _raise, ValueError("section failed"))
        assert not _held(lock)

    def test_nested_holds_release_only_their_own_level(self):
        lock = CustodyLock()
        with lock:
            assert holding(lock, lambda: holding(lock, lambda: _held(lock))) == 3
            assert _held(lock) == 1
        assert not _held(lock)

    def test_a_custody_lock_still_excludes_other_threads(self):
        lock = CustodyLock()
        seen: List[bool] = []
        with lock:
            thread = threading.Thread(target=lambda: seen.append(lock.acquire(True, 0.2)))
            thread.start()
            thread.join()
        assert seen == [False]

    def test_holding_within_gives_up_without_running_the_section(self):
        for lock in (CustodyLock(), threading.Lock()):
            ran: List[bool] = []
            blocker = threading.Thread(target=lambda: holding(lock, time.sleep, 0.5))
            blocker.start()
            time.sleep(0.05)
            started = time.monotonic()
            assert holding_within(lock, 0.1, ran.append, True) == (False, None)
            assert holding_within(lock, 0, ran.append, True) == (False, None)
            assert time.monotonic() - started < 0.4 and ran == []
            blocker.join()
            assert holding_within(lock, 0, ran.append, True) == (True, None) and ran == [True]
            assert not _held(lock)

    def test_only_builtin_locks_are_held(self):
        for not_a_builtin_lock in (object(), threading.Condition(), threading.Semaphore()):
            with pytest.raises(TypeError, match="only builtin locks"):
                holding(not_a_builtin_lock, lambda: None)
