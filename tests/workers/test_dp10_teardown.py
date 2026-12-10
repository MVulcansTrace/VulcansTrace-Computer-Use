"""An interruption never leaves a teardown lock held, and the next teardown always finishes.

Each test reproduces an earlier defect:

* a ``SIGINT`` checked as ``stop()``, ``revoke()``, the runtime registry,
  ``shutdown()``'s state or slot lock, or the diagnostic journal takes its
  lock left that lock held - the next ``stop()``/``shutdown()`` blocked
  forever on a plain lock, and every other thread on a re-entrant one;
* ``stop()`` interrupted between marking the runtime stopped and storing its
  receipt refused every later ``stop()`` ("already stopped") with the slot
  authority still held;
* a mark whose Python ``__exit__`` was interrupted at its ``RESUME``
  stayed set, and with a slot-lock level left held by the same thread every
  later ``shutdown()`` raised as if called from inside a claim;
* an evidence root whose close was uncertain was kept without a refusal:
  ``shutdown()`` returned as if the teardown were complete;
* ``SlotOwnership.acquire`` took an authority into no caller's custody.

``TestTeardownPaths`` reproduces
the teardown locks taken with ``with`` - the slot's
mark in ``_retire_installed`` and ``_resolve_obligation``, the authority's
lock in ``SlotOwnership.dir_fd``/``verify`` (``stop()`` asking about the
display socket) and the slot lock of ``run_payload``'s own completion.  An
interruption at the ``__enter__`` return, at a ``try:`` the exception table
leaves uncovered or at the block's exit line kept a level; another thread
then waited on it (holding the slot lock, or the runtime's command lock), and
the next ``shutdown()`` or ``stop()`` waited on that thread.  A real
``SIGINT`` reaches those lines under a Python line tracer (a debugger's, a
coverage tracer's).

Interruptions are named in every test: **real SIGINT** - either a
*contended handoff* (a holder thread releases the lock the main thread is
blocked on and signals it at once, so the signal is checked as the
acquisition returns), a *storm* (``_Storm``: random intervals, landings
recorded) or a *line tracer* that signals at one line event (the handler
runs at the tracer's own check point, so the ``KeyboardInterrupt``
surfaces in the traced frame at that line) - or a **model control**: a
trace hook raising before every instruction of the named frames
(``_Interruption``), a binding that raises right after its effect, or a
*modeled* close failure.  When a test finds a lock the main thread kept,
the instrument releases it before asserting, so a failure never deadlocks
the session that observed it.
"""

from __future__ import annotations

import dis
import errno
import itertools
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.runtime as runtime_module
import tests.workers.test_failed_admission as admission_tests
import tests.workers.test_supervisor as supervisor_tests
from src.workers.descriptor_custody import CustodyRoot
from src.workers.lock_custody import holding
from src.workers.runtime import WorkerRuntime
from src.workers.slot_identity import SlotIdentityRefused, SlotOwnership
from src.workers.supervisor import AdmissionDeadlineRefused, BoundedPayloadResult, Supervisor
from tests.workers.test_descriptor_custody import (
    _PRODUCT_FILES,
    _clear_stale_handled_exception,
    _fd_table,
    _Interruption,
    _interrupt_everywhere,
    _Storm,
    _stormed,
    fresh,  # noqa: F401 - fixture
)
from tests.workers.test_descriptor_custody_repair import (  # noqa: F401 - make_supervisor is a fixture
    _flock_probe,
    _lock_path,
    _log,
    make_supervisor,
)


# ── Instruments ───────────────────────────────────────────────────────────


def _held(lock: Any) -> int:
    """Levels the calling thread holds (re-entrant), or 1/0 for a plain lock."""
    counter = getattr(lock, "_recursion_count", None)
    return counter() if counter is not None else int(lock.locked())


def _free(lock: Any) -> int:
    """Release what the calling thread still holds of ``lock`` (the instrument's repair); returns the levels."""
    kept = 0
    while _held(lock):
        lock.release()
        kept += 1
    return kept


def _kept(*locks: Any) -> List[int]:
    """The levels the calling thread kept of each lock, each released by the instrument at once."""
    return [_free(lock) for lock in locks]


#: Code objects of this file's own signal handlers: a handler that raises puts
#: its own frame innermost in the traceback, and the landing site a test names
#: must be the interrupted frame, not the instrument's.
_INSTRUMENT_FRAMES: Set[Any] = set()


def _landing(exc: BaseException) -> str:
    tb = exc.__traceback__
    last = None
    while tb is not None:
        if tb.tb_frame.f_code not in _INSTRUMENT_FRAMES:
            last = tb
        tb = tb.tb_next
    assert last is not None
    code = last.tb_frame.f_code
    op = next((ins.opname for ins in dis.get_instructions(code) if ins.offset == last.tb_lasti), "?")
    return f"{code.co_name}:{op}"


#: Bound on every step of a real-signal instrument's handshake.  An instrument
#: that cannot complete its handshake must fail the test: blocking on a lock a
#: previous interruption kept is exactly what these tests exist to detect, and
#: an unbounded wait turns that detection into a hung lane.
_HANDSHAKE_SECONDS = 10.0


def _counting_handler(delivered: List[int]) -> Callable[[int, Any], None]:
    """A SIGINT handler that records its delivery and then raises, as ``default_int_handler`` does.

    Recording is what makes a delivery observable: ``pthread_kill`` returns
    long before the signal is handled, and the handler runs at the main
    thread's next check point - not necessarily inside the region that armed
    it.
    """

    def handler(signum: int, frame: Any) -> None:
        delivered.append(signum)
        raise KeyboardInterrupt

    _INSTRUMENT_FRAMES.add(handler.__code__)
    return handler


def _settle(landed: Optional[str], delivered: List[int], seconds: float = _HANDSHAKE_SECONDS) -> Optional[str]:
    """Deliver a SIGINT already sent to this thread here, inside the caller's guard.

    A real signal cannot escape into pytest's frames from here: an escaped
    ``KeyboardInterrupt`` aborts the whole session (exit 2, every later test
    unreached).
    """
    deadline = time.monotonic() + seconds
    while not delivered and time.monotonic() < deadline:
        try:
            time.sleep(0.001)  # a check point: a pending SIGINT is raised here
        except KeyboardInterrupt as exc:
            return landed or _landing(exc)
    return landed


def _handoff(lock: Any, section: Callable[[], Any], *, hold: float = 0.03) -> Optional[str]:
    """Real SIGINT, contended handoff: run ``section`` (which blocks on ``lock``) on the main thread.

    A holder thread takes ``lock``, waits until the main thread is about to
    run the section and then ``hold`` seconds more while the main thread
    blocks acquiring it, then releases it and sends ``SIGINT`` to the main
    thread at once (``signal.pthread_kill``): the main thread wakes holding
    the lock with the signal pending at the check point after the
    acquisition.  Returns where the ``KeyboardInterrupt`` landed, or ``None``
    when the section returned first (the signal then lands right after it).

    Every step of that handshake is bounded and every delivery is accounted
    for.  A holder that cannot take the lock gives up instead of waiting:
    left blocked, it would signal the main thread much later, in a later trial
    or test, where nothing guards it.  An unbounded wait here, or a delivery
    that surfaced outside the guarded window, hung or aborted the whole lane
    - an instrument defect that reported nothing about the product, so
    both now fail the test or land inside the guard.  The guard starts before
    the holder does: a main thread kept from running for longer than ``hold``
    was still inside ``Thread.start()`` when the holder's signal arrived, and
    that delivery - same frame, ``threading.py`` ``waiter.acquire()`` - aborted
    the session as well.  The holder therefore also waits for the main thread
    to reach the section before it starts its hold, and one guard runs from
    the start of the holder to the end of the settling: wherever in the
    handshake, the section or the settling the one signal this instrument
    sends is delivered, it lands in a guard.
    """
    assert threading.current_thread() is threading.main_thread()
    main = threading.main_thread().ident
    assert main is not None
    holding_event = threading.Event()
    signalled = threading.Event()
    entered = threading.Event()
    aborted = threading.Event()
    killed = threading.Event()
    delivered: List[int] = []

    def holder() -> None:
        if not lock.acquire(True, _HANDSHAKE_SECONDS):
            return                         # cannot take it: never arm a late signal
        try:
            holding_event.set()
            entered.wait(_HANDSHAKE_SECONDS)   # the main thread is at the section, not still starting us
            time.sleep(hold)
        finally:
            lock.release()
        if aborted.is_set():
            return
        signal.pthread_kill(main, signal.SIGINT)
        killed.set()
        signalled.set()

    handler = _counting_handler(delivered)
    previous = signal.signal(signal.SIGINT, handler)
    thread = threading.Thread(target=holder, daemon=True)
    landed: Optional[str] = None
    try:
        try:
            try:
                thread.start()
                assert holding_event.wait(_HANDSHAKE_SECONDS), (
                    f"the handoff could not take the lock within {_HANDSHAKE_SECONDS:g}s: "
                    "the section's lock was already held (a level an interruption kept)"
                )
                entered.set()
                section()
                assert signalled.wait(_HANDSHAKE_SECONDS), (
                    f"the handoff never signalled within {_HANDSHAKE_SECONDS:g}s"
                )
            except KeyboardInterrupt as exc:
                landed = _landing(exc)
            # The SIGINT is in flight by now: deliver it here, inside the guard.  A
            # delivery is due within a scheduling slice; the short bound keeps a
            # whole-file sweep from paying seconds where a product handler of its
            # own took the signal (nothing is left pending then, so nothing can
            # escape), and only an undelivered signal that our handler still owns
            # is a defect.
            landed = _settle(landed, delivered, seconds=0.5)
        except KeyboardInterrupt as exc:   # delivered between the two: before ``_settle``'s own guard
            landed = landed or _landing(exc)
        assert delivered or signal.getsignal(signal.SIGINT) is not handler, (
            "the handoff's SIGINT was never delivered while its handler was installed"
        )
    finally:
        aborted.set()
        entered.set()                      # a holder still waiting for the section goes on to release
        try:
            thread.join(_HANDSHAKE_SECONDS)
            if killed.is_set() and not delivered:
                _settle(landed, delivered, seconds=0.25)
        except BaseException:              # a delivery during teardown is still this instrument's
            pass
        signal.signal(signal.SIGINT, previous)
    return landed


def _handoff_kept(lock: Any, section: Callable[[], Any], *, hold: float = 0.03) -> Tuple[Optional[str], int]:
    """``_handoff``, then the levels of ``lock`` the main thread kept (released by the instrument)."""
    landed = _handoff(lock, section, hold=hold)
    return landed, _free(lock)


def _other_thread_takes(lock: Any, timeout: float = 2.0) -> bool:
    got: List[bool] = []

    def take() -> None:
        if lock.acquire(True, timeout):
            got.append(True)
            lock.release()

    thread = threading.Thread(target=take, daemon=True)
    thread.start()
    thread.join(timeout + 2.0)
    return bool(got)


def _in_thread(call: Callable[[], Any], timeout: float = 5.0) -> bool:
    """Whether ``call`` completes on another thread within ``timeout``."""
    done: List[bool] = []
    thread = threading.Thread(target=lambda: (call(), done.append(True)), daemon=True)
    thread.start()
    thread.join(timeout)
    return bool(done)


def _bounded(call: Callable[[], Any], seconds: float = 10.0) -> Any:
    """``call()`` on the main thread, failing the test (instead of hanging) if it blocks past ``seconds``.

    The timer's SIGINT is accounted for the same way the handoff's is: it can
    be fired between ``call()`` returning and the cancel, and a delivery that
    surfaced in pytest's frames would abort the session instead of this call.
    """
    main = threading.main_thread().ident
    assert main is not None
    fired: List[bool] = []
    delivered: List[int] = []

    def interrupt() -> None:
        fired.append(True)
        signal.pthread_kill(main, signal.SIGINT)

    previous = signal.signal(signal.SIGINT, _counting_handler(delivered))
    timer = threading.Timer(seconds, interrupt)
    timer.start()
    try:
        return call()
    except KeyboardInterrupt:
        if fired:
            pytest.fail(f"blocked for {seconds}s: a lock an interruption left held")
        raise
    finally:
        timer.cancel()
        if fired and not delivered:
            # The timer fired after ``call()`` returned: its signal is in flight.
            try:
                _settle(None, delivered, seconds=1.0)
            except BaseException:          # this delivery is the timer's, not a product's
                pass
        signal.signal(signal.SIGINT, previous)


def _standalone(fresh: Callable[[], Any]) -> WorkerRuntime:
    pool, _slot, spec = fresh()
    runtime = WorkerRuntime(spec, pool=pool, siblings=())
    runtime._require_ownership(create=True)
    runtime._surviving_xvfb_pids = lambda: []  # no host process was launched
    return runtime


def _finish_stop(runtime: WorkerRuntime) -> Optional[Any]:
    """The next ``stop()``: it finishes the teardown, or reports one that already finished."""
    try:
        return _bounded(runtime.stop)
    except RuntimeError as exc:
        assert "already stopped" in str(exc)
        assert "released" in runtime._reap_done, "a stop refused while its teardown was unfinished"
        return None


# ── WorkerRuntime ─────────────────────────────────────────────────────────


class TestRuntimeLocks:
    TRIALS = 8

    def test_a_signal_as_stop_takes_the_lifecycle_lock_never_strands_it(self, fresh):
        """Real SIGINT, contended handoff on the lifecycle lock as ``stop()`` takes it.  Candidate: the lock
        stayed held; the next ``stop()`` and a ``revoke()`` on another thread blocked; the authority stayed
        held.  Now: free, a ``revoke()`` on another thread finishes, the next ``stop()`` releases the slot."""
        landed = []
        for _ in range(self.TRIALS):
            runtime = _standalone(fresh)
            lifetime = _lock_path(runtime.ownership._lifetime_lock_fd)
            site, kept = _handoff_kept(runtime._lifecycle_lock, runtime.stop)
            landed.append(site)
            assert kept == 0, f"the lifecycle lock was left held (signal landed at {site})"
            assert _in_thread(lambda: runtime.revoke(timeout=0.1))
            _finish_stop(runtime)
            assert _flock_probe(lifetime) == "free"
        assert any(site and site.startswith("holding") for site in landed), landed

    def test_a_signal_as_revoke_takes_the_lifecycle_lock_never_strands_it(self, fresh):
        """Real SIGINT, contended handoff as ``revoke()`` takes the lifecycle lock."""
        for _ in range(self.TRIALS):
            runtime = _standalone(fresh)
            site, kept = _handoff_kept(runtime._lifecycle_lock, lambda: runtime.revoke(timeout=0.1))
            assert kept == 0, f"the lifecycle lock was left held (signal landed at {site})"
            _finish_stop(runtime)

    def test_a_signal_as_the_registry_lock_is_taken_never_strands_it(self, fresh):
        """Real SIGINT, contended handoff on the process-wide runtime registry lock.  Candidate: the plain
        lock stayed held and the next ``stop()`` blocked on it forever."""
        for _ in range(self.TRIALS):
            runtime = _standalone(fresh)
            site, kept = _handoff_kept(runtime_module._LIVE_RUNTIMES_LOCK, lambda: runtime._forget_if_quiet(force=True))
            assert kept == 0, f"the registry lock was left held (signal landed at {site})"
            _finish_stop(runtime)

    def test_a_stop_interrupted_as_it_begins_is_continued_by_the_next(self, fresh, monkeypatch):
        """Model control: the receipt's identity evidence is built, then the call raises.  Candidate: the
        runtime was marked stopped without a receipt, every later ``stop()`` refused "already stopped" and
        the slot authority stayed held.  Now the next ``stop()`` finishes the one teardown."""
        before = _fd_table()
        runtime = _standalone(fresh)
        lifetime = _lock_path(runtime.ownership._lifetime_lock_fd)
        real = WorkerRuntime._identity_evidence

        def then_interrupted(self: WorkerRuntime) -> Any:
            real(self)
            raise KeyboardInterrupt("model: right after the identity evidence")

        with monkeypatch.context() as patch:
            patch.setattr(WorkerRuntime, "_identity_evidence", then_interrupted)
            with pytest.raises(KeyboardInterrupt):
                runtime.stop()
        receipt = _bounded(runtime.stop)
        assert receipt.clean, receipt
        assert _flock_probe(lifetime) == "free"
        with pytest.raises(RuntimeError, match="already stopped"):
            runtime.stop()
        assert _fd_table() == before

    def test_stop_leaves_no_lock_held_whatever_instruction_is_interrupted(self, fresh):
        """Model control (trace-hook raises) at every sampled instruction of ``stop()``'s own frames, the
        keeper registry and the custody holds they take.  After every one: no lifecycle, registry or
        command lock held; the next ``stop()`` finishes (or reports the finished one) and releases the slot."""
        frames = {"stop", "_begin_stop", "_forget_if_quiet", "_release_owned", "_release_abandoned_custody",
                  "_drain_abandoned_custody", "close", "_release_held", "holding"}
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            before = _fd_table()
            runtime = _standalone(fresh)
            lifetime = _lock_path(runtime.ownership._lifetime_lock_fd)
            try:
                with interruption:
                    runtime.stop()
            except KeyboardInterrupt:
                reached.append(interruption.fired)
            _clear_stale_handled_exception(interruption.fired)
            kept = _kept(runtime._lifecycle_lock, runtime_module._LIVE_RUNTIMES_LOCK, runtime._command_lock)
            assert kept == [0, 0, 0], f"locks kept {kept} after a raise at {interruption.fired}"
            _finish_stop(runtime)
            assert _flock_probe(lifetime) == "free" and _fd_table() == before
            assert runtime not in runtime_module._LIVE_RUNTIMES

        _interrupt_everywhere(run, unit="opcode", within=frames, samples=120)
        sites = {site.split(":")[0] for site in reached if site}
        assert {"WorkerRuntime.stop", "WorkerRuntime._begin_stop", "holding"} <= sites, sorted(sites)


# ── Supervisor ────────────────────────────────────────────────────────────


class TestSupervisorLocks:
    TRIALS = 8

    def test_a_signal_as_shutdown_takes_the_state_lock_never_strands_it(self, make_supervisor):
        """Real SIGINT, contended handoff on the state lock as ``shutdown()`` sets its terminal flag.
        Candidate: the plain lock stayed held and the next ``shutdown()`` blocked forever."""
        for _ in range(self.TRIALS):
            sup = make_supervisor()
            supervisor_tests._claimed(sup)
            site, kept = _handoff_kept(sup._state_lock, sup.shutdown)
            assert kept == 0, f"the state lock was left held (signal landed at {site})"
            _bounded(sup.shutdown)
            assert sup._slot("slot-1").ownership is None and sup._evidence_root is None

    def test_a_signal_as_shutdown_takes_a_slot_lock_never_strands_it(self, make_supervisor):
        """Real SIGINT, contended handoff on a slot lock as ``shutdown()`` takes it.  Candidate: a level of
        the re-entrant lock stayed counted to the main thread, so every other thread waited on it."""
        for _ in range(self.TRIALS):
            sup = make_supervisor()
            supervisor_tests._claimed(sup)
            lock = sup._slot_locks["slot-1"]
            landed = _handoff(lock, sup.shutdown)
            reads_elsewhere = _in_thread(sup.slot_states, timeout=3.0)
            kept = _free(lock)
            assert kept == 0 and reads_elsewhere, f"slot level kept {kept} (signal landed at {landed})"
            _bounded(sup.shutdown)
            assert sup._slot("slot-1").ownership is None

    def test_shutdown_leaves_no_lock_or_mark_held_whatever_instruction_is_interrupted(self, make_supervisor):
        """Model control (trace-hook raises) at every sampled instruction of ``shutdown()``'s own frames and
        the holds they take.  After every one: no state, slot or mark lock held by the main thread, another
        thread can read the slot, and the next ``shutdown()`` finishes - releasing the slot's authority, or
        keeping it only for the cleanup an interrupted retirement left owed (an uncertain obligation: the
        fail-closed retention, never an authority kept with nothing owed)."""
        frames = {"shutdown", "_shutdown_slot", "_shutdown_straggler", "_shutdown_release",
                  "_evidence_root_released", "_is_closed", "holding"}
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            sup = make_supervisor()
            supervisor_tests._claimed(sup)
            try:
                with interruption:
                    sup.shutdown()
            except KeyboardInterrupt:
                reached.append(interruption.fired)
            _clear_stale_handled_exception(interruption.fired)
            kept = _kept(sup._state_lock, sup._slot_locks["slot-1"])
            assert kept == [0, 0], f"state/slot levels kept {kept} after a raise at {interruption.fired}"
            assert not sup._mark_locks["slot-1"]._is_owned(), f"a mark kept after a raise at {interruption.fired}"
            assert _in_thread(sup.slot_states)
            _bounded(sup.shutdown)
            slot = sup._slot("slot-1")
            assert sup._evidence_root is None
            assert slot.ownership is None or slot.outcomes.obligations, (
                f"an authority kept with nothing owed after a raise at {interruption.fired}"
            )

        _interrupt_everywhere(run, unit="opcode", within=frames, samples=150)
        sites = {site.split(":")[0] for site in reached if site}
        assert {"Supervisor.shutdown", "Supervisor._shutdown_slot", "Supervisor._shutdown_release",
                "holding"} <= sites, sorted(sites)

    def test_signals_during_claims_never_leave_a_mark_or_a_slot_level(self, make_supervisor):
        """Real SIGINT storm over claim/release cycles (landings recorded).  After every interruption the
        thread holds neither the slot's mark nor a level of its lock, and ``shutdown()`` finishes - never
        refused as if called from inside a claim."""
        sup = make_supervisor()
        deadline = time.monotonic() + 3.0
        kept: Dict[str, int] = {"slot": 0, "state": 0}
        with _Storm(seed=0xD10, name="claim-marks") as storm:
            while time.monotonic() < deadline:
                def cycle() -> None:
                    lease = supervisor_tests._claimed(sup)
                    sup.release(lease)

                _stormed(storm, cycle)
                slot_level, state_level = _kept(sup._slot_locks["slot-1"], sup._state_lock)
                kept["slot"] += slot_level
                kept["state"] += state_level
                assert not sup._mark_locks["slot-1"]._is_owned(), "a mark outlived its claim"
        storm.verdict()
        assert kept == {"slot": 0, "state": 0}, kept
        _bounded(sup.shutdown)

    def test_a_finishing_operation_is_never_kept_waiting_on_an_interrupted_slot_lock(self, make_supervisor):
        """Real SIGINT, contended handoff on the slot lock as the main thread reads the slot.  Candidate: the
        main thread kept a level, so a later dispatch was refused for a "caller-owned" slot lock and any
        finishing owner (another thread) would wait on that level forever.  Now the operation finishes and
        is counted out."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        site, kept = _handoff_kept(sup._slot_locks["slot-1"], sup.slot_states)
        assert kept == 0, f"a slot level was left held (signal landed at {site})"
        sentinel = _log("ran").parent / "sentinel"
        outcome = _bounded(lambda: sup.run_payload_bounded(
            lease, supervisor_tests._writer_argv(sentinel), timeout=30.0, log_path=_log("payload.log"),
        ), seconds=30.0)
        assert isinstance(outcome, BoundedPayloadResult) and outcome.returncode == 0, outcome
        deadline = time.monotonic() + 5.0
        while sup._slot("slot-1").operations and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sup._slot("slot-1").operations == 0

    def test_an_interrupted_journal_record_never_strands_the_journal(self, make_supervisor):
        """Real SIGINT, contended handoff on the diagnostic journal's plain lock as a record is ingested
        (the record is contained as lost, as before).  Candidate: the lock stayed held, every later record
        was lost and reading the journal failed after its five-second wait."""
        sup = make_supervisor()
        kept = 0
        for _ in range(self.TRIALS):
            recorder = sup._recorder("probe", "slot-1")
            kept += _handoff_kept(sup._journal._lock, lambda: recorder.absorb("probe", RuntimeError("probe")),
                                  hold=0.02)[1]
        assert kept == 0, "the journal lock was left held"
        started = time.monotonic()
        snapshot = sup._diagnostics()
        assert time.monotonic() - started < 1.0
        recorder = sup._recorder("probe", "slot-1")
        recorder.absorb("after", RuntimeError("after"))
        assert not recorder.lost and len(sup._diagnostics()["entries"]) == len(snapshot["entries"]) + 1

    def test_other_threads_keep_going_while_shutdown_is_interrupted_again_and_again(self, make_supervisor):
        """Concurrent owners under a real SIGINT storm (landings recorded), over fresh supervisors for three
        seconds: reader threads take every slot and state lock in a loop while the main thread's
        ``shutdown()`` is interrupted and re-entered until one call finishes.  Every reader then finishes, no
        lock is left held, and each authority is released or kept only for an owed cleanup."""
        deadline = time.monotonic() + 3.0
        supervisors = 0
        with _Storm(seed=0x5D10, name="shutdown-concurrent") as storm:
            while time.monotonic() < deadline:
                storm.disarm()
                sup = make_supervisor(("slot-1", "slot-2"))
                supervisor_tests._claimed(sup, "slot-1")
                supervisor_tests._claimed(sup, "slot-2")
                stop = threading.Event()
                rounds: List[int] = [0, 0]

                def reader(index: int, sup: Supervisor = sup, stop: threading.Event = stop,
                           rounds: List[int] = rounds) -> None:
                    while not stop.is_set():
                        sup.slot_states()
                        sup.outcome_load(f"slot-{index + 1}")
                        sup._is_closed()
                        rounds[index] += 1

                readers = [threading.Thread(target=reader, args=(index,), daemon=True) for index in range(2)]
                for thread in readers:
                    thread.start()
                completed: List[bool] = []

                def shut(sup: Supervisor = sup, completed: List[bool] = completed) -> None:
                    sup.shutdown()
                    completed.append(True)

                for _ in range(1000):
                    _stormed(storm, shut)
                    if completed:
                        break
                kept = _kept(sup._state_lock, *sup._slot_locks.values())
                stop.set()
                for thread in readers:
                    thread.join(10.0)
                supervisors += 1
                assert kept == [0, 0, 0], f"levels the main thread kept: {kept}"
                assert completed, "no shutdown() finished"
                assert not any(thread.is_alive() for thread in readers), rounds
                for lock in (sup._state_lock, *sup._slot_locks.values()):
                    assert _other_thread_takes(lock)
                assert not any(mark._is_owned() for mark in sup._mark_locks.values())
                for slot in sup._slots.values():
                    assert slot.ownership is None or slot.outcomes.obligations
                assert sup._evidence_root is None
        storm.verdict()
        assert storm.interrupted > supervisors, "shutdown was not interrupted again and again"


# ── Custody ownership ─────────────────────────────────────────────────────


class TestCustodyOwnership:
    def test_shutdown_refuses_while_the_evidence_root_release_is_uncertain(self, make_supervisor, monkeypatch):
        """Modeled: the evidence root directory's close reports EIO after releasing nothing.  Candidate:
        ``shutdown()`` returned its receipts as if the teardown were complete.  Now every ``shutdown()``
        refuses, naming the descriptor; the root is kept and its number is never attempted again; every
        other release (the slot's authority) is done."""
        sup = make_supervisor()
        supervisor_tests._claimed(sup)
        evidence = sup._evidence_root
        assert evidence is not None
        root_fd = evidence.root.fd
        real_close = custody_module._close
        attempts: List[int] = []

        def eio_for_the_root(fd: int) -> None:
            if fd == root_fd:
                attempts.append(fd)
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            real_close(fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(custody_module, "_close", eio_for_the_root)
                for _ in range(2):
                    with pytest.raises(SlotIdentityRefused, match="evidence root release incomplete") as refused:
                        sup.shutdown()
                    assert f"fd {root_fd}" in str(refused.value)
                    assert sup._evidence_root is evidence, "an uncertain root is kept, never dropped"
            assert attempts == [root_fd], "an uncertain number is never attempted again"
            assert sup._slot("slot-1").ownership is None, "every other release was still done"
        finally:
            os.close(root_fd)  # the instrument knows the modeled close released nothing

    def test_an_authority_is_acquired_only_into_a_custody_root(self, fresh):
        """An acquisition that never returns leaves what it took accountable to its caller's root, so the
        caller must name one: without it there would be nothing to reach those descriptors."""
        pool, _slot, spec = fresh()
        with pytest.raises(TypeError):
            SlotOwnership.acquire(spec, pool=pool, create=True)  # type: ignore[call-arg]
        with pytest.raises(TypeError, match="custody"):
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=None)  # type: ignore[arg-type]
        root = CustodyRoot("caller")
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
        try:
            assert owner.custody.parent is root
        finally:
            owner.close()
        assert root.drain() == [] and not root.unsettled()


# ── Teardown paths: every lock a teardown takes ───────────────────────────
#
# The paths that previously took a lock with ``with``: shutdown's retirement of the installed runtime and its
# resolution of a pending obligation (the slot's mark), stop()'s question about the display socket (the
# authority's lock) and run_payload's own completion (the slot lock, then the drain's mark).  Each path is
# swept by the model control at every instruction and by real SIGINT under a line tracer at every line.


_LOCK_FRAMES = frozenset({"holding", "__enter__", "_level_release"})


def _path_scope(entries: Set[str], body: Set[str] = frozenset()) -> Callable[[Any], bool]:
    """One teardown path's frames: its entries, and lock and body frames only beneath an entry.

    A claim's or an admission's own ``with`` is never counted - only what the path itself takes.
    """
    beneath = set(body) | _LOCK_FRAMES

    def in_scope(frame: Any) -> bool:
        name = frame.f_code.co_name
        if name in entries:
            return True
        if name not in beneath:
            return False
        walker = frame.f_back
        while walker is not None:
            if walker.f_code.co_filename in _PRODUCT_FILES and walker.f_code.co_name in entries:
                return True
            walker = walker.f_back
        return False

    return in_scope


class _Armed:
    """``sys.settrace(tracer)`` for the duration: a line tracer armed the way ``_Interruption`` arms itself."""

    def __init__(self, tracer: Callable[..., Any]) -> None:
        self.tracer = tracer

    def __enter__(self) -> "_Armed":
        sys.settrace(self.tracer)
        return self

    def __exit__(self, *exc: Any) -> None:
        sys.settrace(None)


def _line_tracer(
    scope: Callable[[Any], bool], target: int, counts: Optional[Callable[[Any], bool]] = None,
) -> Tuple[Callable[..., Any], List[str], List[int]]:
    """A Python line tracer over ``scope`` - what a debugger or a coverage tracer installs - that sends a real
    ``SIGINT`` to the main thread at its ``target``-th counted line event (``0``: it only counts).

    ``signal.default_int_handler`` runs at the tracer's own next check point, the return of
    ``pthread_kill``, so the ``KeyboardInterrupt`` surfaces in the traced frame at that line: real delivery
    at a line start, which no ``with`` block's handler covers at its ``__enter__`` return, at a ``try:``
    opening inside it or at its exit line.
    """
    main = threading.main_thread().ident
    assert main is not None
    seen = [0]
    sent: List[str] = []

    def local(frame: Any, event: str, arg: Any) -> Any:
        if event == "line" and not sent and (counts is None or counts(frame)):
            seen[0] += 1
            if seen[0] == target:
                sent.append(f"{frame.f_code.co_qualname}:{frame.f_lineno}")
                signal.pthread_kill(main, signal.SIGINT)
        return local

    def call(frame: Any, event: str, arg: Any) -> Any:
        if not sent and frame.f_code.co_filename in _PRODUCT_FILES and scope(frame):
            return local
        return None

    return call, sent, seen


def _signal_at_every_line(
    run: Callable[[Any, Callable[[], Optional[str]]], None], scope: Callable[[Any], bool],
    counts: Optional[Callable[[Any], bool]] = None,
) -> List[str]:
    """Real SIGINT under a line tracer at every line event of ``scope`` in turn (every one, never sampled).

    ``run(arm, site)`` is one trial: it runs the teardown under ``arm``, lets out the ``KeyboardInterrupt``
    and judges what is left; ``site()`` names the signalled line.
    """
    tracer, sent, seen = _line_tracer(scope, 0, counts)
    run(_Armed(tracer), lambda: None)
    total = seen[0]
    assert total > 0, "the path ran no line in scope"
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    signalled: List[str] = []
    try:
        for target in range(1, total + 1):
            tracer, sent, _ = _line_tracer(scope, target, counts)
            run(_Armed(tracer), lambda sent=sent: sent[0] if sent else None)
            _clear_stale_handled_exception(sent[0] if sent else None)
            signalled.append(sent[0] if sent else "?")
    finally:
        signal.signal(signal.SIGINT, previous)
    return signalled


def _supervisor_recovers(
    sup: Supervisor, site: Optional[str], *, elsewhere: Optional[Callable[[], Any]] = None,
) -> None:
    """After a teardown interrupted on this thread: no level of the state lock, the slot lock or the mark is
    left; another thread's ordinary call on the slot finishes; the next ``shutdown()`` finishes; and the
    slot's authority is released - or kept only for an owed cleanup or a counted operation, a competitor
    being refused exactly while it is kept."""
    kept = _kept(sup._state_lock, sup._slot_locks["slot-1"], sup._mark_locks["slot-1"])
    assert kept == [0, 0, 0], f"state/slot/mark levels kept {kept} after an interruption at {site}"
    assert _in_thread(elsewhere or (lambda: sup.claim("slot-1"))), f"another thread blocked after {site}"
    _bounded(sup.shutdown)
    slot = sup._slot("slot-1")
    assert slot.ownership is None or slot.outcomes.obligations or slot.operations, (
        f"an authority kept with nothing owed after {site}"
    )
    assert admission_tests._competitor_refused(slot.spec) == (slot.ownership is not None), site


def _torn_down_once(fake: Any, site: Optional[str]) -> None:
    """The runtime was stopped at most once and was torn down: by its stop or - a stop interrupted after its
    claim - by the forced revocation that replaces it (``_retire_exact``; it is never stopped again)."""
    assert fake.stop_count <= 1, f"the runtime was stopped {fake.stop_count} times ({site})"
    assert fake.stop_count or fake.revoke_count, f"the runtime was never stopped or revoked ({site})"


class _Busy:
    """A supervisor whose busy runtime a deadline-refused claim detached to a pending obligation (OR-1)."""

    def __init__(self, sup: Supervisor, fake: Any, runner: threading.Thread) -> None:
        self.sup, self.fake, self.runner = sup, fake, runner

    def finish_operation(self) -> None:
        """The payload returns: the operation's own count-out (its thread) drains the obligation if still owed."""
        self.fake.go.set()
        self.runner.join(30.0)


@pytest.fixture
def make_busy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], _Busy]]:
    """``_Busy`` supervisors, one owned pool each; shut down (and their retention released) afterwards."""
    counter = itertools.count()
    built: List[_Busy] = []

    def build() -> _Busy:
        pool = tmp_path / f"b{next(counter)}" / "pool"
        pool.mkdir(parents=True)
        monkeypatch.setattr(supervisor_tests, "_POOL", pool)
        sup, clock, created, _ = admission_tests._sup(admission_tests._Blocking)
        supervisor_tests._OWNED_SUPERVISORS.remove(sup)
        clock.advance(1.7e9)
        lease = supervisor_tests._claimed(sup)
        box: Dict[str, Any] = {}
        runner = admission_tests._in_thread(lambda: sup.run_payload(lease, ["probe"], timeout=5.0), box, "run")
        assert created[0].entered.wait(5.0)
        assert sup.release(lease)
        with pytest.raises(AdmissionDeadlineRefused):
            sup.claim("slot-1", ttl=1e-300)
        busy = _Busy(sup, created[0], runner)
        built.append(busy)
        return busy

    try:
        yield build
    finally:
        for busy in built:
            busy.fake.go.set()
            busy.runner.join(10.0)
            try:
                busy.sup.shutdown()
            except BaseException:  # noqa: BLE001 - a test that expected a refusal already asserted it
                pass
            supervisor_tests._release_retained(busy.sup)


class _Returning(admission_tests._Blocking):
    """A blocking envelope that notes its payload returned: ``run_payload``'s own completion starts there."""

    def __init__(self, spec: Any) -> None:
        super().__init__(spec)
        self.returned = False

    def run(self, argv: Any, *, timeout: float, extra_env: Any = None) -> Any:
        try:
            return super().run(argv, timeout=timeout, extra_env=extra_env)
        finally:
            self.returned = True


class _Dispatch:
    """A claimed slot whose payload, run on the calling thread, another thread detaches to a pending
    obligation while it runs (OR-1): its completion counts it out and drains that obligation."""

    def __init__(self, sup: Supervisor, fake: _Returning, lease: Any, detach: threading.Thread) -> None:
        self.sup, self.fake, self.lease, self.detach = sup, fake, lease, detach


@pytest.fixture
def make_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], _Dispatch]]:
    """``_Dispatch`` cases, one owned pool each; shut down (and their retention released) afterwards."""
    counter = itertools.count()
    built: List[_Dispatch] = []

    def build() -> _Dispatch:
        pool = tmp_path / f"d{next(counter)}" / "pool"
        pool.mkdir(parents=True)
        monkeypatch.setattr(supervisor_tests, "_POOL", pool)
        sup, clock, created, _ = admission_tests._sup(_Returning)
        supervisor_tests._OWNED_SUPERVISORS.remove(sup)
        clock.advance(1.7e9)
        lease = supervisor_tests._claimed(sup)
        fake = created[0]

        def detach() -> None:
            if fake.entered.wait(10.0):
                sup.release(lease)
                try:
                    sup.claim("slot-1", ttl=1e-300)
                except AdmissionDeadlineRefused:
                    pass
                fake.go.set()

        dispatch = _Dispatch(sup, fake, lease, threading.Thread(target=detach, daemon=True))
        built.append(dispatch)
        return dispatch

    try:
        yield build
    finally:
        for dispatch in built:
            dispatch.fake.go.set()
            if dispatch.detach.ident is not None:
                dispatch.detach.join(10.0)
            try:
                dispatch.sup.shutdown()
            except BaseException:  # noqa: BLE001
                pass
            supervisor_tests._release_retained(dispatch.sup)


def _socket_runtime(fresh: Callable[[], Any]) -> WorkerRuntime:
    """A standalone runtime with a display socket and a recorded Xvfb survivor: under a survivor the socket
    is not unlinked, so ``stop()`` asks its authority whether the socket is still there (``dir_fd``)."""
    runtime = _standalone(fresh)
    runtime._surviving_xvfb_pids = lambda: [999_999]   # no pgrep: a recorded survivor, never signalled
    runtime._display_socket = Path(runtime._spec.xdg_roots["runtime_dir"]) / "x11" / "X187"
    return runtime


def _asks_authority(runtime: WorkerRuntime, authority: SlotOwnership) -> Callable[[], None]:
    """Another thread asking the authority under the command lock, as a dispatch's planning does."""
    def ask() -> None:
        try:
            holding(runtime._command_lock, authority.verify)
        except SlotIdentityRefused:
            pass                                       # a closed authority refuses: an answer, not a wait
    return ask


_Case = Tuple[Callable[[Any], bool], Optional[Callable[[Any], bool]], Callable[[Any, Callable[[], Optional[str]]], None]]


def _retire_case(make_supervisor: Callable[..., Supervisor]) -> _Case:
    """``shutdown()`` retiring the slot's installed runtime: ``_retire_owed`` -> ``_retire_installed``."""
    scope = _path_scope({"_retire_owed", "_retire_installed", "_retire_installed_held"})

    def run(arm: Any, site: Callable[[], Optional[str]]) -> None:
        sup = make_supervisor()
        supervisor_tests._claimed(sup)
        try:
            with arm:
                sup.shutdown()
        except KeyboardInterrupt:
            pass
        _clear_stale_handled_exception(site())
        _supervisor_recovers(sup, site())

    return scope, None, run


def _resolve_case(make_busy: Callable[[], _Busy]) -> _Case:
    """``shutdown()`` resolving a pending obligation: ``_resolve_obligation`` (its runtime stopped at most once)."""
    scope = _path_scope({"_resolve_obligation", "_resolve_obligation_held"})

    def run(arm: Any, site: Callable[[], Optional[str]]) -> None:
        busy = make_busy()
        try:
            with arm:
                busy.sup.shutdown()
        except KeyboardInterrupt:
            pass
        _clear_stale_handled_exception(site())
        _supervisor_recovers(busy.sup, site(), elsewhere=busy.finish_operation)
        assert not busy.runner.is_alive(), f"the finishing operation still waits after {site()}"
        _torn_down_once(busy.fake, site())
        pending = [o for o in busy.sup._slot("slot-1").outcomes.obligations.values() if o.state == "pending"]
        assert not pending, f"an obligation still pending after {site()}"

    return scope, None, run


def _socket_case(fresh: Callable[[], Any]) -> _Case:
    """``stop()`` asking its authority about the display socket: ``_display_socket_exists`` -> ``dir_fd``
    -> ``verify``, each under the authority's lock."""
    scope = _path_scope({"_display_socket_exists"}, {"dir_fd", "_dir_fd_held", "verify", "_verify_held"})

    def run(arm: Any, site: Callable[[], Optional[str]]) -> None:
        before = _fd_table()
        runtime = _socket_runtime(fresh)
        authority = runtime.ownership
        assert authority is not None
        lifetime = _lock_path(authority._lifetime_lock_fd)
        try:
            with arm:
                runtime.stop()
        except KeyboardInterrupt:
            pass
        _clear_stale_handled_exception(site())
        kept = _kept(authority._lock, runtime._lifecycle_lock, runtime._command_lock,
                     runtime_module._LIVE_RUNTIMES_LOCK)
        assert kept == [0, 0, 0, 0], f"authority/lifecycle/command/registry levels kept {kept} after {site()}"
        assert _in_thread(_asks_authority(runtime, authority)), f"a dispatch asking the authority blocked ({site()})"
        _finish_stop(runtime)
        assert _flock_probe(lifetime) == "free", f"the slot authority is still held after {site()}"
        assert _fd_table() == before, f"descriptors differ after {site()}"

    return scope, None, run


def _countout_case(make_dispatch: Callable[[], _Dispatch]) -> _Case:
    """``run_payload``'s own completion: count-out, the drain of the pending obligation, the authority."""
    current: List[Optional[_Dispatch]] = [None]
    scope = _path_scope(
        {"run_payload"},
        {"_run_counted", "_finish_payload_held", "_drain", "_resolve_obligation", "_resolve_obligation_held"},
    )

    def counts(frame: Any) -> bool:
        """Only the completion: what runs once the payload returned (never the admission's own ``with``)."""
        return current[0] is not None and current[0].fake.returned

    def run(arm: Any, site: Callable[[], Optional[str]]) -> None:
        dispatch = make_dispatch()
        current[0] = dispatch
        dispatch.detach.start()
        try:
            with arm:
                dispatch.sup.run_payload(dispatch.lease, ["probe"], timeout=5.0)
        except KeyboardInterrupt:
            pass
        dispatch.detach.join(10.0)
        _clear_stale_handled_exception(site())
        _supervisor_recovers(dispatch.sup, site(), elsewhere=dispatch.sup.slot_states)
        _torn_down_once(dispatch.fake, site())

    return scope, counts, run


class TestTeardownPaths:
    """The teardown locks that used to be taken with ``with`` (module docstring): no interruption keeps one.

    The count-out of ``run_payload``'s completion is no hold any more:
    it is the operation token's discard, made before the slot lock is waited for
    (``test_rsignal_accounting.py``); what these tests keep asserting there is that no level is left.
    """

    def test_shutdown_retirement_leaves_no_mark_whatever_instruction_is_interrupted(self, make_supervisor):
        """Model control (trace-hook raises) at every sampled instruction of shutdown's retirement of the
        installed runtime: ``_retire_owed``, ``_retire_installed`` and the holds beneath them.  Earlier the
        ``__enter__`` return, the ``with`` exit and a ``try:`` the exception table leaves uncovered kept a
        level of the mark - another thread's claim then waited on it holding the slot lock, and the next
        ``shutdown()`` waited on that thread.  Now nothing is kept, another thread's claim is refused at once,
        the next ``shutdown()`` finishes, and the authority is released or kept only for an owed cleanup."""
        scope, counts, run = _retire_case(make_supervisor)
        fired = _interrupt_everywhere(lambda i: run(i, lambda: i.fired), unit="opcode", scope=scope, counts=counts)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor._retire_installed", "holding"} <= sites, sorted(sites)

    def test_obligation_resolution_leaves_no_mark_whatever_instruction_is_interrupted(self, make_busy):
        """Model control at every sampled instruction of shutdown's resolution of a pending obligation (a
        busy runtime detached by a deadline-refused claim, its payload still running).  Earlier a level of
        the mark kept here made the finishing operation's own drain wait on it holding the slot lock.  Now the
        operation finishes, the next ``shutdown()`` finishes, the runtime is torn down and stopped at most
        once, and nothing stays pending."""
        scope, counts, run = _resolve_case(make_busy)
        fired = _interrupt_everywhere(lambda i: run(i, lambda: i.fired), unit="opcode", scope=scope, counts=counts)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor._resolve_obligation", "holding"} <= sites, sorted(sites)

    def test_stop_asks_its_authority_with_no_level_left_whatever_instruction_is_interrupted(self, fresh):
        """Model control at every sampled instruction of ``stop()``'s question about the display socket (a
        recorded Xvfb survivor keeps the socket, so the authority is asked: ``dir_fd`` -> ``verify``).
        A level of the authority's lock kept here made another thread asking the authority - a
        dispatch planning under the command lock - wait forever.  Now nothing is kept, that thread is
        answered, the next ``stop()`` finishes and releases the authority, and no descriptor is left."""
        scope, counts, run = _socket_case(fresh)
        fired = _interrupt_everywhere(lambda i: run(i, lambda: i.fired), unit="opcode", scope=scope, counts=counts)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"WorkerRuntime._display_socket_exists", "holding"} <= sites, sorted(sites)

    def test_a_payload_completion_leaves_no_slot_level_whatever_instruction_is_interrupted(self, make_dispatch):
        """Model control at every sampled instruction of ``run_payload``'s own completion on the calling
        thread (count-out, the drain of the obligation another thread left pending while the payload ran, the
        authority release).  Earlier a level of the slot lock or the mark kept here made every other thread
        wait on the slot, a shutdown on another thread among them.  Now nothing is kept and the runtime is
        torn down and stopped at most once (by the drain or by the next ``shutdown()``)."""
        scope, counts, run = _countout_case(make_dispatch)
        fired = _interrupt_everywhere(lambda i: run(i, lambda: i.fired), unit="opcode", scope=scope, counts=counts)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor.run_payload", "holding"} <= sites, sorted(sites)

    @pytest.mark.parametrize("path", ["retire", "resolve", "socket", "countout"])
    def test_a_real_signal_at_any_traced_line_never_strands_a_teardown_lock(
        self, path, make_supervisor, make_busy, make_dispatch, fresh,
    ):
        """Real SIGINT under a Python line tracer at every line event of each teardown path, one trial each.
        The tracer is what a debugger or a coverage tracer installs; the default handler runs at the tracer's
        own check point, so the ``KeyboardInterrupt`` surfaces at that line of the traced frame.
        Earlier, lines of the ``with`` blocks no handler covers (``__enter__``'s ``return``, a ``try:`` opening in the
        block, the block's exit line) kept a level, with the same waits.  Now no line keeps one."""
        scope, counts, run = {
            "retire": lambda: _retire_case(make_supervisor),
            "resolve": lambda: _resolve_case(make_busy),
            "socket": lambda: _socket_case(fresh),
            "countout": lambda: _countout_case(make_dispatch),
        }[path]()
        signalled = _signal_at_every_line(run, scope, counts)
        assert len(signalled) > 3, signalled
