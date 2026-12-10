"""The bounded finishing owner ends on an ordinary failure: counted out once, the failure told once, the caller answered.

Each test reproduces an earlier defect:

* the finishing owner retried the drain and authority release that follow its
  count-out after *any* exception, with a 10 ms yield and no ceiling: a
  persistent ordinary failure - a ``RuntimeError`` out of the drain, an
  allocation failure (``MemoryError``) in a resolution's publication - kept it
  spinning for good, reported every attempt with every earlier failure in it
  (about 2 GB of stderr in 90 s) and kept ``run_payload_bounded``'s caller
  waiting, the inline caller (one already holding the slot lock) spinning
  itself while it held that lock;
* an ordinary failure there was recorded as an *interruption*: a failure that
  stopped persisting reached the caller *raised*, in place of the operation's
  receipt, and an interruption before it was never delivered while it lasted;
* a failure entering the count-out (before the token's discard under the slot
  lock) left the operation counted for as long as it lasted.

The failures are ordinary exceptions injected into product functions on the
finishing owner's path (named in each test) and, in the sweep, a direct raise
of ``MemoryError`` from a trace hook before one instruction of the count-out
on the owner's own thread - a model control that selects a site.
Each persistent case is cut short after ``_BOUND`` seconds: the
failure is withdrawn, so the predecessor's next retry succeeds and the test
fails on its own assertion instead of hanging the session.

``TestRecordWithoutRoom`` and ``TestEveryInstructionOfTheHandler`` reproduce
an earlier defect: the handler recorded the drain failure by an
allocation it made before storing any truth, and its sibling records likewise,
so a record with no room killed the owner - before its report, before its
count-out for the siblings - and the caller received a clean
``BoundedPayloadResult``.  The record lists are given no room by a list
subclass (a model control at the record's own allocation), or a
``MemoryError`` is raised at the record's line, or at each covered
instruction of the handler, by a trace hook on the owner's thread.

``TestRecordRefusedAtItsEntry`` reproduces an earlier defect:
only the
drain-failure handler kept what it recorded before calling its record helper,
so a helper refused at its entry - before its own guard runs - left every
other record's interruption demoted and its failure lost, and the steps before
the count-out left the operation counted.  The helper is refused by raising
``MemoryError`` in its place (a model control, ``_EntryRefused``).
"""

from __future__ import annotations

import dis
import errno
import inspect
import itertools
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.supervisor as supervisor_module
import tests.workers.test_failed_admission as admission_tests
import tests.workers.test_supervisor as supervisor_tests
from src.workers.contracts import BoundedPayloadPartial, WorkerRefusal
from src.workers.supervisor import (
    DRAIN_NOT_COMPLETED,
    AdmissionDeadlineRefused,
    BoundedPayloadResult,
    Supervisor,
    WorkerObservation,
)
from tests.workers.test_descriptor_custody import _SWEEP_ALL, _Interruption
from tests.workers.test_descriptor_custody_repair import make_supervisor  # noqa: F401 - fixture

#: How long a call may take to be answered once its payload returned (milliseconds are enough).
_BOUND = 10.0


class _Interrupted(BaseException):
    """An interruption raised on the finishing owner's own thread (what a ``KeyboardInterrupt`` is to it)."""


class _Failing:
    """``owner.name`` raising an ordinary failure while armed, when called from one of ``callers``.

    ``times`` raises are made (``None``: for as long as it stays armed); the
    real function runs otherwise.  ``attempts`` counts the calls from
    ``callers`` while armed - the times the finishing owner tried what failed.
    """

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, owner: Any, name: str, failure: Callable[[], BaseException], *,
        callers: Tuple[str, ...], times: Optional[int] = None,
    ) -> None:
        self.armed = True
        self.attempts = 0
        real = getattr(owner, name)

        def failing(self_: Any, *args: Any, **kwargs: Any) -> Any:
            if self.armed and sys._getframe(1).f_code.co_name in callers:
                self.attempts += 1
                if times is not None and self.attempts >= times:
                    self.armed = False
                raise failure()
            return real(self_, *args, **kwargs)

        monkeypatch.setattr(owner, name, failing)


def _drains(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    """Every drain a finishing owner's count-out attempts (``_count_out_held`` calling ``_drain``), recorded."""
    attempts: List[str] = []
    real = Supervisor._drain

    def drain(self_: Any, *args: Any) -> None:
        if sys._getframe(1).f_code.co_name == "_count_out_held":
            attempts.append("drain")
        real(self_, *args)

    monkeypatch.setattr(Supervisor, "_drain", drain)
    return attempts


def _owners(sup: Supervisor, monkeypatch: pytest.MonkeyPatch) -> List[threading.Event]:
    """One event per finishing owner of ``sup``, set when that owner has left (reported and retired)."""
    finished: List[threading.Event] = []
    real_finish = sup._finish_dispatched

    def finish(*args: Any, **kwargs: Any) -> None:
        done = threading.Event()
        finished.append(done)
        try:
            real_finish(*args, **kwargs)
        finally:
            done.set()

    monkeypatch.setattr(sup, "_finish_dispatched", finish)
    return finished


@pytest.fixture
def reports() -> Iterator[List[Tuple[int, int]]]:
    """Every record the supervisor's logger emits, as ``(level, length)`` - counted, never stored or printed."""
    seen: List[Tuple[int, int]] = []

    class Counting(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append((record.levelno, len(record.getMessage())))

    logger = supervisor_module._LOG
    handler = Counting(logging.DEBUG)
    level, propagate = logger.level, logger.propagate
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    try:
        yield seen
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)
        logger.propagate = propagate


class _Bounded:
    """One bounded operation on another thread over a claimed slot; its payload writes once ``go`` exists."""

    counter = itertools.count()

    def __init__(self, sup: Supervisor, lease: Any, tmp_path: Path, *, hold_slot_lock: bool = False) -> None:
        index = next(self.counter)
        self.sup, self.slot = sup, sup._slot("slot-1")
        self.go = tmp_path / f"go-{index}"
        self.log = supervisor_tests._pool().parent / "evidence" / f"payload-{index}.log"
        self.box: Dict[str, Any] = {}
        argv = supervisor_tests._waiting_argv(self.go)

        def call() -> None:
            try:
                if hold_slot_lock:
                    with sup._slot_locks["slot-1"]:          # finished inline, on this (non-main) thread
                        self.box["outcome"] = sup.run_payload_bounded(lease, argv, timeout=60.0, log_path=self.log)
                else:
                    self.box["outcome"] = sup.run_payload_bounded(lease, argv, timeout=60.0, log_path=self.log)
            except BaseException as stopped:  # noqa: BLE001 - what the caller received is the result under test
                self.box["outcome"] = stopped

        self.thread = threading.Thread(target=call, daemon=True)
        self.thread.start()

    def admitted(self, count: int = 1) -> None:
        deadline = time.monotonic() + _BOUND
        while self.slot.operations != count and time.monotonic() < deadline:
            time.sleep(0.005)
        assert self.slot.operations == count, "the operation was never admitted"

    def answered(self) -> bool:
        """Let the payload return; whether the call was answered within ``_BOUND``."""
        self.go.touch()
        self.thread.join(_BOUND)
        return not self.thread.is_alive()

    def settle(self, *failing: _Failing) -> None:
        """Withdraw the failures, then let the call end (a predecessor's retry then succeeds)."""
        for injected in failing:
            injected.armed = False
        self.go.touch()
        self.thread.join(_BOUND)

    @property
    def outcome(self) -> Any:
        return self.box.get("outcome")


def _record(sup: Supervisor) -> Any:
    [record] = list(sup._finalizations)
    return record


def _told_drain_failure(outcome: Any, log: Path) -> BoundedPayloadPartial:
    """The receipt of a published log whose finish failed: a partial naming the log and the failure."""
    partial = supervisor_tests._partial(outcome, "route_io_error", "post_replace", ran=True)
    assert DRAIN_NOT_COMPLETED in partial.detail, partial.detail
    assert list(partial.log_identity) == supervisor_tests._identity(log)
    assert log.read_bytes() == supervisor_tests._PAYLOAD
    return partial


def _join(owners: List[threading.Event]) -> None:
    assert owners and all(done.wait(_BOUND) for done in owners), "a finishing owner never left"


def _pending_obligation(sup: Supervisor, lease: Any) -> str:
    """OR-1: the lease returned mid-run and a deadline-refused claim leave the busy runtime pending a drain."""
    assert sup.release(lease) is True
    with pytest.raises(AdmissionDeadlineRefused) as refused:
        sup.claim("slot-1", ttl=1e-300)
    owner = refused.value.admission_id
    assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
    return owner


def _settled_by_shutdown(sup: Supervisor, fake: Any) -> None:
    """Repeated cleanup: the next ``shutdown()`` settles what the finish left, a later one changes nothing."""
    slot = sup._slot("slot-1")
    for _ in range(2):
        sup.shutdown()
        assert not [o for o in slot.outcomes.obligations.values() if o.state == "pending"]
        assert fake.stop_count <= 1, f"the runtime was stopped {fake.stop_count} times"
        assert slot.ownership is None or slot.outcomes.obligations, "the authority is kept with nothing owed"
        assert admission_tests._competitor_refused(slot.spec) == (slot.ownership is not None)


class TestPersistentOrdinaryFailure:
    @pytest.mark.parametrize("failure", [RuntimeError, MemoryError])
    def test_a_persistent_failure_of_the_drain_ends_the_finish_and_answers_the_caller(
        self, make_supervisor, tmp_path, monkeypatch, reports, failure,
    ):
        """The drain the finishing owner runs after its count-out raises
        an ordinary exception every time.  Earlier the owner retried every 10 ms for good, reporting each
        attempt with every earlier failure, and the call was never answered.  Now the failure is tried once,
        recorded once as this operation's failure and told on its receipt; the owner reports once and leaves."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: failure("the drain keeps failing"),
                         callers=("_count_out_held",))
        operation = _Bounded(sup, lease, tmp_path)
        try:
            operation.admitted()
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(drain)
        assert answered, f"the call was not answered within {_BOUND} s (the drain was tried {drain.attempts} times)"
        assert drain.attempts == 1
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert record.finished and record.counted is False and record.interrupted == []
        assert [what for what, _ in record.failures] == [DRAIN_NOT_COMPLETED]
        assert record.phase == "authority_retained" and record.authority_pending
        assert [level for level, _ in reports] == [logging.ERROR], "every attempt was reported"
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and not slot.in_flight
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)          # nothing counted, nothing owed
        _settled_by_shutdown(sup, fake)
        assert slot.ownership is None

    def test_a_publication_that_keeps_failing_leaves_the_pending_obligation_to_shutdown(
        self, make_supervisor, tmp_path, monkeypatch, reports,
    ):
        """The operation's runtime was detached to a pending obligation while it ran, so its finish drains
        it: the runtime is stopped, and the resolution's publication then keeps failing - its first attempt and
        the republication of the stop's record alike (an allocation failure each time).  Earlier the owner
        republished the record every 10 ms for good, under the slot lock each time, and the call was never
        answered.  Now the drain is attempted once - one stop - and the obligation stays pending in the book; the
        next ``shutdown()`` publishes that stop's record without a second stop and releases the authority, and a
        later one changes nothing."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)                       # so a 1e-300 s deadline is refused at its issue
        owners = _owners(sup, monkeypatch)
        drains = _drains(monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        operation = _Bounded(sup, lease, tmp_path)
        publication: Optional[_Failing] = None
        try:
            operation.admitted()
            owner = _pending_obligation(sup, lease)
            publication = _Failing(monkeypatch, Supervisor, "_publish_resolution",
                                   lambda: MemoryError("no room to publish the resolution"),
                                   callers=("_resolve_obligation_held", "_republish_resolution"))
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([publication] if publication is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s ({len(drains)} drain attempts)"
        assert drains == ["drain"] and publication is not None and publication.attempts == 2   # publish, republish
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert record.counted is False and record.interrupted == [] and record.phase == "authority_retained"
        assert [level for level, _ in reports] == [logging.ERROR]
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and fake.stop_count == 1
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        _settled_by_shutdown(sup, fake)
        assert fake.stop_count == 1 and slot.ownership is None
        assert admission_tests._events(sup, owner)[-1]["by"] == "shutdown"

    def test_a_transient_failure_is_told_on_the_receipt_never_raised_or_retried(
        self, make_supervisor, tmp_path, monkeypatch, reports,
    ):
        """The drain failing once (it would succeed if tried again).  Earlier the owner retried,
        the retry drained, and the caller had the failure *raised* - as if it were an interruption - in place
        of the operation's receipt.  Now the receipt is returned with the failure told; the drain is not tried
        again on this thread, so the obligation stays pending (claims refuse the slot) until ``shutdown()``
        stops its runtime, once."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        operation = _Bounded(sup, lease, tmp_path)
        drain: Optional[_Failing] = None
        try:
            operation.admitted()
            owner = _pending_obligation(sup, lease)
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: MemoryError("no room for the drain, once"),
                             callers=("_count_out_held",), times=1)
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([drain] if drain is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s"
        assert not isinstance(operation.outcome, BaseException), f"{operation.outcome!r} was raised"
        assert drain is not None and drain.attempts == 1
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert record.interrupted == [] and [what for what, _ in record.failures] == [DRAIN_NOT_COMPLETED]
        assert [level for level, _ in reports] == [logging.ERROR]
        assert fake.stop_count == 0                         # not drained: owed, and never stopped under an operation
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        assert isinstance(sup.claim("slot-1"), WorkerRefusal)          # owed: no successor while it is pending
        _settled_by_shutdown(sup, fake)
        assert fake.stop_count == 1 and sup._slot("slot-1").ownership is None
        assert admission_tests._events(sup, owner)[-1]["by"] == "shutdown"

    def test_a_failure_entering_the_count_out_never_leaves_the_operation_counted(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """An allocation failure entering the drain and release (``_count_out``: its frame, ``holding``'s
        setup), before the token's discard under the slot lock, every time.  Earlier the operation stayed
        counted while the owner retried for good.  Now the owner counts it out itself as the failure ends the
        count-out (the token's discard in its own frame): once, the failure told."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        entering = _Failing(monkeypatch, Supervisor, "_count_out", lambda: MemoryError("no room for the count-out"),
                            callers=("_finish_dispatched",))
        operation = _Bounded(sup, lease, tmp_path)
        try:
            operation.admitted()
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(entering)
        assert answered, f"the call was not answered within {_BOUND} s"
        assert entering.attempts == 1
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and not slot.in_flight and record.counted is False
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)
        _settled_by_shutdown(sup, fake)

    def test_a_caller_holding_the_slot_lock_is_answered_despite_a_persistent_failure(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """A call made under the slot's own lock is finished inline, on the caller's thread.  Earlier that
        thread retried the drain for good while it held the slot lock.  Now it is answered."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain keeps failing"),
                         callers=("_count_out_held",))
        operation = _Bounded(sup, lease, tmp_path, hold_slot_lock=True)
        try:
            operation.admitted()
            answered = operation.answered()
        finally:
            operation.settle(drain)
        assert answered, f"the inline call was not answered within {_BOUND} s"
        assert drain.attempts == 1
        _told_drain_failure(operation.outcome, operation.log)
        assert sup._slot("slot-1").operations == 0


class TestFailureBesideInterruptionsAndShutdown:
    def test_an_interruption_then_a_persistent_failure_delivers_the_interruption_with_the_failure_told(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """The drain is interrupted once on the owner's thread, then fails ordinarily every time.
        Earlier the interruption was never delivered - the owner retried the failure for good.  Now the interruption
        is retried once and recorded once; the failure ends the retry and travels with the interruption the
        caller receives, which takes precedence as before."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        attempts: List[str] = []
        real_drain = Supervisor._drain
        armed = [True]

        def drain(self_: Any, *args: Any) -> None:
            if armed[0] and sys._getframe(1).f_code.co_name == "_count_out_held":
                attempts.append("drain")
                if len(attempts) == 1:
                    raise _Interrupted()
                raise RuntimeError("the drain keeps failing")
            real_drain(self_, *args)

        monkeypatch.setattr(Supervisor, "_drain", drain)
        operation = _Bounded(sup, lease, tmp_path)
        try:
            operation.admitted()
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            armed[0] = False
            operation.settle()
        assert answered, f"the call was not answered within {_BOUND} s ({len(attempts)} drain attempts)"
        assert attempts == ["drain", "drain"]
        delivered = operation.outcome
        assert isinstance(delivered, _Interrupted), delivered
        notes = getattr(delivered, "__notes__", [])
        assert any(DRAIN_NOT_COMPLETED in note for note in notes), notes
        assert any("slot authority release remains incomplete" in note for note in notes), notes
        assert any("BoundedPayloadResult(" in note for note in notes), notes
        record = _record(sup)
        assert record.interrupted == [delivered] and record.counted is False
        assert [what for what, _ in record.failures] == [DRAIN_NOT_COMPLETED]
        assert sup._slot("slot-1").operations == 0

    def test_an_ordinary_failure_counts_out_only_its_own_operation(self, make_supervisor, tmp_path, monkeypatch):
        """Two operations in flight; the first one's drain fails every time.  Previously its owner spun and the
        call was never answered.  Now the count drops by exactly one; the other operation still holds off a
        reset until it finishes, and then the slot resets."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        first = _Bounded(sup, lease, tmp_path)
        second: Optional[_Bounded] = None
        drain: Optional[_Failing] = None
        try:
            first.admitted(1)
            second = _Bounded(sup, lease, tmp_path)
            second.admitted(2)
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain keeps failing"),
                             callers=("_count_out_held",))
            answered = first.answered()
            counted_after_first = slot.operations
            drain.armed = False
            assert sup.release(lease) is True
            refused = sup.reset("slot-1")
            assert second.answered()
        finally:
            first.settle(*([drain] if drain is not None else []))
            if second is not None:
                second.settle()
        assert answered, f"the call was not answered within {_BOUND} s"
        assert drain is not None and drain.attempts == 1
        _told_drain_failure(first.outcome, first.log)
        assert counted_after_first == 1
        assert isinstance(refused, WorkerRefusal)                      # the other operation was still in flight
        assert fake.stop_count == 0                                     # nothing was stopped or wiped under it
        assert second is not None and isinstance(second.outcome, BoundedPayloadResult)
        assert slot.operations == 0
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_shutdown_during_the_operation_then_a_persistent_failure_leaves_the_release_to_the_next_shutdown(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """``shutdown()`` runs while the operation is in flight and leaves the authority's release to it; its
        drain then fails every time.  Previously the owner spun for good and the authority was never released.
        Now the call is answered, the authority stays held (fail-closed: nothing established its release) and
        the next ``shutdown()`` releases it, once."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        operation = _Bounded(sup, lease, tmp_path)
        drain: Optional[_Failing] = None
        try:
            operation.admitted()
            sup.shutdown()
            assert slot.operations == 1 and slot.ownership is not None    # left to the operation
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain keeps failing"),
                             callers=("_count_out_held",))
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([drain] if drain is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s"
        assert drain is not None and drain.attempts == 1
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert record.phase == "authority_retained" and record.authority_pending
        assert slot.operations == 0 and slot.ownership is not None
        assert admission_tests._competitor_refused(slot.spec)
        _settled_by_shutdown(sup, fake)
        assert slot.ownership is None and fake.stop_count == 1


class _OrdinaryFailure(_Interruption):
    """``_Interruption``'s counting and placement, raising an allocation failure - an ordinary ``MemoryError``."""

    def _local(self, frame: Any, event: str, arg: Any) -> Any:
        if event == self.unit and self.fired is None and (self.counts is None or self.counts(frame)):
            self.seen += 1
            if self.seen == self.target:
                self.fired = f"{frame.f_code.co_qualname}:{frame.f_lineno}"
                raise MemoryError(f"injected at {self.fired}")
        return self._local


class TestEveryInstruction:
    def test_an_ordinary_failure_at_any_instruction_of_the_count_out_ends_the_finish_counted_out_once(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control on the finishing owner's own thread: an allocation failure before each sampled
        instruction of its drain and release (``_count_out`` and what it calls), with a pending obligation to
        drain.  Previously, wherever it escaped the drain it was recorded as an interruption, retried, and
        raised to the caller in place of the receipt.  Now the call is answered with no interruption recorded;
        the operation is counted out once; the runtime is stopped at most once, by the drain or by the next
        ``shutdown()``, which leaves nothing pending and releases the authority unless an uncertain cleanup is
        owed."""
        original = Supervisor._count_out
        armed: List[Optional[_OrdinaryFailure]] = [None]

        def traced_count_out(self_: Any, slot: Any, lease: Any, dispatched: Any) -> None:
            failure = armed[0]
            if failure is None or threading.current_thread() is threading.main_thread():
                return original(self_, slot, lease, dispatched)
            sys.settrace(failure._call)
            try:
                return original(self_, slot, lease, dispatched)
            finally:
                sys.settrace(None)

        monkeypatch.setattr(Supervisor, "_count_out", traced_count_out)
        told: List[str] = []

        def run(failure: _OrdinaryFailure) -> None:
            sup = make_supervisor()
            sup._clock.advance(1.7e9)
            lease = supervisor_tests._claimed(sup)
            slot = sup._slot("slot-1")
            fake = slot.runtime
            operation = _Bounded(sup, lease, tmp_path)
            try:
                operation.admitted()
                _pending_obligation(sup, lease)
                armed[0] = failure
                answered = operation.answered()
            finally:
                armed[0] = None
                operation.settle()
            site = failure.fired
            assert answered, f"the call was not answered after a failure at {site}"
            [record] = list(sup._finalizations) or [None]
            outcome = operation.outcome
            assert not isinstance(outcome, BaseException), f"{outcome!r} was raised after a failure at {site}"
            assert slot.operations == 0 and (record is None or record.counted is False), site
            if record is not None:
                assert record.interrupted == [], f"an ordinary failure at {site} was recorded as an interruption"
                if any(what == DRAIN_NOT_COMPLETED for what, _ in record.failures):
                    told.append(site or "?")
                    _told_drain_failure(outcome, operation.log)
            assert fake.stop_count <= 1, site
            _settled_by_shutdown(sup, fake)
            assert fake.stop_count or fake.revoke_count, f"the runtime was never torn down ({site})"
            # Test hygiene: a trial whose failure left an uncertain cleanup keeps its authority's descriptors for the
            # life of the process, by design; hundreds of them (VTCU_CUSTODY_SWEEP=all) push the next payload's pipe
            # past fd 1,023, where the bounded read loop's select() refuses.  Released after the trial is judged.
            supervisor_tests._release_retained(sup)

        counter = _OrdinaryFailure(0, unit="opcode")
        run(counter)
        total = counter.seen
        assert total > 0, "the count-out reached no product code"
        samples = 60
        if _SWEEP_ALL or total <= samples:
            targets = list(range(1, total + 1))
        else:
            step = (total - 1) / (samples - 1)
            targets = sorted({1 + round(index * step) for index in range(samples)})
        fired: List[Optional[str]] = []
        for target in targets:
            failure = _OrdinaryFailure(target, unit="opcode")
            run(failure)
            fired.append(failure.fired)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor._count_out_held", "holding"} <= sites, sorted(sites)
        assert sites & {"Supervisor._resolve_obligation_held", "Supervisor._retire_exact"}, sorted(sites)  # drained
        assert told, "no injected failure ever reached the finishing owner"


# ── FRQ-1: a record the finishing owner cannot make never reads as a clean finish ────────────────────────────────────


class _NoRoom(list):
    """A record list with no room to grow while ``state["armed"]``: an ``append``, or an ``extend`` that adds
    anything, raises ``MemoryError`` - a model control at the record's own allocation, the 32-byte growth
    refused with a genuine ``NULL``; an ``extend`` that adds
    nothing grows nothing and is never refused.  ``state["times"]`` (``None``: for good) bounds the refusals;
    ``state["refused"]`` counts them."""

    def __init__(self, state: Dict[str, Any]) -> None:
        super().__init__()
        self._state = state

    def _room(self) -> None:
        state = self._state
        if state["armed"]:
            state["refused"] += 1
            if state["times"] is not None and state["refused"] >= state["times"]:
                state["armed"] = False
            raise MemoryError("no room to record (injected)")

    def append(self, item: Any) -> None:
        self._room()
        super().append(item)

    def extend(self, items: Any) -> None:
        items = list(items)
        if items:
            self._room()
        super().extend(items)


def _no_room(monkeypatch: pytest.MonkeyPatch, which: str, *, times: Optional[int] = None) -> Dict[str, Any]:
    """Every dispatch's ``which`` list (``failures`` or ``interrupted``) made a ``_NoRoom`` list sharing one state."""
    state: Dict[str, Any] = {"armed": True, "times": times, "refused": 0}
    real_init = supervisor_module._Dispatched.__init__

    def init(self_: Any, *args: Any, **kwargs: Any) -> None:
        real_init(self_, *args, **kwargs)
        setattr(self_, which, _NoRoom(state))

    monkeypatch.setattr(supervisor_module._Dispatched, "__init__", init)
    return state


def _source_line(fn: Any, needle: str, *, after: Optional[str] = None) -> int:
    """The first line of ``fn`` containing ``needle`` (after the first line containing ``after``, when given)."""
    lines, first = inspect.getsourcelines(fn)
    start = 0 if after is None else next(index for index, text in enumerate(lines) if after in text) + 1
    return first + next(index for index in range(start, len(lines)) if needle in lines[index])


def _on_the_drain_failure(monkeypatch: pytest.MonkeyPatch, arm: Callable[[Any], None], *, once: bool = True) -> None:
    """``arm(frame)`` on the finishing owner's thread with its ``_finish_dispatched`` frame, as the count-out's
    ordinary failure leaves ``_count_out`` for the handler (``once``, or on every such failure)."""
    original = Supervisor._count_out
    armed: List[bool] = []

    def count_out(self_: Any, slot: Any, lease: Any, dispatched: Any) -> None:
        try:
            original(self_, slot, lease, dispatched)
        except Exception:
            if not (once and armed) and threading.current_thread() is not threading.main_thread():
                armed.append(True)
                arm(sys._getframe(1))
            raise

    monkeypatch.setattr(Supervisor, "_count_out", count_out)


def _not_clean(outcome: Any) -> str:
    """The told detail of a receipt that is not a clean ``BoundedPayloadResult`` (never raised)."""
    assert not isinstance(outcome, BaseException), f"{outcome!r} was raised"
    assert not isinstance(outcome, BoundedPayloadResult), "a clean receipt although the finish did not complete"
    assert isinstance(outcome, BoundedPayloadPartial), outcome
    return outcome.detail


class TestRecordWithoutRoom:
    @pytest.mark.parametrize("room", ["once", "never"])
    def test_a_drain_failure_whose_record_finds_no_room_is_told_never_a_clean_receipt(
        self, make_supervisor, tmp_path, monkeypatch, reports, room,
    ):
        """The drain fails once (so it mattered) and
        the handler's record of that failure finds no room - once (the empty failures
        list's first growth) or for good.  That record was the handler's first allocation, made before any
        truth was stored; the owner died there, before its report, and the caller received a clean
        ``BoundedPayloadResult`` while the drain had not completed and the obligation stayed pending.  Now the truth
        is stored first - counted out, the release pending, the phase, the failure itself in the record's own slots
        - so the receipt tells the drain failure as a listed one is told, the owner reports it once, the record is
        kept for diagnosis and the next ``shutdown()`` settles what was owed."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        no_room = _no_room(monkeypatch, "failures", times=1 if room == "once" else None)
        operation = _Bounded(sup, lease, tmp_path)
        drain: Optional[_Failing] = None
        try:
            operation.admitted()
            owner = _pending_obligation(sup, lease)
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain fails once"),
                             callers=("_count_out_held",), times=1)
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([drain] if drain is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s"
        assert drain is not None and drain.attempts == 1 and no_room["refused"] >= 1
        _not_clean(operation.outcome)
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert list(record.failures) == [] and record.unrecorded_what == DRAIN_NOT_COMPLETED
        assert isinstance(record.unrecorded_failure, RuntimeError)
        assert record.counted is False and record.phase == "authority_retained" and record.authority_pending
        assert [level for level, _ in reports] == [logging.ERROR], "the owner did not report the failure once"
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and not slot.in_flight
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        _settled_by_shutdown(sup, fake)
        assert fake.stop_count == 1 and slot.ownership is None
        assert record in sup._finalizations                       # an unfinished finish is kept for diagnosis

    def test_a_record_that_fails_before_it_runs_still_tells_the_drain_failure(
        self, make_supervisor, tmp_path, monkeypatch, reports,
    ):
        """The model control (``handler-append-model``): an allocation failure raised on the owner's
        thread at the handler's record line itself, before the record runs at all.  A call can need room: under an
        active tracer or monitoring tool a code object's first entry allocates, and the independent instrument's
        own genuine-allocator sweep refuses exactly that (128 bytes) at the record helper's entry.  Earlier: a
        clean ``BoundedPayloadResult``, nothing reported.  Now the failure was kept by stores before that line: the
        receipt tells it, the owner reports it once, and nothing is left counted."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        fake = sup._slot("slot-1").runtime
        record_line = _source_line(Supervisor._finish_dispatched, "DRAIN_NOT_COMPLETED, failed)")
        fired: List[str] = []

        def raise_at_record(frame: Any, event: str, arg: Any) -> Any:
            if event == "line" and frame.f_lineno == record_line and not fired:
                fired.append(f"{frame.f_code.co_qualname}:{frame.f_lineno}")
                sys.settrace(None)
                frame.f_trace = None
                raise MemoryError("no room at the handler's record line (injected)")
            return raise_at_record

        def arm(frame: Any) -> None:
            frame.f_trace = raise_at_record
            frame.f_trace_lines = True
            sys.settrace(lambda *_: None)

        _on_the_drain_failure(monkeypatch, arm)
        operation = _Bounded(sup, lease, tmp_path)
        drain: Optional[_Failing] = None
        try:
            operation.admitted()
            _pending_obligation(sup, lease)
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain fails once"),
                             callers=("_count_out_held",), times=1)
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([drain] if drain is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s"
        assert fired == [f"Supervisor._finish_dispatched:{record_line}"], fired
        _not_clean(operation.outcome)
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert isinstance(record.unrecorded_failure, RuntimeError) and record.unrecorded_what == DRAIN_NOT_COMPLETED
        assert record.counted is False and record.phase == "authority_retained"
        assert [level for level, _ in reports] == [logging.ERROR]
        assert sup._slot("slot-1").operations == 0
        _settled_by_shutdown(sup, fake)

    def test_shutdown_during_the_operation_then_a_record_without_room_keeps_the_authority_and_says_so(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """``handler-append-model-shutdown``: ``shutdown()`` ran while the operation was in flight
        and left the authority's release to it; the drain then fails and its record finds no room.  Earlier: a clean
        receipt, and the authority silently retained (its pending mark was set after the record).  Now the receipt
        tells the drain failure, the record says the release is pending, the authority stays held - fail-closed,
        nothing established its release - and the next ``shutdown()`` releases it, once."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        _no_room(monkeypatch, "failures")
        operation = _Bounded(sup, lease, tmp_path)
        drain: Optional[_Failing] = None
        try:
            operation.admitted()
            sup.shutdown()
            assert slot.operations == 1 and slot.ownership is not None    # left to the operation
            drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain keeps failing"),
                             callers=("_count_out_held",))
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle(*([drain] if drain is not None else []))
        assert answered, f"the call was not answered within {_BOUND} s"
        _not_clean(operation.outcome)
        _told_drain_failure(operation.outcome, operation.log)
        record = _record(sup)
        assert record.phase == "authority_retained" and record.authority_pending
        assert slot.operations == 0 and slot.ownership is not None
        assert admission_tests._competitor_refused(slot.spec)
        _settled_by_shutdown(sup, fake)
        assert slot.ownership is None and fake.stop_count == 1

    def test_a_process_failure_whose_record_finds_no_room_is_told_and_the_operation_counted_out_once(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """A sibling record (``PROCESS_NOT_SETTLED``): the payload process cannot be settled and that record finds no
        room.  Earlier the owner died before its count-out - the operation counted for the life of the process,
        every reset refused - and the caller received a clean receipt.  Now the failure is kept in the record's
        slots and told, and the finish goes on: the operation counted out once, the slot resets."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        real_settle = Supervisor._settle_process

        def unsettled(dispatched: Any) -> Optional[Exception]:
            real_settle(dispatched)
            return OSError("the payload process could not be reaped (injected)")

        monkeypatch.setattr(Supervisor, "_settle_process", staticmethod(unsettled))
        _no_room(monkeypatch, "failures")
        operation = _Bounded(sup, lease, tmp_path)
        try:
            operation.admitted()
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle()
        assert answered, f"the call was not answered within {_BOUND} s"
        detail = _not_clean(operation.outcome)
        assert supervisor_module.PROCESS_NOT_SETTLED in detail, detail
        record = _record(sup)
        assert record.unrecorded_what == supervisor_module.PROCESS_NOT_SETTLED and record.counted is False
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and not slot.in_flight, "the operation was left counted"
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)          # nothing counted, nothing owed

    def test_an_interruption_whose_record_finds_no_room_keeps_its_precedence_and_the_count_out(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """A sibling record of an interruption: settling the payload process is interrupted on the owner's thread
        and the ``interrupted`` list has no room.  Earlier the owner died there - before its count-out, so the
        operation stayed counted - and the caller received a clean receipt, the interruption lost.  Now the
        interruption is kept in the record's slot and delivered with its precedence, and the finish goes on to
        count the operation out once."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        real_settle = Supervisor._settle_process
        raised: List[BaseException] = []

        def interrupted(dispatched: Any) -> Optional[Exception]:
            real_settle(dispatched)
            raised.append(_Interrupted("settling the payload process was interrupted (injected)"))
            raise raised[-1]

        monkeypatch.setattr(Supervisor, "_settle_process", staticmethod(interrupted))
        _no_room(monkeypatch, "interrupted")
        operation = _Bounded(sup, lease, tmp_path)
        try:
            operation.admitted()
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            operation.settle()
        assert answered, f"the call was not answered within {_BOUND} s"
        assert raised and operation.outcome is raised[0], f"{operation.outcome!r} was delivered"
        record = _record(sup)
        assert list(record.interrupted) == [] and record.unrecorded_interruption is raised[0]
        assert record.counted is False
        assert sup._slot("slot-1").operations == 0, "the operation was left counted"


# ── IR-1: a record refused at its entry keeps what it records, its precedence and the count-out ──────────────────────


class _EntryRefused:
    """``_Dispatched.<name>`` refused at its entry: a ``MemoryError`` raised in the helper's place, before any of its body
    (its guard included) runs, on its first ``times`` calls from one of ``callers`` on the finishing owner's thread.  A
    model control: under a tracer, or once a monitoring
    tool has changed the monitoring state, CPython instruments a code object at its next entry, and a refused 128-byte
    request fails the call before its first line.  ``refused`` names the caller of each refusal; every other call runs
    the real helper."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, name: str, *, callers: Tuple[str, ...], times: int = 1,
    ) -> None:
        self.refused: List[str] = []
        real = getattr(supervisor_module._Dispatched, name)

        def entry(self_: Any, *args: Any) -> None:
            caller = sys._getframe(1).f_code.co_name
            if (len(self.refused) < times and caller in callers
                    and threading.current_thread() is not threading.main_thread()):
                self.refused.append(caller)
                raise MemoryError(f"no room to enter _Dispatched.{name} (injected)")
            return real(self_, *args)

        monkeypatch.setattr(supervisor_module._Dispatched, name, entry)


def _meets(met: BaseException) -> Optional[Exception]:
    """What a step that met ``met`` does with it: hands back an ordinary failure, raises an interruption."""
    if issubclass(type(met), Exception):
        return met  # type: ignore[return-value]
    raise met


def _route_never_built(sup: Supervisor, monkeypatch: pytest.MonkeyPatch) -> List[Any]:
    """The log route refuses before it takes the sink, so every sink copy is left to the finishing owner's drain; the
    operation's custody roots are collected as the sink is made."""
    roots: List[Any] = []
    real_sink = sup._log_sink

    def capturing(slot: Any, custody: Any) -> Any:
        roots.append(custody)
        return real_sink(slot, custody)

    def refused(*args: Any, **kwargs: Any) -> Any:
        raise OSError(errno.EACCES, "the log route refuses (injected)")

    monkeypatch.setattr(sup, "_log_sink", capturing)
    monkeypatch.setattr(sup, "_open_log", refused)
    return roots


def _close_reports_ebadf(monkeypatch: pytest.MonkeyPatch, roots: List[Any]) -> List[int]:
    """*Modeled*: the close of the operation's first sink copy reports ``EBADF`` and releases nothing (it reads
    uncertain); the number is handed back for the test to close."""
    left: List[int] = []
    real_close = custody_module._close

    def close(fd: int) -> None:
        if roots and roots[0].entries and fd == roots[0].entries[0].number and not left:
            left.append(fd)
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
        real_close(fd)

    monkeypatch.setattr(custody_module, "_close", close)
    return left


#: site -> (the helper refused at its entry, its caller, the constant a failure is told under; ``None``: an interruption)
_RECORD_SITES: Dict[str, Tuple[str, str, Optional[str]]] = {
    "process-interruption": ("interruption", "_finish_dispatched", None),
    "process-failure": ("failed", "_finish_dispatched", "PROCESS_NOT_SETTLED"),
    "command-interruption": ("interruption", "_finish_dispatched", None),
    "command-failure": ("failed", "_finish_dispatched", "COMMAND_NOT_CLOSED"),
    "sink-interruption": ("interruption", "_finish_dispatched", None),
    "sink-failure": ("failed", "_finish_dispatched", "SINK_NOT_RELEASED"),
    "countout-interruption": ("interruption", "_finish_dispatched", None),
    "authority-failure": ("failed", "_count_out_held", "AUTHORITY_NOT_RELEASED"),
}


class TestRecordRefusedAtItsEntry:
    @pytest.mark.parametrize("site", list(_RECORD_SITES))
    def test_a_record_refused_at_its_entry_keeps_what_it_records_its_precedence_and_the_count_out(
        self, make_supervisor, tmp_path, monkeypatch, reports, site,
    ):
        """A step meets an interruption or an ordinary failure
        and the record helper that is to record it is refused at its entry.  Earlier it stored the truth inline before
        its call only in the drain-failure handler: at every other record the helper's ``MemoryError`` left the steps
        for the outer capture, which kept it as ``FINISH_NOT_COMPLETED`` - an interruption was demoted to its context
        and neither raised nor named, an ordinary cause (the process, command, sink or authority-release failure) was
        lost entirely, and a step before the count-out left the operation counted for the life of the process.  Now
        what the helper is about to record is kept by stores first, so the interruption is delivered with its
        precedence or the failure told under its own name, the operation is counted out once, and the owner reports
        it once.  ``process`` and ``command``: the payload process cannot be settled, the command cannot be closed;
        ``sink``: the log route refused before it took the sink, so the finishing owner drains the copies itself (the
        drain interrupted, or one copy's close uncertain); ``countout``: the count-out's drain is interrupted, so the
        record is the retry's; ``authority``: the count-out's authority release fails."""
        helper, caller, constant = _RECORD_SITES[site]
        step = site.split("-")[0]
        what = getattr(supervisor_module, constant) if constant is not None else None
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        met: BaseException = (
            _Interrupted(f"the {step} step was interrupted (injected)") if what is None
            else OSError(errno.EIO, f"the {step} step failed (injected)")
        )
        left: List[int] = []
        if step == "process":
            real_settle = Supervisor._settle_process

            def settle(dispatched: Any) -> Optional[Exception]:
                real_settle(dispatched)
                return _meets(met)

            monkeypatch.setattr(Supervisor, "_settle_process", staticmethod(settle))
        elif step == "command":
            real_close_command = Supervisor._close_command

            def close_command(command: Any) -> Optional[Exception]:
                real_close_command(command)
                return _meets(met)

            monkeypatch.setattr(Supervisor, "_close_command", staticmethod(close_command))
        elif step == "sink":
            roots = _route_never_built(sup, monkeypatch)
            if what is None:
                real_drain = supervisor_module.CustodyRoot.drain
                drained: List[str] = []

                def drain(self_: Any) -> List[BaseException]:
                    if not drained and sys._getframe(1).f_code.co_name == "_finish_dispatched":
                        drained.append("interrupted")
                        raise met
                    return real_drain(self_)

                monkeypatch.setattr(supervisor_module.CustodyRoot, "drain", drain)
            else:
                left = _close_reports_ebadf(monkeypatch, roots)
        else:
            name = "_drain" if step == "countout" else "_release_authority"
            real_step = getattr(Supervisor, name)
            fired: List[str] = []

            def count_out_step(self_: Any, *args: Any) -> Any:
                if not fired and sys._getframe(1).f_code.co_name == "_count_out_held":
                    fired.append(name)
                    raise met
                return real_step(self_, *args)

            monkeypatch.setattr(Supervisor, name, count_out_step)
        refused = _EntryRefused(monkeypatch, helper, callers=(caller,))
        log = supervisor_tests._pool().parent / "evidence" / "payload.log"
        try:
            try:
                outcome: Any = sup.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log,
                )
            except BaseException as stopped:  # noqa: BLE001 - what the caller received is the result under test
                outcome = stopped
            _join(owners)
            assert refused.refused == [caller], f"the {helper} record was never refused at its entry"
            record = _record(sup)
            if what is None:
                assert outcome is met, f"{outcome!r} was delivered in place of the interruption"
                assert list(record.interrupted) == [] and record.unrecorded_interruption is met
            else:
                assert not isinstance(outcome, BaseException), f"{outcome!r} was raised"
                assert not isinstance(outcome, BoundedPayloadResult), "a clean receipt although a step failed"
                assert what in outcome.detail, f"the failure is not told under its own name: {outcome.detail}"
                assert supervisor_module.FINISH_NOT_COMPLETED not in outcome.detail, outcome.detail
                assert list(record.failures) == [] and record.unrecorded_what == what
                if step == "sink":  # the finisher's own description of the copy whose close reported EBADF
                    kept = record.unrecorded_failure
                    assert isinstance(kept, OSError) and kept.errno == errno.EBADF and left, kept
                else:
                    assert record.unrecorded_failure is met
            assert record.counted is False
            assert slot.operations == 0 and not slot.in_flight, "the operation was left counted"
            assert [level for level, _ in reports] == [logging.ERROR], "the owner did not report the finish once"
        finally:
            for fd in left:
                os.close(fd)  # the instrument knows the modeled close released nothing
        if step in ("countout", "authority"):
            _settled_by_shutdown(sup, fake)
        else:
            assert sup.release(lease) is True
            assert isinstance(sup.reset("slot-1"), WorkerObservation), "nothing counted and nothing owed resets"

    @pytest.mark.parametrize("step", ["process", "command"])
    def test_a_step_refused_at_its_entry_is_told_as_its_own_failure_never_delivered_as_an_interruption(
        self, make_supervisor, tmp_path, monkeypatch, reports, step,
    ):
        """The process settle and the command close hand back every ordinary failure, so an ordinary exception out of
        one is its entry refused (a ``MemoryError`` raised in its place, the model control above): the step was never
        made.  Earlier this recorded it as an interruption, and the caller had that ``MemoryError`` raised in place of its
        receipt.  Now it is the step's own failure - told under ``PROCESS_NOT_SETTLED`` or ``COMMAND_NOT_CLOSED``,
        nothing recorded as an interruption - and the operation is counted out once; the record says the step was not
        made (a command whose close never ran: ``command_close_complete`` false, phase ``cleanup_incomplete``)."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        name, constant = (
            ("_settle_process", "PROCESS_NOT_SETTLED") if step == "process" else ("_close_command", "COMMAND_NOT_CLOSED")
        )
        what = getattr(supervisor_module, constant)
        real = getattr(Supervisor, name)
        refused: List[BaseException] = []
        closing: List[Any] = []

        def refused_at_entry(arg: Any) -> Optional[Exception]:
            if not refused and threading.current_thread() is not threading.main_thread():
                closing.append(arg)
                refused.append(MemoryError(f"no room to enter Supervisor.{name} (injected)"))
                raise refused[-1]
            return real(arg)

        monkeypatch.setattr(Supervisor, name, staticmethod(refused_at_entry))
        try:
            outcome: Any = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=supervisor_tests._pool().parent / "evidence" / "payload.log",
            )
        except BaseException as raised:  # noqa: BLE001 - what the caller received is the result under test
            outcome = raised
        _join(owners)
        assert refused, f"Supervisor.{name} was never refused at its entry"
        assert not isinstance(outcome, BaseException), f"{outcome!r} was raised in place of the receipt"
        assert not isinstance(outcome, BoundedPayloadResult), "a clean receipt although a step was never made"
        assert what in outcome.detail, outcome.detail
        record = _record(sup)
        assert list(record.interrupted) == [] and record.unrecorded_interruption is None
        assert [(found_what, found) for found_what, found in record.failures] == [(what, refused[0])]
        assert record.counted is False and slot.operations == 0 and not slot.in_flight
        assert [level for level, _ in reports] == [logging.ERROR]
        if step == "command":
            [command] = closing
            assert command.closed is False and record.command_close_complete is False
            assert record.phase == "cleanup_incomplete", record.phase
        else:
            assert record.process_settled is False      # left to shutdown's settling of retained operations

    def test_a_sink_failure_whose_description_cannot_be_made_is_still_told_under_its_own_name(
        self, make_supervisor, monkeypatch, tmp_path,
    ):
        """The sink step's failure is described by ``uncertain_error`` - a call, which can fail before or while it
        builds the description.  Earlier that failure left the steps for the outer capture, so the copy's uncertain
        close was told only as ``FINISH_NOT_COMPLETED`` and the operation stayed counted.  Now it is told under
        ``SINK_NOT_RELEASED`` with the failure that kept it from being described, and the finish goes on to count the
        operation out once."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        roots = _route_never_built(sup, monkeypatch)
        left = _close_reports_ebadf(monkeypatch, roots)
        undescribed: List[BaseException] = []

        def describe(entry: Any) -> OSError:
            undescribed.append(MemoryError("no room to describe the uncertain copy (injected)"))
            raise undescribed[-1]

        monkeypatch.setattr(supervisor_module, "uncertain_error", describe)
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=supervisor_tests._pool().parent / "evidence" / "payload.log",
            )
            _join(owners)
            assert left and undescribed, "the sink copy's close was never uncertain"
            assert isinstance(outcome, WorkerRefusal), outcome
            assert supervisor_module.SINK_NOT_RELEASED in outcome.detail, outcome.detail
            assert supervisor_module.FINISH_NOT_COMPLETED not in outcome.detail, outcome.detail
            record = _record(sup)
            assert [(what, found) for what, found in record.failures] == [
                (supervisor_module.SINK_NOT_RELEASED, undescribed[0]),
            ]
            assert record.counted is False and slot.operations == 0, "the operation was left counted"
        finally:
            for fd in left:
                os.close(fd)  # the instrument knows the modeled close released nothing
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_what_the_sink_drain_caught_keeps_its_precedence_when_its_list_has_no_room(
        self, make_supervisor, monkeypatch, tmp_path,
    ):
        """The drain's attempts catch an interruption (``release_all`` hands back what interrupted an attempt) and the
        ``interrupted`` list has no room.  Earlier it recorded what the drain caught with one ``extend`` of that list,
        the one record of the finish outside the guarded helpers: refused, its ``MemoryError`` was itself recorded as
        the interruption and raised to the caller, and the interruption the drain caught was lost.  Now each is
        recorded through the guarded helper, the first kept by a store before any call, and that interruption is the
        one delivered."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        _route_never_built(sup, monkeypatch)
        _no_room(monkeypatch, "interrupted")
        caught: List[BaseException] = []
        real_release = custody_module.release

        def release(entry: Any) -> str:
            if not caught and threading.current_thread() is not threading.main_thread():
                caught.append(_Interrupted("a sink copy's release was interrupted before its attempt (injected)"))
                raise caught[-1]
            return real_release(entry)

        monkeypatch.setattr(custody_module, "release", release)
        try:
            outcome: Any = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=supervisor_tests._pool().parent / "evidence" / "payload.log",
            )
        except BaseException as stopped:  # noqa: BLE001 - what the caller received is the result under test
            outcome = stopped
        _join(owners)
        assert caught, "the drain never caught an interruption"
        assert outcome is caught[0], f"{outcome!r} was delivered in place of the interruption the drain caught"
        record = _record(sup)
        assert record.unrecorded_interruption is caught[0]
        assert record.counted is False and slot.operations == 0, "the operation was left counted"


class _HandlerFailure:
    """A ``MemoryError`` at the ``target``-th opcode the finishing owner runs in ``counts`` (a model control)."""

    def __init__(self, target: int, counts: Callable[[Any], bool], callees: Tuple[Any, ...]) -> None:
        self.target = target
        self.counts = counts
        self.callees = callees
        self.seen = 0
        self.fired: Optional[str] = None

    def call(self, frame: Any, event: str, arg: Any) -> Any:
        if self.fired is None and frame.f_code in self.callees:
            frame.f_trace_opcodes = True
            return self.local
        return None

    def local(self, frame: Any, event: str, arg: Any) -> Any:
        if event == "opcode" and self.fired is None and self.counts(frame):
            self.seen += 1
            if self.seen == self.target:
                self.fired = f"{frame.f_code.co_qualname}:{frame.f_lineno}"
                raise MemoryError(f"injected at {self.fired}")
        return self.local

    def arm(self, frame: Any) -> None:
        sys.settrace(self.call)
        frame.f_trace = self.local
        frame.f_trace_opcodes = True


class TestEveryInstructionOfTheHandler:
    def test_an_allocation_failure_at_any_instruction_of_the_drain_failure_handler_never_yields_a_clean_receipt(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control on the finishing owner's own thread: an allocation failure raised before each sampled
        instruction of the drain-failure handler once its token is discarded and its marker cleared - its stores,
        its record (the helper included) and the phase that follows - with a pending obligation.  Earlier:
        at the handler's record the owner died and the caller received a clean ``BoundedPayloadResult``.  Now every
        call is answered with a receipt that is never clean and tells the drain failure, or that the finish did not
        complete; nothing is left counted; the next ``shutdown()`` settles what was owed, stopping the runtime at
        most once.  Only instructions the finisher's own exception table covers are counted in its frame: nothing
        can fail at the others (the ``NOT_TAKEN`` markers CPython 3.14 adds after a branch), and a trace hook's raise
        there leaves the frame without running its handlers - a tracer's artefact, not a product path."""
        fn = Supervisor._finish_dispatched
        code = fn.__code__
        start = _source_line(fn, "dispatched.counted = False", after="except Exception as failed:") + 1
        end = _source_line(fn, 'dispatched.custody.unsettled() else "finished"') + 1
        covered = {offset for entry in dis.Bytecode(code).exception_entries for offset in range(entry.start, entry.end)}
        helper = getattr(supervisor_module._Dispatched, "failed", None)
        callees = (helper.__code__,) if helper is not None else ()

        def counts(frame: Any) -> bool:
            if frame.f_code is code:
                lineno = frame.f_lineno               # None for an instruction no line owns
                return lineno is not None and start <= lineno <= end and frame.f_lasti in covered
            return frame.f_code in callees

        current: List[Optional[_HandlerFailure]] = [None]
        _on_the_drain_failure(monkeypatch, lambda frame: current[0].arm(frame) if current[0] else None, once=False)
        told: List[str] = []

        def run(failure: _HandlerFailure) -> None:
            sup = make_supervisor()
            sup._clock.advance(1.7e9)
            lease = supervisor_tests._claimed(sup)
            slot = sup._slot("slot-1")
            fake = slot.runtime
            operation = _Bounded(sup, lease, tmp_path)
            drain: Optional[_Failing] = None
            try:
                operation.admitted()
                _pending_obligation(sup, lease)
                drain = _Failing(monkeypatch, Supervisor, "_drain", lambda: RuntimeError("the drain fails once"),
                                 callers=("_count_out_held",), times=1)
                current[0] = failure
                answered = operation.answered()
            finally:
                current[0] = None
                operation.settle(*([drain] if drain is not None else []))
            site = failure.fired
            assert answered, f"the call was not answered after a failure at {site}"
            detail = _not_clean(operation.outcome)
            assert DRAIN_NOT_COMPLETED in detail or supervisor_module.FINISH_NOT_COMPLETED in detail, (site, detail)
            if DRAIN_NOT_COMPLETED in detail:
                told.append(site or "?")
            [record] = list(sup._finalizations)
            assert slot.operations == 0 and not slot.in_flight and record.counted is False, site
            assert fake.stop_count <= 1, site
            _settled_by_shutdown(sup, fake)
            supervisor_tests._release_retained(sup)          # hygiene, as the count-out sweep above

        counter = _HandlerFailure(0, counts, callees)
        run(counter)
        total = counter.seen
        assert total > 0, "the handler ran no instruction"
        samples = 40
        if _SWEEP_ALL or total <= samples:
            targets = list(range(1, total + 1))
        else:
            step = (total - 1) / (samples - 1)
            targets = sorted({1 + round(index * step) for index in range(samples)})
        fired: List[Optional[str]] = []
        for target in targets:
            failure = _HandlerFailure(target, counts, callees)
            run(failure)
            fired.append(failure.fired)
        sites = {site.split(":")[0] for site in fired if site}
        assert "Supervisor._finish_dispatched" in sites, sorted(sites)
        if helper is not None:
            assert "_Dispatched.failed" in sites, sorted(sites)
        assert told, "no sampled failure left the drain failure told"
