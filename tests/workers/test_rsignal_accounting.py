"""A finished payload operation is counted out exactly once, whatever interrupts its completion.

Each test reproduces an earlier defect, unless its
docstring says it guards the change instead:

* a real ``SIGINT`` delivered while ``run_payload``'s completion waited for
  the slot lock - a contended handoff, or Ctrl-C while another thread held the
  lock - skipped the count-out: the operation stayed counted on the slot and
  on its runtime for the life of the process, every reset was refused,
  ``shutdown()`` kept the slot's authority and a later supervisor's claim of
  the slot was refused;
* the same while the completion waited for the state lock, to take the
  operation's token off its runtime, left the token there: a later failed
  issue deferred the runtime's stop to a drain no operation would ever make;
* a single raise at an instruction of the operation from its count-in on (the
  slot lock's exit right after the count-in, ``sys.exception()``'s return,
  ``holding``'s prologue) and a real ``SIGINT`` at a line event under a Python
  line tracer did the same;
* an operation left counted that way also kept another, still running, from
  ever releasing the authority it left to its own completion.

Interruptions are named in every test: **real SIGINT** - a *contended
handoff* (a holder thread takes the lock while the payload runs, lets the
payload return so the main thread blocks on the lock in the completion, then
releases it and signals at once), *blocked* (the holder signals while it still
holds the lock, so the wait itself is interrupted) or a *line tracer* that
signals at one line event - or a **model control**: a trace hook raising
before one instruction (``_Interruption``).  Delivery is never changed: what
reaches the caller is the interruption that landed.
"""

from __future__ import annotations

import itertools
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

import pytest

import src.workers.supervisor as supervisor_module
import tests.workers.test_failed_admission as admission_tests
import tests.workers.test_supervisor as supervisor_tests
from src.workers.contracts import WorkerLease, WorkerRefusal
from src.workers.supervisor import AdmissionDeadlineRefused, BoundedPayloadResult, Supervisor, WorkerObservation
from tests.workers.test_descriptor_custody import (
    _PRODUCT_FILES,
    _clear_stale_handled_exception,
    _Interruption,
    _interrupt_everywhere,
)
from tests.workers.test_descriptor_custody_repair import make_supervisor  # noqa: F401 - fixture
from tests.workers.test_dp10_teardown import _bounded, _kept, _landing, _signal_at_every_line


# ── The operation ──────────────────────────────────────────────────────────


class _Gated(supervisor_tests.FakeRuntime):
    """A fake envelope whose payloads - ``argv[0]`` ``main`` or ``other`` - each wait for their own go."""

    def __init__(self, spec: Any) -> None:
        super().__init__(spec)
        self.entered = {"main": threading.Event(), "other": threading.Event()}
        self.go = {"main": threading.Event(), "other": threading.Event()}
        self.returned = {"main": False, "other": False}

    def run(self, argv: Any, *, timeout: float, extra_env: Any = None) -> Any:
        key = argv[0]
        try:
            self.entered[key].set()
            assert self.go[key].wait(30.0), f"payload {key} was never let go"
            return super().run(argv, timeout=timeout, extra_env=extra_env)
        finally:
            self.returned[key] = True


class _Operation:
    """``run_payload(["main"])`` on the main thread over a claimed slot.

    ``pending``: while the payload runs, another thread returns the lease and a
    deadline-refused claim detaches the busy runtime to a pending obligation
    (OR-1), so the completion drains it.  ``concurrent``: a second operation on
    the same runtime runs on another thread throughout, until ``finish``.
    """

    def __init__(self, sup: Supervisor, fake: _Gated, lease: Any, *, variant: str, hold: bool) -> None:
        self.sup, self.fake, self.lease, self.variant = sup, fake, lease, variant
        self.slot = sup._slot("slot-1")
        self.threads: List[threading.Thread] = []
        self.box: Dict[str, Any] = {}
        self.base = 0
        self.latched = False
        if not hold and variant != "pending":
            fake.go["main"].set()
        if variant == "concurrent":
            thread = threading.Thread(target=self._other, daemon=True)
            thread.start()
            self.threads.append(thread)
            assert fake.entered["other"].wait(10.0), "the other operation never ran"
            self.base = 1
        if variant == "pending":
            self.threads.append(threading.Thread(target=self._detach, daemon=True))

    def _other(self) -> None:
        try:
            self.box["other"] = self.sup.run_payload(self.lease, ["other"], timeout=60.0)
        except BaseException as exc:  # noqa: BLE001 - the outcome is judged
            self.box["other"] = exc

    def _detach(self) -> None:
        if not self.fake.entered["main"].wait(10.0):
            return
        self.sup.release(self.lease)
        try:
            self.sup.claim("slot-1", ttl=1e-300)
        except AdmissionDeadlineRefused:
            pass
        self.fake.go["main"].set()

    def counted_in(self) -> bool:
        """Latched from the first event after this operation's count-in (the slot's count rose above ``base``)."""
        if not self.latched and self.slot.operations > self.base:
            self.latched = True
        return self.latched

    def run(self) -> Any:
        if self.variant == "pending":
            self.threads[0].start()
        return self.sup.run_payload(self.lease, ["main"], timeout=60.0)

    def finish(self) -> None:
        """Every other payload returns and every helper ends."""
        for event in self.fake.go.values():
            event.set()
        for thread in self.threads:
            if thread.ident is not None:
                thread.join(30.0)
        other = self.box.get("other")
        assert not isinstance(other, BaseException), f"the other operation raised {other!r}"


@pytest.fixture
def make_operation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., _Operation]]:
    """``_Operation`` cases, one owned pool each; shut down (and their retention released) afterwards."""
    counter = itertools.count()
    built: List[_Operation] = []

    def build(*, variant: str = "plain", hold: bool = False) -> _Operation:
        pool = tmp_path / f"o{next(counter)}" / "pool"
        pool.mkdir(parents=True)
        monkeypatch.setattr(supervisor_tests, "_POOL", pool)
        sup, clock, created, _ = admission_tests._sup(_Gated)
        supervisor_tests._OWNED_SUPERVISORS.remove(sup)
        clock.advance(1.7e9)
        lease = supervisor_tests._claimed(sup)
        operation = _Operation(sup, created[0], lease, variant=variant, hold=hold)
        built.append(operation)
        return operation

    try:
        yield build
    finally:
        for operation in built:
            for event in operation.fake.go.values():
                event.set()
            for thread in operation.threads:
                if thread.ident is not None:
                    thread.join(10.0)
            try:
                operation.sup.shutdown()
            except BaseException:  # noqa: BLE001 - a test that expected a refusal already asserted it
                pass
            supervisor_tests._release_retained(operation.sup)


def _in_operation(frame: Any) -> bool:
    """Product frames of ``run_payload`` and everything beneath it (on the traced main thread)."""
    if frame.f_code.co_filename not in _PRODUCT_FILES:
        return False
    walker = frame
    while walker is not None:
        if walker.f_code.co_name == "run_payload" and walker.f_code.co_filename in _PRODUCT_FILES:
            return True
        walker = walker.f_back
    return False


def _signal_on_wait(operation: _Operation, lock: Any, *, held: bool) -> Optional[str]:
    """Real SIGINT while the completion waits for ``lock``: where the ``KeyboardInterrupt`` landed.

    A holder thread takes ``lock`` once the payload runs (the operation is
    counted in), lets the payload return, so the main thread blocks on the lock
    in the completion, and then - ``held`` - signals while it still holds it
    (the wait itself is interrupted) or releases it and signals at once.
    """
    main = threading.main_thread().ident
    assert main is not None
    signalled = threading.Event()

    def holder() -> None:
        if not operation.fake.entered["main"].wait(10.0):
            return
        lock.acquire()
        operation.fake.go["main"].set()
        time.sleep(0.05)
        if held:
            signal.pthread_kill(main, signal.SIGINT)
            time.sleep(0.05)
            lock.release()
        else:
            lock.release()
            signal.pthread_kill(main, signal.SIGINT)
        signalled.set()

    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    thread = threading.Thread(target=holder, daemon=True)
    landed: Optional[str] = None
    try:
        thread.start()
        try:
            try:
                operation.run()
                signalled.wait(5.0)
                time.sleep(0.01)                    # a signal handled after the call lands here
            except KeyboardInterrupt as exc:
                landed = _landing(exc)
        except KeyboardInterrupt as late:
            landed = landed or _landing(late)
    finally:
        thread.join(10.0)
        signal.signal(signal.SIGINT, previous)
    return landed


def _counted_out_and_settled(operation: _Operation, site: Optional[str]) -> None:
    """Every payload has returned: nothing is counted on the slot or on its runtime, and the slot settles.

    Nothing counted on the runtime shows behaviourally: a failed issue (a
    deadline-refused claim, the lease returned first while still installed)
    stops the installed runtime at once, where an operation it still counts
    defers that stop to a pending obligation.  Then ``shutdown()`` leaves no
    obligation pending, the runtime having been stopped at most once, and
    releases the authority - kept, fail-closed, only for a cleanup that is not
    established complete (an interruption of the runtime's stop itself), a
    competitor being refused exactly while it is kept.
    """
    sup, slot, fake = operation.sup, operation.slot, operation.fake
    assert slot.operations == 0, f"the operation is still counted after {site}"
    if slot.runtime is fake:
        if slot.lease is not None:
            assert sup.release(operation.lease) is True
        with pytest.raises(AdmissionDeadlineRefused):
            sup.claim("slot-1", ttl=1e-300)
        pending = [o.owner_id for o in slot.outcomes.obligations.values() if o.state == "pending"]
        assert (fake.stop_count, pending) == (1, []), f"the runtime still counts the operation after {site}"
    _bounded(sup.shutdown)
    assert fake.stop_count <= 1, f"the runtime was stopped {fake.stop_count} times ({site})"
    assert fake.stop_count or fake.revoke_count, f"the runtime was never torn down ({site})"
    assert not [o for o in slot.outcomes.obligations.values() if o.state == "pending"], site
    assert slot.ownership is None or slot.outcomes.obligations, f"the authority is kept with nothing owed ({site})"
    assert admission_tests._competitor_refused(slot.spec) == (slot.ownership is not None), site


# ── Real SIGINT: the completion waiting for a lock ─────────────────────────


class TestInterruptedWait:
    TRIALS = 6

    @pytest.mark.parametrize("held", [False, True], ids=["handoff", "blocked"])
    def test_a_signal_while_the_completion_waits_for_the_slot_lock_still_counts_the_operation_out(
        self, held, make_operation,
    ):
        """Real SIGINT as ``run_payload``'s completion waits for the slot lock another thread holds (handoff:
        checked as the acquisition returns; blocked: the wait itself interrupted).  Earlier the count-out was
        made under that lock, so the operation stayed counted, every reset was refused and shutdown kept the
        authority.  Now the count-out is made before the wait, and the interruption still reaches the caller."""
        for _ in range(self.TRIALS):
            operation = make_operation(hold=True)
            landed = _signal_on_wait(operation, operation.sup._slot_locks["slot-1"], held=held)
            assert landed == "holding:CALL", landed
            assert operation.slot.operations == 0, "the interrupted completion left the operation counted"
            assert operation.sup.release(operation.lease) is True
            assert isinstance(operation.sup.reset("slot-1"), WorkerObservation)   # no phantom refuses the reset
            _bounded(operation.sup.shutdown)
            assert operation.slot.ownership is None
            assert not admission_tests._competitor_refused(operation.slot.spec)

    @pytest.mark.parametrize("held", [False, True], ids=["handoff", "blocked"])
    def test_a_signal_while_the_completion_waits_for_the_state_lock_leaves_nothing_counted_on_the_runtime(
        self, held, make_operation,
    ):
        """Real SIGINT as the completion waits for the state lock.  Earlier the slot was counted out, but the
        token's discard from its runtime waited there, so the token stayed and a later failed issue deferred the
        runtime's stop to a drain that never came.  Now nothing is left counted and that issue stops it."""
        for _ in range(self.TRIALS):
            operation = make_operation(hold=True)
            landed = _signal_on_wait(operation, operation.sup._state_lock, held=held)
            assert landed == "holding:CALL", landed
            _counted_out_and_settled(operation, landed)

    def test_a_later_supervisor_claims_the_slot_once_the_interrupted_one_is_shut_down(self, make_operation):
        """The operation left counted kept the authority through ``shutdown()``, so a fresh supervisor
        over the same pool was refused the slot ("owned by another live ...") for the life of the process."""
        operation = make_operation(hold=True)
        assert _signal_on_wait(operation, operation.sup._slot_locks["slot-1"], held=True) == "holding:CALL"
        _bounded(operation.sup.shutdown)
        later, clock, _created, _ = admission_tests._sup(specs=[operation.slot.spec])
        supervisor_tests._OWNED_SUPERVISORS.remove(later)
        try:
            clock.advance(1.7e9)
            assert isinstance(later.claim("slot-1"), WorkerLease)
        finally:
            later.shutdown()
            supervisor_tests._release_retained(later)

    def test_a_shutdown_that_left_the_release_to_the_operation_releases_it_when_called_again(self, make_operation):
        """``shutdown()`` while the payload runs leaves the authority's release to the operation's completion.
        When that completion is interrupted waiting for the slot lock, the authority stays held (fail-closed:
        the release was the completion's) and the next ``shutdown()`` releases it, once.  Earlier the
        operation stayed counted, so no later shutdown could ever release it."""
        operation = make_operation(hold=True)
        sup, slot = operation.sup, operation.slot
        lock = sup._slot_locks["slot-1"]
        main = threading.main_thread().ident
        assert main is not None

        def holder() -> None:
            assert operation.fake.entered["main"].wait(10.0)
            sup.shutdown()                                          # retires the runtime; the operation runs on
            lock.acquire()
            operation.fake.go["main"].set()
            time.sleep(0.05)
            signal.pthread_kill(main, signal.SIGINT)
            time.sleep(0.05)
            lock.release()

        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        thread = threading.Thread(target=holder, daemon=True)
        try:
            thread.start()
            with pytest.raises(KeyboardInterrupt) as caught:
                operation.run()
            assert _landing(caught.value) == "holding:CALL"
        finally:
            thread.join(10.0)
            signal.signal(signal.SIGINT, previous)
        assert slot.operations == 0
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)
        _bounded(sup.shutdown)
        assert slot.ownership is None and not admission_tests._competitor_refused(slot.spec)
        assert operation.fake.stop_count == 1
        assert _bounded(sup.shutdown) == []                         # nothing more to retire or release


# ── Concurrent operations ───────────────────────────────────────────────────


class TestConcurrentOperations:
    def test_an_operation_still_running_keeps_the_authority_until_it_finishes(self, make_operation):
        """Two operations on one runtime; the main one's completion is interrupted waiting for the slot lock and
        ``shutdown()`` runs while the other still runs.  The authority is kept - the other operation is in flight
        - and its own completion releases it.  Previously the interrupted operation stayed counted, so after the
        other one finished the count was still 1 and the authority was never released."""
        operation = make_operation(variant="concurrent", hold=True)
        sup, slot = operation.sup, operation.slot
        landed = _signal_on_wait(operation, sup._slot_locks["slot-1"], held=True)
        assert landed == "holding:CALL", landed
        assert slot.operations == 1                                 # exactly the other operation, still running
        assert sup.release(operation.lease) is True                 # the other one runs on: the count refuses
        refused = sup.reset("slot-1")
        assert isinstance(refused, WorkerRefusal) and "slot operation in progress" in refused.detail
        _bounded(sup.shutdown)
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)   # never premature
        operation.finish()
        assert slot.operations == 0
        assert slot.ownership is None and not admission_tests._competitor_refused(slot.spec)
        assert operation.fake.stop_count == 1

    def test_a_bounded_operation_in_flight_is_never_discounted_by_an_interrupted_completion(
        self, make_operation, tmp_path,
    ):
        """A bounded operation (its own finishing owner) is in flight while ``run_payload``'s completion is
        interrupted: exactly the bounded one stays counted, holds off a reset, and is counted out when it
        finishes.  Earlier the interrupted operation stayed counted beside it (2, then 1 for good)."""
        operation = make_operation(hold=True)
        sup, slot = operation.sup, operation.slot
        go = tmp_path / "go-bounded"
        box: Dict[str, Any] = {}

        def bounded() -> None:
            try:
                box["bounded"] = sup.run_payload_bounded(
                    operation.lease, supervisor_tests._waiting_argv(go), timeout=60.0,
                    log_path=supervisor_tests._pool().parent / "evidence" / "bounded.log")
            except BaseException as exc:  # noqa: BLE001
                box["bounded"] = exc

        (supervisor_tests._pool().parent / "evidence").mkdir(exist_ok=True)
        runner = threading.Thread(target=bounded, daemon=True)
        runner.start()
        deadline = time.monotonic() + 10.0
        while slot.operations != 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        assert slot.operations == 1
        try:
            landed = _signal_on_wait(operation, sup._slot_locks["slot-1"], held=False)
            assert landed == "holding:CALL", landed
            assert slot.operations == 1                             # the bounded operation, and only it
            assert sup.release(operation.lease) is True
            refused = sup.reset("slot-1")
            assert isinstance(refused, WorkerRefusal) and "slot operation in progress" in refused.detail
        finally:
            go.touch()
            runner.join(30.0)
        assert isinstance(box["bounded"], BoundedPayloadResult), box["bounded"]
        assert slot.operations == 0
        assert isinstance(sup.reset("slot-1"), WorkerObservation)


# ── Every instruction, every traced line ────────────────────────────────────


def _sweep_case(make_operation: Callable[..., _Operation], variant: str) -> Callable[[_Interruption], None]:
    """One model-control trial: the operation under ``interruption``, then the accounting it leaves.

    The admission's own ``with`` of the slot lock (no teardown: outside this
    repair) can keep a level under this model; the instrument releases it
    before the other operation, the helper thread or a teardown needs it.
    """
    current: List[Optional[_Operation]] = [None]

    def counts(frame: Any) -> bool:
        return current[0] is not None and current[0].counted_in()

    def run(interruption: _Interruption) -> None:
        operation = make_operation(variant=variant)
        current[0] = operation
        interruption.counts = counts
        interruption.scope = _in_operation
        raised: Optional[BaseException] = None
        try:
            with interruption:
                operation.run()
        except KeyboardInterrupt as exc:
            raised = exc
        site = interruption.fired
        _clear_stale_handled_exception(site)
        if raised is not None:
            assert site is not None and str(raised) == f"injected at {site}", (site, raised)   # delivery unchanged
        _kept(operation.sup._state_lock, operation.sup._slot_locks["slot-1"], operation.sup._mark_locks["slot-1"])
        assert operation.slot.operations == operation.base, f"the operation is still counted after {site}"
        operation.finish()
        _counted_out_and_settled(operation, site)

    return run


class TestEveryInstruction:
    @pytest.mark.parametrize("variant", ["plain", "concurrent", "pending"])
    def test_no_single_raise_from_the_count_in_on_leaves_the_operation_counted(self, variant, make_operation):
        """Model control (trace-hook raises) at every sampled instruction of the operation's frames, counted from
        its count-in on: the slot lock's exit after it, the payload's return, the completion's count-out, drain
        and authority release.  ``concurrent``: another operation on the runtime stays counted throughout;
        ``pending``: the completion drains an obligation, or leaves it to ``shutdown()``, which stops the runtime
        once.  A raise at the slot lock's exit after the count-in, at ``sys.exception()``'s return or
        in ``holding``'s prologue left the operation counted."""
        run = _sweep_case(make_operation, variant)
        fired = _interrupt_everywhere(run, unit="opcode", scope=_in_operation, samples=150 if variant != "pending" else 60)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor.run_payload", "holding"} <= sites, sorted(sites)

    def test_a_real_signal_at_any_traced_line_from_the_count_in_on_never_leaves_the_operation_counted(
        self, make_operation,
    ):
        """Real SIGINT under a Python line tracer at every line event of the operation's frames from its count-in
        on, one trial each (``_signal_at_every_line``): the ``KeyboardInterrupt`` surfaces at that line.
        The line of the slot lock's exit after the count-in, of ``sys.exception()`` and the first line
        of ``holding`` left the operation counted."""
        current: List[Optional[_Operation]] = [None]

        def counts(frame: Any) -> bool:
            return current[0] is not None and current[0].counted_in()

        def run(arm: Any, site: Callable[[], Optional[str]]) -> None:
            operation = make_operation()
            current[0] = operation
            try:
                with arm:
                    operation.run()
                time.sleep(0.01)
            except KeyboardInterrupt:
                pass
            _clear_stale_handled_exception(site())
            _kept(operation.sup._state_lock, operation.sup._slot_locks["slot-1"], operation.sup._mark_locks["slot-1"])
            assert operation.slot.operations == 0, f"the operation is still counted after a signal at {site()}"
            _counted_out_and_settled(operation, site())

        signalled = _signal_at_every_line(run, _in_operation, counts)
        assert len(signalled) > 20, signalled


# ── The bounded finishing owner ─────────────────────────────────────────────


class TestFinishingOwner:
    def test_the_finishing_owner_counts_out_once_whatever_instruction_of_its_count_out_is_interrupted(
        self, make_supervisor, monkeypatch,
    ):
        """Model control on the finishing owner's own thread, at every sampled instruction of its count-out
        (``_count_out`` and what it calls).  The owner retries the count-out after an interruption.  A
        raise between the two stores of ``dispatched.counted, slot.operations = False, ...`` left the slot
        counted with the marker saying it was counted out, so the retry skipped it (2 of 548 instructions); one
        after the token's record was popped and before its discard left the token on the runtime, which no retry
        could find (16 of 548): a later failed issue then deferred that runtime's stop for good.  Now the count-out
        is the token's discard, then the marker: counted out exactly once, the interruption recorded once and
        delivered to the caller, the runtime stopped at once by that failed issue."""
        original = supervisor_module.Supervisor._count_out
        armed: List[Optional[_Interruption]] = [None]

        def traced_count_out(self_: Any, slot: Any, lease: Any, dispatched: Any) -> None:
            interruption = armed[0]
            if interruption is None or threading.current_thread() is threading.main_thread():
                return original(self_, slot, lease, dispatched)
            sys.settrace(interruption._call)
            try:
                return original(self_, slot, lease, dispatched)
            finally:
                sys.settrace(None)

        monkeypatch.setattr(supervisor_module.Supervisor, "_count_out", traced_count_out)

        def run(interruption: _Interruption) -> None:
            sup = make_supervisor()
            sup._clock.advance(1.7e9)                       # so a 1e-300 s deadline is refused at its issue
            lease = supervisor_tests._claimed(sup)
            slot = sup._slot("slot-1")
            fake = slot.runtime
            evidence = supervisor_tests._pool().parent / "evidence"
            evidence.mkdir(exist_ok=True)
            armed[0] = interruption
            raised: Optional[BaseException] = None
            try:
                result = sup.run_payload_bounded(lease, ["/bin/true"], timeout=10.0,
                                                 log_path=evidence / "payload.log")
            except KeyboardInterrupt as exc:
                raised = exc
            else:
                assert isinstance(result, BoundedPayloadResult), result
            finally:
                armed[0] = None
            site = interruption.fired
            [owner] = sup._finalizations or [None]
            assert slot.operations == 0 and (owner is None or owner.counted is False), site
            if site is not None:
                assert raised is not None and str(raised) == f"injected at {site}", (site, raised)
                assert owner is not None and owner.interrupted == [raised]            # recorded once, then retried
            assert sup.release(lease) is True
            with pytest.raises(AdmissionDeadlineRefused):
                sup.claim("slot-1", ttl=1e-300)                     # a failed issue: nothing counts the runtime
            pending = [o.owner_id for o in slot.outcomes.obligations.values() if o.state == "pending"]
            assert (fake.stop_count, pending) == (1, []), f"the runtime still counts the operation after {site}"
            sup.shutdown()
            assert slot.ownership is None, site

        fired = _interrupt_everywhere(run, unit="opcode", samples=80)
        sites = {site.split(":")[0] for site in fired if site}
        assert {"Supervisor._count_out_held", "holding"} <= sites, sorted(sites)
