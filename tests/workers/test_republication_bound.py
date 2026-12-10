"""A retirement's publication that keeps failing never keeps a retiring call republishing: bounded, then delivered.

Each test reproduces the earlier republication loop:

* the resolution of a pending obligation whose first stop recorded an
  interruption (``_republish_resolution``), and the operation's own settling
  of a retirement whose stop did (``_retire_owed`` for ``shutdown`` and the
  reaps, ``_settle_owed`` for ``reset``), were republished without a yield,
  without a log and without a count, under the slot's lock and mark, for as
  long as the publication failed - about 470,000 attempts a second; on the
  finishing owner's thread nothing ended it, on the main thread only a second
  ``SIGINT``, and every other thread's ``slot_states()``, claim or count-out on
  that slot waited.

The publication failures are ordinary exceptions injected into the product's
publishing functions (``_publish_resolution``, ``_publish_installed``) - an
allocation failure, the product's real persistent one - for as long as a test
keeps them armed.  The interruptions are real ``SIGINT``s delivered to the main
thread inside the runtime's ``stop()`` (``signal.pthread_kill``, handler
``signal.default_int_handler``), or, on the finishing owner's thread, an
interruption-type exception raised by the runtime's ``stop()``.  Each injector
stops failing after ``_CAP`` attempts, so a test fails on its
attempt count instead of hanging the session.
"""

from __future__ import annotations

import signal
import sys
import threading
import time
from typing import Any, Callable, List, Optional, Tuple

import pytest

import tests.workers.test_failed_admission as admission_tests
import tests.workers.test_supervisor as supervisor_tests
from src.workers.supervisor import (
    DRAIN_NOT_COMPLETED,
    RESOLUTION_NOT_STORED,
    RETIREMENT_NOT_STORED,
    BoundedPayloadResult,
    Supervisor,
)
from tests.workers.test_descriptor_custody_repair import make_supervisor  # noqa: F401 - fixture
from tests.workers.test_finisher_termination import (
    _BOUND,
    _Bounded,
    _Interrupted,
    _join,
    _owners,
    _pending_obligation,
    _record,
    _settled_by_shutdown,
)

#: The most publication attempts an injector fails: a bound only a predecessor that republishes for good reaches.
_CAP = 10_000


class _Unstorable:
    """``Supervisor.<name>`` raising ``failure()`` while ``armed``, at most ``_CAP`` times; ``attempts`` counts them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, name: str, failure: Callable[[], BaseException]) -> None:
        self.armed = True
        self.attempts = 0
        real = getattr(Supervisor, name)

        def publish(self_: Any, *args: Any, **kwargs: Any) -> Any:
            if self.armed and self.attempts < _CAP:
                self.attempts += 1
                raise failure()
            return real(self_, *args, **kwargs)

        monkeypatch.setattr(Supervisor, name, publish)


def _sigint_inside_stop(runtime: Any) -> List[str]:
    """The runtime's first ``stop()`` on the main thread receives a real ``SIGINT`` before it stops anything."""
    main = threading.main_thread().ident
    real_stop = runtime.stop
    signalled: List[str] = []

    def stop(**kw: Any) -> Any:
        if not signalled and threading.get_ident() == main:
            signalled.append("stop")
            signal.pthread_kill(main, signal.SIGINT)
            time.sleep(5.0)                    # the real SIGINT lands here, inside stop()
        return real_stop(**kw)

    runtime.stop = stop
    return signalled


def _raised_on_sigint(call: Callable[[], Any]) -> Tuple[BaseException, float]:
    """``call()`` on the main thread under ``signal.default_int_handler``: what it raised and how long it took."""
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    started = time.monotonic()
    try:
        call()
    except BaseException as raised:  # noqa: BLE001 - what the operator's call raised is the result under test
        return raised, time.monotonic() - started
    finally:
        signal.signal(signal.SIGINT, previous)
    raise AssertionError("the call raised nothing")


def _no_lock_held(sup: Supervisor) -> None:
    """The main thread holds none of the state, slot or mark locks a retiring call takes."""
    held = {
        name: lock._is_owned()
        for name, lock in (("state", sup._state_lock), ("slot", sup._slot_locks["slot-1"]),
                           ("mark", sup._mark_locks["slot-1"]))
    }
    assert not any(held.values()), held


def _noted(raised: BaseException, what: str) -> str:
    [note] = [note for note in getattr(raised, "__notes__", []) if note.startswith(what + ": ")]
    return note


def _counted_out_owing(sup: Supervisor, lease: Any, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    """OR-1 set-up: an operation counts out leaving its runtime's pending obligation undrained (the drain skipped)."""
    owners = _owners(sup, monkeypatch)
    operation = _Bounded(sup, lease, tmp_path)
    real_drain = Supervisor._drain

    def no_drain(self_: Any, slot: Any, runtime: Any, recorder: Any) -> None:
        if sys._getframe(1).f_code.co_name != "_count_out_held":
            real_drain(self_, slot, runtime, recorder)

    try:
        operation.admitted()
        owner = _pending_obligation(sup, lease)
        monkeypatch.setattr(Supervisor, "_drain", no_drain)
        assert operation.answered(), "the set-up operation was not answered"
        _join(owners)
    finally:
        operation.settle()
    monkeypatch.setattr(Supervisor, "_drain", real_drain)
    assert isinstance(operation.outcome, BoundedPayloadResult), operation.outcome
    assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
    return owner


class TestResolutionNotStored:
    def test_an_interrupted_drain_whose_resolution_cannot_be_stored_ends_the_finish(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """``republish-loop-owner``: the finishing owner drains a pending obligation; the
        runtime's ``stop()`` raises an interruption-type exception on the owner's thread (recorded as the stop's
        interruption, the revocation made) and every publication of the resolution fails.  Earlier the owner
        republished at about 465,000 attempts a second under the slot's lock and mark and the call was never
        answered while the failure lasted.  Now the resolution is republished once and the interruption raised
        all the same, noted ``RESOLUTION_NOT_STORED``; the owner retries its count-out once for that interruption,
        whose drain republishes the stop's record twice more (no second stop) and ends the finish ordinarily - so
        four attempts in all - and the caller receives the interruption with the drain failure told.  The
        obligation stays pending until ``shutdown()`` publishes the record: uncertain, the authority kept."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        operation = _Bounded(sup, lease, tmp_path)
        publication: Optional[_Unstorable] = None
        stopped: List[str] = []
        real_stop = fake.stop

        def stop(**kw: Any) -> Any:
            if not stopped:
                stopped.append(threading.current_thread().name)
                raise _Interrupted("the runtime's stop was interrupted on the owner's thread")
            return real_stop(**kw)

        try:
            operation.admitted()
            owner = _pending_obligation(sup, lease)
            fake.stop = stop
            publication = _Unstorable(monkeypatch, "_publish_resolution",
                                      lambda: MemoryError("no room to publish the resolution"))
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            if publication is not None:
                publication.armed = False
            operation.settle()
        assert answered, f"the call was not answered within {_BOUND} s"
        assert publication is not None and publication.attempts == 4, f"{publication.attempts} publication attempts"
        assert stopped and stopped[0] != threading.main_thread().name
        delivered = operation.outcome
        assert isinstance(delivered, _Interrupted), delivered
        assert "MemoryError" in _noted(delivered, RESOLUTION_NOT_STORED)
        notes = delivered.__notes__
        assert any(DRAIN_NOT_COMPLETED in note for note in notes), notes
        assert any("slot authority release remains incomplete" in note for note in notes), notes
        record = _record(sup)
        assert record.counted is False and record.phase == "authority_retained" and record.interrupted == [delivered]
        assert slot.operations == 0 and not slot.in_flight
        assert (fake.stop_count, fake.revoke_count) == (0, 1)
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)
        _settled_by_shutdown(sup, fake)
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "uncertain"
        assert admission_tests._events(sup, owner)[-1]["by"] == "shutdown"
        assert (fake.stop_count, fake.revoke_count) == (0, 1)                # never stopped or revoked again

    def test_a_real_sigint_inside_shutdowns_stop_whose_resolution_cannot_be_stored_ends_shutdown(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """``republish-loop-main-shutdown`` on the main thread: an operation
        counted out leaving its pending obligation; ``shutdown()`` stops that runtime, a real ``SIGINT`` lands
        inside its ``stop()`` (recorded as the stop's interruption, the revocation made), and every publication of
        the resolution fails.  Earlier, shutdown republished at about 470,000 attempts a second under the slot's
        lock and mark until a second ``SIGINT``.  Now ``shutdown()`` raises that ``SIGINT`` after the resolution and
        its one republication, noted ``RESOLUTION_NOT_STORED``, holding no lock; the obligation stays pending and
        the authority held.  Repeated recovery: a ``shutdown()`` while the failure persists raises that failure
        after its own two attempts - no second stop, the interruption never raised again; once the failure is gone
        the next ``shutdown()`` publishes the stop's record (uncertain) and a later one changes nothing."""
        sup = make_supervisor()
        sup._clock.advance(1.7e9)
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        owner = _counted_out_owing(sup, lease, tmp_path, monkeypatch)
        assert fake.stop_count == 0
        signalled = _sigint_inside_stop(fake)
        publication = _Unstorable(monkeypatch, "_publish_resolution",
                                  lambda: MemoryError("no room to publish the resolution"))
        raised, seconds = _raised_on_sigint(sup.shutdown)
        assert signalled == ["stop"]
        assert isinstance(raised, KeyboardInterrupt), repr(raised)
        assert publication.attempts == 2, f"{publication.attempts} publication attempts in {seconds:.3f} s"
        assert seconds < _BOUND
        assert "MemoryError" in _noted(raised, RESOLUTION_NOT_STORED)
        assert not hasattr(raised, "cleanup_outcome")                      # nothing stored under the obligation
        _no_lock_held(sup)
        assert (fake.stop_count, fake.revoke_count) == (0, 1)
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)
        # The failure persists: the next shutdown publishes the stop's record twice more, raises that failure - an
        # ordinary one, never the interruption again - and stops nothing.
        with pytest.raises(MemoryError):
            sup.shutdown()
        assert publication.attempts == 4
        _no_lock_held(sup)
        assert (fake.stop_count, fake.revoke_count) == (0, 1)
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        publication.armed = False
        assert isinstance(sup.shutdown(), list)                            # publishes the record, raises nothing
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "uncertain"
        [resolution] = [event for event in admission_tests._events(sup, owner) if event["event"] == "resolution"]
        assert (resolution["by"], resolution["cleanup"]) == ("shutdown", "uncertain")
        assert resolution["retirement"]["recorded_by_earlier_attempt"] is True
        assert "KeyboardInterrupt" in resolution["retirement"]["interruption"]["type"]   # evidence, not delivery
        assert isinstance(sup.shutdown(), list)                            # a later one changes nothing
        assert (fake.stop_count, fake.revoke_count) == (0, 1)
        assert slot.ownership is not None                                  # an uncertain cleanup keeps it, by design


class TestRetirementNotStored:
    def test_a_real_sigint_inside_shutdowns_stop_whose_retirement_cannot_be_stored_ends_shutdown(
        self, make_supervisor, monkeypatch,
    ):
        """``_retire_owed`` (shutdown's own settling): ``shutdown()`` retires the installed runtime, a real
        ``SIGINT`` lands inside its ``stop()``, and every publication of the retirement fails.  Earlier the
        settling was kept up while the record named the shutdown - republished without a yield, under the slot's
        lock and mark.  Now the retirement and its fallback, then the shutdown's own settling and that settling's
        fallback - four attempts - and the ``SIGINT`` is raised, noted ``RETIREMENT_NOT_STORED``, under no outcome,
        holding no lock; the runtime stays installed with the stop's record and the authority held.  A shutdown
        while the failure persists raises it after two attempts (no second stop, the interruption not raised
        again); once it is gone the next ``shutdown()`` publishes the record."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        assert sup.release(lease) is True
        signalled = _sigint_inside_stop(fake)
        publication = _Unstorable(monkeypatch, "_publish_installed",
                                  lambda: MemoryError("no room to publish the retirement"))
        raised, seconds = _raised_on_sigint(sup.shutdown)
        assert signalled == ["stop"]
        assert isinstance(raised, KeyboardInterrupt), repr(raised)
        assert publication.attempts == 4, f"{publication.attempts} publication attempts in {seconds:.3f} s"
        assert "MemoryError" in _noted(raised, RETIREMENT_NOT_STORED)
        assert not hasattr(raised, "lifecycle_outcome")
        _no_lock_held(sup)
        assert slot.runtime is fake and (fake.stop_count, fake.revoke_count) == (0, 1)
        assert sup._stop_record(fake).owed_by is None                      # handed over
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)
        with pytest.raises(MemoryError):
            sup.shutdown()
        assert publication.attempts == 6 and (fake.stop_count, fake.revoke_count) == (0, 1)
        _no_lock_held(sup)
        publication.armed = False
        assert isinstance(sup.shutdown(), list)
        assert slot.runtime is None and (fake.stop_count, fake.revoke_count) == (0, 1)
        retained = sup.outcome_load("slot-1")["obligations"]
        assert [state["state"] for state in retained.values()] == ["uncertain"]
        assert isinstance(sup.shutdown(), list) and slot.ownership is not None

    def test_a_real_sigint_inside_resets_stop_whose_retirement_cannot_be_stored_ends_reset(
        self, make_supervisor, monkeypatch,
    ):
        """``_settle_owed`` (reset's own settling): ``reset()`` retires the installed runtime, a real ``SIGINT``
        lands inside its ``stop()``, and every publication of the retirement fails.  Reset's settling was
        kept up while the record named the reset.  Now the retirement and its fallback, reset's settling and its
        fallback - four attempts - and reset raises that ``SIGINT`` outside its handler (the failure neither its
        context nor kept), noted ``RETIREMENT_NOT_STORED`` and under no outcome, holding no lock; nothing was
        wiped or started, the runtime stays installed with the stop's record.  A reset while the failure persists
        raises it after two attempts; once it is gone the next ``shutdown()`` publishes the record."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        generation = slot.generation
        assert sup.release(lease) is True
        signalled = _sigint_inside_stop(fake)
        publication = _Unstorable(monkeypatch, "_publish_installed",
                                  lambda: MemoryError("no room to publish the retirement"))
        raised, seconds = _raised_on_sigint(lambda: sup.reset("slot-1"))
        assert signalled == ["stop"]
        assert isinstance(raised, KeyboardInterrupt), repr(raised)
        assert publication.attempts == 4, f"{publication.attempts} publication attempts in {seconds:.3f} s"
        assert "MemoryError" in _noted(raised, RETIREMENT_NOT_STORED)
        assert not hasattr(raised, "lifecycle_outcome")
        assert raised.__context__ is None                                  # raised outside reset's handler
        _no_lock_held(sup)
        assert slot.runtime is fake and slot.generation == generation and (fake.stop_count, fake.revoke_count) == (0, 1)
        with pytest.raises(MemoryError):
            sup.reset("slot-1")
        assert publication.attempts == 6 and (fake.stop_count, fake.revoke_count) == (0, 1)
        _no_lock_held(sup)
        publication.armed = False
        assert isinstance(sup.shutdown(), list)
        assert slot.runtime is None and (fake.stop_count, fake.revoke_count) == (0, 1)
        assert [state["state"] for state in sup.outcome_load("slot-1")["obligations"].values()] == ["uncertain"]

    def test_a_shutdown_racing_an_operation_whose_retirement_cannot_be_stored_never_releases_the_authority(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Concurrent shutdown: ``shutdown()`` on the main thread retires the installed runtime while a bounded
        operation is still in flight on it (its completion owns the authority's release); a real ``SIGINT`` lands
        inside the runtime's ``stop()`` and every publication of the retirement fails.  ``shutdown()`` raises after
        four attempts, holding no lock; the operation then finishes and counts out once, but the authority is not
        released while the runtime's retirement is unpublished; once the failure is gone the next ``shutdown()``
        publishes it, and the authority stays held for the uncertain cleanup it records."""
        sup = make_supervisor()
        owners = _owners(sup, monkeypatch)
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        operation = _Bounded(sup, lease, tmp_path)
        publication: Optional[_Unstorable] = None
        try:
            operation.admitted()
            signalled = _sigint_inside_stop(fake)
            publication = _Unstorable(monkeypatch, "_publish_installed",
                                      lambda: MemoryError("no room to publish the retirement"))
            raised, seconds = _raised_on_sigint(sup.shutdown)
            assert signalled == ["stop"]
            assert isinstance(raised, KeyboardInterrupt), repr(raised)
            assert publication.attempts == 4, f"{publication.attempts} publication attempts in {seconds:.3f} s"
            _no_lock_held(sup)
            assert slot.operations == 1 and slot.runtime is fake and slot.ownership is not None
            answered = operation.answered()
            if answered:
                _join(owners)
        finally:
            if publication is not None:
                publication.armed = False
            operation.settle()
        assert answered, f"the call was not answered within {_BOUND} s"
        assert isinstance(operation.outcome, BoundedPayloadResult), operation.outcome   # its own finish completed
        assert slot.operations == 0 and not slot.in_flight
        assert slot.ownership is not None and admission_tests._competitor_refused(slot.spec)   # never released early
        assert isinstance(sup.shutdown(), list)
        assert slot.runtime is None and (fake.stop_count, fake.revoke_count) == (0, 1)
        assert [state["state"] for state in sup.outcome_load("slot-1")["obligations"].values()] == ["uncertain"]
        assert slot.ownership is not None                                  # an uncertain cleanup keeps it, by design
