"""Descriptor custody: the defects, held fixed.

Each test here reproduces one confirmed defect
against the product code and
fails there:

* F1 - a duplicate of the slot's lifetime lock whose close is uncertain
  refuses every later command, duplicate and claim, latches the authority,
  and never lets ``stop()`` or a dispatch read clean;
* F2 - ``WorkerRuntime.stop()``, ``Supervisor.shutdown()`` and the dispatch
  finisher complete their outstanding descriptor cleanup after an
  interruption or an uncertain release, attempting each descriptor once;
* F3 - an interruption anywhere in the settling of a refused acquisition
  cannot leave the slot's authority reading ``unheld``;
* F4 - every descriptor is identified by the call that acquires it; a number
  whose identity was never established, or that now names another inode,
  is never closed, and one authority never closes another's reused numbers;
* the pool preflight holds its descriptors in custody, a payload whose read
  loop fails leaves no pipe and no unreaped child, and shutdown releases
  everything but what an owed slot deliberately retains;
* later, beside F1: a finish that ends before its retention was decided
  latches the authority (the pre-latch window, R1), and the
  authority latched unknown refuses its direct holder too - from the
  slot's own latch store on, since the authority reads that very latch,
  whatever the finish meets after it; a failed
  construction's cleanup lets its exception propagate only when it outranks
  the original failure, rewrites neither chain, and both
  exceptions are kept by the custody the cleanup released
  - every contest, however many met one root, for as long
  as anything it names is owed, and let go of by the settlement that
  discharges the last of it - each written into a
  record its own construction was admitted for before its first effect, so
  overlapping constructions on one root never share the capacity their
  contests need.

Four kinds of interruption are used, and each test says which: real
``SIGINT`` delivered to the main thread by a separate sender (landings
recorded, ``_Storm``); real ``SIGINT`` the main thread raises itself at a
chosen point, whose Python-level handler raises a prepared interruption
(``_Signals``); a direct raise from a trace hook at a chosen line or
instruction (a model control that selects a site, never signal evidence,
``_Interruption``); and a modeled failure of a C binding (``_fstat`` or
``_close`` replaced, labeled *modeled*).
"""

from __future__ import annotations

import collections
import contextlib
import errno
import gc
import inspect
import os
import signal
import subprocess
import sys
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Callable, ContextManager, Dict, Iterator, List, Optional, Sequence, Tuple

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.runtime as runtime_module
import src.workers.slot_identity as slot_identity_module
import src.workers.supervisor as supervisor_module
import tests.workers.test_envelope_lifetime as envelope_tests
import tests.workers.test_supervisor as supervisor_tests
from src.workers.contracts import WorkerRefusal
from src.workers.descriptor_custody import (
    CLOSED,
    NOT_ACQUIRED,
    REGISTERED,
    UNCERTAIN,
    CustodyError,
    CustodyRoot,
    capture_dup,
    capture_open,
    release,
)
from src.workers.runtime import ConfinementRefused, WorkerRuntime
from src.workers.slot_identity import SlotIdentityRefused, SlotOwnership
from src.workers.supervisor import BoundedPayloadResult, Supervisor
from tests.workers.test_descriptor_custody import (
    _accounted,
    _assert_unlocked,
    _clear_stale_handled_exception,
    _close_pending_leaks,
    _fd_table,
    _Interruption,
    _interrupt_everywhere,
    _Storm,
    _stormed,
    fresh,  # noqa: F401 - fixture
)
from tests.workers.test_slot_identity import _layout, needs_bwrap

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC


# ── Instruments ───────────────────────────────────────────────────────────


def _flock_probe(path: Path) -> str:
    """``held`` or ``free``: a separate process opens ``path`` itself (never a duplicate) and tries LOCK_EX|LOCK_NB.

    A conflict says only that an incompatible lock is held on that inode now;
    it names no holder.
    """
    code = (
        "import fcntl, os, sys\n"
        "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC)\n"
        "try:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "except BlockingIOError:\n    print('held')\nelse:\n    print('free')\n"
    )
    out = subprocess.run([sys.executable, "-I", "-c", code, str(path)], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


def _lock_path(fd: int) -> Path:
    return Path(os.readlink(f"/proc/self/fd/{fd}"))


def _modeled_close(*numbers: int, errno_code: int, release_first: bool) -> Callable[[int], None]:
    """A ``_close`` stand-in (*modeled*): ``numbers`` fail with ``errno_code``, after or before a real close."""
    real_close = custody_module._close
    targets = set(numbers)

    def close(fd: int) -> None:
        if fd in targets:
            if release_first:
                real_close(fd)
            raise OSError(errno_code, os.strerror(errno_code))
        real_close(fd)

    return close


def _log(name: str) -> Path:
    """A bounded-log path beneath the evidence root of the supervisor ``make_supervisor`` built last."""
    return supervisor_tests._pool().parent / "logs" / name


@pytest.fixture
def make_supervisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Supervisor]]:
    """Supervisors over fake envelopes, one owned pool each; shut down (and their retention released) afterwards."""
    counter = iter(range(1_000_000))
    built: List[Supervisor] = []

    def build(slots: Tuple[str, ...] = ("slot-1",), **kwargs: Any) -> Supervisor:
        pool = tmp_path / f"p{next(counter)}" / "pool"
        pool.mkdir(parents=True)
        monkeypatch.setattr(supervisor_tests, "_POOL", pool)
        specs = [supervisor_tests._spec(slot, f":{187 + index}") for index, slot in enumerate(slots)]
        sup, _clock, _fakes, _wiped = supervisor_tests._supervisor(specs, **kwargs)
        supervisor_tests._OWNED_SUPERVISORS.remove(sup)
        built.append(sup)
        return sup

    try:
        yield build
    finally:
        for sup in built:
            try:
                sup.shutdown()
            except BaseException:  # noqa: BLE001 - a test that expected a refusal already asserted it
                pass
            supervisor_tests._release_retained(sup)


# ── F4: identity at acquisition ───────────────────────────────────────────


class TestIdentityAtAcquisition:
    def test_every_capture_records_the_identity_it_acquired(self, tmp_path):
        root = CustodyRoot("identity")
        entry = root.entry("directory")
        fd = capture_open(entry, str(tmp_path), _DIR)
        st = os.fstat(fd)
        assert entry.identity == (st.st_dev, st.st_ino), "an open is identified by the call that makes it"
        duplicate = root.entry("duplicate", parent=entry)
        number = capture_dup(duplicate, entry)
        assert number >= 3 and duplicate.identity == entry.identity
        assert root.drain() == [] and not root.unsettled()

    def test_one_interruption_inside_the_identity_observation_is_recovered_by_the_same_acquisition(
        self, tmp_path, monkeypatch,
    ):
        """Modeled: ``fstat`` raises after a successful syscall, once (a signal that arrived during the open)."""
        real_fstat = custody_module._fstat
        calls: List[int] = []

        def once(fd: int) -> os.stat_result:
            result = real_fstat(fd)
            calls.append(fd)
            if len(calls) == 1:
                raise KeyboardInterrupt("inside the fresh descriptor's identity observation")
            return result

        before = _fd_table()
        root = CustodyRoot("identity")
        entry = root.entry("directory")
        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_fstat", once)
            with pytest.raises(KeyboardInterrupt):
                capture_open(entry, str(tmp_path), _DIR)
        assert entry.state == REGISTERED and entry.identity is not None, entry.err
        assert release(entry) == CLOSED
        assert _fd_table() == before

    def test_a_duplicate_is_never_identity_pending_and_never_copies_a_replaced_source(self, tmp_path, monkeypatch):
        other = tmp_path / "other"
        other.write_bytes(b"someone else's")
        root = CustodyRoot("duplicates")
        source = root.entry("directory")
        capture_open(source, str(tmp_path), _DIR)
        before = _fd_table()
        real_fstat = custody_module._fstat

        def interrupted(fd: int) -> os.stat_result:
            real_fstat(fd)
            raise KeyboardInterrupt("inside the source's identity observation")

        pending = root.entry("duplicate", parent=source)
        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_fstat", interrupted)  # modeled
            with pytest.raises(KeyboardInterrupt):
                capture_dup(pending, source)
        assert pending.state == NOT_ACQUIRED and _fd_table() == before, "the source is observed before the copy exists"

        # A3: the source's number is closed behind custody and reused for another file.
        number = source.fd
        os.close(number)
        occupant = os.open(other, os.O_RDONLY | os.O_CLOEXEC)
        try:
            assert occupant == number
            refused = root.entry("duplicate", parent=source)
            with pytest.raises(CustodyError):
                capture_dup(refused, source)
            assert refused.state == CLOSED, "the copy of the occupant is released here, never handed out"
            assert os.read(occupant, 14) == b"someone else's"
            assert release(source) == UNCERTAIN and not source.attempted
        finally:
            os.close(occupant)
        assert _fd_table() == {fd: ident for fd, ident in before.items() if fd != number}


class TestForeignCloseAndReuse:
    def test_one_authority_never_closes_anothers_reused_descriptors(self, fresh):
        """A3: every number runtime A holds is closed behind custody; runtime B's acquisition reuses them."""
        pool_a, _slot, spec_a = fresh()
        pool_b, _slot, spec_b = fresh()
        before = _fd_table()
        runtime_a = WorkerRuntime(spec_a, pool=pool_a, siblings=())
        runtime_a._require_ownership(create=True)
        a_entries = [entry for entry in runtime_a.ownership.custody.entries if entry.state == REGISTERED]
        assert len(a_entries) >= 12
        for entry in a_entries:
            os.close(entry.fd)
        runtime_b = WorkerRuntime(spec_b, pool=pool_b, siblings=())
        runtime_b._require_ownership(create=True)
        b_entries = [entry for entry in runtime_b.ownership.custody.entries if entry.state == REGISTERED]
        assert {entry.number for entry in a_entries} & {entry.number for entry in b_entries}, "no number was reused"
        with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
            runtime_a.ownership.close()
        for entry in a_entries:
            assert entry.state == UNCERTAIN and not entry.attempted, entry.evidence()
        for entry in b_entries:
            st = os.fstat(entry.fd)
            assert (st.st_dev, st.st_ino) == entry.identity, f"{entry!r} was closed by another authority's release"
        lifetime = _lock_path(runtime_b.ownership._lifetime_lock_fd)
        receipt = runtime_b.stop()
        assert receipt.clean, receipt.errors
        assert _fd_table() == before
        assert _flock_probe(lifetime) == "free"
        _assert_unlocked(pool_b)

    @needs_bwrap
    def test_every_descriptor_of_an_authority_a_command_and_a_sink_is_identified(self, make_supervisor, tmp_path):
        pool, _slot, spec = _layout(tmp_path / "standalone")
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        try:
            runtime._require_ownership(create=True)
            command = runtime.payload_command(["true"])
            held = [entry for entry in runtime._custody.walk() if entry.state == REGISTERED]
            assert held and all(entry.identity is not None for entry in held), [e.evidence() for e in held]
            command.close()
        finally:
            assert runtime.stop().clean
        sup = make_supervisor()
        supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        sink_root = CustodyRoot("dispatch")
        sink = sup._log_sink(slot, sink_root)
        assert sink is not None and sink.entries
        assert all(entry.identity is not None for entry in sink_root.walk())
        assert sink_root.drain() == [] and not sink_root.unsettled()


# ── F1: an uncertain lock-bearing duplicate ───────────────────────────────


class TestUncertainLockBearingDuplicate:
    @needs_bwrap
    def test_an_uncertain_lifetime_duplicate_refuses_every_later_command_and_dirties_stop(self, tmp_path, monkeypatch):
        """Modeled: the ``--sync-fd`` copy's close reports EBADF and releases nothing (still open, still locking)."""
        pool, _slot, spec = _layout(tmp_path)
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        runtime._require_ownership(create=True)
        owner = runtime.ownership
        assert owner is not None
        lifetime = _lock_path(owner._lifetime_lock_fd)
        command = runtime.payload_command(["true"])
        [sync] = [entry for entry in command._custody.entries if entry.parent is not None]
        leaked = sync.fd
        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_close", _modeled_close(leaked, errno_code=errno.EBADF, release_first=False))
            command.close()
        try:
            assert sync.state == UNCERTAIN and sync.bears_lock and sync.attempted
            with pytest.raises(ConfinementRefused, match="uncertain close outcome"):
                runtime.payload_command(["true"])
            with pytest.raises(SlotIdentityRefused):
                owner.dup_sync_fd(CustodyRoot("refused duplicate"))
            assert any(entry is sync for entry in owner.doubted()), "the authority retains the record"
            receipt = runtime.stop()
            assert not receipt.clean
            assert any("descriptor custody incomplete" in error and f"fd {leaked}" in error for error in receipt.errors)
            assert any("authority release incomplete" in error for error in receipt.errors)
            assert _flock_probe(lifetime) == "held", "the duplicate whose close is uncertain still holds the lock"
        finally:
            os.close(leaked)  # the instrument knows the modeled close released nothing
        assert _flock_probe(lifetime) == "free"

    def test_a_finished_dispatch_with_an_uncertain_lock_copy_latches_the_slot_authority(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Structural: the sink carries no lock today; an operation copy that shares one is held to the same rule.

        Modeled: that copy's close reports EBADF and releases nothing.
        """
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        assert ownership is not None
        real_sink = sup._log_sink
        copies: List[Any] = []

        def sink_with_a_lock_copy(slot_: Any, custody: CustodyRoot) -> Any:
            sink = real_sink(slot_, custody)
            ownership.dup_sync_fd(custody)  # not among the sink's entries: only the finisher releases it
            copies.append(next(entry for entry in custody.entries if entry.parent is not None and entry.bears_lock))
            return sink

        real_close = custody_module._close

        def ebadf_for_the_copy(fd: int) -> None:
            if copies and fd == copies[0].number:
                raise OSError(errno.EBADF, os.strerror(errno.EBADF))
            real_close(fd)

        with monkeypatch.context() as patch:
            patch.setattr(sup, "_log_sink", sink_with_a_lock_copy)
            patch.setattr(custody_module, "_close", ebadf_for_the_copy)
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=_log("payload.log"),
            )
        [copy] = copies
        try:
            assert (tmp_path / "ran").read_text() == "ran", outcome
            assert copy.state == UNCERTAIN and copy.bears_lock
            refused = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "again"), timeout=30.0,
                log_path=_log("again.log"),
            )
            assert isinstance(refused, WorkerRefusal) and "uncertain close outcome" in refused.detail, refused
            assert any(entry is copy for entry in ownership.doubted())
            assert not isinstance(outcome, BoundedPayloadResult), "a dispatch whose cleanup is in doubt is not clean"
            assert supervisor_module.SINK_NOT_RELEASED in outcome.detail
        finally:
            os.close(copy.number)  # the instrument knows the modeled close released nothing


class _LockCopy:
    """A bounded dispatch's custody gets one duplicate of the slot's lifetime lock - not among the sink's entries, so
    only the finishing owner releases it - whose close is *modeled* to report EBADF and release nothing: after the
    finisher's drain it reads uncertain and still holds the lock.  Every dispatch made while patched gets one.
    ``released_by_route``: the copy is released (the same modeled way) as the sink is built, as a route that released
    it would, so the finisher meets nothing held for its sink release and the doubt only at its retention."""

    def __init__(self, sup: Supervisor, monkeypatch: pytest.MonkeyPatch, *, released_by_route: bool = False) -> None:
        ownership = sup._slot("slot-1").ownership
        assert ownership is not None
        self.copies: List[Any] = []
        real_sink = sup._log_sink
        real_close = custody_module._close

        def sink_with_a_lock_copy(slot_: Any, custody: CustodyRoot) -> Any:
            sink = real_sink(slot_, custody)
            ownership.dup_sync_fd(custody)
            self.copies.append(
                next(entry for entry in custody.entries if entry.parent is not None and entry.bears_lock)
            )
            if released_by_route:
                release(self.copies[-1])
            return sink

        def ebadf_for_the_first_copy(fd: int) -> None:
            if self.copies and fd == self.copies[0].number:
                raise OSError(errno.EBADF, os.strerror(errno.EBADF))
            real_close(fd)

        monkeypatch.setattr(sup, "_log_sink", sink_with_a_lock_copy)
        monkeypatch.setattr(custody_module, "_close", ebadf_for_the_first_copy)

    def close(self) -> None:
        """Close the copy whose modeled close released nothing (the instrument knows it is still open); a copy no
        release ever attempted is released first, the same modeled way."""
        if self.copies and self.copies[0].state == REGISTERED:
            release(self.copies[0])
        if self.copies and self.copies[0].state == UNCERTAIN:
            os.close(self.copies[0].number)


def _latched_at_count_out(monkeypatch: pytest.MonkeyPatch) -> List[bool]:
    """Whether the slot's authority was latched ``unknown`` as each count-out of a finishing owner began."""
    seen: List[bool] = []
    real_count_out = Supervisor._count_out

    def count_out(self_: Any, slot_: Any, lease_: Any, dispatched: Any) -> None:
        seen.append(slot_.authority_unknown)
        real_count_out(self_, slot_, lease_, dispatched)

    monkeypatch.setattr(Supervisor, "_count_out", count_out)
    return seen


def _refused_unknown(sup: Supervisor, lease: Any, sentinel: Path) -> None:
    """A later dispatch on the latched authority is refused before anything runs."""
    again = sup.run_payload_bounded(
        lease, supervisor_tests._writer_argv(sentinel), timeout=30.0, log_path=_log(f"{sentinel.name}.log"),
    )
    assert isinstance(again, WorkerRefusal), f"a later dispatch ran on an authority in doubt: {again!r}"
    assert again.reason == "isolation_unproven" and "unknown" in again.detail, again
    assert not sentinel.exists(), "the refused dispatch's payload ran"


class TestUnretainedLockCopy:
    """When the authority cannot be shown to retain an uncertain lock copy:
    latched ``unknown`` before the count-out.

    Structural, as above: the sink carries no lock today.  Earlier a failure retaining the copy
    (``_retain_doubted``) - or of the walk deciding it - ended the finisher's steps before its count-out: the
    operation stayed counted, the authority neither retained the copy nor latched a refusal, and a later dispatch on
    the same lease ran to a clean receipt."""

    @pytest.mark.parametrize("how", ["failure", "interruption"])
    def test_a_retention_that_fails_latches_the_authority_before_the_count_out(
        self, make_supervisor, tmp_path, monkeypatch, how,
    ):
        """The authority's ``retain_uncertain`` raises an ordinary failure (``MemoryError``) or an interruption as the
        finisher retains the copy.  Now the slot's authority is latched unknown before the count-out begins; the
        operation is counted out once; the failure is told (``DOUBT_NOT_RETAINED``) beside the copy's own
        ``SINK_NOT_RELEASED``, or the interruption delivered; a later dispatch is refused before anything runs; and
        ``shutdown()`` stops the runtime once and never releases the authority as held."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        latched = _latched_at_count_out(monkeypatch)
        stopped: BaseException = (
            MemoryError("no room to retain the doubted copy (injected)") if how == "failure"
            else KeyboardInterrupt("retaining the doubted copy was interrupted (injected)")
        )
        attempts: List[str] = []
        real_retain = SlotOwnership.retain_uncertain

        def retain(self_: Any, entries: Any) -> None:
            if not attempts and sys._getframe(1).f_code.co_name == "_retain_doubted":
                attempts.append(how)
                raise stopped
            real_retain(self_, entries)

        monkeypatch.setattr(SlotOwnership, "retain_uncertain", retain)
        try:
            try:
                outcome: Any = sup.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                    log_path=_log("payload.log"),
                )
            except BaseException as raised:  # noqa: BLE001 - what the caller received is the result under test
                outcome = raised
            assert attempts == [how], "the finisher never retained the uncertain copy"
            assert latched == [True], f"the count-out began with the authority not latched, or never began: {latched}"
            [record] = list(sup._finalizations)
            assert record.counted is False and slot.operations == 0 and not slot.in_flight
            if how == "failure":
                assert not isinstance(outcome, BaseException), f"{outcome!r} was raised"
                assert not isinstance(outcome, BoundedPayloadResult), "a dispatch whose cleanup is in doubt is not clean"
                assert supervisor_module.SINK_NOT_RELEASED in outcome.detail, outcome.detail
                assert supervisor_module.DOUBT_NOT_RETAINED in outcome.detail, outcome.detail
                assert [(what, found) for what, found in record.failures][1:] == [
                    (supervisor_module.DOUBT_NOT_RETAINED, stopped),
                ]
            else:
                assert outcome is stopped, f"{outcome!r} was delivered in place of the interruption"
                assert list(record.interrupted) == [stopped]
            assert record.phase == "cleanup_incomplete", record.phase
            assert slot.authority_unknown and slot.authority == "unknown"
            assert not any(entry is lock_copy.copies[0] for entry in ownership.doubted())   # not retained: latched
            _refused_unknown(sup, lease, tmp_path / "again")
            for _ in range(2):
                sup.shutdown()
                assert slot.ownership is ownership and not ownership._closed, "released as held while in doubt"
                assert fake.stop_count == 1
        finally:
            lock_copy.close()

    def test_a_retention_whose_deciding_walk_fails_latches_the_authority_before_the_count_out(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """The walk that decides the retention (``CustodyRoot.doubted`` of the operation's custody) fails with an
        ordinary ``MemoryError``.  Whether a copy must be retained is then unknown: the authority is latched before
        the count-out, the failure told as ``DOUBT_NOT_RETAINED``, the operation counted out once, and a later
        dispatch refused."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        lock_copy = _LockCopy(sup, monkeypatch)
        latched = _latched_at_count_out(monkeypatch)
        walks: List[BaseException] = []
        real_doubted = CustodyRoot.doubted

        def doubted(self_: CustodyRoot) -> List[Any]:
            if not walks and sys._getframe(1).f_code.co_name == "_finish_dispatched":
                walks.append(MemoryError("no room for the walk that decides the retention (injected)"))
                raise walks[-1]
            return real_doubted(self_)

        monkeypatch.setattr(CustodyRoot, "doubted", doubted)
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert walks, "the deciding walk was never made"
            assert latched == [True], f"the count-out began with the authority not latched, or never began: {latched}"
            assert not isinstance(outcome, BoundedPayloadResult) and not isinstance(outcome, BaseException), outcome
            assert supervisor_module.DOUBT_NOT_RETAINED in outcome.detail, outcome.detail
            [record] = list(sup._finalizations)
            assert (supervisor_module.DOUBT_NOT_RETAINED, walks[0]) in list(record.failures)
            assert record.counted is False and slot.operations == 0
            assert slot.authority_unknown
            _refused_unknown(sup, lease, tmp_path / "again")
        finally:
            lock_copy.close()

    def test_a_retention_failure_after_shutdown_left_the_release_to_the_operation_never_releases_the_authority(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """``shutdown()`` ran while the operation was in flight and left the authority's release to its count-out;
        retaining the copy then fails.  The count-out runs - the operation counted out once - but finds the authority
        latched unknown and never releases it: no premature release while the copy may hold the lock; the runtime
        is stopped once."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        fake = slot.runtime
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        latched = _latched_at_count_out(monkeypatch)
        real_retain = SlotOwnership.retain_uncertain

        def retain(self_: Any, entries: Any) -> None:
            if sys._getframe(1).f_code.co_name == "_retain_doubted":
                raise MemoryError("no room to retain the doubted copy (injected)")
            real_retain(self_, entries)

        monkeypatch.setattr(SlotOwnership, "retain_uncertain", retain)
        go = tmp_path / "go"
        box: dict = {}

        def call() -> None:
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, supervisor_tests._waiting_argv(go), timeout=60.0, log_path=_log("payload.log"),
                )
            except BaseException as raised:  # noqa: BLE001 - what the caller received is the result under test
                box["outcome"] = raised

        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        try:
            deadline = time.monotonic() + 10.0
            while slot.operations != 1 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert slot.operations == 1, "the operation was never admitted"
            sup.shutdown()
            assert slot.ownership is ownership and not ownership._closed      # left to the operation
            go.touch()
            caller.join(10.0)
            assert not caller.is_alive(), "the call was not answered"
            assert latched == [True], f"the count-out began with the authority not latched, or never began: {latched}"
            assert slot.operations == 0 and not slot.in_flight
            assert supervisor_module.DOUBT_NOT_RETAINED in box["outcome"].detail, box["outcome"]
            assert slot.ownership is ownership and not ownership._closed, "the count-out released the authority"
            sup.shutdown()
            assert slot.ownership is ownership and not ownership._closed and fake.stop_count == 1
        finally:
            go.touch()
            caller.join(10.0)
            lock_copy.close()

    def test_a_finish_that_ends_inside_the_sink_release_latches_the_authority(self, make_supervisor, tmp_path, monkeypatch):
        """Model control on the finishing owner's thread: an allocation failure raised by a trace hook at the sink
        step's walk for uncertain copies, after the drain left the lock copy uncertain and before the retention ran.
        The steps still end there, fail-closed (the custody walks are not made continuation-safe: the operation stays
        counted and the receipt tells ``FINISH_NOT_COMPLETED``), and the authority is latched unknown, so no later
        dispatch runs while the copy may hold its lock."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        lock_copy = _LockCopy(sup, monkeypatch)
        lines, first = inspect.getsourcelines(Supervisor._finish_dispatched)
        walk_line = first + next(index for index, text in enumerate(lines) if "doubted = [entry for entry in pending" in text)
        fired: List[str] = []

        def raise_at_walk(frame: Any, event: str, arg: Any) -> Any:
            if event == "line" and frame.f_lineno == walk_line and not fired:
                fired.append(f"{frame.f_code.co_qualname}:{frame.f_lineno}")
                sys.settrace(None)
                frame.f_trace = None
                raise MemoryError("no room for the sink step's walk (injected)")
            return raise_at_walk

        real_drain = CustodyRoot.drain

        def drain(self_: CustodyRoot) -> List[BaseException]:
            caught = real_drain(self_)
            caller = sys._getframe(1)
            if not fired and caller.f_code.co_name == "_finish_dispatched":
                caller.f_trace = raise_at_walk
                caller.f_trace_lines = True
                sys.settrace(lambda *_: None)
            return caught

        monkeypatch.setattr(CustodyRoot, "drain", drain)
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert fired == [f"Supervisor._finish_dispatched:{walk_line}"], fired
            assert lock_copy.copies[0].state == UNCERTAIN
            assert slot.authority_unknown, "the sink release ended before the retention and nothing latched"
            assert supervisor_module.FINISH_NOT_COMPLETED in outcome.detail, outcome
            [record] = list(sup._finalizations)
            assert record.phase == "sink_release" and record.counted is True and slot.operations == 1
            _refused_unknown(sup, lease, tmp_path / "again")
        finally:
            lock_copy.close()


def _failed_retention(monkeypatch: pytest.MonkeyPatch) -> List[BaseException]:
    """The authority's ``retain_uncertain`` raises ``MemoryError`` whenever the finisher retains a doubted copy."""
    raised: List[BaseException] = []
    real_retain = SlotOwnership.retain_uncertain

    def retain(self_: Any, entries: Any) -> None:
        if sys._getframe(1).f_code.co_name == "_retain_doubted":
            raised.append(MemoryError("no room to retain the doubted copy (injected)"))
            raise raised[-1]
        real_retain(self_, entries)

    monkeypatch.setattr(SlotOwnership, "retain_uncertain", retain)
    return raised


def _never_released_as_held(sup: Supervisor, slot: Any, ownership: SlotOwnership) -> None:
    """Neither the first ``shutdown()`` nor a second releases the authority latched unknown."""
    for _ in range(2):
        sup.shutdown()
        assert slot.ownership is ownership and not ownership._closed, "released as held while in doubt"


class TestPreLatchWindow:
    """R1: the sink release and the retention are each entered by
    a constant store of their phase before their first custody walk, so a finish that ends there - at the sink
    release's first walk, or in the retention's handler before its latch - latches the slot's authority unknown, and
    the authority itself refuses with it (it reads the slot's latch).  The steps still end there, fail-closed (the
    custody walks are not made continuation-safe: the operation stays counted, the receipt is never clean).
    Structural, as above: the sink carries no lock today.  Earlier both ends left the authority held - not
    latched, its own refusal unset - and a later dispatch on the same lease ran."""

    def test_a_finish_that_ends_at_the_sink_releases_first_walk_latches_the_authority(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control on the finishing owner's thread: the sink step's first ``custody.held()`` walk fails with an
        allocation failure (a direct raise in the walk's place, its first call from the finish) while the modeled
        lock copy is still held.  Then the slot and the authority are latched unknown; the receipt tells
        ``FINISH_NOT_COMPLETED``; no later dispatch, bounded or not, runs; shutdown never releases the authority."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        walks: List[BaseException] = []
        real_held = CustodyRoot.held

        def held(self_: CustodyRoot) -> List[Any]:
            if not walks and sys._getframe(1).f_code.co_name == "_finish_dispatched":
                walks.append(MemoryError("no room for the sink release's first walk (injected)"))
                raise walks[-1]
            return real_held(self_)

        monkeypatch.setattr(CustodyRoot, "held", held)
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert walks, "the sink release's first walk was never made"
            assert (tmp_path / "ran").read_text() == "ran", outcome
            assert not isinstance(outcome, BoundedPayloadResult) and not isinstance(outcome, BaseException), outcome
            assert supervisor_module.FINISH_NOT_COMPLETED in outcome.detail, outcome.detail
            assert slot.authority_unknown, "the finish ended at the sink release's first walk and nothing latched"
            refusal = ownership.refusal()
            assert refusal is not None and "unknown" in refusal, f"the authority itself still holds: {refusal!r}"
            [record] = list(sup._finalizations)
            assert record.phase == "sink_release", f"the finish ended in phase {record.phase}"
            assert record.counted is True and slot.operations == 1      # the steps ended there, fail-closed
            assert lock_copy.copies[0].state == REGISTERED              # never attempted: still held, accountable
            _refused_unknown(sup, lease, tmp_path / "again")
            unbounded = sup.run_payload(lease, supervisor_tests._writer_argv(tmp_path / "unbounded"), timeout=30.0)
            assert isinstance(unbounded, WorkerRefusal) and "unknown" in unbounded.detail, unbounded
            assert not (tmp_path / "unbounded").exists(), "the unbounded dispatch's payload ran"
            _never_released_as_held(sup, slot, ownership)
        finally:
            lock_copy.close()

    def test_an_interruption_at_the_retention_handlers_first_statement_latches_the_authority(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control on the finishing owner's thread: the route released the modeled lock copy (uncertain) so the
        finish meets nothing held for its sink release and the doubt at its retention; the retention is interrupted
        (a ``KeyboardInterrupt`` raised in ``retain_uncertain``'s place) and a second interruption is raised by a
        trace hook at the handler's first statement, before its latch.  The finish ends there; the second
        interruption is delivered; the slot and the authority are latched unknown, no later dispatch runs, and
        shutdown never releases the authority."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch, released_by_route=True)
        lines, first = inspect.getsourcelines(Supervisor._finish_dispatched)
        handler = next(index for index, text in enumerate(lines) if "except BaseException as unretained:" in text)
        target = first + next(
            index for index in range(handler + 1, len(lines)) if "slot.authority_unknown = True" in lines[index]
        )
        second = KeyboardInterrupt("a second interruption at the retention handler's first statement (injected)")
        fired: List[str] = []

        def raise_at_target(frame: Any, event: str, arg: Any) -> Any:
            if event == "line" and frame.f_lineno == target and not fired:
                fired.append(f"{frame.f_code.co_qualname}:{frame.f_lineno}")
                sys.settrace(None)
                frame.f_trace = None
                raise second
            return raise_at_target

        real_retain = SlotOwnership.retain_uncertain

        def retain(self_: Any, entries: Any) -> None:
            if not fired and sys._getframe(1).f_code.co_name == "_retain_doubted":
                finish = sys._getframe(1)
                while finish is not None and finish.f_code.co_name != "_finish_dispatched":
                    finish = finish.f_back
                assert finish is not None, "the retention was not reached from the finish"
                finish.f_trace = raise_at_target
                finish.f_trace_lines = True
                sys.settrace(lambda *_: None)
                raise KeyboardInterrupt("retaining the doubted copy was interrupted (injected)")
            real_retain(self_, entries)

        monkeypatch.setattr(SlotOwnership, "retain_uncertain", retain)
        try:
            try:
                outcome: Any = sup.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
                )
            except BaseException as raised:  # noqa: BLE001 - what the caller received is the result under test
                outcome = raised
            assert fired == [f"Supervisor._finish_dispatched:{target}"], fired
            assert lock_copy.copies[0].state == UNCERTAIN
            assert outcome is second, f"{outcome!r} was delivered in place of the interruption that ended the finish"
            assert slot.authority_unknown, "the retention's handler ended before its latch and nothing latched"
            refusal = ownership.refusal()
            assert refusal is not None and "unknown" in refusal, f"the authority itself still holds: {refusal!r}"
            [record] = list(sup._finalizations)
            assert record.phase == "retention", f"the finish ended in phase {record.phase}"
            assert record.counted is True and slot.operations == 1      # the steps ended there, fail-closed
            assert not any(entry is lock_copy.copies[0] for entry in ownership.doubted())  # not retained: latched
            _refused_unknown(sup, lease, tmp_path / "again")
            _never_released_as_held(sup, slot, ownership)
        finally:
            sys.settrace(None)
            lock_copy.close()


def _direct_uses(ownership: SlotOwnership, slot: Any, holder: CustodyRoot) -> Dict[str, Callable[[], Any]]:
    """Every direct use of an authority that admits something: a verification, its identity, the declaration check,
    an establishment, each duplicate (taken into ``holder``) and a wipe."""
    return {
        "verify": ownership.verify,
        "identity": ownership.identity,
        "verify_declaration": lambda: ownership.verify_declaration(slot.spec),
        "establish": lambda: ownership.establish(create=False),
        "dup_sync_fd": lambda: ownership.dup_sync_fd(holder),
        "dup_meta_fd": lambda: ownership.dup_meta_fd(holder),
        "dup_dir_fd": lambda: ownership.dup_dir_fd(slot_identity_module.POOL_PIN, holder),
        "wipe_roots": ownership.wipe_roots,
    }


def _every_direct_use_refused(ownership: SlotOwnership, slot: Any, kept: Path) -> None:
    """Each direct use raises the unknown authority's refusal; no duplicate is taken and the wipe removed nothing."""
    holder = CustodyRoot("a direct holder of the authority")
    admitted = {}
    for name, use in _direct_uses(ownership, slot, holder).items():
        try:
            admitted[name] = use()
        except SlotIdentityRefused as refused:
            assert "unknown" in str(refused), f"{name} refused for another reason: {refused}"
    assert not admitted, f"direct uses admitted after the slot latched the authority unknown: {sorted(admitted)}"
    assert holder.entries == [] and holder.children == [], "a duplicate was taken for a direct holder"
    assert kept.read_text() == "kept", "a refused wipe removed the slot's state"


class TestAuthorityReadsTheSlotLatch:
    """The authority is held under its slot (``AuthorityLatch``) and
    every refusal check of it reads the slot's own ``authority_unknown``, so the one store that latches the slot
    latches the authority: no direct holder (an injected factory, a runtime called outside a dispatch) is admitted
    after it, whatever the finish meets after that store, and no later gate is needed.  Earlier the authority's
    refusal stayed unset.  Earlier the finish told the authority only after recording its failure: a direct
    holder was admitted while the finish recorded, and - when the telling was refused at its entry - until a later
    supervisor gate ran."""

    def test_an_authority_latched_unknown_refuses_every_direct_use(self, make_supervisor, tmp_path, monkeypatch):
        """Retaining the modeled lock copy fails (``MemoryError``): the slot latches unknown and the operation is
        counted out.  Then the authority's refusal names the unknown authority, and verification, its identity, the
        declaration check, establishment, every duplicate (none is taken into the caller's root) and a wipe (nothing
        removed) are refused; the slot's row shows the refusal; the supervisor's gates refuse as before."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        latched = _latched_at_count_out(monkeypatch)
        retentions = _failed_retention(monkeypatch)
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert retentions, "the finisher never retained the uncertain copy"
            assert supervisor_module.DOUBT_NOT_RETAINED in outcome.detail, outcome
            assert latched == [True] and slot.operations == 0 and slot.authority_unknown
            refusal = ownership.refusal()
            assert refusal is not None and "unknown" in refusal, f"the authority itself still holds: {refusal!r}"
            kept = ownership.root_path(tuple(slot.spec.xdg_roots)[0]) / "kept-by-a-refused-wipe"
            kept.write_text("kept")
            _every_direct_use_refused(ownership, slot, kept)
            [row] = [state for state in sup.slot_states() if state["slot_id"] == "slot-1"]
            assert "unknown" in (row["identity"].get("refusal") or ""), row
            _refused_unknown(sup, lease, tmp_path / "again")
            _never_released_as_held(sup, slot, ownership)
        finally:
            lock_copy.close()

    def test_no_direct_use_is_admitted_while_the_finish_records_the_latched_retention(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Deterministic rendezvous, two threads: the finishing owner is held inside its record of the failed
        retention (``DOUBT_NOT_RETAINED``), after the slot's latch store, while the main thread uses the authority
        directly.  Every direct use is refused in that window - nothing duplicated, nothing wiped - and the finish
        then completes as before.  Earlier every one of them was admitted there."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        _failed_retention(monkeypatch)
        entered, leave = threading.Event(), threading.Event()
        real_failed = supervisor_module._Dispatched.failed

        def held_record(self_: Any, what: str, failure: BaseException) -> None:
            if what == supervisor_module.DOUBT_NOT_RETAINED:
                entered.set()
                assert leave.wait(30.0), "the rendezvous was never released"
            real_failed(self_, what, failure)

        monkeypatch.setattr(supervisor_module._Dispatched, "failed", held_record)
        box: dict = {}

        def call() -> None:
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                    log_path=_log("payload.log"),
                )
            except BaseException as raised:  # noqa: BLE001 - what the caller received is the result under test
                box["outcome"] = raised

        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        try:
            assert entered.wait(30.0), "the finish never recorded the latched retention"
            assert slot.authority_unknown, "the record was entered before the slot's latch store"
            kept = ownership.root_path(tuple(slot.spec.xdg_roots)[0]) / "kept-by-a-refused-wipe"
            kept.write_text("kept")
            _every_direct_use_refused(ownership, slot, kept)
            leave.set()
            caller.join(30.0)
            assert not caller.is_alive(), "the call was not answered"
            assert supervisor_module.DOUBT_NOT_RETAINED in box["outcome"].detail, box["outcome"]
            assert slot.operations == 0 and not slot.in_flight
            _never_released_as_held(sup, slot, ownership)
        finally:
            leave.set()
            caller.join(30.0)
            lock_copy.close()

    def test_every_call_the_finish_makes_after_its_latch_store_refused_leaves_the_authority_refusing(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control: once the slot is latched, every call the finish makes is refused at its entry (a
        ``MemoryError`` raised in its place, as an allocation refused at a call's entry raises) - its records and, on
        a tree that has one, its telling of the authority (``latch_unknown``, patched only where it exists).  With no
        supervisor gate run afterwards, the authority refuses every direct use as soon as the call returns.
        Earlier it answered them all until a later gate told it."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        _failed_retention(monkeypatch)
        refused: List[str] = []

        def refusing(name: str, real: Callable[..., None]) -> Callable[..., None]:
            def call(self_: Any, *args: Any) -> None:
                if slot.authority_unknown and sys._getframe(1).f_code.co_name == "_finish_dispatched":
                    refused.append(name)
                    raise MemoryError(f"{name} refused at its entry (injected)")
                real(self_, *args)

            return call

        for name in ("failed", "interruption"):
            monkeypatch.setattr(
                supervisor_module._Dispatched, name, refusing(name, getattr(supervisor_module._Dispatched, name)),
            )
        if hasattr(SlotOwnership, "latch_unknown"):
            monkeypatch.setattr(SlotOwnership, "latch_unknown", refusing("latch_unknown", SlotOwnership.latch_unknown))
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert "failed" in refused, f"the finish made no refused call after its latch store: {refused}"
            assert slot.authority_unknown and slot.operations == 0, outcome
            refusal = ownership.refusal()
            assert refusal is not None and "unknown" in refusal, f"the authority itself still holds: {refusal!r}"
            kept = ownership.root_path(tuple(slot.spec.xdg_roots)[0]) / "kept-by-a-refused-wipe"
            kept.write_text("kept")
            _every_direct_use_refused(ownership, slot, kept)
            _never_released_as_held(sup, slot, ownership)
        finally:
            lock_copy.close()

    @needs_bwrap
    def test_a_runtime_bound_to_an_authority_latched_unknown_builds_no_command(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """The direct holder no supervisor gate mediates: a real ``WorkerRuntime`` bound to the latched authority (as
        an injected factory's or a caller's own would be) builds no command, so no duplicate of the slot's lifetime
        lock is taken for a sandbox while a copy of it may be held."""
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        lock_copy = _LockCopy(sup, monkeypatch)
        _failed_retention(monkeypatch)
        command: Any = None
        try:
            outcome = sup.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=_log("payload.log"),
            )
            assert supervisor_module.DOUBT_NOT_RETAINED in outcome.detail and slot.authority_unknown, outcome
            runtime = WorkerRuntime(slot.spec, pool=sup._pool, siblings=(), ownership=ownership)
            with pytest.raises(ConfinementRefused, match="unknown"):
                command = runtime.payload_command(["true"])
            assert not any(child.entries for child in runtime._custody.children), "a command root took descriptors"
            _never_released_as_held(sup, slot, ownership)
        finally:
            if command is not None:
                command.close()
            lock_copy.close()


# ── What a failed construction's cleanup lets propagate ───────────────


_ORDINARY, _INTERRUPTION = "failure", "interruption"
#: (construction failure, cleanup failure, delivery): the four rows of the local table, raised directly, and the
#: competing-interruption row once more with both interruptions delivered by real SIGINTs.
_D3_CASES = [
    (_ORDINARY, _ORDINARY, "direct"), (_ORDINARY, _INTERRUPTION, "direct"),
    (_INTERRUPTION, _ORDINARY, "direct"), (_INTERRUPTION, _INTERRUPTION, "direct"),
    (_INTERRUPTION, _INTERRUPTION, "sigint"),
]
_D3_IDS = [f"{construction}-then-{cleanup}-{delivery}" for construction, cleanup, delivery in _D3_CASES]


def _original(kind: str, what: str) -> BaseException:
    """The construction's failure, carrying a cause, a context and a note of its own (as a raise far below leaves)."""
    made: BaseException = (
        RuntimeError(f"{what} failed (injected)") if kind == _ORDINARY
        else KeyboardInterrupt(f"{what} was interrupted (injected)")
    )
    made.__cause__ = ValueError(f"{what}: its own cause")
    made.__context__ = LookupError(f"{what}: its own context")
    made.add_note(f"{what}: its own note")
    return made


def _cleanup_failure(kind: str, what: str) -> BaseException:
    return RuntimeError(f"{what} failed (injected)") if kind == _ORDINARY else KeyboardInterrupt(
        f"{what} was interrupted (injected)"
    )


def _chain(exc: BaseException) -> Tuple[Any, ...]:
    """What is preserved of an exception: type and arguments, cause, context, suppression and notes."""
    return (
        type(exc), exc.args, exc.__cause__, exc.__context__, exc.__suppress_context__,
        tuple(getattr(exc, "__notes__", ())),
    )


class _Signals:
    """Real ``SIGINT``s this (main) thread raises itself at chosen points: the Python-level handler raises the next
    prepared interruption at the check point right after ``signal.raise_signal`` returns (Python-handled SIGINT)."""

    def __init__(self, *prepared: BaseException) -> None:
        self.prepared = list(prepared)
        self.delivered: List[BaseException] = []

    def _handler(self, signum: int, frame: Any) -> None:
        raised = self.prepared.pop(0)
        self.delivered.append(raised)
        raise raised

    def __enter__(self) -> "_Signals":
        assert threading.current_thread() is threading.main_thread()
        self.previous = signal.signal(signal.SIGINT, self._handler)
        return self

    def __exit__(self, *exc: Any) -> None:
        signal.signal(signal.SIGINT, self.previous)

    def deliver(self) -> None:
        signal.raise_signal(signal.SIGINT)


def _signalled(delivery: str, *prepared: BaseException) -> ContextManager[Optional[_Signals]]:
    return _Signals(*prepared) if delivery == "sigint" else contextlib.nullcontext()


class _CleanupFails:
    """Once ``armed``, the next close custody attempts really closes its descriptor and then fails (*modeled*: a Python
    stand-in for ``close(2)`` - the right is already taken, so the entry reads uncertain), with ``made`` raised directly
    or by a real ``SIGINT``'s handler."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, made: BaseException, signals: Optional[_Signals]) -> None:
        self.made = made
        self.armed = False
        self.fired: List[int] = []
        real_close = custody_module._close

        def close(fd: int) -> None:
            real_close(fd)
            if self.armed and not self.fired:
                self.fired.append(fd)
                if signals is not None:
                    signals.deliver()
                raise made

        monkeypatch.setattr(custody_module, "_close", close)

    def construction_step(self, original: BaseException, signals: Optional[_Signals]) -> Callable[..., None]:
        """A construction step that fails with ``original`` - raised directly or by a real ``SIGINT``'s handler - and
        arms the cleanup's failure."""

        def fail(*args: Any, **kwargs: Any) -> None:
            self.armed = True
            if signals is not None:
                signals.deliver()
                raise AssertionError("the SIGINT's handler did not raise the prepared interruption")
            raise original

        return fail

    def by_name(self, real: Callable[..., Any], signals: Optional[_Signals]) -> Callable[..., Any]:
        """A stand-in for a cleanup by name (``os.rmdir``, ``os.unlink``, *modeled*): once armed, its first call raises
        ``made`` - directly or by a real ``SIGINT``'s handler - without removing anything; until then, and after, the
        real call."""

        def remove(*args: Any, **kwargs: Any) -> Any:
            if self.armed and not self.fired:
                self.fired.append(-1)
                if signals is not None:
                    signals.deliver()
                raise self.made
            return real(*args, **kwargs)

        return remove


def _selected(
    caught: BaseException, original: BaseException, made: BaseException, chain: Tuple[Any, ...],
    construction: str, cleanup: str, signals: Optional[_Signals], root: CustodyRoot, *, released: bool = True,
) -> None:
    """The winner propagated as it is, the original's chain is as it was, the cleanup's failure kept its context, and
    both exceptions - the one not delivered included - are kept, as the objects they are, by ``root``, the custody that
    took the cut cleanup's descriptors.  ``released``: the cleanup was a descriptor release cut at a close,
    so the contest names what it left unsettled there (a cleanup by name - an unlink, a directory removal - may leave
    none)."""
    if signals is not None:
        assert signals.delivered == [original, made], "a SIGINT's handler did not raise its prepared interruption"
    expected = made if (construction, cleanup) == (_ORDINARY, _INTERRUPTION) else original
    assert caught is expected, f"{caught!r} propagated in place of {expected!r}"
    assert _chain(original) == chain, "the original failure's cause, context, suppression or notes were rewritten"
    assert made.__context__ is original and made.__cause__ is None and not made.__suppress_context__, (
        "the cleanup's failure no longer has the failure it interrupted as its context, as the interpreter chained it"
    )
    kept = [contest for contest in getattr(root, "contested", list)() if contest.cleanup is made]
    assert len(kept) == 1, f"the custody of the cut cleanup keeps no record of {made!r} beside {original!r}"
    [contest] = kept
    assert contest.failure is original and contest.prevailed is expected, contest
    assert contest.displaced is (original if expected is made else made), contest
    unsettled = root.unsettled()
    assert all(any(entry is found for found in unsettled) for entry in contest.unresolved()), (
        "the contest names an unsettled entry this custody does not hold"
    )
    assert contest.unresolved() or not released, "the contest is not kept with what the cut release left unsettled"


class TestCleanupPrecedence:
    """What a failed construction's own cleanup raises propagates in its place only
    when it outranks it - an interruption over an ordinary failure; within a class the original, already propagating
    (an original interruption over a later cleanup interruption) - and neither exception's cause, context,
    suppression or notes is rewritten.  Both exceptions are kept, as the objects they are, by the custody that took the
    cleanup's descriptors, beside what the cleanup did not finish - never read as released (``Contest``).  Earlier
    the command assembly raised its failure ``from`` the cleanup's exception (both chains rewritten, an ordinary
    failure kept over a cleanup interruption), and every other cleanup let its exception - an ordinary one too -
    escape in place of the original, an original interruption included.  Earlier the selection held, but the
    exception not delivered was kept nowhere."""

    @needs_bwrap
    @pytest.mark.parametrize(("construction", "cleanup", "delivery"), _D3_CASES, ids=_D3_IDS)
    def test_a_failed_command_assembly(self, tmp_path, monkeypatch, construction, cleanup, delivery):
        """``WorkerRuntime._command_for``: ``_bwrap_argv`` fails after every command descriptor is held; the command
        root's release fails at its first close.  The root is not retired: its records stay with the runtime."""
        pool, _slot, spec = _layout(tmp_path)
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        runtime._require_ownership(create=True)
        original = _original(construction, "the command assembly")
        made = _cleanup_failure(cleanup, "the command root's release")
        try:
            with _signalled(delivery, original, made) as signals:
                fails = _CleanupFails(monkeypatch, made, signals)
                monkeypatch.setattr(runtime, "_bwrap_argv", fails.construction_step(original, signals))
                chain = _chain(original)
                before = _fd_table()
                with pytest.raises(BaseException) as caught:
                    runtime.payload_command(["true"])
            assert fails.fired, "the cleanup never met its injected failure"
            [root] = [child for child in runtime._custody.children if child.owner == "payload command"]
            _selected(caught.value, original, made, chain, construction, cleanup, signals, root)
            assert root.unsettled() and not root.held(), "the cut release read as complete, or left one unattempted"
            assert _fd_table() == before, "a descriptor the failed assembly took is still open"
        finally:
            runtime.stop()

    @pytest.mark.parametrize("site", ["before_the_authority", "after_the_authority"])
    @pytest.mark.parametrize(("construction", "cleanup", "delivery"), _D3_CASES, ids=_D3_IDS)
    def test_a_failed_acquisition(self, tmp_path, monkeypatch, site, construction, cleanup, delivery):
        """``SlotOwnership.acquire``: the original is raised before the authority object exists
        (``_reap_stale_stages``; the first handler releases what was taken) or after it (``_load_record``; the second
        handler closes the authority); the release fails at its first close.  Every descriptor taken is closed or an
        uncertain record in the caller's custody."""
        pool, _slot, spec = _layout(tmp_path)
        creator = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("creator"))
        creator.establish(create=True)
        creator.close()
        original = _original(construction, "the acquisition")
        made = _cleanup_failure(cleanup, "the acquisition's release")
        caller = CustodyRoot("the caller")
        with _signalled(delivery, original, made) as signals:
            fails = _CleanupFails(monkeypatch, made, signals)
            step = fails.construction_step(original, signals)
            if site == "before_the_authority":
                monkeypatch.setattr(SlotOwnership, "_reap_stale_stages", staticmethod(step))
            else:
                monkeypatch.setattr(SlotOwnership, "_load_record", step)
            chain = _chain(original)
            before = _fd_table()
            with pytest.raises(BaseException) as caught:
                SlotOwnership.acquire(spec, pool=pool, create=False, custody=caller)
        assert fails.fired, "the cleanup never met its injected failure"
        [taken] = caller.children
        _selected(caught.value, original, made, chain, construction, cleanup, signals, taken)
        assert taken.unsettled() and not taken.held(), "the cut release read as complete, or left one unattempted"
        assert _fd_table() == before, "a descriptor the failed acquisition took is still open"

    @pytest.mark.parametrize(("construction", "cleanup", "delivery"), _D3_CASES, ids=_D3_IDS)
    def test_a_failed_log_sink(self, make_supervisor, monkeypatch, construction, cleanup, delivery):
        """``Supervisor._log_sink``: the metadata duplicate fails after the pool duplicate is in the operation's
        custody; the sink's release fails at its first close.  The record stays in the operation's custody."""
        sup = make_supervisor()
        supervisor_tests._claimed(sup)
        slot = sup._slot("slot-1")
        original = _original(construction, "the log sink")
        made = _cleanup_failure(cleanup, "the log sink's release")
        custody = CustodyRoot("an operation's custody")
        with _signalled(delivery, original, made) as signals:
            fails = _CleanupFails(monkeypatch, made, signals)
            monkeypatch.setattr(slot.ownership, "dup_meta_fd", fails.construction_step(original, signals))
            chain = _chain(original)
            before = _fd_table()
            with pytest.raises(BaseException) as caught:
                sup._log_sink(slot, custody)
        assert fails.fired, "the cleanup never met its injected failure"
        _selected(caught.value, original, made, chain, construction, cleanup, signals, custody)
        assert custody.entries and custody.unsettled() and not custody.held(), custody.evidence()
        assert _fd_table() == before, "a descriptor the failed sink took is still open"


class _SiteContext:
    """What one cleanup site's setup needs: where to build, how to patch, the prepared failures, and what to undo."""

    def __init__(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: _CleanupFails, original: BaseException,
        signals: Optional[_Signals],
    ) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.fails = fails
        self.original = original
        self.signals = signals
        self.undo: List[Callable[[], Any]] = []

    def step(self) -> Callable[..., None]:
        """The construction step that fails with the original (``_CleanupFails.construction_step``)."""
        return self.fails.construction_step(self.original, self.signals)

    def authority(self, *, establish: bool = True) -> SlotOwnership:
        """A real authority over a fresh pool, closed afterwards."""
        pool, _slot, spec = _layout(self.tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("the site's caller"))
        self.undo.append(owner.close)
        if establish:
            owner.establish(create=True)
        return owner

    def root(self, owner: str) -> CustodyRoot:
        """A caller's own custody root, drained afterwards."""
        root = CustodyRoot(owner)
        self.undo.append(root.drain)
        return root

    def directory(self, name: str) -> int:
        """An ``O_PATH`` descriptor of a fresh directory, taken before the descriptor table is read, closed afterwards."""
        path = self.tmp_path / name
        path.mkdir()
        fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        self.undo.append(lambda: os.close(fd))
        return fd

    def during(self, call: Callable[[], Any], *patches: Tuple[Any, str, Any]) -> Callable[[], Any]:
        """``call`` with ``patches`` in place for its own duration only (``os`` functions every caller shares)."""

        def run() -> Any:
            with self.monkeypatch.context() as patch:
                for target, name, value in patches:
                    patch.setattr(target, name, value)
                return call()

        return run


_SiteSetup = Callable[[_SiteContext], Tuple[Callable[[], Any], Callable[[BaseException], CustodyRoot]]]


def _site_directory_chain(ctx: _SiteContext) -> Any:
    root = ctx.root("the chain's caller")
    (ctx.tmp_path / "a").mkdir()
    ctx.monkeypatch.setattr(slot_identity_module, "_open_child_entry", ctx.step())
    return lambda: slot_identity_module.open_directory_chain(ctx.tmp_path / "a" / "b", custody=root), lambda _: root


def _site_pool_preflight(ctx: _SiteContext) -> Any:
    root = ctx.root("the preflight's caller")
    ctx.monkeypatch.setattr(slot_identity_module, "_open_child_entry", ctx.step())
    return lambda: slot_identity_module.refuse_symlinked_pool(ctx.tmp_path / "pool", custody=root), lambda _: root


def _site_pinned_entry(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    root = ctx.root("the pin's caller")
    pinned = owner.identity().pinned(slot_identity_module.SLOT_PIN)
    ctx.monkeypatch.setattr(slot_identity_module, "_check_durable_identity", ctx.step())
    return lambda: slot_identity_module.open_pinned_entry(root, pinned, label="the slot pin"), lambda _: root


def _site_fresh_entry(ctx: _SiteContext) -> Any:
    root = ctx.root("the creation's caller")
    parent = ctx.directory("parent")
    ctx.monkeypatch.setattr(slot_identity_module, "_require_fresh_directory", ctx.step())
    return lambda: slot_identity_module._create_fresh_entry(root, parent, "fresh", "a fresh directory"), lambda _: root


def _site_identity_directory(ctx: _SiteContext) -> Any:
    root = ctx.root("the identity directory's caller")
    pool_fd = ctx.directory("meta-pool")
    ctx.monkeypatch.setattr(slot_identity_module, "_require_fresh_directory", ctx.step())
    return lambda: SlotOwnership._open_meta(pool_fd, create=True, custody=root), lambda _: root


def _site_control_lock(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    root = ctx.root("the control lock's caller")
    ctx.monkeypatch.setattr(slot_identity_module, "capture_lock", ctx.step())
    return (
        lambda: SlotOwnership._lock_control_file(owner._meta_entry.fd, "site.lock", owner.declaration, "", root),
        lambda _: root,
    )


def _site_declared_shape(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    root = ctx.root("the shape validation's caller")
    real_open, step, opened = slot_identity_module._open_child_entry, ctx.step(), []

    def open_child(*args: Any, **kwargs: Any) -> Any:
        if opened:
            return step()
        opened.append(True)  # the slot directory: held, then a root fails to open
        return real_open(*args, **kwargs)

    ctx.monkeypatch.setattr(slot_identity_module, "_open_child_entry", open_child)
    return lambda: SlotOwnership._validate_declared_shape(owner._pool_entry.fd, owner.declaration, root), lambda _: root


def _site_new_root(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    step = ctx.step()
    ctx.monkeypatch.setattr(SlotOwnership, "_lock_pinned_directory", lambda self_, entry, label: step())
    return (
        lambda: owner._directory_fd("extra", owner._slot_entry.fd, "extra", existing=None, create=True),
        lambda _: owner.custody,
    )


def _site_lifetime_lock(ctx: _SiteContext) -> Any:
    owner = ctx.authority(establish=False)
    ctx.monkeypatch.setattr(slot_identity_module, "capture_lock", ctx.step())
    return lambda: owner._ensure_lifetime_lock(dev=1, ino=2), lambda _: owner.custody


def _site_record_read(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    return ctx.during(owner._load_record, (os, "read", ctx.step())), lambda _: owner.custody


def _site_pool_reobservation(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    ctx.monkeypatch.setattr(slot_identity_module, "descriptor_identity", ctx.step())
    return owner._verify_held_paths, lambda _: owner.custody


def _staged_failure(ctx: _SiteContext, at: int) -> SlotOwnership:
    """An authority whose slot creation fails at its ``at``-th held-directory check (1: staged, 2: published)."""
    owner = ctx.authority(establish=False)
    real_check, step, checks = slot_identity_module._check_held_directory, ctx.step(), []

    def check(*args: Any, **kwargs: Any) -> Any:
        checks.append(True)
        return step() if len(checks) == at else real_check(*args, **kwargs)

    ctx.monkeypatch.setattr(slot_identity_module, "_check_held_directory", check)
    return owner


def _site_slot_discard(ctx: _SiteContext) -> Any:
    owner = _staged_failure(ctx, 1)
    return (
        ctx.during(owner._create_slot, (slot_identity_module, "remove_slot_entry",
                                       ctx.fails.by_name(slot_identity_module.remove_slot_entry, ctx.signals))),
        lambda _: owner.custody,
    )


def _site_slot_release(ctx: _SiteContext) -> Any:
    owner = _staged_failure(ctx, 2)
    return owner._create_slot, lambda _: owner.custody


def _site_stale_stage(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    key = owner._record_name[: -len(".json")]
    stage = f"{slot_identity_module.STAGE_PREFIX}{key[len('slot-'):]}-site"
    (owner.pool_root / slot_identity_module.META_DIRNAME / stage / "nested").mkdir(parents=True)
    meta_fd = owner._meta_entry.fd
    real_listdir, step = os.listdir, ctx.step()

    def listing(target: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(target, int) and target != meta_fd:
            return step()  # listing the stale stage itself, once it is held
        return real_listdir(target, *args, **kwargs)

    return (
        ctx.during(lambda: SlotOwnership._reap_stale_stages(meta_fd, key, owner.custody), (os, "listdir", listing)),
        lambda _: owner.custody,
    )


def _site_record_write(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    identity = owner.identity()
    return ctx.during(lambda: owner._write_record(identity), (os, "write", ctx.step())), lambda _: owner.custody


def _site_record_unlink(ctx: _SiteContext) -> Any:
    owner = ctx.authority()
    identity = owner.identity()
    return (
        ctx.during(
            lambda: owner._write_record(identity),
            (os, "rename", ctx.step()), (os, "unlink", ctx.fails.by_name(os.unlink, ctx.signals)),
        ),
        lambda _: owner.custody,
    )


def _site_evidence_root(ctx: _SiteContext) -> Any:
    evidence = ctx.tmp_path / "evidence"
    (evidence / "inner").mkdir(parents=True)
    os.chmod(evidence, 0o700)
    os.chmod(evidence / "inner", 0o700)
    ctx.monkeypatch.setattr(supervisor_module, "_mount_id", ctx.step())

    def declaration_custody(caught: BaseException) -> CustodyRoot:
        """The declaration's own root, which a refused declaration leaves to the frames of what propagated."""
        frames = caught.__traceback__
        while frames is not None:
            if frames.tb_frame.f_code is supervisor_module._declare_evidence_root.__code__:
                return frames.tb_frame.f_locals["custody"]
            frames = frames.tb_next
        raise AssertionError("the declaration's frame is not among what propagated")

    return lambda: supervisor_module._declare_evidence_root(str(evidence), ctx.tmp_path / "pool"), declaration_custody


#: Every converted cleanup site the precedence tests above do not reach, by the function whose handler it is.
_SITES: Dict[str, _SiteSetup] = {
    "open_directory_chain": _site_directory_chain,
    "refuse_symlinked_pool": _site_pool_preflight,
    "open_pinned_entry": _site_pinned_entry,
    "_create_fresh_entry": _site_fresh_entry,
    "SlotOwnership._open_meta": _site_identity_directory,
    "SlotOwnership._lock_control_file": _site_control_lock,
    "SlotOwnership._validate_declared_shape": _site_declared_shape,
    "SlotOwnership._directory_fd": _site_new_root,
    "SlotOwnership._ensure_lifetime_lock": _site_lifetime_lock,
    "SlotOwnership._load_record": _site_record_read,
    "SlotOwnership._verify_held_paths": _site_pool_reobservation,
    "SlotOwnership._create_slot[discard]": _site_slot_discard,
    "SlotOwnership._create_slot[release]": _site_slot_release,
    "SlotOwnership._reap_stale_stages": _site_stale_stage,
    "SlotOwnership._write_record[release]": _site_record_write,
    "SlotOwnership._write_record[unlink]": _site_record_unlink,
    "_declare_evidence_root": _site_evidence_root,
}
#: The sites whose cleanup is by name (a directory removal, an unlink), not a release cut at a close.
_BY_NAME = frozenset({"SlotOwnership._create_slot[discard]", "SlotOwnership._write_record[unlink]"})


class TestEveryCleanupSiteKeepsItsContest:
    """At every other converted cleanup site: the four rows of the local table raised directly, and the
    competing-interruption row once more with both interruptions delivered by real ``SIGINT``s.  The winner propagates
    as it is, neither chain is rewritten, both exceptions are kept by the custody that took the cleanup's descriptors
    (``Contest``), and every descriptor the failed construction opened is closed or still registered there.  These
    sites had no discriminating test of their own: earlier the selection held and the exception not delivered was
    kept nowhere; earlier a cleanup's exception, an ordinary one too, displaced the original."""

    @pytest.mark.parametrize("site", sorted(_SITES))
    @pytest.mark.parametrize(("construction", "cleanup", "delivery"), _D3_CASES, ids=_D3_IDS)
    def test_a_failed_construction(self, tmp_path, monkeypatch, site, construction, cleanup, delivery):
        original = _original(construction, f"{site}'s construction")
        made = _cleanup_failure(cleanup, f"{site}'s cleanup")
        ctx: Optional[_SiteContext] = None
        try:
            with _signalled(delivery, original, made) as signals:
                fails = _CleanupFails(monkeypatch, made, signals)
                ctx = _SiteContext(tmp_path, monkeypatch, fails, original, signals)
                call, custody_of = _SITES[site](ctx)
                chain = _chain(original)
                before = _fd_table()
                with pytest.raises(BaseException) as caught:
                    call()
            assert fails.fired, "the cleanup never met its injected failure"
            root = custody_of(caught.value)
            _selected(
                caught.value, original, made, chain, construction, cleanup, signals, root,
                released=site not in _BY_NAME,
            )
            opened = set(_fd_table()) - set(before)
            registered = {entry.number for entry in root.walk() if entry.state == REGISTERED}
            assert opened <= registered, f"descriptors {sorted(opened - registered)} are open and in no custody"
        finally:
            for undo in reversed(ctx.undo if ctx is not None else []):
                try:
                    undo()
                except BaseException:  # noqa: BLE001 - the instrument's own release, after every observation
                    pass


def _events(slot: Any) -> List[Dict[str, Any]]:
    """Every event the slot's outcome book retains, in order."""
    book = slot.outcomes
    found = [event for outcome_id in book.records for event in book.snapshot(outcome_id, lease_pin=None)["events"]]
    return sorted(found, key=lambda event: event["seq"])


class _InterruptedCommand:
    """One sandbox command build of a real ``WorkerRuntime``, chosen by ``target(inner, x11_server)``, fails with an
    ordinary identity refusal after its descriptors are held; its command root's release is then interrupted at its
    first close by a real ``SIGINT`` the main thread raises itself (``_Signals``; the close is *modeled*: it really
    closes, then the handler raises).  D3's E+Q row at ``WorkerRuntime._command_for``: the interruption propagates in
    place of the refusal, with the refusal as its context."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, target: Callable[[Sequence[str], bool], bool]) -> None:
        self.refused = SlotIdentityRefused(
            f"{slot_identity_module.IDENTITY_REFUSED}the command's identity no longer holds (injected)"
        )
        self.interrupted = KeyboardInterrupt("the command root's release was interrupted (injected)")
        self.signals = _Signals(self.interrupted)
        self.fails = _CleanupFails(monkeypatch, self.interrupted, self.signals)
        step = self.fails.construction_step(self.refused, None)
        real_argv = WorkerRuntime._bwrap_argv

        def argv(plan: Any, inner: Sequence[str], *, x11_server: bool = False, sync_fd: int) -> List[str]:
            if not self.fails.armed and target(inner, x11_server):
                step()
            return real_argv(plan, inner, x11_server=x11_server, sync_fd=sync_fd)

        monkeypatch.setattr(WorkerRuntime, "_bwrap_argv", staticmethod(argv))

    def delivered(self, caught: BaseException) -> None:
        """The interruption propagated as it is, the refusal its context; both are kept by the command's root."""
        assert self.fails.fired and self.signals.delivered == [self.interrupted], "the cleanup was never interrupted"
        assert caught is self.interrupted, f"{caught!r} was delivered in place of the cleanup's interruption"
        assert self.interrupted.__context__ is self.refused and self.interrupted.__cause__ is None

    def kept_by(self, runtime: WorkerRuntime) -> Any:
        contests = [contest for contest in runtime._custody.contested() if contest.cleanup is self.interrupted]
        assert len(contests) == 1, "the runtime's custody keeps no record of the interrupted command cleanup"
        [contest] = contests
        assert contest.failure is self.refused and contest.prevailed is self.interrupted, contest
        assert contest.unresolved(), "the cut release left nothing the contest names unsettled"
        return contest


def _standin_supervisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness: Any, built: List[WorkerRuntime],
) -> Supervisor:
    """A supervisor over real ``WorkerRuntime``s whose daemons are host stand-ins under real keepers (the envelope
    lifetime tests' harness): every command is really assembled by ``_command_for``; nothing confined is launched."""
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self_: [])
    pool = tmp_path / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    (tmp_path / "logs").mkdir(exist_ok=True)
    spec = envelope_tests._make_spec(pool, "slot-1", ":165")

    def factory(declared: Any) -> WorkerRuntime:
        runtime = WorkerRuntime(
            declared, pool=pool, siblings=(), bus_owner="supervisor", runner=harness.make_runner(),
            popen=harness.make_popen(), bus_popen=harness.make_bus_popen(), bus_probe=harness.make_bus_probe(),
        )
        built.append(runtime)
        return runtime

    return Supervisor([spec], pool=pool, runtime_factory=factory, wiper=lambda roots: None, evidence_root=tmp_path)


@pytest.mark.skipif(not envelope_tests._prctl_available(), reason="the keepers need prctl(PR_SET_CHILD_SUBREAPER)")
class TestAnInterruptedCommandCleanupInItsCallers:
    """The consequence of D3's E+Q row at ``WorkerRuntime._command_for`` for the callers that used to receive a
    ``ConfinementRefused`` there: the supervisor's claim of a new envelope (its display command, and its bus command
    once the display's keeper is running - a partial start) and a bounded dispatch's payload command.  The interruption
    is delivered; no receipt reads ready or clean; what the start launched is retired; the operation is never counted;
    the command root's descriptors stay accounted with the contest beside them.  Real keepers, host stand-in daemons."""

    def test_an_interrupted_display_command_fails_the_claim_and_retires_the_envelope(self, tmp_path, monkeypatch):
        harness = envelope_tests.StandinHarness(tmp_path)
        built: List[WorkerRuntime] = []
        sup = _standin_supervisor(tmp_path, monkeypatch, harness, built)
        command = _InterruptedCommand(monkeypatch, lambda inner, x11_server: x11_server)
        try:
            with command.signals:
                with pytest.raises(BaseException) as caught:
                    sup.claim("slot-1")
            command.delivered(caught.value)
            slot = sup._slot("slot-1")
            assert slot.runtime is None and not slot.ready and slot.lease is None, slot.to_dict()
            events = _events(slot)
            assert [event["event"] for event in events if event["event"] == "start_raised"] == ["start_raised"]
            assert any(event.get("judgment") == "failed" and event.get("reason") == "start_raised" for event in events)
            [runtime] = built
            assert runtime._stopped, "the envelope the failed start prepared was not retired"
            assert harness.standin_pids == [], "a daemon was launched after its command failed"
            command.kept_by(runtime)
        finally:
            sup.shutdown()
            harness.cleanup()

    def test_an_interrupted_bus_command_after_the_display_keeper_started_retires_it(self, tmp_path, monkeypatch):
        harness = envelope_tests.StandinHarness(tmp_path)
        built: List[WorkerRuntime] = []
        sup = _standin_supervisor(tmp_path, monkeypatch, harness, built)
        command = _InterruptedCommand(monkeypatch, lambda inner, x11_server: bool(inner) and inner[0] == "dbus-daemon")
        try:
            with command.signals:
                with pytest.raises(BaseException) as caught:
                    sup.claim("slot-1")
            command.delivered(caught.value)
            [display] = harness.standin_pids
            assert not envelope_tests._is_alive(display), "the display the partial start launched still runs"
            slot = sup._slot("slot-1")
            assert slot.runtime is None and not slot.ready and slot.lease is None, slot.to_dict()
            events = _events(slot)
            [raised] = [event for event in events if event["event"] == "start_raised"]
            assert raised["retirement"]["kind"] in ("clean", "unclean", "unreadable"), raised
            assert any(event.get("judgment") == "failed" and event.get("reason") == "start_raised" for event in events)
            [runtime] = built
            assert runtime._stopped, "the envelope the partial start launched was not retired"
            command.kept_by(runtime)
        finally:
            sup.shutdown()
            harness.cleanup()

    def test_an_interrupted_payload_command_is_delivered_and_never_counted(self, tmp_path, monkeypatch):
        harness = envelope_tests.StandinHarness(tmp_path)
        built: List[WorkerRuntime] = []
        sup = _standin_supervisor(tmp_path, monkeypatch, harness, built)
        try:
            lease = sup.claim("slot-1")
            assert not isinstance(lease, WorkerRefusal), lease
            command = _InterruptedCommand(monkeypatch, lambda inner, x11_server: "test-payload" in inner)
            with command.signals:
                with pytest.raises(BaseException) as caught:
                    sup.run_payload_bounded(
                        lease, ["test-payload"], timeout=30.0, log_path=tmp_path / "logs" / "payload.log",
                    )
            command.delivered(caught.value)
            slot = sup._slot("slot-1")
            assert slot.operations == 0 and not slot.in_flight, "an operation whose command never existed is counted"
            [record] = list(sup._finalizations)
            assert not record.admitted and not record.counted and record.command is None, record.describe()
            assert not (tmp_path / "logs" / "payload.log").exists(), "a payload log was published"
            [runtime] = built
            command.kept_by(runtime)
        finally:
            sup.shutdown()
            harness.cleanup()


# ── every contest kept for as long as anything it names is owed ───────


class _Followed(KeyboardInterrupt):
    """A prepared cleanup interruption a weak reference can follow (one of a built-in exception class cannot be)."""


def _alive(refs: Sequence[Callable[[], Any]]) -> List[bool]:
    """Which of ``refs`` still reach their object once every unreachable cycle is collected."""
    gc.collect()
    return [ref() is not None for ref in refs]


def _cut_chains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root: CustodyRoot, count: int,
) -> List[Tuple[Callable[[], Any], Callable[[], Any]]]:
    """``count`` failed ``open_directory_chain`` calls on ``root``, each to a missing child (the product's own
    refusal), each cleanup interrupted by a real ``SIGINT`` (``_Signals``) at ``_release_on_failure``'s entry, before
    any close attempt: every chain leaves its last directory registered.  Weak references to each (failure, cleanup)
    pair, in order; the caller holds neither exception."""
    (tmp_path / "present").mkdir(exist_ok=True)
    signals = _Signals(*(_Followed(f"cleanup {n} was interrupted (injected)") for n in range(count)))

    def landing(entries: Any) -> None:
        signals.deliver()
        raise AssertionError("the SIGINT's handler did not raise its prepared interruption")

    pairs: List[Tuple[Callable[[], Any], Callable[[], Any]]] = []
    with monkeypatch.context() as patch:
        patch.setattr(slot_identity_module, "_release_on_failure", landing)
        with signals:
            for n in range(count):
                try:
                    slot_identity_module.open_directory_chain(tmp_path / "present" / f"missing-{n}", custody=root)
                except KeyboardInterrupt as delivered:
                    assert delivered is signals.delivered[n], "the cleanup's interruption was not delivered as it is"
                    assert isinstance(delivered.__context__, SlotIdentityRefused), delivered.__context__
                    pairs.append((weakref.ref(delivered.__context__), weakref.ref(delivered)))
                else:
                    raise AssertionError("a chain to a missing directory was opened")
    signals.delivered.clear()
    return pairs


def _refused(made: BaseException) -> type:
    """A ``Contest`` whose construction raises ``made`` once the returned class's ``armed`` is set and its ``allowed``
    constructions are used up (model control: making a contest record is refused, as an allocation would be)."""

    class Refused(custody_module.Contest):
        __slots__ = ()
        armed = False
        allowed = 0

        def __init__(self) -> None:
            if Refused.armed:
                if Refused.allowed <= 0:
                    raise made
                Refused.allowed -= 1
            super().__init__()

    return Refused


class TestEveryContestIsKept:
    """A root kept its first four contests and only counted
    the rest, so from the fifth contest on one root both exceptions were lost while the descriptors their cleanups left
    stayed held; and a contest whose obligation was discharged stayed, with its tracebacks, until the root's next
    registration.  The six blank records that replaced the
    cap were one reserve its root's overlapping constructions shared, so the seventh of seven parked constructions
    found it used up and lost its pair when the record's allocation was refused.  Now every contest is written into a
    record its own construction was admitted for before its first effect (``CustodyRoot.admit``), kept for as long as
    anything it names is owed - an unsettled descriptor, or a name a cleanup by name may have left - and let go of by
    the settlement that discharges the last of it; a detach never drops one still owed."""

    def test_every_contest_on_one_root_keeps_both_exceptions_while_its_descriptor_is_held(self, tmp_path, monkeypatch):
        """Real SIGINTs at ``_release_on_failure``'s entry: nine contests on one caller's root.  Earlier the fifth
        to the ninth were counted (``contests_unkept``) and both of their exceptions went with the delivered one."""
        before = _fd_table()
        root = CustodyRoot("one caller's root")
        pairs = _cut_chains(tmp_path, monkeypatch, root, 9)
        assert all(_alive([ref for pair in pairs for ref in pair])), "a contest's exception went while its descriptor is held"
        contests = root.contested()
        assert [(contest.failure, contest.cleanup) for contest in contests] == [(f(), c()) for f, c in pairs]
        held = root.held()
        assert len(held) == 9, root.evidence()
        for contest, entry in zip(contests, held):
            assert contest.prevailed is contest.cleanup and contest.unresolved() == [entry], contest
        assert root.drain() == [] and _fd_table() == before

    def test_a_contest_is_let_go_of_by_the_settlement_that_discharges_it(self, tmp_path, monkeypatch):
        """No registration follows the cuts: releasing each held descriptor lets go of its own contest - both
        exceptions collected - and of no other.  Previously every settled contest stayed until the root's next
        registration."""
        root = CustodyRoot("one caller's root")
        pairs = _cut_chains(tmp_path, monkeypatch, root, 6)
        for index, entry in enumerate(root.held()):
            assert release(entry) == CLOSED
            alive = _alive([ref for pair in pairs for ref in pair])
            assert alive == [n > index for n in range(6) for _ in range(2)], f"after settling contest {index}: {alive}"
            assert len(root.contested()) == 5 - index
        assert gc.garbage == []

    def test_the_deepest_contested_unwinding_is_recorded_with_no_record_left_to_make(self, tmp_path, monkeypatch):
        """Model control (direct raises; each release's close stand-in really closes first - *modeled*): an acquisition
        whose stale-stage walk fails at its depth limit and whose every release on the way out fails - five nested
        walks and the acquisition's own handler, six contests on one root with no registration between them - while
        making a contest record is refused from the failure on.  Each contest is written into the record its own
        frame's admission made before that frame's first effect; earlier the fifth and the sixth were counted, not
        kept."""
        pool, _slot, spec = _layout(tmp_path)
        creator = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("creator"))
        creator.establish(create=True)
        key = creator._record_name[: -len(".json")]
        creator.close()
        stage = pool / slot_identity_module.META_DIRNAME / f"{slot_identity_module.STAGE_PREFIX}{key[len('slot-'):]}-deep"
        (stage / "a" / "b" / "c" / "d").mkdir(parents=True)
        deepest = (stage / "a" / "b" / "c" / "d").stat().st_ino
        original = RuntimeError("the stale-stage walk failed at its depth limit (injected)")
        refused = _refused(MemoryError("a contest record cannot be made now (injected)"))
        made: List[BaseException] = []
        real_listdir, real_close = os.listdir, custody_module._close

        def listing(target: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(target, int) and os.fstat(target).st_ino == deepest:
                refused.armed = True
                raise original
            return real_listdir(target, *args, **kwargs)

        def close(fd: int) -> None:
            real_close(fd)
            if refused.armed:
                made.append(RuntimeError(f"release {len(made) + 1} failed after its close (injected)"))
                raise made[-1]

        monkeypatch.setattr(custody_module, "Contest", refused)
        monkeypatch.setattr(custody_module, "_close", close)
        caller = CustodyRoot("the caller")
        before = _fd_table()
        with monkeypatch.context() as patch:
            patch.setattr(os, "listdir", listing)
            with pytest.raises(BaseException) as caught:
                SlotOwnership.acquire(spec, pool=pool, create=False, custody=caller)
        assert caught.value is original, f"{caught.value!r} propagated: a contest record had to be made at a cleanup"
        [taken] = caller.children
        contests = taken.contested()
        assert len(contests) == 6, [contest.evidence() for contest in contests]
        assert all(contest.failure is original and contest.prevailed is original for contest in contests), contests
        assert [contest.cleanup for contest in contests] == made[:6], contests
        assert all(contest.unresolved() for contest in contests), "a contest names nothing its cut release left"
        assert _fd_table() == before, "a descriptor the failed acquisition took is still open"

    @pytest.mark.parametrize("refused_at", ["the chain", "the creation inside it"])
    def test_a_construction_whose_admission_cannot_be_made_raises_before_its_first_effect(
        self, tmp_path, monkeypatch, refused_at,
    ):
        """Model control: making a contest record is refused (``Contest`` raises ``MemoryError``) at a construction's
        admission - ``open_directory_chain``'s own, or, its own made, that of the directory creation it nests.  The
        refused construction raises before its first effect: nothing is registered, opened or created for it.  The
        chain around a refused creation releases what it holds as after any ordinary failure, so nothing is left open
        or held and no contest is kept.  Earlier a registration only topped up a reserve its root shared, which was
        full: nothing was refused and the directory was created."""
        (tmp_path / "present").mkdir()
        target = tmp_path / "present" / "created"
        root = CustodyRoot("the chain's caller")
        made = MemoryError("a contest record cannot be made now (injected)")
        refused = _refused(made)
        refused.allowed = 0 if refused_at == "the chain" else 1
        refused.armed = True
        monkeypatch.setattr(custody_module, "Contest", refused)
        before = _fd_table()
        with pytest.raises(MemoryError) as caught:
            slot_identity_module.open_directory_chain(target, custody=root, create=True)
        assert caught.value is made, caught.value
        assert not target.exists(), "the construction whose admission was refused created its directory"
        assert _fd_table() == before, "a descriptor is open after the refused admission"
        assert root.held() == [] and root.unsettled() == [] and root.contested() == [], root.evidence()
        if refused_at == "the chain":
            assert root.entries == [], "the chain registered an entry after its admission was refused"

    @pytest.mark.parametrize("unwinding", ["in turn", "at once"])
    def test_overlapping_constructions_on_one_root_keep_every_contest_while_no_record_can_be_made(
        self, tmp_path, monkeypatch, unwinding,
    ):
        """Nine public ``open_directory_chain`` calls on one caller's root, each on its
        own thread and each failing on its own missing directory, are held at ``_release_on_failure``'s entry until
        all nine are there - every admission and registration made, no further one to come - and only then is making
        a contest record refused (model control: ``Contest`` raises ``MemoryError``).  Each cleanup is then cut at its
        entry (a prepared interruption raised directly; nothing released), in turn or all at once.  Every pair is kept
        as the very exceptions, with the descriptor its cleanup left, after the delivered exceptions are dropped, and
        each goes with the settlement of its own descriptor.  Earlier the nine shared one six-record reserve: from
        the seventh contest on the record had to be made at the cleanup, the refusal propagated in place of the
        interruption and the pair was lost while its descriptor stayed held."""
        count = 9
        before = _fd_table()
        root = CustodyRoot("one caller's root, nine constructions")
        refused = _refused(MemoryError("a contest record cannot be made now (injected)"))
        monkeypatch.setattr(custody_module, "Contest", refused)
        (tmp_path / "present").mkdir()
        parked = [threading.Event() for _ in range(count)]
        go = [threading.Event() for _ in range(count)]
        which: Dict[int, int] = {}
        refs: List[Dict[str, Callable[[], Any]]] = [{} for _ in range(count)]
        cut: List[Tuple[Any, ...]] = [() for _ in range(count)]
        delivered: List[Optional[str]] = [None] * count

        def landing(entries: Any) -> None:
            index = which[threading.get_ident()]
            failure = sys.exception()
            assert isinstance(failure, SlotIdentityRefused), failure
            cleanup = _Followed(f"cleanup {index} was cut at its entry (injected)")
            refs[index] = {"failure": weakref.ref(failure), "cleanup": weakref.ref(cleanup)}
            cut[index] = tuple(entries)
            del failure
            parked[index].set()
            assert go[index].wait(30), "the construction was never let go"
            raise cleanup

        def construction(index: int) -> None:
            which[threading.get_ident()] = index
            try:
                slot_identity_module.open_directory_chain(tmp_path / "present" / f"missing-{index}", custody=root)
            except _Followed as caught:
                delivered[index] = "cleanup" if refs[index]["cleanup"]() is caught else "another interruption"
            except BaseException as caught:  # noqa: BLE001 - recorded, then asserted on the main thread
                delivered[index] = repr(caught)
            else:
                delivered[index] = "opened"

        threads = [threading.Thread(target=construction, args=(index,)) for index in range(count)]
        with monkeypatch.context() as patch:
            patch.setattr(slot_identity_module, "_release_on_failure", landing)
            for thread in threads:
                thread.start()
            assert all(event.wait(30) for event in parked), "not every construction reached its cleanup"
            registered = list(root.entries)
            refused.armed = True
            if unwinding == "in turn":
                for index, thread in enumerate(threads):
                    go[index].set()
                    thread.join(30)
            else:
                for event in go:
                    event.set()
                for thread in threads:
                    thread.join(30)
            refused.armed = False
        assert not any(thread.is_alive() for thread in threads)
        assert delivered == ["cleanup"] * count, delivered
        assert list(root.entries) == registered, "an entry was registered while the constructions unwound"
        pairs = [(row["failure"], row["cleanup"]) for row in refs]
        assert all(_alive([ref for pair in pairs for ref in pair])), "a contest's exception went while its descriptor is held"
        contests = root.contested()
        assert len(contests) == count, [contest.evidence() for contest in contests]
        for index, (failure, cleanup) in enumerate(pairs):
            [contest] = [contest for contest in contests if contest.failure is failure()]
            assert contest.cleanup is cleanup() and contest.prevailed is cleanup(), contest
            assert contest.entries == cut[index] and contest.unresolved() == list(cut[index]), contest.evidence()
            assert all(entry.state == REGISTERED for entry in cut[index]), contest.evidence()
        del contests, contest
        for index in range(count):
            [entry] = cut[index]
            assert release(entry) == CLOSED
            alive = _alive([ref for pair in pairs for ref in pair])
            assert alive == [later > index for later in range(count) for _ in range(2)], f"after settling {index}: {alive}"
        cut.clear()
        assert root.contested() == [] and root.held() == [] and _fd_table() == before
        assert gc.garbage == []

    @pytest.mark.parametrize("site", ["SlotOwnership._write_record", "SlotOwnership._create_slot"])
    def test_a_construction_admitted_for_two_contests_keeps_both_while_no_record_can_be_made(
        self, tmp_path, monkeypatch, site,
    ):
        """Model control (direct raises; the release's close stand-in really closes first - *modeled*): each of the two
        constructions whose frame can meet two contests meets both - ``_write_record``'s write fails, its release
        fails, then the unlink of its temporary name fails; ``_create_slot``'s staged check fails, the discard of the
        staging tree fails, then the release fails - while making a contest record is refused from the failure on.
        Both pairs are kept from the two records the construction was admitted for, and the original propagates.
        A construction admitted for one would have to make the second record at its cleanup and lose that pair."""
        pool, _slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("the authority's caller"))
        try:
            if site == "SlotOwnership._write_record":
                owner.establish(create=True)
                identity = owner.identity()
            original = RuntimeError(f"{site}'s construction failed (injected)")
            by_name = RuntimeError(f"{site}'s cleanup by name failed (injected)")
            closing = RuntimeError(f"{site}'s release failed after its close (injected)")
            refused = _refused(MemoryError("a contest record cannot be made now (injected)"))
            real_close, real_check = custody_module._close, slot_identity_module._check_held_directory
            fired: List[BaseException] = []

            def fail(*args: Any, **kwargs: Any) -> None:
                refused.armed = True
                raise original

            def remove(*args: Any, **kwargs: Any) -> None:
                fired.append(by_name)
                raise by_name

            def close(fd: int) -> None:
                real_close(fd)
                if refused.armed and closing not in fired:
                    fired.append(closing)
                    raise closing

            def check(*args: Any, **kwargs: Any) -> None:
                if not refused.armed:
                    fail()
                return real_check(*args, **kwargs)

            monkeypatch.setattr(custody_module, "Contest", refused)
            monkeypatch.setattr(custody_module, "_close", close)
            with monkeypatch.context() as patch:
                if site == "SlotOwnership._write_record":
                    patch.setattr(os, "write", fail)
                    patch.setattr(os, "unlink", remove)
                    call, expected = (lambda: owner._write_record(identity)), [closing, by_name]
                else:
                    patch.setattr(slot_identity_module, "_check_held_directory", check)
                    patch.setattr(slot_identity_module, "remove_slot_entry", remove)
                    call, expected = owner._create_slot, [by_name, closing]
                with pytest.raises(BaseException) as caught:
                    call()
            refused.armed = False
            assert caught.value is original, f"{caught.value!r} propagated: a contest record had to be made at a cleanup"
            assert fired == expected, fired
            contests = [contest for contest in owner.custody.contested() if contest.failure is original]
            assert [contest.cleanup for contest in contests] == expected, [contest.evidence() for contest in contests]
            assert all(contest.prevailed is original for contest in contests), contests
            [named] = [contest for contest in contests if contest.cleanup is by_name]
            [released] = [contest for contest in contests if contest.cleanup is closing]
            assert named.residue is not None and named.owes(), named.evidence()
            assert released.unresolved(), "the release's contest names nothing its cut release left"
        finally:
            try:
                owner.close()
            except SlotIdentityRefused:  # the modeled close left its descriptor uncertain: the release is incomplete
                pass

    @pytest.mark.parametrize("removal", ["refused", "absent"])
    def test_a_record_unlink_contest_is_kept_for_the_name_it_may_have_left(self, tmp_path, monkeypatch, removal):
        """``_write_record``'s descriptor is settled before its rename; then the rename fails and so does the unlink of
        the temporary name.  ``refused`` (model control: both raise, nothing renamed or removed): the contest owes that
        name, so neither a registration nor the settlement of every descriptor nor its root's retirement lets it go -
        the retiring root is kept by its parent.  ``absent``: the rename really renamed, then an interruption was
        raised as it returned, and the real unlink found no such name: the contest owes nothing and is let go of at
        once.  Previously both went at the root's next registration."""
        pool, _slot, spec = _layout(tmp_path)
        caller = CustodyRoot("the authority's caller")
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=caller)
        owner.establish(create=True)
        identity = owner.identity()
        meta = pool / slot_identity_module.META_DIRNAME
        real_rename = os.rename
        if removal == "refused":
            original: BaseException = RuntimeError("the record's rename failed (injected)")
            made: Optional[BaseException] = PermissionError(errno.EACCES, "the unlink was refused (injected)")

            def rename(*args: Any, **kwargs: Any) -> None:
                raise original

            def unlink(*args: Any, **kwargs: Any) -> None:
                raise made

            patches = [(os, "rename", rename), (os, "unlink", unlink)]
        else:
            original, made = KeyboardInterrupt("interrupted as the record's rename returned (injected)"), None

            def renamed(*args: Any, **kwargs: Any) -> None:
                real_rename(*args, **kwargs)
                raise original

            patches = [(os, "rename", renamed)]
        try:
            with monkeypatch.context() as patch:
                for target, name, value in patches:
                    patch.setattr(target, name, value)
                with pytest.raises(BaseException) as caught:
                    owner._write_record(identity)
            assert caught.value is original, caught.value
            kept = [contest for contest in owner.custody.contested() if contest.failure is original]
            temps = sorted(name for name in os.listdir(meta) if ".json.tmp-" in name)
            if removal == "absent":
                assert kept == [] and temps == [], (kept, temps)
                return
            [contest] = kept
            assert contest.cleanup is made and contest.residue in temps, (contest.evidence(), temps)
            assert contest.unresolved() == [] and contest.owes(), contest.evidence()
            owner.custody.entry("a registration after the cut")
            assert owner.custody.contested() == [contest], "a registration let go of a contest still owed"
        finally:
            owner.close()
        assert not owner.custody.unsettled() and owner.custody.retire()
        assert owner.custody not in caller.children and caller.retired == [owner.custody]
        assert caller.contested() == [contest], "the retiring root's contest owing a name went with the detach"

    @needs_bwrap
    def test_a_command_roots_contest_stays_in_the_runtime_until_its_descriptors_settle(self, tmp_path, monkeypatch):
        """Real SIGINT (``_Signals``) at ``_release_command_custody``'s entry, before any close: the failed assembly's
        command root keeps its descriptors registered and the contest beside them, attached to the runtime's root.  The
        runtime's release of abandoned custody (``stop()``'s) settles them, which lets the contest go; only then does
        the root detach, with nothing it held owed."""
        pool, _slot, spec = _layout(tmp_path)
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        try:
            runtime._require_ownership(create=True)
            refused = SlotIdentityRefused(f"{slot_identity_module.IDENTITY_REFUSED}the command no longer holds (injected)")
            signals = _Signals(_Followed("the command root's release was interrupted at its entry (injected)"))

            def argv(*args: Any, **kwargs: Any) -> List[str]:
                raise refused

            def landing(custody: Any) -> None:
                signals.deliver()
                raise AssertionError("the SIGINT's handler did not raise its prepared interruption")

            with monkeypatch.context() as patch:
                patch.setattr(runtime, "_bwrap_argv", argv)
                patch.setattr(runtime_module, "_release_command_custody", landing)
                with signals:
                    with pytest.raises(BaseException) as caught:
                        runtime.payload_command(["true"])
            [interrupted] = signals.delivered
            assert caught.value is interrupted and interrupted.__context__ is refused
            [root] = [child for child in runtime._custody.children if child.owner == "payload command"]
            [contest] = root.contested()
            assert contest.failure is refused and contest.cleanup is interrupted and contest.prevailed is interrupted
            assert contest.unresolved() and all(entry.state == REGISTERED for entry in contest.unresolved())
            followed = weakref.ref(interrupted)
            del caught, interrupted, contest
            signals.delivered.clear()
            runtime._release_abandoned_custody()
            assert root not in runtime._custody.children, "the settled command root stayed attached"
            assert root.contested() == [] and not root.unsettled() and root not in runtime._custody.retired
            assert _alive([followed]) == [False], "the contest outlived the settlement of what it named"
        finally:
            runtime.stop()

    def test_a_dropped_root_takes_its_contests_with_it(self, tmp_path):
        """The contests of a root nothing reaches any more are collected with it: no registry keeps a root alive."""
        root = CustodyRoot("dropped")
        entry = root.entry("directory")
        number = capture_open(entry, str(tmp_path), _DIR)
        try:
            raise SlotIdentityRefused("a construction failed (injected)")
        except SlotIdentityRefused as failure:
            try:
                raise _Followed("its cleanup was interrupted (injected)")
            except _Followed as cleanup:
                assert root.admit().prevailing(failure, cleanup, entry) is cleanup
                refs = [weakref.ref(failure), weakref.ref(cleanup)]
        try:
            assert _alive(refs) == [True, True]
            del root, entry
            assert _alive(refs) == [False, False], "a dropped root's contest outlived it"
            assert gc.garbage == []
        finally:
            os.close(number)  # the instrument's own: custody never closes what nothing holds any more



# ── F2: terminal owners finish what an interruption left ──────────────────


def _abandoned_command_root(runtime: WorkerRuntime, directory: Path) -> List[Any]:
    """What an assembly an interruption cut short leaves: an unclaimed command root, and a probe entry."""
    root = runtime._custody.child("payload command")
    entries = []
    for role in ("pinned @slot", "pinned @x11"):
        entry = root.entry(role)
        capture_open(entry, str(directory), _DIR)
        entries.append(entry)
    probe = runtime._custody.entry(f"path {directory}")
    capture_open(probe, str(directory), os.O_PATH | os.O_CLOEXEC)
    return [*entries, probe]


class TestResumableStop:
    @pytest.mark.parametrize("started", [False, True], ids=["standalone", "registered-like-started"])
    def test_an_interrupted_stop_is_continued_by_the_next_stop(self, fresh, monkeypatch, started):
        """Modeled: the interruption lands inside the lifetime lock's release, before its close attempt."""
        pool, _slot, spec = fresh()
        before = _fd_table()
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        runtime._require_ownership(create=True)
        owner = runtime.ownership
        assert owner is not None
        lifetime_fd = owner._lifetime_lock_fd
        lifetime = _lock_path(lifetime_fd)
        abandoned = _abandoned_command_root(runtime, pool)
        if started:
            with runtime_module._LIVE_RUNTIMES_LOCK:
                runtime_module._LIVE_RUNTIMES.add(runtime)  # what _spawn_keeper does for a started runtime
        real_fstat = custody_module._fstat
        real_close = custody_module._close
        fired: List[int] = []
        closes: collections.Counter[int] = collections.Counter()

        def interrupted_identity(fd: int) -> os.stat_result:
            if fd == lifetime_fd and not fired:
                fired.append(fd)
                raise KeyboardInterrupt("inside the lifetime lock's release")
            return real_fstat(fd)

        def counting(fd: int) -> None:
            closes[fd] += 1
            real_close(fd)

        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_fstat", interrupted_identity)
            patch.setattr(custody_module, "_close", counting)
            with pytest.raises(KeyboardInterrupt):
                runtime.stop()
            assert fired == [lifetime_fd]
            assert any(
                entry.number == lifetime_fd and entry.state == REGISTERED for entry in owner.custody.entries
            ), "the never-attempted lock stays registered with its owner"
            assert _flock_probe(lifetime) == "held"
            assert all(entry.state == CLOSED for entry in abandoned)
            receipt = runtime.stop()
        assert receipt.clean, receipt.errors
        assert closes and all(count == 1 for count in closes.values()), "a number was closed twice"
        assert _fd_table() == before
        assert _flock_probe(lifetime) == "free"
        assert runtime not in runtime_module._LIVE_RUNTIMES
        with pytest.raises(RuntimeError, match="already stopped"):
            runtime.stop()

    def test_an_uncertain_authority_release_never_keeps_stop_from_its_other_cleanup(self, fresh, monkeypatch):
        """Modeled: the lifetime lock's close reports EIO and releases nothing."""
        pool, _slot, spec = fresh()
        before = _fd_table()
        runtime = WorkerRuntime(spec, pool=pool, siblings=())
        runtime._require_ownership(create=True)
        owner = runtime.ownership
        assert owner is not None
        lifetime_fd = owner._lifetime_lock_fd
        abandoned = _abandoned_command_root(runtime, pool)
        with runtime_module._LIVE_RUNTIMES_LOCK:
            runtime_module._LIVE_RUNTIMES.add(runtime)
        try:
            with monkeypatch.context() as patch:
                patch.setattr(custody_module, "_close", _modeled_close(lifetime_fd, errno_code=errno.EIO, release_first=False))
                receipt = runtime.stop()
            assert not receipt.clean
            assert any(error.startswith("slot authority release error") for error in receipt.errors), receipt.errors
            assert all(entry.state == CLOSED for entry in abandoned), [entry.evidence() for entry in abandoned]
            assert runtime not in runtime_module._LIVE_RUNTIMES
            with pytest.raises(RuntimeError, match="already stopped"):
                runtime.stop()
        finally:
            os.close(lifetime_fd)  # the instrument knows the modeled close released nothing
        assert _fd_table() == before

    def test_stop_finishes_its_release_after_interruptions_at_any_instruction(self, fresh):
        """Model control (trace-hook raises): a first interruption at every sampled instruction of the release
        phase, then a second one inside the next ``stop()``; a third ``stop()`` always finishes, closing every
        descriptor exactly once (no uncertain record: nothing was attempted twice).

        ``stop``, ``_begin_stop``, ``_forget_if_quiet`` and the ``holding`` frames that take the lifecycle,
        registry, command and authority locks are swept too (DP-10): no raise leaves one of those locks held,
        so no later ``stop()`` blocks.  A raise after the teardown completed (at ``stop()``'s return) leaves a
        finished stop, which the next call reports ("already stopped") with the receipt the runtime kept.
        """
        release_phase = {
            "stop", "_begin_stop", "_forget_if_quiet", "_release_owned", "_release_abandoned_custody",
            "_drain_abandoned_custody", "_doubt_detail", "close", "_release_held", "release_all", "release",
            "_relinquish", "drain", "walk", "retire", "unsettled", "uncertain", "doubted", "_held_entries",
            "retain_uncertain", "_retain_uncertain", "holding",
        }
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            pool, _slot, spec = fresh()
            before = _fd_table()
            runtime = WorkerRuntime(spec, pool=pool, siblings=())
            runtime._require_ownership(create=True)
            runtime._surviving_xvfb_pids = lambda: []  # no host process: the release phase is the subject
            lifetime = _lock_path(runtime.ownership._lifetime_lock_fd)
            _abandoned_command_root(runtime, pool)
            second = _Interruption(1 + (interruption.target * 7) % 40, unit="opcode", within=release_phase)
            receipt = None
            for attempt in (interruption, second, None):
                try:
                    if attempt is None:
                        receipt = runtime.stop()
                    else:
                        with attempt:
                            receipt = runtime.stop()
                    break
                except KeyboardInterrupt:
                    assert attempt is not None
                    _clear_stale_handled_exception(attempt.fired)
                    reached.append(attempt.fired)
                    _accounted(before, runtime._custody)
                    assert not runtime._custody.uncertain(), "an interrupted release attempted a number twice"
                    for lock in (runtime._lifecycle_lock, runtime_module._LIVE_RUNTIMES_LOCK, runtime._command_lock):
                        assert not lock._is_owned(), f"a lock left held by a raise at {attempt.fired}"
                except RuntimeError as finished:
                    assert "already stopped" in str(finished) and "released" in runtime._reap_done
                    receipt = runtime._reap
                    break
            assert receipt is not None and receipt.clean, receipt
            assert _fd_table() == before
            assert _flock_probe(lifetime) == "free"
            assert runtime not in runtime_module._LIVE_RUNTIMES

        _interrupt_everywhere(run, unit="opcode", within=release_phase, samples=80)
        assert any(site and site.startswith("release_all") for site in reached), "release_all was never interrupted"
        assert any(site and site.startswith("SlotOwnership._release_held") for site in reached)
        assert any(site and site.startswith("holding") for site in reached), "no lock hold was interrupted"


class TestResumableShutdown:
    def test_an_uncertain_authority_release_keeps_every_other_cleanup_of_shutdown(self, make_supervisor, monkeypatch):
        """Modeled: slot-1's lifetime lock close reports EIO and releases nothing."""
        before = _fd_table()
        sup = make_supervisor(("slot-1", "slot-2"))
        supervisor_tests._claimed(sup, "slot-1")
        supervisor_tests._claimed(sup, "slot-2")
        first, second = sup._slot("slot-1"), sup._slot("slot-2")
        lifetime_fd = first.ownership._lifetime_lock_fd
        planted = first.custody.entry("path probe an interruption cut short")
        capture_open(planted, str(supervisor_tests._pool()), os.O_PATH | os.O_CLOEXEC)
        evidence = sup._evidence_root
        assert evidence is not None and evidence.custody is not None
        real_close = custody_module._close
        attempts: List[int] = []

        def eio_for_the_lock(fd: int) -> None:
            if fd == lifetime_fd:
                attempts.append(fd)
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            real_close(fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(custody_module, "_close", eio_for_the_lock)
                with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
                    sup.shutdown()
                assert planted.state == CLOSED, "the abandoned probe was released despite the refusal"
                assert second.ownership is None, "the other slot's authority was released"
                assert sup._evidence_root is None and not evidence.custody.unsettled()
                assert first.ownership is not None, "an uncertain authority is retained, fail-closed"
                with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
                    sup.shutdown()
            assert attempts == [lifetime_fd], "an uncertain number is never attempted again"
        finally:
            os.close(lifetime_fd)  # the instrument knows the modeled close released nothing
        assert _fd_table() == before

    def test_shutdown_finishes_after_interruptions_at_any_instruction_of_its_release(self, make_supervisor):
        """Model control (trace-hook raises): the first ``shutdown()`` is interrupted at every sampled instruction
        of its release phase; the next one finishes, and nothing - authority, abandoned probe, evidence root - is
        left open or attempted twice.

        The lock holds ``shutdown()`` takes are swept by ``test_dp10_teardown.py``: ``holding`` frames are named
        the same in every phase, and one interrupted inside the retirement phase leaves an uncertain obligation
        whose authority is retained (fail-closed), which this release-phase test does not expect."""
        release_phase = {
            "_shutdown_release", "_release_authority", "close", "_release_held", "release_all", "release",
            "_relinquish", "drain", "walk", "_release_abandoned_acquisitions", "_latch_acquisition_doubt",
            "_settle_finalizations", "retire", "unsettled", "uncertain", "doubted", "_held_entries",
        }
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            before = _fd_table()
            sup = make_supervisor()
            supervisor_tests._claimed(sup)
            slot = sup._slot("slot-1")
            planted = slot.custody.entry("path probe an interruption cut short")
            capture_open(planted, str(supervisor_tests._pool()), os.O_PATH | os.O_CLOEXEC)
            try:
                with interruption:
                    sup.shutdown()
            except KeyboardInterrupt:
                reached.append(interruption.fired)
            _clear_stale_handled_exception(interruption.fired)
            sup.shutdown()
            assert slot.ownership is None and sup._evidence_root is None
            assert not slot.custody.uncertain(), "a number was attempted twice"
            assert _fd_table() == before

        _interrupt_everywhere(run, unit="opcode", within=release_phase, samples=80)
        sites = sorted({site.split(":")[0] for site in reached if site})
        assert {"release_all", "SlotOwnership._release_held", "Supervisor._release_abandoned_acquisitions"} <= set(sites), (
            sites
        )

    def test_an_interrupted_evidence_root_release_is_finished_by_shutdown(self, make_supervisor):
        """Model control (trace-hook raises at every instruction of the evidence root's release, called as
        ``shutdown()`` calls it); the ``shutdown()`` that follows releases the rest, each number once."""
        evidence_release = {"close", "release_all", "release", "_relinquish", "walk", "drain"}
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            before = _fd_table()
            sup = make_supervisor()
            supervisor_tests._claimed(sup)
            evidence = sup._evidence_root
            assert evidence is not None and evidence.custody is not None and evidence.custody.held()
            try:
                with interruption:
                    evidence.close()
            except KeyboardInterrupt:
                reached.append(interruption.fired)
            _clear_stale_handled_exception(interruption.fired)
            sup.shutdown()
            assert sup._evidence_root is None
            assert not evidence.custody.held() and not evidence.custody.uncertain()
            assert _fd_table() == before

        _interrupt_everywhere(run, unit="opcode", within=evidence_release)
        sites = {site.split(":")[0] for site in reached if site}
        assert {"_EvidenceRoot.close", "release_all", "release"} <= sites, sorted(sites)

    def test_sink_copies_an_interrupted_finisher_left_are_released_by_shutdown(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Model control: the route's close is cut before its sink (direct raise in the route's ``release``), then
        the finishing owner's own drain is cut once (direct raise in custody's ``release``, off the main thread)."""
        before = _fd_table()
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        roots: List[CustodyRoot] = []
        real_sink = sup._log_sink
        real_route_release = supervisor_module.release
        real_release = custody_module.release
        cut: List[str] = []

        def capturing(slot_: Any, custody: CustodyRoot) -> Any:
            roots.append(custody)
            return real_sink(slot_, custody)

        def route_cut(entry: Any) -> str:
            if "route" not in cut:
                cut.append("route")
                raise KeyboardInterrupt("route close interrupted before its sink")
            return real_route_release(entry)

        def finisher_cut(entry: Any) -> str:
            if threading.current_thread() is not threading.main_thread() and "finisher" not in cut:
                cut.append("finisher")
                raise KeyboardInterrupt("finisher drain interrupted")
            return real_release(entry)

        with monkeypatch.context() as patch:
            patch.setattr(sup, "_log_sink", capturing)
            patch.setattr(supervisor_module, "release", route_cut)
            patch.setattr(custody_module, "release", finisher_cut)
            with pytest.raises(KeyboardInterrupt):
                sup.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                    log_path=_log("payload.log"),
                )
        [root] = roots
        assert cut == ["route", "finisher"]
        [dispatched] = [item for item in sup._finalizations if item.custody is root]
        assert dispatched.finished and root.held(), "the finisher's drain left a sink copy registered"
        sup.shutdown()
        assert not root.held() and not root.uncertain()
        assert dispatched in sup._finalizations, "shutdown completes the cleanup and keeps the record"
        assert _fd_table() == before


# ── F3: the unknown-authority latch ───────────────────────────────────────


class TestUnknownAuthorityLatch:
    def test_an_interruption_in_the_settling_never_leaves_the_slot_unheld(self, make_supervisor, monkeypatch):
        """Model control: a competitor holds the slot; the refused acquisition's lock-file closes report EIO
        (modeled, after a real close); an interruption is raised at every instruction of the settling.  After
        the competitor leaves, a slot whose acquisition is in doubt must still refuse a claim."""
        settle = {"_settle_failed_acquisitions", "retire", "unsettled", "walk", "_slot_ownership"}
        reached: List[Optional[str]] = []

        def run(interruption: _Interruption) -> None:
            sup = make_supervisor()
            slot = sup._slot("slot-1")
            competitor = SlotOwnership.acquire(
                slot.spec, pool=supervisor_tests._pool(), create=True, holder="competitor",
                custody=CustodyRoot("competitor"),
            )
            real_close = custody_module._close

            def lock_in_doubt(fd: int) -> None:
                target = os.readlink(f"/proc/self/fd/{fd}")
                real_close(fd)
                if target.endswith(".lock"):
                    raise OSError(errno.EIO, os.strerror(errno.EIO))

            try:
                with monkeypatch.context() as patch:
                    patch.setattr(custody_module, "_close", lock_in_doubt)
                    try:
                        with interruption:
                            sup.claim("slot-1")
                    except KeyboardInterrupt:
                        reached.append(interruption.fired)
                    _clear_stale_handled_exception(interruption.fired)
            finally:
                competitor.close()
            if any(child.unsettled() for child in slot.custody.children):
                assert slot.authority == "unknown", "an acquisition in doubt read as unheld"
                again = sup.claim("slot-1")
                assert isinstance(again, WorkerRefusal) and "unknown" in again.detail, again
            else:
                # Every record settled: nothing was in doubt, or an interruption reached the acquisition or its
                # settling, which latches unknown without proof either way (EXC-A, fail-closed).
                assert slot.authority == "unheld" or (interruption.fired is not None and slot.authority_unknown)

        _interrupt_everywhere(run, unit="opcode", within=settle, samples=120)
        assert any(site and site.startswith("Supervisor._settle_failed_acquisitions") for site in reached)


# ── Adjacent: pool preflight, payload process, descriptor lifecycle ───────


class TestPoolPreflight:
    def test_the_pool_preflight_releases_every_component_once_at_any_instruction(self, tmp_path):
        """Model control (trace-hook raises at every instruction of the walk)."""
        pool = tmp_path / "a" / "b" / "pool"
        pool.mkdir(parents=True)
        preflight = {"refuse_symlinked_pool", "_open_child_entry", "capture_open", "release", "_release_on_failure",
                     "release_all", "entry", "_prune"}

        def run(interruption: _Interruption) -> None:
            root = CustodyRoot("preflight")
            before = _fd_table()
            try:
                with interruption:
                    slot_identity_module.refuse_symlinked_pool(pool, custody=root)
            except KeyboardInterrupt:
                pass
            _accounted(before, root)
            assert root.drain() == [] and not root.uncertain(), "a component was closed twice or lost"
            assert _fd_table() == before

        fired = _interrupt_everywhere(run, unit="opcode", within=preflight)
        assert any(site and site.startswith("refuse_symlinked_pool") for site in fired)

    def test_sigint_during_the_pool_preflight_never_loses_a_descriptor(self, tmp_path):
        """Real SIGINT; landings recorded (the storm that reproduced 3/75 losses)."""
        pool = tmp_path / "x" / "y" / "pool"
        pool.mkdir(parents=True)
        deadline = time.monotonic() + 3.0
        with _Storm(seed=0x9F1, name="pool-preflight") as storm:
            while time.monotonic() < deadline:
                root = CustodyRoot("preflight")
                before = _fd_table()
                _stormed(storm, lambda: slot_identity_module.refuse_symlinked_pool(pool, custody=root))
                _accounted(before, root, pending_ok=True)
                assert root.drain() == []
                _close_pending_leaks(storm, root)
                assert _fd_table() == before
        storm.verdict()


class TestPayloadProcessLifecycle:
    def test_a_payload_whose_read_loop_is_interrupted_leaves_no_pipe_and_no_child(
        self, make_supervisor, tmp_path, monkeypatch,
    ):
        """Modeled: ``select`` raises ``KeyboardInterrupt`` in the read loop (a direct raise from a patched binding).

        Whatever the call then returns or raises, the operation is retained for diagnosis, and neither the
        payload process nor its stdout pipe may outlive it: no running payload, no zombie, no pipe.
        """
        sup = make_supervisor()
        lease = supervisor_tests._claimed(sup)
        before = _fd_table()
        argv = [sys.executable, "-c", "import time; time.sleep(30)"]
        launched: List[subprocess.Popen] = []
        real_popen = subprocess.Popen

        def recording(*args: Any, **kwargs: Any) -> subprocess.Popen:
            process = real_popen(*args, **kwargs)
            launched.append(process)
            return process

        def interrupted(*args: Any, **kwargs: Any) -> Any:
            raise KeyboardInterrupt("inside the payload read loop")

        outcome: Any = None
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.select, "select", interrupted)
            patch.setattr(supervisor_module.subprocess, "Popen", recording)
            try:
                outcome = sup.run_payload_bounded(
                    lease, argv, timeout=30.0, log_path=_log("payload.log"),
                )
            except KeyboardInterrupt:
                pass
        [process] = launched
        assert not isinstance(outcome, BoundedPayloadResult), outcome
        [dispatched] = list(sup._finalizations)
        assert dispatched.finished, "the interrupted operation is retained for diagnosis"
        assert process.returncode is not None, "the payload was left running or unreaped"
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)  # reaped: no zombie remains
        assert _fd_table() == before, "the payload's stdout pipe outlived its operation"


class TestDescriptorLifecycle:
    def test_shutdown_leaves_only_what_an_owed_slot_retains(self, make_supervisor, tmp_path):
        before = _fd_table()
        sup = make_supervisor(unclean_reap=True)
        lease = supervisor_tests._claimed(sup)
        sup.run_payload_bounded(lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                                log_path=_log("payload.log"))
        sup.shutdown()
        slot = sup._slot("slot-1")
        assert slot.outcomes.obligations, "the unclean reap left the slot owing its runtime's cleanup"
        retained = slot.ownership
        assert retained is not None, "an owed slot keeps its authority for the life of the process (fail-closed)"
        held = {entry.number: entry.identity for entry in retained.custody.walk() if entry.state == REGISTERED}
        leftovers = {fd: ident for fd, ident in _fd_table().items() if before.get(fd) != ident}
        assert leftovers == held, "shutdown left something open besides the retained authority"
        assert sup._evidence_root is None
        assert all(not item.custody.held() for item in sup._finalizations)
