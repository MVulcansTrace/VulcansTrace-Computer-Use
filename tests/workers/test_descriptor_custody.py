"""Descriptor custody, exercised against the product code.

The invariant is the one an interruption must never break.  Stop an
operation at any point and every descriptor it opened is either closed or
held by an entry of its owner's custody root.  No descriptor that existed
before was closed or replaced unless an entry released exactly that one.
Releasing the root afterwards restores the process's descriptor table, and
no lock is left behind.  Interruptions are injected at traced lines or
instructions of the product code (a composite is one C call no tracer, and
no signal handler, can enter), they arrive as real ``SIGINT`` at arbitrary
moments, and failures are modeled inside a composite's syscall stand-in.

Each sweep interrupts an evenly spread, deterministic sample of every
counted event; ``VTCU_CUSTODY_SWEEP=all`` interrupts every one of them
(the evidence runs use it).
"""

from __future__ import annotations

import collections
import ctypes
import errno
import fcntl
import gc
import itertools
import json
import os
import random
import signal
import stat
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.lock_custody as lock_custody_module
import src.workers.runtime as runtime_module
import src.workers.slot_identity as slot_identity_module
import src.workers.supervisor as supervisor_module
from src.workers.descriptor_custody import (
    CLOSED,
    NOT_ACQUIRED,
    REGISTERED,
    UNCERTAIN,
    CustodyRoot,
    capture_open,
    identify,
    release,
)
import tests.workers.test_supervisor as supervisor_tests
from src.workers.contracts import WorkerRefusal
from src.workers.runtime import WorkerRuntime
from src.workers.slot_identity import SlotIdentityRefused, SlotOwnership
from src.workers.supervisor import BoundedPayloadResult
from tests.workers.test_slot_identity import _layout, _owned, needs_bwrap

_PRODUCT_FILES = frozenset(
    module.__file__
    for module in (custody_module, lock_custody_module, slot_identity_module, runtime_module, supervisor_module)
)
_REPO = Path(__file__).resolve().parents[2]


# ── Instruments ───────────────────────────────────────────────────────────


def _fd_table() -> Dict[int, Tuple[int, int]]:
    """Every open descriptor of this process and the inode it names."""
    listing = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        names = os.listdir(listing)
    finally:
        os.close(listing)
    table: Dict[int, Tuple[int, int]] = {}
    for name in names:
        fd = int(name)
        if fd == listing:
            continue
        try:
            st = os.fstat(fd)
        except OSError:
            continue  # the listing's own transient duplicate
        table[fd] = (st.st_dev, st.st_ino)
    return table


def _accounted(before: Dict[int, Tuple[int, int]], *roots: CustodyRoot, pending_ok: bool = False) -> None:
    """Every change to the descriptor table since ``before`` is one these ``roots`` record, by identity.

    A held entry must carry the identity established at its acquisition, and
    its number must still name exactly that inode.  A descriptor that closed
    or changed must be one an entry released with that very identity: an
    entry whose identity was never established explains nothing.  Only a
    real signal can leave an identity pending (inside the acquisition's own
    ``fstat``); with ``pending_ok`` such an entry may hold, or - once given up
    unattempted - still account for, a new open number.
    """
    after = _fd_table()
    entries = [entry for root in roots for entry in root.walk()]
    held = {entry.number: entry for entry in entries if entry.state == REGISTERED}
    for fd, entry in held.items():
        assert fd in after, f"{entry!r} holds a number that is not open"
        if entry.identity is None:
            assert pending_ok, f"{entry!r} holds a number with no established identity"
        else:
            assert after[fd] == entry.identity, f"{entry!r} names {entry.identity}, but fd {fd} is {after[fd]}"
    given_up = {
        entry.number: entry for entry in entries
        if pending_ok and entry.identity is None and entry.state == UNCERTAIN and not entry.attempted
        and ("identity", "never established") in entry.err
    }
    for fd, now in after.items():
        if before.get(fd) != now:
            assert fd in held or fd in given_up, f"fd {fd} {now} is open, and no custody entry holds it"
    for fd, was in before.items():
        if after.get(fd) != was:
            assert any(
                entry.number == fd and not entry.held and entry.identity == was for entry in entries
            ), f"fd {fd} {was} was closed or replaced, and no entry with that identity released it"


def _assert_unlocked(top: Path) -> None:
    """Nothing beneath ``top`` is still locked by a descriptor of this process."""
    for path in [top, *top.rglob("*")]:
        if path.is_symlink():
            continue
        flags = os.O_RDONLY | os.O_CLOEXEC | (os.O_DIRECTORY if path.is_dir() else 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def _released(owner: Optional[SlotOwnership], root: CustodyRoot) -> None:
    """Release an authority (refused or not) and then anything else ``root`` holds."""
    if owner is not None:
        try:
            owner.close()
        except SlotIdentityRefused:
            pass  # a latched authority still releases what it holds
    assert root.drain() == []


class _Interruption:
    """Raise ``KeyboardInterrupt`` at the ``target``-th counted event of product code.

    ``unit`` is ``"line"`` or ``"opcode"``.  ``within`` restricts counting to
    frames of the named functions; nested product frames are counted when
    they are named too.  ``scope``, when given, decides instead which product
    frames are traced (a predicate over the frame at its call: a path whose
    lock frames count only beneath its own entry), and ``counts`` which of a
    traced frame's events are counted (a predicate over the frame at the
    event: a completion that begins inside a frame entered long before it).
    Target 0 never fires and only counts.  Before the hook is armed, earlier
    runs' garbage is collected and automatic collection is paused until it is
    disarmed: a finalizer of an earlier run's object (a dropped runtime's
    ``__del__``) never runs under the hook, where an injected interruption
    would be reported as unraisable and never delivered.
    """

    def __init__(
        self, target: int = 0, *, unit: str = "line", within: Optional[Set[str]] = None,
        scope: Optional[Callable[[Any], bool]] = None, counts: Optional[Callable[[Any], bool]] = None,
    ) -> None:
        self.target = target
        self.unit = unit
        self.within = within
        self.scope = scope
        self.counts = counts
        self.seen = 0
        self.fired: Optional[str] = None
        #: The frame name of every counted event, in counted order: the caller
        #: needs the grid, not just its length, to place a sample inside a
        #: function a uniform stride can jump over.
        self.grid: List[str] = []
        self._collecting = False

    def _call(self, frame: Any, event: str, arg: Any) -> Any:
        code = frame.f_code
        if code.co_filename not in _PRODUCT_FILES or self.fired is not None:
            return None
        if self.scope is not None:
            if not self.scope(frame):
                return None
        elif self.within is not None and code.co_name not in self.within:
            return None
        if self.unit == "opcode":
            frame.f_trace = self._local
            frame.f_trace_opcodes = True
        return self._local

    def _local(self, frame: Any, event: str, arg: Any) -> Any:
        if event == self.unit and self.fired is None and (self.counts is None or self.counts(frame)):
            self.seen += 1
            self.grid.append(frame.f_code.co_name)
            if self.seen == self.target:
                self.fired = f"{frame.f_code.co_qualname}:{frame.f_lineno}"
                raise KeyboardInterrupt(f"injected at {self.fired}")
        return self._local

    def __enter__(self) -> "_Interruption":
        gc.collect()
        self._collecting = gc.isenabled()
        gc.disable()
        sys.settrace(self._call)
        return self

    def __exit__(self, *exc: Any) -> None:
        sys.settrace(None)
        if self._collecting:
            gc.enable()


#: ``all`` sweeps every counted event instead of a sample (evidence runs).
_SWEEP_ALL = os.environ.get("VTCU_CUSTODY_SWEEP") == "all"

_SET_HANDLED = ctypes.pythonapi.PyErr_SetHandledException
_SET_HANDLED.argtypes = [ctypes.py_object]
_SET_HANDLED.restype = None

#: Injection sites at which a raise from the trace hook left the thread's
#: handled exception stale (an instruction no real signal can stop at, such
#: as the ``POP_EXCEPT`` that ends a handler), per sweep, for the evidence run.
_STALE_SITES: List[str] = []


def _clear_stale_handled_exception(site: Optional[str]) -> None:
    """Undo what an unrealistic injection site did to this thread's exception state.

    A trace hook can raise *at* an instruction the interpreter itself never
    delivers a signal at - the ``POP_EXCEPT`` that ends an ``except`` block
    among them.  The frame then unwinds without restoring the exception it
    was handling, and ``sys.exception()`` stays set: every exception raised
    later in this thread, in any test, takes it as its ``__context__``.
    (Real ``SIGINT`` is delivered only at eval-breaker check points, where the
    handler's cleanup is in place; 99,209 real deliveries into handler exits
    left no stale state.)  The sweep records the
    site and clears the state, so no later test inherits it.
    """
    if sys.exception() is not None:
        _STALE_SITES.append(site or "?")
        _SET_HANDLED(None)
    assert sys.exception() is None


def _interrupt_everywhere(
    run: Callable[[_Interruption], None], *, unit: str = "line", within: Optional[Set[str]] = None,
    samples: int = 150, scope: Optional[Callable[[Any], bool]] = None, counts: Optional[Callable[[Any], bool]] = None,
) -> List[Optional[str]]:
    """Count a scenario's events, then rerun it with an interruption at each sampled one.

    The sample is spread evenly over the events, first and last included,
    and is the same on every run.  These are direct raises from a trace hook
    - model controls that choose a site, never evidence of signal delivery.
    Returns the site each run was interrupted at, for the caller to assert
    the functions its claim is about were actually reached.
    """
    counter = _Interruption(0, unit=unit, within=within, scope=scope, counts=counts)
    run(counter)
    total = counter.seen
    assert total > 0, "the scenario reached no product code"
    if _SWEEP_ALL or total <= samples:
        targets = set(range(1, total + 1))
    else:
        step = (total - 1) / (samples - 1)
        targets = {1 + round(index * step) for index in range(samples)}
    # One uniform stride can jump over a whole function: in the release sweep
    # `_release_abandoned_acquisitions` owns 48 of 3,627 counted opcodes, and
    # an 80-sample stride of 46 skipped every one of them, so the caller's
    # "was this function actually reached?" assertion failed on the sampling
    # arithmetic rather than on the product. Every named function the scenario
    # reaches gets one interruption inside it, in addition to the uniform
    # sample - never instead of it.
    first_seen: Dict[str, int] = {}
    for index, name in enumerate(counter.grid, start=1):
        first_seen.setdefault(name, index)
    for name in sorted(within or ()):
        if name in first_seen:
            targets.add(first_seen[name])
    targets = sorted(targets)
    fired: List[Optional[str]] = []
    for target in targets:
        interruption = _Interruption(target, unit=unit, within=within, scope=scope, counts=counts)
        run(interruption)
        _clear_stale_handled_exception(interruption.fired)
        fired.append(interruption.fired)
    assert any(fired), "no interruption was ever delivered"
    return fired


@pytest.fixture
def fresh(tmp_path: Path) -> Callable[[], Tuple[Path, Path, Any]]:
    """A new declared layout per call, short enough for every socket path."""
    counter = itertools.count()
    return lambda: _layout(tmp_path / f"s{next(counter)}")


# ── The composites ────────────────────────────────────────────────────────


class TestCustodyPrimitives:
    def test_racing_releases_close_the_descriptor_exactly_once(self, tmp_path, monkeypatch):
        real_close = custody_module._close
        closed: List[int] = []

        def yielding_close(fd: int) -> None:
            closed.append(fd)
            time.sleep(0)  # let a racer run between the taken right and close(2)
            real_close(fd)

        monkeypatch.setattr(custody_module, "_close", yielding_close)
        for _ in range(50):
            root = CustodyRoot("race")
            entry = root.entry("directory")
            fd = capture_open(entry, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            closed.clear()
            gate = threading.Barrier(4)
            outcomes: List[str] = []

            def racer() -> None:
                gate.wait()
                outcomes.append(release(entry))

            threads = [threading.Thread(target=racer) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert closed == [fd]
            assert entry.state == CLOSED
            assert set(outcomes) <= {CLOSED, UNCERTAIN}  # a loser may observe the close in progress

    def test_a_number_closed_behind_custody_is_never_closed_again(self, tmp_path):
        """A3: another component closed it, and its number may already be someone else's."""
        other = tmp_path / "other"
        other.write_bytes(b"someone else's")
        root = CustodyRoot("foreign")
        reused_entry = root.entry("directory")
        fd = capture_open(reused_entry, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        identify(reused_entry)
        os.close(fd)
        reused = os.open(other, os.O_RDONLY | os.O_CLOEXEC)
        try:
            assert reused == fd
            assert release(reused_entry) == UNCERTAIN
            assert os.read(reused, 14) == b"someone else's"
            assert ("identity", "changed") in reused_entry.err
        finally:
            os.close(reused)
        vacant_entry = root.entry("directory")
        os.close(capture_open(vacant_entry, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
        assert release(vacant_entry) == UNCERTAIN
        assert ("identity", errno.EBADF) in vacant_entry.err
        assert root.uncertain() == [reused_entry, vacant_entry]

    def test_a_failed_close_is_uncertain_and_never_attempted_again(self, tmp_path, monkeypatch):
        real_close = custody_module._close
        attempts: List[int] = []

        def eio(fd: int) -> None:
            attempts.append(fd)
            real_close(fd)  # Linux releases the descriptor even when close reports EIO
            raise OSError(errno.EIO, os.strerror(errno.EIO))

        root = CustodyRoot("eio")
        entry = root.entry("directory")
        fd = capture_open(entry, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        monkeypatch.setattr(custody_module, "_close", eio)
        assert release(entry) == UNCERTAIN
        assert release(entry) == UNCERTAIN
        assert attempts == [fd]
        assert ("close", errno.EIO) in entry.err
        assert root.uncertain() == [entry] and not root.held()

    def test_an_interruption_inside_the_identity_observation_never_lets_the_number_be_closed(
        self, tmp_path, monkeypatch,
    ):
        """``os.fstat`` checks for signals on its success path, while converting timestamps.

        Inside an acquisition that leaves the descriptor recorded with its
        identity pending; with no identity established, custody never closes
        the number - after a foreign close it may already be someone else's.
        Inside a release it leaves the entry registered, and the next release
        closes it.
        """
        other = tmp_path / "other"
        other.write_bytes(b"someone else's")
        real_fstat = custody_module._fstat

        def interrupted_fstat(fd: int) -> os.stat_result:
            real_fstat(fd)
            raise KeyboardInterrupt("after a successful fstat")

        root = CustodyRoot("fstat")
        pending = root.entry("directory")
        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_fstat", interrupted_fstat)
            with pytest.raises(KeyboardInterrupt):
                capture_open(pending, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        assert pending.state == REGISTERED and pending.identity is None and pending.res == []
        with pytest.raises(custody_module.CustodyError):
            identify(pending)  # never observed late
        number = pending.fd
        os.close(number)  # A3: closed behind custody, and the number reused for another file
        occupant = os.open(other, os.O_RDONLY | os.O_CLOEXEC)
        try:
            assert occupant == number
            assert release(pending) == UNCERTAIN
            assert not pending.attempted and ("identity", "never established") in pending.err
            assert os.read(occupant, 14) == b"someone else's"
        finally:
            os.close(occupant)

        before = _fd_table()
        entry = root.entry("directory")
        capture_open(entry, str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        with monkeypatch.context() as patch:
            patch.setattr(custody_module, "_fstat", interrupted_fstat)
            with pytest.raises(KeyboardInterrupt):
                release(entry)  # the identity is re-observed first: no close was attempted
        assert entry.state == REGISTERED and entry.identity is not None and entry.res == []
        assert release(entry) == CLOSED
        assert _fd_table() == before


# ── The slot authority ────────────────────────────────────────────────────


class TestInterruptedAuthority:
    def test_an_interrupted_first_acquisition_leaves_nothing_unaccounted(self, fresh):
        def run(interruption: _Interruption) -> None:
            pool, _slot, spec = fresh()
            root = CustodyRoot("caller")
            before = _fd_table()
            owner = None
            try:
                with interruption:
                    owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
                    owner.establish(create=True)
            except KeyboardInterrupt:
                assert interruption.fired is not None
            _accounted(before, root)
            _released(owner, root)
            assert _fd_table() == before
            _assert_unlocked(pool)

        _interrupt_everywhere(run)

    def test_an_interrupted_reacquisition_leaves_nothing_unaccounted(self, fresh):
        pool, _slot, spec = fresh()
        first = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        first.establish(create=True)
        first.close()

        def run(interruption: _Interruption) -> None:
            root = CustodyRoot("caller")
            before = _fd_table()
            owner = None
            try:
                with interruption:
                    owner = SlotOwnership.acquire(spec, pool=pool, custody=root)
                    owner.verify()
            except KeyboardInterrupt:
                pass
            _accounted(before, root)
            _released(owner, root)
            assert _fd_table() == before
            _assert_unlocked(pool)

        _interrupt_everywhere(run)

    def test_loops_that_hold_descriptors_are_safe_at_every_instruction(self, fresh):
        """Loop back-edges may lie outside their ``try`` (gh-130279); custody never relies on the handler."""
        loops = {
            "open_directory_chain", "_validate_declared_shape", "_load_record", "remove",
            "_create_slot", "_write_record",
        }

        def run(interruption: _Interruption) -> None:
            pool, _slot, spec = fresh()
            root = CustodyRoot("caller")
            before = _fd_table()
            owner = None
            try:
                with interruption:
                    owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
                    owner.establish(create=True)
            except KeyboardInterrupt:
                pass
            _accounted(before, root)
            _released(owner, root)
            assert _fd_table() == before
            _assert_unlocked(pool)

        _interrupt_everywhere(run, unit="opcode", within=loops)

    def test_an_interrupted_close_never_closes_a_number_twice_and_the_next_close_finishes(self, fresh):
        def run(interruption: _Interruption) -> None:
            pool, _slot, spec = fresh()
            root = CustodyRoot("caller")
            before_acquisition = _fd_table()
            owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
            owner.establish(create=True)
            before = _fd_table()
            try:
                with interruption:
                    owner.close()
            except KeyboardInterrupt:
                pass
            _accounted(before, root)
            assert not root.uncertain()  # nothing was attempted twice, nothing is in doubt
            owner.close()
            assert _fd_table() == before_acquisition
            _assert_unlocked(pool)

        _interrupt_everywhere(
            run, unit="opcode", within={"close", "release_all", "release", "_relinquish"}, samples=100,
        )

    def test_an_interrupted_sync_duplicate_stays_with_its_caller(self, tmp_path):
        with _owned(tmp_path) as (owner, *_rest):
            def run(interruption: _Interruption) -> None:
                root = CustodyRoot("command")
                before = _fd_table()
                try:
                    with interruption:
                        owner.dup_sync_fd(root)
                except KeyboardInterrupt:
                    pass
                _accounted(before, root, owner.custody)
                assert root.drain() == []
                owner.verify()  # releases what an interrupted operation of the authority left
                assert _fd_table() == before

            _interrupt_everywhere(run, unit="opcode")

    def test_an_uncertain_lock_release_fails_closed(self, fresh, monkeypatch):
        pool, _slot, spec = fresh()
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        owner.establish(create=True)
        lifetime = owner._lifetime_lock_fd
        assert lifetime is not None
        real_close = custody_module._close
        attempts: List[int] = []

        def unknown_outcome(fd: int) -> None:
            if fd == lifetime:
                attempts.append(fd)
                raise OSError(errno.EIO, os.strerror(errno.EIO))  # whether it was released is unknown
            real_close(fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(custody_module, "_close", unknown_outcome)
                with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
                    owner.close()
                with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
                    owner.close()
            assert attempts == [lifetime], "an uncertain number is never a retry capability"
            with pytest.raises(SlotIdentityRefused):
                owner.dup_sync_fd(CustodyRoot("refused duplicate"))
            # The lock may still be held: a successor fails closed instead of sharing the slot.
            with pytest.raises(SlotIdentityRefused):
                SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
        finally:
            os.close(lifetime)  # the instrument knows the descriptor stayed open
        successor = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
        successor.close()

    def test_concurrent_releases_of_an_authority_and_its_duplicates_close_each_descriptor_once(
        self, fresh, monkeypatch,
    ):
        real_close = custody_module._close
        closed: List[int] = []
        lock = threading.Lock()

        def counting(fd: int) -> None:
            with lock:
                closed.append(fd)
            time.sleep(0)  # let a racer run between the taken right and close(2)
            real_close(fd)

        monkeypatch.setattr(custody_module, "_close", counting)
        for _ in range(10):
            pool, _slot, spec = fresh()
            root = CustodyRoot("caller")
            before = _fd_table()
            owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
            owner.establish(create=True)
            duplicates = CustodyRoot("command")
            for _ in range(3):
                owner.dup_sync_fd(duplicates)
            closed.clear()
            gate = threading.Barrier(4)
            errors: List[BaseException] = []

            def closing(target: Callable[[], Any]) -> None:
                gate.wait()
                try:
                    target()
                except BaseException as exc:  # noqa: BLE001 - surfaced below
                    errors.append(exc)

            # Every racer is a legitimate releaser of what it releases: the
            # authority's own close (twice) and the duplicates' owner (twice).
            threads = [
                threading.Thread(target=closing, args=(owner.close,)),
                threading.Thread(target=closing, args=(owner.close,)),
                threading.Thread(target=closing, args=(duplicates.drain,)),
                threading.Thread(target=closing, args=(duplicates.drain,)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert errors == []
            assert len(closed) == len(set(closed)), "a number was closed twice"
            assert not root.uncertain() and not duplicates.uncertain()
            assert _fd_table() == before
            _assert_unlocked(pool)


# ── The runtime ───────────────────────────────────────────────────────────


class TestInterruptedRuntime:
    def test_an_interrupted_standalone_acquisition_is_released_by_the_runtime(self, fresh):
        def run(interruption: _Interruption) -> None:
            pool, _slot, spec = fresh()
            runtime = WorkerRuntime(spec, pool=pool, siblings=())
            before = _fd_table()
            try:
                with interruption:
                    runtime._require_ownership(create=True)
            except KeyboardInterrupt:
                pass
            _accounted(before, runtime._custody)
            if runtime.ownership is not None:
                # Ownership is read from where the descriptors live, never from
                # a flag an interruption could separate from the acquisition.
                assert runtime._owns_ownership
            runtime.stop()
            assert _fd_table() == before
            _assert_unlocked(pool)

        _interrupt_everywhere(run)

    @needs_bwrap
    def test_an_interrupted_command_assembly_leaves_nothing_unaccounted(self, tmp_path):
        assembly = {
            "payload_command", "_sandbox_command", "_command_for", "_relocate_entry", "open_pinned_entry",
            "dup_sync_fd", "_duplicate", "_live_pin_identity", "_bind_plan", "path_identity", "_read_fdinfo",
            "__init__", "close", "_release_command_custody", "release_all", "release", "retire",
        }
        with _owned(tmp_path) as (owner, _identity, pool, _slot, spec):
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            try:
                def run(interruption: _Interruption) -> None:
                    before = _fd_table()
                    command = None
                    try:
                        with interruption:
                            command = runtime.payload_command(["true"])
                    except KeyboardInterrupt:
                        pass
                    _accounted(before, runtime._custody, owner.custody)
                    if command is not None:
                        command.close()
                    runtime._release_abandoned_custody()
                    owner.verify()  # releases what an interrupted verification left
                    assert _fd_table() == before

                _interrupt_everywhere(run, within=assembly, samples=80)
            finally:
                runtime.stop()

    @needs_bwrap
    def test_a_command_close_racing_the_runtime_sweep_closes_each_descriptor_once(self, tmp_path, monkeypatch):
        """A closing command gives up its claim first; the runtime's sweep may then release it too."""
        real_close = custody_module._close
        closed: List[int] = []
        lock = threading.Lock()

        def counting(fd: int) -> None:
            with lock:
                closed.append(fd)
            time.sleep(0)
            real_close(fd)

        with _owned(tmp_path) as (owner, _identity, pool, _slot, spec):
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            try:
                for _ in range(10):
                    before = _fd_table()
                    command = runtime.payload_command(["true"])
                    gate = threading.Barrier(3)
                    errors: List[BaseException] = []

                    def closing(target: Callable[[], Any]) -> None:
                        gate.wait()
                        try:
                            target()
                        except BaseException as exc:  # noqa: BLE001 - surfaced below
                            errors.append(exc)

                    with monkeypatch.context() as patch:
                        patch.setattr(custody_module, "_close", counting)
                        closed.clear()
                        threads = [
                            threading.Thread(target=closing, args=(command.close,)),
                            threading.Thread(target=closing, args=(command.close,)),
                            threading.Thread(target=closing, args=(runtime._release_abandoned_custody,)),
                        ]
                        for thread in threads:
                            thread.start()
                        for thread in threads:
                            thread.join()
                    assert errors == []
                    assert closed and len(closed) == len(set(closed)), "a number was closed twice"
                    runtime._release_abandoned_custody()
                    assert not runtime._custody.unsettled()
                    assert _fd_table() == before
            finally:
                runtime.stop()

    @needs_bwrap
    def test_closed_stdio_never_carries_a_command_descriptor(self, tmp_path):
        """With 0, 1 and 2 free, the pinned opens land there and are moved above stdio, once."""
        report = tmp_path / "report.json"
        pool, _slot, _spec = _layout(tmp_path)
        script = textwrap.dedent(
            """
            import json, os, sys
            sys.path.insert(0, sys.argv[1])
            from tests.workers.test_slot_identity import _layout
            from pathlib import Path
            from src.workers.runtime import WorkerRuntime
            from src.workers.descriptor_custody import CustodyRoot
            from src.workers.slot_identity import SlotOwnership

            pool, slot, spec = _layout(Path(sys.argv[2]))
            owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("stdio-closed owner"))
            owner.establish(create=True)
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            runtime.payload_command(["true"]).close()  # imports and plans before stdio goes away
            for fd in (0, 1, 2):
                os.close(fd)
            before = sorted(int(n) for n in os.listdir("/proc/self/fd"))
            command = runtime.payload_command(["true"])
            carried = list(command.pass_fds)
            moved = [entry.role for entry in runtime._custody.walk() if entry.role.endswith("above stdio")]
            command.close()
            after = sorted(int(n) for n in os.listdir("/proc/self/fd"))
            runtime.stop()
            owner.close()
            with open(sys.argv[3], "w") as handle:
                json.dump({"carried": carried, "moved": moved, "before": before, "after": after}, handle)
            """
        )
        completed = subprocess.run(
            [sys.executable, "-c", script, str(_REPO), str(tmp_path / "low"), str(report)],
            cwd=_REPO, capture_output=True, text=True, timeout=120,
        )
        assert completed.returncode == 0, completed.stderr
        found = json.loads(report.read_text())
        assert found["carried"] and min(found["carried"]) >= 3
        assert found["moved"], "no pinned open landed on a stdio number; the scenario proved nothing"
        assert found["after"] == found["before"], "a relocated original or a duplicate outlived the command"
        assert pool.exists()


# ── The bounded-log sink (option B) ───────────────────────────────────────


@pytest.fixture
def supervised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A supervisor over fake envelopes, its pool and evidence root in ``tmp_path``, shut down by handle."""
    pool = tmp_path / "pool"
    pool.mkdir()
    monkeypatch.setattr(supervisor_tests, "_POOL", pool)
    sup, _clock, _fakes, _wiped = supervisor_tests._supervisor()
    supervisor_tests._OWNED_SUPERVISORS.remove(sup)
    try:
        yield sup
    finally:
        sup.shutdown()
        supervisor_tests._release_retained(sup)


class TestLogSinkCustody:
    """A sink's duplicates belong to the dispatched operation: released once, never by number."""

    @staticmethod
    def _capturing(sup: Any, roots: List[Any]) -> Any:
        real = sup._log_sink

        def capturing(slot: Any, custody: Any) -> Any:
            roots.append(custody)
            return real(slot, custody)

        return capturing

    @staticmethod
    def _quiet(root: CustodyRoot) -> None:
        """Wait for the finishing owner: nothing of the operation's sink may stay held."""
        deadline = time.monotonic() + 10.0
        while root.held() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not root.held(), "a sink duplicate is still held after its operation finished"

    @staticmethod
    def _absent_destination(entry: Any) -> bool:
        """The pin of a destination that did not exist: the open failed, so nothing was ever held."""
        return (
            entry.role == "initial bounded-log destination" and entry.state == NOT_ACQUIRED
            and entry.number is None and list(entry.err) == [("acquire", errno.ENOENT)]
        )

    @pytest.mark.parametrize("existing", [False, True], ids=["create", "replace"])
    def test_the_route_releases_the_sink_it_accepted_once_through_custody(
        self, supervised, tmp_path, monkeypatch, existing,
    ):
        lease = supervisor_tests._claimed(supervised)
        roots: List[Any] = []
        log = tmp_path / "evidence" / "payload.log"
        if existing:
            log.parent.mkdir()
            log.write_bytes(b"earlier publication\n")
        before = _fd_table()
        with monkeypatch.context() as patch:
            patch.setattr(supervised, "_log_sink", self._capturing(supervised, roots))
            result = supervised.run_payload_bounded(
                lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log,
            )
        assert isinstance(result, BoundedPayloadResult), result
        [root] = roots
        self._quiet(root)
        sink = list(root.entries)
        assert len(sink) >= 3, sink                # the pool and metadata copies, and the evidence root's
        # Every right the route accepted or took was closed exactly once.  The
        # pin of the destination is one of them only when there was a file to
        # pin: an existing log is held until close, an absent one never opens.
        [pin] = [entry for entry in sink if entry.role == "initial bounded-log destination"]
        assert (pin.state == CLOSED) is existing
        assert all(
            (entry.res == [entry.number, None] and entry.state == CLOSED) or self._absent_destination(entry)
            for entry in sink
        )
        assert _fd_table() == before

    def test_a_route_close_cut_short_leaves_the_sink_to_the_finishing_owner(self, supervised, tmp_path, monkeypatch):
        lease = supervisor_tests._claimed(supervised)
        roots: List[Any] = []
        cut: List[str] = []
        real_release = supervisor_module.release

        def cut_short(entry: Any) -> str:
            if not cut:
                cut.append(entry.role)
                raise KeyboardInterrupt("route close interrupted before its sink")
            return real_release(entry)

        before = _fd_table()
        with monkeypatch.context() as patch:
            patch.setattr(supervised, "_log_sink", self._capturing(supervised, roots))
            patch.setattr(supervisor_module, "release", cut_short)
            try:
                supervised.run_payload_bounded(
                    lease, supervisor_tests._writer_argv(tmp_path / "ran"), timeout=30.0,
                    log_path=tmp_path / "evidence" / "payload.log",
                )
            except KeyboardInterrupt:
                pass
            [root] = roots
            self._quiet(root)
        assert cut, "the route close never reached its sink"
        assert root.entries and all(
            entry.state == CLOSED or self._absent_destination(entry) for entry in root.entries
        )
        # The interruption is retained for diagnostics with its frames; the
        # finishing owner reaped the payload and closed its stdout pipe, so
        # nothing - a pipe, a sink copy or a route component - outlives it.
        assert _fd_table() == before

    def test_an_interrupted_sink_leaves_its_duplicates_with_the_operation(self, supervised):
        supervisor_tests._claimed(supervised)
        slot = supervised._slot("slot-1")
        ownership = slot.ownership
        assert ownership is not None
        sink_code = {
            "_log_sink", "duplicate", "dup_dir_fd", "dup_meta_fd", "_duplicate", "capture_dup",
            "release_all", "release", "entry",
        }

        def run(interruption: _Interruption) -> None:
            root = CustodyRoot("dispatch")
            before = _fd_table()
            sink = None
            try:
                with interruption:
                    sink = supervised._log_sink(slot, root)
            except KeyboardInterrupt:
                pass
            _accounted(before, root, ownership.custody)
            if sink is not None:
                assert sorted(entry.number for entry in sink.entries) == sorted(sink.descriptors())
            assert root.drain() == []
            ownership.verify()  # releases what an interrupted verification left
            assert _fd_table() == before

        _interrupt_everywhere(run, unit="opcode", within=sink_code)

    @pytest.mark.parametrize("release_outcome", ["certain", "uncertain"])
    def test_a_refused_acquisition_whose_release_is_uncertain_leaves_the_authority_unknown(
        self, supervised, monkeypatch, release_outcome,
    ):
        """EXC-A: a refusal releases what it took; a release in doubt fails closed instead of unheld."""
        spec = supervised._slot("slot-1").spec
        competitor = SlotOwnership.acquire(spec, pool=supervisor_tests._pool(), create=True, holder="competitor", custody=CustodyRoot("test caller"))
        real_close = custody_module._close
        doubted: List[int] = []

        def control_lock_in_doubt(fd: int) -> None:
            target = os.readlink(f"/proc/self/fd/{fd}")
            real_close(fd)
            if release_outcome == "uncertain" and target.endswith(".lock"):
                doubted.append(fd)
                raise OSError(errno.EIO, os.strerror(errno.EIO))

        try:
            with monkeypatch.context() as patch:
                patch.setattr(custody_module, "_close", control_lock_in_doubt)
                refused = supervised.claim("slot-1")
            assert isinstance(refused, WorkerRefusal), refused
            slot = supervised._slot("slot-1")
            assert slot.ownership is None
            if release_outcome == "uncertain":
                assert doubted, "the refused acquisition released no lock file"
                assert slot.authority_unknown and slot.custody.uncertain()
            else:
                assert not slot.authority_unknown and not slot.custody.children
        finally:
            competitor.close()



# ── Real signals ──────────────────────────────────────────────────────────


#: Directory the storms write their landing distributions to (evidence runs).
_STORM_REPORT = os.environ.get("VTCU_STORM_REPORT")


class _Flag:
    """``threading.Event``'s ``set``/``clear``/``is_set`` without its lock.

    ``Event.clear()`` takes a lock, and a ``KeyboardInterrupt`` landing between
    that lock's acquisition and the body of its ``with`` leaves it held: the
    next ``set()`` then blocks forever (CPython).  A storm disarms under fire,
    so its flag holds no lock.
    """

    __slots__ = ("value",)

    def __init__(self) -> None:
        self.value = False

    def set(self) -> None:
        self.value = True

    def clear(self) -> None:
        self.value = False

    def is_set(self) -> bool:
        return self.value


class _Storm:
    """``SIGINT`` sent to the main thread at random intervals while armed; every landing recorded.

    The sender is a daemon thread calling ``signal.pthread_kill(main, SIGINT)``
    at ``uniform(50 µs, 2 ms)`` intervals; the installed handler raises
    ``KeyboardInterrupt`` like ``signal.default_int_handler`` while armed.  A
    landing is the innermost frame of a ``KeyboardInterrupt`` the operation
    let out (product frames are named ``module:function:line``); the
    distribution, the handler's threads and the sender are written to
    ``$VTCU_STORM_REPORT/<name>.json`` when that directory is set.
    """

    def __init__(self, seed: int, name: str = "storm") -> None:
        self.name = name
        self.seed = seed
        self.armed = _Flag()
        self._stop = threading.Event()
        self._random = random.Random(seed)
        self._main = threading.get_ident()
        self.delivered = 0
        self.handler_threads: Set[int] = set()
        self.operations = 0
        self.interrupted = 0
        self.landings: collections.Counter[str] = collections.Counter()
        self.pending_leaks = 0
        self.closed_leaks: List[Any] = []
        self._previous: Any = None
        self._thread = threading.Thread(target=self._send, daemon=True)

    def _handler(self, signum: int, frame: Any) -> None:
        if self.armed.is_set():
            self.handler_threads.add(threading.get_ident())
            self.delivered += 1
            raise KeyboardInterrupt("storm")

    def _send(self) -> None:
        while not self._stop.is_set():
            if self.armed.is_set():
                signal.pthread_kill(self._main, signal.SIGINT)
            time.sleep(self._random.uniform(0.00005, 0.002))

    def disarm(self) -> None:
        """Disarm; a signal already in flight is then ignored by the handler."""
        while True:
            try:
                self.armed.clear()
                return
            except KeyboardInterrupt:
                continue

    def landed(self, exc: BaseException) -> None:
        tb = exc.__traceback__
        site = "outside product code"
        while tb is not None:
            code = tb.tb_frame.f_code
            if code.co_filename in _PRODUCT_FILES:
                site = f"{Path(code.co_filename).stem}:{code.co_qualname}:{tb.tb_lineno}"
            tb = tb.tb_next
        self.landings[site] += 1

    def in_product(self) -> int:
        return sum(count for site, count in self.landings.items() if site != "outside product code")

    def __enter__(self) -> "_Storm":
        gc.collect()  # no finalizer of an earlier test's objects may run (and absorb a signal) here
        self._previous = signal.signal(signal.SIGINT, self._handler)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.disarm()
        self._stop.set()
        self._thread.join()
        signal.signal(signal.SIGINT, self._previous)
        if _STORM_REPORT:
            report = {
                "storm": self.name, "seed": self.seed, "python": sys.version,
                "sender": "daemon thread: signal.pthread_kill(main, SIGINT) every uniform(50us, 2ms)",
                "handler": "raises KeyboardInterrupt while armed (default_int_handler semantics)",
                "main_thread": self._main, "handler_threads": sorted(self.handler_threads),
                "delivered": self.delivered, "operations": self.operations,
                "interrupted_operations": self.interrupted, "landings_in_product": self.in_product(),
                "identity_pending_leaks_closed_by_instrument": self.pending_leaks,
                "landings": dict(self.landings.most_common()),
            }
            Path(_STORM_REPORT, f"{self.name}.json").write_text(json.dumps(report, indent=1))

    def verdict(self) -> None:
        assert self.delivered > 0, "no SIGINT reached the operation"
        assert self.handler_threads <= {self._main}, "a SIGINT was handled off the main thread"
        assert self.in_product() > 0, f"no SIGINT landed in product code: {dict(self.landings)}"


def _stormed(storm: _Storm, operation: Callable[[], None]) -> None:
    storm.operations += 1
    try:
        try:
            storm.armed.set()
            operation()
        finally:
            storm.disarm()
    except KeyboardInterrupt as exc:
        storm.disarm()
        storm.interrupted += 1
        storm.landed(exc)


def _close_pending_leaks(storm: _Storm, *roots: CustodyRoot) -> None:
    """Close what custody gave up unattempted for want of an identity (the instrument owns them).

    Each such entry is closed once: its record stays in custody (uncertain is
    never forgotten), so a number already closed here - and perhaps reused
    since - is never closed again.
    """
    for root in roots:
        for entry in root.walk():
            if (entry.identity is None and entry.state == UNCERTAIN and not entry.attempted
                    and entry.number is not None and all(entry is not done for done in storm.closed_leaks)):
                assert ("identity", "never established") in entry.err, entry.err
                storm.closed_leaks.append(entry)
                storm.pending_leaks += 1
                os.close(entry.number)


class TestRealSigint:
    def test_sigint_during_acquisition_and_release_never_leaks_or_double_closes(self, fresh):
        deadline = time.monotonic() + 4.0
        with _Storm(seed=0x53B, name="acquisition-release") as storm:
            while time.monotonic() < deadline:
                pool, _slot, spec = fresh()
                root = CustodyRoot("caller")
                before = _fd_table()
                held: List[SlotOwnership] = []

                def cycle() -> None:
                    owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=root)
                    held.append(owner)
                    owner.establish(create=True)
                    owner.dup_sync_fd(root)
                    owner.close()

                _stormed(storm, cycle)
                _accounted(before, root, pending_ok=True)
                _released(held[0] if held else None, root)
                _close_pending_leaks(storm, root)
                assert _fd_table() == before
                _assert_unlocked(pool)
        storm.verdict()

    @needs_bwrap
    def test_sigint_during_command_assembly_and_close_never_leaks_or_double_closes(self, tmp_path):
        """The whole assembly path: pool preflight and plan, identity probes, mount sources, the lifetime
        duplicate, close."""
        deadline = time.monotonic() + 4.0
        with _owned(tmp_path) as (owner, _identity, pool, _slot, spec):
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            try:
                with _Storm(seed=0xC0DE, name="command-assembly") as storm:
                    while time.monotonic() < deadline:
                        before = _fd_table()
                        built: List[Any] = []

                        def cycle() -> None:
                            plan = runtime._current_plan()
                            built.append(runtime._command_for(plan, ["true"]))
                            built[0].close()

                        _stormed(storm, cycle)
                        _accounted(before, runtime._custody, owner.custody, pending_ok=True)
                        for command in built:
                            command.close()
                        runtime._release_abandoned_custody()
                        owner.verify()
                        _close_pending_leaks(storm, runtime._custody, owner.custody)
                        assert _fd_table() == before
                storm.verdict()
            finally:
                runtime.stop()
