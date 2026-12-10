"""Every descriptor a construction acquires has an owner, through failure and interruption.

Earlier, two constructions held the raw ends of a new
pipe in local names and closed them one after the other: an exception at one
close skipped the next.  The owner-key pipe of a held daemon's birth gate
(``SandboxGate``) and a keeper's report pipe (``_KeeperReport``)
then kept a raw end open behind a later ``clean`` stop, and a
report whose construction failed also kept its two registered ends, because it
never reached the registry a stop closes.  The gate's info and gate pipes had
the same sequential raw closes.  Each test here fails on that predecessor: its
raw ends never pass through descriptor custody, and the ``report.open`` step
the successor publishes a report before does not exist there.

What is held fixed:

* both ends of a construction's pipe are custody entries from the instant the
  pipe exists (``capture_pipe``), so no raw end is ever lost to an exception or
  an interruption, before, during or after its registration;
* a raw end whose close fails never keeps another end from its close, is
  attempted exactly once - never retried, so a descriptor that took its freed
  number is never touched - and stays an ``uncertain`` entry that fails the
  construction and is named by the runtime's receipts;
* a failed report construction releases everything it acquired, keeps its
  failure's precedence over its cleanup's (both kept), and leaves the report
  ``unavailable`` in the runtime's registry.

Faults: *modeled* ``close(2)`` outcomes through the custody binding ``_close``
(``_Tap``): ``before`` - the close fails and closes nothing; ``consumed`` - it
closes, then fails; ``recycled`` - it closes, an unrelated descriptor (a memfd
decoy carrying a payload) takes the freed number, then an interruption arrives,
raised directly or by a real ``SIGINT``'s handler.  Trace-hook raises at every
line of the constructions (``_Interruption``) are model controls that choose a
site.  Every physical claim is an observation of this process's descriptor
table - each open number and the inode it names - never a registry count alone.
"""

from __future__ import annotations

import collections
import errno
import os
import sys
from typing import Any, Counter, Dict, List, Optional, Tuple

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.runtime as runtime_module
import tests.workers.test_descriptor_custody as custody_tests
from src.workers import sandbox_birth
from src.workers.descriptor_custody import (
    CLOSED,
    NOT_ACQUIRED,
    REGISTERED,
    UNCERTAIN,
    CustodyError,
    CustodyRoot,
    release,
    release_all,
)
from src.workers.sandbox_birth import SandboxGate
from tests.workers.test_descriptor_custody import _accounted, _fd_table, _interrupt_everywhere
from tests.workers.test_descriptor_custody_repair import _Signals

_DECOY = b"owned-decoy-must-survive"
_MODES = ("before", "consumed", "recycled")


class _Tap:
    """The pipe one construction makes through descriptor custody, and one modeled close of one of its ends.

    ``descriptor_custody._pipe2`` is wrapped to see each pipe custody acquires (a Python frame inside the composite:
    the capture's atomicity is not what this observes): the ``occurrence``-th pipe whose read end's role starts with
    ``prefix`` is tapped.  ``descriptor_custody._close`` is replaced (*modeled*): the first close of that pipe's
    ``end`` (0 the read end, 1 the write end) behaves as ``mode`` says (``observe``: as the real close).  ``later``
    counts closes of the faulted number after the fault - each would hit the model's kept end or the decoy.  A pipe
    that never passes through custody is never tapped: ``pair`` stays ``None``.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, prefix: str, *, occurrence: int = 1, end: int = 0,
                 mode: str = "consumed", signals: Optional[_Signals] = None) -> None:
        assert mode in (*_MODES, "observe"), mode
        self.mode = mode
        self.interruption = KeyboardInterrupt(f"after the close of a raw end of {prefix}")
        self.pair: Optional[Tuple[int, int]] = None
        self.identity: Optional[Tuple[int, int]] = None
        self.fired: Optional[int] = None
        self.decoy: Optional[Tuple[int, int]] = None
        self.later = 0
        self.closes: Counter[int] = collections.Counter()
        seen = [0]
        real_pipe2, real_close = getattr(custody_module, "_pipe2", None), custody_module._close

        def pipe2(flags: int) -> Tuple[int, int]:
            pair = real_pipe2(flags)
            entry = sys._getframe(1).f_locals.get("read_entry")
            if self.pair is None and entry is not None and entry.role.startswith(prefix):
                seen[0] += 1
                if seen[0] == occurrence:
                    st = os.fstat(pair[0])
                    self.pair, self.identity = pair, (st.st_dev, st.st_ino)
            return pair

        def close(fd: int) -> None:
            self.closes[fd] += 1
            if self.fired is not None and fd == self.fired:
                self.later += 1
            if mode == "observe" or self.pair is None or self.fired is not None or fd != self.pair[end]:
                real_close(fd)
                return
            self.fired = fd
            if mode == "before":
                raise OSError(errno.EIO, "modeled close failure: nothing was closed")
            real_close(fd)
            if mode == "consumed":
                raise OSError(errno.EIO, "modeled close failure after the descriptor was freed")
            decoy = os.memfd_create("vtcu-recycled-decoy", os.MFD_CLOEXEC)
            if decoy != fd:
                os.dup2(decoy, fd, inheritable=False)
                os.close(decoy)
            os.pwrite(fd, _DECOY, 0)
            st = os.fstat(fd)
            self.decoy = (st.st_dev, st.st_ino)
            if signals is not None:
                signals.deliver()
                raise AssertionError("the SIGINT's handler did not raise the prepared interruption")
            raise self.interruption

        # A custody with no pipe binding (the frozen predecessor) never routes a pipe through custody: nothing is tapped.
        monkeypatch.setattr(custody_module, "_pipe2", pipe2, raising=False)
        monkeypatch.setattr(custody_module, "_close", close)

    def left(self) -> Dict[int, Tuple[int, int]]:
        """What the fault model itself leaves at the faulted number: the end it kept open, or the decoy."""
        assert self.fired is not None and self.identity is not None
        if self.mode == "before":
            return {self.fired: self.identity}
        if self.mode == "recycled":
            assert self.decoy is not None
            return {self.fired: self.decoy}
        return {}

    def decoy_intact(self) -> bool:
        assert self.fired is not None
        st = os.fstat(self.fired)
        return (st.st_dev, st.st_ino) == self.decoy and os.pread(self.fired, len(_DECOY), 0) == _DECOY

    def discard_left(self) -> None:
        """Close what the model left (this test's own: the kept pipe end, or the decoy), by its identity."""
        for fd, identity in self.left().items():
            st = os.fstat(fd)
            assert (st.st_dev, st.st_ino) == identity
            os.close(fd)


def _expected_failure(failure: Optional[BaseException], tap: _Tap, role: str) -> None:
    """The construction failed with what failed: the interruption itself, or the failed close as custody recorded it."""
    if tap.mode == "recycled":
        assert failure is tap.interruption, repr(failure)
    else:
        assert isinstance(failure, OSError) and failure.errno == errno.EIO, repr(failure)
        assert role in str(failure), str(failure)


def _pipe_holders(identity: Tuple[int, int]) -> List[int]:
    """This process's descriptors that name ``identity`` now."""
    return sorted(fd for fd, seen in _fd_table().items() if seen == identity)


class _Cut(KeyboardInterrupt):
    """The modeled interruption that cuts a ``start()`` short: its own class, so it is never confused with another."""


class _Seam:
    """One modeled interruption at a function boundary of the first keeper launch - the two seams.

    ``admission``: the entry of the report's admission (``_KeeperReport.admit``), after the report was published and
    its pipe built, before the launch.  ``handoff``: this owner's release of its copy of the keeper's end inside
    ``_KeeperReport.launched``, after the keeper was launched and the report marked handed, before that copy was
    released and before the keeper was installed.  A real signal can be delivered at either boundary (a function's
    entry is a check point); the raise here only chooses the site.  Fires once.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
        assert where in ("admission", "handoff"), where
        self.cut = _Cut(f"modeled interruption at the first keeper report's {where}")
        self.fired = False
        if where == "admission":
            real_admit = runtime_module._KeeperReport.admit

            def admit(report: Any) -> Any:
                if not self.fired:
                    self.fired = True
                    raise self.cut
                return real_admit(report)

            monkeypatch.setattr(runtime_module._KeeperReport, "admit", admit)
        else:
            real_release = runtime_module.release
            launched = runtime_module._KeeperReport.launched.__code__

            def release(entry: Any) -> str:
                if not self.fired and sys._getframe(1).f_code is launched:
                    self.fired = True
                    raise self.cut
                return real_release(entry)

            monkeypatch.setattr(runtime_module, "release", release)


# ── the primitive ─────────────────────────────────────────────────────────


class TestCapturePipe:
    def test_both_ends_are_held_and_identified_by_the_call_that_makes_the_pipe(self):
        before = _fd_table()
        root = CustodyRoot("pipe")
        read_end, write_end = root.entry("read end"), root.entry("write end")
        numbers = custody_module.capture_pipe(read_end, write_end)
        assert numbers == (read_end.fd, write_end.fd)
        st = os.fstat(read_end.fd)
        assert read_end.identity == write_end.identity == (st.st_dev, st.st_ino)
        assert read_end.state == write_end.state == REGISTERED
        os.write(write_end.fd, b"x")
        assert os.read(read_end.fd, 1) == b"x"
        _accounted(before, root)
        assert release(read_end) == CLOSED and release(write_end) == CLOSED
        assert _fd_table() == before

    def test_a_failed_pipe2_holds_nothing(self, monkeypatch):
        """*Modeled*: ``pipe2`` refuses (``EMFILE``)."""
        def refused(flags: int) -> Tuple[int, int]:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

        monkeypatch.setattr(custody_module, "_pipe2", refused)
        root = CustodyRoot("pipe")
        read_end, write_end = root.entry("read end"), root.entry("write end")
        with pytest.raises(OSError) as raised:
            custody_module.capture_pipe(read_end, write_end)
        assert raised.value.errno == errno.EMFILE
        assert read_end.state == write_end.state == NOT_ACQUIRED
        assert ("acquire", errno.EMFILE) in read_end.err and ("acquire", errno.EMFILE) in write_end.err

    @pytest.mark.parametrize("delivery", ["raise", "sigint"])
    def test_an_interruption_inside_the_first_identity_observation_leaves_both_ends_held(self, monkeypatch, delivery):
        """*Modeled* ``fstat`` that, after its syscall, delivers an interruption once - raised directly, or by a real
        ``SIGINT``'s handler at the check point after ``raise_signal`` (a signal that arrived during the call)."""
        real_fstat = custody_module._fstat
        interruption = KeyboardInterrupt("inside the read end's identity observation")
        signals = _Signals(interruption) if delivery == "sigint" else None
        fired: List[int] = []

        def once(fd: int) -> os.stat_result:
            result = real_fstat(fd)
            if not fired:
                fired.append(fd)
                if signals is not None:
                    signals.deliver()
                raise interruption
            return result

        before = _fd_table()
        root = CustodyRoot("pipe")
        read_end, write_end = root.entry("read end"), root.entry("write end")
        monkeypatch.setattr(custody_module, "_fstat", once)
        try:
            if signals is not None:
                signals.__enter__()
            with pytest.raises(KeyboardInterrupt) as raised:
                custody_module.capture_pipe(read_end, write_end)
        finally:
            if signals is not None:
                signals.__exit__(None, None, None)
            monkeypatch.undo()
        assert raised.value is interruption and fired == [read_end.number]
        # Both ends were recorded before either was observed, and both were observed before the interruption left.
        assert read_end.state == write_end.state == REGISTERED
        assert read_end.identity is not None and read_end.identity == write_end.identity
        _accounted(before, root)
        assert root.drain() == [] and not root.unsettled()
        assert _fd_table() == before

    def test_two_ends_need_two_fresh_entries(self):
        root = CustodyRoot("pipe")
        entry = root.entry("both ends")
        with pytest.raises(CustodyError):
            custody_module.capture_pipe(entry, entry)
        used = root.entry("used")
        other = root.entry("other")
        custody_module.capture_pipe(used, other)
        try:
            with pytest.raises(CustodyError):
                custody_module.capture_pipe(used, root.entry("fresh"))
        finally:
            assert root.drain() == []


# ── the birth gate ────────────────────────────────────────────


@pytest.mark.parametrize("mode", _MODES)
@pytest.mark.parametrize("end", [0, 1], ids=["read-end", "write-end"])
@pytest.mark.parametrize("pipe", ["sandbox info", "sandbox gate", "daemon owner key"])
def test_a_gate_construction_whose_raw_close_fails_skips_no_other_end_and_retries_nothing(monkeypatch, pipe, end, mode):
    before = _fd_table()
    command, owner = CustodyRoot("command"), CustodyRoot("owner")
    tap = _Tap(monkeypatch, f"gate {pipe}", end=end, mode=mode)
    failure: Optional[BaseException] = None
    try:
        SandboxGate(command_custody=command, owner_custody=owner, label="gate", held=True)
    except BaseException as exc:  # noqa: BLE001 - which one, and whether it is the injected object, is asserted
        failure = exc
    assert tap.pair is not None, "the construction's raw pipe ends never passed through descriptor custody"
    assert tap.fired == tap.pair[end], "the modeled close never landed"
    role = f"gate {pipe} (raw {('read', 'write')[end]} end)"
    _expected_failure(failure, tap, role)
    raw = [entry for entry in command.walk() if "(raw " in entry.role]
    assert len(raw) == 6, [entry.role for entry in raw]
    [faulted] = [entry for entry in raw if entry.role == role]
    # Every other raw end was closed - physically: no descriptor of its pipe is left but the re-opened ones custody
    # holds - and the failed one reads uncertain, attempted once, never retried.
    assert faulted.state == UNCERTAIN and faulted.attempted and tap.closes[tap.fired] == 1
    assert [entry.role for entry in raw if entry is not faulted and entry.state != CLOSED] == []
    held = {entry.number for entry in command.held()}
    for identity in {entry.identity for entry in raw}:
        assert set(_pipe_holders(identity)) - held - set(tap.left()) == set()
    # The failed assembly's cleanup releases what custody holds; it never reaches the faulted number again.
    assert release_all(command.walk()) == []
    assert tap.later == 0 and command.uncertain() == [faulted] and command.held() == []
    if mode == "recycled":
        assert tap.decoy_intact(), "an unrelated descriptor that took the freed number was touched"
    assert {fd: seen for fd, seen in _fd_table().items() if before.get(fd) != seen} == tap.left()
    tap.discard_left()
    assert _fd_table() == before


def test_an_interruption_anywhere_in_a_gate_construction_leaves_nothing_unaccounted(monkeypatch):
    monkeypatch.setattr(custody_tests, "_PRODUCT_FILES", custody_tests._PRODUCT_FILES | {sandbox_birth.__file__})
    within = {"__init__", "custody_pipe", "reopen_end", "release_raw_ends", "_above_stdio", "capture_pipe",
              "capture_open", "release", "release_all", "entry", "_prune"}

    def run(interruption: custody_tests._Interruption) -> None:
        before = _fd_table()
        command, owner = CustodyRoot("command"), CustodyRoot("owner")
        try:
            with interruption:
                SandboxGate(command_custody=command, owner_custody=owner, label="sweep", held=True)
        except KeyboardInterrupt:
            pass
        _accounted(before, command, owner)
        assert release_all(command.walk()) == []
        assert not command.unsettled(), command.evidence()
        assert _fd_table() == before

    fired = _interrupt_everywhere(run, within=within)
    sites = {site.split(":")[0] for site in fired if site}
    assert {"SandboxGate.__init__", "custody_pipe", "capture_pipe", "reopen_end", "release_raw_ends"} <= sites, (
        sorted(sites))


# ── the keeper's report ──────────────────────────────────────


@pytest.mark.parametrize("mode", _MODES)
@pytest.mark.parametrize("end", [0, 1], ids=["read-end", "write-end"])
def test_a_report_construction_whose_raw_close_fails_keeps_nothing_and_says_so(monkeypatch, end, mode):
    before = _fd_table()
    runtime_root = CustodyRoot("runtime")
    tap = _Tap(monkeypatch, "bus keeper report", end=end, mode=mode)
    failure: Optional[BaseException] = None
    report = runtime_module._KeeperReport(runtime_root, "bus")
    try:
        report.open()
    except BaseException as exc:  # noqa: BLE001 - which one, and whether it is the injected object, is asserted
        failure = exc
    assert tap.pair is not None, "the report's raw pipe ends never passed through descriptor custody"
    assert tap.fired == tap.pair[end], "the modeled close never landed"
    role = f"bus keeper report (raw {('read', 'write')[end]} end)"
    _expected_failure(failure, tap, role)
    # The construction released everything it acquired before its failure propagated; the report says so.
    assert report.state == "unavailable" and report.fd is None
    assert report.held() == []
    [faulted] = runtime_root.uncertain()
    assert faulted.role == role and faulted.attempted and tap.closes[tap.fired] == 1
    assert _pipe_holders(tap.identity) == sorted(fd for fd, seen in tap.left().items() if seen == tap.identity)
    report.close()
    report.close()
    assert tap.later == 0 and runtime_root.uncertain() == [faulted]
    if mode == "recycled":
        assert tap.decoy_intact(), "an unrelated descriptor that took the freed number was touched"
    assert {fd: seen for fd, seen in _fd_table().items() if before.get(fd) != seen} == tap.left()
    tap.discard_left()
    assert _fd_table() == before


def test_an_interruption_anywhere_in_a_report_construction_leaves_nothing_unaccounted(monkeypatch):
    monkeypatch.setattr(custody_tests, "_PRODUCT_FILES", custody_tests._PRODUCT_FILES | {sandbox_birth.__file__})
    within = {"__init__", "open", "custody_pipe", "reopen_end", "release_raw_ends", "capture_pipe", "capture_open",
              "release", "release_all", "entry", "child", "claim", "_prune", "admit", "prevailing"}

    def run(interruption: custody_tests._Interruption) -> None:
        before = _fd_table()
        root = CustodyRoot("runtime")
        made: List[Any] = []
        try:
            with interruption:
                made.append(runtime_module._KeeperReport(root, "bus"))
                made[0].open()
        except KeyboardInterrupt:
            pass
        _accounted(before, root)
        for report in made:
            if report.state == "unavailable":
                assert report.held() == [], "a failed construction kept a descriptor for later"
            report.close()
        assert not root.unsettled(), root.evidence()
        assert _fd_table() == before

    fired = _interrupt_everywhere(run, within=within)
    sites = {site.split(":")[0] for site in fired if site}
    assert {"_KeeperReport.open", "custody_pipe", "capture_pipe", "reopen_end", "release_raw_ends"} <= sites, (
        sorted(sites))


class _Refused:
    """*Modeled* ``open``: the re-open of the report's keeper end fails with ``made`` before anything is opened - an
    ordinary refusal, or an interruption at the check point before the opening call."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, made: BaseException) -> None:
        real_open = custody_module._open
        calls = [0]

        def opened(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
            if isinstance(path, str) and path.startswith("/proc/self/fd/"):
                calls[0] += 1
                if calls[0] == 2:
                    raise made
            return real_open(path, flags, mode, **kwargs)

        monkeypatch.setattr(custody_module, "_open", opened)


@pytest.mark.parametrize("failure", ["ordinary", "interruption"])
def test_a_report_construction_failure_and_its_cleanup_interruption_are_both_kept(monkeypatch, failure):
    """At the report's own cleanup.  The keeper end's re-open fails (*modeled*: refused, or interrupted before
    it opened), then the cleanup's close of the raw read end is interrupted after it freed the number (*modeled*).  An
    interruption outranks an ordinary failure, an original interruption outranks a later one; both are kept,
    as the very objects they are, by the report's root while what the cleanup left is owed."""
    made: BaseException = (OSError(errno.EACCES, "modeled refusal of the keeper end's re-open")
                           if failure == "ordinary" else KeyboardInterrupt("modeled interruption at the re-open"))
    before = _fd_table()
    root = CustodyRoot("runtime")
    report = runtime_module._KeeperReport(root, "bus")
    _Refused(monkeypatch, made)
    tap = _Tap(monkeypatch, "bus keeper report", end=0, mode="recycled")
    with pytest.raises(BaseException) as raised:
        report.open()
    assert tap.fired is not None, "the cleanup never reached the raw read end"
    prevailed = tap.interruption if failure == "ordinary" else made
    assert raised.value is prevailed
    [contest] = root.contested()
    assert contest.failure is made and contest.cleanup is tap.interruption and contest.prevailed is prevailed
    assert report.state == "unavailable" and report.held() == []
    [faulted] = root.uncertain()
    assert faulted.role == "bus keeper report (raw read end)" and contest.owes()
    assert tap.later == 0 and tap.decoy_intact()
    assert {fd: seen for fd, seen in _fd_table().items() if before.get(fd) != seen} == tap.left()
    tap.discard_left()
    report.close()
    assert _fd_table() == before
