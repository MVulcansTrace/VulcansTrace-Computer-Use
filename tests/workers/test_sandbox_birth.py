"""Global R1 — sandbox birth and closure (``src/workers/sandbox_birth.py``).

Real bubblewrap, real Xvfb/dbus where an envelope is started, real pidfds.  Every
observation is made from outside the product: process identity through
``/proc``, the slot's sandbox-lifetime lock through an out-of-process ``flock``
witness (a new open file description), and payload effects through marker files
the payload would write.

What is pinned here (the launcher is a namespace of its own):

* a gated sandbox runs nothing until its owner releases it, whoever launches it;
* a gated launch is pinned through its own namespace chain - launcher, the
  namespace's PID 1, bubblewrap, the sandbox init - and a launcher that did not
  unshare is never authorized by pinning and releasing its gate;
* the release is written only while the init is observed blocked on its gate,
  and a gate whose observation cannot be proved (permanent refusal, an
  architecture whose ``read`` number is unknown, a procfs without
  ``/proc/<pid>/syscall``) refuses the launch instead of releasing it, carries
  the reason in the gate's evidence and raises ``SandboxUnattested``;
* an owner or keeper that dies - before or after the release - leaves nothing of
  its sandbox running: the kernel ends the launcher's whole namespace;
* a run that times out ends its whole sandbox before ``run()`` returns;
* an interruption that lands while a launch is being pinned, after it was pinned,
  at its release or while it runs ends the whole sandbox and reaps the launcher
  before it propagates, and an abandoned lifetime-thread request leaves no
  process;
* a publication that does not verify is never acted on by PID: an unrelated
  process the launcher names is not killed;
* a launch whose sandbox side reached a process but whose init was never
  pinned - a launch outside the namespace launcher, an unverifiable
  publication, an interruption before the pin, a cancelled creation that made
  a process - is contained and stays ``unproven``, with an unclean stop:
  containment through the gate is no completion witness;
* a sandbox's release byte is written before its runtime's ``stop()`` or
  ``revoke()`` begins, or never (a ``held=False`` gated sandbox
  included): a release the teardown overtook - before it was entered, or
  between its gate observation and its write - writes nothing, ends its launch
  and raises ``SandboxUnattested``; one already being written holds the
  teardown's begin back and stands;
* that holds on the releasing thread itself: a teardown a signal handler
  begins there - re-entering the lock the release holds - at any point of the
  release write, of a daemon's gate or owner key, is never followed by the
  write, to that gate or to any descriptor opened since;
* nothing is launched once a teardown has begun: a dispatch admitted before it
  creates no process after it, a dispatch called after a revocation began is
  refused, and a handler's ``stop()`` inside a keeper launch launches no keeper;
* a process the lifetime thread creates is armed to that *thread*: it dies when
  the thread that created it dies, and a launcher whose creator task is not the
  one it was told about refuses to run anything.
"""

from __future__ import annotations

import errno
import fcntl
import gc
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import textwrap
import threading
import time
import weakref
from pathlib import Path
from typing import Iterator, List, Tuple

import pytest

from src.workers import runtime as runtime_module
from src.workers import sandbox_birth
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerLease, WorkerRefusal, WorkerSpec
from src.workers.descriptor_custody import CustodyRoot
from src.workers.outcomes import CLEANUP_UNCERTAIN
from src.workers.runtime import RUNTIME_IDENTITY, EnvelopeNotLive, WorkerRuntime
from src.workers.sandbox_birth import SandboxGate, SandboxUnattested, run_gated
from src.workers.supervisor import Supervisor
from tests.workers.handler_teardown import TeardownFromAHandler, gate_on_stack, on_stack, signal_at, signal_inside

_BWRAP = shutil.which("bwrap")
_XVFB = shutil.which("Xvfb")
_DBUS = shutil.which("dbus-daemon")
_INTERPRETER = os.path.realpath(sys.executable)

needs_gate = pytest.mark.skipif(
    _BWRAP is None or sandbox_birth.unsupported() is not None,
    reason="needs bwrap and pidfd support",
)
needs_envelope = pytest.mark.skipif(
    _BWRAP is None or _XVFB is None or _DBUS is None or sandbox_birth.unsupported() is not None,
    reason="needs bwrap, Xvfb, dbus-daemon and pidfd support",
)


@pytest.fixture
def pool() -> Iterator[Path]:
    """A short pool under /var/tmp: the session-bus socket path stays inside the AF_UNIX limit."""
    root = Path(tempfile.mkdtemp(prefix="vt-b-", dir="/var/tmp"))
    try:
        yield root / "p"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _spec(pool: Path, slot: str = "slot-a", display: str = ":191") -> WorkerSpec:
    root = pool / slot
    roots = {key: str(root / key) for key in REQUIRED_XDG_ROOTS}
    for path in roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    (root / "artifacts").mkdir(parents=True, exist_ok=True)
    return WorkerSpec(
        slot_id=slot, runtime=RUNTIME_IDENTITY, display=display, bus_address="supervisor-held",
        xdg_roots=roots, app_identity="sandbox-birth", fixture_set="", clipboard="x11-display",
        artifact_root=str(root / "artifacts"), policy_context="policy-default",
    )


def _lock_file(pool: Path, slot: str = "slot-a") -> Path:
    st = os.stat(pool / slot)
    return pool / ".vtcu-slot-identity" / f"inode-{st.st_dev}-{st.st_ino}.lock"


def _held_elsewhere(path: Path) -> bool:
    """Whether another open file description holds ``path``'s flock (an out-of-process witness)."""
    code = ("import fcntl,os,sys\nfd=os.open(sys.argv[1],os.O_RDONLY)\n"
            "try:\n fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept BlockingIOError:\n print('held')\n"
            "else:\n print('free')\n")
    out = subprocess.run([_INTERPRETER, "-I", "-S", "-c", code, str(path)], capture_output=True, text=True, timeout=30)
    return out.stdout.strip() == "held"


def _alive(pid: int, starttime: int) -> bool:
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return False
    fields = raw[raw.rindex(b")") + 2:].split()
    return int(fields[19]) == starttime and fields[0] not in (b"Z", b"X")


def _starttime(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return int(raw[raw.rindex(b")") + 2:].split()[19])


def _ppid(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return int(raw[raw.rindex(b")") + 2:].split()[1])


def _nspid(pid: int) -> List[str]:
    """``pid``'s PID-namespace chain as this process sees it (``NSpid`` of ``/proc/<pid>/status``)."""
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("NSpid:"):
            return line.split()[1:]
    raise AssertionError(f"process {pid} reports no NSpid")


def _pid_namespace(pid: int) -> int:
    return os.stat(f"/proc/{pid}/ns/pid").st_ino


def _kill_by_identity(pid: int, starttime: int) -> None:
    """Test cleanup: end one process this test created, only while it is still that process."""
    try:
        fd = os.pidfd_open(pid)
    except OSError:
        return
    try:
        if _alive(pid, starttime):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            select.select([fd], [], [], 5)
    finally:
        os.close(fd)


def _wait_gone_or_zombie(pid: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            raw = Path(f"/proc/{pid}/stat").read_bytes()
        except OSError:
            return
        if raw[raw.rindex(b")") + 2:].split()[0] in (b"Z", b"X"):
            return
        time.sleep(0.005)
    raise AssertionError(f"process {pid} did not end")


def _wait_for(predicate, timeout: float = 10.0, what: str = "condition") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError(f"{what} did not happen within {timeout}s")


_WRITE_MARKER = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('ran')"
_SLEEP_THEN_MARK = "import pathlib,sys,time; time.sleep(60); pathlib.Path(sys.argv[1]).write_text('ran')"
_RECORD_AND_SLEEP = (
    "import os,pathlib,sys,time\n"
    "stat = pathlib.Path('/proc/self/stat').read_bytes()\n"
    "pathlib.Path(sys.argv[1]).write_text('%d %s' % (os.getpid(), stat[stat.rindex(b\") \") + 2:]"
    ".split()[19].decode()))\n"
    "time.sleep(120)\n")


@needs_gate
class TestTheGateHoldsTheSandbox:
    def test_a_gated_sandbox_runs_nothing_for_a_launcher_that_does_not_release_it(self, pool):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        assert isinstance(command.birth, SandboxGate)
        launcher = subprocess.Popen(  # a launcher that knows nothing of the gate
            command, env=runtime.payload_env(), pass_fds=command.pass_fds,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(1.5)
            assert not marker.exists()
            assert launcher.poll() is None  # held, not failed
        finally:
            gate = command.birth
            command.close()  # contains a gate that was handed out but never pinned
            launcher.wait(timeout=10)
        # Contained - nothing of the launch holds its gate any more - but no init of it was pinned, so nothing
        # witnessed its end: unproven, never closed, and the runtime's stop is unclean.
        assert gate.unproven and not gate.survivors, gate.evidence()
        assert not marker.exists()
        assert not runtime.stop().clean
        runtime.ownership.close()  # test hygiene: the authority the stop retained

    def test_an_owner_that_dies_before_the_release_leaves_no_sandbox_behind(self, pool):
        """The kernel ends the whole launch with the owner, held init and all: no inert residue."""
        spec = _spec(pool)
        marker = pool / "slot-a" / "artifacts" / "ran"
        report = pool.parent / "owner.json"
        owner_code = textwrap.dedent(f"""
            import json, os, signal, sys
            sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
            from pathlib import Path
            from src.workers import sandbox_birth
            from src.workers.contracts import WorkerSpec
            from src.workers.runtime import WorkerRuntime
            spec = WorkerSpec(**json.loads(sys.argv[1]))
            runtime = WorkerRuntime(spec, pool=Path(sys.argv[2]), siblings=())
            command = runtime.payload_command([{_INTERPRETER!r}, "-I", "-S", "-c", {_WRITE_MARKER!r}, sys.argv[3]])

            def die_instead(gate, **kwargs):  # the owner dies with the init pinned and its gate never written
                init = gate.init
                Path(sys.argv[4]).write_text(json.dumps({{"init": init.pid, "chain": list(init.chain)}}))
                os.kill(os.getpid(), signal.SIGKILL)

            sandbox_birth.SandboxGate.release = die_instead
            sandbox_birth.GatedPopen(command, env=runtime.payload_env(), pass_fds=command.pass_fds,
                                     stdout=sandbox_birth.subprocess.DEVNULL, stderr=sandbox_birth.subprocess.DEVNULL)
        """)
        fields = {name: getattr(spec, name) for name in (
            "slot_id", "runtime", "display", "bus_address", "xdg_roots", "app_identity", "fixture_set",
            "clipboard", "artifact_root", "policy_context")}
        owner = subprocess.run(  # this interpreter (not its realpath): an installed product must stay importable
            [sys.executable, "-c", owner_code, json.dumps(fields), str(pool), str(marker), str(report)],
            capture_output=True, text=True, timeout=60,
        )
        assert owner.returncode == -signal.SIGKILL, owner.stderr
        seen = json.loads(report.read_text())
        _wait_gone_or_zombie(seen["init"])
        assert not marker.exists(), "an unreleased sandbox ran its command"
        for pid in seen["chain"]:
            _wait_gone_or_zombie(pid)


@needs_gate
class TestTheReleaseWaitsForTheGate:
    """The release is written while the init waits at its gate, and never to an init whose chain is gone."""

    @pytest.mark.skipif(sandbox_birth._SYS_READ is None, reason="read's system call number unknown here")
    def test_the_release_byte_is_written_only_while_the_init_is_blocked_reading_its_gate(self, pool, monkeypatch):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        gate = command.birth
        gate_end = gate._gate_wr.fd
        at_write: List[bytes] = []
        write = os.write

        def observed_write(fd, data):
            if fd == gate_end and gate.init is not None:
                at_write.append(Path(f"/proc/{gate.init.pid}/syscall").read_bytes().split()[:2])
            return write(fd, data)

        monkeypatch.setattr(os, "write", observed_write)
        try:
            result = run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert result.returncode == 0, result.stderr
        assert at_write == [[sandbox_birth._SYS_READ, b"0x%x" % gate.block_fd]], at_write
        assert gate.released_at_gate is True and gate.closed, gate.evidence()
        assert runtime.stop().clean

    def test_a_sandbox_whose_launcher_died_before_its_release_is_never_released(self, pool, monkeypatch):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth
        release = SandboxGate.release

        def release_after_the_launcher_died(self, **kwargs):
            os.kill(self.launcher_pid, signal.SIGKILL)
            _wait_gone_or_zombie(self.launcher_pid)
            release(self, **kwargs)

        monkeypatch.setattr(SandboxGate, "release", release_after_the_launcher_died)
        try:
            with pytest.raises(SandboxUnattested):
                run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            command.close()
        assert gate.released_at_gate is None and gate.closed, gate.evidence()
        assert not marker.exists(), "a sandbox released after its launcher died ran its command"
        assert runtime.stop().clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.skipif(sandbox_birth._SYS_READ is None, reason="read's system call number unknown here")
    def test_a_few_refused_reads_are_waited_out_and_the_release_still_lands_at_the_gate(self, pool, monkeypatch):
        """A refusal while the init's credentials change is transient: the gate observation still proves it."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth
        refused: List[str] = []

        def refusing_open(path, *args, **kwargs):
            if str(path).endswith("/syscall") and len(refused) < 3:
                refused.append(str(path))
                raise PermissionError(13, "Permission denied", str(path))
            return open(path, *args, **kwargs)

        monkeypatch.setattr(sandbox_birth, "open", refusing_open, raising=False)
        try:
            result = run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert result.returncode == 0, result.stderr
        assert refused, "the refusal was never exercised"
        assert gate.released_at_gate is True and gate.closed, gate.evidence()
        assert marker.read_text() == "ran"
        assert runtime.stop().clean

    @pytest.mark.parametrize("kind", ["eperm", "enoent", "noarch"])
    def test_a_gate_that_cannot_be_observed_never_releases_its_sandbox(self, pool, monkeypatch, kind):
        """IC-2: an unobservable gate refuses the launch, records why, and raises instead of releasing."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth

        def refusing_open(path, *args, **kwargs):
            if not str(path).endswith("/syscall"):
                return open(path, *args, **kwargs)
            if kind == "enoent":
                raise FileNotFoundError(2, "No such file or directory", str(path))
            raise PermissionError(13, "Permission denied", str(path))

        monkeypatch.setattr(sandbox_birth, "open", refusing_open, raising=False)
        if kind == "noarch":
            monkeypatch.setattr(sandbox_birth, "_SYS_READ", None)
        try:
            with pytest.raises(SandboxUnattested) as caught:
                run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        evidence = gate.evidence()
        assert gate.released_at_gate is None, evidence
        assert caught.value.errno == errno.EPERM
        assert gate.closed, evidence  # the refused launch was ended and its end witnessed
        assert not marker.exists(), "a sandbox whose gate could not be observed ran its command"
        assert runtime.stop().clean


def _completes(action, timeout: float = 60.0, what: str = "the call"):
    """``action()``'s result, from a thread of its own: a call that never returns fails its test instead of hanging it."""
    box: List[Tuple[str, object]] = []

    def run() -> None:
        try:
            box.append(("returned", action()))
        except BaseException as exc:  # handed to the test's thread
            box.append(("raised", exc))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout)
    assert box, f"{what} did not return within {timeout}s"
    kind, value = box[0]
    if kind == "raised":
        raise value  # type: ignore[misc]
    return value


@needs_gate
class TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown:
    """A ``held=False`` gated sandbox is a protected member too.

    A sandbox's release byte is written before its runtime's ``stop()`` or ``revoke()`` begins, or never.  Wherever
    the teardown overtakes a release - before it is entered, or after its gate observation and before its write -
    no byte is written, the launch is ended and witnessed, and ``SandboxUnattested`` (``ECANCELED``) is raised.  A
    release that is already being written holds the teardown's begin back for that one write, and stands.  The
    bytes are observed at ``os.write`` on the gate's own owner end; payload effects through marker files.
    """

    @staticmethod
    def _gate_writes(monkeypatch, gate: SandboxGate, at_write=None) -> List[bytes]:
        """Every write to ``gate``'s owner end from now on; ``at_write`` runs first, where the product writes."""
        gate_end, written, write = gate._gate_wr.fd, [], os.write

        def observed_write(fd, data):
            if fd == gate_end and gate._gate_wr.held:
                if at_write is not None:
                    at_write()
                written.append(bytes(data))
            return write(fd, data)

        monkeypatch.setattr(os, "write", observed_write)
        return written

    @staticmethod
    def _dispatch(action) -> Tuple[threading.Thread, List[object]]:
        """``action`` on a thread of its own; what it returned or raised."""
        outcome: List[object] = []

        def run() -> None:
            try:
                outcome.append(action())
            except BaseException as exc:  # handed to the test's thread
                outcome.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, outcome

    @staticmethod
    def _at_its_gate(gate: SandboxGate) -> None:
        """Wait until ``gate``'s pinned init blocks reading its gate: nothing a teardown removes can end it first.

        A teardown that overtakes an init still in its namespace setup may end it by taking a mount source away;
        its release is then refused as ended, not as fenced.  Either way no byte is written; the tests wait here so
        that the refusal they observe is the fence's.
        """
        assert gate.init is not None
        observed = gate._await_gate(gate.init, 10.0)
        assert observed[0] == sandbox_birth.GATE_AT_GATE, observed

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    @pytest.mark.parametrize("overtaken", ["before-the-release", "between-the-observation-and-the-byte"])
    def test_a_release_its_runtimes_teardown_overtook_is_never_written(self, pool, monkeypatch, teardown, overtaken):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env = command.birth, runtime.payload_env()
        written = self._gate_writes(monkeypatch, gate)
        paused, resume = threading.Event(), threading.Event()
        release, await_gate = SandboxGate.release, SandboxGate._await_gate

        def rendezvous() -> None:
            paused.set()
            assert resume.wait(60.0), "the paused release was never resumed"

        def paused_release(self, **kwargs):
            if self is gate:
                TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown._at_its_gate(self)
                rendezvous()
            release(self, **kwargs)

        def paused_after_the_observation(self, init, timeout):
            observed = await_gate(self, init, timeout)
            if self is gate and observed[0] == sandbox_birth.GATE_AT_GATE:
                rendezvous()  # under the gate's lock: the init is proved at its gate, its byte is not written yet
            return observed

        if overtaken == "before-the-release":
            monkeypatch.setattr(SandboxGate, "release", paused_release)
        else:
            monkeypatch.setattr(SandboxGate, "_await_gate", paused_after_the_observation)
        dispatcher, outcome = self._dispatch(
            lambda: run_gated(command, env=env, pass_fds=command.pass_fds, timeout=30.0))
        try:
            assert paused.wait(30.0), "the release was never reached"
            init = gate.init
            assert gate.state == sandbox_birth.PINNED and init is not None and not init.exited(0.0), gate.evidence()
            # The begin is established without waiting for dispatch, but its held member prevents clean completion.
            pending = _completes(getattr(runtime, teardown), what=f"{teardown}() beside a pending release")
            assert not pending.clean and pending.errors
            assert gate.state == sandbox_birth.PINNED and written == [], gate.evidence()
        finally:
            resume.set()
            dispatcher.join(60.0)
            monkeypatch.undo()
            command.close()
        assert not dispatcher.is_alive(), "the overtaken release never returned"
        (refused,) = outcome
        assert isinstance(refused, SandboxUnattested) and refused.errno == errno.ECANCELED, refused
        assert written == [], "a release byte was written after the teardown began"
        assert gate.released_at_gate is None and gate.closed, gate.evidence()  # ended, and its end witnessed
        assert not marker.exists(), "a sandbox released after its runtime's teardown ran its command"
        _wait_gone_or_zombie(init.pid)
        # An explicit stop after the witnessed end can release authority; an earlier failure remains on its receipt.
        again = runtime.stop()
        if teardown == "revoke":
            assert again.clean, (again.errors, again.surviving_pids)
        else:
            assert again is pending and not again.clean
        assert written == [] and gate.closed, gate.evidence()
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_release_being_written_holds_the_teardowns_begin_back_and_stands(self, pool, monkeypatch, teardown):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        gate, env = command.birth, runtime.payload_env()
        at_write, resume = threading.Event(), threading.Event()

        def pause_at_the_write() -> None:
            at_write.set()
            assert resume.wait(60.0), "the paused write was never resumed"

        written = self._gate_writes(monkeypatch, gate, at_write=pause_at_the_write)
        dispatcher, outcome = self._dispatch(
            lambda: run_gated(command, env=env, pass_fds=command.pass_fds, timeout=30.0))
        tearing_down, torn_down = None, []
        try:
            assert at_write.wait(30.0), "the release never reached its write"
            tearing_down, torn_down = self._dispatch(getattr(runtime, teardown))
            tearing_down.join(1.0)
            # The byte is at its write and not written yet: the teardown cannot have begun, and is still waiting.
            assert not runtime._stopped and not runtime._revoked, "a teardown began beside a release being written"
            assert tearing_down.is_alive() and not torn_down
        finally:
            resume.set()
            dispatcher.join(60.0)
            if tearing_down is not None:
                tearing_down.join(60.0)
            monkeypatch.undo()
            command.close()
        assert not dispatcher.is_alive() and not tearing_down.is_alive()
        # Written before the teardown began, so the release stands: the launch was admitted and ran to its own end
        # (what the payload then made of an envelope being dismantled around it is the teardown's business).
        (completed,) = outcome
        assert isinstance(completed, subprocess.CompletedProcess), completed
        assert written == [b"\x01"] and gate.released_at_gate is True and gate.closed, gate.evidence()
        (receipt,) = torn_down
        assert not isinstance(receipt, BaseException), receipt
        assert runtime._stopped or runtime._revoked
        if teardown == "revoke":
            assert runtime.stop().clean
        elif not receipt.clean:
            assert runtime.stop() is receipt
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_live_released_payload_prevents_a_clean_teardown_receipt(self, pool, teardown):
        """A byte-before-begin is not proof of completion: an admitted payload may still perform later effects."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        artifacts = pool / "slot-a" / "artifacts"
        ready, proceed, effect = (artifacts / name for name in ("ready", "proceed", "effect"))
        program = textwrap.dedent("""
            import sys, time
            from pathlib import Path
            ready, proceed, effect = map(Path, sys.argv[1:])
            ready.write_text("ready")
            while not proceed.exists():
                time.sleep(0.005)
            effect.write_text("effect")
        """)
        command = runtime.payload_command(
            [_INTERPRETER, "-I", "-S", "-c", program, str(ready), str(proceed), str(effect)])
        gate, env, fds = command.birth, runtime.payload_env(), command.pass_fds
        dispatcher, outcome = self._dispatch(lambda: run_gated(command, env=env, pass_fds=fds, timeout=30.0))
        receipt = None
        try:
            _wait_for(ready.exists, 20.0, "the admitted payload's readiness marker")
            assert gate.released_at_gate is True and not gate.closed
            receipt = getattr(runtime, teardown)()
            assert not receipt.clean and receipt.errors, "teardown claimed completion while a payload could still act"
            assert _held_elsewhere(_lock_file(pool)), "authority was released under a live payload"
            assert not effect.exists()
        finally:
            proceed.write_text("proceed")
            dispatcher.join(60.0)
            command.close()
            if not runtime._stopped or receipt is None or not receipt.clean:
                runtime.stop()
        assert not dispatcher.is_alive()
        assert isinstance(outcome[0], subprocess.CompletedProcess) and outcome[0].returncode == 0, outcome
        assert effect.read_text() == "effect" and gate.closed
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "authority release after the witnessed end")

    def test_a_gate_never_keeps_its_runtime_alive(self, pool):
        """The fence is held weakly: a dropped runtime is still finalized at once, a command of it outstanding."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        gone = weakref.ref(runtime)
        gc.collect()
        gc.disable()  # by reference count alone: a cycle through the gate would need the collector
        try:
            del runtime
            assert gone() is None, "a sandbox gate kept its runtime alive"
        finally:
            gc.enable()
            command.close()
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    def test_a_gate_whose_builder_is_gone_is_never_released(self, pool, monkeypatch):
        """Nothing is left to order the release against: it is refused, never written unfenced."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env = command.birth, runtime.payload_env()

        class Builder:
            def fence(self, write) -> str:  # would release, were it still there to be asked
                write()
                return ""

        builder = Builder()
        gate._release_fence = weakref.WeakMethod(builder.fence)
        del builder
        gc.collect()
        written = self._gate_writes(monkeypatch, gate)
        try:
            with pytest.raises(SandboxUnattested) as caught:
                run_gated(command, env=env, pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert caught.value.errno == errno.ECANCELED and "no longer exists" in str(caught.value), caught.value
        assert written == [] and gate.released_at_gate is None and gate.closed, gate.evidence()
        assert not marker.exists(), "a sandbox whose builder was gone ran its command"
        assert runtime.stop().clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @needs_envelope
    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_payload_dispatched_before_a_teardown_is_not_released_after_it(self, pool, monkeypatch, teardown):
        """The public path: ``run()`` on a ready envelope, its payload's own gate pending while the teardown runs."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        paused, resume = threading.Event(), threading.Event()
        gates: List[SandboxGate] = []
        release = SandboxGate.release

        def paused_release(gate, **kwargs):
            if not gate.held and not gates:  # armed after readiness: the next sandbox is the payload's own
                gates.append(gate)
                self._at_its_gate(gate)
                paused.set()
                assert resume.wait(60.0), "the paused release was never resumed"
            release(gate, **kwargs)

        receipt = runtime.start(readiness_timeout=30.0)
        dispatcher, outcome, written, init = None, [], None, None
        try:
            assert receipt.ready, receipt.detail
            monkeypatch.setattr(SandboxGate, "release", paused_release)
            dispatcher, outcome = self._dispatch(lambda: runtime.run(
                [_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)], timeout=30.0))
            assert paused.wait(30.0), "the payload's release was never reached"
            (gate,) = gates
            init = gate.init
            assert gate.state == sandbox_birth.PINNED and init is not None and not init.exited(0.0), gate.evidence()
            written = self._gate_writes(monkeypatch, gate)
            pending = _completes(getattr(runtime, teardown), what=f"{teardown}() beside a pending payload release")
            assert not pending.clean and pending.errors
            with pytest.raises(EnvelopeNotLive):  # a new dispatch is refused, as before
                runtime.run([_INTERPRETER, "-I", "-S", "-c", "pass"], timeout=10.0)
        finally:
            resume.set()
            if dispatcher is not None:
                dispatcher.join(60.0)
            monkeypatch.undo()
            final = runtime.stop()
        assert dispatcher is not None and not dispatcher.is_alive()
        (refused,) = outcome
        assert isinstance(refused, SandboxUnattested) and refused.errno == errno.ECANCELED, refused
        assert written == [], "the payload's release byte was written after the teardown"
        assert gate.released_at_gate is None and gate.closed, gate.evidence()
        assert not marker.exists(), "a payload released after its envelope's teardown ran"
        _wait_gone_or_zombie(init.pid)
        if teardown == "revoke":
            assert final.clean, (final.errors, final.surviving_pids)
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @needs_envelope
    def test_a_probe_of_start_a_stop_overtook_is_not_released_and_start_is_not_ready(self, pool, monkeypatch):
        """Every sandbox of a runtime is fenced, not only payloads: ``start()``'s own confinement proof."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        paused, resume = threading.Event(), threading.Event()
        gates: List[SandboxGate] = []
        release = SandboxGate.release

        def paused_release(gate, **kwargs):
            if not gates:  # the first sandbox start() launches: its confinement proof
                gates.append(gate)
                self._at_its_gate(gate)
                paused.set()
                assert resume.wait(60.0), "the paused release was never resumed"
            release(gate, **kwargs)

        monkeypatch.setattr(SandboxGate, "release", paused_release)
        starter, outcome = self._dispatch(lambda: runtime.start(readiness_timeout=10.0))
        written = None
        try:
            assert paused.wait(30.0), "start() never reached a sandbox release"
            (gate,) = gates
            assert not gate.held and gate.state == sandbox_birth.PINNED, gate.evidence()
            written = self._gate_writes(monkeypatch, gate)
            _completes(runtime.stop, what="stop() beside start()'s pending proof")
        finally:
            resume.set()
            starter.join(120.0)
            monkeypatch.undo()
            runtime.stop()
        assert not starter.is_alive()
        (receipt,) = outcome
        assert not isinstance(receipt, BaseException), receipt
        assert receipt.ready is False and "stop() of its runtime had begun" in receipt.detail, receipt.detail
        assert written == [] and gate.released_at_gate is None and gate.closed, gate.evidence()
        assert runtime._xvfb is None and runtime._busd is None, "a daemon was launched after the stop began"
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")


def _gate_pipe_bytes(gate: SandboxGate) -> int:
    """How many bytes ``gate``'s pipe holds (``FIONREAD`` on its owner end): its release byte, once written."""
    return int.from_bytes(fcntl.ioctl(gate._gate_wr.fd, termios.FIONREAD, b"\0\0\0\0"), sys.byteorder)


def _highest_descriptor() -> int:
    return max(int(name) for name in os.listdir("/proc/self/fd"))


@needs_gate
class TestATeardownBegunOnTheReleasingThreadIsOrderedToo:
    """Where no lock can order it: a signal handler that calls ``stop()`` on the thread making the release.

    The handler re-enters the lifecycle lock the release holds and completes the whole teardown inside it.  A
    write made after a latch check in Python can then follow a teardown that has already returned - to the gate,
    whose payload runs, or, when the teardown closed the gate, to whatever descriptor has taken its number since.
    The latch read and the write are one step: the write is made before the teardown begins, or never.
    """

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_handlers_teardown_anywhere_in_the_release_write_is_never_followed_by_the_byte(self, pool, teardown):
        """Every call, line and return of the release write, one landing a run: the byte precedes the begin or is never written."""
        landings = 0
        for index in range(600):
            runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
            command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
            gate = command.birth
            trace, landed = signal_inside("_write_release", index)
            try:
                with TeardownFromAHandler(runtime, teardown, before=lambda: _gate_pipe_bytes(gate)) as handler:
                    sys.settrace(trace)
                    try:
                        why = gate._write_release()
                    finally:
                        sys.settrace(None)
                written = _gate_pipe_bytes(gate)
                assert runtime._lifecycle_lock._recursion_count() == 0, f"landing {index} left the lifecycle lock held"
                if not landed["delivered"]:
                    assert (why, written) == ("", 1), "the undisturbed release did not write its byte"
                    break
                landings += 1
                assert handler.ran and handler.thread is threading.main_thread()
                assert runtime._stopped or runtime._revoked
                if handler.saw:  # the byte was already written when the teardown began: the release stands
                    assert (why, written) == ("", 1), (index, why, written)
                else:  # the teardown began first, and returned: the byte is never written
                    assert written == 0, f"landing {index}: the byte was written after {teardown}() had returned"
                    assert f"{teardown}() of its runtime had begun" in why, (index, why)
                assert not handler.receipt.clean and handler.receipt.errors, (index, handler.receipt.errors)
            finally:
                command.close()
                if "released" not in runtime._reap_done:
                    runtime.stop()
        else:
            pytest.fail("the release write never ran undisturbed: the sweep did not end")
        assert landings >= 10, f"the sweep visited only {landings} points of the release write"
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_payload_whose_release_a_handlers_teardown_interrupted_never_runs(self, pool, teardown):
        """The public path and a real sandbox: the signal lands at the last C call bytecode makes before the byte."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env = command.birth, runtime.payload_env()
        profile, fired = signal_at(lambda frame, callee: (
            getattr(callee, "__name__", "") in ("write", "extend")
            and frame.f_code.co_name in ("_write_byte", "_unless_begun") and on_stack(frame, "_write_release")))
        pinned_and_alive = lambda: (gate.state, gate.init is not None and not gate.init.exited(0.0))  # noqa: E731
        try:
            with TeardownFromAHandler(runtime, teardown, before=pinned_and_alive) as handler:
                sys.setprofile(profile)
                try:
                    with pytest.raises(SandboxUnattested) as caught:
                        run_gated(command, env=env, pass_fds=command.pass_fds, timeout=30.0)
                finally:
                    sys.setprofile(None)
        finally:
            command.close()
        assert fired and handler.ran, "the signal never landed at the release write"
        # The teardown found the sandbox pinned, alive and unreleased, and returned.
        assert handler.saw == (sandbox_birth.PINNED, True), handler.saw
        assert caught.value.errno == errno.ECANCELED, caught.value
        assert gate.released_at_gate is None and gate.closed, gate.evidence()  # ended, and its end witnessed
        assert not marker.exists(), f"a payload ran after {teardown}() had returned"
        assert not handler.receipt.clean and handler.receipt.errors
        final = runtime.stop()
        if teardown == "revoke":
            assert final.clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @needs_envelope
    @pytest.mark.parametrize("step", ["gate", "owner-key"])
    def test_a_daemons_release_a_handlers_stop_interrupted_writes_to_no_descriptor(self, pool, step):
        """The stop ends the daemon's sandbox and closes its gate; the write it interrupted must not follow it.

        A handler that reports its teardown opens files afterwards; they take the numbers the teardown released.
        A write made to the gate's (or the owner key's) old number would land in one of them.
        """
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        logs = pool.parent / "handler-logs"
        logs.mkdir()
        opened: List[int] = []
        highest: List[int] = []

        def report_the_teardown() -> None:  # fill every number the teardown released
            while len(opened) < 512 and (not opened or opened[-1] <= highest[0]):
                opened.append(os.open(logs / f"log-{len(opened)}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))

        def at_the_write(frame, callee) -> bool:
            if (getattr(callee, "__name__", "") not in ("write", "extend")
                    or frame.f_code.co_name not in ("_write_byte", "_unless_begun", "_admit_command")):
                return False
            gate = gate_on_stack(frame)
            return gate is not None and gate.held and on_stack(frame, "_admit_command") == (step == "owner-key")

        profile, fired = signal_at(at_the_write)
        try:
            with TeardownFromAHandler(runtime, "stop", before=lambda: highest.append(_highest_descriptor()),
                                      after=report_the_teardown) as handler:
                sys.setprofile(profile)
                try:
                    receipt = runtime.start(readiness_timeout=30.0)
                finally:
                    sys.setprofile(None)
            assert fired and handler.ran, "the signal never landed at the daemon's release"
            assert handler.receipt.clean, handler.receipt.errors
            assert receipt.ready is False, receipt.detail
            gate = runtime._births["xvfb"]
            assert gate.closed, gate.evidence()  # what the teardown witnessed stands
            assert [os.fstat(fd).st_size for fd in opened] == [0] * len(opened), \
                "the interrupted release wrote to a descriptor opened after the teardown"
            assert "stop() of its runtime had begun" in runtime._birth_failures["xvfb"], runtime._birth_failures
            if step == "gate":
                assert gate.released_at_gate is None, gate.evidence()
            else:
                assert gate.command_admitted is False, gate.evidence()
            assert runtime._xvfb is not None and runtime._xvfb.poll() is not None
        finally:
            for fd in opened:
                os.close(fd)
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")


@needs_gate
class TestNothingIsLaunchedOnceItsRuntimeBeganATeardown:
    """The first process of a launch is created before its runtime's teardown begins, or never.

    ``run()``'s own checks are an early refusal.  The boundary is where the process is created - on the owner's
    lifetime thread, under the lock the teardown takes to set its latch - so a dispatch admitted before a teardown
    creates nothing after it, on any thread.  If a creating call outlasts the teardown's own timeout, that attempt
    refuses before begin: it is incomplete, retains authority, and needs an explicit retry.
    """

    @staticmethod
    def _creation_held(monkeypatch, runtime, marker):
        """Hold the creating call of the launch that names ``marker`` on the lifetime thread until resumed.

        ``(entered, resume, begun_at_return)``: ``begun_at_return`` receives, when the creating call returns,
        whether a teardown of ``runtime`` had begun by then.
        """
        entered, resume, begun_at_return = threading.Event(), threading.Event(), []
        initialize = subprocess.Popen.__init__

        def held_initialize(process, args, *rest, **kwargs):
            if (threading.current_thread().name != "vtcu-sandbox-lifetime"
                    or not any(str(marker) in str(part) for part in args)):
                return initialize(process, args, *rest, **kwargs)
            entered.set()
            assert resume.wait(30.0), "the held creating call was never resumed"
            try:
                return initialize(process, args, *rest, **kwargs)
            finally:
                begun_at_return.append(runtime._stopped or runtime._revoked)

        monkeypatch.setattr(subprocess.Popen, "__init__", held_initialize)
        return entered, resume, begun_at_return

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_teardown_begins_after_a_creating_call_in_flight_never_across_it(self, pool, monkeypatch, teardown):
        """The launch's creating call is in flight when the teardown is called: the begin waits for it.

        So the process exists before the latch is set - a launch the teardown found, never released, ended through
        its pinned init and witnessed - and none is created after it.
        """
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env, fds = command.birth, runtime.payload_env(), command.pass_fds
        entered, resume, begun_at_return = self._creation_held(monkeypatch, runtime, marker)
        close_sandboxes = WorkerRuntime._close_daemon_sandboxes

        def after_the_launch_is_settled(self, receipt, timeout):
            # The teardown has begun.  Its first step waits here for the launch it found to be settled by its own
            # dispatch - pinned, refused its release, ended - so that what ends it is the refusal, not a mount
            # source the teardown took from under a sandbox still being built.
            launching.join(60.0)
            return close_sandboxes(self, receipt, timeout)

        monkeypatch.setattr(WorkerRuntime, "_close_daemon_sandboxes", after_the_launch_is_settled)
        dispatch = TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown._dispatch
        launching, launched = dispatch(lambda: run_gated(command, env=env, pass_fds=fds, timeout=30.0))
        tearing = None
        try:
            assert entered.wait(30.0), "the launch never reached its creating call"
            tearing, torn = dispatch(getattr(runtime, teardown))
            tearing.join(0.5)
            assert tearing.is_alive() and not (runtime._stopped or runtime._revoked), \
                f"{teardown}() began while a creating call of its runtime was in flight"
            resume.set()
            tearing.join(60.0)
            launching.join(60.0)
            assert not tearing.is_alive() and not launching.is_alive()
        finally:
            resume.set()
            if tearing is not None:
                tearing.join(60.0)
            launching.join(60.0)
            monkeypatch.undo()
            command.close()
        assert begun_at_return == [False], f"the process was created after {teardown}() had begun"
        refused, receipt = launched[0], torn[0]
        assert isinstance(refused, SandboxUnattested) and refused.errno == errno.ECANCELED, refused
        assert gate.init is not None and gate.closed and not gate.unproven, gate.evidence()
        assert gate.released_at_gate is not True and not marker.exists()
        assert receipt.clean, receipt.errors
        if teardown == "revoke":
            assert runtime.stop().clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_creating_call_that_outlasts_the_teardowns_wait_is_named_by_its_receipt(self, pool, monkeypatch, teardown):
        """A bounded wait may refuse teardown, but must never establish begin across an in-flight creation.

        The refused attempt retains authority and reports incomplete.  The still-live runtime may finish its
        admitted work; only an explicit later attempt establishes the boundary and can complete cleanly.
        """
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env, fds = command.birth, runtime.payload_env(), command.pass_fds
        entered, resume, begun_at_return = self._creation_held(monkeypatch, runtime, marker)
        launching, launched = TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown._dispatch(
            lambda: run_gated(command, env=env, pass_fds=fds, timeout=30.0))
        try:
            assert entered.wait(30.0), "the launch never reached its creating call"
            began = time.monotonic()
            first = runtime.stop(kill_timeout=0.2) if teardown == "stop" else runtime.revoke(timeout=0.2)
            waited = time.monotonic() - began
            assert not runtime._stopped and not runtime._revoked
            assert not first.clean and first.errors, first.errors
            assert _held_elsewhere(_lock_file(pool)), "the authority was released under a creation in flight"
            assert 0.2 <= waited < 5.0, "the teardown did not wait its own timeout for the creation, and no longer"
            resume.set()
            launching.join(60.0)
            assert not launching.is_alive()
        finally:
            resume.set()
            launching.join(60.0)
            monkeypatch.undo()
            command.close()
        assert begun_at_return == [False], "a refused teardown established a begin boundary"
        assert isinstance(launched[0], subprocess.CompletedProcess) and launched[0].returncode == 0, launched[0]
        assert gate.released_at_gate is True and marker.exists(), "refusal falsely dismantled the live runtime"
        assert gate.closed and not gate.unproven
        second = getattr(runtime, teardown)()
        assert second is not first and second.clean, second.errors
        assert not first.clean, "a later successful retry rewrote the refused attempt"
        assert runtime._stopped or runtime._revoked
        if teardown == "revoke":
            assert runtime.stop().clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_dispatch_admitted_before_a_teardown_creates_no_process_after_it(self, pool, monkeypatch, teardown):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env, fds = command.birth, runtime.payload_env(), command.pass_fds  # built and handed to its launcher
        created: List[str] = []
        initialize = subprocess.Popen.__init__

        def observed_initialize(process, args, *rest, **kwargs):
            if any(str(marker) in str(part) for part in args):
                created.append(threading.current_thread().name)
            return initialize(process, args, *rest, **kwargs)

        monkeypatch.setattr(subprocess.Popen, "__init__", observed_initialize)
        receipt = getattr(runtime, teardown)()  # begins before dispatch, but the outstanding command is still accounted
        try:
            with pytest.raises(SandboxUnattested) as caught:
                run_gated(command, env=env, pass_fds=fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert created == [], f"a process of the launch was created after {teardown}() had returned"
        assert caught.value.errno == errno.ECANCELED, caught.value
        assert gate.launcher_pid is None and gate.init is None, gate.evidence()
        assert gate.closed and not gate.unproven, gate.evidence()  # nothing of it ever existed: no doubt is left
        assert not marker.exists()
        assert not receipt.clean and receipt.errors
        final = runtime.stop()
        if teardown == "revoke":
            assert final.clean
        else:
            assert final is receipt and not final.clean
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @needs_envelope
    def test_a_dispatch_called_after_a_revocation_began_is_refused_before_anything_is_built(self, pool, monkeypatch):
        """The revocation has begun and its daemons are not dead yet: liveness alone would still admit the dispatch."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        receipt = runtime.start(readiness_timeout=30.0)
        held, go = threading.Event(), threading.Event()
        kill = SandboxGate.kill

        def held_kill(gate):
            if gate.held and not held.is_set():
                held.set()
                assert go.wait(60.0), "the held revocation was never resumed"
            return kill(gate)

        revoking = None
        try:
            assert receipt.ready, receipt.detail
            monkeypatch.setattr(SandboxGate, "kill", held_kill)
            revoking, revoked = TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown._dispatch(runtime.revoke)
            assert held.wait(30.0), "the revocation never reached its first step"
            assert runtime._revoked and not runtime._stopped and runtime.liveness_refusal() is None
            built = dict(runtime._launch_counts)
            with pytest.raises(EnvelopeNotLive, match=r"revoke\(\) of its runtime had begun"):
                runtime.run([_INTERPRETER, "-I", "-S", "-c", "pass"], timeout=10.0)
            assert dict(runtime._launch_counts) == built, "a command was built for a dispatch refused at admission"
        finally:
            go.set()
            if revoking is not None:
                revoking.join(60.0)
            monkeypatch.undo()
            final = runtime.stop()
        assert final.clean, (final.errors, final.surviving_pids)
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")

    @needs_envelope
    def test_a_handlers_stop_inside_a_keeper_launch_launches_no_keeper(self, pool, monkeypatch):
        """The keeper launch checked the latch and holds the lifecycle lock; the handler's stop re-enters it."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        logs = pool.parent / "handler-logs"
        logs.mkdir()
        opened: List[int] = []
        highest: List[int] = []
        created: List[List[str]] = []
        initialize = subprocess.Popen.__init__

        def report_the_teardown() -> None:  # fill every number the teardown released
            while len(opened) < 512 and (not opened or opened[-1] <= highest[0]):
                opened.append(os.open(logs / f"log-{len(opened)}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))

        def observed_initialize(process, args, *rest, **kwargs):
            if handler.ran and threading.current_thread().name == "vtcu-sandbox-lifetime":
                created.append([str(part) for part in args][:3])
            return initialize(process, args, *rest, **kwargs)

        fired: List[bool] = []

        def at_the_launch(frame, event, _arg):  # the keeper's command is assembled as the launch is called
            if event == "call" and not fired and frame.f_code.co_name == "_keeper_command":
                fired.append(True)
                sys.settrace(None)
                signal.raise_signal(signal.SIGUSR1)
            return None

        monkeypatch.setattr(subprocess.Popen, "__init__", observed_initialize)
        try:
            with TeardownFromAHandler(runtime, "stop", before=lambda: highest.append(_highest_descriptor()),
                                      after=report_the_teardown) as handler:
                sys.settrace(at_the_launch)
                try:
                    receipt = runtime.start(readiness_timeout=30.0)
                finally:
                    sys.settrace(None)
            assert fired and handler.ran, "the signal never landed inside the keeper launch"
            assert not handler.receipt.clean and handler.receipt.errors
            assert created == [], "a keeper was created after stop() had returned"
            assert receipt.ready is False and receipt.detail == runtime_module._TEARDOWN_BEFORE_DISPLAY, receipt.detail
            assert runtime._xvfb is None and runtime._busd is None and not runtime._births
            assert runtime.stop() is handler.receipt  # explicit settlement releases authority, not the earlier failure
            assert [os.fstat(fd).st_size for fd in opened] == [0] * len(opened), \
                "something wrote to a descriptor opened after the teardown"
            assert runtime not in runtime_module._LIVE_RUNTIMES
        finally:
            monkeypatch.undo()
            for fd in opened:
                os.close(fd)
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")


@needs_gate
class TestCompleteFirstEdgeConstruction:
    """The first constructor can return before its namespace init exists; that is not a begin boundary."""

    @staticmethod
    def _paused_before_setup(monkeypatch, gate):
        """Deterministically stop the real first launcher before running its unchanged setup program.

        The test-only entry wrapper makes the scheduling pause repeatable:
        same interpreter, argv, PID, creator and inherited descriptors; it
        stops itself before runpy executes the original launcher script.
        The separate Builder witness uses the original argv and an external
        pidfd stop, without this wrapper.
        """
        initialized = subprocess.Popen.__init__
        started = sandbox_birth._Request.start
        returned = threading.Event()
        opened = []
        pause = (
            "import os,runpy,signal,sys; os.kill(os.getpid(),signal.SIGSTOP); "
            "script=sys.argv[1]; sys.argv=sys.argv[1:]; runpy.run_path(script,run_name='__main__')"
        )

        def initialize(process, argv, *args, **kwargs):
            if getattr(process, "gate", None) is not gate:
                return initialized(process, argv, *args, **kwargs)
            prefix = sandbox_birth.launcher_prefix()
            assert list(argv[:len(prefix)]) == prefix, "the fixture must preserve the real launcher"
            script_index = len(prefix) - 1
            wrapped = [*argv[:script_index], "-c", pause, *argv[script_index:]]
            initialized(process, wrapped, *args, **kwargs)
            opened.append(os.pidfd_open(process.pid))
            _wait_for(lambda: sandbox_birth._status(process.pid).get("State", "").startswith("T"),
                      5.0, "the launcher's deterministic pre-setup stop")
            assert sandbox_birth._children(process.pid) == [], "the paused launcher already has a child"

        def start(request):
            process = started(request)
            if getattr(getattr(request, "custodian", None), "birth", None) is gate:
                returned.set()
            return process

        monkeypatch.setattr(subprocess.Popen, "__init__", initialize)
        monkeypatch.setattr(sandbox_birth._Request, "start", start)
        return returned, opened

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    @pytest.mark.parametrize("waits", [False, True], ids=["refuses-before-begin", "awaits-complete-birth"])
    def test_begin_is_ordered_after_the_entire_first_edge_construction(self, pool, monkeypatch, teardown, waits):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate, env, fds = command.birth, runtime.payload_env(), command.pass_fds
        returned, opened = self._paused_before_setup(monkeypatch, gate)
        dispatch = TestNoSandboxIsReleasedOnceItsRuntimeBeganATeardown._dispatch
        launching, launched = dispatch(lambda: run_gated(command, env=env, pass_fds=fds, timeout=30.0))
        tearing = None
        first = None

        def teardown_call(timeout):
            return (runtime.stop(kill_timeout=timeout) if teardown == "stop"
                    else runtime.revoke(timeout=timeout))

        try:
            assert returned.wait(30.0), "the first constructor did not return"
            assert gate.init is None
            if waits:
                tearing, torn = dispatch(lambda: teardown_call(8.0))
                tearing.join(0.1)
                assert tearing.is_alive(), "teardown did not await the unfinished first edges"
            else:
                first = teardown_call(0.05)
                assert not first.clean and first.errors
                assert _held_elsewhere(_lock_file(pool)), "a refused teardown released authority"
            assert not (runtime._stopped or runtime._revoked), \
                "the first process's constructor return was mistaken for complete first-edge construction"
            signal.pidfd_send_signal(opened[0], signal.SIGCONT)
            if tearing is not None:
                tearing.join(60.0)
                assert not tearing.is_alive(), "teardown deadlocked with pinning"
                assert not isinstance(torn[0], BaseException), torn[0]
                first = torn[0]
            launching.join(60.0)
            assert not launching.is_alive(), "dispatch deadlocked with teardown"
            assert gate.init is not None and gate.closed, gate.evidence()
            command.close()  # return the caller's descriptor/slot-lock loan before checking final authority
            if waits:
                assert isinstance(launched[0], SandboxUnattested), launched
                assert not marker.exists() and gate.released_at_gate is not True
            else:
                assert isinstance(launched[0], subprocess.CompletedProcess) and launched[0].returncode == 0, launched
                assert marker.read_text() == "ran", "a refusal-before-begin must leave admitted work runnable"
                retry = teardown_call(8.0)
                assert retry.clean and retry is not first, retry.errors
                assert not first.clean, "the explicit retry rewrote the earlier refusal"
            if teardown == "revoke" or (waits and not first.clean):
                runtime.stop()
            _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "explicit cleanup releasing the slot")
        finally:
            for fd in opened:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
            if tearing is not None:
                tearing.join(60.0)
            launching.join(60.0)
            monkeypatch.undo()
            try:
                command.close()
                if not runtime._stopped:
                    runtime.stop()
                if runtime.ownership is not None:
                    runtime.ownership.close()  # failed-case fixture hygiene, after the assertions above
            finally:
                for fd in opened:
                    os.close(fd)


@needs_gate
class TestTheLaunchIsPinnedThroughItsNamespaceChain:
    def test_the_verified_chain_is_launcher_namespace_init_bubblewrap_and_sandbox_init(self, pool, monkeypatch):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        gate = command.birth
        observed: List[dict] = []
        release = SandboxGate.release

        def observing_release(self, **kwargs):
            init = self.init
            assert init is not None
            launcher, bootstrap, program = init.chain
            observed.append({
                "chain": list(init.chain),
                "ppid": {"bootstrap": _ppid(bootstrap), "program": _ppid(program), "init": _ppid(init.pid)},
                "nspid": {pid: _nspid(pid) for pid in init.chain},
                "init_nspid": _nspid(init.pid),
                "init_ns": _pid_namespace(init.pid),
                "bootstrap_ns": _pid_namespace(bootstrap),
                "mine_ns": _pid_namespace(os.getpid()),
            })
            release(self, **kwargs)

        monkeypatch.setattr(SandboxGate, "release", observing_release)
        try:
            result = run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert result.returncode == 0, result.stderr
        assert gate.released_at_gate is True and gate.closed, gate.evidence()
        (seen,) = observed
        launcher, bootstrap, program = seen["chain"]
        assert len(seen["chain"]) == 3, gate.evidence()
        assert seen["ppid"] == {"bootstrap": launcher, "program": bootstrap, "init": program}
        assert len(seen["nspid"][launcher]) == 1, "the launcher stays in this process's PID namespace"
        assert len(seen["nspid"][bootstrap]) == 2 and seen["nspid"][bootstrap][-1] == "1"
        assert len(seen["nspid"][program]) == 2 and seen["nspid"][program][-1] != "1"
        assert len(seen["init_nspid"]) == 3 and seen["init_nspid"][-1] == "1"
        assert seen["init_ns"] not in (seen["mine_ns"], seen["bootstrap_ns"])
        assert runtime.stop().clean

    def test_a_launcher_that_did_not_unshare_is_never_authorized(self, pool):
        """A plain ``Popen`` of the command holds its gate inertly; the pin refuses to admit that shape."""
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth
        launcher = subprocess.Popen(  # bubblewrap in this process's own namespaces: the obsolete shape
            command, env=runtime.payload_env(), pass_fds=command.pass_fds,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            gate.launched(launcher_pid=launcher.pid)
            with pytest.raises(SandboxUnattested) as caught:
                gate.pin(timeout=5.0, ended=lambda: launcher.poll() is not None)
        finally:
            command.close()
            launcher.wait(timeout=10)
        assert gate.verification_failure, gate.evidence()
        # Every holder of its gate was ended, but no init of it was pinned: nothing witnessed its end.
        assert gate.unproven and not gate.survivors and gate.init is None, gate.evidence()
        assert gate.released_at_gate is None
        assert not marker.exists(), "a launch outside the namespace launcher ran its command"
        assert launcher.poll() is not None
        assert not runtime.stop().clean
        runtime.ownership.close()  # test hygiene: the authority the stop retained


@needs_gate
class TestClosureIsWitnessed:
    def test_a_run_that_times_out_ends_its_whole_sandbox_before_returning(self, pool):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        held = pool / "slot-a" / "artifacts" / "held"
        held.write_text("")
        # The payload's own child holds a lock and outlives its parent: only an
        # end of the whole sandbox releases the lock.
        payload = ("import fcntl,os,sys,time\nfd=os.open(sys.argv[1],os.O_RDWR)\nfcntl.flock(fd,fcntl.LOCK_EX)\n"
                   "if os.fork()==0:\n time.sleep(120)\nelse:\n time.sleep(120)\n")
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", payload, str(held)])
        gate = command.birth
        try:
            with pytest.raises(subprocess.TimeoutExpired):
                run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=2.0)
        finally:
            command.close()
        assert gate.closed, gate.evidence()
        assert not _held_elsewhere(held)
        assert runtime.stop().clean

    def test_an_unverified_publication_is_never_acted_on_by_pid(self, pool):
        bystander = subprocess.Popen(["sleep", "60"])
        started = _starttime(bystander.pid)
        custody = CustodyRoot("test owner")
        gate = SandboxGate(command_custody=custody, owner_custody=custody, label="forged")
        forger = (
            "import os,sys\n"
            f"os.write({gate.info_fd}, ('{{\"child-pid\": %s}}\\n' % sys.argv[1]).encode())\n"
            f"os.close({gate.info_fd})\n"
        )
        try:
            gate.handed_out()
            launcher = subprocess.Popen([_INTERPRETER, "-I", "-S", "-c", forger, str(bystander.pid)],
                                        pass_fds=gate.pass_fds)
            gate.launched(launcher_pid=launcher.pid)
            launcher.wait(timeout=10)
            with pytest.raises(SandboxUnattested):
                gate.pin(timeout=5.0, ended=lambda: launcher.poll() is not None)
            assert _alive(bystander.pid, started), "a process the launcher merely named was killed"
            # Something was published and its launcher is gone: a sandbox of it may have existed, and no init of
            # it was pinned, so an empty gate is no witness of its end - unproven, never closed.
            assert gate.unproven and gate.init is None, gate.evidence()
            assert gate.verification_failure, gate.evidence()
        finally:
            bystander.kill()
            bystander.wait()


@needs_gate
class TestAnInterruptedLaunchLeavesNothing:
    """An interruption after process construction is contained before its caller leaves the launch."""

    @pytest.mark.parametrize("landing", ["while-pinning", "pinned-not-released", "at-release", "while-running"])
    def test_the_whole_sandbox_is_ended_before_the_interruption_propagates(self, pool, monkeypatch, landing):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _SLEEP_THEN_MARK, str(marker)])
        gate = command.birth
        launchers: List[Tuple[int, int]] = []
        fired: List[str] = []

        def interrupt_once(where_gate: SandboxGate) -> None:
            if not fired:
                fired.append(landing)
                launchers.append((where_gate.launcher_pid, _starttime(where_gate.launcher_pid)))
                raise KeyboardInterrupt

        if landing == "while-pinning":
            read_info = SandboxGate._read_info

            def interrupted_read(self, timeout, ended):
                interrupt_once(self)
                return read_info(self, timeout, ended)

            monkeypatch.setattr(SandboxGate, "_read_info", interrupted_read)
        elif landing == "pinned-not-released":
            pin = SandboxGate.pin

            def interrupted_pin(self, **kwargs):
                init = pin(self, **kwargs)
                interrupt_once(self)
                return init

            monkeypatch.setattr(SandboxGate, "pin", interrupted_pin)
        elif landing == "at-release":
            release = SandboxGate.release

            def interrupted_release(self, **kwargs):
                interrupt_once(self)
                release(self, **kwargs)

            monkeypatch.setattr(SandboxGate, "release", interrupted_release)
        else:
            communicate = sandbox_birth.GatedPopen.communicate

            def interrupted_communicate(self, *args, **kwargs):
                interrupt_once(self.gate)
                return communicate(self, *args, **kwargs)

            monkeypatch.setattr(sandbox_birth.GatedPopen, "communicate", interrupted_communicate)
        try:
            with pytest.raises((KeyboardInterrupt, SandboxUnattested)):
                run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
            assert fired == [landing]
            launcher, started = launchers[0]
            assert not _alive(launcher, started), "the launcher outlived the interruption"
            if landing == "while-pinning":
                # Cut short before its init was pinned: contained (nothing of it holds its gate), but no init of
                # it was pinned, so nothing witnessed its end - unproven, never closed.
                assert gate.unproven and gate.init is None and not gate.survivors, gate.evidence()
            else:
                assert gate.closed, gate.evidence()
                if gate.init is not None:
                    _wait_gone_or_zombie(gate.init.pid)
        finally:
            command.close()
            if not gate.closed:
                gate.contain()  # hygiene on a failing build: end what the interruption left held
        receipt = runtime.stop()
        if landing == "while-pinning":
            assert not receipt.clean, "a launch never pinned was reported as a witnessed end"
            runtime.ownership.close()  # test hygiene: the authority the unclean stop retained
        else:
            assert receipt.clean
        assert not _held_elsewhere(_lock_file(pool)), "a process of the interrupted launch still holds the slot's lock"
        assert not marker.exists()


def _init_dies_before_its_pin(monkeypatch, died: List[int]) -> None:
    """The first sandbox init a gate is about to pin is SIGKILLed and reaped first: its real pin then meets ESRCH.

    The init is the real one, holding the real gate; only the moment is chosen.
    """
    capture = sandbox_birth.capture_pidfd

    def init_dies_first(entry, pid):
        if not died and "sandbox init pidfd" in entry.role:
            watch = os.pidfd_open(pid)
            try:
                signal.pidfd_send_signal(watch, signal.SIGKILL)
                select.select([watch], [], [], 10)
            finally:
                os.close(watch)
            _wait_for(lambda: not Path(f"/proc/{pid}").exists(), 10.0, "the sandbox init being reaped")
            died.append(pid)
        return capture(entry, pid)

    monkeypatch.setattr(sandbox_birth, "capture_pidfd", init_dies_first)


def _published(gate: SandboxGate) -> bool:
    """Whether the launch has published its sandbox init (bytes waiting on the owner's info end; none consumed)."""
    waiting = fcntl.ioctl(gate._info_rd.fd, termios.FIONREAD, b"\0\0\0\0")
    return int.from_bytes(waiting, sys.byteorder) > 0


@needs_gate
class TestANeverPinnedLaunchIsNeverReportedEnded:
    """Once a launch's sandbox side reached a process, only its pinned init's pidfd witnesses its end.

    An init that ended before its pin, a launcher killed with the lifetime thread it was armed to, an empty gate:
    the launch is contained, and stays ``unproven`` - never ``closed``, never a clean stop.  A launch that never
    reached a process (never handed out, or refused before any process was created) is closed as before.
    """

    def test_an_init_that_ends_before_its_pin_leaves_the_launch_unproven(self, pool, monkeypatch):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth
        died: List[int] = []
        _init_dies_before_its_pin(monkeypatch, died)
        try:
            with pytest.raises(SandboxUnattested):
                run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=30.0)
        finally:
            monkeypatch.undo()
            command.close()
        assert died, "the init's end before its pin was never exercised"
        assert gate.unproven and not gate.closed and gate.init is None, gate.evidence()
        assert gate.released_at_gate is None and not marker.exists()
        receipt = runtime.stop()
        assert runtime._stopped and not receipt.clean, receipt.errors
        assert _held_elsewhere(_lock_file(pool)), "the authority of a runtime with an unwitnessed launch was released"
        again = runtime.stop()  # repeating the stop discharges nothing
        assert not again.clean and gate.unproven, gate.evidence()
        runtime.ownership.close()  # test hygiene: the authority the unclean stop retained
        assert not _held_elsewhere(_lock_file(pool)), "a process of the launch still holds the slot's lock"

    def test_a_launch_whose_lifetime_thread_ended_before_its_pin_is_unproven(self, pool):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "ran"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        gate = command.birth
        spawner = sandbox_birth.LifetimeSpawner(name="vtcu-test-lifetime")
        pid, tid, started = spawner.token()
        request = sandbox_birth._Request(
            sandbox_birth.lifetime_argv(command, owner_pid=pid, owner_tid=tid, owner_starttime=started),
            {"env": runtime.payload_env(), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
             "stderr": subprocess.DEVNULL, "pass_fds": command.pass_fds}, custodian=command)
        launcher = spawner.run(request, 10.0, what="test launcher")
        try:
            assert spawner.adopt(launcher)
            gate.launched(launcher_pid=launcher.pid)
            _wait_for(lambda: _published(gate), 15.0, "the sandbox init being published")
            # The lifetime thread ends while this owner lives; the kernel kills the launcher armed to it,
            # and the namespace with it.  Nothing here signals anything.
            assert spawner.end_at_exit()
            assert launcher.wait(timeout=10) == -signal.SIGKILL
            with pytest.raises(SandboxUnattested):
                gate.pin(timeout=5.0, ended=lambda: launcher.poll() is not None)
            assert gate.unproven and gate.init is None, gate.evidence()
            assert not gate.contain(), "containment upgraded a launch no pinned init witnessed"
            assert gate.unproven, gate.evidence()
        finally:
            if launcher.poll() is None:
                launcher.kill()
                launcher.wait(timeout=10)
            command.close()
        assert not marker.exists()
        assert not runtime.stop().clean
        runtime.ownership.close()  # test hygiene: the authority the unclean stop retained

    def test_a_launch_that_never_reached_a_process_is_closed(self, pool, monkeypatch):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        never = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        refused = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
        never.close()  # never handed to a launcher
        fds = refused.pass_fds  # handed out ...
        monkeypatch.setattr(sandbox_birth, "unsupported", lambda: "a facility this test withholds")
        try:
            with pytest.raises(SandboxUnattested):  # ... and refused before any process was created
                sandbox_birth.GatedPopen(refused, env=runtime.payload_env(), pass_fds=fds,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            monkeypatch.undo()
            refused.close()
        assert never.birth.closed, never.birth.evidence()
        assert refused.birth.closed, refused.birth.evidence()
        assert runtime.stop().clean
        assert not _held_elsewhere(_lock_file(pool))


@needs_envelope
class TestASupervisorKeepsTheSlotOfAnUnwitnessedLaunch:
    """Within one Supervisor, a launch no pinned init witnessed retains the slot as CLEANUP_UNCERTAIN."""

    def test_claim_and_reset_are_refused_after_an_init_ended_before_its_pin(self, pool, monkeypatch):
        supervisor = Supervisor([_spec(pool)], pool=pool)
        died: List[int] = []
        _init_dies_before_its_pin(monkeypatch, died)
        try:
            first = supervisor.claim("slot-a")
            monkeypatch.undo()
            assert died, "the init's end before its pin was never exercised"
            assert isinstance(first, WorkerRefusal), first
            obligations = supervisor.outcome_load("slot-a")["obligations"]
            assert [entry["state"] for entry in obligations.values()] == [CLEANUP_UNCERTAIN], obligations
            reset = supervisor.reset("slot-a")
            assert isinstance(reset, WorkerRefusal) and reset.reason == "isolation_unproven", reset
            again = supervisor.claim("slot-a")
            assert isinstance(again, WorkerRefusal) and again.reason == "isolation_unproven", again
            assert supervisor.outcome_load("slot-a")["obligations"] == obligations
        finally:
            monkeypatch.undo()
            supervisor.shutdown()
            slot = supervisor._slot("slot-a")
            if slot.ownership is not None:
                slot.ownership.close()  # test hygiene: the authority the obligation retained

@needs_gate
class TestTheLifetimeThreadOwnsCreation:
    """Every armed process is created by ONE long-lived thread, and that is what its lifetime is keyed to."""

    def test_exited_process_custody_is_retried_after_background_cleanup_failure(self, monkeypatch):
        spawner = sandbox_birth.LifetimeSpawner(name="custody-retry-creator")
        token = spawner.token()
        reader, writer = os.pipe2(os.O_CLOEXEC)
        request = sandbox_birth._Request(
            sandbox_birth.armed_argv(
                [_INTERPRETER, "-I", "-S", "-c",
                 "import os,sys;os.read(int(sys.argv[1]),1);sys.exit(3)", str(reader)],
                owner_pid=token[0], owner_tid=token[1], owner_starttime=token[2]),
            {"pass_fds": (reader,), "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL})
        close = sandbox_birth._Request._close_custody
        failure = RuntimeError("controlled failure before actual pidfd close")
        injected = threading.Event()

        def interrupted_close(current):
            if current is request and not injected.is_set():
                injected.set()
                raise failure
            return close(current)

        process = spawner.run(request, 10, what="custody retry witness")
        entry = request.entry
        fd = entry.fd
        before = os.fstat(fd)
        monkeypatch.setattr(sandbox_birth._Request, "_close_custody", interrupted_close)
        try:
            os.write(writer, b"X")
            assert injected.wait(10)
            _wait_for(lambda: not spawner._thread.is_alive(), 10, "background cleanup failure")
            assert process.returncode == 3
            assert spawner.status()["unsettled"] == 1, "a failed close lost its retry obligation"
            monkeypatch.undo()
            spawner.token()  # Existing restart path must settle the old right, not forget it.
            _wait_for(lambda: entry.state == "closed", 10, "the original pidfd being closed")
            try:
                after = os.fstat(fd)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                assert (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
        finally:
            monkeypatch.undo()
            request.end()
            os.close(reader)
            os.close(writer)

    def test_a_process_created_by_a_short_lived_thread_dies_with_that_thread(self):
        marker = Path(tempfile.mkdtemp(prefix="vt-t-", dir="/var/tmp")) / "pid"
        created: List[subprocess.Popen] = []

        def create() -> None:
            created.append(subprocess.Popen(
                sandbox_birth.armed_argv(
                    [_INTERPRETER, "-I", "-S", "-c", _RECORD_AND_SLEEP, str(marker)],
                    owner_pid=os.getpid(), owner_tid=threading.get_native_id()),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            # The child must have armed and reached its program before this thread ends, or it would refuse
            # instead of being killed - which is exactly the behaviour this test separates.
            _wait_for(marker.exists, 10.0, "the created process running")

        thread = threading.Thread(target=create, name="short-lived-creator")
        thread.start()
        thread.join(timeout=30)
        assert not thread.is_alive()
        handle = created[0]
        try:
            pid, started = (int(part) for part in marker.read_text().split())
            assert pid == handle.pid, "the armed process keeps the pid its creator was handed"
            _wait_gone_or_zombie(pid)
            assert not _alive(pid, started)
            assert handle.wait(timeout=10) == -signal.SIGKILL
        finally:
            if handle.poll() is None:
                handle.kill()
                handle.wait()
            shutil.rmtree(marker.parent, ignore_errors=True)

    def test_the_creator_task_is_checked_before_anything_runs(self):
        """A creator thread id the launcher cannot confirm refuses the launch: nothing runs (exit 125)."""
        marker = Path(tempfile.mkdtemp(prefix="vt-t-", dir="/var/tmp")) / "ran"
        target = [sys.executable, "-c", f"import pathlib,sys; pathlib.Path({str(marker)!r}).write_text('ran')"]
        mine = sandbox_birth.creator_token()
        with pytest.raises(sandbox_birth.LifetimeUnavailable):
            # An unreadable creator task is refused when the argv is built: never a silent fallback.
            sandbox_birth.armed_argv(target, owner_pid=os.getpid(), owner_tid=2 ** 22 - 1)
        try:
            wrong_thread = subprocess.run(
                sandbox_birth.armed_argv(target, owner_pid=os.getpid(), owner_tid=2 ** 22 - 1,
                                         owner_starttime=mine[2]),
                capture_output=True, text=True, timeout=30)
            assert wrong_thread.returncode == sandbox_birth.LAUNCHER_REFUSED, wrong_thread.stderr
            stale_generation = subprocess.run(
                sandbox_birth.armed_argv(target, owner_pid=os.getpid(), owner_tid=threading.get_native_id(),
                                         owner_starttime=1),
                capture_output=True, text=True, timeout=30)
            assert stale_generation.returncode == sandbox_birth.LAUNCHER_REFUSED, stale_generation.stderr
        finally:
            assert not marker.exists(), "a launcher whose creator task did not check out ran its program"
            shutil.rmtree(marker.parent, ignore_errors=True)

    def test_a_bound_popen_handle_is_the_program_itself(self):
        handle = sandbox_birth.bound_popen(
            [_INTERPRETER, "-I", "-S", "-c", "import os; print(os.getpid())"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert sandbox_birth.adopt(handle), "the handle was not the spawner's to settle"
        stdout, stderr = handle.communicate(timeout=30)
        assert handle.returncode == 0, stderr
        assert int(stdout.strip()) == handle.pid, "the armed launcher execs in place: no extra process"

    def test_an_abandoned_request_leaves_no_process(self, monkeypatch):
        marker = Path(tempfile.mkdtemp(prefix="vt-t-", dir="/var/tmp")) / "pid"
        run = sandbox_birth._Request.start

        def slow_start(self):  # the caller gives up while the process exists and nobody has claimed it
            process = run(self)
            time.sleep(0.4)
            return process

        monkeypatch.setattr(sandbox_birth._Request, "start", slow_start)
        try:
            with pytest.raises(sandbox_birth.LifetimeUnavailable):
                sandbox_birth.bound_popen(
                    [_INTERPRETER, "-I", "-S", "-c", _RECORD_AND_SLEEP, str(marker)],
                    timeout=0.2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            monkeypatch.undo()
        _wait_for(marker.exists, 10.0, "the abandoned process starting")
        pid, started = (int(part) for part in marker.read_text().split())
        _wait_gone_or_zombie(pid)
        _wait_for(lambda: not _alive(pid, started), 10.0, "the abandoned process being reaped")
        shutil.rmtree(marker.parent, ignore_errors=True)

    def test_an_interruption_as_the_answer_is_taken_leaves_nothing(self, monkeypatch):
        marker = Path(tempfile.mkdtemp(prefix="vt-t-", dir="/var/tmp")) / "pid"
        claim = sandbox_birth.LifetimeSpawner._claim
        created: List[Tuple[int, int]] = []

        def cutting_claim(self, request, box):
            answer = claim(self, request, box)
            if answer[0] == "value":
                handle = answer[1]
                created.append((handle.pid, _starttime(handle.pid)))
                raise KeyboardInterrupt
            return answer

        monkeypatch.setattr(sandbox_birth.LifetimeSpawner, "_claim", cutting_claim)
        try:
            with pytest.raises(KeyboardInterrupt):
                sandbox_birth.bound_popen(
                    [_INTERPRETER, "-I", "-S", "-c", _RECORD_AND_SLEEP, str(marker)],
                    timeout=10.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            monkeypatch.undo()
        pid, started = created[0]
        _wait_for(lambda: not _alive(pid, started), 10.0, "the unreturned process being ended")
        _wait_for(lambda: sandbox_birth.lifetime_spawner().status()["unsettled"] == 0, 10.0,
                  "the abandoned request being settled")
        shutil.rmtree(marker.parent, ignore_errors=True)

    def test_a_handed_over_process_nobody_installs_is_ended(self):
        """A hand-off interrupted after the answer left the spawner: nobody owns it, so it is ended."""
        handle = sandbox_birth.bound_popen(
            [_INTERPRETER, "-I", "-S", "-c", "import time; time.sleep(120)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pid = handle.pid
        try:
            assert handle.poll() is None
            del handle  # the caller never stored it; an interrupted installation looks exactly like this
            _wait_for(lambda: not Path(f"/proc/{pid}").exists(), sandbox_birth.LIFETIME_ADOPT_S + 10.0,
                      "an unowned process being ended")
        finally:
            _wait_for(lambda: sandbox_birth.lifetime_spawner().status()["unsettled"] == 0, 10.0,
                      "the hand-off being settled")

    def test_an_acknowledged_process_is_never_ended_by_the_deadline(self):
        handle = sandbox_birth.bound_popen(
            [_INTERPRETER, "-I", "-S", "-c", "import time; time.sleep(120)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            assert sandbox_birth.adopt(handle)
            started = _starttime(handle.pid)
            time.sleep(sandbox_birth.LIFETIME_ADOPT_S + 0.5)
            assert handle.poll() is None, "an acknowledged handle was ended"
            assert _alive(handle.pid, started)
        finally:
            if handle.poll() is None:
                handle.kill()
            handle.wait(timeout=10)

    def test_interrupted_adoption_keeps_pidfd_cleanup_reachable(self, monkeypatch):
        handle = sandbox_birth.bound_popen(
            [_INTERPRETER, "-I", "-S", "-c", "import time; time.sleep(120)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        find = sandbox_birth.LifetimeSpawner._find_handle
        entries = []

        def interrupted_find(self, process):
            request = find(self, process)
            if request is not None:
                entries.append((request.entry, request.entry.fd))
                raise KeyboardInterrupt
            return request

        monkeypatch.setattr(sandbox_birth.LifetimeSpawner, "_find_handle", interrupted_find)
        try:
            with pytest.raises(KeyboardInterrupt):
                sandbox_birth.adopt(handle)
        finally:
            monkeypatch.undo()
            if handle.poll() is None:
                handle.kill()
            assert handle.wait(timeout=10) == -signal.SIGKILL
        entry, fd = entries[0]
        _wait_for(lambda: not entry.held, 10.0, "the interrupted adoption's pidfd being closed")
        with pytest.raises(OSError) as caught:
            os.fstat(fd)
        assert caught.value.errno == errno.EBADF

    @pytest.mark.parametrize("cut", ["before-start", "inside-create"])
    def test_cancellation_cannot_forget_an_inflight_creation(self, monkeypatch, tmp_path, cut):
        entered, resume, finished = threading.Event(), threading.Event(), threading.Event()
        created = []
        start = sandbox_birth._Request.start
        initialize = subprocess.Popen.__init__
        marker = tmp_path / "ran"

        def blocked_start(request):
            entered.set()
            assert resume.wait(10)
            try:
                process = start(request)
                created.append(process)
                return process
            finally:
                finished.set()

        def blocked_initialize(process, *args, **kwargs):
            if threading.current_thread().name != "vtcu-sandbox-lifetime":
                return initialize(process, *args, **kwargs)
            created.append(process)
            entered.set()
            assert resume.wait(10)
            try:
                return initialize(process, *args, **kwargs)
            finally:
                finished.set()

        if cut == "before-start":
            monkeypatch.setattr(sandbox_birth._Request, "start", blocked_start)
        else:
            monkeypatch.setattr(subprocess.Popen, "__init__", blocked_initialize)
        try:
            with pytest.raises(sandbox_birth.LifetimeUnavailable):
                sandbox_birth.bound_popen(
                    [_INTERPRETER, "-I", "-S", "-c", _RECORD_AND_SLEEP, str(marker)],
                    timeout=0.2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert entered.is_set(), "the controlled construction cut was not reached"
            resume.set()
            assert finished.wait(10)
            for process in created:
                assert process.wait(timeout=5) == -signal.SIGKILL
            if cut == "before-start":
                assert not marker.exists(), "a creation cancelled before it began still ran"
        finally:
            resume.set()
            finished.wait(10)
            monkeypatch.undo()
            for process in created:
                if getattr(process, "_child_created", False):
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=10)

    @pytest.mark.parametrize("failure_type,cleanup_type,cleanup_wins", [
        (KeyboardInterrupt, RuntimeError, False),
        (ValueError, KeyboardInterrupt, True),
        (SystemExit, KeyboardInterrupt, False),
    ])
    def test_cleanup_collision_preserves_precedence_and_exception_custody(
        self, monkeypatch, failure_type, cleanup_type, cleanup_wins,
    ):
        failure, cleanup = failure_type("construction"), cleanup_type("cleanup")
        expected = cleanup if cleanup_wins else failure
        claim = sandbox_birth.LifetimeSpawner._claim
        end = sandbox_birth._Request.end
        requests, processes, injected = [], [], []
        permitted = threading.Event()

        def failed_claim(spawner, request, box):
            answer = claim(spawner, request, box)
            if answer[0] == "value":
                requests.append(request)
                processes.append(answer[1])
                raise failure
            return answer

        def failed_end(request):
            if requests and request is requests[0]:
                if threading.current_thread() is threading.main_thread() and not injected:
                    injected.append(cleanup)
                    raise cleanup
                assert permitted.wait(10)
            return end(request)

        monkeypatch.setattr(sandbox_birth.LifetimeSpawner, "_claim", failed_claim)
        monkeypatch.setattr(sandbox_birth._Request, "end", failed_end)
        try:
            with pytest.raises(type(expected)) as caught:
                sandbox_birth.bound_popen(
                    [_INTERPRETER, "-I", "-S", "-c", "import time;time.sleep(120)"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert caught.value is expected
            contest, = [item for item in sandbox_birth._LIFETIME_CUSTODY.contested()
                        if item.failure is failure]
            assert contest.cleanup is cleanup
            assert contest.prevailed is expected
            entry = requests[0].entry
        finally:
            permitted.set()
            monkeypatch.undo()
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
        # ``not entry.held`` is only the consumed close right: the same cleanup call still closes the pidfd and
        # then settles the contest.  The completion boundary is that cleanup call returning (``ended``).
        request = requests[0]
        _wait_for(lambda: request.ended, 10.0, "the cancelled process's cleanup completing")
        assert not entry.held
        assert all(item.failure is not failure for item in sandbox_birth._LIFETIME_CUSTODY.contested())

    @pytest.mark.parametrize("consumer", ["gated", "keeper"])
    def test_inflight_creation_retains_command_descriptors_through_stop(self, pool, monkeypatch, consumer):
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        marker = pool / "slot-a" / "artifacts" / "must-not-run"
        command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
        fds = command.pass_fds
        originals = {entry.fd: (os.fstat(entry.fd).st_dev, os.fstat(entry.fd).st_ino)
                     for entry in command._custody.entries if entry.held}
        entered, resume, finished = threading.Event(), threading.Event(), threading.Event()
        initialize = subprocess.Popen.__init__
        start = sandbox_birth._Request.start
        created, failures = [], []

        def delayed_initialize(process, args, *rest, **kwargs):
            if (threading.current_thread().name == "vtcu-sandbox-lifetime"
                    and any(str(marker) in str(part) for part in args)):
                created.append(process)
                entered.set()
                assert resume.wait(10)
            return initialize(process, args, *rest, **kwargs)

        def observed_start(request):
            try:
                return start(request)
            finally:
                finished.set()

        def launch():
            try:
                if consumer == "gated":
                    sandbox_birth.GatedPopen(
                        command, env=runtime.payload_env(), pass_fds=fds,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    runtime._spawn_keeper("xvfb", command, runtime.payload_env(), pass_fds=fds)
            except BaseException as exc:
                failures.append(exc)
            finally:
                command.close()

        monkeypatch.setattr(subprocess.Popen, "__init__", delayed_initialize)
        monkeypatch.setattr(sandbox_birth._Request, "start", observed_start)
        monkeypatch.setattr(sandbox_birth, "LIFETIME_TIMEOUT_S", 0.2)
        monkeypatch.setitem(sandbox_birth.bound_popen.__kwdefaults__, "timeout", 0.2)
        caller = threading.Thread(target=launch, name="descriptor-lease-caller")
        caller.start()
        try:
            assert entered.wait(10), "the real creating call did not reach its controlled cut"
            caller.join(10)
            assert not caller.is_alive()
            assert isinstance(failures[0], sandbox_birth.LifetimeUnavailable)
            assert command.birth.unproven and not command.birth.closed
            first = runtime.stop(kill_timeout=0.01)
            assert not first.clean, "a pending creation was reported as complete teardown"
            assert _held_elsewhere(_lock_file(pool))
            for fd, identity in originals.items():
                stat = os.fstat(fd)
                assert (stat.st_dev, stat.st_ino) == identity, "a still-borrowed descriptor was recycled"
            resume.set()
            assert finished.wait(10)
            for process in created:
                if getattr(process, "_child_created", False):
                    subprocess.Popen.wait(process, timeout=10)
            second = runtime.stop(kill_timeout=0.1)
            assert runtime._stopped, "a positively ended first process still prevented teardown from beginning"
            assert not marker.exists(), "a cancelled creation executed its payload"
            # The creation made a process before it was cancelled and ended: a sandbox of it may have existed, and
            # no init of it was pinned, so nothing witnessed its end.  The gate stays unproven, the stop unclean and
            # the authority retained - never released on an empty gate.
            assert command.birth.unproven and not second.clean, command.birth.evidence()
            assert _held_elsewhere(_lock_file(pool))
            runtime.ownership.close()  # test hygiene: the authority the unclean stop retained
            assert not _held_elsewhere(_lock_file(pool)), "a process of the cancelled creation still holds the lock"
        finally:
            resume.set()
            finished.wait(10)
            caller.join(10)
            monkeypatch.undo()
            for process in created:
                if getattr(process, "_child_created", False) and process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
            command.close()
            try:
                runtime.stop(kill_timeout=0.1)
            except RuntimeError:
                pass  # A completed first/second stop is already fully retired.

    def test_a_lifetime_thread_that_stopped_fails_the_request_closed(self, tmp_path):
        marker = tmp_path / "ran"
        failure = RuntimeError("the lifetime thread stopped")

        def stopped():
            raise failure

        spawner = sandbox_birth.LifetimeSpawner(name="test-lifetime")
        spawner._take = stopped  # type: ignore[method-assign]
        request = sandbox_birth._Request(
            sandbox_birth.armed_argv(
                [_INTERPRETER, "-I", "-S", "-c", f"import pathlib,sys; pathlib.Path({str(marker)!r}).write_text('ran')"],
                owner_pid=os.getpid(), owner_tid=threading.get_native_id()), {})
        with pytest.raises(sandbox_birth.LifetimeUnavailable) as caught:
            spawner.run(request, 10.0, what="test launch")
        assert caught.value.__cause__ is failure
        time.sleep(0.2)
        assert not marker.exists()
        assert spawner.status()["pending"] == 0
        assert request.object is None, "the thread that stopped had built nothing"


@needs_envelope
class TestTheKernelEndsASandboxWithItsKeeper:
    """A keeper SIGKILLed around its sandbox's release takes the whole namespace with it (no orphan)."""

    @staticmethod
    def _kill_keeper_at_release(monkeypatch, role_command: str, seen: List[Tuple[int, int]], *,
                                after_release: bool) -> None:
        """Kill the keeper just before or just after the release of ``role_command``'s sandbox."""
        release = SandboxGate.release

        def mine(gate: SandboxGate) -> bool:
            return gate.keeper_pid is not None and role_command in gate.label

        def killing_release(gate: SandboxGate, **kwargs) -> None:
            if not mine(gate):
                release(gate, **kwargs)
                return
            if after_release:
                release(gate, **kwargs)
            assert gate.init is not None
            seen.append((gate.init.pid, _starttime(gate.init.pid)))
            os.kill(gate.keeper_pid, signal.SIGKILL)
            _wait_gone_or_zombie(gate.keeper_pid)
            if not after_release:
                release(gate, **kwargs)

        monkeypatch.setattr(SandboxGate, "release", killing_release)

    def test_start_is_not_ready_and_the_sandbox_is_gone_when_its_keeper_died_first(self, pool, monkeypatch):
        seen: List[Tuple[int, int]] = []
        self._kill_keeper_at_release(monkeypatch, "Xvfb", seen, after_release=False)
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        receipt = runtime.start(readiness_timeout=10.0)
        try:
            assert receipt.ready is False, receipt.detail
            gate = runtime._births["xvfb"]
            assert gate.released_at_gate is None, gate.evidence()
            assert "not released" in gate.detail or "not admitted" in receipt.detail, (gate.detail, receipt.detail)
            (init, started), = seen
            _wait_gone_or_zombie(init)
            assert runtime.liveness_refusal() is not None
        finally:
            reap = runtime.stop()
        try:
            assert reap.clean, (reap.errors, reap.surviving_pids)
            assert not _alive(init, started)
            _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")
        finally:
            _kill_by_identity(init, started)

    def test_a_released_sandbox_ends_with_its_keeper(self, pool, monkeypatch):
        seen: List[Tuple[int, int]] = []
        self._kill_keeper_at_release(monkeypatch, "Xvfb", seen, after_release=True)
        runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
        receipt = runtime.start(readiness_timeout=10.0)
        try:
            assert receipt.ready is False, receipt.detail
            gate = runtime._births["xvfb"]
            assert gate.released_at_gate is True, gate.evidence()
            (init, started), = seen
            # The kernel held the edge: the released display sandbox is gone with its keeper, not reparented.
            _wait_gone_or_zombie(init)
            assert not _alive(init, started)
            assert runtime.liveness_refusal() is not None
        finally:
            reap = runtime.stop()
        try:
            assert reap.clean, (reap.errors, reap.surviving_pids)
            _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")
        finally:
            _kill_by_identity(init, started)

    def test_a_supervisor_can_claim_the_slot_its_dead_bus_keeper_left_behind(self, pool, monkeypatch):
        seen: List[Tuple[int, int]] = []
        self._kill_keeper_at_release(monkeypatch, "dbus-daemon", seen, after_release=True)
        supervisor = Supervisor([_spec(pool)], pool=pool)
        try:
            first = supervisor.claim("slot-a")
            (init, started), = seen
            _wait_gone_or_zombie(init)
            assert not _alive(init, started), "the bus sandbox outlived its keeper"
            if isinstance(first, WorkerRefusal):
                # A refusal is acceptable only if it names the missing admission, never a running orphan.
                monkeypatch.undo()
                first = supervisor.claim("slot-a")
            assert isinstance(first, WorkerLease), first
        finally:
            supervisor.shutdown()
            for init, started in seen:
                _kill_by_identity(init, started)
        _wait_for(lambda: not _held_elsewhere(_lock_file(pool)), 10.0, "the slot lock being released")