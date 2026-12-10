"""Tests for process-bounded envelope lifetime and keeper daemon ownership.

Verifies:
- Daemons survive wave-thread termination under FanoutCoordinator (Mechanism B regression)
- Owner-process death terminates keeper and stand-in daemons
- Keeper SIGKILL terminates stand-in daemon and surfaces EnvelopeNotLive
- Owner death, revoke() and stop() inside bubblewrap's arming window kill the
  launcher's unarmed child (the keeper is its subreaper and sweeps it), and
  spare every process the keeper did not launch
- A keeper that cannot become its sandbox's subreaper launches nothing
"""

from __future__ import annotations

import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import pytest

import src.workers.runtime as runtime_module
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.fanout import Assignment, FanoutCoordinator
from src.workers.runtime import RUNTIME_IDENTITY, WorkerRuntime
from src.workers.supervisor import Supervisor


def _prctl_available() -> bool:
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL(None)
        if not hasattr(libc, "prctl"):
            return False
        sig = ctypes.c_int()
        return libc.prctl(2, ctypes.byref(sig), 0, 0, 0) == 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _prctl_available(),
    reason="requires Linux and prctl(PR_SET_PDEATHSIG) via ctypes",
)


def _is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_file = Path(f"/proc/{pid}/stat")
    try:
        text = stat_file.read_text()
    except OSError:
        return False
    _, _, after_comm = text.rpartition(")")
    fields = after_comm.strip().split()
    if not fields:
        return False
    state = fields[0]
    return state not in ("Z", "X")


def _get_ppid(pid: int) -> int:
    stat_file = Path(f"/proc/{pid}/stat")
    text = stat_file.read_text()
    _, _, after_comm = text.rpartition(")")
    fields = after_comm.strip().split()
    return int(fields[1])


#: A host value that exists only in this test's environment.  The stand-in
#: daemon reports what it inherited of it, so the observation comes from the
#: child process and not from the launcher's own claim.
_REPORTED_NAME = "VTCU_D6_SYNTHETIC_SECRET"

#: What the daemon writes when it inherited no such value.
_NOT_INHERITED = "<absent>"


def _display_socket_alias(argv: Sequence[str], display: str) -> Optional[str]:
    """The path an X server would bind this display's socket at.

    A real Xvfb binds ``/tmp/.X11-unix/X<n>`` inside its sandbox, which is the
    envelope's own X11 directory mounted by descriptor.  A stand-in display
    runs on the host, outside that mount, so it binds the same inode through
    the X11 directory descriptor the launch inherits: the alias is short, so
    the AF_UNIX path limit is never the size of the test's temporary root.
    """
    argv_list = list(argv)
    if not display.startswith(":"):
        return None
    for index, item in enumerate(argv_list[:-2]):
        if item == "--bind-fd" and argv_list[index + 2] == "/tmp/.X11-unix":
            return f"/proc/self/fd/{argv_list[index + 1]}/X{display[1:]}"
    return None


def _bind_display_socket(alias: str) -> socket.socket:
    """Create the display's pathname socket; the caller owns the bound socket.

    Binding creates the socket file and never removes it: teardown is the
    runtime's, through its verified X11 directory.
    """
    display_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        display_socket.bind(alias)
        display_socket.listen(16)
    except BaseException:
        display_socket.close()
        raise
    return display_socket


def _transform_daemon_argv(
    argv: Sequence[str], pid_file: Path, is_bus: bool, display_socket_alias: Optional[str] = None,
) -> List[str]:
    argv_list = list(argv)
    if "bwrap" in argv_list:
        idx = argv_list.index("bwrap")
        keeper_prefix = argv_list[:idx]
    else:
        keeper_prefix = []

    env_report = pid_file.with_name(pid_file.stem + ".env")
    daemon_code = (
        "import ctypes, os, signal, socket, sys, time\n"
        "ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)\n"
    )
    if display_socket_alias is not None:
        # This process stands in for the display: a real Xvfb binds its
        # pathname socket before it answers on it, and the envelope pins that
        # inode at readiness.  The socket is bound through the inherited X11
        # directory descriptor and is never unlinked here.
        daemon_code += (
            "_display_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            f"_display_socket.bind({display_socket_alias!r})\n"
            "_display_socket.listen(16)\n"
        )
    daemon_code += (
        # The daemon reports the one synthetic host value this test plants,
        # before it announces its pid: the report is then always readable
        # once the pid file exists.
        f"with open({repr(str(env_report))}, 'w') as f:\n"
        f"    f.write(os.environ.get({_REPORTED_NAME!r}, {_NOT_INHERITED!r}))\n"
        f"with open({repr(str(pid_file))}, 'w') as f:\n"
        "    f.write(str(os.getpid()))\n"
    )
    if is_bus:
        # Like ``dbus-daemon --print-address``: the address of the socket it was asked for, with its server guid.
        requested = next((part[len("--address="):] for part in argv_list if str(part).startswith("--address=")),
                         "unix:path=/tmp/vtcu-standin-bus")
        daemon_code += (
            f"sys.stdout.write({requested + ',guid=' + STANDIN_BUS_GUID!r} + '\\n')\n"
            "sys.stdout.flush()\n"
        )
    daemon_code += (
        "while True:\n"
        "    time.sleep(1)\n"
    )
    standin_cmd = [sys.executable, "-c", daemon_code]
    return [*keeper_prefix, *standin_cmd]


#: The server guid the stand-in bus daemon prints (a real ``dbus-daemon`` prints its own).
STANDIN_BUS_GUID = "fedcba9876543210fedcba9876543210"


class StandinHarness:
    def __init__(self, tmp_path: Path):
        self.tmp_path = tmp_path
        self.pid_dir = tmp_path / "pids"
        self.pid_dir.mkdir(parents=True, exist_ok=True)
        self.standin_pids: List[int] = []
        self.all_pids: List[int] = []

    @staticmethod
    def make_bus_probe():
        """R2's round-trip seam for the stand-in bus: it answers as the daemon that printed its guid."""
        def bus_probe(dir_fd, name, expected_pid, *, timeout):
            return {"socket": name, "expected_peer_pid": expected_pid, "auth_guid": STANDIN_BUS_GUID,
                    "hello_reply": ":1.0", "stand_in": True}
        return bus_probe

    def make_runner(self):
        def fake_runner(argv, *, env, timeout, pass_fds=()):
            argv_list = list(argv)
            if argv_list and Path(argv_list[0]).name == "xauth":
                # xauth writes the credential into the scratch file named after
                # ``-f``; the runtime reads that file back and installs it, so a
                # stand-in that only returns rc 0 leaves the envelope without a
                # credential.
                Path(argv_list[2]).write_bytes(b"fake-mit-magic-cookie-1")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if runtime_module._CONFINEMENT_PROBE in argv_list:
                verdict = {"proven": True, "failures": []}
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")
            if runtime_module._FONTCONFIG_WARM in argv_list:
                verdict = {"returncode": 0, "cache_files": 3, "elapsed_ms": 25, "stderr_tail": ""}
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")
            if "xset" in argv_list:
                # The base tree has no unauthenticated probe; the regression tests must run on it to fail behaviourally.
                unauth_auth = getattr(runtime_module, "_UNAUTHENTICATED_XAUTHORITY", None)
                if unauth_auth is not None and env.get("XAUTHORITY") == unauth_auth:
                    # A real X server refuses a credential-less client with its own reason (R1's signature).
                    return subprocess.CompletedProcess(
                        argv, 1, stdout="",
                        stderr="Authorization required, but no authorization protocol specified\n"
                               f'xset:  unable to open display "{env.get("DISPLAY")}"\n')
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if "test-payload" in argv_list or "echo" in argv_list:
                # Payload execution: rc 0 only if all stand-in daemons are alive, else 3
                daemons_alive = bool(self.standin_pids) and all(_is_alive(p) for p in self.standin_pids)
                rc = 0 if daemons_alive else 3
                return subprocess.CompletedProcess(
                    argv, rc, stdout="ok" if rc == 0 else "", stderr="" if rc == 0 else "daemon dead"
                )
            raise AssertionError(f"StandinHarness runner received unrecognised command: {argv}")
        return fake_runner

    def make_popen(self):
        def fake_popen(argv, *, env, pass_fds=()):
            return self._spawn(argv, env=env, is_bus=False, pass_fds=pass_fds)
        return fake_popen

    def make_bus_popen(self):
        def fake_bus_popen(argv, *, env, pass_fds=()):
            return self._spawn(argv, env=env, is_bus=True, pass_fds=pass_fds)
        return fake_bus_popen

    def _spawn(
        self,
        argv: Sequence[str],
        *,
        env: Dict[str, str],
        is_bus: bool,
        pass_fds: Sequence[int] = (),
    ) -> subprocess.Popen:
        pid_file = self.pid_dir / f"pid-{uuid.uuid4().hex}.txt"
        # The display launch is the one that name-binds the envelope's X11
        # directory read-write; the bus inherits it read-only and never binds.
        socket_alias = (
            None if is_bus else _display_socket_alias(argv, env.get("DISPLAY", ""))
        )
        cmd = _transform_daemon_argv(
            argv, pid_file, is_bus=is_bus, display_socket_alias=socket_alias,
        )
        # The stand-in stands in for the keeper's child, so it inherits the
        # descriptors the keeper would have inherited — the envelope's own
        # set and nothing else of this process's.
        if is_bus:
            proc = subprocess.Popen(
                cmd, env=env, pass_fds=tuple(pass_fds),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
        else:
            proc = subprocess.Popen(
                cmd, env=env, pass_fds=tuple(pass_fds),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        self.all_pids.append(proc.pid)

        deadline = time.monotonic() + 3.0
        standin_pid = None
        while time.monotonic() < deadline:
            if pid_file.exists():
                text = pid_file.read_text().strip()
                if text.isdigit():
                    standin_pid = int(text)
                    self.standin_pids.append(standin_pid)
                    self.all_pids.append(standin_pid)
                    break
            time.sleep(0.01)
        if standin_pid is None:
            proc.kill()
            proc.wait()
            raise TimeoutError(f"stand-in daemon failed to write pid file: {pid_file}")
        return proc

    def cleanup(self):
        for pid in list(self.all_pids):
            if _is_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    def observed_host_values(self) -> List[str]:
        """What each stand-in daemon saw of the synthetic host value.

        Read from the daemon process itself, so this is the child's own
        observation and not the launcher's claim about it.
        """
        return [
            path.read_text(encoding="utf-8")
            for path in sorted(self.pid_dir.glob("*.env"))
        ]


def _make_spec(pool: Path, slot_id: str = "slot-1", display: str = ":165") -> WorkerSpec:
    slot_dir = pool / slot_id
    roots = {key: str(slot_dir / key) for key in REQUIRED_XDG_ROOTS}
    for p in roots.values():
        Path(p).mkdir(parents=True, exist_ok=True)
    art = slot_dir / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    return WorkerSpec(
        slot_id=slot_id,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address="supervisor-held",
        xdg_roots=roots,
        app_identity="test-app",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(art),
        policy_context="policy-default",
    )


def test_mechanism_b_regression_fanout_batch(tmp_path, monkeypatch):
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    pool = tmp_path / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    spec = _make_spec(pool, "slot-1", ":165")

    harness = StandinHarness(tmp_path)
    try:
        def factory(s: WorkerSpec) -> WorkerRuntime:
            return WorkerRuntime(
                s,
                pool=pool,
                siblings=(),
                bus_owner="supervisor",
                runner=harness.make_runner(),
                popen=harness.make_popen(),
                bus_popen=harness.make_bus_popen(),
                bus_probe=harness.make_bus_probe(),
            )

        sup = Supervisor([spec], pool=pool, runtime_factory=factory, wiper=lambda r: None)
        coord = FanoutCoordinator(sup)

        assignments = [
            Assignment(scenario="wave-1", slot_id="slot-1", argv=["test-payload"]),
            Assignment(scenario="wave-2", slot_id="slot-1", argv=["test-payload"]),
        ]

        result = coord.run_batch(assignments)

        assert result.waves == 2
        assert result.passed == 2
        assert len(result.rows) == 2
        assert result.rows[0].outcome == "passed"
        assert result.rows[1].outcome == "passed"
        assert len(harness.standin_pids) >= 2
        # Assert stand-ins are alive after wave 1's thread exited
        assert all(_is_alive(p) for p in harness.standin_pids)
    finally:
        try:
            sup.shutdown()
        except Exception:
            pass
        harness.cleanup()


def test_owner_process_death_reaps_standins(tmp_path):
    child_script = """
import os, sys, threading, time
from pathlib import Path
repo_root = sys.argv[1]
tmp_dir = Path(sys.argv[2])
sys.path.insert(0, repo_root)

from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import RUNTIME_IDENTITY, WorkerRuntime
from tests.workers.test_envelope_lifetime import StandinHarness, _make_spec

pool = tmp_dir / "pool"
pool.mkdir(parents=True, exist_ok=True)
spec = _make_spec(pool, "slot-1", ":166")

harness = StandinHarness(tmp_dir)

runtime = WorkerRuntime(
    spec,
    pool=pool,
    siblings=(),
    bus_owner="supervisor",
    runner=harness.make_runner(),
    popen=harness.make_popen(),
    bus_popen=harness.make_bus_popen(),
    bus_probe=harness.make_bus_probe(),
)

def start_worker():
    receipt = runtime.start()
    assert receipt.ready is True

t = threading.Thread(target=start_worker)
t.start()
t.join()

pids_str = " ".join(str(p) for p in harness.standin_pids)
print(f"STANDIN_PIDS {pids_str}", flush=True)
# The SIGKILLed owner never reaches stop(), which is what removes the runtime's
# (empty) read-only import layer; report it so the test can remove exactly it.
layer = str(runtime._readonly_layer) if runtime._readonly_layer is not None else ""
print(f"READONLY_LAYER {layer}", flush=True)

while True:
    time.sleep(1)
"""
    repo_root = str(Path(runtime_module.__file__).resolve().parents[2])
    script_path = tmp_path / "owner_child.py"
    script_path.write_text(child_script, encoding="utf-8")

    stderr_file = tmp_path / "child_stderr.log"
    with open(stderr_file, "wb") as err_f:
        proc = subprocess.Popen(
            [sys.executable, str(script_path), repo_root, str(tmp_path)],
            stdout=subprocess.PIPE,
            stderr=err_f,
            text=True,
        )
    tracked_pids: List[int] = [proc.pid]
    owned_layer = ""
    try:
        line = proc.stdout.readline().strip()
        err_text = stderr_file.read_text(encoding="utf-8", errors="replace") if stderr_file.exists() else ""
        assert line.startswith("STANDIN_PIDS "), f"unexpected child output: {line!r}\nstderr: {err_text}"
        standin_pids = [int(p) for p in line.split()[1:]]
        assert len(standin_pids) >= 2
        tracked_pids.extend(standin_pids)
        layer_line = proc.stdout.readline().strip()
        if layer_line.startswith("READONLY_LAYER "):
            owned_layer = layer_line[len("READONLY_LAYER "):]

        assert all(_is_alive(p) for p in standin_pids)

        # SIGKILL the owner process
        t0 = time.monotonic()
        proc.kill()
        proc.wait(timeout=2.0)

        # Wait up to 2.0s for every stand-in to be gone
        deadline = t0 + 2.0
        while time.monotonic() < deadline:
            if not any(_is_alive(p) for p in standin_pids):
                break
            time.sleep(0.01)
        latency = time.monotonic() - t0

        survivors = [p for p in standin_pids if _is_alive(p)]
        assert not survivors, (
            f"stand-in daemons {survivors} still alive after owner process SIGKILL; "
            f"measured latency {latency*1000:.1f}ms (limit 2000ms)\nstderr: {err_text}"
        )
        assert latency < 2.0, f"stand-in daemon reap latency {latency*1000:.1f}ms exceeded 2000ms"
    finally:
        for p in tracked_pids:
            if _is_alive(p):
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
        if owned_layer:
            try:
                os.rmdir(owned_layer)  # the child's own, empty layer; rmdir never removes content
            except OSError:
                pass


def test_keeper_sigkill_daemon_dies_and_refuses_liveness(tmp_path, monkeypatch):
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    pool = tmp_path / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    spec = _make_spec(pool, "slot-1", ":167")

    harness = StandinHarness(tmp_path)
    try:
        runtime = WorkerRuntime(
            spec,
            pool=pool,
            siblings=(),
            bus_owner="supervisor",
            runner=harness.make_runner(),
            popen=harness.make_popen(),
            bus_popen=harness.make_bus_popen(),
            bus_probe=harness.make_bus_probe(),
        )

        receipt = runtime.start()
        assert receipt.ready is True
        assert runtime.liveness_refusal() is None
        assert len(harness.standin_pids) >= 2

        xvfb_standin = harness.standin_pids[0]
        assert _is_alive(xvfb_standin)

        # Inspect ownership chain: test process -> keeper -> daemon
        keeper_pid = _get_ppid(xvfb_standin)
        grandparent_pid = _get_ppid(keeper_pid)
        current_pid = os.getpid()
        assert keeper_pid != current_pid, f"expected keeper parent between test process and stand-in daemon, got {keeper_pid}"
        assert grandparent_pid == current_pid, f"expected test process to own keeper, got {grandparent_pid} != {current_pid}"

        # SIGKILL the keeper process
        os.kill(keeper_pid, signal.SIGKILL)

        # Wait briefly for standin daemon to die via PR_SET_PDEATHSIG from keeper thread death
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not _is_alive(xvfb_standin):
                break
            time.sleep(0.01)
        assert not _is_alive(xvfb_standin), "stand-in daemon did not die when keeper was killed"

        refusal = runtime.liveness_refusal()
        assert refusal is not None
        # The keeper died by SIGKILL: a signal death, never spelled as the daemon's exit code.
        assert "Xvfb" in refusal and "signal 9 (SIGKILL)" in refusal and "exited with code" not in refusal

        with pytest.raises(runtime_module.EnvelopeNotLive) as excinfo:
            runtime.run(["echo", "blocked"], timeout=5.0)
        assert refusal in str(excinfo.value)

        # stop() → stand-ins gone.  The keeper was SIGKILLed before it could report a sweep, and these
        # stand-in launches carry no pinned sandbox whose end a kernel witness could cover, so nothing confirms
        # that cleanup: the receipt says so and is not clean.
        stop_receipt = runtime.stop()
        assert stop_receipt.clean is False
        assert stop_receipt.identity["teardown"]["xvfb"]["keeper_cleanup"]["state"] == "unconfirmed"
        assert any("xvfb keeper" in error and "unconfirmed" in error for error in stop_receipt.errors)
        assert not any(_is_alive(p) for p in harness.standin_pids)
    finally:
        harness.cleanup()


#: Stand-in for bwrap: the launcher arms its own death signal against its keeper
#: (as bwrap's monitor does after clone()); its child is bwrap's sandbox init
#: inside the arming window - its own session, no death signal armed yet.
_UNARMED_INIT_LAUNCHER = r"""
import ctypes, os, signal, sys, time
ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)
pid_file = sys.argv[1]
if os.fork() == 0:
    os.setsid()
    with open(pid_file + ".tmp", "w") as f:
        f.write(str(os.getpid()))
    os.replace(pid_file + ".tmp", pid_file)
    while True:
        time.sleep(1)
while True:
    time.sleep(1)
"""


def _wait_for_pid_file(pid_file: Path, timeout: float = 5.0) -> Optional[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid_file.exists():
            text = pid_file.read_text().strip()
            if text.isdigit():
                return int(text)
        time.sleep(0.01)
    return None


def _gone_within(pid: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _is_alive(pid):
            return True
        time.sleep(0.005)
    return not _is_alive(pid)


class UnarmedInitHarness(StandinHarness):
    """The keeper launches the stand-in bwrap above; records the unarmed init."""

    def __init__(self, tmp_path: Path):
        super().__init__(tmp_path)
        self.init_pids: List[int] = []

    def _spawn(
        self,
        argv: Sequence[str],
        *,
        env: Dict[str, str],
        is_bus: bool,
        pass_fds: Sequence[int] = (),
    ) -> subprocess.Popen:
        argv_list = list(argv)
        keeper_prefix = argv_list[:argv_list.index("bwrap")] if "bwrap" in argv_list else []
        pid_file = self.pid_dir / f"init-{uuid.uuid4().hex}.txt"
        cmd = [*keeper_prefix, sys.executable, "-c", _UNARMED_INIT_LAUNCHER, str(pid_file)]
        # The launcher stands in for bwrap, not for Xvfb, so the display
        # socket a real Xvfb would have bound is created here, through the
        # X11 directory descriptor this launch inherits, before readiness is
        # ever polled.  It is left in place: teardown is the runtime's.
        socket_alias = (
            None if is_bus else _display_socket_alias(argv_list, env.get("DISPLAY", ""))
        )
        if socket_alias is not None:
            _bind_display_socket(socket_alias).close()
        proc = subprocess.Popen(
            cmd, env=env, pass_fds=tuple(pass_fds),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.all_pids.append(proc.pid)
        init_pid = _wait_for_pid_file(pid_file)
        if init_pid is None:
            proc.kill()
            proc.wait()
            raise TimeoutError(f"stand-in sandbox init failed to write pid file: {pid_file}")
        self.init_pids.append(init_pid)
        self.all_pids.extend([init_pid, _get_ppid(init_pid)])
        return proc


def _unrelated_processes() -> List[subprocess.Popen]:
    """Processes this test owns that no keeper launched: a child and a setsid()'d one."""
    sleeper = [sys.executable, "-c", "import time; time.sleep(60)"]
    return [
        subprocess.Popen(sleeper),
        subprocess.Popen(sleeper, start_new_session=True),
    ]


def _arm_window_runtime(tmp_path: Path, harness: StandinHarness, display: str) -> WorkerRuntime:
    pool = tmp_path / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    return WorkerRuntime(
        _make_spec(pool, "slot-1", display),
        pool=pool,
        siblings=(),
        runner=harness.make_runner(),
        popen=harness.make_popen(),
    )


@pytest.mark.parametrize("teardown", ["revoke", "stop"])
def test_teardown_inside_the_arm_window_kills_the_unarmed_sandbox_init(tmp_path, monkeypatch, teardown):
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    harness = UnarmedInitHarness(tmp_path)
    unrelated = _unrelated_processes()
    runtime = _arm_window_runtime(tmp_path, harness, ":168")
    try:
        assert runtime.start().ready is True
        init = harness.init_pids[0]
        launcher = _get_ppid(init)
        keeper = runtime._xvfb.pid
        assert _get_ppid(launcher) == keeper and _get_ppid(keeper) == os.getpid()

        receipt = runtime.revoke() if teardown == "revoke" else runtime.stop()

        assert receipt.xvfb_killed is True
        assert receipt.clean is True
        assert _gone_within(init, 2.0), f"unarmed sandbox init {init} survived {teardown}()"
        assert not _is_alive(launcher)
        assert all(proc.poll() is None for proc in unrelated), "teardown reached a process no keeper launched"
        if teardown == "revoke":
            # A revoke releases nothing this runtime owns: the standalone
            # authority and any residue truth belong to stop(), so the
            # follow-up reap is clean — no false unclean socket or layer —
            # and re-signals nothing.
            followup = runtime.stop()
            assert followup.clean is True
            assert followup.xvfb_killed is False
            assert followup.surviving_pids == []
    finally:
        if not runtime._stopped:
            runtime.stop()
        for proc in unrelated:
            proc.kill()
            proc.wait()
        harness.cleanup()


def test_owner_death_inside_the_arm_window_kills_the_unarmed_sandbox_init(tmp_path):
    child_script = """
import subprocess, sys, time
from pathlib import Path
repo_root = sys.argv[1]
tmp_dir = Path(sys.argv[2])
sys.path.insert(0, repo_root)

from src.workers.runtime import WorkerRuntime
from tests.workers.test_envelope_lifetime import UnarmedInitHarness, _arm_window_runtime

WorkerRuntime._surviving_xvfb_pids = lambda self: []
harness = UnarmedInitHarness(tmp_dir)
runtime = _arm_window_runtime(tmp_dir, harness, ":169")
unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
assert runtime.start().ready is True
print(f"INIT {harness.init_pids[0]} KEEPER {runtime._xvfb.pid} UNRELATED {unrelated.pid}", flush=True)
layer = str(runtime._readonly_layer) if runtime._readonly_layer is not None else ""
print(f"READONLY_LAYER {layer}", flush=True)
while True:
    time.sleep(1)
"""
    repo_root = str(Path(runtime_module.__file__).resolve().parents[2])
    script_path = tmp_path / "owner_child.py"
    script_path.write_text(child_script, encoding="utf-8")
    stderr_file = tmp_path / "child_stderr.log"
    with open(stderr_file, "wb") as err_f:
        proc = subprocess.Popen(
            [sys.executable, str(script_path), repo_root, str(tmp_path)],
            stdout=subprocess.PIPE,
            stderr=err_f,
            text=True,
        )
    tracked: List[int] = [proc.pid]
    owned_layer = ""
    try:
        line = proc.stdout.readline().split()
        err_text = stderr_file.read_text(encoding="utf-8", errors="replace")
        assert line[:1] == ["INIT"], f"unexpected child output: {line!r}\nstderr: {err_text}"
        init, keeper, unrelated = int(line[1]), int(line[3]), int(line[5])
        tracked.extend([init, keeper, unrelated])
        layer_line = proc.stdout.readline().strip()
        if layer_line.startswith("READONLY_LAYER "):
            owned_layer = layer_line[len("READONLY_LAYER "):]
        assert _get_ppid(_get_ppid(init)) == keeper and _is_alive(unrelated)

        proc.kill()  # the owner dies while its sandbox init is still unarmed
        proc.wait(timeout=2.0)

        assert _gone_within(init, 2.0), f"unarmed sandbox init {init} survived its owner's death"
        assert _is_alive(unrelated), "owner-death teardown reached a process no keeper launched"
    finally:
        for pid in tracked:
            if _is_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        if owned_layer:
            try:
                os.rmdir(owned_layer)  # the child's own, empty layer; rmdir never removes content
            except OSError:
                pass


def test_keeper_that_cannot_become_subreaper_launches_nothing(tmp_path):
    marker = tmp_path / "launched"
    no_prctl = (
        "import ctypes\n"
        "class _NoPrctl:\n"
        "    def __init__(self, *args, **kwargs):\n"
        "        pass\n"
        "    def prctl(self, *args):\n"
        "        return -1\n"
        "ctypes.CDLL = _NoPrctl\n"
    )
    argv = [
        os.path.realpath(sys.executable), "-I", "-S", "-c", no_prctl + runtime_module._KEEPER,
        # The keeper hands exactly these descriptors to its bwrap child; this
        # one is given none, and a missing key is accepted the same way.
        json.dumps({"owner": os.getpid(), "pass_fds": []}), "--",
        sys.executable, "-c", f"open({str(marker)!r}, 'w').close()",
    ]
    result = subprocess.run(argv, timeout=10)
    assert result.returncode == runtime_module._KEEPER_NO_SUBREAPER
    assert not marker.exists()


def test_no_envelope_daemon_inherits_a_host_value(tmp_path, monkeypatch):
    # The daemons an envelope launches are long-lived and outside the
    # payload's own process tree: a host value that reached one of them
    # would outlive the payload.  Each stand-in daemon reports what it
    # actually inherited.
    monkeypatch.setenv(_REPORTED_NAME, "synthetic-not-a-real-credential")
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    pool = tmp_path / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    spec = _make_spec(pool, "slot-1", ":169")

    harness = StandinHarness(tmp_path)
    runtime = None
    try:
        runtime = WorkerRuntime(
            spec,
            pool=pool,
            siblings=(),
            bus_owner="supervisor",
            runner=harness.make_runner(),
            popen=harness.make_popen(),
            bus_popen=harness.make_bus_popen(),
            bus_probe=harness.make_bus_probe(),
        )
        receipt = runtime.start()
        assert receipt.ready is True
        observed = harness.observed_host_values()
        assert observed  # the display and the bus daemon both reported
        assert set(observed) == {_NOT_INHERITED}
    finally:
        if runtime is not None:
            try:
                runtime.stop()
            except Exception:
                pass
        harness.cleanup()
