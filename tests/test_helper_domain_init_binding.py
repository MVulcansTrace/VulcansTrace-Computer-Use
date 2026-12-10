"""A helper-domain init verifies its launcher after arming towards it.

The init arms ``PR_SET_PDEATHSIG`` towards the launcher that forked it. A
launcher that ended before that arm sends no signal, so an init that only
armed would stay, bound to nothing, and announce a domain; the predecessor's
did (the supervisor's own check of the init's parent then refused the
domain). The init now proves - through a pidfd of the launcher opened before
the fork - that the launcher had not ended, and otherwise reports
``launcher_gone`` and exits ``125`` without announcing or forking anything.

The init program runs unmodified. The one seam is ``os.fork`` in the
launcher process: the launcher kills itself right after the fork, and the
forked child starts only once a pidfd of the launcher reports its end, so
the launcher's parent-death moment has passed before the init arms. A launch
spec built here names the thread that creates the launcher as its creator,
which the launcher verifies first (``test_helper_domain_launcher_binding``).

Such an init existed and ended before the supervisor pinned it: the
lifecycle that asked for that domain is certified ``unproven``, never
``confirmed`` - nothing witnessed the end of a namespace whose init was never
pinned - while a launcher that refused before it forked any init leaves
nothing unwitnessed.
"""

from __future__ import annotations

import ctypes
import json
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List, Set

import pytest

from src.platform import _helper_domain_init as init_program
from src.platform import helper_domain
from src.platform.contracts import AuthorityRefusedError

_INIT = Path(init_program.__file__).resolve()
_PR_SET_CHILD_SUBREAPER = 36
#: Children the test process already had when the test began: not this test's to reap.
_FOREIGN: Set[int] = set()

_SEAM = '''
import importlib.util, json, os, select, signal, sys
spec = importlib.util.spec_from_file_location("subject_init", {init!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
real_fork = os.fork
def fork():
    watch = os.pidfd_open(os.getpid())
    pid = real_fork()
    if pid == 0:
        select.select([watch], [], [])
        os.close(watch)
        os.fork = real_fork
        return 0
    os.kill(os.getpid(), signal.SIGKILL)
os.fork = fork
mod.launch(json.loads(sys.argv[2]))
'''


def _domains_available() -> bool:
    if not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open") or not hasattr(os, "unshare"):
        return False
    try:
        domain = helper_domain._KernelDomain.materialize(
            epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    except AuthorityRefusedError:
        return False
    domain.dispose()
    return True


pytestmark = pytest.mark.skipif(not _domains_available(), reason="needs user/PID namespaces and pidfds")


@pytest.fixture
def seam(tmp_path: Path) -> Path:
    path = tmp_path / "seam_launcher.py"
    path.write_text(_SEAM.format(init=str(_INIT)))
    return path


def _children() -> Set[int]:
    """The test process's direct children, running or exited and not yet reaped."""
    parent, children = os.getpid(), set()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            stat = Path("/proc", name, "stat").read_bytes()
        except OSError:
            continue  # ended and was reaped while this ran
        if int(stat[stat.rindex(b")") + 2:].split()[1]) == parent:
            children.add(int(name))
    return children


@pytest.fixture
def subreaper() -> Iterator[None]:
    """Orphans of this test reparent to the test process, which reaps them - and only them. The process is
    pytest's: a child another test left unwaited is still its child, and its exit status is not this test's."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    _FOREIGN.clear()
    _FOREIGN.update(_children())
    try:
        yield
    finally:
        libc.prctl(_PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)


def _reap(expected: int, timeout: float = 10.0) -> List[int]:
    """Exit statuses of ``expected`` children that became this process's during the test."""
    statuses: List[int] = []
    deadline = time.monotonic() + timeout
    while len(statuses) < expected and time.monotonic() < deadline:
        for child in sorted(_children() - _FOREIGN):
            try:
                pid, status = os.waitpid(child, os.WNOHANG)
            except ChildProcessError:
                continue
            if pid:
                statuses.append(os.waitstatus_to_exitcode(status))
        if len(statuses) < expected:
            time.sleep(0.01)
    return statuses


def _this_task() -> Dict[str, int]:
    """The calling thread's ``pid``, ``tid`` and start time: the creator a launch spec names."""
    pid, tid = os.getpid(), threading.get_native_id()
    raw = Path(f"/proc/{pid}/task/{tid}/stat").read_bytes()
    return {"pid": pid, "tid": tid, "starttime": int(raw[raw.rindex(b")") + 2:].split()[19])}


def _lifecycle() -> helper_domain.HelperDomainLifecycle:
    contract = helper_domain.HelperContract("test-python", "/usr/bin/python3", lambda argv: None)
    supervisor = helper_domain.HelperDomainSupervisor({"test-python": contract})
    return helper_domain.HelperDomainLifecycle(supervisor, grant_id=uuid.uuid4().hex, request_id="init-binding",
                                               issuer_instance_id="test", worker_instance_id=None, display=":197")


def _run_python(lifecycle: helper_domain.HelperDomainLifecycle) -> None:
    lifecycle.run("test-python", ["/usr/bin/python3", "-I", "-S", "-c", "pass"], origin=helper_domain.ORIGIN_SESSION,
                  timeout=5, on_release=lambda: None)


def test_an_init_whose_launcher_ended_before_the_arm_announces_no_domain(seam: Path, subreaper: None) -> None:
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    # This thread creates the launcher, so the spec names it as the creator the launcher verifies after arming.
    spec: Dict[str, Any] = {"socket_fd": child.fileno(), "supervisor_pid": os.getpid(), "uid": os.getuid(),
                            "gid": os.getgid(), "mask": [], "epoch": uuid.uuid4().hex,
                            "creator": _this_task()}
    launcher = subprocess.Popen(
        [sys.executable, "-I", "-S", "-B", str(seam), "launch", json.dumps(spec)],
        pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, cwd="/", env={}, start_new_session=True)
    child.close()
    try:
        assert launcher.wait(timeout=20) == -signal.SIGKILL
        parent.settimeout(10)
        data, fds, _flags, _address = socket.recv_fds(parent, 65536, 4)
        for fd in fds:  # a predecessor's init sends ``ready`` with its pidfd: end it, then fail below
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            select.select([fd], [], [], 5)
            os.close(fd)
        message = json.loads(data.decode("utf-8"))
        assert message["op"] == "error" and message["stage"] == "launcher_gone", message
        assert not fds
        assert parent.recv(16) == b""  # the init is gone: nothing holds the domain end
        assert _reap(1) == [init_program.EXIT_CREATOR_GONE]
    finally:
        parent.close()


def test_the_supervisor_refuses_that_domain_and_nothing_of_it_is_left(
        seam: Path, subreaper: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helper_domain, "_INIT_SCRIPT", seam)
    with pytest.raises(AuthorityRefusedError) as refused:
        helper_domain._KernelDomain.materialize(epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    assert refused.value.code == helper_domain._authority.HELPER_DOMAIN_UNAVAILABLE
    assert "launcher_gone" in str(refused.value)
    assert _reap(1) == [init_program.EXIT_CREATOR_GONE]


def test_a_live_launcher_still_gets_its_domain() -> None:
    domain = helper_domain._KernelDomain.materialize(
        epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    evidence = domain.dispose()
    assert evidence["init_exit_observed"] is True


def test_an_interpreter_without_the_global_lock_gets_no_helper_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "_is_gil_enabled", lambda: False, raising=False)
    with pytest.raises(AuthorityRefusedError) as refused:
        helper_domain._KernelDomain.materialize(epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    assert refused.value.code == helper_domain._authority.HELPER_DOMAIN_UNAVAILABLE
    assert "global interpreter lock" in str(refused.value)


@pytest.mark.real_helper_domain
def test_a_lifecycle_whose_init_ended_before_ready_is_never_certified_confirmed(
        seam: Path, subreaper: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """The init existed, refused and ended before the supervisor ever pinned it: nothing witnessed its end, so its
    lifecycle's certificate is ``unproven`` - never ``confirmed`` with ``materialized: false``."""
    monkeypatch.setattr(helper_domain, "_INIT_SCRIPT", seam)
    lifecycle = _lifecycle()
    with pytest.raises(AuthorityRefusedError) as refused:
        _run_python(lifecycle)
    assert "launcher_gone" in str(refused.value)
    assert _reap(1) == [init_program.EXIT_CREATOR_GONE]
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["materialized"] is False
    assert certificate["status"] == helper_domain.UNPROVEN, certificate
    assert any("no pinned init pidfd witnessed its end" in reason for reason in certificate["reasons"]), certificate
    assert helper_domain.receipt_certificate(certificate) == certificate  # the operation's receipt carries it


@pytest.mark.real_helper_domain
def test_a_launcher_that_refused_before_forking_an_init_leaves_nothing_unwitnessed(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The launcher's own refusal precedes any process of a domain: its lifecycle stays ``confirmed``."""
    monkeypatch.setattr(helper_domain, "_runtime_masks", lambda: [str(tmp_path / "no-such-directory")])
    lifecycle = _lifecycle()
    with pytest.raises(AuthorityRefusedError) as refused:
        _run_python(lifecycle)
    assert "mask " in str(refused.value)
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED and certificate["materialized"] is False, certificate
    assert helper_domain.receipt_certificate(certificate) is None
