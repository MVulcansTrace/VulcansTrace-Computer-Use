"""Host admission: every facility a domain needs is exercised before a process of the domain exists.

Four things these tests hold shut:

* a namespace the host denies was found out only by the launcher, after it had been created;
* a helper domain was created without the call that ends it, and then could not be disposed of;
* a probe that could not run its program was reported as a kernel without ``PIDFD_INFO_EXIT``;
* the launch functions themselves admitted nothing, so a command built elsewhere ran regardless.

Real restrictions are real: a seccomp filter installed in a process of its own
(``host_restriction_child``).  A SIMULATION says so in its name or docstring.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from src.platform import helper_domain
from src.platform.contracts import AuthorityRefusedError
from src.workers import _sandbox_launcher, host_admission, sandbox_birth
from src.workers import runtime as runtime_module
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import RUNTIME_IDENTITY, WorkerRuntime
from src.workers.sandbox_birth import LifetimeUnavailable, SandboxUnattested, bound_popen, run_gated
from tests.workers import host_restriction_child

_BWRAP = shutil.which("bwrap", path="/usr/bin:/bin")
_REPOSITORY = Path(__file__).resolve().parents[2]

needs_host = pytest.mark.skipif(
    _BWRAP is None or sandbox_birth.unsupported() is not None,
    reason="needs bwrap and every sandbox-birth facility",
)


@pytest.fixture
def pool() -> Iterator[Path]:
    root = Path(tempfile.mkdtemp(prefix="vt-a-", dir="/var/tmp"))
    try:
        yield root / "p"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _spec(pool: Path, display: str = ":195") -> WorkerSpec:
    root = pool / "slot-a"
    roots = {key: str(root / key) for key in REQUIRED_XDG_ROOTS}
    for path in roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    (root / "artifacts").mkdir(parents=True, exist_ok=True)
    return WorkerSpec(
        slot_id="slot-a", runtime=RUNTIME_IDENTITY, display=display, bus_address="supervisor-held",
        xdg_roots=roots, app_identity="host-admission", fixture_set="", clipboard="x11-display",
        artifact_root=str(root / "artifacts"), policy_context="policy-default",
    )


def _children() -> List[int]:
    return sorted(int(part) for task in Path("/proc/self/task").iterdir()
                  for part in (task / "children").read_text().split())


def _probe_stand_in(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, body: str) -> None:
    """SIMULATION: the probe program is replaced by ``body`` (the kernel is not touched)."""
    program = tmp_path / "probe.py"
    program.write_text(body)
    monkeypatch.setattr(host_admission, "_PROBE_PROGRAM", str(program))


_REPORT_THEN_WAIT = "import os\nos.write(1, {report!r})\nos.read(0, 1)\nos._exit(43)\n"


# -- the probe itself ------------------------------------------------------------------------------------------

@needs_host
def test_the_probe_leaves_no_process_and_no_descriptor() -> None:
    children, descriptors = _children(), len(os.listdir("/proc/self/fd"))
    for _ in range(3):
        assert host_admission.worker_refusal() is None
        assert host_admission.helper_refusal() is None
    assert _children() == children
    assert len(os.listdir("/proc/self/fd")) == descriptors


@needs_host
def test_a_probe_that_cannot_run_is_not_a_missing_kernel_facility(monkeypatch: pytest.MonkeyPatch,
                                                                   tmp_path: Path) -> None:
    """The first candidate reported ``PIDFD_INFO_EXIT`` absent when its probe's program could not be executed,
    and remembered that for the life of the process."""
    monkeypatch.setattr(host_admission, "_EXIT_STATUS_REPORTED", False)
    monkeypatch.setattr(host_admission, "_PROBE_PROGRAM", str(tmp_path / "absent.py"))
    detail = sandbox_birth.unsupported()
    assert detail is not None and "probe program is missing" in detail and "none is reported missing" in detail
    assert "PIDFD_INFO_EXIT" not in detail
    assert sandbox_birth.exit_status_observable() is False
    monkeypatch.undo()
    monkeypatch.setattr(host_admission, "_EXIT_STATUS_REPORTED", False)
    # Nothing was remembered: the same process verifies again and finds the facility.
    assert sandbox_birth.unsupported() is None
    assert sandbox_birth.exit_status_observable() is True


@needs_host
@pytest.mark.parametrize("body, said", [
    ("import os\nos._exit(3)\n", "ended without a report (its wait status is 3)"),
    ("import os\nos.write(1, b'user_namespace\\n')\nos.read(0, 1)\nos._exit(43)\n", "reported no result for 'id_maps'"),
    ("import os\nos.write(1, b'user_namespace::RuntimeError: boom\\n')\nos.read(0, 1)\nos._exit(43)\n",
     "could not verify whether this process may create a user namespace"),
], ids=["dies", "incomplete", "own-failure"])
def test_a_probe_failure_is_reported_as_a_probe_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                         body: str, said: str) -> None:
    _probe_stand_in(monkeypatch, tmp_path, body)
    for refusal in (host_admission.worker_refusal(), host_admission.helper_refusal()):
        assert refusal is not None and said in refusal
        assert refusal.startswith("the host-prerequisite probe") and "none is reported missing" in refusal


@needs_host
def test_a_refused_kernel_operation_is_named_with_its_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    passed = ("user_namespace|id_maps|mount_namespace|pid_namespace|mount_propagation|tmpfs|overlay|pidfd_open"
              "|namespace_init|proc_mount")
    refused = "|sandbox_namespaces:1:Operation not permitted|sandbox_network_namespace:1:Operation not permitted"
    _probe_stand_in(monkeypatch, tmp_path, _REPORT_THEN_WAIT.format(report=(passed + refused + "\n").encode()))
    detail = host_admission.worker_refusal()
    assert detail == ("this host does not let this process create a sandbox's network namespace"
                      " (clone(CLONE_NEWNET)): [Errno 1] Operation not permitted")


@needs_host
def test_a_kernel_without_the_exit_status_refuses_workers_and_only_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    """SIMULATION of a kernel before 6.15: the pidfd ioctl answers nothing."""
    monkeypatch.setattr(host_admission, "_EXIT_STATUS_REPORTED", False)
    monkeypatch.setattr(_sandbox_launcher, "exit_status", lambda _pidfd: None)
    assert host_admission.worker_refusal() == host_admission.EXIT_STATUS_UNREPORTED
    assert "PIDFD_INFO_EXIT" in (sandbox_birth.unsupported() or "")
    assert host_admission.helper_refusal() is None


# -- real restrictions -----------------------------------------------------------------------------------------

@needs_host
@pytest.mark.skipif(os.uname().machine != "x86_64", reason="the seccomp filter is written for x86_64")
@pytest.mark.parametrize("restriction", sorted(host_restriction_child.RESTRICTIONS))
def test_a_real_restriction_refuses_before_any_domain_process(restriction: str, pool: Path) -> None:
    """A seccomp filter denies one operation to a process of its own; no launcher, bubblewrap or helper-domain
    launcher is ever created for a domain that needs it, whatever the worker's configuration."""
    _rules, worker_names, helper_names = host_restriction_child.RESTRICTIONS[restriction]
    environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(_REPOSITORY), "PYTHONDONTWRITEBYTECODE": "1",
                   "HOME": os.environ.get("HOME", "/")}
    done = subprocess.run(
        [sys.executable, str(Path(host_restriction_child.__file__)), restriction, str(pool)],
        env=environment, cwd="/", capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    report: Dict[str, Any] = json.loads(done.stdout)
    assert report["before"] == {"worker": None, "helper": None}
    assert worker_names in report["after"]["worker"]
    for configuration in ("default", "birth_gate_false", "injected_runner"):
        outcome = report[configuration]
        assert worker_names in outcome["refused"] and "no sandbox is built" in outcome["refused"]
        assert outcome["gates"] == 0 and outcome["stop_clean"] is True
    if helper_names is None:
        # A helper domain does not need the denied operation: it is created, and ends witnessed.
        assert report["helper"] == {"materialized": True, "init_exit_observed": True}
        assert [argv for argv in report["domain_spawns"] if "_helper_domain_init.py" not in " ".join(argv)] == []
    else:
        assert helper_names in report["helper"]["refused"]
        assert report["helper"]["code"] == "helper_domain_unavailable"
        assert report["domain_spawns"] == []
    assert report["children_left"] == []


# -- the helper domain -----------------------------------------------------------------------------------------

@needs_host
def test_no_helper_domain_is_created_without_the_call_that_ends_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """SIMULATION of a missing Python binding (the kernel still has the call).  The first candidate created
    the domain and then failed to dispose of it, its init still alive."""
    created: List[Any] = []
    real = subprocess.Popen

    def recording(*args: Any, **kwargs: Any) -> Any:
        created.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", recording)
    monkeypatch.delattr(signal, "pidfd_send_signal")
    with pytest.raises(AuthorityRefusedError) as refused:
        helper_domain._KernelDomain.materialize(epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    assert refused.value.code == "helper_domain_unavailable"
    assert "signal.pidfd_send_signal" in str(refused.value) and "missing Python binding" in str(refused.value)
    assert created == []


@needs_host
@pytest.mark.parametrize("absent", ["free-threaded", "probe"])
def test_a_refused_helper_domain_creates_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                 absent: str) -> None:
    created: List[Any] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: created.append(args[0]))
    children = _children()
    if absent == "probe":
        monkeypatch.setattr(host_admission, "_PROBE_PROGRAM", str(tmp_path / "absent.py"))
    else:
        import sysconfig
        real = sysconfig.get_config_var
        monkeypatch.setattr(sysconfig, "get_config_var",
                            lambda name: 1 if name == "Py_GIL_DISABLED" else real(name))
    with pytest.raises(AuthorityRefusedError) as refused:
        helper_domain._KernelDomain.materialize(epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    assert absent in str(refused.value)
    assert created == [] and _children() == children


# -- the launch functions --------------------------------------------------------------------------------------

def _free_threaded(monkeypatch: pytest.MonkeyPatch) -> str:
    import sysconfig
    real = sysconfig.get_config_var
    monkeypatch.setattr(sysconfig, "get_config_var", lambda name: 1 if name == "Py_GIL_DISABLED" else real(name))
    return "free-threaded"


def _no_exit_status(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(sandbox_birth, "exit_status_observable", lambda: False)
    return "PIDFD_INFO_EXIT"


@needs_host
@pytest.mark.parametrize("absence", [_free_threaded, _no_exit_status], ids=lambda fn: fn.__name__.lstrip("_"))
def test_the_launch_functions_admit_before_they_create(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                       absence) -> None:
    """A command that never went through a runtime - a hand-built argv - is admitted where it would be created.
    The first candidate ran both of these under a free-threaded interpreter."""
    named = absence(monkeypatch)
    marker = tmp_path / "ran"
    argv = ["/bin/sh", "-c", 'echo ran > "$1"', "sh", str(marker)]
    with pytest.raises(SandboxUnattested) as unattested:
        run_gated(argv, env={"PATH": "/usr/bin:/bin"}, timeout=30.0)
    assert named in str(unattested.value) and "nothing was launched" in str(unattested.value)
    with pytest.raises(LifetimeUnavailable) as unavailable:
        bound_popen(argv, env={"PATH": "/usr/bin:/bin"})
    assert named in str(unavailable.value) and "no keeper is created" in str(unavailable.value)
    assert not marker.exists()


# -- bubblewrap ------------------------------------------------------------------------------------------------

@pytest.mark.skipif(_BWRAP is None, reason="needs bwrap")
def test_this_bubblewrap_knows_every_option_a_sandbox_command_uses() -> None:
    assert host_admission.bubblewrap_refusal(_BWRAP, runtime_module._BWRAP_OPTIONS) is None
    assert "--overlay-src" in runtime_module._BWRAP_OPTIONS and "--ro-overlay" in runtime_module._BWRAP_OPTIONS


@needs_host
def test_every_option_of_a_real_command_is_one_the_admission_checks(pool: Path) -> None:
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    command = runtime._sandbox_command(["Xvfb", ":195"], x11_server=True, daemon=True, launch_class="M7")
    try:
        argv = list(command)
        options = {part for part in argv[1:argv.index("--")] if part.startswith("--")}
        assert options <= set(runtime_module._BWRAP_OPTIONS)
    finally:
        command.close()
    assert runtime.stop().clean


@needs_host
def test_a_refused_interpreter_starts_no_probe_and_no_canary(monkeypatch: pytest.MonkeyPatch) -> None:
    """The admission's own processes are not started either: a canary is a bubblewrap sandbox, and a direct call
    of the bubblewrap question must not be a way to build one under an interpreter that is refused."""
    started: List[Any] = []
    monkeypatch.setattr(host_admission, "_Popen", lambda *args, **kwargs: started.append(args[0]))
    monkeypatch.setattr(host_admission, "_EXIT_STATUS_REPORTED", False)
    named = _free_threaded(monkeypatch)
    assert named in (host_admission.worker_refusal() or "")
    assert named in (host_admission.helper_refusal() or "")
    assert named in (host_admission._probe(host_admission.WORKER) or "")
    assert named in (host_admission._probe(host_admission.HELPER) or "")
    assert named in (runtime_module._bwrap_refusal() or "")
    assert host_admission.exit_status_reported() is False
    assert started == []


@pytest.mark.skipif(_BWRAP is None, reason="needs bwrap")
def test_a_bubblewrap_without_the_overlay_options_is_refused(monkeypatch: pytest.MonkeyPatch,
                                                             tmp_path: Path) -> None:
    """SIMULATION of an older bubblewrap: a wrapper whose ``--help`` lists no overlay option."""
    wrapper = tmp_path / "bwrap"
    wrapper.write_text(f"#!/bin/sh\n{_BWRAP} --help 2>&1 | grep -v overlay\n")
    wrapper.chmod(0o755)
    monkeypatch.setattr(runtime_module, "_SYSTEM_TOOL_PATH", f"{tmp_path}:/usr/bin:/bin")
    detail = runtime_module._bwrap_refusal()
    assert detail == (f"bubblewrap at {wrapper} does not support --overlay-src, --ro-overlay"
                      " (read-only overlay support)")


@pytest.mark.skipif(_BWRAP is None, reason="needs bwrap")
def test_a_bubblewrap_that_is_absent_unusable_or_privileged_is_refused(monkeypatch: pytest.MonkeyPatch,
                                                                        tmp_path: Path) -> None:
    options = runtime_module._BWRAP_OPTIONS
    assert "not on the system tool path" in host_admission.bubblewrap_refusal(None, options)
    copy = tmp_path / "bwrap"
    shutil.copy2(_BWRAP, copy)
    copy.chmod(0o644)
    assert "is not an executable file" in host_admission.bubblewrap_refusal(str(copy), options)
    copy.chmod(0o755)
    assert host_admission.bubblewrap_refusal(str(copy), options) is None
    # SIMULATION: file capabilities cannot be set without privilege, so the attribute read is modelled.
    monkeypatch.setattr(os, "getxattr", lambda path, name: b"\x01")
    assert "carries file capabilities" in host_admission.bubblewrap_refusal(str(copy), options)


# -- the hold shell inside the sandbox a command builds ---------------------------------------------------------

@needs_host
def test_the_hold_shell_is_looked_for_in_the_sandbox_a_command_builds(pool: Path) -> None:
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    command = runtime._sandbox_command(["Xvfb", ":195"], x11_server=True, daemon=True, launch_class="M7")
    try:
        argv = list(command)
        assert sandbox_birth.held_daemon_plan_refusal(argv) is None
        # The same command without the tree its shell lives in: an instrument-stripped plan.
        shell_directory = os.path.dirname(os.path.realpath("/bin/sh"))
        stripped: List[str] = []
        index = 0
        while index < len(argv):
            if (argv[index] == "--overlay-src" and argv[index + 2] == "--overlay-src"
                    and argv[index + 3] == shell_directory):
                index += 6
                continue
            stripped.append(argv[index])
            index += 1
        assert stripped != argv
        assert "has no executable /bin/sh" in (sandbox_birth.held_daemon_plan_refusal(stripped) or "")
    finally:
        command.close()
    assert runtime.stop().clean


@needs_host
def test_a_daemon_is_not_started_when_its_sandbox_would_not_hold_its_shell(pool: Path, tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """The host has the shell (so the host check passes) but the sandbox the daemon's command builds does not:
    the envelope refuses before a gate, a keeper or a launcher of any daemon exists."""
    if shutil.which("Xvfb") is None or shutil.which("dbus-daemon") is None:
        pytest.skip("needs Xvfb and dbus-daemon")
    shell = tmp_path / "sh"
    shutil.copy2(os.path.realpath("/bin/sh"), shell)
    monkeypatch.setattr(sandbox_birth, "_HOLD_SHELL", str(shell))
    assert sandbox_birth._hold_shell_missing() is None
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    receipt = runtime.start()
    assert not receipt.ready
    assert f"has no executable {shell}" in receipt.detail and "no sandbox is built" in receipt.detail
    assert not any(gate.held for gate in runtime._gates)
    monkeypatch.undo()
    assert runtime.stop().clean


# -- where POSIX is absent --------------------------------------------------------------------

_SOURCE_ROOT = str(Path(host_admission.__file__).resolve().parents[2])


def _without_os_uname(body: str) -> "subprocess.CompletedProcess[str]":
    """SIMULATION of Windows CPython's ``os``: ``body`` runs in an interpreter of its own that has no ``os.uname``."""
    prelude = f"import os, signal, sys\ndel os.uname\nsys.path.insert(0, {_SOURCE_ROOT!r})\n"
    return subprocess.run([sys.executable, "-c", prelude + body], capture_output=True, text=True, timeout=300,
                          cwd="/")


def test_the_windows_session_imports_without_os_uname() -> None:
    """The Windows companion is this package under Windows CPython, whose ``os`` has no ``uname``, and its session
    imports this module through the Linux backend package (``session_observe`` -> ``backends.linux`` ->
    ``platform.helper_domain``).  Earlier the read number was taken from ``os.uname()``
    as the module was imported, so every Windows child ended there, before its ready frame."""
    done = _without_os_uname("import src.session\nfrom src.workers import host_admission\n"
                             "print('SYS_READ', host_admission.SYS_READ)\n")
    assert done.returncode == 0, done.stderr[-3000:]
    assert done.stdout.splitlines()[-1] == "SYS_READ None"


def test_an_interpreter_without_posix_is_refused_by_name_and_starts_nothing() -> None:
    """What the import no longer needs, admission still requires: without the bindings a domain's owner calls no
    sandbox is admitted, and off Linux no helper domain is - by name, before a probe or any other process."""
    done = _without_os_uname(
        "for module, name in ((os, 'pidfd_open'), (os, 'unshare'), (signal, 'pidfd_send_signal')):\n"
        "    delattr(module, name)\n"
        "from src.workers import host_admission\n"
        "import subprocess\n"
        "def started(*_args, **_kwargs):\n"
        "    raise AssertionError('a process was started')\n"
        "host_admission._Popen = subprocess.Popen = started\n"
        "print(host_admission.worker_refusal())\n"
        "print(host_admission.exit_status_reported())\n"
        "sys.platform = 'win32'\n"
        "print(host_admission.helper_refusal())\n")
    assert done.returncode == 0, done.stderr[-3000:]
    worker, reported, helper = done.stdout.splitlines()[-3:]
    assert worker.startswith("this interpreter has no os.pidfd_open, signal.pidfd_send_signal, os.unshare"
                             " (a missing Python binding; the kernel was not asked)")
    assert reported == "False"
    assert helper == "this platform offers no PID-namespace helper domain"


def test_the_read_number_is_the_one_this_kernel_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Linux the guard changes nothing: the number is the architecture's, and a process blocked reading its
    standard input is seen in exactly that call.  Unknown, it proves nothing and says so."""
    assert host_admission.SYS_READ == {"x86_64": b"0", "aarch64": b"63"}.get(os.uname().machine)
    waiting = subprocess.Popen([sys.executable, "-I", "-S", "-c", "import os\nos.read(0, 1)\n"],
                               stdin=subprocess.PIPE)
    try:
        if host_admission.SYS_READ is not None:
            assert host_admission._syscall_refusal(waiting.pid) is None
        monkeypatch.setattr(host_admission, "SYS_READ", None)  # SIMULATION: an architecture without a known number
        refusal = host_admission._syscall_refusal(waiting.pid)
        assert refusal is not None and "the system call a process waits in is not known on" in refusal
    finally:
        waiting.stdin.close()
        waiting.wait(timeout=10)


@needs_host
def test_an_unknown_read_number_admits_no_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """SIMULATION of an architecture without a known number - the value the guard yields where ``os.uname`` is
    absent: every kernel operation the probe performs succeeds, and still no sandbox is admitted (its init's gate
    could not be observed), and nothing of the probe is left."""
    children = _children()
    monkeypatch.setattr(host_admission, "SYS_READ", None)
    refusal = host_admission.worker_refusal()
    assert refusal is not None and "the system call a process waits in is not known on" in refusal
    assert sandbox_birth.unsupported() == refusal
    assert _children() == children
