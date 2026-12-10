"""Host and interpreter admission of a kernel execution domain.

Every kernel execution domain this distribution creates - a worker sandbox of any launch class, its keeper, a
helper domain - is admitted here before any process of it exists.  Admission is a property of *creating a
domain*, not of a runtime's configuration: the command builder, the launch functions and the helper-domain
factory all ask, whatever a constructor was told.

What is verified, and how:

* **The interpreter**: CPython, a build with the global interpreter lock, the lock enabled.  A
  free-threaded build refuses even when it was started with the lock re-enabled.
* **Python bindings** the owner itself calls: ``os.pidfd_open``, ``signal.pidfd_send_signal``, ``os.unshare``.
  A missing binding is reported as a missing binding; the kernel was not asked.
* **Kernel operations, by performing them**: a short-lived probe process (``_host_probe.py``) creates the
  namespaces a launcher and bubblewrap create - by ``unshare`` and by ``clone``, the two ways they are asked for -
  writes the identity maps, mounts what a domain mounts (a private propagation, a tmpfs, a read-only overlay, a
  ``proc`` of a new PID namespace) and takes a pidfd inside its namespace.  The owner takes a pidfd to the probe
  and signals through it (``pidfd_send_signal`` with signal 0), finds the probe among the children of the task
  that created it, reads the views of it that a domain is verified through (``NSpid``, its namespace links, the
  pidfd's ``fdinfo``, the system call it waits in) and, after dismissing it, reads its exit status back through
  the pidfd (``PIDFD_INFO_EXIT``).  A restriction that is in force for this process - a seccomp filter, a
  namespace limit, an LSM policy - therefore refuses here, before a launcher exists, and not later inside one.
* **Bubblewrap**: present, executable, neither setuid nor setgid nor carrying file capabilities, knowing
  every option a sandbox command uses (the read-only overlay options among them) - and then *doing it*: a
  canary sandbox, built by the real bubblewrap with a read-only overlay, runs the shell's no-op.

Nothing is cached except two facts that cannot change under a running process: that the kernel has
``PIDFD_INFO_EXIT`` (a positive answer only), and the option list of one bubblewrap binary identity.  A refusal
is never remembered, so a transient failure is not repeated as a verdict.

Attribution: a refusal names the operation that failed and quotes the kernel's error.  When the probe itself
could not run or did not report, the refusal says exactly that - no facility was verified, and none is reported
missing.  Either way no domain is created: there is no degraded mode.

What this cannot do: hold the host still between the verification and the creation.  A restriction that
arrives in that interval still fails closed inside the launcher, as it always did; it is the later refusal, not
this one, that reports it.  The probe is started by the calling thread and sees that thread's seccomp
filters; a lifetime or spawner thread that was restricted on its own, differently from its callers, is not
what is verified.

This module imports nothing outside its package and nothing heavy: ``src.platform.helper_domain`` uses it too.
"""

from __future__ import annotations

import errno
import os
import select
import signal
import stat
import subprocess
import sys
import sysconfig
import threading
import tempfile
import time
from typing import Any, Dict, Iterable, Optional, Sequence, Tuple

__all__ = [
    "EXIT_STATUS_UNREPORTED",
    "HELPER",
    "PROBE_TIMEOUT_S",
    "SYS_READ",
    "WORKER",
    "bubblewrap_refusal",
    "exit_status_reported",
    "helper_refusal",
    "interpreter_refusal",
    "worker_refusal",
]

WORKER = "worker"
HELPER = "helper"

#: The probe's exit status once it has reported and been dismissed (``_host_probe.EXIT_REPORTED``; the probe
#: program is never imported here - it is a program, and this module must import under any interpreter so that
#: an unsupported one is refused by name rather than by an import error).
EXIT_REPORTED = 43

#: How long the probe has to report, and then to end once dismissed.
PROBE_TIMEOUT_S = 10.0

#: How long refused reads of the probe's system call are taken as transient (as for a sandbox init's gate).
SYSCALL_DENIED_S = 0.25

#: How long the probe has to be seen waiting for its dismissal once it has reported.
SYSCALL_SETTLE_S = 2.0

_PROBE_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_host_probe.py")

#: ``read``'s system call number as ``/proc/<pid>/syscall`` prints it, where known.  An interpreter without
#: ``os.uname`` (Windows CPython, whose session imports this module through the Linux backend package) has no
#: number: it stays unknown, never assumed, and admission refuses such an interpreter before anything reads it
#: (by its missing bindings, ``_binding_refusal``; by its platform, ``helper_refusal``).
SYS_READ: Optional[bytes] = ({"x86_64": b"0", "aarch64": b"63"}.get(os.uname().machine)
                             if hasattr(os, "uname") else None)

#: The verification starts its own processes with the real ``Popen``, whatever launcher a caller injected.
_Popen = subprocess.Popen

_UNVERIFIED = "no facility was verified and none is reported missing"

#: What each probe check stands for, in the words of a refusal.
_CHECK_WORDS: Dict[str, str] = {
    "user_namespace": "create a user namespace (unshare(CLONE_NEWUSER))",
    "id_maps": "write the identity maps of a new user namespace (setgroups, uid_map, gid_map)",
    "mount_namespace": "create a mount namespace (unshare(CLONE_NEWNS))",
    "pid_namespace": "create a PID namespace (unshare(CLONE_NEWPID))",
    "mount_propagation": "make the mounts of a new mount namespace private",
    "tmpfs": "mount a tmpfs in a new mount namespace",
    "overlay": "mount a read-only overlay in a new mount namespace (what bubblewrap's --ro-overlay mounts)",
    "pidfd_open": "take a pidfd inside a new user namespace (pidfd_open)",
    "namespace_init": "start the first process of a new PID namespace",
    "proc_mount": "mount the proc of a new PID namespace",
    "sandbox_namespaces": "create a sandbox's user, PID, mount, network, IPC and UTS namespaces (clone)",
    "sandbox_user_namespace": "create a sandbox's user namespace (clone(CLONE_NEWUSER))",
    "sandbox_pid_namespace": "create a sandbox's PID namespace (clone(CLONE_NEWPID))",
    "sandbox_mount_namespace": "create a sandbox's mount namespace (clone(CLONE_NEWNS))",
    "sandbox_network_namespace": "create a sandbox's network namespace (clone(CLONE_NEWNET))",
    "sandbox_ipc_namespace": "create a sandbox's IPC namespace (clone(CLONE_NEWIPC))",
    "sandbox_uts_namespace": "create a sandbox's UTS namespace (clone(CLONE_NEWUTS))",
}

_HELPER_CHECKS = ("user_namespace", "id_maps", "mount_namespace", "pid_namespace", "mount_propagation", "tmpfs",
                  "pidfd_open", "namespace_init")
_WORKER_CHECKS = ("user_namespace", "id_maps", "mount_namespace", "pid_namespace", "mount_propagation", "tmpfs",
                  "overlay", "pidfd_open", "namespace_init", "proc_mount", "sandbox_namespaces")
_SANDBOX_NAMESPACE_CHECKS = tuple(f"sandbox_{name}_namespace"
                                  for name in ("user", "pid", "mount", "network", "ipc", "uts"))

#: The refusal of a kernel that has no ``PIDFD_INFO_EXIT``.
EXIT_STATUS_UNREPORTED = ("this kernel does not report a reaped process's wait status through its pidfd"
                          " (PIDFD_INFO_EXIT), so an envelope daemon's own end could not be told from its launch's")

#: Positive only: a running kernel that reported an exit status through a pidfd once always does.
_EXIT_STATUS_REPORTED = False

#: ``--help`` of one bubblewrap binary identity (device, inode, size, mtime, mode): its option list cannot change
#: without that identity changing.
_BWRAP_HELP: Dict[Tuple[str, int, int, int, int, int], str] = {}


# -- the interpreter ------------------------------------------------------------------------------------

def interpreter_refusal(domain: str = "a sandbox") -> Optional[str]:
    """Why this interpreter may not create ``domain``, or ``None``.

    The custody code of both domain kinds - descriptor custody, lock custody, the lifetime threads - was
    exercised only on CPython with the global interpreter lock, so no domain is created under any other
    interpreter.  A free-threaded *build* refuses even when it was started with the lock re-enabled
    (``PYTHON_GIL=1``): what was exercised is the default build.
    """
    name = sys.implementation.name
    if name != "cpython":
        return (f"this interpreter is {name}, not CPython; {domain} is created only under CPython with the"
                " global interpreter lock")
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        return (f"this is a free-threaded CPython build; {domain} is created only under CPython with the global"
                " interpreter lock")
    enabled = getattr(sys, "_is_gil_enabled", None)
    if enabled is not None and not enabled():
        return (f"the global interpreter lock is disabled; {domain} is created only under CPython with the"
                " global interpreter lock")
    return None


def require_cpython(what: str) -> None:
    """Refuse, at import and by name, to load ``what`` under an interpreter that is not CPython.

    The custody modules bind C-level constituents of CPython when they are imported; under another
    implementation that binding fails with whatever attribute happens to be missing first.  This is the same
    refusal ``interpreter_refusal`` gives, raised where such an import would otherwise break by accident, so
    that nothing of a sandbox can be built and the reason is the interpreter, stated.
    """
    name = sys.implementation.name
    if name != "cpython":
        raise ImportError(f"{what} is not available: this interpreter is {name}, not CPython; a sandbox is"
                          " created only under CPython with the global interpreter lock")


# -- what the owner itself needs ------------------------------------------------------------------------------

def _binding_refusal() -> Optional[str]:
    missing = [name for name, module, attribute in (
        ("os.pidfd_open", os, "pidfd_open"), ("signal.pidfd_send_signal", signal, "pidfd_send_signal"),
        ("os.unshare", os, "unshare")) if not hasattr(module, attribute)]
    if missing:
        return (f"this interpreter has no {', '.join(missing)} (a missing Python binding; the kernel was not"
                " asked), which the owner of a domain needs to pin, end and create it")
    return None


def _task_starttime(pid: int, tid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/task/{tid}/stat", "rb") as handle:
            raw = handle.read()
        return int(raw[raw.rindex(b")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _children_of_task(pid: int, tid: int) -> Optional[Sequence[int]]:
    try:
        with open(f"/proc/{pid}/task/{tid}/children", encoding="ascii") as handle:
            return [int(part) for part in handle.read().split()]
    except (OSError, ValueError):
        return None


def _proc_refusal() -> Optional[str]:
    if not os.path.isdir("/proc/self/fd"):
        return "this host has no /proc/self/fd"
    if _task_starttime(os.getpid(), threading.get_native_id()) is None:
        return "this host does not report a task's start time, so a creator thread cannot be identified"
    if _children_of_task(os.getpid(), threading.get_native_id()) is None:
        return ("this host does not report a task's children, so a launch cannot be proved to be a child of the"
                " task that created it")
    return None


# -- the probe --------------------------------------------------------------------------------------------------

def _probe_failed(why: str) -> str:
    return f"the host-prerequisite probe {why}; {_UNVERIFIED}"


def _parse_report(line: bytes) -> Dict[str, Optional[Tuple[str, str]]]:
    """``{check: None | (errno text, error text)}`` from the probe's report line (see ``_host_probe.py``)."""
    checks: Dict[str, Optional[Tuple[str, str]]] = {}
    for record in line.decode("utf-8", "replace").strip().split("|"):
        name, separator, rest = record.partition(":")
        if not name:
            raise ValueError("an empty record")
        if not separator:
            checks[name] = None
            continue
        number, _, text = rest.partition(":")
        checks[name] = (number, text)
    return checks


def _check_refusal(name: str, result: Tuple[str, str]) -> str:
    words = _CHECK_WORDS.get(name, name)
    number, text = result
    if not number:
        # Not a kernel answer: the probe's own step failed, so the facility is not reported missing.
        return _probe_failed(f"could not verify whether this process may {words} ({text})")
    return f"this host does not let this process {words}: [Errno {number}] {text}"


def _report_refusal(kind: str, checks: Dict[str, Optional[Tuple[str, str]]]) -> Optional[str]:
    expected = _WORKER_CHECKS if kind == WORKER else _HELPER_CHECKS
    for name in expected:
        if name not in checks:
            return _probe_failed(f"reported no result for {name!r}")
        result = checks[name]
        if result is None:
            continue
        if name == "sandbox_namespaces":
            # The combined clone was refused: name the namespaces that are refused on their own.
            alone = [(each, checks[each]) for each in _SANDBOX_NAMESPACE_CHECKS if checks.get(each) is not None]
            if alone:
                return "; ".join(_check_refusal(each, found) for each, found in alone)
        return _check_refusal(name, result)
    return None


def _read_report(stream: Any, deadline: float) -> Tuple[Optional[bytes], str]:
    """The probe's one report line, or ``None`` and why it is not there."""
    fd = stream.fileno()
    data = b""
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, f"did not report within {PROBE_TIMEOUT_S:g}s"
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
        except InterruptedError:
            continue
        if not ready:
            continue
        chunk = os.read(fd, 65536)
        if not chunk:
            return None, "ended without a report"
        data += chunk
    return data.split(b"\n", 1)[0], ""


def _syscall_refusal(pid: int) -> Optional[str]:
    """Why the system call a process waits in cannot be observed (a sandbox init's gate is proved by it)."""
    if SYS_READ is None:
        return (f"the system call a process waits in is not known on {os.uname().machine}, so a sandbox init's"
                " gate could not be observed")
    path = f"/proc/{pid}/syscall"
    deadline = time.monotonic() + SYSCALL_SETTLE_S
    denied_since: Optional[float] = None
    while True:
        try:
            with open(path, "rb") as handle:
                fields = handle.read().split()
        except FileNotFoundError:
            return f"this host's /proc does not publish a process's system call ({path} is absent)"
        except PermissionError as exc:
            now = time.monotonic()
            if denied_since is None:
                denied_since = now
            elif now - denied_since >= SYSCALL_DENIED_S:
                return ("this host refuses to let a process read the system call of a process it created in a new"
                        f" user namespace ({exc.strerror}), so a sandbox init's gate could not be proved")
            fields = []
        except OSError as exc:
            return f"a created process's system call cannot be read ({exc.strerror or exc})"
        else:
            denied_since = None
        if len(fields) >= 2 and fields[0] == SYS_READ and fields[1] == b"0x0":
            return None
        if time.monotonic() >= deadline:
            return _probe_failed("was not seen waiting for its dismissal, so whether a process's system call can"
                                 " be observed was not established")
        time.sleep(0.0005)


def _views_refusal(kind: str, pid: int, pidfd: int) -> Optional[str]:
    """The ``/proc`` views a domain is verified through, read of the probe (a process in a new user namespace)."""
    try:
        with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as handle:
            fdinfo = handle.read()
    except OSError as exc:
        return f"this host does not describe a pidfd (/proc/self/fdinfo: {exc.strerror or exc})"
    if not any(line.split(":", 1)[0] == "Pid" for line in fdinfo.splitlines()):
        return "this host's /proc/self/fdinfo does not report the process a pidfd names (no Pid field)"
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
            status = handle.read()
    except OSError as exc:
        return f"this host does not report a created process's status (/proc/<pid>/status: {exc.strerror or exc})"
    if not any(line.split(":", 1)[0] == "NSpid" for line in status.splitlines()):
        return "this host does not report a process's PID in its own namespace (/proc/<pid>/status has no NSpid)"
    try:
        own_user = os.stat("/proc/self/ns/user")
        theirs_user = os.stat(f"/proc/{pid}/ns/user")
        own_pid = os.stat("/proc/self/ns/pid")
        theirs_pid = os.stat(f"/proc/{pid}/ns/pid_for_children")
    except OSError as exc:
        return (f"this host does not show the namespaces of a process this process created ({exc.filename}:"
                f" {exc.strerror or exc})")
    if (own_user.st_dev, own_user.st_ino) == (theirs_user.st_dev, theirs_user.st_ino):
        return _probe_failed("reported a new user namespace that /proc does not show")
    if (own_pid.st_dev, own_pid.st_ino) == (theirs_pid.st_dev, theirs_pid.st_ino):
        return _probe_failed("reported a new PID namespace that /proc does not show")
    if kind == WORKER:
        return _syscall_refusal(pid)
    return None


def _end_probe(probe: "subprocess.Popen[bytes]") -> None:
    """End and reap the probe and close its pipes; every step is attempted."""
    try:
        if probe.stdin is not None:
            probe.stdin.close()
    except OSError:
        pass
    if probe.poll() is None:
        try:
            probe.kill()
        except OSError:
            pass
    try:
        probe.wait()
    except OSError:
        pass
    try:
        if probe.stdout is not None:
            probe.stdout.close()
    except OSError:
        pass


def _probe(kind: str) -> Optional[str]:
    """Run the probe for ``kind`` and return the first unmet prerequisite, or ``None``.

    The probe is started, examined, dismissed and reaped here; whatever happens, nothing of it is left.
    """
    global _EXIT_STATUS_REPORTED
    refused = interpreter_refusal("a sandbox" if kind == WORKER else "a helper domain")
    if refused is not None:
        return refused  # no process of any kind, a probe included, under a refused interpreter
    from ._sandbox_launcher import exit_status  # a program of this package; imported only once admission got here
    executable = sys.executable
    if not executable:
        return ("this interpreter does not know its own executable, which runs every domain launcher"
                f" (sys.executable is empty); {_UNVERIFIED}")
    if not os.path.isfile(_PROBE_PROGRAM):
        return _probe_failed(f"program is missing ({_PROBE_PROGRAM})")
    tid = threading.get_native_id()
    try:
        probe = _Popen([executable, "-I", "-S", "-B", _PROBE_PROGRAM, kind], stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/", env={})
    except OSError as exc:
        return (f"the interpreter that runs every domain launcher cannot be executed ({executable}:"
                f" {exc.strerror or exc}), so the host-prerequisite probe did not run; {_UNVERIFIED}")
    pidfd: Optional[int] = None
    try:
        try:
            pidfd = os.pidfd_open(probe.pid)
        except OSError as exc:
            return f"this kernel refuses pidfd_open: [Errno {exc.errno}] {exc.strerror}"
        try:
            signal.pidfd_send_signal(pidfd, 0)
        except OSError as exc:
            return f"this kernel refuses pidfd_send_signal: [Errno {exc.errno}] {exc.strerror}"
        line, why = _read_report(probe.stdout, time.monotonic() + PROBE_TIMEOUT_S)
        if line is None:
            _end_probe(probe)
            return _probe_failed(f"{why} (its wait status is {probe.returncode})")
        try:
            checks = _parse_report(line)
        except ValueError as exc:
            return _probe_failed(f"reported something that is not its report ({exc})")
        refused = _report_refusal(kind, checks)
        if refused is not None:
            return refused
        created = _children_of_task(os.getpid(), tid)
        if created is None or probe.pid not in created:
            return ("this host does not list a process among the children of the task that created it"
                    " (/proc/<pid>/task/<tid>/children), so a launch could not be proved to be its creator's")
        refused = _views_refusal(kind, probe.pid, pidfd)
        if refused is not None:
            return refused
        # Dismissal, then the exit status read back through the pidfd of the reaped probe.
        probe.stdin.close()
        try:
            returncode = probe.wait(timeout=PROBE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return _probe_failed(f"did not end within {PROBE_TIMEOUT_S:g}s of its dismissal")
        if returncode != EXIT_REPORTED:
            return _probe_failed(f"ended with wait status {returncode} instead of its own exit {EXIT_REPORTED}")
        if exit_status(pidfd) == EXIT_REPORTED << 8:
            _EXIT_STATUS_REPORTED = True
        elif kind == WORKER:
            return EXIT_STATUS_UNREPORTED
        return None
    finally:
        _end_probe(probe)
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass


# -- admission --------------------------------------------------------------------------------------------------

def worker_refusal() -> Optional[str]:
    """Why no worker sandbox (of any launch class, gated or not) may be created now, or ``None``."""
    return interpreter_refusal("a sandbox") or _binding_refusal() or _proc_refusal() or _probe(WORKER)


def helper_refusal() -> Optional[str]:
    """Why no helper domain may be created now, or ``None``."""
    if not sys.platform.startswith("linux"):
        return "this platform offers no PID-namespace helper domain"
    return interpreter_refusal("a helper domain") or _binding_refusal() or _proc_refusal() or _probe(HELPER)


def exit_status_reported() -> bool:
    """Whether this kernel reports a reaped process's wait status through its pidfd (``PIDFD_INFO_EXIT``).

    ``True`` once a probe has read its own exit status back that way; until then each call verifies again, so
    a probe that could not run is not remembered as a kernel without the facility.
    """
    if not _EXIT_STATUS_REPORTED and interpreter_refusal() is None and _binding_refusal() is None:
        _probe(WORKER)
    return _EXIT_STATUS_REPORTED


# -- bubblewrap -------------------------------------------------------------------------------------------------

def bubblewrap_refusal(path: Optional[str], options: Iterable[str], *, shell: str = "/bin/sh") -> Optional[str]:
    """Why the bubblewrap at ``path`` may not build a sandbox that uses ``options``, or ``None``.

    Only a bubblewrap that works through unprivileged user namespaces builds a sandbox: a setuid or setgid
    installation, or one carrying file capabilities, runs its setup with a privilege nothing here was exercised
    against, and is refused by its file's attributes without being executed.  One that passes, and lists every
    option, is then asked to build a canary sandbox (``_canary_refusal``): ask for it only after the host's own
    facilities were verified (``worker_refusal``).  The interpreter rule is asked here again, first, so that a
    direct call cannot start a canary under an interpreter that is refused.
    """
    # Nothing of bubblewrap is executed - not its option listing, not the canary - under an interpreter that
    # may not create a sandbox, whoever asks and in whatever order.
    refused = interpreter_refusal("a sandbox")
    if refused is not None:
        return refused
    if path is None:
        return "bubblewrap (bwrap) is not on the system tool path"
    try:
        found = os.stat(path)
    except OSError as exc:
        return f"bubblewrap at {path} cannot be examined ({exc.strerror or exc})"
    if found.st_mode & (stat.S_ISUID | stat.S_ISGID):
        return (f"bubblewrap at {path} is installed setuid or setgid; only a bubblewrap that works through"
                " unprivileged user namespaces builds a sandbox")
    try:
        os.getxattr(path, "security.capability")
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            return f"bubblewrap at {path} cannot be examined for file capabilities ({exc.strerror or exc})"
    else:
        return (f"bubblewrap at {path} carries file capabilities; only a bubblewrap that works through"
                " unprivileged user namespaces builds a sandbox")
    if not stat.S_ISREG(found.st_mode) or not os.access(path, os.X_OK):
        return f"bubblewrap at {path} is not an executable file"
    key = (path, found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, found.st_mode)
    text = _BWRAP_HELP.get(key)
    if text is None:
        try:
            listing = _Popen([path, "--help"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, cwd="/", env={})
        except OSError as exc:
            return f"bubblewrap at {path} cannot be executed ({exc.strerror or exc})"
        try:
            output, _ = listing.communicate(timeout=PROBE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            listing.kill()
            listing.communicate()
            return f"bubblewrap at {path} did not list its options within {PROBE_TIMEOUT_S:g}s"
        text = output.decode("utf-8", "replace")
        if listing.returncode != 0:
            return f"bubblewrap at {path} could not list its options (--help ended with status {listing.returncode})"
        _BWRAP_HELP.clear()
        _BWRAP_HELP[key] = text
    known = set(text.replace(",", " ").split())
    missing = [option for option in options if option not in known]
    if missing:
        overlay = " (read-only overlay support)" if any("overlay" in option for option in missing) else ""
        return f"bubblewrap at {path} does not support {', '.join(missing)}{overlay}"
    return _canary_refusal(path, shell)


#: The host trees a canary sandbox imports so that the shell can run in it.
_CANARY_TREES = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32")

#: The canary shell's exit status (its own, not bubblewrap's).
_CANARY_EXIT = 43


def _canary_refusal(path: str, shell: str) -> Optional[str]:
    """Why this bubblewrap cannot actually build a sandbox here, or ``None``: it is asked to build one.

    The canary is the real bubblewrap with the fixed part of every sandbox command - the same namespaces, an
    empty root, ``/proc``, ``/dev``, no capability - a read-only overlay of two empty directories, and the host's
    system trees read-only; its program is the shell, which exits ``_CANARY_EXIT`` when it sees the overlay.
    It runs after the host's namespaces and mounts were verified one by one, so a refusal here is bubblewrap's
    own: what it printed is quoted.  It is not a worker sandbox: it has no slot, no lifetime lock, no gate, no
    network, nothing writable outside its own tmpfs, and it runs nothing a caller named.
    """
    try:
        scratch = tempfile.mkdtemp(prefix="vtcu-canary-")
    except OSError as exc:
        return (f"bubblewrap at {path} could not be tried: no scratch directory for its canary sandbox"
                f" ({exc.strerror or exc}); {_UNVERIFIED}")
    layers = [os.path.join(scratch, name) for name in ("a", "b")]
    try:
        for layer in layers:
            os.mkdir(layer)
        argv = [path, "--die-with-parent", "--new-session",
                "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
                "--cap-drop", "ALL", "--tmpfs", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/dev/shm",
                "--tmpfs", "/tmp", "--tmpfs", "/run", "--dir", "/sys"]
        for tree in _CANARY_TREES:
            if os.path.islink(tree):
                argv += ["--symlink", os.readlink(tree), tree]
            elif os.path.isdir(tree):
                argv += ["--ro-bind", tree, tree]
        argv += ["--overlay-src", layers[0], "--overlay-src", layers[1], "--ro-overlay", "/run/overlay",
                 "--remount-ro", "/run", "--chdir", "/",
                 "--", shell, "-c", f"test -d /run/overlay && exit {_CANARY_EXIT}"]
        try:
            canary = _Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            cwd="/", env={})
        except OSError as exc:
            return f"bubblewrap at {path} cannot be executed ({exc.strerror or exc})"
        try:
            _, complaint = canary.communicate(timeout=PROBE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            canary.kill()
            canary.communicate()
            return f"bubblewrap at {path} did not finish building a canary sandbox within {PROBE_TIMEOUT_S:g}s"
        except BaseException:
            canary.kill()
            canary.wait()
            raise
        if canary.returncode != _CANARY_EXIT:
            said = " ".join(complaint.decode("utf-8", "replace").split())[-300:]
            return (f"bubblewrap at {path} cannot build a sandbox with a read-only overlay on this host: its canary"
                    f" sandbox ended with status {canary.returncode}" + (f" ({said})" if said else ""))
        return None
    finally:
        for directory in (*layers, scratch):
            try:
                os.rmdir(directory)
            except OSError:
                pass
