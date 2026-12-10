"""The host-prerequisite probe: a short-lived process that does what a domain's first processes would do.

Standalone, like ``_sandbox_launcher.py``: standard library only, run with ``-I -S -B``, so it imports nothing
from the package and nothing from the caller's environment.  ``host_admission`` starts it *before* any process
of a kernel execution domain exists and reads its report; it is a verification instrument, never a member of a
domain - it runs no program, holds no slot, gate or domain descriptor, and ends when its stdin closes.

    _host_probe.py {worker|helper}

What it exercises, in the order a launcher would need them, each under its own name so that a refusal names
the operation that failed and the error the kernel gave:

``user_namespace``      ``unshare(CLONE_NEWUSER)``
``id_maps``             writing ``setgroups``, ``uid_map`` and ``gid_map`` of the new user namespace
``mount_namespace``     ``unshare(CLONE_NEWNS)``
``pid_namespace``       ``unshare(CLONE_NEWPID)``
``mount_propagation``   making ``/`` recursively private
``tmpfs``               mounting a tmpfs (a helper domain's masks; the scratch the overlay check uses)
``overlay``             (worker) a read-only overlay of two lower directories - what ``--ro-overlay`` mounts
``pidfd_open``          a pidfd to itself, as a launcher takes before it forks its init
``namespace_init``      forking the first process of the new PID namespace, which must be its PID 1
``proc_mount``          (worker) that init mounting a ``proc`` of its namespace
``sandbox_namespaces``  (worker) that init creating, with one ``clone``, the user, PID, mount, network, IPC and
                        UTS namespaces bubblewrap creates; when the combined call is refused each namespace is
                        tried alone and the refused ones are reported as ``sandbox_<name>_namespace``

The report is one line on stdout, one ``|``-separated record per check that was reached: ``name`` for a check
that passed, ``name:<errno>:<error text>`` for an operation the kernel refused, ``name::<text>`` for a step of
the probe itself that failed (not a kernel answer).  A check that was not reached is absent, never reported as
passed.  The probe then waits for its stdin to close and exits ``EXIT_REPORTED``, a status the caller reads back
through the probe's pidfd (``PIDFD_INFO_EXIT``).

It imports as little as it can (no ``json``, no ``typing``): it runs before every domain creation.
"""

from __future__ import annotations

import ctypes
import os
import signal
import sys

#: The probe's exit status once it has reported and been dismissed (distinct from every failure of its own).
EXIT_REPORTED = 43

_PR_SET_PDEATHSIG = 1
_MS_RDONLY, _MS_NOSUID, _MS_NODEV, _MS_NOEXEC = 0x1, 0x2, 0x4, 0x8
_MS_REC, _MS_PRIVATE = 0x4000, 0x40000
_SYS_CLONE = {"x86_64": 56, "aarch64": 220}.get(os.uname().machine)
_SANDBOX_NAMESPACES = (
    ("user", os.CLONE_NEWUSER), ("pid", os.CLONE_NEWPID), ("mount", os.CLONE_NEWNS),
    ("network", os.CLONE_NEWNET), ("ipc", os.CLONE_NEWIPC), ("uts", os.CLONE_NEWUTS),
)
_SCRATCH_PARENTS = ("/tmp", "/var/tmp", "/run", "/mnt")

_libc = ctypes.CDLL(None, use_errno=True)


def _mount(source, target: str, fstype, flags: int, data) -> None:
    result = _libc.mount(
        source.encode() if source is not None else None, target.encode(),
        fstype.encode() if fstype is not None else None, ctypes.c_ulong(flags),
        data.encode() if data is not None else None)
    if result != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def _write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)


def _clone_and_reap(flags: int) -> None:
    """One raw ``clone`` with ``flags`` (bubblewrap's way of creating its namespaces); the child exits at once."""
    if _SYS_CLONE is None:
        raise OSError(0, f"the clone system call number is not known on {os.uname().machine}")
    pid = _libc.syscall(_SYS_CLONE, ctypes.c_ulong(flags | signal.SIGCHLD), None, None, None, None)
    if pid == 0:
        os._exit(0)
    if pid < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    _pid, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        raise OSError(0, f"the cloned process ended with wait status {status}")


def _record(name: str, number, text: str) -> str:
    text = " ".join(str(text).replace("|", "/").split())
    return f"{name}:{number if number else ''}:{text}"


class _Checks:
    def __init__(self) -> None:
        self.records = []

    def run(self, name: str, operation) -> bool:
        try:
            operation()
        except OSError as exc:
            self.records.append(_record(name, exc.errno, exc.strerror or str(exc)))
            return False
        except Exception as exc:  # a failure of the probe itself is reported as one, under the check it struck
            self.records.append(_record(name, None, f"{type(exc).__name__}: {exc}"))
            return False
        self.records.append(name)
        return True


def _init_checks(worker: bool) -> list:
    """What the first process of the new PID namespace verifies (runs in that process)."""
    checks = _Checks()

    def is_init() -> None:
        if os.getpid() != 1:
            raise OSError(0, f"the first process of the new PID namespace is {os.getpid()}, not 1")

    if not checks.run("namespace_init", is_init) or not worker:
        return checks.records
    if not checks.run("proc_mount", lambda: _mount("proc", "/proc", "proc", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                                                   None)):
        return checks.records
    combined = 0
    for _name, flag in _SANDBOX_NAMESPACES:
        combined |= flag
    if not checks.run("sandbox_namespaces", lambda: _clone_and_reap(combined)):
        for name, flag in _SANDBOX_NAMESPACES:
            # Every other namespace is created inside a new user namespace, as bubblewrap creates it.
            alone = flag if name == "user" else flag | os.CLONE_NEWUSER
            checks.run(f"sandbox_{name}_namespace", lambda alone=alone: _clone_and_reap(alone))
    return checks.records


def probe(worker: bool) -> list:
    checks = _Checks()
    uid, gid = os.getuid(), os.getgid()

    def id_maps() -> None:
        _write("/proc/self/setgroups", "deny")
        _write("/proc/self/uid_map", f"{uid} {uid} 1")
        _write("/proc/self/gid_map", f"{gid} {gid} 1")

    scratch = next((path for path in _SCRATCH_PARENTS if os.path.isdir(path)), None)

    def tmpfs() -> None:
        if scratch is None:
            raise OSError(0, "no directory to mount a scratch tmpfs on (" + ", ".join(_SCRATCH_PARENTS) + ")")
        _mount("tmpfs", scratch, "tmpfs", _MS_NOSUID | _MS_NODEV, "size=64k,mode=700")

    def overlay() -> None:
        lower_a, lower_b, target = (os.path.join(str(scratch), name) for name in ("a", "b", "m"))
        for path in (lower_a, lower_b, target):
            os.mkdir(path)
        # ``userxattr`` as bubblewrap passes it: the form an unprivileged overlay takes.
        _mount("overlay", target, "overlay", _MS_RDONLY, f"lowerdir={lower_a}:{lower_b},userxattr")

    def pidfd_open() -> None:
        os.close(os.pidfd_open(os.getpid()))

    steps = [
        ("user_namespace", lambda: os.unshare(os.CLONE_NEWUSER)),
        ("id_maps", id_maps),
        ("mount_namespace", lambda: os.unshare(os.CLONE_NEWNS)),
        ("pid_namespace", lambda: os.unshare(os.CLONE_NEWPID)),
        ("mount_propagation", lambda: _mount(None, "/", None, _MS_REC | _MS_PRIVATE, None)),
        ("tmpfs", tmpfs),
    ]
    if worker:
        steps.append(("overlay", overlay))
    steps.append(("pidfd_open", pidfd_open))
    for name, operation in steps:
        if not checks.run(name, operation):
            return checks.records

    read_end, write_end = os.pipe()
    try:
        child = os.fork()
    except OSError as exc:
        checks.records.append(_record("namespace_init", exc.errno, exc.strerror or str(exc)))
        return checks.records
    if child == 0:
        try:
            os.close(read_end)
            os.write(write_end, ("|".join(_init_checks(worker)) + "\n").encode("utf-8"))
        finally:
            os._exit(0)
    os.close(write_end)
    chunks = []
    while True:
        chunk = os.read(read_end, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_end)
    os.waitpid(child, 0)
    reported = b"".join(chunks).decode("utf-8", "replace")
    if not reported.endswith("\n"):
        checks.records.append(_record("namespace_init", None, "the namespace's first process reported nothing"))
    else:
        checks.records.extend(part for part in reported.strip().split("|") if part)
    return checks.records


def main() -> None:
    # Never outlive the process that asked: a probe is nobody's to keep.
    _libc.prctl(_PR_SET_PDEATHSIG, ctypes.c_ulong(signal.SIGKILL), ctypes.c_ulong(0), ctypes.c_ulong(0),
                ctypes.c_ulong(0))
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("worker", "helper"):
        os._exit(64)
    os.write(1, ("|".join(probe(mode == "worker")) + "\n").encode("utf-8"))
    # Dismissal: block reading stdin (the caller observes this very system call) until it closes.
    while True:
        try:
            if not os.read(0, 1):
                break
        except InterruptedError:
            continue
        except OSError:
            break
    os._exit(EXIT_REPORTED)


if __name__ == "__main__":
    main()
