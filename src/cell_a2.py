"""Admission of the *trusted owner* of a secure-cell operation (not a payload API).

The profile is a deployment fact, not a flag a client can clear. A cell owner is admitted
only as the continuation the host-side namespace-birth helper ``execve``s in the caller's
pid: the helper creates the owner's user/PID/mount namespaces with euid ``vtcu-nsown`` (so no
same-uid host process owns them and holds capabilities inside them), writes the caller's
identity uid map, and execs :mod:`src.workers._owner_resume`. The continuation re-arms and
re-proves its creator binding, verifies the namespace facts, and the fresh PID-namespace init
arms and verifies its parent. A fork or exec does not transfer admission: the continuation
spec carries what to run, never an admission token. This protects supported VT-CU calls; it
is not an access-control mechanism against code injected into the owner.
"""
from __future__ import annotations

import os
import signal
import stat
import sys
from collections.abc import Callable
from typing import NoReturn

_PROFILE = "/etc/vtcu"
_admitted_pid: int | None = None
_init_report: int | None = None


def cell_required() -> bool:
    """A partially installed or unreadable cell profile is still a cell."""
    if sys.platform != "linux":
        return False
    try:
        os.lstat(_PROFILE)
    except FileNotFoundError:
        return False
    except OSError:
        pass  # Never downgrade to non-cell on an indeterminate lookup.
    return True


def owner_refusal(*, namespace_init: bool = False) -> str | None:
    if _admitted_pid == os.getpid() and (not namespace_init or _init_report is not None):
        return None
    if cell_required():
        kind = "L6 PID-1" if namespace_init else "A2"
        return f"secure-cell operation requires its admitted {kind} owner; nothing was launched"
    return None


def _after_fork() -> None:
    global _admitted_pid, _init_report
    _admitted_pid = None
    fd, _init_report = _init_report, None
    if fd is not None:
        os.close(fd)


def _yield_precedence() -> None:
    """Linux nice is per task: the calling task keeps at most normal priority from here on.

    ``RLIMIT_NICE`` is 0 in an admitted owner, so a task that gave its precedence up cannot take it back.
    """
    if os.getpriority(os.PRIO_PROCESS, 0) < 0:
        os.setpriority(os.PRIO_PROCESS, 0, 0)


def begin_cell_exit() -> bool:
    """Terminate this private population on a terminal creator or owner transition.

    Fatal exit needs no handler: the kernel zaps PID 1's namespace. A planned
    exit can start the fan-out here, before the lifetime-thread join and the
    rest of CPython finalization. Never send a broadcast from any other process.

    The calling task then gives up the scheduling precedence it was launched
    with (RES-03). The fan-out only marks the population: every member still
    has to be scheduled, at the normal priority this owner gave it, to die. An
    owner that kept nice -20 through the tens of milliseconds of interpreter
    finalization that follow preempted its own SIGKILLed workers on every CPU
    it shared with them. Nothing the caller does after the latch is revocation,
    so nothing after it needs the precedence; the order is fan-out first, so
    the revocation itself is still issued at the owner's launch priority.
    """
    if _init_report is not None and _admitted_pid == 1 and os.getpid() == 1:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass  # The private namespace is already empty.
        _yield_precedence()
        return True
    return False


def normalize_worker_thread() -> None:
    """Linux nice is per task: even the first worker instruction inherits at most normal priority."""
    if _init_report is not None and _admitted_pid == os.getpid():
        _yield_precedence()


def _terminate_init(number: int, _frame: object) -> NoReturn:
    # SIG_DFL is immune inside PID 1. Tell U the signal we actually received;
    # it mirrors that signal, not an ambiguous 128+N exit code. A simultaneous
    # fatal kernel signal takes precedence over this report at waitpid.
    try:
        if _init_report is not None:
            os.write(_init_report, number.to_bytes(4, "little"))
    finally:
        os._exit(128 + number)


def run_admitted(entry: Callable[[list[str]], int], argv: list[str], *,
                 namespace_init: bool = False) -> int:
    """The admitted part: this process is the owner of its already-created namespaces.

    Reached only from the exec'd continuation (:mod:`src.workers._owner_resume`), after the
    helper birthed the namespaces and the continuation verified the uid identity, denied
    setgroups and a namespace owner other than this uid. Marks the admission in the process
    that becomes the namespace init, drops payload budgets, runs ``entry`` and reports the
    operation's real status through the launcher's post-unshare half.
    """
    from .workers import _sandbox_launcher as launcher

    def admitted(report: int | None) -> NoReturn:
        global _admitted_pid, _init_report
        _init_report = report
        os.register_at_fork(after_in_child=_after_fork)
        if report is not None:
            import resource
            # An owner may have received better *per-task* nice at launch, but
            # no payload gets a budget to raise itself back to that priority.
            resource.setrlimit(resource.RLIMIT_NICE, (0, 0))
            resource.setrlimit(resource.RLIMIT_RTPRIO, (0, 0))
            for sig in launcher._FORWARDED:
                # A Python operation can catch Ctrl-C, finalize a partial receipt and continue.
                # PID 1 must install handlers for otherwise-fatal defaults, not replace Python's.
                if signal.getsignal(sig) == signal.SIG_DFL:
                    signal.signal(sig, _terminate_init)
        else:
            # W is Python (rather than exec of Python). Restore its normal
            # startup dispositions after the bootstrap cleared its handlers.
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGPIPE, signal.SIG_IGN)
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        _admitted_pid = os.getpid()
        # Protected-store content grant: sandbox-created content stays
        # group-accessible so the storage principal can descend and wipe it at
        # reset.  The owner creates no protected names itself (the broker does);
        # this umask only shapes sandbox content.  A hostile worker may still
        # chmod its own content opaque — a disclosed reset-availability
        # residual on its own slot, never a cross-slot or protected-name effect.
        os.umask(0o007)
        try:
            status = entry(argv)
        except KeyboardInterrupt:
            if report is not None:
                os.write(report, int(signal.SIGINT).to_bytes(4, "little"))
            raise
        raise SystemExit(status)  # ordinary Python exit, including atexit

    return launcher.spawn_continuation(admitted, namespace_init=namespace_init)


def run_owned(kind: str, argv: list[str], *, namespace_init: bool = False,
              source_fd: int | None = None) -> int:
    """Cold, single-threaded entry. U keeps the client PID and waits for the operation's real status.

    The pre-namespace part: every custody and scheduling refusal, the creator binding and the
    credential-minter fork happen here, on the host side of the user map.  The namespace is then
    born by the host-side helper, which execs the continuation in this pid; this function
    returns only when that cannot happen.  ``kind`` names the continuation
    (:data:`src.workers._owner_resume.KIND_DRIVER` / ``KIND_CLI`` / ``KIND_SLOT_INIT`);
    ``source_fd`` is the inherited sealed memfd holding a driver's source and is required for
    the driver kind, refused for the others.
    """
    from .workers import _owner_resume, _sandbox_launcher as launcher

    if not cell_required():
        return launcher._refuse(
            "the owner-bound A2 launch exists only in the secure cell; no /etc/vtcu profile is present"
        )
    try:
        # A cell owner can only be born by the host-side helper, and only while it is in root
        # custody: judged here, before the user map, where its own route can still be checked.
        detail = launcher.owner_birth_refusal()
        if detail:
            return launcher._refuse(f"the cell owner cannot be mapped: {detail}")
        for path, is_type in (("/", stat.S_ISDIR), ("/etc", stat.S_ISDIR), (_PROFILE, stat.S_ISDIR),
                              (f"{_PROFILE}/a11y-bus.conf", stat.S_ISREG)):
            info = os.lstat(path)
            if not is_type(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return launcher._refuse(f"secure-cell profile is not in root custody: {path}")
        if os.geteuid() == 0 or os.geteuid() != os.getuid() or os.getegid() != os.getgid():
            return launcher._refuse("a cell operation requires an unprivileged non-setid owner")
        if os.sched_getscheduler(0) != os.SCHED_OTHER or (not namespace_init and os.getpriority(os.PRIO_PROCESS, 0) < 0):
            return launcher._refuse("unsupported cell owner scheduling policy")
        if os.listdir("/proc/self/task") != [str(os.getpid())]:
            return launcher._refuse("a secure-cell entry must start on its sole main thread")
        creator = os.getppid()
        start = launcher._task_starttime(creator, creator)
        if creator <= 1 or start is None:
            return launcher._refuse("the designated creator main task is not available")
        detail = launcher._bind_to_owner(creator, creator, start)
        if detail:
            return launcher._refuse(detail)
    except OSError as exc:
        return launcher._refuse(f"the secure-cell owner could not be established ({exc})")
    # An OSError from the admitted product is an operation failure, not a refusal to launch.
    if namespace_init and not os.environ.get("VTCU_SLOT_INIT"):
        # Fork the unprivileged init-namespace credential minter before the exec, as a
        # sibling of the owner, so a late-acquired slot can mint a top-level credential namespace.
        # A slot-credential init's own handoff (VTCU_SLOT_INIT) forks no nested minter.
        from .workers.credential_minter import MINTER_FD_ENV, spawn_minter
        minter_fd = spawn_minter()
        if minter_fd is not None:
            os.set_inheritable(minter_fd, True)
            os.environ[MINTER_FD_ENV] = str(minter_fd)
    try:
        spec = _owner_resume.make_spec(
            kind, argv, namespace_init=namespace_init,
            creator={"pid": creator, "tid": creator, "start": start}, source_fd=source_fd,
        )
    except _owner_resume.ContinuationRefused as exc:
        return launcher._refuse(str(exc))
    return launcher.exec_owner_birth(spec)
