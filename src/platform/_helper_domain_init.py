"""Launcher and namespace init of one operation-owned helper domain.

Protocol ``vtcu.helper_domain/1``. Run only by :mod:`src.platform.helper_domain`
as ``python -I -S -B <this file> launch <spec>``; standard library only, so it
imports nothing from the package and nothing from the caller's environment.

The launcher (still in the supervisor's PID namespace) enters fresh user, PID
and mount namespaces, masks the user's runtime broker directories with empty
read-only mounts, and forks exactly one child: PID 1 of the new PID namespace,
the domain's *init*. The launcher then only waits for it.

The init is the domain's sole process factory. It answers ``spawn`` with a
child forked inside the namespace that blocks on a gate it does not own: the
supervisor holds the gate's write end and alone decides, after it verified the
child's membership through the pidfd the init hands it, whether the child ever
reaches ``execve`` of the pinned executable. A released child that does not
become its program says why on a close-on-exec status pipe only the supervisor
reads. The init reports each child's exit status and reaps every orphan the
namespace reparents to it.

Lifetime is the kernel's: the init has PR_SET_PDEATHSIG towards the launcher,
the launcher towards the supervisor thread that spawned it. Each arms first and
then verifies. The launcher proves that its parent is still the supervisor and
that the *task* the spec names as its creator - pid, thread id and that
thread's start time, recorded by the spawner thread itself - is alive, is that
same task (a thread id reused after the creator died has another start time)
and has this process among its own children, as the worker launcher's
``_bind_to_owner`` does: a parent-death signal armed after the creating thread
had already ended is never delivered, and the parent process id cannot tell.
A spec that names no creator task cannot be verified and is refused the same
way. The init proves - through a pidfd of the launcher opened before the fork -
that its launcher had not already ended. One that cannot verify ends with a
refusal status before it forks or announces anything. When the init dies
the kernel kills every process of the namespace and refuses new ones, which is
the closure the supervisor certifies.
"""

from __future__ import annotations

import ctypes
import fcntl
import json
import os
import select
import signal
import socket
import sys
from typing import Any, Dict

_PR_SET_PDEATHSIG = 1
_PR_SET_NO_NEW_PRIVS = 38
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_REC = 16384
_MS_PRIVATE = 1 << 18
#: Exit status of a gated child whose gate closed without the release byte:
#: it never reached ``execve``.
EXIT_NOT_RELEASED = 125
#: Exit status of a gated child that failed outside its gate wait: setting up
#: before it, or becoming its program after it (then said on its status pipe).
EXIT_EXEC_FAILED = 127
#: Exit status of an init whose launcher had ended before the init was armed
#: towards it: the init announced no domain and forked nothing.
EXIT_CREATOR_GONE = 125
_GATE_RELEASE = b"G"
_MAX_MESSAGE = 65536
_MAX_FDS = 8

_libc = ctypes.CDLL(None, use_errno=True)


def _prctl(option: int, value: int) -> None:
    if _libc.prctl(option, ctypes.c_ulong(value), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl({option}): {os.strerror(errno)}")


def _mount(source: str | None, target: str, fstype: str | None, flags: int, data: str | None) -> None:
    result = _libc.mount(
        source.encode() if source is not None else None,
        target.encode(),
        fstype.encode() if fstype is not None else None,
        ctypes.c_ulong(flags),
        data.encode() if data is not None else None,
    )
    if result != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"mount {target}: {os.strerror(errno)}")


def _send(sock: socket.socket, message: Dict[str, Any], fds: tuple[int, ...] = ()) -> None:
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if fds:
        socket.send_fds(sock, [payload], list(fds))
    else:
        sock.send(payload)


def _task_starttime(pid: int, tid: int) -> int | None:
    """When task ``tid`` of process ``pid`` started (``stat`` field 22), or ``None`` if it cannot be read."""
    try:
        with open(f"/proc/{pid}/task/{tid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    try:
        return int(raw[raw.rindex(b")") + 2:].split()[19])
    except (ValueError, IndexError):
        return None


def _child_of_task(pid: int, tid: int, child: int) -> bool | None:
    """Whether ``child`` is a child of that very kernel task, or ``None`` when that cannot be read."""
    try:
        with open(f"/proc/{pid}/task/{tid}/children", encoding="ascii") as handle:
            return str(child) in handle.read().split()
    except OSError:
        return None


def _unbound(spec: Dict[str, Any]) -> str:
    """After the arm: why this launcher is not bound to the task that created it, or ``""``.

    The parent-death signal is keyed to the creating *thread*, and the kernel never delivers one armed after that
    thread had already ended, so the arm alone proves nothing.  Arming first makes the proof race-free (the worker
    launcher's ``_bind_to_owner``): a creator task that ends after the arm is a ``SIGKILL`` already on its way, and
    one that ended before it is either gone from ``/proc``, or its thread id names a later task with another start
    time, or this process is not among that task's own children.  The parent process id alone names only the
    thread *group*, which outlives the creating thread.  Nothing the spec cannot name is taken on trust.
    """
    supervisor = int(spec["supervisor_pid"])
    if os.getppid() != supervisor:
        return "the supervisor that spawned this launcher is gone"
    creator = spec.get("creator")
    token = [creator.get(key) for key in ("pid", "tid", "starttime")] if isinstance(creator, dict) else []
    if len(token) != 3 or not all(type(part) is int for part in token):
        return "the spec names no creating task (pid, thread id, start time), so the creator cannot be verified"
    pid, tid, starttime = token
    if pid != supervisor or tid < 1 or starttime < 0:
        return f"the creating task {creator!r} the spec names is not a thread of the supervisor {supervisor}"
    started = _task_starttime(pid, tid)
    if started is None:
        return (f"the creating thread {tid} of process {pid} is gone: the parent-death signal no longer points at"
                " a live task")
    if started != starttime:
        return (f"thread {tid} of process {pid} is not the task that created this launcher (start time {started},"
                f" expected {starttime}): the id was reused after the creator died")
    child = _child_of_task(pid, tid, os.getpid())
    if child is None:
        return (f"the children of thread {tid} of process {pid} cannot be read, so this launcher cannot be proved"
                " to be one of them")
    if not child:
        return (f"process {os.getpid()} is not a child of thread {tid} of process {pid}: the parent-death signal"
                " does not point at the task that created it")
    return ""


def launch(spec: Dict[str, Any]) -> None:
    sock = socket.socket(fileno=int(spec["socket_fd"]))
    stage = "pdeathsig"
    try:
        _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
        unbound = _unbound(spec)
        if unbound:
            raise OSError(0, unbound)
        stage = "unshare"
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWPID | os.CLONE_NEWNS)
        stage = "id_maps"
        uid, gid = int(spec["uid"]), int(spec["gid"])
        with open("/proc/self/setgroups", "w", encoding="ascii") as stream:
            stream.write("deny")
        with open("/proc/self/uid_map", "w", encoding="ascii") as stream:
            stream.write(f"{uid} {uid} 1")
        with open("/proc/self/gid_map", "w", encoding="ascii") as stream:
            stream.write(f"{gid} {gid} 1")
        stage = "mount_private"
        _mount(None, "/", None, _MS_REC | _MS_PRIVATE, None)
        for path in spec["mask"]:
            stage = f"mask {path}"
            _mount("tmpfs", path, "tmpfs", _MS_RDONLY | _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                   "size=4k,nr_inodes=1,mode=000")
        stage = "fork_init"
        # Opened before the fork, so the init can prove - after it has armed
        # its own parent-death signal - that the launcher it is armed towards
        # was still alive: a launcher that died before the arm would
        # otherwise leave an init no kernel edge binds.
        launcher_pidfd = os.pidfd_open(os.getpid())
        init_pid = os.fork()
    except OSError as exc:
        try:
            _send(sock, {"op": "error", "stage": stage, "errno": exc.errno, "detail": str(exc)})
        except OSError:
            pass
        os._exit(70)
    if init_pid == 0:
        try:
            _init(sock, spec, launcher_pidfd)
        finally:
            os._exit(71)
    os.close(launcher_pidfd)
    # Only the init holds the domain end from here on: when it dies the
    # supervisor reads end-of-file, never a launcher still holding a copy.
    sock.close()
    while True:
        try:
            _pid, status = os.waitpid(init_pid, 0)
        except InterruptedError:
            continue
        os._exit(os.waitstatus_to_exitcode(status) & 0xFF)


def _launcher_gone(launcher_pidfd: int) -> bool:
    """Whether the launcher ``launcher_pidfd`` pins has ended (a pidfd is
    readable once its process has)."""
    poller = select.poll()
    poller.register(launcher_pidfd, select.POLLIN)
    while True:
        try:
            return bool(poller.poll(0))
        except InterruptedError:
            continue


def _init(sock: socket.socket, spec: Dict[str, Any], launcher_pidfd: int) -> None:
    _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    # Armed, then verified: a launcher that ended before the arm sent no
    # signal, so this init says so and ends without announcing a domain. One
    # that ends after this check is the kernel's to answer (the arm).
    if _launcher_gone(launcher_pidfd):
        try:
            _send(sock, {"op": "error", "stage": "launcher_gone", "errno": 0,
                         "detail": "the launcher that forked this init ended before the init was bound to it"})
        except OSError:
            pass
        os._exit(EXIT_CREATOR_GONE)
    os.close(launcher_pidfd)
    # As the namespace's PID 1 a signal at its default disposition is not
    # delivered from inside; only the supervisor's SIGKILL (an ancestor
    # namespace) ends it. Python's own SIGINT handler would undo that.
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1,
                   signal.SIGUSR2, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
        signal.signal(number, signal.SIG_DFL)
    wake_r, wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    signal.set_wakeup_fd(wake_w)
    signal.signal(signal.SIGCHLD, lambda _signum, _frame: None)
    own = os.pidfd_open(os.getpid())
    _send(sock, {"op": "ready", "ns_pid": os.getpid(), "epoch": spec["epoch"]}, (own,))
    os.close(own)
    tracked: dict[int, str] = {}
    poller = select.poll()
    poller.register(sock.fileno(), select.POLLIN)
    poller.register(wake_r, select.POLLIN)
    while True:
        try:
            events = poller.poll()
        except InterruptedError:
            continue
        for fd, _mask in events:
            if fd == wake_r:
                try:
                    while os.read(wake_r, 4096):
                        pass
                except BlockingIOError:
                    pass
                _reap(sock, tracked)
                continue
            try:
                data, fds, flags, _address = socket.recv_fds(sock, _MAX_MESSAGE, _MAX_FDS)
            except InterruptedError:
                continue
            except OSError:
                os._exit(0)
            if not data:
                # The supervisor closed its end: nothing is supervised here.
                os._exit(0)
            _handle(sock, data, fds, flags, tracked, wake_r, wake_w)
        _reap(sock, tracked)


def _reap(sock: socket.socket, tracked: dict[int, str]) -> None:
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        except InterruptedError:
            continue
        if pid == 0:
            return
        code = os.waitstatus_to_exitcode(status)
        rid = tracked.pop(pid, None)
        try:
            if rid is not None:
                _send(sock, {"op": "exited", "rid": rid, "ns_pid": pid, "status": code})
            else:
                _send(sock, {"op": "reaped", "ns_pid": pid, "status": code})
        except OSError:
            os._exit(0)


def _handle(sock: socket.socket, data: bytes, fds: list[int], flags: int, tracked: dict[int, str],
            wake_r: int, wake_w: int) -> None:
    def refuse(rid: object, detail: str) -> None:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        _send(sock, {"op": "spawn_failed", "rid": rid, "detail": detail})

    try:
        message = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        refuse(None, "undecodable message")
        return
    rid = message.get("rid") if isinstance(message, dict) else None
    if not isinstance(message, dict) or message.get("op") != "spawn" or not isinstance(rid, str):
        refuse(rid, "not a spawn request")
        return
    if flags & socket.MSG_CTRUNC:
        refuse(rid, "descriptors truncated")
        return
    argv, env, xauth = message.get("argv"), message.get("env"), bool(message.get("xauth"))
    if (not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv)
            or not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                    for k, v in env.items())
            or len(fds) != (6 if xauth else 5)):
        refuse(rid, "malformed spawn request")
        return
    try:
        child = os.fork()
    except OSError as exc:
        refuse(rid, f"fork failed: {exc}")
        return
    if child == 0:
        try:
            _gated_exec(sock, fds, xauth, argv, env, (wake_r, wake_w))
        finally:
            os._exit(EXIT_EXEC_FAILED)
    for fd in fds:
        os.close(fd)
    tracked[child] = rid
    pidfd = os.pidfd_open(child)
    try:
        _send(sock, {"op": "spawned", "rid": rid, "ns_pid": child}, (pidfd,))
    finally:
        os.close(pidfd)


def _gated_exec(sock: socket.socket, fds: list[int], xauth: bool, argv: list[str], env: dict[str, str],
                private: tuple[int, int]) -> None:
    signal.set_wakeup_fd(-1)
    for number in (signal.SIGCHLD, signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)
    sock.close()
    for fd in private:
        os.close(fd)
    high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64) for fd in fds]
    for fd in fds:
        os.close(fd)
    exe, gate, out, err, status = high[:5]
    null = os.open("/dev/null", os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(out, 1)
    os.dup2(err, 2)
    first_free = 3
    if xauth:
        os.dup2(high[5], 3)
        first_free = 4
    low = first_free
    for keep in sorted({exe, gate, status}):
        os.closerange(low, keep)
        low = keep + 1
    os.closerange(low, 1 << 16)
    # The gate: nothing past this read can run until the supervisor, having
    # verified this process's membership, writes the release byte.
    try:
        released = os.read(gate, 1)
    except OSError:
        released = b""
    if released != _GATE_RELEASE:
        os._exit(EXIT_NOT_RELEASED)
    try:
        os.close(gate)
        _prctl(_PR_SET_NO_NEW_PRIVS, 1)
        os.chdir("/")
        os.execve(exe, argv, env)
    except BaseException as exc:
        # Released, and never became its program. ``status`` is close-on-exec:
        # a successful execve closes it unwritten, so anything here is news.
        try:
            os.write(status, f"{type(exc).__name__}: {exc}"[:300].encode("utf-8", "replace") or b"?")
        finally:
            os._exit(EXIT_EXEC_FAILED)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "launch":
        launch(json.loads(sys.argv[2]))
    sys.exit(64)
