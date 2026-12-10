"""Operation-owned execution domains for fixed, stateless helpers.

Protocol ``vtcu.helper_domain/1``. Covered helpers - today exactly the
mutating ``xdotool`` effect helpers of :func:`src.backends.linux._helpers._xdotool`
- never run as ordinary children of the process that issued them. Each runs
inside the execution domain of the operation that admitted it:

* **Ownership.** :class:`HelperDomainSupervisor` opens one
  :class:`HelperDomainLifecycle` per admitted operation grant (issuer, request,
  grant, the worker the grant names, and a fresh ``epoch``). Parent-side and
  worker-side sinks of that operation reach the SAME lifecycle: the issuer
  holds it on its execution context; the AT-SPI worker reaches it only over
  its helper channel, and only for the dispatch its issuer has in flight to
  that worker (:class:`HelperChannelServer`). Grants sharing one worker get
  disjoint domains.
* **Membership before effect.** The lifecycle materializes one kernel domain
  (:mod:`._helper_domain_init`): fresh user, PID and mount namespaces whose
  PID 1 - the domain *init* - is the only process factory. A helper is forked
  by the init inside the namespace and blocks on a gate the supervisor alone
  can open; before opening it the supervisor proves, through the pidfd the
  init hands over, that the process is a member of exactly this domain's
  pinned PID and user namespaces, a child of its init, owned by this user.
  Only then does the helper reach ``execve`` of the pinned executable with a
  controlled environment. Descendants inherit the membership; ``fork`` and
  ``setsid`` cannot leave a PID namespace.
* **Positive contract.** A helper is a registered :class:`HelperContract`
  (executable located once, then trusted only as a root-owned file under
  root-owned directories and pinned by inode and SHA-256; argv validated by
  the contract's own grammar; environment limited to the bound ``DISPLAY``,
  the X authority - handed over as a sealed in-memory copy - and locale
  names). There is no other launch path and no fallback: any missing or
  unverifiable prerequisite refuses before the helper exists
  (:class:`~src.platform.contracts.AuthorityRefusedError`, ``helper_*``).
* **Ordering.** Prepare and release are each decided under the lifecycle
  lock, the same lock closure fences under: a helper admitted, prepared and
  paused before release can never be released after the fence.
* **Closure.** :meth:`HelperDomainLifecycle.close` is supervisor lifecycle
  authority (``operation_retired``, ``session_closed``,
  ``supervisor_shutdown``), never the operation's grant - it records no
  effect and revives nothing. It fences the epoch, SIGKILLs the pinned init
  through its pidfd and waits for that pidfd to report exit. The kernel
  releases a PID namespace's init only after every other process of the
  namespace has been reaped, and allocates no new process in it afterwards,
  so that observation - bound to the pinned namespace identity and the init's
  pidfd - is the closure witness; each member's own pidfd is cross-checked.
  Missing evidence makes the certificate ``unproven``, never ``confirmed``;
  so does a domain that was not established after its launcher started
  (unless the launcher itself refused before it forked the init): its init
  may have existed and was never pinned, so nothing witnessed its end.
  A helper killed mid-command is counted once: ``members.timed_out`` when
  its own helper timeout killed it, ``members.interrupted`` when the closure
  cut it short; either sets ``held_input: "possible"``.
* **The worker's channel.** A worker that never adopted its channel, or
  whose channel broke (``no_reply``, ``supervisor_closed``, ``send_failed``,
  ``receive_failed``), refuses each covered helper ``helper_domain_unavailable``
  with ``channel: absent|broken`` and ``until: worker_replaced`` - a lasting
  refusal no replay clears (:func:`lasting_refusal_reason`); a request whose
  terminating newline may have reached the supervisor is ``unknown``, never a
  refusal. Either end records why it stopped (:func:`worker_channel_status`,
  :meth:`HelperChannelServer.status`) and nothing repairs or replaces it.

Excluded by construction and never claimed (every certificate says so:
``restoration_claimed: false``, ``quiescence_claimed: false``):
caller-selected ``process.launch`` executions, externally brokered
applications or services, the stateful ``xclip`` clipboard custodians, the
AT-SPI and other framework workers, accessibility providers and downstream
application effects, resource restoration (released keys or buttons,
clipboard contents), rollback and desktop-wide quiescence. Closure kills only
the domain's own members.
"""

from __future__ import annotations

import atexit
import contextlib
import importlib
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, ContextManager, Dict, List, Mapping, Optional, Sequence, Tuple

from ..workers import host_admission as _host_admission
from . import authority as _authority
from .contracts import AuthorityRefusedError

PROTOCOL = "vtcu.helper_domain/1"
#: What a closure certificate covers: the fixed xdotool effect helpers one
#: operation started through its domain - nothing else it caused to run.
CERTIFICATE_SCOPE = "vtcu.helper_domain.xdotool_effect_helpers/1"
#: Environment variable carrying the worker's end of its helper channel.
CHANNEL_ENV = "VTCU_HELPER_DOMAIN_FD"

CONFIRMED = "confirmed"
UNPROVEN = "unproven"
#: What no closure certificate claims, whatever its status: it speaks about
#: the covered helpers' processes, never about the state they left behind (a
#: key or button still pressed, clipboard contents, rollback) or about what
#: the desktop does next (input queued in the X server, applications).
CERTIFICATE_NON_CLAIMS: Mapping[str, bool] = {"restoration_claimed": False, "quiescence_claimed": False}
#: ``held_input`` when a helper was killed mid-command (``members.interrupted``
#: or ``members.timed_out``): a key or button it pressed may still be down.
HELD_INPUT_POSSIBLE = "possible"

OPEN = "open"
CLOSING = "closing"
CLOSED = "closed"

#: Supervisor lifecycle events that dispose a domain. Not effects and not
#: grant authority: an internal producer's termination is process
#: supervision, decided by the domain's owner ending.
CAUSE_OPERATION_RETIRED = "operation_retired"
CAUSE_SESSION_CLOSED = "session_closed"
CAUSE_SUPERVISOR_SHUTDOWN = "supervisor_shutdown"
CLOSURE_CAUSES = frozenset({CAUSE_OPERATION_RETIRED, CAUSE_SESSION_CLOSED, CAUSE_SUPERVISOR_SHUTDOWN})

ORIGIN_SESSION = "session"
ORIGIN_WORKER = "worker"

_INIT_SCRIPT = Path(__file__).with_name("_helper_domain_init.py")
_READY_TIMEOUT_S = 10.0
_SPAWN_TIMEOUT_S = 5.0
_DISPOSE_TIMEOUT_S = 5.0
_STATUS_GRACE_S = 2.0
_PIPE_GRACE_S = 0.2
_MAX_HELPER_TIMEOUT_S = 60.0
_CHANNEL_MARGIN_S = 20.0
_MAX_XAUTH_BYTES = 1 << 20
_MAX_MESSAGE = 65536
_GATE_RELEASE = b"G"
#: Exit status the init's gated child uses when its gate closed unreleased.
EXIT_NOT_RELEASED = 125
#: The stages the launcher itself reports refusing at (``mask <path>`` besides): each is before it forks the init,
#: so no process of a domain exists when one is reported.  ``launcher_gone`` is the init's own report.
_LAUNCHER_STAGES = frozenset({"pdeathsig", "unshare", "id_maps", "mount_private", "fork_init"})

_DISPLAY_RE = re.compile(r"^[A-Za-z0-9_.:/+-]*:[0-9]+(\.[0-9]+)?$")
_LOCALE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
#: Directories never masked: masking them would hide what the helper needs
#: (its X socket under /tmp, its executable and libraries) or everything.
_NEVER_MASKED = frozenset({"/", "/tmp", "/run", "/proc", "/sys", "/dev", "/usr", "/etc", "/var", "/home"})
_X11_SOCKET_DIR = "/tmp/.X11-unix"


# -- refusals and loss ------------------------------------------------------

def refusal(code: str, detail: str, **facts: Any) -> AuthorityRefusedError:
    """A covered helper was refused before it existed: nothing ran."""
    return AuthorityRefusedError(
        code,
        f"{detail}; the helper was not started inside or outside its operation's helper domain, "
        "so nothing was dispatched",
        receipt={"helper_domain": {"protocol": PROTOCOL, **facts}},
    )


#: What has to change before a LASTING covered-helper refusal can stop
#: recurring. A lasting refusal outlives its operation: a fresh operation on
#: the same worker meets it again, so replaying the call can never succeed.
UNTIL_WORKER_REPLACED = "worker_replaced"

#: Why a worker's helper channel stopped carrying requests (``cause``).
_CHANNEL_CAUSES = {
    "no_reply": "a request got no reply within its deadline",
    "supervisor_closed": "the supervisor's end closed",
    "send_failed": "a request could not be sent",
    "receive_failed": "a reply could not be read",
}


def lasting_refusal_reason(receipt: Any) -> Optional[str]:
    """Why a LASTING covered-helper refusal - one whose facts name the change
    it waits for (``until``) - recurs, or ``None`` when the refusal is not
    lasting: what broke, and that the same call and every covered helper the
    same worker would run meet it again until then. Never advice to replay.
    Who can replace the worker is not this module's to say: that depends on
    who owns the session running it (``session_authority.lasting_refusal_guidance``)."""
    facts = receipt.get("helper_domain") if isinstance(receipt, Mapping) else None
    if (not isinstance(facts, Mapping) or facts.get("protocol") != PROTOCOL
            or facts.get("until") != UNTIL_WORKER_REPLACED):
        return None
    if facts.get("channel") == "broken":
        # The facts crossed from another process: format them defensively, so
        # a malformed cause or timestamp can shorten the guidance but never
        # turn a refusal into an exception.
        raw_cause = str(facts.get("cause") or "cause not recorded")[:80]
        cause = _CHANNEL_CAUSES.get(raw_cause, raw_cause)
        since = facts.get("since")
        when = ""
        if isinstance(since, (int, float)) and not isinstance(since, bool):
            try:
                when = time.strftime(" at %Y-%m-%dT%H:%M:%SZ", time.gmtime(since))
            except (OverflowError, OSError, ValueError):
                when = ""
        state = f"is broken ({cause}{when}) and is never repaired"
    else:
        state = "was never established"
    return (
        f"This AT-SPI worker's helper channel to its supervisor {state}: every covered xdotool helper the "
        "worker would run - for every grant and every session sharing the worker - refuses until the worker "
        "is replaced, so replaying this call cannot succeed while this worker runs; effects that need no "
        "worker-side xdotool helper are unaffected."
    )


class HelperDomainLost(RuntimeError):
    """A released helper's run ended without its own exit being observed (the
    domain was disposed under it, or the channel to the supervisor broke).
    ``helper_released`` is ``True`` when it was released, ``None`` when that
    is not known: either way it may have produced effects."""

    def __init__(self, message: str, *, released: Optional[bool] = True) -> None:
        super().__init__(message)
        self.helper_released = released


class HelperExecFailed(OSError):
    """A released helper never became its program: ``execve`` (or a step
    between its gate and ``execve``) failed inside the domain, as the gated
    child reported on its close-on-exec status pipe. Nothing of the helper's
    own ran, but it had been released, so callers settle it as they would
    any failure after release - never as an applied effect."""


class _Unproven(Exception):
    """An identity or membership check that did not hold."""


# -- kernel facts -----------------------------------------------------------

def _interpreter_refusal() -> Optional[str]:
    """Why this interpreter may not create a helper domain, or ``None``.

    The supervisor's custody of a domain was exercised only on CPython with
    the global interpreter lock; under another implementation, a
    free-threaded build (even started with the lock re-enabled) or a disabled
    lock no domain is created, and so no covered helper runs.  One rule for
    both domain kinds: ``src.workers.host_admission``.
    """
    return _host_admission.interpreter_refusal("a helper domain")


def _host_refusal() -> Optional[str]:
    """Why this host cannot carry a helper domain now, or ``None``.

    Everything a domain's launcher, init and disposal need - the namespaces,
    the identity maps, the mounts, ``pidfd_open``, ``pidfd_send_signal`` (by
    which a domain is ended), the ``/proc`` views a domain is verified
    through - is exercised by ``host_admission`` before a launcher exists.
    """
    return _host_admission.helper_refusal()


def _pidfd_exited(pidfd: int, timeout: float = 0.0) -> bool:
    """Whether the process ``pidfd`` pins has exited (pidfd POLLIN)."""
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        remaining = max(0.0, deadline - time.monotonic())
        try:
            return bool(poller.poll(int(remaining * 1000)))
        except InterruptedError:
            if time.monotonic() >= deadline:
                return False


def _pidfd_fdinfo(pidfd: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as stream:
        for line in stream:
            key, _sep, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def _proc_status(pid: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            key, _sep, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def _start_ticks(pid: int) -> int:
    with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as stream:
        raw = stream.read()
    return int(raw[raw.rindex(")") + 2:].split()[19])


def _ns_identity(path: str) -> Tuple[int, int]:
    st = os.stat(path)
    return st.st_dev, st.st_ino


def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
            return stream.read().strip()
    except OSError:
        return ""


def _pid_identity(pidfd: int) -> Tuple[int, List[int]]:
    """``(pid, NSpid)`` of the process ``pidfd`` pins, as the kernel reports
    it for this process's PID namespace; ``pid`` -1 once it is reaped."""
    info = _pidfd_fdinfo(pidfd)
    if "Pid" not in info or "NSpid" not in info:
        raise _Unproven("the kernel reports no Pid/NSpid for the pidfd (pidfd fdinfo unsupported)")
    pid = int(info["Pid"])
    nspids = [int(part) for part in info["NSpid"].split()] if pid > 0 else []
    return pid, nspids


def _close(fd: Optional[int]) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


# -- positive helper contract ----------------------------------------------

@dataclass(frozen=True)
class HelperContract:
    """One trusted helper role: the executable ``command`` locates (then
    trusted only as a root-owned, non-writable file under root-owned,
    non-writable directories, pinned by inode and digest), the grammar its
    argv must satisfy (``validate`` raises ``ValueError``), and the locale
    names it may inherit. Registered at supervisor construction; nothing
    adds one at run time.

    ``session_only`` keeps a role out of the AT-SPI worker's helper channel:
    the lifecycle refuses an ``origin="worker"`` run of such a role before it
    prepares anything, so a worker can never invoke it on the session's
    behalf (the ICCCM close request is one)."""

    name: str
    command: str
    validate: Callable[[Sequence[str]], None]
    locale_passthrough: Tuple[str, ...] = ("LANG", "LC_ALL", "LC_CTYPE")
    session_only: bool = False


@dataclass(frozen=True)
class _PinnedExecutable:
    path: str
    fd: int
    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int
    sha256: str

    def key(self) -> Tuple[int, int, int, int, int]:
        return self.dev, self.ino, self.size, self.mtime_ns, self.ctime_ns

    def summary(self) -> Dict[str, Any]:
        return {"path": self.path, "sha256": self.sha256, "dev": self.dev, "ino": self.ino}


def _trusted_directory_chain(path: str) -> Optional[str]:
    """Why a directory on ``path``'s chain is not trusted, or ``None``."""
    current = os.path.dirname(path)
    while True:
        st = os.lstat(current)
        if not stat.S_ISDIR(st.st_mode):
            return f"{current} is not a directory"
        if st.st_uid != 0:
            return f"{current} is not owned by root"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{current} is writable by group or others"
        if current == "/":
            return None
        current = os.path.dirname(current)


def _pin_executable(command: str) -> _PinnedExecutable:
    located = shutil.which(command)
    if located is None:
        raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"{command} is not installed",
                      stage="executable_identity", command=command)
    real = os.path.realpath(located)
    try:
        fd = os.open(real, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"{real} cannot be pinned ({exc})",
                      stage="executable_identity", command=command) from exc
    try:
        st = os.fstat(fd)
        problem = None
        if not stat.S_ISREG(st.st_mode):
            problem = "not a regular file"
        elif st.st_uid != 0:
            problem = "not owned by root"
        elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            problem = "writable by group or others"
        elif not st.st_mode & stat.S_IXUSR:
            problem = "not executable"
        elif os.pread(fd, 4, 0) != b"\x7fELF":
            # The domain executes the pinned file itself (``fexecve`` of a
            # close-on-exec fd); a ``#!`` script would run an unpinned
            # interpreter, and the kernel refuses it that way anyway.
            problem = "not an ELF executable"
        else:
            problem = _trusted_directory_chain(real)
        if problem is not None:
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                          f"{real} is not a trusted helper executable ({problem})",
                          stage="executable_identity", command=command, path=real)
        digest = hashlib.sha256()
        offset = 0
        while True:
            chunk = os.pread(fd, 1 << 20, offset)
            if not chunk:
                break
            digest.update(chunk)
            offset += len(chunk)
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"{real} changed while it was pinned",
                          stage="executable_identity", command=command, path=real)
        return _PinnedExecutable(real, fd, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                 st.st_ctime_ns, digest.hexdigest())
    except BaseException:
        _close(fd)
        raise


def _helper_environment(display: str, contract: HelperContract) -> Tuple[Dict[str, str], Optional[int]]:
    """The helper's whole environment and, when one is readable, a sealed
    in-memory copy of the X authority it gets as fd 3 (so a masked runtime
    directory never hides it). Nothing else crosses: no PATH, loader,
    bus, runtime-directory or session variables."""
    if not isinstance(display, str) or not _DISPLAY_RE.match(display):
        raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                      f"no usable X display is bound to this operation ({display!r})", stage="environment")
    env = {"DISPLAY": display}
    for name in contract.locale_passthrough:
        value = os.environ.get(name)
        if value and _LOCALE_RE.match(value):
            env[name] = value
    source = os.environ.get("XAUTHORITY") or ""
    if not source:
        home = os.environ.get("HOME") or ""
        source = os.path.join(home, ".Xauthority") if home else ""
    memfd: Optional[int] = None
    if source and os.path.isfile(source):
        try:
            with open(source, "rb") as stream:
                cookie = stream.read(_MAX_XAUTH_BYTES + 1)
        except OSError:
            cookie = b""
        if cookie and len(cookie) <= _MAX_XAUTH_BYTES:
            memfd = os.memfd_create("vtcu-helper-xauthority", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            try:
                os.write(memfd, cookie)
                os.lseek(memfd, 0, os.SEEK_SET)
                import fcntl  # POSIX-only; this module is imported on every platform

                fcntl.fcntl(memfd, fcntl.F_ADD_SEALS,
                            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
            except BaseException:
                _close(memfd)
                raise
            env["XAUTHORITY"] = "/proc/self/fd/3"
    return env, memfd


def _runtime_masks() -> List[str]:
    """User runtime directories the domain sees as empty read-only mounts:
    the user's bus and service-manager sockets live there, the execution
    brokers a fixed helper has no reason to reach (defense in depth beside
    the positive contract - not a confinement of arbitrary code)."""
    candidates = [f"/run/user/{os.getuid()}", os.environ.get("XDG_RUNTIME_DIR") or "", "/run/dbus"]
    out: List[str] = []
    for candidate in candidates:
        if not candidate or not os.path.isabs(candidate):
            continue
        real = os.path.realpath(candidate)
        if real in _NEVER_MASKED or (_X11_SOCKET_DIR + "/").startswith(real.rstrip("/") + "/"):
            continue
        if os.path.isdir(real) and real not in out:
            out.append(real)
    return out


# -- the spawner thread -----------------------------------------------------

def _creator_token() -> Dict[str, int]:
    """The calling task's ``pid``, ``tid`` and ``starttime`` (``stat`` field 22): the creator a launcher verifies.

    Read on the spawner thread itself, so the token names the task the launcher's parent-death signal is keyed to;
    the start time is that task's generation, so a thread id reused after the creator died never passes as it.
    Unreadable is an error (the launcher is not started), never a silent pass.
    """
    pid, tid = os.getpid(), threading.get_native_id()
    with open(f"/proc/{pid}/task/{tid}/stat", encoding="utf-8", errors="replace") as stream:
        raw = stream.read()
    return {"pid": pid, "tid": tid, "starttime": int(raw[raw.rindex(")") + 2:].split()[19])}


class _Spawner:
    """Starts every domain launcher from ONE long-lived thread: the launcher
    sets PR_SET_PDEATHSIG, which the kernel ties to the thread that forked
    it. A launcher forked by a short-lived dispatch or channel thread would
    die with that thread; from here it dies only with the supervisor. The
    launch spec names this thread as the launcher's creator
    (``_creator_token``), and the launcher proves after arming that it is
    alive, is that same task and is its parent: a launcher whose creating
    thread ended before the arm - which the kernel never signals - refuses
    before it creates anything."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: "List[Tuple[Callable[[], Any], Dict[str, Any], threading.Event]]" = []
        self._wake = threading.Condition(self._lock)
        self._thread: Optional[threading.Thread] = None

    def run(self, job: Callable[[], Any], timeout: float) -> Any:
        box: Dict[str, Any] = {}
        done = threading.Event()
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._loop, name="vtcu-helper-domain-spawner", daemon=True)
                self._thread.start()
            self._jobs.append((job, box, done))
            self._wake.notify()
        if not done.wait(timeout):
            raise TimeoutError("the helper-domain spawner did not answer")
        if "error" in box:
            raise box["error"]
        return box["value"]

    def _loop(self) -> None:
        while True:
            with self._lock:
                while not self._jobs:
                    self._wake.wait()
                job, box, done = self._jobs.pop(0)
            try:
                box["value"] = job()
            except BaseException as exc:  # handed to the caller
                box["error"] = exc
            done.set()


# -- one kernel domain ------------------------------------------------------

@dataclass
class _Member:
    rid: str
    helper: str
    origin: str
    dispatch_id: Optional[str]
    argv: List[str]
    executable: Dict[str, Any]
    pidfd: Optional[int] = None
    pid: Optional[int] = None
    ns_pid: Optional[int] = None
    start_ticks: Optional[int] = None
    gate_w: Optional[int] = None
    out_r: Optional[int] = None
    err_r: Optional[int] = None
    status_r: Optional[int] = None
    released: bool = False
    rejected: Optional[str] = None
    waiting: bool = False
    exit_status: Optional[int] = None
    exit_observed: bool = False
    lost: bool = False
    timed_out: bool = False
    interrupted: bool = False
    exec_failed: Optional[str] = None

    def row(self) -> Dict[str, Any]:
        return {
            "rid": self.rid, "helper": self.helper, "origin": self.origin, "dispatch_id": self.dispatch_id,
            "pid": self.pid, "ns_pid": self.ns_pid, "start_ticks": self.start_ticks,
            "executable": dict(self.executable), "released": self.released, "rejected": self.rejected,
            "exit_status": self.exit_status, "exit_observed": self.exit_observed, "lost": self.lost,
            "timed_out": self.timed_out, "interrupted": self.interrupted, "exec_failed": self.exec_failed,
        }


def _take(member: _Member, name: str) -> Optional[int]:
    """Detach one of ``member``'s descriptors. Called only under its domain's
    ``_cond``, so each is taken - and closed by its taker - exactly once, and
    no thread closes or signals a number another thread has since reused."""
    fd = getattr(member, name)
    setattr(member, name, None)
    return fd


def _pipes(count: int) -> List[Tuple[int, int]]:
    made: List[Tuple[int, int]] = []
    try:
        for _ in range(count):
            made.append(os.pipe2(os.O_CLOEXEC))
    except BaseException:
        for pair in made:
            for fd in pair:
                _close(fd)
        raise
    return made


class _KernelDomain:
    """One materialized domain: the launcher process, the init's pidfd, the
    pinned PID and user namespace identities (held open, so neither inode can
    be reused while the domain is accounted), and the members."""

    def __init__(self, *, epoch: str, launcher: "subprocess.Popen[bytes]", sock: socket.socket, init_pidfd: int,
                 identity: Dict[str, Any], pidns_fd: int, userns_fd: int, masked: List[str]) -> None:
        self.epoch = epoch
        self.launcher = launcher
        self._sock = sock
        self.init_pidfd = init_pidfd
        self.identity = identity
        self.pidns: Tuple[int, int] = (identity["pid_namespace"]["dev"], identity["pid_namespace"]["ino"])
        self.userns: Tuple[int, int] = (identity["user_namespace"]["dev"], identity["user_namespace"]["ino"])
        self._pidns_fd = pidns_fd
        self._userns_fd = userns_fd
        self.masked = list(masked)
        self.members: Dict[str, _Member] = {}
        self._cond = threading.Condition()
        self._send_lock = threading.Lock()
        self._spawned: Dict[str, Tuple[int, int]] = {}
        self._spawn_failures: Dict[str, str] = {}
        self._statuses: Dict[str, int] = {}
        self.reaped: List[Tuple[int, int]] = []
        self.anomalies: List[str] = []
        self._channel_closed = False
        self.disposed = False
        self._reader = threading.Thread(target=self._read_loop, name=f"vtcu-helper-domain-{epoch[:8]}", daemon=True)
        self._reader.start()

    # -- materialization ----------------------------------------------------

    @classmethod
    def materialize(cls, *, epoch: str, spawner: _Spawner, masks: List[str],
                    unwitnessed: Optional[List[str]] = None) -> "_KernelDomain":
        """Create one domain, or refuse.  A refusal after the launcher started - when the launcher did not itself
        report refusing before it forked the init - may leave behind a domain whose init existed and was never
        pinned: why is appended to ``unwitnessed`` (its lifecycle's certificate is then ``unproven``)."""
        # Admission before anything of the domain exists - a socket pair included.  It runs on
        # the calling thread: the spawner stays what it was, the thread that starts domain launchers and
        # nothing else.
        missing = _interpreter_refusal()
        if missing is None and not _INIT_SCRIPT.is_file():
            missing = "the helper-domain init program is missing"
        if missing is None:
            missing = _host_refusal()
        if missing is not None:
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, missing, stage="materialize")
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        spec = {"socket_fd": child_sock.fileno(), "supervisor_pid": os.getpid(), "uid": os.getuid(),
                "gid": os.getgid(), "mask": masks, "epoch": epoch}

        def spawn() -> "subprocess.Popen[bytes]":
            # On the spawner thread: the creator the launcher verifies after arming is this very task.
            argv = [sys.executable, "-I", "-S", "-B", str(_INIT_SCRIPT), "launch",
                    json.dumps({**spec, "creator": _creator_token()})]
            return subprocess.Popen(argv, pass_fds=(child_sock.fileno(),), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/", env={},
                                    start_new_session=True)

        try:
            launcher = spawner.run(spawn, _READY_TIMEOUT_S)
        except Exception as exc:
            parent_sock.close()
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"the helper-domain launcher did not start ({exc})",
                          stage="materialize") from exc
        except BaseException:
            parent_sock.close()
            raise
        finally:
            child_sock.close()
        fds: List[int] = []
        # Whether the launcher itself reported refusing before it forked the init: then no process of a domain
        # ever existed.  Any other failure from here on may leave an init that existed and was never pinned.
        refused_before_init = False
        try:
            parent_sock.settimeout(_READY_TIMEOUT_S)
            try:
                data, fds, _flags, _address = socket.recv_fds(parent_sock, _MAX_MESSAGE, 4)
            except OSError as exc:
                raise _Unproven(f"the domain init never reported ready ({exc})") from exc
            parent_sock.settimeout(None)
            try:
                message = json.loads(data.decode("utf-8")) if data else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                message = None
            if not isinstance(message, dict) or message.get("op") != "ready":
                stage = message.get("stage") if isinstance(message, dict) and message.get("op") == "error" else None
                refused_before_init = isinstance(stage, str) and (
                    stage in _LAUNCHER_STAGES or stage.startswith("mask "))
                detail = (f"{message.get('stage')}: {message.get('detail')}" if isinstance(message, dict)
                          and message.get("op") == "error" else "no ready message")
                raise _Unproven(f"the domain could not be established ({detail})")
            if message.get("epoch") != epoch or len(fds) != 1:
                raise _Unproven("the domain's ready message names another epoch or no init pidfd")
            init_pidfd = fds.pop()
            try:
                identity, pidns_fd, userns_fd = _verify_init(init_pidfd, launcher.pid)
            except BaseException:
                _close(init_pidfd)
                raise
        except BaseException as exc:
            # Every failure releases what it created - the received fds, the
            # supervisor's end of the channel (an init exits when it closes)
            # and the launcher, killed and reaped. An interrupt propagates.
            for fd in fds:
                _close(fd)
            parent_sock.close()
            _reap_launcher(launcher, kill=True)
            if unwitnessed is not None and not refused_before_init:
                unwitnessed.append(
                    f"helper domain {epoch[:12]} was not established after its launcher started ({exc}): its init"
                    " may have existed, and no pinned init pidfd witnessed its end")
            if not isinstance(exc, Exception):
                raise
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"helper domain not established: {exc}",
                          stage="materialize", epoch=epoch) from exc
        return cls(epoch=epoch, launcher=launcher, sock=parent_sock, init_pidfd=init_pidfd, identity=identity,
                   pidns_fd=pidns_fd, userns_fd=userns_fd, masked=masks)

    # -- the init's reports -------------------------------------------------

    def _read_loop(self) -> None:
        while True:
            try:
                data, fds, _flags, _address = socket.recv_fds(self._sock, _MAX_MESSAGE, 4)
            except OSError:
                data, fds = b"", []
            if not data:
                for fd in fds:
                    _close(fd)
                with self._cond:
                    self._channel_closed = True
                    self._cond.notify_all()
                return
            try:
                decoded = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                decoded = None
            message: Dict[str, Any] = decoded if isinstance(decoded, dict) else {}
            op, rid = message.get("op"), message.get("rid")
            ns_pid, status = message.get("ns_pid"), message.get("status")
            with self._cond:
                if op == "spawned" and isinstance(rid, str) and len(fds) == 1 and isinstance(ns_pid, int):
                    self._spawned[rid] = (ns_pid, fds.pop())
                elif op == "spawn_failed" and isinstance(rid, str):
                    self._spawn_failures[rid] = str(message.get("detail") or "spawn failed")
                elif op == "exited" and isinstance(rid, str) and isinstance(status, int):
                    self._statuses[rid] = status
                elif op == "reaped" and isinstance(ns_pid, int):
                    self.reaped.append((ns_pid, status if isinstance(status, int) else 0))
                else:
                    self.anomalies.append(f"unexpected init report {str(decoded)[:200]!r}")
                for fd in fds:
                    _close(fd)
                self._cond.notify_all()

    # -- members ------------------------------------------------------------

    def spawn_gated(self, member: _Member, executable: _PinnedExecutable, env: Dict[str, str],
                    xauth_fd: Optional[int]) -> None:
        """Have the init fork ``member`` inside the namespace, gated, and
        prove its membership. Raises a refusal (nothing ran) otherwise; a
        member that failed its proof stays accounted, unreleased, and dies
        with the domain."""
        (gate_r, gate_w), (out_r, out_w), (err_r, err_w), (status_r, status_w) = _pipes(4)
        with self._cond:
            member.gate_w, member.out_r, member.err_r, member.status_r = gate_w, out_r, err_r, status_r
            self.members[member.rid] = member
        # The status pipe's write end stays close-on-exec in the gated child:
        # a successful execve closes it unwritten, any failure after the gate
        # is written to it (``HelperExecFailed``).
        fds = [executable.fd, gate_r, out_w, err_w, status_w] + ([xauth_fd] if xauth_fd is not None else [])
        payload = json.dumps({"op": "spawn", "rid": member.rid, "argv": member.argv, "env": env,
                              "xauth": xauth_fd is not None}).encode("utf-8")
        try:
            with self._send_lock:
                socket.send_fds(self._sock, [payload], fds)
        except OSError as exc:
            self._abandon(member, f"the domain init did not take the spawn ({exc})")
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, "the domain init did not take the spawn",
                          stage="spawn", epoch=self.epoch) from exc
        finally:
            for fd in (gate_r, out_w, err_w, status_w):
                _close(fd)
        deadline = time.monotonic() + _SPAWN_TIMEOUT_S
        spawned, failure = self._take_spawned(member.rid, deadline)
        if spawned is None:
            why = failure or ("the domain init is gone" if self._channel_closed else "no spawn report in time")
            self._abandon(member, why)
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE, f"the helper could not be spawned in its domain ({why})",
                          stage="spawn", epoch=self.epoch)
        with self._cond:
            member.ns_pid, member.pidfd = spawned
        try:
            proof = self._verify_member(member.pidfd, member.ns_pid)
        except (_Unproven, OSError, ValueError) as exc:
            self._abandon(member, f"membership unproven: {exc}")
            raise refusal(_authority.HELPER_MEMBERSHIP_UNPROVEN,
                          f"the gated helper's membership in its operation's domain was not proven ({exc})",
                          stage="membership", epoch=self.epoch, rid=member.rid) from exc
        member.pid, member.start_ticks = proof

    def _take_spawned(self, rid: str, deadline: float) -> Tuple[Optional[Tuple[int, int]], Optional[str]]:
        """The init's claim for ``rid``: ``((ns_pid, pidfd), None)``, or
        ``(None, why)``. A claim, not a fact - :meth:`_verify_member` proves
        it before anything trusts the pidfd."""
        with self._cond:
            while rid not in self._spawned and rid not in self._spawn_failures and not self._channel_closed:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)
            return self._spawned.pop(rid, None), self._spawn_failures.pop(rid, None)

    def _verify_member(self, pidfd: int, ns_pid: int) -> Tuple[int, int]:
        # A gated member cannot have exited on its own: one that has is
        # refused before its (possibly reused) pid is read anywhere.
        if _pidfd_exited(pidfd):
            raise _Unproven("the process exited before its membership was checked")
        pid, nspids = _pid_identity(pidfd)
        if pid <= 0:
            raise _Unproven("the process exited before its membership was checked")
        if len(nspids) < 2 or nspids[0] != pid or nspids[-1] != ns_pid or ns_pid < 2:
            raise _Unproven(f"namespace pids {nspids} do not place pid {ns_pid} below this domain's init")
        if _ns_identity(f"/proc/{pid}/ns/pid") != self.pidns:
            raise _Unproven("the process is not in this domain's PID namespace")
        if _ns_identity(f"/proc/{pid}/ns/user") != self.userns:
            raise _Unproven("the process is not in this domain's user namespace")
        status = _proc_status(pid)
        if int(status.get("PPid", "-1")) != self.identity["init"]["pid"]:
            raise _Unproven("the process is not a child of this domain's init")
        if int((status.get("Uid") or "-1").split()[0]) != os.getuid():
            raise _Unproven("the process does not run as this user")
        ticks = _start_ticks(pid)
        # Bracket: every fact above was read while the pidfd's own process
        # was alive, so they describe it and not a reused pid.
        if _pidfd_exited(pidfd):
            raise _Unproven("the process exited while its membership was checked")
        return pid, ticks

    def _abandon(self, member: _Member, why: str) -> None:
        """Never release ``member``: close its gate (the child exits without
        reaching execve). It is killed only when its membership was proven:
        a pidfd whose process failed the proof may pin anything, and nothing
        outside this domain is ever signalled. An unproven gated child dies
        with the domain. Under ``_cond``, like every change of a member's
        descriptors, so a concurrent disposal never closes or signals a
        number that has since been reused."""
        with self._cond:
            member.rejected = member.rejected or why
            _close(_take(member, "gate_w"))
            if member.pidfd is not None and member.pid is not None:
                try:
                    signal.pidfd_send_signal(member.pidfd, signal.SIGKILL)
                except OSError:
                    pass

    def release(self, member: _Member) -> bool:
        """Open ``member``'s gate. ``False`` when the gated child is gone (it
        never reached execve). Called under the lifecycle lock only."""
        with self._cond:
            gate = _take(member, "gate_w")
            if gate is None:
                return False
            try:
                os.write(gate, _GATE_RELEASE)
            except OSError:
                return False
            finally:
                _close(gate)
            member.released = True
            return True

    def wait(self, member: _Member, timeout: float) -> "subprocess.CompletedProcess[str]":
        """Collect a released member's output and exit. Its pidfd says when it
        exited; its exit status comes from its parent, the init. A member
        whose status never arrives because the domain was disposed under it is
        lost (:class:`HelperDomainLost`). On timeout it is killed, as
        ``subprocess.run`` kills its child."""
        with self._cond:
            if member.pidfd is None or member.out_r is None or member.err_r is None:
                member.lost = True
                raise HelperDomainLost(
                    f"helper {member.helper} was released, then its domain was disposed before its run could "
                    "be collected: it may have produced effects")
            member.waiting = True
        try:
            return self._wait(member, timeout)
        finally:
            with self._cond:
                member.waiting = False
                for name in ("out_r", "err_r", "status_r"):
                    _close(_take(member, name))
                if self.disposed or member.exit_observed:
                    # Its exit is on record: one pidfd held per finished
                    # helper would grow with the operation, never be read.
                    _close(_take(member, "pidfd"))

    def _wait(self, member: _Member, timeout: float) -> "subprocess.CompletedProcess[str]":
        assert member.pidfd is not None and member.out_r is not None and member.err_r is not None
        deadline = time.monotonic() + timeout
        chunks: Dict[int, List[bytes]] = {member.out_r: [], member.err_r: []}
        poller = select.poll()
        for fd in chunks:
            poller.register(fd, select.POLLIN | select.POLLHUP)
        poller.register(member.pidfd, select.POLLIN)
        open_pipes = set(chunks)
        exited_at: Optional[float] = None
        while open_pipes or exited_at is None:
            now = time.monotonic()
            if exited_at is not None and now - exited_at > _PIPE_GRACE_S:
                break  # its descendants may hold the pipes; the domain accounts for them
            if now >= deadline and exited_at is None:
                with self._cond:
                    # Killed at its own timeout while still running - unless
                    # the closure already cut it short (``interrupted``): the
                    # certificate counts each helper under one of the two. One
                    # that exited on its own and is only waiting for its pipes
                    # was not killed and is never counted as timed out.
                    member.timed_out = not member.interrupted
                try:
                    signal.pidfd_send_signal(member.pidfd, signal.SIGKILL)
                except OSError:
                    pass
                member.exit_observed = _pidfd_exited(member.pidfd, 1.0)
                raise subprocess.TimeoutExpired(member.argv, timeout,
                                                output=b"".join(chunks[member.out_r]),
                                                stderr=b"".join(chunks[member.err_r]))
            # Once it has exited, only the pipe grace bounds the wait (its own
            # deadline no longer applies to a helper that ended by itself).
            limit = deadline - now if exited_at is None else exited_at + _PIPE_GRACE_S - now
            try:
                events = poller.poll(max(1, int(limit * 1000)))
            except InterruptedError:
                continue
            for fd, _mask in events:
                if fd == member.pidfd:
                    poller.unregister(fd)
                    exited_at = time.monotonic()
                    continue
                data = os.read(fd, 65536)
                if data:
                    chunks[fd].append(data)
                else:
                    poller.unregister(fd)
                    open_pipes.discard(fd)
        member.exit_observed = True
        # Only the gated child ever held the status pipe's write end (close-on-
        # exec), and it has exited: the read cannot block.
        report = b""
        if member.status_r is not None:
            try:
                report = os.read(member.status_r, 512)
            except OSError:
                report = b""
        status_deadline = time.monotonic() + _STATUS_GRACE_S
        with self._cond:
            while member.rid not in self._statuses and not self._channel_closed:
                remaining = status_deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)
            status = self._statuses.pop(member.rid, None)
        member.exit_status = status
        if report:
            member.exec_failed = report.decode("utf-8", "replace")[:300]
            raise HelperExecFailed(f"helper {member.helper} (pid {member.pid}) was released but never became its "
                                   f"program: {member.exec_failed}")
        if status is None:
            member.lost = True
            raise HelperDomainLost(
                f"helper {member.helper} (pid {member.pid}) ended with no exit status from its domain's init: "
                "the domain was disposed under it, so it may have produced effects before it was killed")
        return subprocess.CompletedProcess(
            member.argv, status,
            b"".join(chunks[member.out_r]).decode("utf-8", "replace"),
            b"".join(chunks[member.err_r]).decode("utf-8", "replace"),
        )

    # -- disposal -----------------------------------------------------------

    def dispose(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        """SIGKILL the pinned init and wait for its pidfd to report exit.

        Kernel invariant relied on (``kernel/pid_namespace.c``,
        ``zap_pid_ns_processes``): a PID namespace's init is released only
        after every other process of the namespace has been killed and
        reaped, and the namespace allocates no process afterwards. The init's
        pidfd reporting exit therefore witnesses that no member, descendant
        or late joiner of THIS namespace (pinned by its held nsfs inode) can
        produce anything any more. Each member's own pidfd is cross-checked
        and must agree."""
        evidence: Dict[str, Any] = {"kill": None, "init_exit_observed": False, "member_exits_unobserved": []}
        with self._cond:
            for member in self.members.values():
                # Released and still running: the kill below cuts its command
                # short, so input it pressed may stay pressed. Closure never
                # releases it; the certificate says so instead. A member its
                # own timeout already killed is ``timed_out``, not cut short by
                # the closure - each helper is counted in one of the two.
                if (member.released and not member.timed_out and member.pidfd is not None
                        and not member.exit_observed and not _pidfd_exited(member.pidfd, 0.0)):
                    member.interrupted = True
        try:
            signal.pidfd_send_signal(self.init_pidfd, signal.SIGKILL)
            evidence["kill"] = "sent"
        except ProcessLookupError:
            evidence["kill"] = "already_exited"
        except OSError as exc:
            evidence["kill"] = f"failed: {exc}"
        evidence["init_exit_observed"] = _pidfd_exited(
            self.init_pidfd, _DISPOSE_TIMEOUT_S if timeout is None else timeout)
        with self._cond:
            self.disposed = True
            members = list(self.members.values())
            for member in members:
                _close(_take(member, "gate_w"))
                if member.pidfd is None:
                    continue
                # Polled under ``_cond``: a waiter closes its member's pidfd
                # only under it, so this number cannot be closed and reused.
                if _pidfd_exited(member.pidfd, 0.0 if evidence["init_exit_observed"] else 0.5):
                    member.exit_observed = True
                else:
                    evidence["member_exits_unobserved"].append(member.rid)
        evidence["launcher_exit"] = _reap_launcher(self.launcher, kill=not evidence["init_exit_observed"])
        self._reader.join(2.0)
        with self._cond:
            for _ns_pid, pidfd in self._spawned.values():
                _close(pidfd)
            self._spawned.clear()
            for member in members:
                if not member.waiting:
                    for name in ("pidfd", "out_r", "err_r", "status_r"):
                        _close(_take(member, name))
        try:
            self._sock.close()
        except OSError:
            pass
        _close(self.init_pidfd)
        _close(self._pidns_fd)
        _close(self._userns_fd)
        self.init_pidfd = self._pidns_fd = self._userns_fd = -1
        return evidence


def _verify_init(pidfd: int, launcher_pid: int) -> Tuple[Dict[str, Any], int, int]:
    """Prove the pidfd pins PID 1 of a fresh PID namespace, forked by this
    supervisor's own launcher into that launcher's new namespaces, and pin
    both namespace identities by holding them open."""
    pid, nspids = _pid_identity(pidfd)
    if pid <= 0 or len(nspids) < 2 or nspids[0] != pid or nspids[-1] != 1:
        raise _Unproven(f"the reported init is not PID 1 of a nested namespace (pid {pid}, NSpid {nspids})")
    if int(_proc_status(pid).get("PPid", "-1")) != launcher_pid:
        raise _Unproven("the reported init is not the launcher's child")
    pidns = _ns_identity(f"/proc/{pid}/ns/pid")
    if pidns == _ns_identity("/proc/self/ns/pid"):
        raise _Unproven("the init shares the supervisor's PID namespace")
    if _ns_identity(f"/proc/{launcher_pid}/ns/pid_for_children") != pidns:
        raise _Unproven("the init's PID namespace is not the one its launcher created")
    userns = _ns_identity(f"/proc/{pid}/ns/user")
    if userns == _ns_identity("/proc/self/ns/user"):
        raise _Unproven("the init shares the supervisor's user namespace")
    pidns_fd = os.open(f"/proc/{pid}/ns/pid", os.O_RDONLY | os.O_CLOEXEC)
    try:
        userns_fd = os.open(f"/proc/{pid}/ns/user", os.O_RDONLY | os.O_CLOEXEC)
    except BaseException:
        _close(pidns_fd)
        raise
    try:
        held = os.fstat(pidns_fd), os.fstat(userns_fd)
        if (held[0].st_dev, held[0].st_ino) != pidns or (held[1].st_dev, held[1].st_ino) != userns:
            raise _Unproven("the namespace identities changed while they were pinned")
        ticks = _start_ticks(pid)
        if _pidfd_exited(pidfd):
            raise _Unproven("the init exited while it was verified")
    except BaseException:
        _close(pidns_fd)
        _close(userns_fd)
        raise
    identity = {
        "pid_namespace": {"dev": pidns[0], "ino": pidns[1]},
        "user_namespace": {"dev": userns[0], "ino": userns[1]},
        "init": {"pid": pid, "start_ticks": ticks},
    }
    return identity, pidns_fd, userns_fd


def _reap_launcher(launcher: "subprocess.Popen[bytes]", *, kill: bool) -> Optional[int]:
    if kill:
        try:
            launcher.kill()
        except OSError:
            pass
    try:
        return launcher.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            launcher.kill()
            return launcher.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            return None


# -- one operation's lifecycle ---------------------------------------------

class HelperDomainLifecycle:
    """The helper domain of ONE admitted operation: owned by its issuer,
    request and grant (and the worker the grant names), identified by a
    fresh ``epoch``. Materialized lazily at the first covered helper, closed
    once by supervisor lifecycle authority."""

    def __init__(self, supervisor: "HelperDomainSupervisor", *, grant_id: str, request_id: str,
                 issuer_instance_id: str, worker_instance_id: Optional[str], display: str) -> None:
        self._supervisor = supervisor
        self.epoch = uuid.uuid4().hex
        self.grant_id = grant_id
        self.request_id = request_id
        self.issuer_instance_id = issuer_instance_id
        self.worker_instance_id = worker_instance_id
        self.display = display
        self._lock = threading.RLock()
        self._closing = threading.Lock()
        self._state = OPEN
        self._domain: Optional[_KernelDomain] = None
        self._unavailable: Optional[AuthorityRefusedError] = None
        self._materialization_failures = 0
        #: Launches of this lifecycle that failed after their launcher started, leaving a domain whose init may have
        #: existed and was never pinned: no completion witness exists for them, so the certificate is ``unproven``.
        self._unwitnessed: List[str] = []
        self._counter = 0
        self._certificate: Optional[Dict[str, Any]] = None
        self._fence: Optional[Dict[str, Any]] = None

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def owner(self) -> Dict[str, Any]:
        return {"issuer_instance_id": self.issuer_instance_id, "request_id": self.request_id,
                "grant_id": self.grant_id, "worker_instance_id": self.worker_instance_id}

    # -- running one covered helper -----------------------------------------

    def run(self, helper: str, argv: Sequence[str], *, origin: str, timeout: float,
            on_release: Callable[[], None], dispatch_id: Optional[str] = None,
            admit: Optional[Callable[[], ContextManager[None]]] = None) -> "subprocess.CompletedProcess[str]":
        """Run one covered helper inside this domain: prepare (validate,
        materialize, spawn gated, prove membership), release under the fence
        lock, then wait. Every failure before release is a refusal - the
        gate was never opened, so nothing ran; after ``on_release`` it may
        have produced effects. ``admit``, when given, re-decides the caller's
        own binding at the gate: entering it refuses if the binding has
        ended, and holding it keeps the binding from ending while the gate
        opens."""
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or not 0 < float(timeout) <= _MAX_HELPER_TIMEOUT_S:
            raise refusal(_authority.HELPER_CONTRACT_REFUSED, f"helper timeout {timeout!r} is out of range",
                          stage="contract")
        try:
            member = self._prepare(helper, list(argv), origin=origin, dispatch_id=dispatch_id)
            self._release(member, admit)
        except AuthorityRefusedError:
            raise
        except Exception as exc:
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                          f"the helper could not be prepared in its domain ({type(exc).__name__}: {exc})",
                          stage="prepare", epoch=self.epoch) from exc
        on_release()
        domain = self._domain
        assert domain is not None
        return domain.wait(member, float(timeout))

    def _prepare(self, helper: str, argv: List[str], *, origin: str, dispatch_id: Optional[str]) -> _Member:
        supervisor = self._supervisor
        supervisor.check_live()
        contract = supervisor.contract(helper)
        if not argv or argv[0] != contract.command:
            raise refusal(_authority.HELPER_CONTRACT_REFUSED,
                          f"argv must start with {contract.command!r}, got {argv[:1]!r}", stage="contract")
        try:
            contract.validate(argv)
        except ValueError as exc:
            raise refusal(_authority.HELPER_CONTRACT_REFUSED, f"{helper} argv refused by its contract ({exc})",
                          stage="contract") from exc
        if origin not in (ORIGIN_SESSION, ORIGIN_WORKER):
            raise refusal(_authority.HELPER_CONTRACT_REFUSED, f"unknown helper origin {origin!r}", stage="contract")
        if origin == ORIGIN_WORKER and contract.session_only:
            raise refusal(_authority.HELPER_CONTRACT_REFUSED,
                          f"{helper} runs only in a session-side helper domain; a worker may not invoke it",
                          stage="contract", epoch=self.epoch)
        executable = supervisor.executable(contract)
        env, xauth_fd = _helper_environment(self.display, contract)
        try:
            with self._lock:
                if self._state != OPEN:
                    raise refusal(_authority.HELPER_DOMAIN_CLOSED,
                                  f"the helper domain of grant {self.grant_id} is {self._state}",
                                  stage="prepare", epoch=self.epoch, grant_id=self.grant_id)
                domain = self._materialize_locked()
                self._counter += 1
                member = _Member(rid=f"{self.epoch[:12]}-{self._counter}", helper=helper, origin=origin,
                                 dispatch_id=dispatch_id, argv=list(argv), executable=executable.summary())
                domain.spawn_gated(member, executable, env, xauth_fd)
                return member
        finally:
            _close(xauth_fd)

    def _materialize_locked(self) -> _KernelDomain:
        if self._domain is not None:
            return self._domain
        if self._unavailable is not None:
            raise self._unavailable
        try:
            self._domain = _materialize_kernel_domain(self.epoch, self._supervisor.spawner, _runtime_masks(),
                                                      self._unwitnessed)
        except AuthorityRefusedError as exc:
            self._materialization_failures += 1
            self._unavailable = exc
            raise
        except Exception as exc:
            # Any failure latches: a later helper of this operation is refused
            # without starting another launcher.
            refused = refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                              f"helper domain not established ({type(exc).__name__}: {exc})",
                              stage="materialize", epoch=self.epoch)
            self._materialization_failures += 1
            self._unavailable = refused
            raise refused from exc
        return self._domain

    def _release(self, member: _Member, admit: Optional[Callable[[], ContextManager[None]]] = None) -> None:
        """Open the member's gate - decided under the lock closure fences
        under, so a member prepared before the fence and paused here is never
        released after it, and inside ``admit`` when the caller gave one, so
        a binding that ended while the helper was prepared releases nothing."""
        domain = self._domain
        assert domain is not None
        with self._lock:
            if self._state != OPEN:
                domain._abandon(member, f"domain {self._state} before release")
                raise refusal(_authority.HELPER_DOMAIN_CLOSED,
                              f"the helper domain of grant {self.grant_id} was closed before this helper was "
                              "released", stage="release", epoch=self.epoch, rid=member.rid)
            opened = False
            try:
                with admit() if admit is not None else contextlib.nullcontext():
                    opened = domain.release(member)
            except BaseException as exc:
                if not opened:
                    why = exc.code if isinstance(exc, AuthorityRefusedError) else type(exc).__name__
                    domain._abandon(member, f"not admitted at release ({why})")
                raise
            if not opened:
                domain._abandon(member, "gate refused: the gated helper was gone before release")
                raise refusal(_authority.HELPER_MEMBERSHIP_UNPROVEN,
                              "the gated helper was gone before it was released", stage="release",
                              epoch=self.epoch, rid=member.rid)

    # -- closure ------------------------------------------------------------

    def close(self, cause: str) -> Dict[str, Any]:
        """Dispose this domain under supervisor lifecycle authority and return
        its closure certificate. Idempotent; concurrent closers get the same
        certificate. Uses no grant authority, records no effect and changes
        no ledger: a revoked or retired grant stays exactly that."""
        if cause not in CLOSURE_CAUSES:
            raise ValueError(f"{cause!r} is not a helper-domain closure cause")
        # A forked child that inherited this lifecycle has no authority over
        # its parent's domain: it must never signal the parent's init.
        self._supervisor.check_live()
        with self._closing:
            with self._lock:
                if self._certificate is not None:
                    return json.loads(json.dumps(self._certificate))
                self._state = CLOSING
                self._fence = {"cause": cause, "at": time.time()}
                domain = self._domain
            evidence: Optional[Dict[str, Any]] = None
            error: Optional[str] = None
            if domain is not None:
                try:
                    evidence = domain.dispose()
                except Exception as exc:
                    error = f"disposal raised {type(exc).__name__}: {exc}"
            certificate = self._certificate_for(domain, evidence, error)
            with self._lock:
                self._state = CLOSED
                self._certificate = certificate
            self._supervisor.forget(self)
            return json.loads(json.dumps(certificate))

    def certificate(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._certificate)) if self._certificate is not None else None

    def _certificate_for(self, domain: Optional[_KernelDomain], evidence: Optional[Dict[str, Any]],
                         error: Optional[str]) -> Dict[str, Any]:
        reasons: List[str] = []
        members = list(domain.members.values()) if domain is not None else []
        if error is not None:
            reasons.append(error)
        reasons.extend(self._unwitnessed)
        if domain is not None and evidence is not None:
            if not evidence["init_exit_observed"]:
                reasons.append(f"the init's exit was not observed (kill: {evidence['kill']})")
            if evidence["member_exits_unobserved"]:
                reasons.append("member exits not observed: " + ", ".join(evidence["member_exits_unobserved"]))
            unaccounted = [m.rid for m in members if m.pidfd is None and m.pid is None and m.rejected is None]
            if unaccounted:
                reasons.append("members without identity: " + ", ".join(unaccounted))
        certificate: Dict[str, Any] = {
            "protocol": PROTOCOL,
            "scope": CERTIFICATE_SCOPE,
            "status": UNPROVEN if reasons else CONFIRMED,
            "owner": self.owner,
            "epoch": self.epoch,
            "supervisor": {"instance_id": self._supervisor.instance_id, "boot_id": self._supervisor.boot_id},
            "fence": dict(self._fence or {}),
            "materialized": domain is not None,
            "domain": None if domain is None else {**json.loads(json.dumps(domain.identity)),
                                                     "masked": list(domain.masked)},
            "members": {
                "count": len(members),
                "released": sum(1 for m in members if m.released),
                "unreleased": sum(1 for m in members if not m.released),
                "rejected": sum(1 for m in members if m.rejected and not m.released),
                "exits_observed": sum(1 for m in members if m.exit_observed),
                "lost": sum(1 for m in members if m.lost),
                "interrupted": sum(1 for m in members if m.interrupted),
                "timed_out": sum(1 for m in members if m.timed_out),
                "by_origin": {origin: sum(1 for m in members if m.origin == origin)
                              for origin in sorted({m.origin for m in members})},
            },
            "descendants_reaped": len(domain.reaped) if domain is not None else 0,
            "evidence": None if evidence is None else {
                "kernel_witness": "pid_namespace_init_exit",
                "init_kill": evidence["kill"],
                "init_exit_observed": evidence["init_exit_observed"],
                "launcher_exit": evidence.get("launcher_exit"),
            },
            **CERTIFICATE_NON_CLAIMS,
        }
        if certificate["members"]["interrupted"] or certificate["members"]["timed_out"]:
            # Killed mid-command - by this closure or by its own timeout - a
            # helper may have left a key or button pressed, and nothing here
            # released it (an X server with autorepeat keeps repeating it).
            certificate["held_input"] = HELD_INPUT_POSSIBLE
        if self._materialization_failures:
            certificate["materialization_failures"] = self._materialization_failures
        if reasons:
            certificate["reasons"] = reasons
        return certificate

    def ledger(self) -> Dict[str, Any]:
        """The detailed accounting behind the certificate: every member with
        its kernel identity, the orphans the init reaped, anomalies."""
        with self._lock:
            domain = self._domain
            return {
                "owner": self.owner, "epoch": self.epoch, "state": self._state,
                "members": [m.row() for m in domain.members.values()] if domain is not None else [],
                "reaped": [list(row) for row in domain.reaped] if domain is not None else [],
                "anomalies": list(domain.anomalies) if domain is not None else [],
                "certificate": json.loads(json.dumps(self._certificate)) if self._certificate else None,
            }


def _materialize_kernel_domain(epoch: str, spawner: _Spawner, masks: List[str],
                               unwitnessed: Optional[List[str]] = None) -> _KernelDomain:
    """Seam: the one place a kernel domain is created."""
    return _KernelDomain.materialize(epoch=epoch, spawner=spawner, masks=masks, unwitnessed=unwitnessed)


# -- the supervisor ----------------------------------------------------------

#: Where this build's covered-helper contracts live: beside the grammar they
#: validate. Resolved by name at first use, so this generic platform module
#: never imports a backend at import time (the backend imports it).
_DEFAULT_CONTRACT_MODULE = "src.backends.linux._helpers"
_DEFAULT_CONTRACT_NAMES = ("XDOTOOL_HELPER_CONTRACT", "ICCCM_CLOSE_HELPER_CONTRACT")


def _default_contracts() -> Dict[str, HelperContract]:
    module = importlib.import_module(_DEFAULT_CONTRACT_MODULE)
    contracts = [getattr(module, name) for name in _DEFAULT_CONTRACT_NAMES]
    if not all(isinstance(contract, HelperContract) for contract in contracts):
        raise TypeError("a default helper contract is not a HelperContract")
    return {contract.name: contract for contract in contracts}


class HelperDomainSupervisor:
    """Owns every helper-domain lifecycle of this process, independently of
    any worker: a worker's death leaves its operations' domains, members and
    accounting here."""

    def __init__(self, contracts: Optional[Mapping[str, HelperContract]] = None) -> None:
        self.instance_id = uuid.uuid4().hex
        self.boot_id = _boot_id()
        self.pid = os.getpid()
        self._contracts: Optional[Dict[str, HelperContract]] = dict(contracts) if contracts is not None else None
        self._lock = threading.Lock()
        self._lifecycles: Dict[str, HelperDomainLifecycle] = {}
        #: Grants whose domain was closed: one never gets another (a closure
        #: revives nothing). One id per operation, like the grant ledgers'.
        self._closed_grants: set[str] = set()
        self._pinned: Dict[str, _PinnedExecutable] = {}
        #: Pins a re-pin replaced. Kept open: a spawn in flight may still be
        #: handing one to an init, and a closed descriptor number can be reused.
        self._superseded: List[_PinnedExecutable] = []
        self.spawner = _Spawner()

    def check_live(self) -> None:
        if os.getpid() != self.pid:
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                          "this helper-domain supervisor belongs to another process (a fork inherited it)",
                          stage="supervisor")

    def contract(self, name: str) -> HelperContract:
        with self._lock:
            if self._contracts is None:
                self._contracts = _default_contracts()
            contract = self._contracts.get(name)
        if contract is None:
            raise refusal(_authority.HELPER_CONTRACT_REFUSED, f"{name!r} is not a registered helper", stage="contract")
        return contract

    def executable(self, contract: HelperContract) -> _PinnedExecutable:
        """The pinned executable of ``contract``, re-pinned when the located
        file changed (a package upgrade): never an unpinned path."""
        with self._lock:
            current = self._pinned.get(contract.name)
        if current is not None:
            try:
                st = os.stat(current.path)
                if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) == current.key():
                    located = shutil.which(contract.command)
                    if located is not None and os.path.realpath(located) == current.path:
                        return current
            except OSError:
                pass
        pinned = _pin_executable(contract.command)
        with self._lock:
            previous = self._pinned.get(contract.name)
            self._pinned[contract.name] = pinned
            if previous is not None and previous is not pinned:
                self._superseded.append(previous)
        return pinned

    def open_lifecycle(self, grant: "_authority.OperationGrant") -> HelperDomainLifecycle:
        """Open the (still unmaterialized) helper domain of one admitted
        operation's grant. A grant opens exactly one, ever."""
        environment = grant.environment_identity
        display = environment.get("display") if isinstance(environment, Mapping) else ""
        lifecycle = HelperDomainLifecycle(
            self, grant_id=grant.grant_id, request_id=grant.request_id,
            issuer_instance_id=grant.issuer_instance_id, worker_instance_id=grant.worker_instance_id,
            display=str(display or ""),
        )
        with self._lock:
            if grant.grant_id in self._lifecycles or grant.grant_id in self._closed_grants:
                raise ValueError(f"grant {grant.grant_id} already owns or owned a helper domain")
            self._lifecycles[grant.grant_id] = lifecycle
        return lifecycle

    def lifecycle(self, grant_id: str) -> Optional[HelperDomainLifecycle]:
        with self._lock:
            return self._lifecycles.get(grant_id)

    def forget(self, lifecycle: HelperDomainLifecycle) -> None:
        with self._lock:
            if self._lifecycles.get(lifecycle.grant_id) is lifecycle:
                del self._lifecycles[lifecycle.grant_id]
                self._closed_grants.add(lifecycle.grant_id)

    def open_lifecycles(self) -> List[HelperDomainLifecycle]:
        with self._lock:
            return list(self._lifecycles.values())

    def close_owned_by(self, issuer_instance_id: str, cause: str) -> List[Dict[str, Any]]:
        return [lifecycle.close(cause) for lifecycle in self.open_lifecycles()
                if lifecycle.issuer_instance_id == issuer_instance_id]

    def shutdown(self, cause: str = CAUSE_SUPERVISOR_SHUTDOWN) -> List[Dict[str, Any]]:
        if os.getpid() != self.pid:
            return []
        return [lifecycle.close(cause) for lifecycle in self.open_lifecycles()]


_PROCESS_LOCK = threading.Lock()
_PROCESS: Dict[str, HelperDomainSupervisor] = {}


def process_supervisor() -> HelperDomainSupervisor:
    """This process's supervisor (created on first use, disposed at exit)."""
    with _PROCESS_LOCK:
        current = _PROCESS.get("supervisor")
        if current is None or current.pid != os.getpid():
            current = HelperDomainSupervisor()
            _PROCESS["supervisor"] = current
            atexit.register(current.shutdown)
        return current


def existing_process_supervisor() -> Optional[HelperDomainSupervisor]:
    with _PROCESS_LOCK:
        current = _PROCESS.get("supervisor")
    return current if current is not None and current.pid == os.getpid() else None


def receipt_certificate(certificate: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """The certificate a receipt carries: every one of a domain that existed,
    and any that is not confirmed. An operation that never created a covered
    helper carries none (its receipt is unchanged)."""
    if not isinstance(certificate, Mapping):
        return None
    if certificate.get("materialized") or certificate.get("status") != CONFIRMED:
        return json.loads(json.dumps(dict(certificate)))
    return None


# -- the worker's channel ----------------------------------------------------

class HelperChannelServer:
    """The supervisor's end of one AT-SPI worker process's helper channel.

    A worker never starts a covered helper itself: its sink asks here, and
    ``authorize`` (the worker's client) admits the request only for the
    dispatch that client has in flight to exactly that worker, returning that
    grant's lifecycle and the admission the gate re-decides it under. The
    helper then runs in the supervisor's domain, so it and its accounting
    outlive the worker.

    However its serving thread ends - the issuer closed it, the worker closed
    its end, a read or a reply failed, or a defect raised - it records why
    (:meth:`status`) and releases its socket, so the worker's next request
    fails at once instead of waiting out its deadline. Nothing restarts it:
    the worker's covered helpers then refuse until the worker is replaced."""

    def __init__(self, sock: socket.socket,
                 authorize: Callable[[Mapping[str, Any]],
                                     Tuple[HelperDomainLifecycle, Callable[[], ContextManager[None]]]],
                 name: str = "vtcu-helper-channel") -> None:
        self._sock = sock
        self._sock_lock = threading.Lock()
        self._authorize = authorize
        self._thread = threading.Thread(target=self._serve, name=name, daemon=True)
        self.closed = False
        self._ended: Optional[Dict[str, Any]] = None

    def start(self) -> "HelperChannelServer":
        self._thread.start()
        return self

    def status(self) -> Dict[str, Any]:
        """``{"state": "serving"}``, ``{"state": "ended", "cause", "at",
        "error"?}`` once its thread stopped, or ``{"state": "not_started"}``."""
        ended = self._ended
        if ended is not None:
            return {"state": "ended", **ended}
        return {"state": "serving" if self._thread.is_alive() else "not_started"}

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._release_socket()

    def _release_socket(self) -> None:
        with self._sock_lock:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass

    def _serve(self) -> None:
        cause, error = "crashed", None
        try:
            cause, error = self._serve_requests()
        except Exception as exc:  # a serving defect: recorded, never silent
            cause, error = "crashed", f"{type(exc).__name__}: {exc}"
        finally:
            ended: Dict[str, Any] = {"cause": "closed" if self.closed else cause, "at": round(time.time(), 3)}
            if error is not None and not self.closed:
                ended["error"] = error[:300]
            self._ended = ended
            self._release_socket()

    def _serve_requests(self) -> Tuple[str, Optional[str]]:
        """Serve until the channel ends; returns ``(cause, error)``."""
        try:
            reader = self._sock.makefile("rb")
        except OSError as exc:
            return "read_failed", f"{type(exc).__name__}: {exc}"
        with reader:
            while True:
                try:
                    line = reader.readline(_MAX_MESSAGE)
                except (OSError, ValueError) as exc:
                    return "read_failed", f"{type(exc).__name__}: {exc}"
                if not line:
                    return "worker_closed", None
                if not line.endswith(b"\n"):
                    # A request is a whole line. A tail cut off by the end of
                    # the stream (a worker whose send failed part-way) or by
                    # the length limit is never acted on: the channel ends
                    # instead, so a request the worker could not finish
                    # sending can never run.
                    return "read_failed", "an unterminated request line (end of stream or over the length limit)"
                try:
                    request = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    request = None
                reply = self.handle(request)
                try:
                    self._sock.sendall(json.dumps(reply, separators=(",", ":")).encode("utf-8") + b"\n")
                except OSError as exc:
                    return "reply_failed", f"{type(exc).__name__}: {exc}"

    def handle(self, request: Any) -> Dict[str, Any]:
        rid = request.get("id") if isinstance(request, dict) else None
        if not isinstance(request, dict) or request.get("op") != "run":
            return {"id": rid, "released": False, "refused": {
                "code": _authority.HELPER_CONTRACT_REFUSED, "detail": "not a helper run request"}}
        released: List[bool] = []
        try:
            lifecycle, admit = self._authorize(request)
            argv, timeout = request.get("argv"), request.get("timeout")
            if not isinstance(argv, list) or not all(isinstance(part, str) for part in argv):
                raise refusal(_authority.HELPER_CONTRACT_REFUSED, "argv is not a list of strings", stage="contract")
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise refusal(_authority.HELPER_CONTRACT_REFUSED, f"timeout {timeout!r} is not a number",
                              stage="contract")
            result = lifecycle.run(str(request.get("helper") or ""), [str(part) for part in argv],
                                   origin=ORIGIN_WORKER, dispatch_id=str(request.get("dispatch_id") or ""),
                                   timeout=float(timeout), on_release=lambda: released.append(True), admit=admit)
        except AuthorityRefusedError as exc:
            if released:
                return {"id": rid, "released": True, "lost": f"refused after release ({exc.code})"}
            return {"id": rid, "released": False,
                    "refused": {"code": exc.code, "detail": str(exc), "receipt": _json_safe(exc.receipt)}}
        except subprocess.TimeoutExpired:
            return {"id": rid, "released": True, "timeout": True}
        except HelperExecFailed as exc:
            return {"id": rid, "released": True, "exec_failed": str(exc)}
        except HelperDomainLost as exc:
            return {"id": rid, "released": True, "lost": str(exc)}
        except Exception as exc:
            return {"id": rid, "released": True if released else None, "lost": f"{type(exc).__name__}: {exc}"}
        return {"id": rid, "released": True, "returncode": result.returncode,
                "stdout": result.stdout, "stderr": result.stderr}


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


class _ChannelBroken(Exception):
    """The worker's helper channel gave no reply to one request.
    ``delivered`` is ``False`` when the request can never have reached the
    supervisor as one - the channel was already broken, or its send failed
    before the request's terminating newline was handed to the socket - so
    nothing of it can have run; ``True`` once that newline's send began (a
    send that raises may still have delivered it) or the reply never came,
    so whether it ran is unknown. ``facts`` say why."""

    def __init__(self, delivered: bool, facts: Mapping[str, Any]) -> None:
        super().__init__(str(facts.get("cause") or "broken"))
        self.delivered = delivered
        self.facts = dict(facts)


class _WorkerChannel:
    """The worker's end of its helper channel (one request at a time).

    Once broken it is never used again - no later reply can be mistaken for
    an earlier request's - and its socket is closed, so the supervisor's end
    learns at once. It records why (``cause``: ``no_reply``,
    ``supervisor_closed``, ``send_failed`` or ``receive_failed``) and when."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._lock = threading.Lock()
        self._buffer = b""
        self._counter = 0
        self.broken = False
        self._broken_facts: Optional[Dict[str, Any]] = None

    def status(self) -> Dict[str, Any]:
        """``{"state": "open"}`` or ``{"state": "broken", "cause", "since",
        "error"?}``. Read without the request lock: a request in flight
        must not hide the state."""
        facts = self._broken_facts
        return {"state": "open"} if facts is None else {"state": "broken", **facts}

    def _break(self, cause: str, exc: Optional[BaseException] = None) -> Dict[str, Any]:
        facts: Dict[str, Any] = {"cause": cause, "since": round(time.time(), 3)}
        if exc is not None:
            facts["error"] = f"{type(exc).__name__}: {exc}"[:300]
        self._broken_facts = facts
        self.broken = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        return dict(facts)

    def call(self, message: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        """The supervisor's reply to ``message``; :class:`_ChannelBroken`
        when there is none."""
        with self._lock:
            if self.broken:
                raise _ChannelBroken(False, self._broken_facts or {})
            self._counter += 1
            message = {**message, "id": self._counter}
            deadline = time.monotonic() + timeout
            # The request line goes out in two sends - its body, then its
            # terminating newline alone - because the supervisor acts only on
            # a newline-terminated line and ends the channel on any other
            # (``_serve_requests``), and JSON never carries a raw newline. A
            # failure before the newline's send began left the supervisor at
            # most an unterminated line: nothing of it can run. From that send
            # on, a raise proves nothing: ``sendall`` can raise after every
            # byte left (a signal handler raising once the data is out), so
            # the request may have reached the supervisor and stays unknown.
            frame = json.dumps(message, separators=(",", ":")).encode("utf-8")
            terminating = False
            try:
                self._sock.settimeout(timeout)
                self._sock.sendall(frame)
                terminating = True
                self._sock.sendall(b"\n")
            except OSError as exc:
                raise _ChannelBroken(terminating, self._break("send_failed", exc)) from None
            try:
                while True:
                    while b"\n" in self._buffer:
                        raw, self._buffer = self._buffer.split(b"\n", 1)
                        try:
                            reply = json.loads(raw.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            continue
                        if isinstance(reply, dict) and reply.get("id") == message["id"]:
                            return reply
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("no reply")
                    self._sock.settimeout(remaining)
                    chunk = self._sock.recv(_MAX_MESSAGE)
                    if not chunk:
                        raise _ChannelBroken(True, self._break("supervisor_closed"))
                    self._buffer += chunk
            except TimeoutError:
                # Whatever is in flight is now unknown; the channel is never
                # reused, so no later reply can be mistaken for this one's.
                raise _ChannelBroken(True, self._break("no_reply")) from None
            except OSError as exc:
                raise _ChannelBroken(True, self._break("receive_failed", exc)) from None


class RemoteHelperDomain:
    """A worker sink's binding to its operation's domain: one grant, one
    dispatch, reached only through the supervisor - or, when this worker has
    no usable channel, the refusal that says why and that it lasts."""

    def __init__(self, channel: Optional[_WorkerChannel], grant_id: str, dispatch_id: str) -> None:
        self._channel = channel
        self.grant_id = grant_id
        self.dispatch_id = dispatch_id

    def run(self, helper: str, argv: Sequence[str], *, origin: str, timeout: float,
            on_release: Callable[[], None], dispatch_id: Optional[str] = None) -> "subprocess.CompletedProcess[str]":
        channel = self._channel
        if channel is None:
            raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                          "this AT-SPI worker has no helper channel to its supervisor (it never adopted one), so "
                          "none of its covered helpers can run while it lives",
                          stage="binding", channel="absent", until=UNTIL_WORKER_REPLACED)
        try:
            reply = channel.call({"op": "run", "grant_id": self.grant_id, "dispatch_id": self.dispatch_id,
                                  "helper": helper, "argv": list(argv), "timeout": timeout},
                                 float(timeout) + _CHANNEL_MARGIN_S)
        except _ChannelBroken as broken:
            cause = broken.facts.get("cause")
            if not broken.delivered:
                raise refusal(_authority.HELPER_DOMAIN_UNAVAILABLE,
                              f"this AT-SPI worker's helper channel to its supervisor is broken ({cause}) and is "
                              "never reused, so none of its covered helpers can run while it lives",
                              stage="binding", channel="broken", **broken.facts,
                              until=UNTIL_WORKER_REPLACED) from None
            raise HelperDomainLost(f"the helper channel to the supervisor broke ({cause}) after the helper was "
                                   "requested; whether it ran is unknown", released=None) from None
        released = reply.get("released")
        if released is False:
            raw_refused = reply.get("refused")
            refused: Dict[str, Any] = raw_refused if isinstance(raw_refused, dict) else {}
            raw_receipt = refused.get("receipt")
            receipt: Dict[str, Any] = raw_receipt if isinstance(raw_receipt, dict) else {}
            raise AuthorityRefusedError(str(refused.get("code") or _authority.HELPER_DOMAIN_UNAVAILABLE),
                                        str(refused.get("detail") or "the supervisor refused the helper"),
                                        receipt=receipt)
        if released is not True:
            raise HelperDomainLost(f"the supervisor could not say whether the helper ran ({reply.get('lost')})",
                                   released=None)
        on_release()
        returncode = reply.get("returncode")
        if isinstance(returncode, int) and not isinstance(returncode, bool):
            return subprocess.CompletedProcess(list(argv), returncode, str(reply.get("stdout") or ""),
                                               str(reply.get("stderr") or ""))
        if reply.get("exec_failed"):
            raise HelperExecFailed(str(reply.get("exec_failed")))
        if reply.get("timeout") is True:
            raise subprocess.TimeoutExpired(list(argv), timeout)
        raise HelperDomainLost(str(reply.get("lost") or "the helper's run was lost in its domain"))


_WORKER: Dict[str, _WorkerChannel] = {}


def open_worker_channel() -> bool:
    """Worker start-up: adopt the channel the supervisor passed at spawn
    (:data:`CHANNEL_ENV`). ``True`` once adopted, so the init reply may name
    the protocol; without it every covered helper of this worker refuses."""
    spec = os.environ.pop(CHANNEL_ENV, None)
    if not spec:
        return False
    try:
        fd = int(spec)
        os.fstat(fd)
        os.set_inheritable(fd, False)
        sock = socket.socket(fileno=fd)
        if sock.family != socket.AF_UNIX:
            sock.detach()
            return False
    except (ValueError, OSError):
        return False
    _WORKER["channel"] = _WorkerChannel(sock)
    return True


def worker_binding(grant_id: str, dispatch_id: str) -> RemoteHelperDomain:
    """The binding a worker's ingress installs for one dispatch. It decides
    at each covered helper whether this worker's channel can carry it: with
    no channel, or a broken one, the helper refuses ``helper_domain_unavailable``
    and says which (``channel``) - a refusal that lasts until the worker is
    replaced - before anything is sent."""
    return RemoteHelperDomain(_WORKER.get("channel"), grant_id, dispatch_id)


def worker_channel_status() -> Dict[str, Any]:
    """This worker's end of its helper channel: ``{"state": "absent"}`` (it
    never adopted one), ``{"state": "open"}``, or ``{"state": "broken",
    "cause", "since", "error"?}``."""
    channel = _WORKER.get("channel")
    return {"state": "absent"} if channel is None else channel.status()


__all__ = [
    "PROTOCOL", "CERTIFICATE_SCOPE", "CHANNEL_ENV", "CONFIRMED", "UNPROVEN", "OPEN", "CLOSING", "CLOSED",
    "CERTIFICATE_NON_CLAIMS", "HELD_INPUT_POSSIBLE", "UNTIL_WORKER_REPLACED",
    "CAUSE_OPERATION_RETIRED", "CAUSE_SESSION_CLOSED", "CAUSE_SUPERVISOR_SHUTDOWN", "CLOSURE_CAUSES",
    "ORIGIN_SESSION", "ORIGIN_WORKER", "EXIT_NOT_RELEASED", "HelperContract", "HelperDomainLost",
    "HelperDomainLifecycle", "HelperDomainSupervisor", "HelperChannelServer", "RemoteHelperDomain",
    "process_supervisor", "existing_process_supervisor", "receipt_certificate", "refusal",
    "lasting_refusal_reason", "open_worker_channel", "worker_binding", "worker_channel_status",
]
