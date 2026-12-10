"""Sandbox birth and closure: no sandbox runs before its owner holds a verified kernel handle to it.

Global R1 (lifetime ownership).  Every bubblewrap sandbox a worker runtime builds - the confinement probe, the
font warm, the readiness probes, payloads, the supervisor's bounded payload, the Xvfb and session-bus daemons -
carries a *birth gate*:

* bubblewrap is given ``--info-fd`` and ``--block-fd``.  Its launcher publishes the local PID of the sandbox's
  PID-namespace init on the info pipe; the init blocks on the gate after its namespace setup and before it forks
  the command.  Nothing the command names runs while the gate is closed.
* The gate descriptor the sandbox inherits is the pipe re-opened read-write, so the init is itself one of the
  pipe's writers: the gate never reads end-of-file.  Only a byte the owner writes releases it.  An owner that
  dies, abandons the launch or is interrupted before releasing leaves the sandbox held - it never runs the
  command (fail closed).  Closing the owner's end without writing releases nothing.
* Before releasing, the owner *pins* the init: a pidfd (registered in descriptor custody before it exists) to the
  process the launcher named, verified to be the init of a fresh PID namespace (``NSpid`` ending in 1, the
  namespace the launcher reported), holding this very gate pipe at the number the command gave it - only a
  process born of this launch holds that pipe - and to hang off the launch's own process chain, whose every link
  is checked against the process ids the owner itself created.  The pidfd is confirmed not to have exited after
  those observations, so they were of the pinned process and not of a reused PID.
* The release byte is written only once the pinned init is observed blocked reading its gate - after its whole
  namespace setup - and its chain is observed intact, so a released init was gated and bound at the moment the
  byte reached it.  An owner that dies before that moment leaves it held.
* Killing the init through its pidfd ends the whole sandbox: SIGKILL from an ancestor namespace is forced, and
  the kernel kills every other member of its namespace with it.  The init's pidfd reports exit only once every
  other process of its namespace has been reaped, so that report is the closure witness - an identity-pinned
  kernel fact, not a name scan, an exit status or a missing socket.

Lifetime, Alternative F: the launcher is a namespace of its own.  The owner (or the daemon's keeper) starts a
launcher through ``lifetime_argv`` - or, for a keeper itself, through ``bound_popen`` - from ONE long-lived
thread, because ``PR_SET_PDEATHSIG`` is keyed to the creating *thread*:

    owner | keeper --> U (the launcher: armed to the creating thread) --> I (PID 1 of U's fresh user/PID/mount
    namespace; armed to U) --> W (bubblewrap, an ordinary member of that namespace) --> C1 (bubblewrap's sandbox
    init, PID 1 of the nested namespace) --> the command

The kernel holds every edge of that chain: U dies when the thread that created it dies, I when U dies, and I's
death makes the kernel kill the whole namespace through ``zap_pid_ns_processes`` - a stopped, unarmed C1 and its
descendants included.  Ending a launch therefore needs no process of it to run again: each parent-death signal is
delivered and each namespace zapped by the kernel itself.  What still needs the owner to be scheduled is the
*observation* of that end (a receipt, a closure witness), and nothing here bounds how soon that happens.  So an
owner that dies after its release takes its sandbox with it, instead of leaving a released init that had not yet
armed its own parent-death signal.  I forwards the signals a supervised stop sends, so the daemon behind ``stop()`` still
receives the SIGTERM that stop intends.  Gated launches through ``GatedPopen`` are namespaced this way too, and only that
chain is ever admitted: a plain ``Popen`` of the command holds its gate inertly - ``pin`` refuses to authorize a
sandbox whose init does not hang off a verified namespace chain.

Ownership is by handle, not by ancestry: a keeper's or launcher's death reparents the sandbox to an outside reaper
(on this host the WSL session relay), but the owner still holds the init's pidfd, ends the sandbox and witnesses
its closure.  A launch whose launcher published nothing, or whose publication does not verify, is *contained* by the
gate pipe itself: every process born of the launch holds the pipe until the gate is released, and the gate was
never released, so the processes still holding it (found by pipe inode among processes started after the gate
was made) are exactly what can still run; they are killed through pidfds.  That containment is not the launch's
completion witness - only the pinned init's pidfd is.  A launch whose sandbox side never reached a process
(never handed out, or handed to a creating call that made none) is closed: no sandbox of it can exist.  Once its
sandbox side may have reached one - a launcher or keeper was started with it, something was published, a process
was seen holding the gate, or the creating call made a process - a launch whose init was never pinned stays
``unproven`` whatever its containment found: an empty holder scan, a launcher that died, a creating thread that
ended or an init that could not be pinned is no evidence that its namespace ended.  An unwitnessed closure is
``unproven``: never read as clean.

A gate whose release cannot be *proven* - the init's system call is unobservable (an unknown architecture, a
stricter ptrace policy, a procfs without ``syscall``), the observation keeps being refused past the transient
window, the init ended, or it did not reach its gate in time - is never released.  The launch is ended, the
reason is kept in ``gate_observation``/``detail`` and carried by every receipt that quotes the gate, and
``SandboxUnattested`` is raised: a launch whose gate could not be observed did not run its command, and no caller
may read its absence as a clean launch.

Release against teardown (a ``held=False`` gated sandbox is a protected member
too).  A gate a runtime builds carries that runtime's release fence and writes its byte only inside it: the fence
holds the lock the runtime's ``stop()`` and ``revoke()`` take to begin, and writes only while neither has begun.
A release therefore completes before a teardown begins, or - wherever the teardown overtook it: before the gate
observation, during it, or between it and the write - it is refused like an unprovable one: no byte, the launch
ended through its init's pidfd and witnessed, ``SandboxUnattested``.  The lock is taken for the latch read and
the one-byte write alone, never for the observation, so a release in flight holds a teardown's begin back for no
more than that write.  The write is handed to the fence as one C-level call, and the fence reads its latches and
makes that call in one C-level step: a teardown begun on the releasing thread itself - a signal handler that
calls ``stop()`` re-enters the lock - lands before the read or after the write, never between them.  A held
daemon's owner key is written the same way.

Creation against teardown.  The first process of every launch - a daemon's keeper, a payload's or
probe's launcher - is created by the owner's lifetime thread, inside the creation fence of the runtime that built
the launch's gate (``_Request.start``, ``SandboxGate.create``): under a lock of that runtime the fence reads the
begin latches and, when neither is set, makes the creating call.  ``stop()`` and ``revoke()`` set their latch
under the same lock, so a process of a launch is created before a teardown begins or it is not created
(``SandboxUnattested``, ``ECANCELED``, nothing launched): a dispatch its runtime admitted before a teardown
creates nothing after it, and a teardown begun from a signal handler on the launching thread is ordered like any
other, because the creating call is never made on that thread.  A teardown waits for a creating call in flight
no longer than its own timeout; one that outlasts it is named in the teardown's receipt, which is then not
clean.  A launch created before the begin and not yet released is never released, and is ended and witnessed by
the call that launched it, or stays ``unproven`` there.

What this does not do (the open global-R1 edge): bind a sandbox to its owner's death *at
creation*.  The owner's thread arms ``PR_SET_PDEATHSIG`` after ``fork``, and so does I; between ``fork`` and the
arm the process holds no sandbox authority and executes nothing (it must first pass the arm-then-check proof),
but no reviewed primitive binds the edge at ``clone`` time, so the strict D2 wording is not claimed as
met.  Same-user processes are not in this threat model: one that reads this process's descriptors through
``/proc`` can hold or release a gate.
"""

from __future__ import annotations

import atexit
import errno
import grp
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import threading
import time
import weakref
from functools import lru_cache, partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..cell_a2 import begin_cell_exit, cell_required, normalize_worker_thread, owner_refusal as _cell_owner_refusal
from .descriptor_custody import (
    STDIO_LIMIT,
    CustodyEntry,
    CustodyError,
    CustodyRoot,
    capture_dup,
    capture_open,
    capture_pidfd,
    capture_pipe,
    release,
    release_all,
    uncertain_error,
)
from . import host_admission as _host_admission
from .lock_custody import CustodyLock, holding
from ._sandbox_launcher import (
    HOLD_OWNER_KEY_ENV,
    HOLD_SCRIPT,
    exit_status,
    gid_mapped_here,
    complete_owner_credential_map,
)

__all__ = [
    "CLOSED",
    "CLOSURE_GRACE_S",
    "CLOSURE_TIMEOUT_S",
    "GATE_DENIED_S",
    "GATE_POLL_S",
    "HOLD_OWNER_KEY_ENV",
    "GatedPopen",
    "HANDED",
    "HELD",
    "LAUNCHER_EXEC_FAILED",
    "LAUNCHER_REFUSED",
    "LIFETIME_POLL_S",
    "LIFETIME_TIMEOUT_S",
    "LifetimeSpawner",
    "LifetimeUnavailable",
    "PIN_TIMEOUT_S",
    "PINNED",
    "PinnedInit",
    "RELEASED",
    "SETTLE_PASSES",
    "SandboxClosureUnproven",
    "SandboxGate",
    "SandboxUnattested",
    "UNPROVEN",
    "adopt",
    "armed_argv",
    "bound_popen",
    "creator_token",
    "custody_pipe",
    "describe_status",
    "exit_status",
    "exit_status_observable",
    "held_daemon_argv",
    "launcher_prefix",
    "lifetime_argv",
    "lifetime_spawner",
    "release_raw_ends",
    "slot_primary_gid",
    "reopen_end",
    "run_gated",
    "status_returncode",
    "unsupported",
]

#: How long a launcher has to publish its sandbox init before the launch is settled as unpublished.
PIN_TIMEOUT_S = 10.0

#: After a launcher exits on its own, how long its sandbox init gets to exit before it is killed.
CLOSURE_GRACE_S = 1.0

#: How long a killed sandbox init gets to report its exit (namespace empty) before the closure is unproven.
CLOSURE_TIMEOUT_S = 5.0

#: How many scan-and-kill passes settle an unpinned launch whose gate holders may still be changing hands.
SETTLE_PASSES = 3

#: How often a pinned init is looked at while the owner waits for it to block on its gate.
GATE_POLL_S = 0.0005

#: How long refused reads of a pinned init's system call are taken as transient before the release is refused.
GATE_DENIED_S = 0.25

#: How long one process creation may take on the owner's lifetime thread before it is abandoned.
LIFETIME_TIMEOUT_S = 10.0

#: How often the caller and the lifetime thread look at the spawner's state.  There is no blocking wake
#: primitive: every lock of this module is taken through ``holding`` and none is held across a wait.
LIFETIME_POLL_S = 0.001

#: How long a process handed to a caller may stay unowned before the lifetime thread ends it.
#:
#: A consumer installs the handle it is given immediately and says so with ``adopt``; a hand-off that was
#: interrupted after the answer was produced leaves a process nobody holds, and no reference-counting signal can
#: see that (CPython's ``subprocess`` keeps every running ``Popen`` in its own ``_active`` list).  So the deadline
#: is the backstop: a keeper that was never installed within this window is ended rather than left executable.
#: It is a thousand times longer than an installation takes, and far shorter than any process lifetime.
#:
#: What this is, precisely: a *fail-safe hand-off expiry* - an availability limit on a launch whose consumer never
#: took it up.  It is not an authority-release policy, not a recovery policy for a sandbox whose owner died, and
#: not a bound on teardown.  Nothing here reads it as a closure of anything the closure witness did not witness,
#: and no teardown claim (``stop()``'s bound included) rests on it.
LIFETIME_ADOPT_S = 1.0

#: How long a normally exiting owner waits for its lifetime thread to end (``LifetimeSpawner.end_at_exit``).  The
#: thread reacts within one ``LIFETIME_POLL_S``; only a process creation already in flight can hold it longer, and
#: a thread still alive after this ends with the process, as it always did.  Not a teardown bound.
LIFETIME_EXIT_JOIN_S = 1.0

#: Exit status of a launcher that refused: nothing it was asked to run ran.
LAUNCHER_REFUSED = 125

#: Exit status of a launcher whose program could not be executed.
LAUNCHER_EXEC_FAILED = 126

HELD = "held"            # built; its sandbox side has not been handed to a launcher
HANDED = "handed"        # its sandbox side was handed to a launcher: a sandbox of it may exist from now on
PINNED = "pinned"        # the launch's init is identified, verified and pinned; still held at the gate
RELEASED = "released"    # the pinned init was released to run its command
CLOSED = "closed"        # nothing born of this launch can run any more (witnessed)
UNPROVEN = "unproven"    # the end of this launch could not be witnessed: a sandbox of it may still run

#: The gate observation found the init blocked reading its gate.
GATE_AT_GATE = "at_gate"
#: The init was gone before it could read its gate.
GATE_ENDED = "ended"
#: This host does not let the owner observe the init's system call.
GATE_UNOBSERVABLE = "unobservable"
#: The init did not reach its gate within the release timeout.
GATE_TIMEOUT = "timeout"
#: The launch's chain broke before the release.
GATE_DETACHED = "detached"
#: The gate's builder had begun its teardown (or no longer exists) when the byte was to be written.
GATE_FENCED = "fenced"

_RELEASE = b"\x01"
_CHILD_PID = re.compile(rb'"child-pid"\s*:\s*(\d+)')
_SYS_READ: Optional[bytes] = _host_admission.SYS_READ

#: The standalone launcher program this module starts; standard library only, run with ``-I -S -B``.
_LAUNCHER_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_sandbox_launcher.py")

#: The name of a slot's content group: ``vtcu-<slot_id>``, provisioned in the cell.  A cell process is
#: created with that group as its host primary gid (``Popen(group=...)``, which the owner may do because its
#: user namespace maps the group); the sandbox it builds keeps the identity 1000:1000 inside and is admitted
#: to its slot's content by the group bits alone.
_CONTENT_GROUP_PREFIX = "vtcu-"

#: The launcher's modes: a keeper is armed and ``execve``d in place; a sandbox launcher unshares and runs an init;
#: a daemon's launcher does that and pins the daemon itself, so the daemon's own wait status is what it mirrors.
_MODE_ARMED = "arm"
_MODE_NAMESPACE = "spawn"
_MODE_DAEMON = "daemon"

#: The shell that runs a held daemon's hold inside its sandbox (``/usr`` is a read-only system tree there).
_HOLD_SHELL = "/bin/sh"


@lru_cache(maxsize=1)
def _cell_daemon_prehold() -> str:
    # The sandbox has read-only /usr, not the owner's Python install. Keep the
    # trusted source in the wheel; no writable helper, bind mount or extra fd.
    return Path(__file__).with_name("_daemon_mount_hold.py").read_text(encoding="utf-8")


def held_daemon_argv(argv: Sequence[str]) -> List[str]:
    """The sandbox argv of an envelope daemon: its hold, which ``exec``s ``argv`` once the init has pinned it.

    Only a ``daemon``-mode launcher releases the hold; under any other launcher it refuses (``125``) and nothing
    of ``argv`` runs.
    """
    hold = [_HOLD_SHELL, "-c", HOLD_SCRIPT, "vtcu-hold", *(str(part) for part in argv)]
    if cell_required():
        # Same birth, same PID. Prepare retirement before the first hold byte;
        # on error no daemon can be released, even if its owner was interrupted.
        return ["/usr/bin/python3", "-I", "-S", "-B", "-c", _cell_daemon_prehold(), *hold]
    return hold


def describe_status(returncode: Optional[int]) -> str:
    """A ``Popen.returncode`` in words: a negative one is a signal death, never an exit code."""
    if returncode is None:
        return "is still running"
    if returncode < 0:
        number = -returncode
        try:
            name = signal.Signals(number).name
        except ValueError:
            name = f"signal {number}"
        return f"was killed by signal {number} ({name})"
    return f"exited with code {returncode}"


def status_returncode(status: int) -> int:
    """A raw wait status as ``Popen`` spells it: ``-N`` for a signal death, the exit code otherwise."""
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return status


def _wait_words(status: int) -> str:
    """A raw wait status in words (a signal death is never spelled as an exit code)."""
    return describe_status(status_returncode(status))


def exit_status_observable() -> bool:
    """Whether this kernel reports a reaped process's wait status through its pidfd (``PIDFD_INFO_EXIT``).

    Established by the host-prerequisite probe reading its own exit status back (``host_admission``); ``False``
    means a daemon's own status cannot be told apart from bubblewrap's rendering of it, so no caller may present
    a launch status as the daemon's.  Only a positive answer is remembered: a probe that could not run is not
    a kernel without the facility.
    """
    return _host_admission.exit_status_reported()


class SandboxUnattested(OSError):
    """A launch's sandbox could not be pinned to a verified init; what it produced was contained, or not."""


class SandboxClosureUnproven(OSError):
    """A sandbox's end could not be witnessed: a process of it may still run (fail closed)."""


class LifetimeUnavailable(OSError):
    """The owner's lifetime thread could not create the process: nothing of it exists (fail closed)."""


def interpreter_refusal() -> Optional[str]:
    """Why this interpreter may not create a sandbox, or ``None`` (``host_admission.interpreter_refusal``)."""
    return _host_admission.interpreter_refusal("a sandbox")


def _hold_shell_missing() -> Optional[str]:
    """Why the shell that runs a held daemon's hold cannot run, or ``None``.

    The sandbox sees the host's ``/usr`` tree and its ``/bin`` compatibility link read-only, so the shell a
    sandbox would find is the one this host resolves.
    """
    resolved = os.path.realpath(_HOLD_SHELL)
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        return (f"this host has no executable {_HOLD_SHELL}, which runs an envelope daemon's hold inside its"
                " sandbox")
    return None


_BWRAP_SOURCED = {"--ro-bind": 2, "--bind": 2, "--dev-bind": 2, "--ro-overlay": 1}
_BWRAP_UNSOURCED = {"--tmpfs": 1, "--proc": 1, "--dev": 1, "--bind-fd": 2, "--ro-bind-fd": 2}


def held_daemon_plan_refusal(argv: Sequence[str]) -> Optional[str]:
    """Why the bubblewrap command ``argv`` would not show a held daemon its hold shell, or ``None``.

    ``_hold_shell_missing`` answers for the host; this answers for the sandbox a command would actually build.
    The shell's path is followed through the command's own mount table - its ``--symlink`` entries, then the
    last mount that covers the path - and through the links the covering host tree holds, to a host file that
    must be executable.  A path the command covers with an empty or descriptor-backed mount, or leaves on the
    sandbox's empty root, is not there.  Only presence is established: the shell's own libraries are not.
    """
    links: Dict[str, str] = {}
    mounts: List[Tuple[str, Optional[str]]] = []
    overlay_sources: List[str] = []
    index = 1
    while index < len(argv) and argv[index] != "--":
        option = argv[index]
        if option == "--symlink" and index + 2 < len(argv):
            links[os.path.normpath(argv[index + 2])] = argv[index + 1]
            index += 3
        elif option == "--overlay-src" and index + 1 < len(argv):
            overlay_sources.append(argv[index + 1])
            index += 2
        elif option in _BWRAP_SOURCED and index + _BWRAP_SOURCED[option] < len(argv):
            width = _BWRAP_SOURCED[option]
            # An overlay shows its lower layers; the last one named is the imported host tree.
            source = (overlay_sources[-1] if overlay_sources else None) if width == 1 else argv[index + 1]
            mounts.append((os.path.normpath(argv[index + width]), source))
            overlay_sources = []
            index += width + 1
        elif option in _BWRAP_UNSOURCED and index + _BWRAP_UNSOURCED[option] < len(argv):
            width = _BWRAP_UNSOURCED[option]
            mounts.append((os.path.normpath(argv[index + width]), None))
            index += width + 1
        else:
            index += 1
    absent = f"the sandbox this command builds has no executable {_HOLD_SHELL}, which runs an envelope daemon's hold"
    path = _HOLD_SHELL
    for _hop in range(32):
        path = os.path.normpath(path)
        parts = path.split("/")
        for depth in range(2, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            if prefix in links:
                path = os.path.join(os.path.dirname(prefix), links[prefix], *parts[depth:])
                break
        else:
            covering = [(dest, source) for dest, source in mounts
                        if path == dest or path.startswith(dest.rstrip("/") + "/")]
            if not covering or covering[-1][1] is None:
                return f"{absent} ({path} is not an imported host file)"
            dest, source = covering[-1]
            host = os.path.join(source, os.path.relpath(path, dest)) if path != dest else source
            if os.path.islink(host):
                path = os.path.join(os.path.dirname(path), os.readlink(host))
                continue
            if os.path.isfile(host) and os.access(host, os.X_OK):
                return None
            return f"{absent} ({path} is {host} on the host, which is not an executable file)"
    return f"{absent} (its path does not resolve)"


def unsupported() -> Optional[str]:
    """Why no process of a sandbox may be created now, or ``None``.

    Every facility a sandbox needs is verified here - by ``host_admission``, which performs the operations a
    launcher and bubblewrap would perform - before any process of the sandbox exists, and an unmet one is
    named: there is no degraded mode in which a sandbox is started without it.  It is asked again for every
    creation; only a positive ``PIDFD_INFO_EXIT`` answer is remembered.
    """
    missing = interpreter_refusal() or _host_admission.worker_refusal()
    if missing is not None:
        return missing
    if not os.path.isfile(_LAUNCHER_PROGRAM):
        return f"the sandbox launcher program is missing ({_LAUNCHER_PROGRAM})"
    # The cell's gid-map helper is judged where it can be: host-side, before the owner enters its user
    # namespace (``cell_a2.run_owned``, ``_sandbox_launcher.spawn``). Inside that namespace root is unmapped and
    # every root-owned file stats as the overflow uid, so a custody judgment here would be a guess. What a
    # launch in this namespace does judge is that its slot's group is mapped (``slot_primary_gid``).
    if not exit_status_observable():
        return _host_admission.EXIT_STATUS_UNREPORTED
    return _hold_shell_missing()


def _boot_ticks() -> int:
    """Now, in the clock ticks ``/proc/<pid>/stat`` counts process start times in (since boot)."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))


def _start_ticks(pid: int) -> Optional[int]:
    """When ``pid`` started (clock ticks since boot), or ``None`` for a process that is gone or a zombie.

    A zombie holds no descriptors (they were closed when it exited), and its ``/proc`` descriptor table cannot be
    read, so it is never a candidate holder.
    """
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    fields = raw[raw.rindex(b")") + 2:].split()
    if fields[0] in (b"Z", b"X"):
        return None
    return int(fields[19])


def _task_starttime(pid: int, tid: int) -> Optional[int]:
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


def _children_of_task(pid: int, tid: int) -> Optional[List[int]]:
    """The live children of that very kernel task, or ``None`` when they cannot be read (never a guess)."""
    try:
        with open(f"/proc/{pid}/task/{tid}/children", encoding="ascii") as handle:
            return [int(part) for part in handle.read().split()]
    except (OSError, ValueError):
        return None


def _status(pid: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
        for line in handle:
            key, _sep, value = line.partition(":")
            out[key] = value.strip()
    return out


def _nspid(pid: int) -> List[str]:
    """``pid``'s ``NSpid`` chain, as this reader's namespace and every namespace below it see the process."""
    try:
        return _status(pid).get("NSpid", "").split()
    except OSError:
        return []


def _pid_ns(pid: int) -> Optional[int]:
    """The inode of the PID namespace ``pid`` is in, or ``None`` if it cannot be observed."""
    try:
        return os.stat(f"/proc/{pid}/ns/pid").st_ino
    except OSError:
        return None


def _children(pid: int) -> Optional[List[int]]:
    """The live children of ``pid``'s main thread, or ``None`` when they cannot be observed (never a guess)."""
    listed = _children_of_task(pid, pid)
    if listed is not None:
        return listed
    # No ``children`` file on this procfs: fall back to the parent field, which is what the chain checks anyway.
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    found: List[int] = []
    for name in names:
        if not name.isdigit():
            continue
        pid_here = int(name)
        try:
            with open(f"/proc/{pid_here}/stat", "rb") as handle:
                raw = handle.read()
        except OSError:
            continue
        fields = raw[raw.rindex(b")") + 2:].split()
        if len(fields) > 1 and fields[1] == str(pid).encode():
            found.append(pid_here)
    return found


def _ppid(pid: int) -> Optional[int]:
    """``pid``'s parent id, or ``None`` if it cannot be observed."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    try:
        return int(raw[raw.rindex(b")") + 2:].split()[1])
    except (ValueError, IndexError):
        return None


def _fd_target(pid: int, fd: int) -> Optional[str]:
    try:
        return os.readlink(f"/proc/{pid}/fd/{fd}")
    except OSError:
        return None


def _exited(pidfd: int, timeout: float) -> bool:
    """Whether the process ``pidfd`` pins has exited (pidfd ``POLLIN``), waiting up to ``timeout`` seconds."""
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(max(0, int(timeout * 1000))))


# ── the owner's lifetime thread and the launcher (Alternative F) ───────────────────────────────────────────

def _slot_incarnation_gid(slot_id: str) -> Optional[int]:
    """The slot's active incarnation credential gid, or ``None`` when none is recorded.

    Read through the owner's enrolled broker client (a read-only lookup by slot). The gid
    grants nothing by itself: the caller proves its own user namespace maps it
    (``gid_mapped_here``) before a worker carries it, so a process whose namespace does not
    map it — hostile host T3, or a slot the owner does not hold — is refused there. A
    worker-creator is a *descendant* of the flock holder, so this read is by slot, not by
    ancestry attestation (which binds the helper's privileged mapping, not this lookup).
    """
    from . import store_client
    try:
        client = store_client.owner_client()
        response = client.request("SLOT_CREDENTIAL_GID", slot_id=slot_id)
    except store_client.StoreClientError:
        return None
    gid = response.get("gid")
    return gid if isinstance(gid, int) else None


def slot_primary_gid(slot_id: str) -> int:
    """The host primary gid a cell process of ``slot_id`` must carry, or a refusal.

    In a cell that gid is the slot's ACTIVE per-incarnation credential gid the broker
    attests for the control flock this owner holds — not a static per-slot group. It is
    usable only when the owner's user namespace maps it: a slot the owner does not hold,
    or a gid the namespace does not map, is a refusal — never a fallback to the shared
    owner group, which is exactly what a sandbox must not be handed. Outside a cell the
    legacy static content group applies and makes no such claim.
    """
    if not cell_required():
        name = _CONTENT_GROUP_PREFIX + str(slot_id)
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            raise LifetimeUnavailable(
                errno.ENOENT,
                f"no process is created: the per-slot content group {name} is not provisioned",
            ) from None
        except OSError as exc:
            raise LifetimeUnavailable(
                errno.EIO, f"no process is created: the per-slot content group {name} cannot be read ({exc})",
            ) from exc
    gid = _slot_incarnation_gid(slot_id)
    if gid is None or not gid_mapped_here(gid):
        # The owner's gid map is written bound to the control flocks it holds. If this
        # slot's incarnation credential is not mapped yet, complete the credential map now
        # (the owner must hold this slot's control flock); a slot the owner does not own is
        # never mapped.
        detail = complete_owner_credential_map()
        if detail:
            raise LifetimeUnavailable(
                errno.EINVAL,
                f"no process is created: the owner credential map is unusable: {detail}",
            )
        gid = _slot_incarnation_gid(slot_id)
    if gid is None:
        raise LifetimeUnavailable(
            errno.EINVAL,
            f"no process is created: slot {slot_id} has no attested incarnation credential; the owner must"
            " hold this slot's control flock before its workers are created",
        )
    if not gid_mapped_here(gid):
        raise LifetimeUnavailable(
            errno.EINVAL,
            f"no process is created: the owner user namespace does not map the incarnation credential gid"
            f" {gid} for {slot_id}; the owner must hold this slot's control flock before its workers are created",
        )
    return gid


def _with_slot_gid(kwargs: Dict[str, Any], slot_id: str) -> Dict[str, Any]:
    """``kwargs`` for a creation call that must present the slot's content group as its primary gid.

    The group is applied by the child itself (``Popen(group=...)`` calls ``setgid`` before it execs), so the
    launched pid, the creator-token binding, the parent-death arming and the pidfd are exactly what they were:
    only the credential the process carries changes. A caller that already fixed a different group is refused
    rather than overridden.
    """
    gid = slot_primary_gid(slot_id)
    wanted = kwargs.get("group", gid)
    if wanted != gid:
        raise LifetimeUnavailable(
            errno.EINVAL,
            f"no process is created: worker {slot_id} must carry gid {gid}, not {wanted}",
        )
    kwargs["group"] = gid
    return kwargs


def launcher_prefix(slot_id: Optional[str] = None) -> List[str]:
    """The argv to start the launcher program with: a prefix a keeper can build its own child argv from.

    The grammar of what follows the prefix is
    ``{arm|spawn|daemon} <owner-pid> <owner-tid> <owner-starttime> -- <argv...>``; ``arm`` runs ``argv`` with
    the parent-death signal armed but no namespace of its own (a keeper), ``spawn`` runs it under a fresh user,
    PID and mount namespace whose init is a bootstrap of this same program (every sandbox).

    A cell prefix carries no credential program: the slot's content group is the *primary gid* of the process
    that is created (``bound_popen``/``GatedPopen`` apply ``Popen(group=...)`` for the slot the command names),
    so the launcher starts in exactly the pid and the birth chain it always had and its own namespace maps that
    gid. ``slot_id`` therefore only names the slot whose group must be resolvable now: a cell launch whose group
    is missing or unmapped is refused here, before any process exists.
    """
    if not os.path.isfile(_LAUNCHER_PROGRAM):
        raise LifetimeUnavailable(errno.ENOENT, f"the sandbox launcher program is missing ({_LAUNCHER_PROGRAM})")
    prefix = [sys.executable, "-I", "-S", "-B", _LAUNCHER_PROGRAM]
    if slot_id is not None and cell_required():
        slot_primary_gid(slot_id)
    return prefix


def creator_token(*, pid: Optional[int] = None, tid: Optional[int] = None) -> Tuple[int, int, int]:
    """``(pid, tid, starttime)`` of the task a launcher is to be bound to: a pid alone cannot name a thread.

    The start time is the generation of that task: a thread id reused after the creator died has a different
    one, so the launcher's arm-then-check cannot mistake a later thread for its creator, and the task's own
    children list is what proves the created process really is that task's child (a process reports only its
    parent *thread group* id).  Unreadable is an error, never a silent pass.
    """
    pid = os.getpid() if pid is None else pid
    tid = threading.get_native_id() if tid is None else tid
    started = _task_starttime(pid, tid)
    if started is None:
        raise LifetimeUnavailable(
            errno.ENOENT, f"the start time of task {tid} of process {pid} cannot be read")
    return pid, tid, started


def lifetime_argv(args: Sequence[str], *, owner_pid: int, owner_tid: int,
                  owner_starttime: Optional[int] = None, slot_id: Optional[str] = None) -> List[str]:
    """The argv that runs ``args`` as the program of a fresh user, PID and mount namespace, bound to its owner.

    ``slot_id`` names the slot whose content group the launcher is granted in a cell (``launcher_prefix``); it
    changes credentials only - the launched pid and the whole bound chain are the same either way.
    """
    started = _task_starttime(owner_pid, owner_tid) if owner_starttime is None else owner_starttime
    if started is None:
        raise LifetimeUnavailable(
            errno.ENOENT, f"the start time of task {owner_tid} of process {owner_pid} cannot be read")
    return [*launcher_prefix(slot_id), _MODE_NAMESPACE, str(owner_pid), str(owner_tid), str(started), "--",
            *(str(part) for part in args)]


def armed_argv(args: Sequence[str], *, owner_pid: int, owner_tid: int,
               owner_starttime: Optional[int] = None, slot_id: Optional[str] = None) -> List[str]:
    """The argv that arms ``args``' process to its owner thread before it runs, without a namespace of its own.

    ``slot_id`` grants that slot's content group in a cell, exactly as ``lifetime_argv`` does for a sandbox.
    """
    started = _task_starttime(owner_pid, owner_tid) if owner_starttime is None else owner_starttime
    if started is None:
        raise LifetimeUnavailable(
            errno.ENOENT, f"the start time of task {owner_tid} of process {owner_pid} cannot be read")
    return [*launcher_prefix(slot_id), _MODE_ARMED, str(owner_pid), str(owner_tid), str(started), "--",
            *(str(part) for part in args)]


#: The lifetime spawner's descriptor custody: every pidfd a request takes is registered here before it exists,
#: closed through ``release``, and an uncertain close stays on record here instead of vanishing with the request.
_LIFETIME_CUSTODY = CustodyRoot("sandbox lifetime")


def _termination_confirmed(pid: Optional[int], process: Optional[subprocess.Popen],
                           pidfd: Optional[int]) -> bool:
    """Whether the process this request signalled has reported its end.

    A pidfd names the process (not a number that may be reused), so its ``POLLIN`` is the end itself; a handle
    lets ``Popen`` report it; a bare pid is never trusted here, because nothing would tie it to this launch.
    """
    if pidfd is not None:
        return _exited(pidfd, CLOSURE_TIMEOUT_S)
    if process is not None and pid is not None and getattr(process, "pid", None) == pid:
        try:
            subprocess.Popen.wait(process, timeout=CLOSURE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False
        except OSError:
            pass
        return getattr(process, "returncode", None) is not None
    return False  # No handle or pidfd proves whose termination this would be.


def _reap(pid: Optional[int], process: Optional[subprocess.Popen]) -> None:
    """Collect through the owning handle, including a partially constructed Popen that already has its pid."""
    if process is not None and pid is not None and getattr(process, "pid", None) == pid:
        try:
            subprocess.Popen.wait(process, timeout=CLOSURE_TIMEOUT_S)  # the class itself: no gate settlement
        except (subprocess.TimeoutExpired, OSError):
            pass


class _Request:
    """One process creation handed to the lifetime thread, and the custody that survives an interruption.

    Custody is by *handle*, and it never depends on a handler running after an interruption:

    * before the process exists the request holds it: the ``Popen`` object is registered *before* the call that
      creates the child, so an interruption at that call's return cannot lose it;
    * once the process exists its pidfd is taken through descriptor custody - the entry is registered in
      ``_LIFETIME_CUSTODY`` before ``pidfd_open`` runs, so the number cannot be lost to an interruption either,
      and it is signalled and closed only through that entry.  An uncertain close stays on record in the root;
    * at hand-off the same ``Popen`` object is in the caller's hands and still referenced here, together with the
      pid and its pidfd.  The process is owned from then on by the consumer that installs the handle and says so
      with ``LifetimeSpawner.adopt``; until that acknowledgement arrives the lifetime thread keeps custody and ends
      the process once ``LIFETIME_ADOPT_S`` has passed, so an interrupted hand-off cannot leave a process nobody
      owns.  Ending goes through that same object when there is one (``Popen.wait``, never a bare ``waitpid`` on a
      pid a live handle owns), so the exit status a consumer can still read is the true one.

    Nothing here is dropped until its end or its adoption is *confirmed*: an end that cannot be witnessed keeps the
    object, the pid and the custody entry, and ``failure`` says why, so a caller of ``status`` sees an owned record
    rather than a silent hole.  ``cancel`` marks a request the caller gave up on: it is never published, and
    whatever it created is ended.
    """

    __slots__ = ("argv", "kwargs", "target", "pid", "entry", "object", "cancelled", "ended", "failure",
                 "handed_over", "lock", "starting", "admission", "failure_exception", "cleanup_exception",
                 "prevailing_exception", "custodian", "construction_settled", "close_requested", "created")

    def __init__(self, argv: Sequence[str], kwargs: Dict[str, Any],
                 target: Optional[subprocess.Popen] = None, *, custodian: Any = None) -> None:
        self.argv = list(argv)
        self.kwargs = kwargs
        self.target = target
        self.pid: Optional[int] = None
        #: The custody entry of this process's pidfd (registered before the pidfd exists).
        self.entry: Optional[CustodyEntry] = None
        #: The one ``Popen`` object of this process, held until its end or its adoption is confirmed.
        self.object: Optional[subprocess.Popen] = None
        self.cancelled = False
        self.ended = False
        #: Why this request still owns a process (an end that could not be witnessed, or one that cannot be told).
        self.failure = ""
        #: Answer/retry time; None while queued or under construction (not an adoption deadline yet).
        self.handed_over: Optional[float] = None
        self.lock = CustodyLock()
        self.starting = False
        self.admission = _LIFETIME_CUSTODY.admit()
        # A process under construction may not have a pidfd yet. Keep both exceptions with that obligation,
        # as well as using descriptor custody's admitted contest once an entry exists.
        self.failure_exception: Optional[BaseException] = None
        self.cleanup_exception: Optional[BaseException] = None
        self.prevailing_exception: Optional[BaseException] = None
        self.custodian = custodian
        self.construction_settled = False
        self.close_requested = False
        #: Whether this construction made a process at all (latched, never cleared): a gated command handed to a
        #: creation that made one may have a sandbox from then on, whatever later ends the process.
        self.created = False

    # ── the lifetime thread ────────────────────────────────────────────

    def start(self) -> subprocess.Popen:
        """Build the process, unless cancellation won or its gate's builder began a teardown first.

        An in-flight creation cannot be declared ended.  The creating call of a gated command - a
        daemon's keeper, a payload's or probe's launcher - is made inside the creation fence of the runtime that
        built its gate (``SandboxGate.create``), which orders it against the begin of that runtime's ``stop()``
        and ``revoke()``: the process is created before a teardown begins, or nothing is created and
        ``SandboxUnattested`` (``ECANCELED``) is the answer.
        """
        try:
            if not holding(self.lock, self._begin):
                raise LifetimeUnavailable(errno.ECANCELED, "process construction was cancelled before it began")
            gate = getattr(self.custodian, "birth", None)
            if gate is None:
                self._create()
            else:
                refused = gate.create(self._create)
                if refused:
                    raise SandboxUnattested(
                        errno.ECANCELED, f"{gate.label} sandbox unattested: {refused}; nothing was launched")
            process: subprocess.Popen = self.object  # type: ignore[assignment]  # registered by _create
            self.pid = process.pid
            self._take_custody()
            return process
        finally:
            holding(self.lock, self._construction_finished)

    def _begin(self) -> bool:
        if self.cancelled or self.ended:
            return False
        self.starting = True
        return True

    def _create(self) -> None:
        """Register the ``Popen`` object, then make the one call that creates the child."""
        if self.target is None:
            process = subprocess.Popen.__new__(subprocess.Popen)
            process._child_created = False  # type: ignore[attr-defined]
            self.object = process
        else:
            self.object = self.target
        gate = getattr(self.custodian, "birth", None)
        if gate is not None:
            gate._first_process = self.object
        subprocess.Popen.__init__(self.object, self.argv, **self.kwargs)

    def _construction_finished(self) -> None:
        self.starting = False
        self.construction_settled = True
        process = self.object
        if self.pid is not None or (process is not None and getattr(process, "_child_created", False)):
            self.created = True
        if self.close_requested and self.custodian is not None:
            # A close already requested by the caller becomes eligible for the owner's existing abandoned-root
            # cleanup only after Popen has captured (or definitively not captured) the original descriptors.
            self.custodian._custody.unclaim()

    def _take_custody(self) -> None:
        """Register the custody entry, then take the pidfd through it (the number is never a bare assignment)."""
        if self.pid is None or self.entry is not None:
            return
        entry = _LIFETIME_CUSTODY.entry(f"lifetime process {self.pid} pidfd")
        self.entry = entry
        try:
            capture_pidfd(entry, self.pid)
        except (OSError, CustodyError) as exc:
            # No pidfd: the held object still proves the pid, so the process is not unowned; say so.
            self.failure = f"process {self.pid} has no pidfd ({exc})"

    def cancel(self) -> None:
        """The caller gave up before it held the process: it is never published, and whatever exists is ended."""
        holding(self.lock, self._cancel)

    def _cancel(self) -> None:
        self.cancelled = True

    # ── ending and settling ────────────────────────────────────────────

    def end(self) -> bool:
        """End an unadopted creation; True means this request owes no process (adoption transfers that duty)."""
        return holding(self.lock, self._end)

    def _end(self) -> bool:
        if self.ended:
            return True
        if self.starting:
            self.failure = "process construction is still in flight; termination is not yet confirmed"
            return False
        process = self.object
        # The pid the object reports is as good as the recorded one: both name this one unreaped child.
        pid = self.pid if self.pid is not None else getattr(process, "pid", None)
        pidfd = self.entry.fd if self.entry is not None and self.entry.held else None
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)  # names this process, never a reused pid
            except OSError:
                pass
        elif process is not None and pid is not None:
            try:
                subprocess.Popen.send_signal(process, signal.SIGKILL)  # keep Popen's own reap fencing
            except OSError:
                pass
        elif pid is not None:
            # Only a bare pid is left and it proves nothing about the process: never signal an unverified pid.
            self.failure = f"process {pid} has neither a pidfd nor a handle, so it is never signalled"
            return False
        else:
            # No creation is in flight, and cancellation prevents a queued creation from starting later.
            self._close_custody()
            self.ended = True
            self._construction_finished()
            self.object = None
            self.target = None
            if not self.close_requested:
                self.custodian = None
            return True
        if not _termination_confirmed(pid, process, pidfd):
            self.failure = f"process {pid} was signalled but did not report its exit"
            return False
        _reap(pid, process)
        gate = getattr(self.custodian, "birth", None)
        if gate is not None:
            gate._record_first_process_end()
        self._close_custody()
        self.ended = True
        self._construction_finished()
        self.object = None
        self.target = None
        if not self.close_requested:
            self.custodian = None
        return True

    def release(self) -> bool:
        """Commit custody to the installed consumer; a cancelled request never transfers executable authority."""
        return holding(self.lock, self._release)

    def _release(self) -> bool:
        if self.ended:
            return True
        if self.cancelled:
            return False
        self._close_custody()
        self.pid = None
        self.object = None
        self.target = None
        self.ended = True
        if not self.close_requested:
            self.custodian = None
        return True

    def _close_custody(self) -> None:
        """Close the pidfd through custody; an uncertain close stays on record in its root."""
        entry = self.entry
        if entry is not None:
            release(entry)
            if entry.state == "uncertain" and not self.failure:
                self.failure = f"the pidfd of process {self.pid} was released with an uncertain outcome"

class LifetimeSpawner:
    """Starts every armed process from ONE long-lived thread, and never loses a process it started.

    ``PR_SET_PDEATHSIG`` is keyed to the thread that created the process, so a process created by a short-lived
    dispatch or request thread would die with that thread, and one created by this thread dies only when this
    thread does (or, for a launch chain, when the process above it dies - the kernel's own cascade).  The thread
    never exits on its own while its owner runs.

    Planned exit (RES-03): the thread's death *is* the revocation of everything it created - the kernel delivers
    every parent-death signal at once - so an owner that exits normally ends the thread at the start of interpreter
    finalization (``atexit``, after non-daemon threads were joined) instead of at its very end, when the process
    finally calls ``exit_group``. In the secure cell the terminal admission latch also starts termination of
    PID 1's population, including launches not yet armed to this thread, and the exiting task then drops to normal
    priority (``begin_cell_exit``): a SIGKILLed worker still has to be scheduled to die, and an owner launched with
    precedence would otherwise spend the rest of its finalization ahead of it on any CPU they share. Neither path
    is a cleanup receipt, and neither bounds how soon the kernel schedules what it revoked.
    Abnormal owner death requires no cooperation: the kernel revokes the namespace itself.

    A request is answered once. The caller polls under the spawner's state lock; that lock is never held while
    waiting for an answer or termination. Each request's custody lock serializes adoption with its bounded
    termination check. Every package acquisition goes through ``holding``.

    Requests are registered before queueing. Cancellation before creation prevents it; cancellation during a
    creating call retains the process object and the source command's descriptor rights until that call quiesces.
    No cancelled gate is released. After an answer is produced, an unacknowledged hand-off is ended after
    ``LIFETIME_ADOPT_S``; an installed consumer acknowledges with ``adopt``. A failed termination remains owned,
    not reported as a completed cleanup.

    A record whose end cannot be witnessed is kept: it stays in the custody of this spawner with its pidfd and its
    object, ``failure`` says why, and ``status`` reports it - nothing is dropped quietly.
    """

    def __init__(self, name: str = "vtcu-sandbox-lifetime") -> None:
        self._lock = CustodyLock()
        self._name = name
        self._thread: Optional[threading.Thread] = None
        self._token: Optional[Tuple[int, int, int]] = None
        #: ``(request, box)`` pairs waiting for the thread.
        self._pending: List[Tuple[_Request, Dict[str, Any]]] = []
        #: Requests whose custody is not settled: handed over and not yet adopted, or not yet confirmed ended.
        self._tracked: List[_Request] = []
        self._dead = True
        self._refused: Optional[str] = None
        self._thread_failure: Optional[BaseException] = None
        #: The owner is exiting: the thread ends at its next loop and no thread is started again.
        self._closing = False
        #: The process whose finalization may end this spawner's thread (a fork child's copy never does).
        self._owner_pid: Optional[int] = None
        #: ``end_at_exit`` is registered with ``atexit`` once, when the first thread starts.
        self._exit_hooked = False

    # ── the caller side ────────────────────────────────────────────────

    def token(self) -> Tuple[int, int, int]:
        """``(pid, tid, starttime)`` of the thread that creates processes for this spawner."""
        deadline = time.monotonic() + LIFETIME_TIMEOUT_S
        while True:
            token = holding(self._lock, self._start)
            if token is not None:
                return token
            if time.monotonic() >= deadline:
                raise LifetimeUnavailable(errno.EIO, "the sandbox lifetime thread did not start")
            time.sleep(GATE_POLL_S)

    def run(self, request: _Request, timeout: float, *, what: str) -> Any:
        """Build ``request``'s process on the lifetime thread and hand it to this caller, or nothing at all."""
        box: Dict[str, Any] = {}
        try:
            if not holding(self._lock, self._queue, request, box):
                raise LifetimeUnavailable(errno.EIO, f"{what}: the sandbox lifetime thread is not running")
            deadline = time.monotonic() + timeout
            while True:
                kind, payload = holding(self._lock, self._claim, request, box)
                if kind == "value":
                    return payload
                if kind == "error":
                    raise payload
                if kind == "dead":
                    raise LifetimeUnavailable(
                        errno.EIO, f"{what}: the sandbox lifetime thread stopped") from self._thread_failure
                if time.monotonic() >= deadline:
                    raise LifetimeUnavailable(
                        errno.ETIMEDOUT, f"{what}: process construction did not complete within {timeout}s")
                time.sleep(GATE_POLL_S)
        except BaseException as failure:
            try:
                self._abandon(request, box)
            except BaseException as cleanup:
                request.failure_exception = failure
                request.cleanup_exception = cleanup
                request.failure = "process cleanup raised; both exceptions remain in lifetime custody"
                entries = (request.entry,) if request.entry is not None else ()
                prevailed = request.admission.prevailing(failure, cleanup, *entries)
                request.prevailing_exception = prevailed
                if prevailed is cleanup:
                    raise
            raise

    def adopt(self, handle: subprocess.Popen) -> bool:
        """The consumer installed ``handle``: settle its request, so nothing may end it through it any more."""
        request = holding(self._lock, self._find_handle, handle)
        if request is None:
            return False
        if not request.release():
            if request.end():
                holding(self._lock, self._untrack, request)
            return False
        holding(self._lock, self._untrack, request)
        return True

    def status(self) -> Dict[str, Any]:
        """Evidence: requests queued, processes whose custody is unsettled, and records still owned."""
        return holding(self._lock, self._status)

    def current_token(self) -> Optional[Tuple[int, int, int]]:
        """The running thread's ``(pid, tid, starttime)``, or ``None``; never starts a thread (evidence only)."""
        thread = self._thread
        if thread is None or not thread.is_alive() or self._owner_pid != os.getpid():
            return None
        return self._token

    def end_at_exit(self, timeout: float = LIFETIME_EXIT_JOIN_S) -> bool:
        """The owner is exiting: end the lifetime thread now, so the kernel revokes every launch bound to it.

        Only in the process that started the thread (a fork child's inherited copy has no such thread).  The flag
        is a plain store, not taken under the spawner's lock, so a lock held by an abandoned daemon thread cannot
        hold the owner's exit up.  Returns whether the thread is gone; a thread still busy after ``timeout`` (one
        process creation in flight) ends with the process, as it always did.
        """
        if self._owner_pid != os.getpid():
            return False
        self._closing = True
        self._refused = "the owner is exiting; its lifetime thread has ended"
        begin_cell_exit()
        thread = self._thread
        if thread is None or thread is threading.current_thread():
            return thread is None
        thread.join(timeout)
        return not thread.is_alive()

    def _start(self) -> Optional[Tuple[int, int, int]]:
        """Start the thread if it is not running; its token once it has announced itself (``None`` until then)."""
        if self._refused is not None:
            raise LifetimeUnavailable(errno.EIO, f"the sandbox lifetime thread cannot run: {self._refused}")
        if self._thread is None or not self._thread.is_alive():
            self._token = None
            self._dead = False
            self._thread_failure = None
            self._owner_pid = os.getpid()
            if not self._exit_hooked:
                self._exit_hooked = True
                atexit.register(self.end_at_exit)
            thread = threading.Thread(target=self._loop, name=self._name, daemon=True)
            self._thread = thread
            thread.start()
        return self._token

    def _queue(self, request: _Request, box: Dict[str, Any]) -> bool:
        """Queue the request behind a live thread; ``False`` when this spawner has no thread to run it."""
        self._start()
        if self._dead:
            return False
        self._track(request)  # Custody precedes queueing and every possible process-creation effect.
        if request.custodian is not None:
            request.custodian._begin_creation(request)
        self._pending.append((request, box))
        return True

    def _claim(self, request: _Request, box: Dict[str, Any]) -> Tuple[Optional[str], Any]:
        """The answer, if there is one (``value``/``error``/``dead``), under the spawner's lock."""
        value = box.pop("value", None)
        if value is not None:
            return "value", value
        error = box.pop("error", None)
        if error is not None:
            return "error", error
        if self._dead:
            return "dead", None
        return None, None

    def _abandon(self, request: _Request, box: Dict[str, Any]) -> None:
        """The caller gave up: cancel the request (the thread will not publish it) and end what exists."""
        box.pop("value", None)
        request.cancel()
        if request.end():
            holding(self._lock, self._untrack, request)

    def _untrack(self, request: _Request) -> None:
        for index, tracked in enumerate(self._tracked):
            if tracked is request:
                del self._tracked[index]
                return

    def _track(self, request: _Request) -> None:
        if all(tracked is not request for tracked in self._tracked):
            self._tracked.append(request)

    def _find_handle(self, handle: subprocess.Popen) -> Optional[_Request]:
        """The tracked request for exactly this object, if this spawner still holds its custody."""
        for request in self._tracked:
            if request.object is handle:
                return request
        return None

    def _status(self) -> Dict[str, Any]:
        failures = [request.failure for request in self._tracked if request.failure]
        return {
            "pending": len(self._pending),
            "unsettled": len(self._tracked),
            "dead": int(self._dead),
            #: Records this spawner still owns because their end (or their adoption) is not confirmed.
            "unconfirmed": failures,
            "uncertain_descriptors": len(_LIFETIME_CUSTODY.uncertain()),
        }

    # ── the lifetime thread ────────────────────────────────────────────

    def _loop(self) -> None:
        try:
            normalize_worker_thread()
            if not holding(self._lock, self._announce):
                return
            while True:
                if self._closing:
                    # Planned exit: this thread's own death is what the kernel revokes every launch on.
                    return
                item, exited, expired = holding(self._lock, self._take)
                for request in exited:
                    if request.end():
                        holding(self._lock, self._untrack, request)
                    else:
                        holding(self._lock, self._retry, request)
                for request in expired:
                    if request.end():
                        holding(self._lock, self._untrack, request)
                    else:
                        holding(self._lock, self._retry, request)
                if item is None:
                    time.sleep(LIFETIME_POLL_S)
                    continue
                request, box = item
                if request.cancelled:
                    if not request.end():
                        holding(self._lock, self._track, request)
                    continue
                error: Optional[BaseException] = None
                value: Any = None
                try:
                    value = request.start()
                except BaseException as exc:  # reported to the caller, or dropped with the cancelled request
                    error = exc
                if not holding(self._lock, self._finish, request, box, value, error):
                    if not request.end():
                        holding(self._lock, self._track, request)
        except BaseException as failure:
            # Preserve the actual background failure as the cause of the caller's refusal.
            self._thread_failure = failure
        finally:
            # No further births from this task. Revoke even a launch that raced the terminal
            # latch before it could arm its PDEATHSIG. Ordinary hosts have no cell population.
            if begin_cell_exit():
                self._refused = "the secure-cell creator thread has ended"
            self._shutdown()

    def _announce(self) -> bool:
        """Publish this thread's token, which names the task the created processes will be bound to."""
        ident = threading.get_native_id()
        started = _task_starttime(os.getpid(), ident)
        if started is None:
            self._refused = "this host does not report a task's start time"
            self._dead = True
            return False
        self._token = (os.getpid(), ident, started)
        self._dead = False
        return True

    def _take(self) -> Tuple[Optional[Tuple[_Request, Dict[str, Any]]], List[_Request], List[_Request]]:
        """The next queued request, processes that ended by themselves, and hand-offs nobody acknowledged."""
        exited: List[_Request] = []
        expired: List[_Request] = []
        now = time.monotonic()
        for request in list(self._tracked):
            if request.ended:
                self._tracked.remove(request)
                continue
            entry = request.entry
            pidfd = entry.fd if entry is not None and entry.held else None
            if pidfd is not None and _exited(pidfd, 0.0):
                exited.append(request)
                continue
            answered = request.handed_over
            if (request.cancelled and answered is None) or (
                    answered is not None and now - answered >= LIFETIME_ADOPT_S):
                expired.append(request)  # no pre-answer adoption timeout; cancelled creations still settle
        item = self._pending.pop(0) if self._pending else None
        return item, exited, expired

    def _retry(self, request: _Request) -> None:
        """A record whose end could not be witnessed: keep it, and try again after another window."""
        request.handed_over = time.monotonic()

    def _finish(self, request: _Request, box: Dict[str, Any], value: Any,
                error: Optional[BaseException]) -> bool:
        """Publish the result, unless the caller gave up; ``False`` means the request must be ended here."""
        if request.cancelled:
            return False
        request.handed_over = time.monotonic()
        if error is not None:
            box["error"] = error
            return True
        box["value"] = value
        return True

    def _shutdown(self) -> None:
        """Fail every queued request closed: nothing they asked for was started."""
        pending = holding(self._lock, self._detach)
        for request in pending:
            request.cancel()
            if request.end():
                holding(self._lock, self._untrack, request)

    def _detach(self) -> List[_Request]:
        self._dead = True
        self._token = None
        pending = [request for request, _box in self._pending]
        for request, box in self._pending:
            refusal = LifetimeUnavailable(
                errno.EIO, "the sandbox lifetime thread stopped before this launch started")
            refusal.__cause__ = self._thread_failure
            box["error"] = refusal
        self._pending.clear()
        return pending


#: The owner's one lifetime thread: created on first use and never replaced while it lives.
_LIFETIME: Optional[LifetimeSpawner] = None
_LIFETIME_LOCK = CustodyLock()


def lifetime_spawner() -> LifetimeSpawner:
    """This process's lifetime spawner (one per process: keepers and launchers live as long as it does)."""
    spawner = _LIFETIME
    if spawner is not None:
        return spawner
    return holding(_LIFETIME_LOCK, _make_lifetime_spawner)


def _make_lifetime_spawner() -> LifetimeSpawner:
    global _LIFETIME
    if _LIFETIME is None:
        _LIFETIME = LifetimeSpawner()
    return _LIFETIME


def adopt(handle: subprocess.Popen) -> bool:
    """Say that ``handle`` is installed and owned by its consumer (``False``: it was not this package's).

    ``bound_popen``'s caller calls this once the handle is stored somewhere that outlives that call.  It is not
    what makes the hand-off safe - an interrupted hand-off is ended by ``LIFETIME_ADOPT_S``'s expiry - but it
    settles the request at once: without it, a process nobody installed is ended, so the acknowledgement is what
    makes a launched process keep running.  It grants no authority and releases none: it only ends this module's
    custody bookkeeping for a process the consumer now owns.
    """
    return lifetime_spawner().adopt(handle)


def bound_popen(args: Sequence[str], *, timeout: float = LIFETIME_TIMEOUT_S, **kwargs: Any) -> subprocess.Popen:
    """``subprocess.Popen(args, **kwargs)``, armed to the owner's lifetime thread before it runs.

    For a process that needs no namespace of its own - the keeper: it is created by the long-lived thread and
    ``execve``s ``args`` in place, so the returned handle's pid *is* the keeper's and ``poll``/``wait``/
    ``send_signal`` behave exactly as they do for ``Popen``.  When the lifetime thread dies, the keeper is
    SIGKILLed by the kernel (or, if it had not armed yet, refuses to run at all), so a keeper can never outlive
    the owner's lifetime thread.  ``kwargs`` go to ``subprocess.Popen`` unchanged.

    Ownership is by handle: until the caller stores the returned object somewhere that outlives the call, the
    spawner can still end the keeper if that last reference disappears (an interrupted hand-off, a dropped
    handle); ``adopt`` settles that once the handle is installed. An interrupted in-flight creating call stays
    in custody, with its source command's descriptors, until it quiesces and its end can be witnessed.

    A keeper is a process of its sandbox's domain, so the host and interpreter are admitted before it is
    created (``unsupported``), whatever built the argv.

    In a cell the created process carries its slot's content group as its primary gid (``_with_slot_gid``):
    the keeper hands that gid to everything it starts, and the kernel applies it in the child, so no pid and no
    part of the birth chain changes.
    """
    detail = _cell_owner_refusal(namespace_init=True)
    if detail:
        raise LifetimeUnavailable(errno.EPERM, f"no keeper is created: cell protection refused: {detail}")
    slot_id = getattr(args, "slot_id", None)
    if cell_required() and slot_id is not None:
        # Complete the owner's credential map (bound to the control flocks it holds) before the
        # host-admission probe: the probe creates a user namespace, which requires the owner's
        # gid map to be written (an unmapped gid refuses unshare(CLONE_NEWUSER)).
        detail = complete_owner_credential_map()
        if detail:
            raise LifetimeUnavailable(
                errno.EINVAL, f"no keeper is created: the owner credential map is unusable: {detail}")
    detail = unsupported()
    if detail:
        raise LifetimeUnavailable(errno.ENOTSUP, f"no keeper is created: {detail}")
    if cell_required() and slot_id is None:
        # A keeper presents its slot's content group to everything it starts: one without a slot would hand
        # the shared owner gid to a sandbox, so a cell admits no such keeper at all.
        raise LifetimeUnavailable(
            errno.EPERM, "no keeper is created: the cell admits no keeper without its slot's content grant")
    if slot_id is not None and cell_required():
        kwargs = _with_slot_gid(dict(kwargs), slot_id)
    token = lifetime_spawner().token()
    request = _Request(
        armed_argv(args, owner_pid=token[0], owner_tid=token[1], owner_starttime=token[2], slot_id=slot_id),
        kwargs, custodian=getattr(args, "custodian", None))
    return lifetime_spawner().run(request, timeout, what="keeper")


class PinnedInit:
    """The verified PID-namespace init of one sandbox, held by a pidfd in descriptor custody."""

    __slots__ = ("pid", "launcher", "namespace_init", "chain", "nspid", "pidns", "entry")

    def __init__(self, pid: int, entry: CustodyEntry) -> None:
        self.pid = pid
        self.entry = entry
        self.launcher: Optional[int] = None
        #: The namespace's own PID 1 (between the launcher and bubblewrap) when the launch was namespaced.
        self.namespace_init: Optional[int] = None
        #: The verified chain from this process's side inward: (launcher, namespace init?, program launcher).
        self.chain: Tuple[int, ...] = ()
        self.nspid = ""
        self.pidns: Optional[int] = None

    def exited(self, timeout: float = 0.0) -> bool:
        """Whether the init (and with it every process of its namespace) is gone."""
        if not self.entry.held:
            return True  # released only after its exit was witnessed
        return _exited(self.entry.fd, timeout)

    def kill(self) -> None:
        """SIGKILL the init through its pidfd: the kernel ends every process of its namespace with it."""
        if not self.entry.held:
            return
        try:
            signal.pidfd_send_signal(self.entry.fd, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def evidence(self) -> Dict[str, Any]:
        return {"pid": self.pid, "launcher": self.launcher, "namespace_init": self.namespace_init,
                "chain": list(self.chain), "nspid": self.nspid, "pid_namespace": self.pidns,
                "pidfd": self.entry.evidence()}


def custody_pipe(custody: CustodyRoot, label: str) -> Tuple[CustodyEntry, CustodyEntry]:
    """A new pipe whose two raw ends are ``custody``'s from the instant it exists: ``(read end, write end)``.

    Both entries are registered first and ``capture_pipe`` records both ends, their close rights and their
    identity in one C call, so no raw end is ever held by a local name: whatever happens next - a re-open that
    fails or is interrupted, a close of the other end that fails - each raw end stays an entry of ``custody``
    until its own release, which closes exactly that descriptor at most once.
    """
    read_end = custody.entry(f"{label} (raw read end)")
    write_end = custody.entry(f"{label} (raw write end)")
    capture_pipe(read_end, write_end, os.O_CLOEXEC)
    return read_end, write_end


def reopen_end(custody: CustodyRoot, role: str, raw: CustodyEntry, flags: int) -> CustodyEntry:
    """A new descriptor on the pipe end ``raw`` holds, captured into ``custody`` (``/proc/self/fd`` reopen).

    ``raw``'s number is borrowed only while its close right is held, and the new descriptor must name the pipe
    ``raw`` was captured as; one that names anything else is released here and never handed out
    (``CustodyError``, as for a duplicate whose source changed).
    """
    if not raw.held:
        raise CustodyError(f"{raw.token} no longer holds the pipe end {role} is re-opened from")
    entry = custody.entry(role)
    capture_open(entry, f"/proc/self/fd/{raw.fd}", flags | os.O_CLOEXEC)
    if entry.identity != raw.identity:
        entry.err.append(("acquire", "source changed"))
        release(entry)
        raise CustodyError(f"{entry.token} re-opened {raw.token}'s number, which no longer names its pipe")
    return entry


def release_raw_ends(*raw: CustodyEntry) -> None:
    """Close the raw pipe ends a construction re-opened its descriptors from, each attempted once.

    ``release_all`` attempts every end whatever another end's attempt met: a close that fails (recorded,
    ``uncertain``) or an interruption inside one attempt never keeps the others from theirs.  No number is
    attempted twice - a close that failed may already have freed its number for another descriptor, so it is
    never retried, and whatever holds that number now is never touched.  The first interruption is then raised;
    failing that, an end whose close is not known to have succeeded fails the construction with that end's own
    error (``uncertain_error``).  Every end stays an entry of its custody either way: an unsettled one is that
    custody's to report, never read as closed.
    """
    interrupted = release_all(raw)
    if interrupted:
        raise interrupted[0]
    for entry in raw:
        if not entry.settled:
            raise uncertain_error(entry)


def _above_stdio(custody: CustodyRoot, entry: CustodyEntry) -> CustodyEntry:
    """``entry`` itself at 3 or above, or a duplicate there (the launcher's stdio setup cannot overwrite it)."""
    if entry.fd >= STDIO_LIMIT:
        return entry
    moved = custody.entry(f"{entry.role} above stdio", parent=entry)
    capture_dup(moved, entry)
    release(entry)
    return moved


class SandboxGate:
    """The birth gate of one sandbox command (see the module docstring).

    Built by the runtime with the command, before anything is handed to a launcher.  All four pipe descriptors
    live in the command's custody - they are command descriptors, released by the command's own release (or a
    failed assembly's cleanup) like every other, and so are the raw ends of the pipes they are re-opened from,
    from the instant each pipe exists (``custody_pipe``) until the construction releases them, each once
    (``release_raw_ends``; a raw end whose close failed stays an uncertain entry of the command's custody and
    fails the construction): the sandbox-side ends (the info pipe's write end, the gate re-opened
    read-write) are handed to the launcher; the owner-side ends (the info pipe's read end, the gate's write end) are
    used until the pin and the release, which happen before the command is closed.  Closing the gate's write end
    without writing releases nothing.  The init's pidfd, which must outlive the command, is taken into the gate's
    own custody root, made at the pin under the runtime's root and claimed by the gate.  Every transition happens
    under the gate's custody lock, through ``holding``.

    A held (envelope daemon) gate carries a fifth and sixth descriptor, the owner's key: a pipe whose read end
    the launch inherits and whose write end only this owner holds.  The launch's namespace init releases the
    daemon's hold only after it read ``go`` from it, and ``admit_command`` writes that only once this owner has
    pinned the held process itself, so the daemon's own incarnation is in this owner's custody before the daemon
    runs.  The launch chain's launcher and namespace init are pinned too (``chain``): the closure witness then
    covers every process of the launch, not only the sandbox init's namespace.

    A gate built by a runtime carries that runtime's ``release_fence`` and
    writes its release byte - and a held gate its owner key - only inside it, under the lock the runtime's
    ``stop()`` and ``revoke()`` take to begin, as one C-level step with the fence's latch read: the write is made
    before a teardown begins or it is never made (``_fenced_write``).  It carries the runtime's
    ``creation_fence`` too: the lifetime thread admits the launch's first process inside it (``create``).
    Its runtime retains that construction until ``first_edges_settled``: the init is verified, nothing was
    created, or the first process has positively ended and cannot construct further first edges.
    """

    def __init__(self, *, command_custody: CustodyRoot, owner_custody: CustodyRoot, label: str,
                 held: bool = False, daemon_comm: str = "",
                 release_fence: Optional[Callable[[Callable[[], Any]], str]] = None,
                 creation_fence: Optional[Callable[["SandboxGate", Callable[[], Any]], str]] = None) -> None:
        self.label = label
        #: An envelope daemon's gate: its command starts with the hold (``held_daemon_argv``) and its launcher
        #: runs in ``daemon`` mode, so the launch reports the daemon's own wait status.
        self.held = held
        self.state = HELD
        self.detail = ""
        self.init: Optional[PinnedInit] = None
        #: The command (the daemon) itself; for a held gate pinned while it waits at its hold (``admit_command``),
        #: before it can run as the daemon.  Its own raw wait status once it was reaped (``command_end``), kept after
        #: the gate closes.  The identity stays recorded even when the command dies at once or is never released.
        self.command: Optional[PinnedInit] = None
        self.command_comm = ""
        self.command_status: Optional[int] = None
        self.command_detail = ""
        #: The pinned command's start time (clock ticks since boot) and name when it was pinned, the name its
        #: daemon runs under (``daemon_comm``), whether that name was ever observed on the pinned process (the hold
        #: ``exec``ed the daemon), and whether this owner's key let it go.
        self.command_start: Optional[int] = None
        self.command_comm_at_pin = ""
        self.daemon_comm = daemon_comm
        self.command_exec_observed = False
        self.command_admitted: Optional[bool] = None
        #: Why a held command was not admitted (never cleared by settling).
        self.admission_failure: Optional[str] = None
        #: The launch chain outside the sandbox (launcher, namespace init) pinned with the init, for a held gate.
        self.chain_pins: List[Tuple[str, PinnedInit]] = []
        self.chain_status: Dict[int, Optional[int]] = {}
        #: The launch-chain members this owner had to SIGKILL after the init's exit (each through its pidfd).
        self.owner_killed_chain: List[int] = []
        #: The sandbox init's own raw wait status once reaped: an ordinary exit means its command ended first (the
        #: init leaves only when its namespace is empty), a signal means the sandbox was torn down from outside.
        self.init_status: Optional[int] = None
        #: Whether this owner's settle SIGKILLed the init through its pidfd (``None``: no settle reached it).
        self.owner_killed_init: Optional[bool] = None
        self.launcher_pid: Optional[int] = None
        self.keeper_pid: Optional[int] = None
        self.survivors: List[int] = []
        #: Whether the release was written while the init was observed blocked on its gate (``None``: not released).
        #: ``False`` never occurs: a release that cannot be observed as gated is not written at all.
        self.released_at_gate: Optional[bool] = None
        #: Why the publication did not verify, kept across containment (never cleared by settling).
        self.verification_failure: Optional[str] = None
        #: What the gate observation found when a release was refused (the transient/permanent distinction).
        self.gate_observation: Optional[str] = None
        #: The builder's release and creation fences, bound methods held weakly (as a command's
        #: ``on_release`` is: a gate never keeps its runtime alive).  ``None``: a gate built outside a runtime, which
        #: no teardown orders.
        self._release_fence: Optional[weakref.WeakMethod[Callable[[Callable[[], Any]], str]]] = (
            None if release_fence is None else weakref.WeakMethod(release_fence))
        self._creation_fence: Optional[weakref.WeakMethod[Callable[["SandboxGate", Callable[[], Any]], str]]] = (
            None if creation_fence is None else weakref.WeakMethod(creation_fence))
        self.command_custody = command_custody
        self._owner_custody = owner_custody
        self._root: Optional[CustodyRoot] = None
        self._lock = CustodyLock()
        #: A creator may still be using the command's raw fd numbers. Until it quiesces, neither gate closure
        #: nor command closure may recycle them.
        self._creation: Optional[_Request] = None
        #: Keep the actual first-process handle across request adoption, until pinning or positive end.
        #: A request's ``ended`` also means custody was transferred: it is not process-exit evidence.
        self._first_process: Optional[subprocess.Popen] = None
        self._first_process_ended = False
        #: Whether this launch's sandbox side may have reached a process (latched, never cleared): a launcher or
        #: keeper was started with it, the launch published something, or a process was seen holding the gate.  From
        #: then on a sandbox of it may exist, and only the pinned init's pidfd can witness its end.
        self._reached = False
        #: Why this launch has no completion witness: its sandbox side reached a process and no init was pinned
        #: (the first reason, kept across later containment).  Such a gate stays ``unproven``.
        self._unwitnessed: Optional[str] = None
        #: Processes started before this tick cannot hold the gate's pipes by inheritance.
        self.born_after = _boot_ticks() - 1
        # Every raw pipe end is an entry of the command's custody from the instant its pipe exists, never a local
        # name: a re-open that fails or is interrupted leaves it to the failed assembly's cleanup (or the
        # command's release), and the raw ends are released together once every descriptor was re-opened, each
        # attempted once - a failed close of one never skips another, and is never retried.
        info_r, info_w = custody_pipe(command_custody, f"{label} sandbox info")
        gate_r, gate_w = custody_pipe(command_custody, f"{label} sandbox gate")
        raw = [info_r, info_w, gate_r, gate_w]
        self._info_rd = reopen_end(command_custody, f"{label} sandbox info (owner)", info_r, os.O_RDONLY)
        self._gate_wr = reopen_end(command_custody, f"{label} sandbox gate (owner)", gate_w, os.O_WRONLY)
        self._info_wr = _above_stdio(command_custody, reopen_end(
            command_custody, f"{label} sandbox info (launcher)", info_w, os.O_WRONLY))
        self._gate_rw = _above_stdio(command_custody, reopen_end(
            command_custody, f"{label} sandbox gate (init)", gate_r, os.O_RDWR))
        self._key_wr: Optional[CustodyEntry] = None
        self._key_rd: Optional[CustodyEntry] = None
        self.key_fd: Optional[int] = None
        if held:
            key_r, key_w = custody_pipe(command_custody, f"{label} daemon owner key")
            raw += [key_r, key_w]
            self._key_wr = reopen_end(command_custody, f"{label} daemon owner key (owner)", key_w, os.O_WRONLY)
            self._key_rd = _above_stdio(command_custody, reopen_end(
                command_custody, f"{label} daemon owner key (namespace init)", key_r, os.O_RDONLY))
        release_raw_ends(*raw)
        if self._key_rd is not None:
            self.key_fd = self._key_rd.fd
        identity = self._gate_rw.identity
        info = self._info_wr.identity
        assert identity is not None and info is not None
        self.info_fd = self._info_wr.fd
        self.block_fd = self._gate_rw.fd
        self.gate_ino = identity[1]
        self.info_ino = info[1]
        key_identity = self._key_rd.identity if self._key_rd is not None else None
        self.key_ino: Optional[int] = None if key_identity is None else key_identity[1]

    # ── what the command carries ───────────────────────────────────────

    def argv(self) -> List[str]:
        """The bubblewrap options that make the launcher publish and the init wait."""
        return ["--info-fd", str(self.info_fd), "--block-fd", str(self.block_fd)]

    @property
    def pass_fds(self) -> Tuple[int, ...]:
        if self.key_fd is not None:
            return (self.info_fd, self.block_fd, self.key_fd)
        return (self.info_fd, self.block_fd)

    def launch_env(self) -> Dict[str, str]:
        """What the launch's environment must name for its namespace init: the owner's key of a held gate."""
        return {} if self.key_fd is None else {HOLD_OWNER_KEY_ENV: str(self.key_fd)}

    def expected(self) -> Dict[int, Tuple[int, int]]:
        out: Dict[int, Tuple[int, int]] = {}
        for entry in (self._info_wr, self._gate_rw, self._key_rd):
            if entry is None:
                continue
            identity = entry.identity
            if identity is not None:
                out[entry.fd] = identity
        return out

    # ── lifecycle ──────────────────────────────────────────────────────
    def begin_creation(self, request: _Request) -> None:
        """Lease the command's descriptor numbers before the asynchronous creating call can begin."""
        holding(self._lock, self._begin_creation, request)

    def _begin_creation(self, request: _Request) -> None:
        if self.state == CLOSED or request.custodian._closed:
            raise SandboxUnattested(errno.EBADF, f"{self.label} command closed before process creation")
        self._creation = request

    def defer_close(self) -> bool:
        """Retain all descriptor rights while creation can still capture them; report unproven, never closed."""
        return holding(self._lock, self._defer_close)

    def _defer_close(self) -> bool:
        request = self._creation
        if request is None or request.construction_settled:
            return False
        # Cancellation is monotonic. This lock also fences release; do not take the request lock underneath it.
        request.cancelled = True
        request.close_requested = True
        self.state = UNPROVEN
        self.detail = "process construction is still in flight; command descriptors remain in custody"
        return True


    def handed_out(self) -> None:
        """The command's descriptors were handed to a launcher: from now on a sandbox of it may exist."""
        holding(self._lock, self._handed_out)

    def _handed_out(self) -> None:
        if self.state == HELD:
            self.state = HANDED

    def launched(self, *, launcher_pid: Optional[int] = None, keeper_pid: Optional[int] = None) -> None:
        """A launcher was started with the command: drop this process's copies of the sandbox-side ends.

        The launcher (and a keeper between it and this process) hold their own copies; once this process's
        are gone the info pipe reads end-of-file when the launcher and its init have closed theirs.
        ``launcher_pid`` is the namespace launcher this process started; without it the launcher is resolved as
        the keeper's child at the pin.
        """
        holding(self._lock, self._launched, launcher_pid, keeper_pid)

    def _launched(self, launcher_pid: Optional[int], keeper_pid: Optional[int]) -> None:
        if self.state == HELD:
            self.state = HANDED
        self._reached = True
        self.launcher_pid = launcher_pid
        self.keeper_pid = keeper_pid
        release(self._info_wr)
        release(self._gate_rw)
        if self._key_rd is not None:
            release(self._key_rd)

    def pin(self, *, timeout: float = PIN_TIMEOUT_S, ended: Callable[[], bool] = lambda: False,
            ) -> Optional[PinnedInit]:
        """Identify, verify and pin the launch's init; ``None`` only when no process ever received its sandbox side.

        ``ended`` says whether the launcher (or its keeper) is already gone, so an unpublished launch is settled
        without waiting out ``timeout``.  A publication that does not verify, or a launch that published nothing
        after its sandbox side reached a process, is contained here and raises ``SandboxUnattested``: no init was
        pinned, so nothing can witness the launch's end, and the gate is ``unproven``.  A launch whose sandbox side
        never reached a process is ``closed``, and returns ``None``.
        """
        return holding(self._lock, self._pin, timeout, ended)

    def _pin(self, timeout: float, ended: Callable[[], bool]) -> Optional[PinnedInit]:
        if self.state in (PINNED, RELEASED, CLOSED, UNPROVEN):
            return self.init
        raw = self._read_info(timeout, ended)
        child = self._child_pid(raw)
        if child is None:
            killed = self._settle_unpublished("the launcher published no sandbox init")
            if self.state == CLOSED and not killed:
                return None  # nothing was born of this launch, and nothing of it holds the gate
            raise SandboxUnattested(errno.ESRCH, f"{self.label} sandbox unattested: {self.detail}")
        init, problems = self._verify(child, raw)
        if problems:
            # A publication is a claim about a process: one that does not resolve to this launch's own chain is
            # never admitted, and never quietly read as "nothing was born" - a lying or unverifiable launcher is
            # exactly what the caller must hear about.  Only the named process, if it provably holds this gate,
            # is killed; everything else of the launch is settled by the gate's holders.
            self._contain_unverified(init, "; ".join(problems))
            raise SandboxUnattested(errno.EPERM, f"{self.label} sandbox unattested: {self.detail}")
        assert init is not None
        self.init = init
        self._first_process = None
        self.state = PINNED
        release(self._info_rd)
        return init

    def release(self, *, timeout: float = PIN_TIMEOUT_S) -> None:
        """Let the pinned init run its command (one byte on the gate) once it is proved to wait there.

        The byte is written only when the init is observed blocked reading its gate (``/proc/<pid>/syscall``)
        and its whole verified chain is still intact, so a released init was gated and bound at the moment the
        byte reached it.  An init whose system call cannot be observed (another architecture, a procfs without
        ``/proc/<pid>/syscall``, a ptrace policy that keeps refusing), that ended, that does not reach its gate
        within ``timeout``, or whose chain broke is **never released**: the launch is ended through the init's
        pidfd, the reason is kept in ``gate_observation`` and ``detail``, and ``SandboxUnattested`` is raised, so
        no receipt can read this launch as admitted.  A transient refusal of the observation (a process that is
        briefly not dumpable during its own setup) is retried for ``GATE_DENIED_S``; it never becomes a release
        without proof.  Only a pinned gate is released.  The byte is written inside the builder's
        release fence, so a release whose runtime's ``stop()`` or ``revoke()`` has begun - however far the
        release had got before it - is refused the same way: no byte, the launch ended and witnessed,
        ``SandboxUnattested`` (``ECANCELED``).
        """
        holding(self._lock, self._release, timeout)

    def _release(self, timeout: float) -> None:
        request = self._creation
        if request is not None and request.cancelled:
            self._settle(0.0, CLOSURE_TIMEOUT_S)
            raise SandboxUnattested(errno.ECANCELED, f"{self.label} command was cancelled before admission")
        if self.state != PINNED:
            return
        init = self.init
        assert init is not None
        observed, why = self._await_gate(init, timeout)
        if observed == GATE_AT_GATE:
            why = self._unparented(init) or ""
            if why:
                observed = GATE_DETACHED
        if observed == GATE_AT_GATE:
            try:
                why = self._write_release()
            except BrokenPipeError:
                observed = GATE_ENDED
                why = f"the sandbox init {init.pid} ended before its gate was released"
            else:
                if not why:
                    self.released_at_gate = True
                    self.state = RELEASED
                    release(self._gate_wr)
                    return
                observed = GATE_FENCED
        # No release without proof that a gated, bound init read the byte, and none once the builder's teardown
        # began: end this launch and say why.
        self.gate_observation = why
        self._settle(0.0, CLOSURE_TIMEOUT_S)
        self.detail = f"{why}; it was not released: {self.detail}"
        raise SandboxUnattested(
            {GATE_UNOBSERVABLE: errno.EPERM, GATE_FENCED: errno.ECANCELED}.get(observed, errno.ESRCH),
            f"{self.label} sandbox unattested: {self.detail}")

    def _write_release(self) -> str:
        """Write the release byte, inside the builder's fence when the gate has one; why it was not written, or ``""``."""
        return self._fenced_write(self._gate_wr, _RELEASE)

    def _fenced_write(self, end: CustodyEntry, data: bytes) -> str:
        """Write ``data`` to this gate's owner end ``end`` inside the builder's fence; why it was not written, or ``""``.

        The fence runs the write under the lock its runtime's ``stop()`` and ``revoke()`` take to begin,
        and only while neither has begun - the bytes are written before a teardown begins or they are never
        written.  The write is handed over as one C-level call (a ``functools.partial`` of ``os.write``): the fence
        reads its latches and makes that call with no interpreter check point between the two, so a teardown a
        signal handler begins on this very thread is ordered against the write as any other is - and a teardown
        that settled this gate and released ``end`` first is never followed by a write to its number.  A fence
        whose runtime no longer exists has nothing left to order the write against, and refuses.
        """
        write = partial(os.write, end.fd, data)
        if self._release_fence is None:
            write()
            return ""
        fence = self._release_fence()
        if fence is None:
            return "the runtime that built it no longer exists"
        return fence(write)

    def create(self, create: Callable[[], Any]) -> str:
        """Make ``create`` - the call that creates this launch's first process - inside the builder's creation fence.

        Called by the owner's lifetime thread for the one creating call it makes for this gate's command
        - a daemon's keeper, a payload's or probe's launcher.  Returns why the call was not made, or ``""`` once it
        returned: the builder's ``stop()`` or ``revoke()`` having begun is such a reason; so is a builder that no
        longer exists, as for a release.  A gate built outside a runtime has no fence, and nothing orders its
        launch.
        """
        if self._creation_fence is None:
            create()
            return ""
        fence = self._creation_fence()
        if fence is None:
            return "the runtime that built it no longer exists"
        return fence(self, create)

    @property
    def first_edges_settled(self) -> bool:
        """No further first edge can be created by this admitted launch; not a completion witness.

        Read without the gate lock: the caller may be waiting for this gate
        to finish pinning, including from a signal handler on that very
        pinning thread. A verified init proves its first-edge construction
        already happened. If no init was pinned, the first process must
        either never have existed or have positively ended. A1/A4 then
        prevent an unverified downstream child from constructing more
        first edges; the absent completion witness still leaves the gate
        unproven. A constructor return alone proves none of this.
        """
        if self.init is not None or self.closed:
            self._first_process = None
            return True
        request = self._creation
        if request is None or not request.construction_settled:
            return False
        process = self._first_process
        # construction_settled is published before created is latched.
        # Read the captured process too, so that interval cannot look empty.
        created = request.created or request.pid is not None or (
            process is not None and (
                getattr(process, "_child_created", False) or getattr(process, "pid", None) is not None))
        if not created or self._first_process_ended:
            self._first_process = None
            return True
        if process is None or process.poll() is None:
            return False
        self._record_first_process_end()
        return True

    def _record_first_process_end(self) -> None:
        """Remember only the first process's positive end, never a sandbox completion witness."""
        self._first_process_ended = True
        self._first_process = None

    def _await_gate(self, init: PinnedInit, timeout: float) -> Tuple[str, str]:
        """Whether ``init`` is blocked reading this gate, or why that cannot be proved; ``(state, detail)``.

        A refused read is taken as transient for ``GATE_DENIED_S`` (the init's credentials change during its
        namespace setup, and a process that is briefly not dumpable cannot be read).  Anything that is not an
        observation of ``read`` on this gate - this host not knowing the number, a procfs without the file, a
        refusal that outlasts the transient window, an end - is reported as such: it is never a release.
        """
        if _SYS_READ is None:
            return GATE_UNOBSERVABLE, (
                f"the system call a process waits in is not known on {os.uname().machine}, so the sandbox init's"
                " gate cannot be observed")
        path = f"/proc/{init.pid}/syscall"
        deadline = time.monotonic() + timeout
        denied_since: Optional[float] = None
        while True:
            if init.exited(0.0):
                return GATE_ENDED, f"the sandbox init {init.pid} ended before it reached its gate"
            try:
                with open(path, "rb") as handle:
                    fields = handle.read().split()
            except FileNotFoundError:
                if init.exited(0.0) or not os.path.exists(f"/proc/{init.pid}"):
                    return GATE_ENDED, f"the sandbox init {init.pid} ended before it reached its gate"
                return GATE_UNOBSERVABLE, (
                    f"this host's /proc does not publish a process's system call ({path} is absent)")
            except PermissionError:
                now = time.monotonic()
                if denied_since is None:
                    denied_since = now
                elif now - denied_since >= GATE_DENIED_S:
                    return GATE_UNOBSERVABLE, (
                        f"this host refuses to let the owner read the sandbox init {init.pid}'s system call, for"
                        f" longer than {GATE_DENIED_S}s: its gate cannot be proved")
                fields = []
            except OSError as exc:
                return GATE_UNOBSERVABLE, (
                    f"the sandbox init {init.pid}'s system call cannot be read ({exc.strerror or exc})")
            else:
                denied_since = None
            if (len(fields) >= 2 and fields[0] == _SYS_READ and fields[1].startswith(b"0x")
                    and int(fields[1], 16) == self.block_fd and not init.exited(0.0)):
                return GATE_AT_GATE, ""
            if time.monotonic() >= deadline:
                return GATE_TIMEOUT, f"the sandbox init {init.pid} did not reach its gate within {timeout}s"
            time.sleep(GATE_POLL_S)

    def _owner_side(self) -> Optional[int]:
        """The process this launch hangs off on this side: the keeper, or this process itself."""
        return self.keeper_pid if self.keeper_pid is not None else os.getpid()

    def _unparented(self, init: PinnedInit) -> Optional[str]:
        """Why ``init`` no longer hangs off the launch's chain, or ``None`` while it does.

        This is the admission identity check, not the post-release lifetime mechanism: that is the armed
        namespace PID 1. Every link is checked again after the syscall observation so a detached or mismatched
        chain is never admitted; repeating observations is not claimed to make owner death atomic.
        """
        chain = init.chain
        if len(chain) < 2:
            return f"sandbox init {init.pid} has no verified namespace chain"
        owner_side = self._owner_side()
        links: List[Tuple[int, int, str]] = [(init.pid, chain[-1], "the sandbox init")]
        names = {1: "the namespace init", 2: "the program launcher"}
        for index in range(len(chain) - 1, 0, -1):
            links.append((chain[index], chain[index - 1], names.get(index, "the launch's launcher")))
        if owner_side is not None:
            name = "the keeper" if self.keeper_pid is not None else "the launcher"
            links.append((chain[0], owner_side, name))
        for child, expected, what in links:
            actual = _ppid(child)
            if actual is None:
                return f"{what} {child} of sandbox init {init.pid} cannot be observed before the release"
            if actual != expected:
                return f"{what} {expected} of sandbox init {init.pid} ended before the release"
        if init.exited(0.0):
            return f"sandbox init {init.pid} ended before the release"
        return None

    def kill(self) -> None:
        """SIGKILL the pinned init now (revocation); a gate without a pinned init has nothing running to kill."""
        holding(self._lock, self._kill)

    def _kill(self) -> None:
        if self.init is not None and self.state in (PINNED, RELEASED, UNPROVEN):
            self.init.kill()

    def running(self) -> bool:
        """Whether the released sandbox's init is still alive (no closure yet)."""
        return holding(self._lock, self._running)

    def _running(self) -> bool:
        return self.state == RELEASED and self.init is not None and not self.init.exited(0.0)

    def admit_command(self, *, timeout: float = PIN_TIMEOUT_S, ended: Callable[[], bool] = lambda: False,
                      ) -> PinnedInit:
        """Pin a held daemon's command while it waits at its hold, then turn this owner's key (release it).

        The released init forks one command - the hold, which becomes the daemon by ``exec`` - and the launch's
        namespace init lets that hold go only after it read ``go`` from this owner's key.  So the process pinned
        here (the one child of the released init, verified as its namespace member started after it) cannot have
        run as the daemon yet: its pid, start time and pidfd are the daemon's actual incarnation, held by this
        owner before the daemon can run, die or be replaced, and kept whatever happens next.  The key is written
        only after the pin, inside the builder's release fence as the gate's byte is: a command that
        cannot be pinned, or whose runtime's teardown has begun, is never let go - the key is closed unwritten (the
        namespace init reads end-of-file and releases nothing), the launch is ended through its init's pidfd and
        ``SandboxUnattested`` is raised, with the reason in ``admission_failure``.  Idempotent once admitted.
        """
        return holding(self._lock, self._admit_command, timeout, ended)

    def _admit_command(self, timeout: float, ended: Callable[[], bool]) -> PinnedInit:
        if self.command_admitted:
            assert self.command is not None
            return self.command
        if not self.held or self._key_wr is None or not self._key_wr.held:
            raise SandboxUnattested(errno.EINVAL, f"{self.label}: no owner key to admit a held command with")
        init = self.init
        why = ""
        fenced = False
        pid: Optional[int] = None
        if self.state != RELEASED or init is None:
            why = f"the sandbox was not released ({self.state}), so no command can be admitted"
        else:
            deadline = time.monotonic() + timeout
            while True:
                if init.exited(0.0):
                    why = f"the sandbox init {init.pid} ended before its held command was pinned"
                    break
                children = _children(init.pid)
                if children is None:
                    why = f"the children of sandbox init {init.pid} cannot be observed"
                    break
                if len(children) == 1:
                    pid = children[0]
                    break
                if len(children) > 1:
                    why = f"sandbox init {init.pid} has {len(children)} children, not one held command"
                    break
                if ended():
                    why = "the launch ended before its held command was pinned"
                    break
                if time.monotonic() >= deadline:
                    why = f"sandbox init {init.pid} produced no held command within {timeout}s"
                    break
                time.sleep(GATE_POLL_S)
        if pid is not None and init is not None:
            command, why = self._pin_child(init, pid)
            if command is not None:
                # From here the identity is this owner's, whatever happens to the process.
                self.command = command
                try:
                    why = self._fenced_write(self._key_wr, b"go\n")
                except OSError as exc:
                    why = f"the owner's key to held command {pid} could not be turned ({exc.strerror or exc})"
                else:
                    if not why:
                        release(self._key_wr)
                        self.command_admitted = True
                        self.command_detail = ""
                        return command
                    fenced = True
        # Never let go: an unwritten key releases nothing, and the launch is ended through its init.
        release(self._key_wr)
        self.command_admitted = False
        self.admission_failure = why
        self.command_detail = why
        self._settle(0.0, CLOSURE_TIMEOUT_S)
        self.detail = f"{why}; its daemon was not released: {self.detail}"
        raise SandboxUnattested(errno.ECANCELED if fenced else errno.ESRCH,
                                f"{self.label} daemon unattested: {self.detail}")

    def _pin_child(self, init: PinnedInit, pid: int) -> Tuple[Optional[PinnedInit], str]:
        """Pin ``pid`` as the command of the running ``init``, or say why not (nothing is killed here)."""
        entry = self._pid_root().entry(f"{self.label} command {pid} pidfd")
        try:
            capture_pidfd(entry, pid)
        except (OSError, CustodyError) as exc:
            release(entry)
            return None, f"command {pid} of sandbox init {init.pid} cannot be pinned ({exc})"
        command = PinnedInit(pid, entry)
        problem = ""
        init_ns, command_ns = _nspid(init.pid), _nspid(pid)
        init_start, command_start = _start_ticks(init.pid), _start_ticks(pid)
        if _ppid(pid) != init.pid:
            problem = f"process {pid} is not a child of sandbox init {init.pid}"
        elif not init_ns or init_ns[-1] != "1" or len(command_ns) != len(init_ns):
            problem = f"process {pid} is not a member of sandbox init {init.pid}'s namespace"
        elif init_start is None or command_start is None or command_start < init_start:
            problem = f"process {pid} did not start after sandbox init {init.pid}"
        comm = ""
        if not problem:
            try:
                with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as handle:
                    comm = handle.read().strip()
            except OSError:
                comm = ""
            if command.exited(0.0):
                # Every observation above must be of the pinned process: it may not have ended meanwhile.
                problem = f"process {pid} exited while it was being pinned"
        if problem:
            release(entry)
            return None, problem
        command.launcher = init.pid
        command.nspid = " ".join(command_ns)
        command.pidns = _pid_ns(pid)
        self.command_start = command_start
        self.command_comm = self.command_comm_at_pin = comm
        if self.daemon_comm and comm == self.daemon_comm:
            self.command_exec_observed = True
        return command, ""

    def pin_command(self) -> Optional[PinnedInit]:
        """The command itself - the one child of the released init - pinned through a pidfd.

        A held gate's command was pinned before its release (``admit_command``) and is returned as it is.  An
        unheld gate's running child is pinned now.  ``None`` (with ``command_detail`` saying why) when the init is
        not running, has no single child, or the child does not verify; nothing is killed here.  Idempotent.
        """
        return holding(self._lock, self._pin_command)

    def _pin_command(self) -> Optional[PinnedInit]:
        if self.command is not None:
            return self.command
        init = self.init
        if self.state != RELEASED or init is None or init.exited(0.0):
            self.command_detail = "the sandbox init is not running"
            return None
        children = _children(init.pid)
        if children is None or len(children) != 1:
            self.command_detail = (f"sandbox init {init.pid} has "
                                   + ("unobservable children" if children is None else f"{len(children)} children"))
            return None
        command, problem = self._pin_child(init, children[0])
        if command is None:
            self.command_detail = problem
            return None
        self.command = command
        self.command_detail = ""
        return command

    def command_running(self) -> bool:
        """Whether the pinned command is alive (``False`` when none was pinned); a live one's name is observed."""
        return holding(self._lock, self._command_running)

    def _command_running(self) -> bool:
        command = self.command
        if command is None or command.exited(0.0):
            return False
        self._observe_command(command)
        return True

    def _observe_command(self, command: PinnedInit) -> None:
        """Record the live pinned command's name: the daemon's own name means its hold ``exec``ed it."""
        if self.command_exec_observed or not command.entry.held:
            return
        try:
            with open(f"/proc/{command.pid}/comm", encoding="utf-8", errors="replace") as handle:
                comm = handle.read().strip()
        except OSError:
            return
        if command.exited(0.0):
            return  # the read may already be of another process: only a live pin vouches for it
        self.command_comm = comm
        if self.daemon_comm and comm == self.daemon_comm:
            self.command_exec_observed = True

    def command_end(self) -> Optional[int]:
        """The pinned command's own raw wait status, once its reaper collected it (kept after the gate closes)."""
        return holding(self._lock, self._command_end)

    def _command_end(self) -> Optional[int]:
        command = self.command
        if self.command_status is None and command is not None and command.entry.held:
            self.command_status = exit_status(command.entry.fd)
        return self.command_status

    def init_end(self) -> Optional[int]:
        """The sandbox init's own raw wait status, once its reaper collected it (kept after the gate closes)."""
        return holding(self._lock, self._init_end)

    def _init_end(self) -> Optional[int]:
        init = self.init
        if self.init_status is None and init is not None and init.entry.held:
            self.init_status = exit_status(init.entry.fd)
        return self.init_status

    def settle(self, *, grace: float = CLOSURE_GRACE_S, timeout: float = CLOSURE_TIMEOUT_S) -> bool:
        """The launcher is gone: end what is left of this launch and witness it.  ``True`` once closed.

        A pinned init gets ``grace`` seconds to exit on its own (the launch chain ends it with its launcher),
        then is killed and given ``timeout`` seconds to report its exit.  A launch never pinned is settled by
        its gate pipe (``pin`` once more without waiting, then the gate's holders).
        """
        return holding(self._lock, self._settle, grace, timeout)

    def contain(self, *, timeout: float = CLOSURE_TIMEOUT_S) -> bool:
        """End this launch now, whatever its launcher is doing, and witness it.  ``True`` once closed."""
        return holding(self._lock, self._settle, 0.0, timeout)

    def _settle(self, grace: float, timeout: float) -> bool:
        if self.state == CLOSED:
            return True
        if self.state == HELD:
            self._finish("never handed to a launcher")
            return self.state == CLOSED
        if self.init is None and self.state in (HANDED, UNPROVEN):
            raw = self._read_info(0.0, lambda: True)
            child = self._child_pid(raw)
            if child is not None:
                init, problems = self._verify(child, raw)
                if not problems and init is not None:
                    self.init = init
                    self.state = PINNED
                else:
                    self._contain_unverified(init, "; ".join(problems))
                    return self.state == CLOSED
            else:
                self._settle_unpublished("the launcher published no sandbox init")
                return self.state == CLOSED
        init = self.init
        assert init is not None
        if not init.exited(grace):
            init.kill()
            self.owner_killed_init = True
        elif self.owner_killed_init is None:
            self.owner_killed_init = False
        if not init.exited(timeout):
            self.state = UNPROVEN
            self.survivors = [init.pid]
            self.detail = f"sandbox init {init.pid} did not report its exit within {timeout}s of SIGKILL"
            return False
        survivors = self._end_chain(timeout)
        if survivors:
            # The sandbox is empty, but a pinned member of its launch chain (which holds the slot's lock duplicate
            # until it exits) did not report its end: never read as closed.
            self.state = UNPROVEN
            self.survivors = survivors
            self.detail = (f"sandbox init {init.pid} exited, but its launch chain {survivors} did not report its exit"
                           f" within {timeout}s of SIGKILL")
            return False
        chain = "" if not self.chain_pins else (
            f"; its launch chain {[pinned.pid for _role, pinned in self.chain_pins]} has exited")
        self._finish(f"sandbox init {init.pid} exited: its namespace is empty{chain}")
        return self.state == CLOSED

    def _end_chain(self, timeout: float) -> List[int]:
        """After the sandbox init's exit: witness the pinned launch chain's end, ending what is left; the survivors.

        The namespace init first (its exit empties its own namespace, bubblewrap included), then the launcher.  A
        member that has not ended on its own within ``CLOSURE_GRACE_S`` is SIGKILLed through its pidfd: it is this
        launch's own process, pinned when the launch was admitted.
        """
        survivors: List[int] = []
        for _role, pinned in reversed(self.chain_pins):
            if not pinned.entry.held:
                continue
            if not pinned.exited(CLOSURE_GRACE_S):
                pinned.kill()
                self.owner_killed_chain.append(pinned.pid)
                if not pinned.exited(timeout):
                    survivors.append(pinned.pid)
        return survivors

    def command_closed(self) -> None:
        """The command was closed: a gate never handed out is finished; one handed out but never released is settled.

        Every gate-aware launcher pins and releases before it returns, so a gate still unreleased when its command
        is closed belongs to an abandoned launch (an interruption or a failure between the launch and the release):
        whatever of it exists is held, never ran its command, and is ended here.
        """
        holding(self._lock, self._command_closed)

    def _command_closed(self) -> None:
        if self.state == HELD:
            self._finish("never handed to a launcher")
        elif self.state in (PINNED, UNPROVEN) or (self.state == HANDED and self.init is None):
            self._settle(0.0, CLOSURE_TIMEOUT_S)

    @property
    def closed(self) -> bool:
        return self.state == CLOSED

    @property
    def unproven(self) -> bool:
        return self.state == UNPROVEN

    def evidence(self) -> Dict[str, Any]:
        command_status = self.command_status  # refreshed under the gate lock by command_end()/closure, never here
        command: Optional[Dict[str, Any]] = None
        if self.command is not None:
            command = {
                **self.command.evidence(), "comm": self.command_comm, "start_ticks": self.command_start,
                "comm_at_pin": self.command_comm_at_pin, "daemon_comm": self.daemon_comm,
                "exec_observed": self.command_exec_observed,
                "pinned": ("by this owner while held, before its release (owner key)" if self.held
                           else "by this owner while it ran"),
                "admitted": self.command_admitted,
                "raw_wait_status": command_status,
                "end": None if command_status is None else _wait_words(command_status)}
        return {"label": self.label, "state": self.state, "detail": self.detail, "gate_pipe": self.gate_ino,
                "launcher": self.launcher_pid, "keeper": self.keeper_pid, "survivors": list(self.survivors),
                "released_at_gate": self.released_at_gate,
                "verification_failure": self.verification_failure, "gate_observation": self.gate_observation,
                "construction_pending": self._creation is not None and not self._creation.construction_settled,
                "init": None if self.init is None else {**self.init.evidence(), "raw_wait_status": self.init_status},
                "owner_killed_init": self.owner_killed_init,
                "held_daemon": self.held,
                "owner_key": None if not self.held else {
                    "pipe": self.key_ino, "fd": self.key_fd, "admitted": self.command_admitted,
                    "failure": self.admission_failure},
                "chain": [{"role": role, "pid": pinned.pid, "witnessed_exit": self.state == CLOSED,
                           "raw_wait_status": self.chain_status.get(pinned.pid),
                           "owner_killed": pinned.pid in self.owner_killed_chain}
                          for role, pinned in self.chain_pins],
                "command": command,
                "command_detail": self.command_detail}

    def summary(self) -> Dict[str, Any]:
        """A compact identity record of this launch (membership tables carry many of them)."""
        init = self.init
        return {"label": self.label, "state": self.state, "released_at_gate": self.released_at_gate,
                "launcher": self.launcher_pid, "keeper": self.keeper_pid,
                "init": None if init is None else {"pid": init.pid, "namespace_init": init.namespace_init,
                                                   "pid_namespace": init.pidns},
                "held_daemon": self.held,
                "command": None if self.command is None else {
                    "pid": self.command.pid, "start_ticks": self.command_start, "comm": self.command_comm,
                    "exec_observed": self.command_exec_observed, "admitted": self.command_admitted},
                "chain": [pinned.pid for _role, pinned in self.chain_pins],
                "gate_observation": self.gate_observation}

    # ── internals (gate lock held) ─────────────────────────────────────

    def _pid_root(self) -> CustodyRoot:
        """The gate's own custody root for pidfds (made once, under the runtime's root, claimed by this gate)."""
        root = self._root
        if root is None:
            root = self._owner_custody.child(f"sandbox birth {self.label}")
            root.claim(self)
            self._root = root
        return root

    def _finish(self, detail: str) -> None:
        """Closed: drop every descriptor this gate still holds and detach its custody root."""
        if self._defer_close():
            return
        self.state = CLOSED
        self.detail = detail
        self.survivors = []
        for entry in (self._info_rd, self._gate_wr, self._info_wr, self._gate_rw, self._key_wr, self._key_rd):
            if entry is not None:
                release(entry)
        if self.init is not None:
            if self.init.entry.held and self.init_status is None:
                self.init_status = exit_status(self.init.entry.fd)
            release(self.init.entry)
        if self.command is not None and self.command.entry.held:
            # The init reports its exit only once its namespace is empty, so the command was reaped by now: keep
            # its own wait status before its pidfd goes.
            self.command_status = exit_status(self.command.entry.fd)
            release(self.command.entry)
        for _role, pinned in self.chain_pins:
            if pinned.entry.held:
                # Reaped by the keeper (or the next reaper) once it ended: its own status, when the kernel reports it.
                self.chain_status[pinned.pid] = exit_status(pinned.entry.fd)
                release(pinned.entry)
        root = self._root
        if root is not None:
            for entry in tuple(root.entries):
                release(entry)
            root.unclaim()
            root.retire()

    def _read_info(self, timeout: float, ended: Callable[[], bool]) -> bytes:
        """What the launcher published on the info pipe (complete JSON, or whatever arrived before it stopped)."""
        if not self._info_rd.held:
            return b""
        fd = self._info_rd.fd
        buf = b""
        deadline = time.monotonic() + timeout
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        while True:
            remaining = deadline - time.monotonic()
            ready = poller.poll(int(min(max(remaining, 0.0), 0.05) * 1000))
            if ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    return buf  # end of file: every writer (launcher, init, keeper) closed its end
                buf += chunk
                self._reached = True  # whatever wrote the info pipe was handed this launch's sandbox side
                try:
                    json.loads(buf)
                except ValueError:
                    continue
                return buf
            if remaining <= 0 or ended():
                return buf

    @staticmethod
    def _child_pid(raw: bytes) -> Optional[int]:
        """The local pid the launcher published: an id inside the launcher's own namespace, never a host pid."""
        match = _CHILD_PID.search(raw)
        if match is None:
            return None
        pid = int(match.group(1))
        return pid if pid > 1 else None

    def _resolve_init(self, published: int) -> Tuple[Optional[int], Tuple[int, ...], List[str]]:
        """The host pid of the sandbox init, found through the launch's own process chain; fail closed.

        A launch publishes a pid of the launcher's own namespace, so it is resolved structurally: launcher ->
        the namespace's PID 1 -> bubblewrap -> the nested init whose ``NSpid`` next-to-last element is the
        published id.  Exactly one chain must match, every link must be the parent of the next, and the launcher
        must be this process's own child (or the keeper's) in this process's PID namespace.  Anything else is a
        refusal: a publication is a hint about where to look, never an id to act on, and a launch that did not go
        through the namespace launcher is never authorized by pinning and releasing its gate.
        """
        problems: List[str] = []
        owner_side = self._owner_side()
        if owner_side is None:
            return None, (), ["this launch has neither a launcher nor a keeper to resolve its sandbox init from"]
        if self.launcher_pid is not None:
            launchers = [self.launcher_pid]
        elif self.keeper_pid is not None:
            kids = _children(self.keeper_pid)
            if kids is None:
                return None, (), [f"the children of the keeper {self.keeper_pid} cannot be observed"]
            launchers = [pid for pid in kids if _start_ticks(pid) is not None]
            if not launchers:
                return None, (), [f"the keeper {self.keeper_pid} has no live child to be the sandbox launcher"]
        else:
            return None, (), ["this launch has neither a launcher nor a keeper to resolve its sandbox init from"]
        mine = _pid_ns(os.getpid())
        if mine is None:
            return None, (), ["this process's own PID namespace cannot be observed"]
        matches: List[Tuple[Tuple[int, ...], int]] = []
        for launcher in launchers:
            if _start_ticks(launcher) is None:
                problems.append(f"the sandbox launcher {launcher} is gone")
                continue
            if _ppid(launcher) != owner_side:
                problems.append(f"the sandbox launcher {launcher} is not a child of {owner_side}")
                continue
            if _pid_ns(launcher) != mine:
                problems.append(f"the sandbox launcher {launcher} is not in this process's PID namespace")
                continue
            for bootstrap in _children(launcher) or ():
                bootstrap_ns = _nspid(bootstrap)
                if len(bootstrap_ns) != 2 or bootstrap_ns[-1] != "1" or _ppid(bootstrap) != launcher:
                    continue  # not the namespace's own PID 1
                # The namespace's init: bubblewrap is an ordinary member of it, and the sandbox init one level in.
                for program in _children(bootstrap) or ():
                    program_ns = _nspid(program)
                    if len(program_ns) != 2 or program_ns[-1] == "1" or _ppid(program) != bootstrap:
                        continue
                    for inner in _children(program) or ():
                        init_ns = _nspid(inner)
                        if len(init_ns) != 3 or init_ns[-1] != "1" or _ppid(inner) != program:
                            continue
                        try:
                            local = int(init_ns[-2])
                        except ValueError:
                            continue
                        if local == published:
                            matches.append(((launcher, bootstrap, program), inner))
        unique = {match: nil for match, nil in matches}
        if len(unique) > 1:
            return None, (), [f"the published sandbox init {published} matches {len(unique)} process chains, not one"]
        if not unique:
            if not problems:
                problems.append(
                    f"no process chain under {owner_side} holds a sandbox init with the published local id"
                    f" {published}")
            return None, (), problems
        (chain, init), = unique.items()
        return init, chain, []

    def _verify(self, published: int, raw: bytes) -> Tuple[Optional[PinnedInit], List[str]]:
        """Pin the process the launch published (resolved through its chain) and check it is this launch's init."""
        host, chain, problems = self._resolve_init(published)
        if host is None:
            return None, problems
        entry = self._pid_root().entry(f"{self.label} sandbox init pidfd")
        try:
            capture_pidfd(entry, host)
        except OSError as exc:
            return None, [f"the sandbox init {host} the launcher named cannot be pinned ({exc.strerror or exc})"]
        init = PinnedInit(host, entry)
        init.chain = chain
        init.launcher = chain[0] if chain else None
        init.namespace_init = chain[1] if len(chain) > 1 else None
        problems = []
        try:
            info = json.loads(raw)
        except ValueError:
            info = {}
            problems.append("the launcher's publication is incomplete")
        try:
            status = _status(host)
            nspid = status.get("NSpid", "").split()
            init.nspid = " ".join(nspid)
            if len(nspid) < 2 or nspid[-1] != "1":
                problems.append(f"process {host} is not the init of a nested PID namespace (NSpid {init.nspid!r})")
            init.pidns = os.stat(f"/proc/{host}/ns/pid").st_ino
            reported = info.get("pid-namespace") if isinstance(info, dict) else None
            if reported is not None and reported != init.pidns:
                problems.append(f"process {host} is not in the PID namespace the launcher reported")
            if _fd_target(host, self.block_fd) != f"pipe:[{self.gate_ino}]":
                problems.append(f"process {host} does not hold this launch's gate")
            parent = int(status.get("PPid", "0"))
            if chain and parent != chain[-1]:
                problems.append(f"process {host} is not a child of {chain[-1]}")
        except (OSError, ValueError) as exc:
            problems.append(f"process {host} cannot be observed ({exc})")
        if init.exited(0.0):
            problems.append(f"process {host} exited while it was being verified")
        if not problems and self.held and len(chain) >= 2:
            problems.extend(self._pin_chain(chain))
        return init, problems

    def _pin_chain(self, chain: Tuple[int, ...]) -> List[str]:
        """Pin a held launch's launcher and namespace init - its chain outside the sandbox; the problems met.

        Both were just resolved as links of this launch's verified chain; each is pinned through a pidfd and kept
        only if it is still alive and still the child of the link above it, so the pin is of that very process.
        The closure witness then waits for them too: they hold the slot's lock duplicate until they exit.
        """
        pins: List[Tuple[str, PinnedInit]] = []
        for role, pid, parent in (("launcher", chain[0], self._owner_side()), ("namespace init", chain[1], chain[0])):
            entry = self._pid_root().entry(f"{self.label} {role} {pid} pidfd")
            problem = ""
            try:
                capture_pidfd(entry, pid)
            except (OSError, CustodyError) as exc:
                problem = f"the {role} {pid} of this launch cannot be pinned ({exc})"
            else:
                pinned = PinnedInit(pid, entry)
                if _ppid(pid) != parent or pinned.exited(0.0):
                    problem = f"the {role} {pid} of this launch changed while it was being pinned"
            if problem:
                release(entry)
                for _role, held in pins:
                    release(held.entry)
                return [problem]
            pins.append((role, pinned))
        self.chain_pins = pins
        return []

    def _contain_unverified(self, init: Optional[PinnedInit], problem: str) -> List[int]:
        """A publication did not verify: kill the named process only if it provably holds this launch's gate.

        An unverified process is never this launch's pinned init, so its exit is no completion witness: its pidfd
        is released here whether or not its end was observed (one that is still alive still holds the gate, and the
        gate's holders are contained next).  Returns every process killed here (the named process when it held the
        gate, then the gate's holders).
        """
        self.verification_failure = problem
        killed: List[int] = []
        if init is not None and not init.exited(0.0) and _fd_target(init.pid, self.block_fd) == f"pipe:[{self.gate_ino}]":
            init.kill()
            killed.append(init.pid)
            init.exited(CLOSURE_TIMEOUT_S)
        if init is not None:
            release(init.entry)
        killed.extend(self._settle_unpublished(problem))
        return killed

    def _sandbox_reached(self) -> bool:
        """Whether this launch's sandbox side may have reached a process: from then on a sandbox of it may exist."""
        if self._reached:
            return True
        request = self._creation
        return request is not None and request.created

    def _settle_unpublished(self, why: str) -> List[int]:
        """No verified init: contain what of this launch can still run - it holds the never-released gate.

        A launch still in motion can hand the gate on between a scan and a kill (its launcher closes its own copy
        once its init exists), so holders are scanned and killed again until a scan finds none, up to
        ``SETTLE_PASSES`` times.  That containment is no completion witness: once the launch's sandbox
        side reached a process (``_sandbox_reached``) a sandbox of it may have existed, no init of it was pinned, and
        an empty scan, a launcher that died, a creating thread that ended or an init that could not be pinned says
        nothing about whether its namespace ended - the gate stays ``unproven``, with the first reason kept.  Only a
        launch whose sandbox side never reached a process is closed here.  Returns the processes killed here.
        """
        killed: List[int] = []
        holders, complete = self._gate_holders()
        for _pass in range(SETTLE_PASSES):
            if not holders:
                break
            self._reached = True
            for pid, fd in holders:
                if self._kill_holder(pid, fd):
                    killed.append(pid)
            holders, complete = self._gate_holders()
        reached = self._sandbox_reached()
        if not holders and complete and not reached:
            self._finish(f"{why}; no process holds its gate")
            return killed
        self.state = UNPROVEN
        self.survivors = [pid for pid, _fd in holders]
        if holders:
            how = f"processes {self.survivors} still hold its gate"
        elif not complete:
            how = "its gate's holders could not all be observed"
        else:
            how = f"killed {killed} holding its gate" if killed else "no process holds its gate"
        if not reached:
            self.detail = f"{why}; {how}"
            return killed
        if self._unwitnessed is None:
            self._unwitnessed = why
        self.detail = (f"{self._unwitnessed}; {how}; no sandbox init of this launch was pinned, so nothing witnessed"
                       " its end")
        return killed

    def _gate_holders(self) -> Tuple[List[Tuple[int, int]], bool]:
        """Processes started after this gate that hold a descriptor on its pipe, and whether every candidate was
        observable.  This process (the owner's own write end) and the keeper are excluded."""
        target = f"pipe:[{self.gate_ino}]"
        mine = os.getpid()
        found: List[Tuple[int, int]] = []
        complete = True
        try:
            names = os.listdir("/proc")
        except OSError:
            return found, False
        for name in names:
            if not name.isdigit():
                continue
            pid = int(name)
            if pid == mine or pid == self.keeper_pid:
                continue
            started = _start_ticks(pid)
            if started is None or started < self.born_after:
                continue
            try:
                numbers = os.listdir(f"/proc/{pid}/fd")
            except FileNotFoundError:
                continue
            except OSError:
                try:
                    uids = _status(pid).get("Uid", "").split()
                except OSError:
                    continue
                if str(os.getuid()) in uids:
                    complete = False  # one of ours that cannot be observed
                continue
            for number in numbers:
                if _fd_target(pid, int(number)) == target:
                    found.append((pid, int(number)))
        return found, complete

    def _kill_holder(self, pid: int, fd: int) -> bool:
        """SIGKILL one process proven (through its own pidfd) to hold this gate, and wait for it."""
        entry = self._pid_root().entry(f"{self.label} gate holder {pid} pidfd")
        try:
            capture_pidfd(entry, pid)
        except OSError:
            return False
        try:
            if _fd_target(pid, fd) != f"pipe:[{self.gate_ino}]" or _exited(entry.fd, 0.0):
                return False
            try:
                signal.pidfd_send_signal(entry.fd, signal.SIGKILL)
            except ProcessLookupError:
                return False
            return _exited(entry.fd, CLOSURE_TIMEOUT_S)
        finally:
            release(entry)


class GatedPopen(subprocess.Popen):
    """``Popen`` for a sandbox command: builds the launcher, pins and releases the sandbox, witnesses it.

    Takes the command itself (``PayloadCommand``).  Whatever the command, the host and interpreter are admitted
    first (``unsupported``): nothing is launched on a host that lacks a facility or under an interpreter other
    than CPython with the global interpreter lock.  A command without a birth gate is then launched exactly as
    ``Popen`` would.  A gated command is launched as the program of a fresh user, PID and mount namespace through the
    owner's lifetime thread (``lifetime_argv``), so an owner that dies takes its sandbox with it even after a
    release.  After the launcher starts, its init is pinned and released before the constructor returns; a launch
    that cannot be pinned, or whose release cannot be proved, is contained, its launcher killed and reaped, and
    ``SandboxUnattested`` raised, with available launcher diagnostics attached as a note. Other constructor
    failures abandon the request and contain the sandbox. If the creating call is still in flight, its request
    retains the command descriptors and the gate remains unproven until quiescence and witnessed containment;
    it is never reported closed merely because the caller stopped waiting.
    ``kill()`` kills the pinned init through its pidfd before the launcher, so a launcher that has not armed its
    sandbox's death signal yet cannot leave the sandbox running; ``wait()`` returns once the launcher has exited
    and the sandbox's closure was settled (``gate.closed`` or ``gate.unproven``).
    """

    def __init__(self, args: Sequence[str], *, pin_timeout: float = PIN_TIMEOUT_S, **kwargs: Any) -> None:
        self._lifetime_request: Optional[_Request] = None
        self.gate: Optional[SandboxGate] = getattr(args, "birth", None)
        argv = [str(part) for part in args]
        # Admission belongs to creating the process, not to how the command was built: a command without a
        # birth gate (an ungating runtime's, a hand-built argv) is admitted exactly as a gated one is.
        detail = _cell_owner_refusal(namespace_init=True)
        if detail:
            label = self.gate.label if self.gate is not None else "ungated"
            raise SandboxUnattested(
                errno.EPERM, f"{label} sandbox unattested: cell protection refused: {detail}; nothing was launched"
            )
        slot_id = getattr(args, "slot_id", None)
        if cell_required() and slot_id is not None:
            # The host-admission probe creates a user namespace; the owner's gid map must be
            # written first (bound to its control flocks), or an unmapped gid refuses unshare.
            detail = complete_owner_credential_map()
            if detail:
                label = self.gate.label if self.gate is not None else "ungated"
                raise SandboxUnattested(
                    errno.EINVAL,
                    f"{label} sandbox unattested: the owner credential map is unusable: {detail}; "
                    "nothing was launched",
                )
        detail = unsupported()
        if detail:
            label = self.gate.label if self.gate is not None else "ungated"
            raise SandboxUnattested(errno.ENOTSUP, f"{label} sandbox unattested: {detail}; nothing was launched")
        slot_id = getattr(args, "slot_id", None)
        if cell_required() and slot_id is None:
            label = self.gate.label if self.gate is not None else "ungated"
            raise SandboxUnattested(
                errno.EPERM,
                f"{label} sandbox unattested: the cell admits no sandbox without its slot's content grant; "
                "nothing was launched",
            )
        if slot_id is not None and cell_required():
            # The sandbox launcher is created with its slot's content group as its primary gid; its own
            # namespace maps that gid to the identity the sandbox presents. Applied by the child itself, so
            # this constructor's pid and the whole gated birth chain are unchanged.
            kwargs = _with_slot_gid(dict(kwargs), slot_id)
        if self.gate is None:
            super().__init__(argv, **kwargs)
            return
        gate = self.gate
        spawner = lifetime_spawner()
        token = spawner.token()
        admission = gate._owner_custody.admit()
        request = _Request(
            lifetime_argv(argv, owner_pid=token[0], owner_tid=token[1], owner_starttime=token[2],
                          slot_id=slot_id),
            kwargs, target=self, custodian=args)
        self._lifetime_request = request
        try:
            spawner.run(request, LIFETIME_TIMEOUT_S, what=f"{gate.label} sandbox launcher")
            # This object is the handle now: settle the request so nothing may end this launcher through it.
            spawner.adopt(self)
            gate.launched(launcher_pid=self.pid)
            init = gate.pin(timeout=pin_timeout, ended=self._launcher_ended)
            if init is not None:
                gate.release()
        except BaseException as failure:
            try:
                if isinstance(failure, SandboxUnattested):
                    diagnostic = self._launcher_diagnostic()
                    if diagnostic:
                        failure.add_note(f"{gate.label} launcher: {diagnostic}")
                    self._end_launcher()
                else:
                    self._abandon()
            except BaseException as cleanup:
                entries = tuple(gate.command_custody.walk())
                if gate._root is not None:
                    entries += tuple(gate._root.walk())
                if admission.prevailing(failure, cleanup, *entries) is cleanup:
                    raise
            raise

    def _abandon(self) -> None:
        """End an abandoned launch: a pinned init through its pidfd, then the launcher, then witness the rest.

        The launcher is ended before the gate is settled so that nothing of the launch is still in motion
        (cloning its init, publishing it) while the gate's holders are scanned.  The exception that abandoned
        the launch prevails over an ordinary failure of this cleanup; what the cleanup could not witness stays in
        the gate's state (an unreleased gate is settled again when its command is closed).
        """
        gate = self.gate
        if gate is not None:
            try:
                gate.kill()
            except Exception:
                pass
        self._end_launcher()
        if gate is not None:
            try:
                gate.contain()
            except Exception:
                pass

    def _launcher_ended(self) -> bool:
        return self.poll() is not None

    def _launcher_diagnostic(self) -> str:
        """Whatever the launcher already wrote on a stderr pipe this process owns (never blocks)."""
        stream = getattr(self, "stderr", None)
        if stream is None or isinstance(stream, int) or getattr(stream, "closed", True):
            return ""
        try:
            fd = stream.fileno()
        except (OSError, ValueError):
            return ""
        chunks: List[bytes] = []
        try:
            os.set_blocking(fd, False)
            for _ in range(16):
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except (OSError, ValueError):
            pass
        finally:
            try:
                os.set_blocking(fd, True)
            except OSError:
                pass
        return b"".join(chunks).decode("utf-8", "replace").strip()

    def _end_launcher(self) -> None:
        """Kill and reap the launcher of a launch that could not be pinned or was abandoned; its pipes go with it."""
        request = self._lifetime_request
        if request is not None and not request.ended:
            request.cancel()
            if not request.end():
                return  # Creation still owns the handle/fds; never reap out from under it.
        if getattr(self, "pid", None) is None:
            return
        try:
            super().send_signal(signal.SIGKILL)
        except OSError:
            pass
        try:
            super().wait(timeout=CLOSURE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            pass
        else:
            if self.gate is not None:
                self.gate._record_first_process_end()
        for stream in (self.stdin, self.stdout, self.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def send_signal(self, sig: int) -> None:
        if sig == signal.SIGKILL and self.gate is not None:
            self.gate.kill()
        super().send_signal(sig)

    def wait(self, timeout: Optional[float] = None) -> int:
        code = super().wait(timeout)
        if self.gate is not None:
            self.gate.settle()
        return code


def run_gated(argv: Sequence[str], *, env: Dict[str, str], timeout: float,
              pass_fds: Sequence[int] = ()) -> subprocess.CompletedProcess:
    """``subprocess.run(capture_output=True, text=True)`` for a sandbox command, through ``GatedPopen``.

    A timeout kills the sandbox (its init, then the launcher), settles its closure and re-raises
    ``TimeoutExpired``.  A completed run whose sandbox closure is unproven raises ``SandboxClosureUnproven``: its
    result is not a clean completion.  A launch whose sandbox could not be attested raises
    ``SandboxUnattested`` (from the constructor or the release) instead of returning a plain result.
    """
    with GatedPopen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    pass_fds=tuple(pass_fds)) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.wait()
            gate = process.gate
            if gate is not None and gate.unproven:
                exc.add_note(f"sandbox closure unproven: {gate.detail}")
            raise
        except BaseException:
            process.kill()
            gate = process.gate
            if gate is not None:
                try:
                    gate.contain()  # witness the end before the interruption propagates
                except Exception:
                    pass  # the interruption prevails; an unwitnessed end stays recorded in the gate
            raise
        retcode = process.wait()
    gate = process.gate
    if gate is not None and gate.unproven:
        raise SandboxClosureUnproven(errno.ESRCH, f"{gate.label} sandbox closure unproven: {gate.detail}")
    return subprocess.CompletedProcess(process.args, retcode, stdout, stderr)