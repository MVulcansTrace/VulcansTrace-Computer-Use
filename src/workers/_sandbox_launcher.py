"""Owner-bound launcher and namespace bootstrap of one global-R1 sandbox.

Protocol ``vtcu.sandbox.launcher/3``.  Run only by
:mod:`src.workers.sandbox_birth` as
``python -I -S -B <this file> <mode> <owner-pid> <owner-tid> <owner-starttime> -- <argv>``;
standard library only, so it imports nothing from the package and nothing from
the caller's environment, and ``-I -S -B`` keeps the caller's ``sys.path``,
site packages and bytecode cache out of it.

Topology (owner ``O``, keeper ``K`` when the sandbox belongs to an envelope
daemon; ``U``, ``I`` and ``W`` below)::

    O | K --> U   (this launcher: armed to the *thread* that created it)
            --> I (the bootstrap: PID 1 of U's fresh user/PID/mount namespace; armed to U)
            --> W (``argv``: bubblewrap, an ordinary member of that namespace)
            --> C1 (bubblewrap's sandbox init, PID 1 of the nested namespace)
            --> the command

``arm`` mode is ``U`` for a process that needs no namespace of its own - the
keeper: it arms and then ``execve``s ``argv`` in place, so the resulting
process keeps the pid and there is no second process at all.

``daemon`` mode is ``spawn`` for an envelope daemon whose own wait status the
owner must observe.  bubblewrap's sandbox init reaps the daemon and turns
a signal death into the ordinary exit ``128 + N`` (``propagate_exit_status``),
so ``W``'s status cannot tell ``SIGKILL`` from a real exit ``137``.  The daemon
argv therefore starts with a hold (``HOLD_SCRIPT``, run by ``/bin/sh`` inside
the sandbox): it announces itself on an inherited pipe and waits for a release
byte before it ``exec``s the daemon in place.  ``I`` - the namespace's init,
which sees every process of the nested sandbox - finds that process as the
one child of the one child of ``W``, verifies it and pins it with a pidfd
*before* releasing it, so the pidfd names the daemon from before its first
instruction.  When ``W`` ends because its command ended (an ordinary ``W``
exit), ``I`` reports the daemon's own wait status, read from the kernel's
record of the status bubblewrap's init collected (``PIDFD_GET_INFO`` with
``PIDFD_INFO_EXIT``), instead of ``W``'s rendering of it; when ``W`` itself was
signalled (a stop or revocation tore the sandbox down) ``W``'s status is the
launch's end, as before.  A daemon whose status the kernel does not report (no
``PIDFD_INFO_EXIT``) leaves ``W``'s status in place: nothing is reconstructed
from ``128 + N`` arithmetic.

The release has two keys (``/3``).  ``I``'s own pin is the first; the second
is the *owner's*: when the environment names an owner key
(``HOLD_OWNER_KEY_ENV``, an inherited pipe whose only writer is the owner),
``I`` writes the hold's release only after it has also read ``go`` from that
pipe.  The owner writes it only after it has pinned the held process itself
through a pidfd (``sandbox_birth.SandboxGate.admit_command``), so the owner
holds the daemon's actual incarnation before the daemon can run, die or be
replaced - an early death is reported by the identity the owner pinned, never
reconstructed from a later pid.  An owner that dies or closes the pipe
without writing releases nothing: ``I`` reads end-of-file, refuses, and the
hold reads end-of-file on its own release and refuses (``125``).  ``I`` pops
the variable before anything else can read it and keeps the key away from
``W``, so neither bubblewrap nor the daemon inherits it.  The hold itself is
unchanged: the shell reads only ``I``'s two descriptors.

Lifetime is the kernel's, and no step depends on userspace being scheduled:

* ``U`` arms ``PR_SET_PDEATHSIG`` towards the thread that created it *before*
  it does anything else, then proves that its parent really is the intended
  owner process and that the thread it armed against is still the *same task*
  the caller saw: its ``/proc`` start time (the 22nd ``stat`` field) equals the
  one the caller recorded before the spawn, so a thread id reused after the
  creator died can never pass as the creator, and a start time that cannot be
  read is a refusal, never a silent pass.  A failed proof means nothing is
  executed (exit ``125``); an owner thread that dies afterwards is a
  ``SIGKILL`` from the kernel - delivered to a stopped or unscheduled process
  like any other;
* ``I`` is the init of the namespace ``U`` created, so the kernel ends every
  process of that namespace - the stopped, unarmed sandbox init and its
  descendants included - when ``I`` dies (``zap_pid_ns_processes``).  ``I``
  arms the same parent-death signal towards ``U`` and proves ``U`` is still
  there through a pidfd the *owner* opened on itself before the fork, not
  through ``getppid()``: a process whose parent lives outside its own PID
  namespace reads ``0`` as its parent both before and after that parent dies,
  while the inherited pidfd becomes readable the instant ``U`` exits.  ``U``'s death is therefore a kernel-held end of the whole
  namespace, and ``I`` additionally ends the namespace itself once ``W`` is
  gone, so nothing of a finished sandbox outlives it;
* ``I`` gives up its PID-1 signal immunity on behalf of the launch it was
  asked to run: as a namespace init it would ignore every signal without a
  handler, so it installs handlers, buffers those that arrive before ``W``
  exists, and forwards them to ``W`` - which is an ordinary process of the
  namespace and therefore dies from the SIGTERM a supervised stop intends.

``I`` waits for ``W`` and reports one exact wait status to ``U`` over a
close-on-exec pipe: ``W``'s, or - in ``daemon`` mode, when ``W`` ended because
its command did - the pinned daemon's own.  ``U`` reports **that** status by
re-raising a fatal signal on itself (``_mirror``), never its own child's
reaping accident, so the owner's ``Popen.returncode`` carries it unchanged
(``-9`` stays ``-9``, an ordinary ``137`` stays ``137``).  ``U`` never calls
``waitpid(-1)``: ``I`` is a PID-namespace init and must reap every orphan the
namespace reparents to it, so it is ``I`` - and only ``I`` - that reaps
broadly, inside its own namespace.

Nothing here writes stdout; a refusal writes one line to stderr.
"""

from __future__ import annotations

import ctypes
import fcntl
import grp
import os
import select
import signal
import stat
import struct
import sys
import time
from collections.abc import Callable
from typing import NoReturn

# The in-process continuation of one launch, rebuilt from its continuation spec after the owner's
# exec. The callable itself never crosses exec, argv, an environment variable or the worker protocol.
_CellEntry = Callable[[int | None], NoReturn]

_PR_SET_PDEATHSIG = 1
_PR_SET_DUMPABLE = 4
_PR_CAP_AMBIENT = 47
_PR_CAP_AMBIENT_CLEAR_ALL = 4
_LINUX_CAPABILITY_VERSION_3 = 0x20080522

_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_REC = 16384
_MS_PRIVATE = 1 << 18

#: Exit status of a launcher that refused: nothing it was asked to run ran.
EXIT_REFUSED = 125
#: Exit status of a launcher whose ``argv`` could not be executed.
EXIT_EXEC_FAILED = 126
#: Usage error (the caller built the command line wrong).
EXIT_USAGE = 64

#: The signals ``U`` forwards to ``I``, and ``I`` forwards to ``W``: what a supervised stop/hangup is.
_FORWARDED = (
    signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1, signal.SIGUSR2,
)

#: Reset to their default before ``W`` execs (an exec does that itself; a Python child of a Python parent does
#: not, and a ``KeyboardInterrupt`` in it would be a launch failure nobody asked for).
_DEFAULTED = _FORWARDED + (signal.SIGCHLD, signal.SIGPIPE, signal.SIGXFSZ, signal.SIGWINCH)

_libc = ctypes.CDLL(None, use_errno=True)
_USAGE = ("usage: _sandbox_launcher.py {arm|spawn|daemon} <owner-pid> <owner-tid> <owner-starttime> --"
          " <argv...>\n")

#: ``daemon`` mode: the environment variables naming the hold's inherited descriptors (announce: the held
#: process writes one byte; release: it reads ``go`` before it ``exec``s the daemon).  ``I`` sets them for ``W``;
#: the hold unsets them, so the daemon never sees them.
HOLD_ANNOUNCE_ENV = "VTCU_HOLD_ANNOUNCE"
HOLD_RELEASE_ENV = "VTCU_HOLD_RELEASE"

#: ``daemon`` mode: the environment variable naming the owner's key - an inherited pipe descriptor whose only writer
#: is the owner.  ``I`` releases the hold only after it read ``go`` from it (the owner has pinned the held process).
#: ``I`` removes the variable from its environment before it forks ``W`` and marks the descriptor close-on-exec.
HOLD_OWNER_KEY_ENV = "VTCU_HOLD_OWNER_KEY"

#: The hold a daemon's argv starts with (``/bin/sh -c HOLD_SCRIPT vtcu-hold <daemon argv...>``).  It refuses
#: (``125``: nothing it was asked to run ran) unless it is released by the init that pinned it, closes both
#: descriptors and ``exec``s the daemon in place, so the pinned pid is the daemon's.
HOLD_SCRIPT = (
    'a=${' + HOLD_ANNOUNCE_ENV + '-}; r=${' + HOLD_RELEASE_ENV + '-}; '
    'unset ' + HOLD_ANNOUNCE_ENV + ' ' + HOLD_RELEASE_ENV + '; '
    'case $a in ""|*[!0-9]*) exit 125;; esac; '
    'case $r in ""|*[!0-9]*) exit 125;; esac; '
    'eval "printf h >&$a" || exit 125; '
    'go=; eval "read -r go <&$r" || exit 125; '
    '[ "$go" = go ] || exit 125; '
    'eval "exec $a>&- $r<&-"; '
    'exec "$@"'
)

#: ``PIDFD_GET_INFO`` (``_IOWR(0xFF, 11, struct pidfd_info)``, the 64-byte first version) and its exit-status bit:
#: the kernel's record of the wait status the process's reaper collected, readable through a pidfd after the reap.
_PIDFD_GET_INFO = (3 << 30) | (64 << 16) | (0xFF << 8) | 11
_PIDFD_INFO_EXIT = 1 << 3


def exit_status(pidfd: int) -> int | None:
    """The raw wait status the kernel recorded when the pidfd's process was reaped, or ``None``.

    ``None`` means not reaped yet, or a kernel without ``PIDFD_INFO_EXIT`` (before 6.15): never a guess.
    """
    buffer = bytearray(struct.pack("<Q", _PIDFD_INFO_EXIT) + bytes(56))
    try:
        fcntl.ioctl(pidfd, _PIDFD_GET_INFO, buffer, True)
    except OSError:
        return None
    if not int.from_bytes(buffer[0:8], "little") & _PIDFD_INFO_EXIT:
        return None
    return int.from_bytes(buffer[60:64], "little", signed=True)


def _refuse(detail: str, code: int = EXIT_REFUSED) -> int:
    """Refuse: say why on stderr (best effort) and return the exit status for it."""
    try:
        sys.stderr.write(f"vtcu-sandbox-launcher: {detail}\n")
        sys.stderr.flush()
    except OSError:
        pass
    return code


def _prctl(option: int, value: int) -> None:
    if _libc.prctl(
        ctypes.c_int(option),
        ctypes.c_ulong(value),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    ) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"prctl({option}): {os.strerror(code)}")


def drop_exec_capabilities() -> None:
    """Keep this process's own capabilities but pass none of them across a later ``execve``.

    The namespace-birth helper raises the ambient and inheritable sets so the owner's
    continuation keeps its in-namespace capabilities across the helper's own ``execve``.
    Nothing the owner executes after that (bubblewrap, a payload, a probe) may inherit them:
    bubblewrap refuses capabilities it was not installed with, and a payload would otherwise
    run with every capability of the owner namespace. Clears the ambient set, then the
    inheritable set; the effective and permitted sets this process uses are unchanged."""
    _prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL)
    header = (ctypes.c_uint32 * 2)(_LINUX_CAPABILITY_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()  # two {effective, permitted, inheritable} words
    if _libc.capget(header, data) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"capget: {os.strerror(code)}")
    data[2] = 0
    data[5] = 0
    if _libc.capset(header, data) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"capset: {os.strerror(code)}")


def _mount(source: str | None, target: str, fstype: str | None, flags: int, data: str | None) -> None:
    if _libc.mount(
        source.encode() if source is not None else None,
        target.encode(),
        fstype.encode() if fstype is not None else None,
        ctypes.c_ulong(flags),
        data.encode() if data is not None else None,
    ) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"mount {target}: {os.strerror(code)}")


def _write_all(path: str, text: str) -> None:
    with open(path, "w", encoding="ascii") as handle:
        handle.write(text)


# ── the cell's user-namespace maps and owner (C1) ───────────────────────────────────────────────
#
# A cell binds content authority to a per-slot group (``vtcu-<slot_id>``).  The host principal T3 - a process
# of the same uid - is in no such group, so it meets ``other=0`` on every content root; a sandbox carries its
# slot's group as its *host primary gid* and is therefore admitted by the group bits.  The kernel only lets a
# gid be taken by a process whose namespace maps it, and an unprivileged user namespace cannot map a
# subordinate range by itself (that is what ``newgidmap`` is for; it is absent in the cell).  So the owner's
# namespace is born and mapped by a host-side program in root custody carrying exactly ``cap_setuid,cap_setgid=ep``:
# it creates the top-level namespace with euid ``vtcu-nsown`` (so no same-uid host process is its owner and
# holds capabilities inside it), maps the caller's own ids and the attested slot content gids, and execs the
# continuation in place.  Every sandbox's own namespace is mapped by itself once the owner has made the slot's
# group its primary gid.

#: The cell profile that selects enforcement - the same deployment fact ``cell_a2.cell_required`` reads.
_CELL_PROFILE = "/etc/vtcu"

#: The host-side writer and birth helper of a cell owner's user namespace.  Installed root-owned 0755 carrying
#: only ``cap_setuid,cap_setgid=ep`` (source
#: ``vtcu_userns_map.c``), and only ever
#: exec'd in place from the initial user namespace, where a file capability is honoured.  It creates the owner's
#: top-level namespace with euid :data:`NSOWN_ACCOUNT`, writes the caller's own ids and the per-slot content gids
#: whose gids ``/etc/subgid`` delegates to the caller, and then execs this package's continuation.
_USERNS_MAP_HELPER = "/opt/vtcu-authclosure-4d27a7b0/bin/vtcu-userns-map"

#: The account that owns every cell owner's top-level user namespace.  No process runs as it, so no same-uid
#: host process is the namespace owner from the parent namespace and holds capabilities inside it.
NSOWN_ACCOUNT = "vtcu-nsown"

#: The prefix of a provisioned per-slot content group: ``vtcu-<slot_id>``.
_CONTENT_GROUP_PREFIX = "vtcu-"

#: The per-incarnation credential gid range the broker allocates from (``vtcu:100000:65536``
#: in ``/etc/subgid``). The owner's gid map carries identity extents of these gids — one per
#: slot it holds — instead of static per-slot groups, so a stale credential owns nothing after
#: rotation and a late-acquired slot's credential is a fresh gid (C1).
_INCARNATION_BASE = 100000
_INCARNATION_COUNT = 65536

#: The environment variable naming the inherited descriptor the owner writes to release
#: the helper's gid-map gate (phase 2), after it holds its slot control flocks.
_CRED_MAP_FD_ENV = "VTCU_CRED_MAP_FD"
#: The environment variable naming the host-side map writer, which the namespace init reaps
#: once it has ended (the writer exits when it has written the gid map).
_CRED_MAP_PID_ENV = "VTCU_CRED_MAP_PID"
#: The environment variable naming a single-use broker credential token. When
#: set, the helper maps a minter-forked slot-credential init in token mode (ATTEST_CREDENTIAL_TOKEN)
#: instead of ancestry mode; the token is bound to the live kernel-attested control-flock holder.
_CRED_TOKEN_ENV = "VTCU_CRED_TOKEN"
#: How long the owner waits for the helper to write a map after a gate release.
_CRED_MAP_TIMEOUT_S = 30.0

#: ``NS_GET_OWNER_UID`` (``_IO(0xB7, 4)``): the uid that owns the user namespace a descriptor names.
_NS_GET_OWNER_UID = 0xB704

#: Whether this owner's gid map has been written (phase 2 completed).
_cred_map_done = False


def _cell_required() -> bool:
    """Whether the deployed cell profile selects enforcement (a partially installed profile still counts)."""
    try:
        os.lstat(_CELL_PROFILE)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def content_groups() -> list[tuple[str, int]]:
    """The provisioned per-slot content groups (``vtcu-*``) as ``(name, gid)``, ordered by gid."""
    try:
        entries = grp.getgrall()
    except OSError:
        return []
    return sorted(
        ((entry.gr_name, entry.gr_gid) for entry in entries
         if entry.gr_name.startswith(_CONTENT_GROUP_PREFIX)),
        key=lambda item: (item[1], item[0]),
    )


def _map_extents(text: str) -> list[tuple[int, int, int]] | None:
    """A ``{uid,gid}_map`` text as ``(inside, outside, count)`` extents, or ``None`` when it is not one."""
    extents: list[tuple[int, int, int]] = []
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 3:
            return None
        try:
            inside, outside, count = (int(part, 10) for part in parts)
        except ValueError:
            return None
        if inside < 0 or outside < 0 or count < 1:
            return None
        extents.append((inside, outside, count))
    return extents


def gid_mapped_here(gid: int) -> bool:
    """Whether this process's user namespace maps ``gid`` to itself, so a child can take it as its gid.

    The inside column is the id space a ``setgid`` in this namespace names. A map that cannot be read or
    parsed is not a mapping (the caller refuses; it never guesses).
    """
    try:
        with open("/proc/self/gid_map", encoding="ascii") as handle:
            text = handle.read()
    except OSError:
        return False
    extents = _map_extents(text)
    if extents is None:
        return False
    return any(inside == outside and inside <= gid < inside + count
               for inside, outside, count in extents)


def userns_map_refusal() -> str:
    """Why the host-side gid-map helper may not be used, or ``""``.

    The helper is the one program that may map a cell owner's per-slot groups, so it is admitted on its
    custody alone: a regular root-owned file, not setuid or setgid, closed to group and other writers,
    carrying a file capability (the grant is a capability, never a setuid-root program). An absent or
    substituted helper is a refusal - a cell without it cannot map its slot groups, and there is no fallback
    to the shared owner group.
    """
    path = _USERNS_MAP_HELPER
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"the cell's gid-map helper {path} cannot be read ({exc.strerror or exc})"
    if not stat.S_ISREG(info.st_mode):
        return f"the cell's gid-map helper {path} is not a regular file"
    if info.st_uid != 0:
        return f"the cell's gid-map helper {path} is owned by uid {info.st_uid}, not root"
    if info.st_mode & 0o6000:
        return f"the cell's gid-map helper {path} is installed setuid or setgid"
    if info.st_mode & 0o022:
        return f"the cell's gid-map helper {path} is writable by group or others"
    try:
        capability = os.getxattr(path, "security.capability")
    except OSError as exc:
        return (f"the cell's gid-map helper {path} cannot be examined for file capabilities "
                f"({exc.strerror or exc})")
    if not capability:
        return f"the cell's gid-map helper {path} carries no file capability"
    return ""


def owner_birth_refusal() -> str:
    """Why a cell owner's user namespace cannot be mapped now, or ``""``.

    Asked before the owner enters its namespace: the helper must be in root custody and at least one per-slot
    content group must be provisioned, because the owner's namespace maps exactly those groups and a cell whose
    owner maps none could never start a sandbox.
    """
    detail = userns_map_refusal()
    if detail:
        return detail
    if not content_groups():
        return ("no per-slot content group (vtcu-<slot_id>) is provisioned, so no cell owner's namespace can"
                " carry a slot grant")
    return ""


def _namespace_owner_uid() -> int | None:
    """The uid that owns this process's user namespace (``NS_GET_OWNER_UID``), or ``None``."""
    try:
        fd = os.open("/proc/self/ns/user", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        buffer = bytearray(4)
        fcntl.ioctl(fd, _NS_GET_OWNER_UID, buffer, True)
        return int.from_bytes(buffer, "little")
    except OSError:
        return None
    finally:
        os.close(fd)


def owner_identity_detail() -> str:
    """Why this process's own user namespace was not born as a cell owner's, or ``""``.

    The facts that hold before the gid map: the uid identity, ``setgroups`` denied (a descendant namespace
    then adds no group beyond the mappings), and a namespace owner that is NOT the caller's own uid.  The
    last is the fact: a namespace owned by uid 1000 is one any same-uid host process holds every
    capability in.  Inside the owner namespace the owner account is unmapped, so it is reported as the
    overflow uid and differs from ``getuid()``.
    """
    uid = os.getuid()
    try:
        with open("/proc/self/uid_map", encoding="ascii") as handle:
            uid_text = handle.read()
        with open("/proc/self/setgroups", encoding="ascii") as handle:
            setgroups = handle.read().strip()
    except OSError as exc:
        return f"the owner user namespace's maps cannot be read ({exc.strerror or exc})"
    if _map_extents(uid_text) != [(uid, uid, 1)]:
        return f"the owner user namespace's uid map is not the single identity extent of uid {uid}"
    if setgroups != "deny":
        return f"the owner user namespace does not deny setgroups ({setgroups or 'unreadable'})"
    owner = _namespace_owner_uid()
    if owner is None:
        return "the owner user namespace's owner uid cannot be read"
    if owner == uid:
        return ("the owner user namespace is owned by the owner's own uid; a same-uid host process would hold"
                " every capability in it")
    return ""


def owner_maps_detail() -> str:
    """Why this process's own user namespace is not a mapped cell owner, or ``""``.

    The identity facts of :func:`owner_identity_detail` first, then the gid map the helper wrote: identity
    extents holding this owner's gid and at least one provisioned slot content group - and nothing else.
    """
    detail = owner_identity_detail()
    if detail:
        return detail
    try:
        with open("/proc/self/gid_map", encoding="ascii") as handle:
            gid_text = handle.read()
    except OSError as exc:
        return f"the owner user namespace's maps cannot be read ({exc.strerror or exc})"
    extents = _map_extents(gid_text)
    if extents is None:
        return "the owner user namespace's gid map cannot be parsed"
    for inside, outside, count in extents:
        if inside != outside:
            return f"the owner user namespace maps inside gid {inside} to host gid {outside}"
        if count != 1:
            return f"the owner user namespace writes a {count}-gid extent; only identity extents are expected"
        if outside != os.getgid() and not (_INCARNATION_BASE <= outside < _INCARNATION_BASE + _INCARNATION_COUNT):
            return (f"the owner user namespace maps gid {outside}, which is neither this owner's gid nor a"
                    " per-incarnation slot credential gid")
    mapped = {outside for _inside, outside, _count in extents}
    if os.getgid() not in mapped:
        return f"the owner user namespace does not map its own gid {os.getgid()}"
    if mapped == {os.getgid()}:
        return ("the owner user namespace maps no per-incarnation slot credential gid, so no sandbox could"
                " carry its slot's content group")
    return ""


def complete_owner_credential_map() -> str:
    """Release the gid-map gate once the owner holds its slot control flocks.

    The helper asks the broker which slots' control flock is held by this owner's process
    tree and maps exactly those content groups (plus the identity gid). Called after the
    owner has acquired every slot authority it will launch workers for, before the first
    slot-gid worker is created. Idempotent: once the gid map is written, later calls only
    re-verify it. ``""`` when the owner namespace is a mapped cell owner.
    """
    global _cred_map_done
    if not _cell_required():
        return ""
    if _cred_map_done:
        return owner_maps_detail()
    fd_text = os.environ.get(_CRED_MAP_FD_ENV)
    if fd_text is None:
        return "the cell owner inherited no credential-map release descriptor"
    try:
        fd = int(fd_text)
    except ValueError:
        return "the credential-map release descriptor is not a descriptor number"
    try:
        os.write(fd, b"\x01")
    except OSError as exc:
        return f"the credential-map gid gate cannot be released ({exc})"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        os.environ.pop(_CRED_MAP_FD_ENV, None)
    deadline = time.monotonic() + _CRED_MAP_TIMEOUT_S
    while time.monotonic() < deadline:
        detail = owner_maps_detail()
        if detail == "":
            # A mapped owner holds its slot credential groups; a dumpable owner is ptrace-readable by any
            # same-uid host process, in either direction, through /proc/<pid>/fd (M2).
            try:
                _prctl(_PR_SET_DUMPABLE, 0)
            except OSError as exc:
                return f"the mapped owner cannot be made non-dumpable ({exc})"
            _cred_map_done = True
            return ""
        time.sleep(0.01)
    return owner_maps_detail() or "the credential gid map was not written in time"


def _default_signals() -> None:
    for number in _DEFAULTED:
        try:
            signal.signal(number, signal.SIG_DFL)
        except (OSError, ValueError):
            pass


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


def _bind_to_owner(owner_pid: int, owner_tid: int, owner_starttime: int) -> str:
    """Arm the parent-death signal, then prove this launch is bound to the creator task the caller meant.

    Arming first is what makes the proof race-free: an owner thread that dies
    after ``prctl`` is a ``SIGKILL`` the kernel has already sent; one that died
    before it cannot be this process's parent any more, and the task at its id
    is either gone or a different task with a different start time.  Both
    facts are required: the parent proves *this* child hangs off the owner
    process, the start time proves the thread it is armed against is the
    creator's own task and not a later thread that inherited the id, and that
    task's own children list proves this process is its child - the parent id a
    process reports is a thread *group* id, so only the task's own view of its
    children ties the armed parent-death signal to the token.  Returns why the
    binding failed, or ``""``.
    """
    _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    parent = os.getppid()
    if parent != owner_pid:
        return (f"process {os.getpid()} was created by {parent}, not by the owner process {owner_pid}:"
                " the creating thread is gone")
    started = _task_starttime(owner_pid, owner_tid)
    if started is None:
        return (f"the creating thread {owner_tid} of process {owner_pid} is gone: the parent-death signal no"
                " longer points at a live task")
    if started != owner_starttime:
        return (f"thread {owner_tid} of process {owner_pid} is not the task that created this process (start"
                f" time {started}, expected {owner_starttime}): the id was reused after the creator died")
    child = _child_of_task(owner_pid, owner_tid, os.getpid())
    if child is None:
        return (f"the children of thread {owner_tid} of process {owner_pid} cannot be read, so this process"
                " cannot be proved to be one of them")
    if not child:
        return (f"process {os.getpid()} is not a child of thread {owner_tid} of process {owner_pid}: the"
                " parent-death signal does not point at the task that created it")
    return ""


def _child_of_task(pid: int, tid: int, child: int) -> bool | None:
    """Whether ``child`` is a child of that very kernel task, or ``None`` when that cannot be read."""
    try:
        with open(f"/proc/{pid}/task/{tid}/children", encoding="ascii") as handle:
            return str(child) in handle.read().split()
    except OSError:
        return None


def _task_alive(fd: int) -> bool:
    """Whether the process ``fd`` (a pidfd) pins has not exited: ``False`` once it is readable."""
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return not poller.poll(0)


def _mirror(status: int) -> int:
    """The exit status ``U`` reports for a wait status: the code, or the fatal signal re-raised on itself."""
    if os.WIFSIGNALED(status):
        number = os.WTERMSIG(status)
        try:
            signal.signal(number, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
        try:
            os.kill(os.getpid(), number)
        except OSError:
            pass
        return 128 + number
    return os.WEXITSTATUS(status) & 0xFF


def _only_child(pid: int) -> int | None:
    """The one live child of ``pid``'s main thread, or ``None`` when it has none, several, or cannot be read."""
    try:
        with open(f"/proc/{pid}/task/{pid}/children", encoding="ascii") as handle:
            children = handle.read().split()
    except OSError:
        return None
    return int(children[0]) if len(children) == 1 else None


def _stat(pid: int) -> list[bytes] | None:
    """``pid``'s ``stat`` fields after the command name (state first), or ``None``."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    return raw[raw.rindex(b")") + 2:].split()


def _nspid(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("NSpid:"):
                    return line.split()[1:]
    except OSError:
        pass
    return []


def _hold(program: int, announce: int, release: int, owner_key: int | None = None) -> tuple[int | None, str]:
    """``daemon`` mode: pin the program's command - the one child of bubblewrap's sandbox init - then release it.

    Returns the command's pidfd, or ``None`` and why.  The command is released only after it is pinned and
    verified: the pidfd is opened while the command is held, so it names the process that becomes the daemon
    (the hold ``exec``s in place).  With an ``owner_key`` the release also waits for the owner's ``go`` on that
    pipe - the owner writes it only once it has pinned the held process itself - and a key that ends, or says
    anything else, releases nothing.  Without a release the hold refuses (``125``) and the daemon never runs.
    Closes ``announce``, ``release`` and ``owner_key``.
    """
    watch = None
    try:
        try:
            watch = os.pidfd_open(program)
        except OSError as exc:
            return None, f"bubblewrap {program} cannot be watched ({exc})"
        while True:
            ready, _w, _x = select.select([announce, watch], [], [])
            if announce in ready:
                break
            if watch in ready:
                return None, "bubblewrap ended before its command was held"
        if os.read(announce, 1) != b"h":
            return None, "the held command did not announce itself"
        init = _only_child(program)
        if init is None:
            return None, f"bubblewrap {program} has no single sandbox init"
        command = _only_child(init)
        if command is None:
            return None, f"the sandbox init {init} has no single command"
        pinned = os.pidfd_open(command)
        init_stat, command_stat, init_ns, command_ns = _stat(init), _stat(command), _nspid(init), _nspid(command)
        problem = ""
        if init_stat is None or command_stat is None:
            problem = "the sandbox init or its command is gone"
        elif int(init_stat[1]) != program or int(command_stat[1]) != init:
            problem = f"command {command} does not hang off sandbox init {init} of bubblewrap {program}"
        elif not init_ns or init_ns[-1] != "1" or len(command_ns) != len(init_ns):
            problem = f"process {init} is not the init of the command {command}'s namespace"
        elif int(command_stat[19]) < int(init_stat[19]):
            problem = f"command {command} started before its sandbox init {init}"
        elif not _task_alive(pinned):
            problem = f"command {command} exited while it was held"
        if not problem and owner_key is not None:
            # The owner's key: it pinned the held process itself before writing this.
            key = b""
            while not key.endswith(b"\n") and len(key) < 16:
                ready, _w, _x = select.select([owner_key, watch], [], [])
                if owner_key in ready:
                    chunk = os.read(owner_key, 16 - len(key))
                    if not chunk:
                        break
                    key += chunk
                elif watch in ready:
                    problem = "bubblewrap ended before the owner released its daemon"
                    break
            if not problem and key != b"go\n":
                problem = "the owner did not release its daemon" + (" (its key ended)" if not key else "")
            if not problem and not _task_alive(pinned):
                problem = f"command {command} exited while it was held"
        if problem:
            os.close(pinned)
            return None, problem
        os.write(release, b"go\n")
        return pinned, ""
    except OSError as exc:
        return None, f"the held command could not be pinned ({exc})"
    finally:
        for fd in (watch, announce, release, owner_key):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _command_status(pinned: int) -> int | None:
    """The pinned command's own wait status, once its reaper collected it; ``None`` when the kernel cannot say.

    bubblewrap's sandbox init reaps the command; if that init was itself killed, the kernel's teardown of its
    namespace reaps it before the init's own exit completes, and this init reaps the orphaned sandbox init.  So the
    status exists by the time this init has no child left, or it never will (a kernel without ``PIDFD_INFO_EXIT``).
    """
    status = exit_status(pinned)
    while status is None:
        try:
            os.waitpid(-1, 0)
        except ChildProcessError:
            return exit_status(pinned)
        except InterruptedError:
            pass
        status = exit_status(pinned)
    return status


def _bootstrap(argv: list[str], guard_fd: int, report_fd: int, *, held: bool = False,
               entry: _CellEntry | None = None, namespace_init: bool = False) -> int:
    """``I``: the namespace's PID 1.  Arms, proves ``U`` alive, mounts its own ``/proc``, runs and reaps."""
    try:
        _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getpid() != 1:
            return _refuse(f"the new namespace made this process {os.getpid()}, not its init")
        if not _task_alive(guard_fd):
            # U died before this process could be armed to it: nothing may run.
            return _refuse("the launcher that created this namespace is gone before its init was armed")
    except OSError as exc:
        return _refuse(f"the namespace init cannot be bound to its launcher ({exc})")
    os.close(guard_fd)
    try:
        # bwrap resolves the local pid it publishes through /proc, so the namespace needs its own: a procfs
        # mounted by its init numbers processes as this namespace does.
        _mount("proc", "/proc", "proc", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC, None)
    except OSError as exc:
        return _refuse(f"the namespace init cannot mount its own /proc ({exc})")
    if namespace_init and entry is not None:
        # The Python L6 owner itself gets PID 1. No slot, lock, helper or
        # worker existed before this point. Its death is the kernel fan-out.
        entry(report_fd)
    hold: tuple[int, int, int, int] | None = None
    # Never W's or the daemon's: the owner's key is read here, by this init, or not at all.
    key_text = os.environ.pop(HOLD_OWNER_KEY_ENV, None)
    owner_key: int | None = None
    if held:
        if key_text is not None:
            try:
                owner_key = int(key_text)
                if owner_key < 3:
                    raise ValueError(f"descriptor {owner_key} is standard I/O")
                os.set_inheritable(owner_key, False)
            except (ValueError, OSError) as exc:
                return _refuse(f"the owner's key to the daemon is not usable ({exc})")
        try:
            announce_r, announce_w = os.pipe2(os.O_CLOEXEC)
            release_r, release_w = os.pipe2(os.O_CLOEXEC)
        except OSError as exc:
            return _refuse(f"the namespace init cannot hold its daemon ({exc})")
        hold = (announce_r, announce_w, release_r, release_w)
    state: dict[str, object] = {"child": None, "pending": []}

    def forward(number: int, _frame: object) -> None:
        child = state["child"]
        if child is None:
            state["pending"].append(number)  # noqa: B904 - a list of ints
            return
        try:
            os.kill(int(child), number)  # type: ignore[arg-type]
        except OSError:
            pass

    for number in _FORWARDED:
        try:
            signal.signal(number, forward)
        except (OSError, ValueError):
            pass
    try:
        child = os.fork()
    except OSError as exc:
        return _refuse(f"the namespace init cannot fork its program ({exc})")
    if child == 0:
        try:
            # An ordinary member of the namespace. I already closed guard_fd before this fork; W inherits
            # no copy and must not close that released number again.
            _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
            _default_signals()
            if hold is not None:
                # The hold's two ends pass through bubblewrap into the command (its sandbox init closes its
                # own copies); the hold closes them before it execs the daemon.
                os.close(hold[0])
                os.close(hold[3])
                os.set_inheritable(hold[1], True)
                os.set_inheritable(hold[2], True)
                os.environ[HOLD_ANNOUNCE_ENV] = str(hold[1])
                os.environ[HOLD_RELEASE_ENV] = str(hold[2])
            if entry is None:
                os.execvp(argv[0], argv)
            os.close(report_fd)  # never the session's wait-status channel
        except OSError as exc:
            _refuse(f"the namespace program cannot start ({exc})", EXIT_EXEC_FAILED)
            os._exit(EXIT_EXEC_FAILED)
        except BaseException as exc:  # noqa: BLE001 - only covers pre-dispatch setup
            _refuse(f"the namespace program refused: {type(exc).__name__}: {exc}")
            os._exit(EXIT_EXEC_FAILED)
        # Outside the launch exception handler: preserve ordinary interpreter
        # shutdown, exceptions and atexit for a trusted cell entry.
        entry(None)
    state["child"] = child
    # Signals that arrived while there was nothing to forward are replayed; from here the handler forwards.
    pending = state["pending"]
    while pending:  # type: ignore[union-attr]
        number = pending.pop(0)  # type: ignore[union-attr]
        try:
            os.kill(child, int(number))
        except OSError:
            pass
    pinned: int | None = None
    if hold is not None:
        for fd in (hold[1], hold[2]):
            os.close(fd)
        pinned, why = _hold(child, hold[0], hold[3], owner_key)
        if pinned is None:
            _refuse(f"the daemon was not released: {why}")
    # This is a PID-namespace init: every orphan the namespace reparents to it is reaped here, and the one child
    # whose status is the launch's - the program - is the only status that is ever reported.
    while True:
        try:
            pid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            status = None
            break
        except InterruptedError:
            continue
        if pid == child:
            break
    if status is not None and pinned is not None and os.WIFEXITED(status):
        # bubblewrap ended on its own because its command ended (a signalled bubblewrap is a teardown, whose
        # status stays the launch's end): report the daemon's own status, not bubblewrap's 128 + N rendering.
        own = _command_status(pinned)
        if own is not None:
            status = own
    if pinned is not None:
        try:
            os.close(pinned)
        except OSError:
            pass
    if status is not None:
        try:
            os.write(report_fd, int(status).to_bytes(4, "little"))
        except OSError:
            pass
    try:
        os.close(report_fd)
    except OSError:
        pass
    # An init that exits makes the kernel kill the rest of its namespace - including a stopped nested init.
    if status is None:
        return _refuse("the namespace program's wait status is unavailable; success is not established")
    return _mirror_quiet(status)


def _mirror_quiet(status: int) -> int:
    """The bootstrap's own exit code for a program that ended: the code, or the conventional ``128 + signal``.

    ``I`` is a namespace init, so it cannot always die by the program's signal itself (an init with a
    default-disposition handler ignores it, and with ours the handler would forward it again); ``U`` reports the
    exact status from the pipe instead, so this code only has to stay inert and non-zero.
    """
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status) & 0xFF


def spawn(argv: list[str], *, held: bool = False) -> int:
    """A sandbox's launcher: fresh namespaces, its own map, then ``argv`` as the namespace program.

    A *sandbox* creates and maps its own namespace: the owner gave it its slot's group as its primary gid
    (``Popen(group=...)``), and the kernel lets a process map exactly that gid - to the identity 1000:1000 the
    sandbox presents - with the release byte already denied to ``setgroups``.  A cell *owner* is not a
    sandbox: its namespace must be owned by :data:`NSOWN_ACCOUNT`, so it is born by
    :func:`exec_owner_birth` and continued by :func:`spawn_continuation` instead.
    """
    cell = _cell_required()
    uid, gid = os.getuid(), os.getgid()
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWPID | os.CLONE_NEWNS)
    except OSError as exc:
        return _refuse(f"this host cannot give the sandbox launcher its own namespaces ({exc})")
    try:
        _write_all("/proc/self/setgroups", "deny")
        _write_all("/proc/self/uid_map", f"{uid} {uid} 1")
        # A cell sandbox presents the identity 1000:1000 inside while its host primary gid is its slot's
        # content group; only that gid is mapped, so nothing else can be joined through this namespace.
        inside_gid = uid if (cell and gid != uid) else gid
        _write_all("/proc/self/gid_map", f"{inside_gid} {gid} 1")
        # The mount namespace is this launch's own: the fresh /proc and bwrap's mounts never reach the host.
        _mount(None, "/", None, _MS_REC | _MS_PRIVATE, None)
    except OSError as exc:
        return _refuse(f"the sandbox launcher's namespace could not be prepared ({exc})")
    return _spawn_in_namespaces(argv, held=held, entry=None, namespace_init=False)


def exec_owner_birth(continuation: dict[str, object]) -> int:
    """Exec the host-side helper in place: it births the owner's namespace, then execs the continuation.

    Returns only when the helper cannot be started; on success this process *is* the continuation, with the
    same pid, after the helper created user/PID/mount namespaces owned by :data:`NSOWN_ACCOUNT`.  The
    continuation spec rides in the environment because a Python callable cannot cross ``execve``.
    """
    from . import _owner_resume

    try:
        text = _owner_resume.encode(continuation)
    except _owner_resume.ContinuationRefused as exc:
        return _refuse(str(exc))
    env = dict(os.environ)
    env[_owner_resume.SPEC_ENV] = text
    command = [sys.executable, "-I", "-B", "-m", "src.workers._owner_resume"]
    try:
        os.execve(_USERNS_MAP_HELPER, [_USERNS_MAP_HELPER, "--", *command], env)
    except OSError as exc:
        return _refuse(f"the cell's namespace-birth helper {_USERNS_MAP_HELPER} cannot be executed ({exc})")
    return EXIT_REFUSED  # not reached: execve does not return on success


def spawn_continuation(entry: _CellEntry, *, namespace_init: bool = False) -> int:
    """The post-unshare half, for an owner the helper already gave namespaces to.

    Reached only from the exec'd continuation: the helper created the user/PID/mount namespaces, the
    init-namespace writer wrote the uid map, and this process re-proved its creator binding.  It mounts its
    own private view, pins the namespace init and reports the program's wait status exactly as ``spawn``
    does for a sandbox.
    """
    try:
        _mount(None, "/", None, _MS_REC | _MS_PRIVATE, None)
    except OSError as exc:
        return _refuse(f"the owner's namespace could not be prepared ({exc})")
    return _spawn_in_namespaces([], held=False, entry=entry, namespace_init=namespace_init)


def _spawn_in_namespaces(argv: list[str], *, held: bool, entry: _CellEntry | None,
                         namespace_init: bool) -> int:
    """Fork the namespace init, forward signals to it, and report the program's exact wait status."""
    writer_text = os.environ.pop(_CRED_MAP_PID_ENV, None)
    writer: int | None = None
    if writer_text is not None:
        try:
            writer = int(writer_text)
        except ValueError:
            writer = None
    try:
        guard = os.pidfd_open(os.getpid())
        os.set_inheritable(guard, False)
        report_r, report_w = os.pipe2(os.O_CLOEXEC)
    except OSError as exc:
        return _refuse(f"the sandbox launcher cannot watch its namespace ({exc})")
    try:
        init = os.fork()
    except OSError as exc:
        for fd in (guard, report_r, report_w):
            try:
                os.close(fd)
            except OSError:
                pass
        return _refuse(f"the sandbox launcher cannot fork its namespace init ({exc})")
    if init == 0:
        try:
            os.close(report_r)
        except OSError:
            pass
        os._exit(_bootstrap(argv, guard, report_w, held=held, entry=entry, namespace_init=namespace_init))
    for fd in (guard, report_w):
        try:
            os.close(fd)
        except OSError:
            pass
    def forward(number: int, _frame: object) -> None:
        # Forward what a supervised stop, hangup or revocation asks for to the program itself.
        try:
            os.kill(init, number)
        except OSError:
            pass

    for number in _FORWARDED:
        try:
            signal.signal(number, forward)
        except (OSError, ValueError):
            pass
    reported = -1
    while True:
        try:
            _pid, status = os.waitpid(init, 0)
        except ChildProcessError:
            _pid, status = init, None
            break
        except InterruptedError:
            continue
        break
    # Nobody can release the gid-map gate once the namespace init is gone: close this owner's
    # copy first, so the host-side writer meets EOF and refuses instead of waiting forever for a
    # release byte nobody will write.  Then reap it (it exits once it wrote the gid map).
    leftover = os.environ.pop(_CRED_MAP_FD_ENV, None)
    if leftover is not None:
        try:
            os.close(int(leftover))
        except (ValueError, OSError):
            pass
    if writer is not None:
        try:
            os.waitpid(writer, 0)
        except OSError:
            pass
    try:
        carried = b""
        while len(carried) < 4:
            chunk = os.read(report_r, 4 - len(carried))
            if not chunk:
                break
            carried += chunk
        if len(carried) == 4:
            reported = int.from_bytes(carried, "little")
    except OSError:
        reported = -1
    finally:
        try:
            os.close(report_r)
        except OSError:
            pass
    if reported >= 0 and (not namespace_init or (status is not None and os.WIFEXITED(status))):
        return _mirror(reported)
    # The bootstrap did not report a program status: what happened to the bootstrap itself is the launch's end.
    if status is not None:
        return _mirror(status)
    return _refuse(f"the namespace init {init} is no longer this launcher's child")


def main(argv: list[str]) -> int:
    if len(argv) < 7 or argv[1] not in ("arm", "spawn", "daemon") or argv[5] != "--" or not argv[6:]:
        try:
            sys.stderr.write(_USAGE)
        except OSError:
            pass
        return EXIT_USAGE
    mode, target = argv[1], argv[6:]
    try:
        owner_pid, owner_tid, owner_starttime = int(argv[2]), int(argv[3]), int(argv[4])
    except ValueError:
        return EXIT_USAGE
    if owner_pid < 1 or owner_tid < 1 or owner_starttime < 0:
        return EXIT_USAGE
    try:
        detail = _bind_to_owner(owner_pid, owner_tid, owner_starttime)
    except OSError as exc:
        return _refuse(f"this launch cannot be bound to its owner ({exc})")
    if detail:
        return _refuse(detail)
    if mode == "arm":
        try:
            os.execvp(target[0], target)
        except OSError as exc:
            return _refuse(f"{target[0]} cannot be executed ({exc})", EXIT_EXEC_FAILED)
        return EXIT_REFUSED  # not reached: execvp does not return on success
    try:
        return spawn(target, held=mode == "daemon")
    except OSError as exc:
        return _refuse(f"the sandbox launcher could not start ({exc})")


if __name__ == "__main__":
    sys.exit(main(sys.argv))