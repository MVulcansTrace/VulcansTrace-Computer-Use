"""The protected-storage broker: sole writer of protected names under the store.

C1 enforcement mechanism:
every protected name's
parent directory is owned by the storage principal (``vtcu-store``) or root,
with no write right for any other principal.  ``rename``, ``RENAME_EXCHANGE``,
``link``, ``unlink``, ``rmdir``, ``mkdir``, ``symlink`` and ``O_TMPFILE`` all
require write permission on the parent directory, so only this process can
perform them: its "verify identity, then mutate" is atomic relative to every
other actor.  No pathname check here is the security mechanism; exclusivity of
the right is.  Advisory locks, inotify and post-effect receipts are not
substitutes for it and are not used as one.

Runs as the storage principal under ``vtcu-storaged.service``.
Pure standard library; imports no product module, so its own identity
is auditable independently of the wheel it ships in.

Protocol: ``SOCK_SEQPACKET`` JSON messages at ``/run/vtcu/store.sock``
(0660 storage:vtcu).  Peers authenticate by ``SO_PEERCRED`` (uid must be the
owner principal) and are bound by ``SO_PEERPIDFD``; enrollment dies with the
peer process (pidfd exit) or the connection.  Slot authority is bound at
registration by a kernel-attested flock: the caller passes its locked control
descriptor, ``/proc/locks`` must name the peer's pid as the holder of that
inode, and re-locking the received open file description must succeed (it is
the locked one).  The broker then closes the descriptor and never retains a
slot lock: descriptor custody stays with the owner.

Every mutation is serialized by the single-threaded event loop and journalled
(intent before the first name exists, outcome after the last).  A crash
between link and rename leaves a recorded uncertainty, never a wrong object:
recovery removes identity-matched staging and never auto-completes a
publication or adopts a foreign name.  Restart revokes every enrollment;
authority is re-proven, never adopted.

Capacity is the kernel's, not this process's bookkeeping.
The store is an XFS filesystem
of its own, mounted only at the store root with user and group quotas
enforced; the broker refuses to serve any other store.  No name can link out
of it, so whatever a former holder keeps - a descriptor, a writable mapping, a
hard link - names an inode of the store.  At each seal every inode the former
incarnation owned is re-owned (``chown``, never opened or read) to the broker
and the slot's quarantine group ``vtcu-q-<slot>``, a provisioned group no
account, namespace or subordinate range holds: from then on every byte written
through a kept handle is charged to that group and refused at its hard limit
(``EDQUOT``, ``SIGBUS`` for a mapping).  The owner principal's user quota bounds
everything it still owns - live content and the window before the seal.  A
slot whose quarantine group lacks headroom admits nobody; nothing is deleted.
"""

from __future__ import annotations

import argparse
import array
import ctypes
import errno
import fcntl
import grp
import json
import os
import pwd
import re
import secrets
import select
import selectors
import signal
import socket
import stat
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["Broker", "Store", "PROTOCOL_VERSION", "main", "verify_capacity"]

PROTOCOL_VERSION = 1
STORE_ROOT_DEFAULT = "/var/lib/vtcu"
SOCKET_PATH_DEFAULT = "/run/vtcu/store.sock"
META_DIRNAME = ".vtcu-slot-identity"
JOURNAL_DIRNAME = ".broker"
STAGE_PREFIX = "stage-"
LOG_STAGE_PREFIX = ".vtcu-log-"
ROT_STAGE_PREFIX = "rot-"
RECORD_SUFFIX = ".json"
MAX_MESSAGE_BYTES = 1 << 20
MAX_COPY_BYTES_DEFAULT = 64 << 20
MAX_ROUTE_DEPTH = 256
REQUEST_TIMEOUT_S = 120.0

#: Per-incarnation slot credentials. Each acquisition of a slot's
#: control flock by a NEW kernel-attested holder allocates a fresh content gid from
#: the subordinate range ``/etc/subgid`` delegates to the owner (``vtcu:100000:65536``)
#: and re-gowns the slot's content to it. A stale credential mapped for a previous
#: incarnation then owns nothing (``other=0``): revocation is by rotation, not by
#: application bookkeeping over a permanent kernel mapping. Gids are monotonic and
#: never reused while a stale namespace may hold them; the range is finite and its
#: exhaustion is a fail-closed refusal, never a wraparound to a live credential.
INCARNATION_BASE = 100000
INCARNATION_COUNT = 65536
INCARNATION_FILE = "incarnations.json"
#: Per-slot quarantine budgets: names, allocated regular-file bytes and depth, summed over every
#: generation the slot has retired. A slot over budget refuses (quarantined slot): nothing is
#: deleted to make room and no holder is admitted until a separately authorized disposition.
MAX_QUARANTINE_ENTRIES = 1_000_000
MAX_QUARANTINE_BYTES = 8 << 30
MAX_QUARANTINE_DEPTH = 256
#: A generation is never completed while the store filesystem has less than this free: retired
#: content is kept, so the only safe answer to an exhausted store is to admit nobody.
MIN_STORE_FREE_BYTES = 1 << 30
#: Kernel-enforced capacity (module docstring). Retired content is re-owned at its seal to the
#: broker and ``QUARANTINE_GROUP_PREFIX + slot_id``; that group's hard limits (bytes, inodes) are
#: the slot's quarantine ceiling across every generation it ever retired. Re-owning is forced
#: (the broker holds CAP_FOWNER, which XFS honours as a forced quota transfer) so it never
#: strands content in the owner's live quota; afterwards nothing can grow the inode past the
#: limit. A free generation is bound only while the group has this share of each limit left
#: (at least the minimums); otherwise the slot refuses ``slot_quarantined``.
QUARANTINE_GROUP_PREFIX = "vtcu-q-"
QUARANTINE_HEADROOM_DIVISOR = 32
MIN_QUARANTINE_HEADROOM_BYTES = 1 << 20
MIN_QUARANTINE_HEADROOM_INODES = 64
#: The one qualified store filesystem: XFS (quota support built into this kernel, no module).
XFS_SUPER_MAGIC = 0x58465342
#: Inode size the store is formatted with (``mkfs.xfs -i size=512``): the capacity arithmetic
#: charges inode space, which XFS allocates from free blocks outside every block quota.
STORE_INODE_BYTES = 512
#: Broker-private work directories under the journal directory. ``quarantine`` keeps every
#: retired generation: the content of a former ownership incarnation, explicitly untrusted and
#: never promoted into a live generation. ``generations`` is where an older broker staged its
#: copies; a tree found there (or under the same ``rot-`` names in the pool's metadata
#: directory) is moved to the quarantine, never reaped. Neither is ever in the pool: clients
#: adopt the pool's metadata directory only while it holds identity records, locks and their own
#: staging (``slot_identity._require_metadata_content``), so a broker entry there would refuse
#: every slot's acquisition.
GENERATIONS_DIRNAME = "generations"
QUARANTINE_DIRNAME = "quarantine"
QUARANTINE_CONTENT = "content"
QUARANTINE_MANIFEST = "MANIFEST.json"
QUARANTINE_SCHEMA = "vtcu.quarantine/1"
#: Beside each retired generation's manifest: one JSON line per quarantined directory the broker
#: took from its former owner - the owner, group and mode it was found with - written before
#: the directory is touched. The broker's own file: nothing left ON a directory can pose as it.
QUARANTINE_ORIGINS = "ORIGINS.jsonl"
QUARANTINE_TRUST = ("untrusted: content of a former ownership incarnation; retained descriptors and "
                    "writable mappings of its former owner may still change it; never promoted into a "
                    "live generation; any recovery or import needs explicit validation and separate "
                    "authorization")
_SLOT_STATES = ("assigned", "free", "revoking", "quarantined")
#: How often the event loop re-proves that every bound holder still holds its control flock.
RELEASE_SCAN_S = 0.25

# error codes (stable tokens; the product maps them to typed refusals)
E_PROTOCOL = "protocol_error"
E_PEER_UID = "peer_uid_refused"
E_ENROLLMENT = "enrollment_stale"
E_SLOT_UNKNOWN = "slot_unknown"
E_SLOT_CONFLICT = "slot_identity_conflict"
E_SLOT_AUTH = "slot_authority_unproven"
E_SLOT_OTHER = "slot_registered_other"
E_TOKEN = "slot_token_stale"
E_CRED_TOKEN = "credential_token_stale"
E_ROUTE = "route_unknown"
E_IDENTITY = "identity_conflict"
E_OCCUPIED = "destination_occupied"
E_SEAL = "seal_required"
E_FD = "fd_invalid"
E_SIZE = "copy_too_large"
E_IO = "io_error"
E_GEOMETRY = "store_geometry_refused"
E_NAME = "name_refused"
#: Retryable: the slot is building a fresh generation; nothing is mapped until it completes.
E_TRANSITION = "slot_transition_pending"
#: The slot's last generation build failed, or its quarantine group has no headroom left: it is
#: never admitted (a failed build is retried on every attestation).
E_QUARANTINE = "slot_quarantined"

_SEAL_ALL = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL|SHRINK|GROW|WRITE
_SO_PEERPIDFD = 77
_AT_EMPTY_PATH = 0x1000
_AT_FDCWD = -100
_RENAME_NOREPLACE = 1
_RESOLVE_NO_XDEV = 0x01
_RESOLVE_NO_SYMLINKS = 0x04
_RESOLVE_BENEATH = 0x08
_SYS_OPENAT2 = 437  # x86_64
_FS_IOC_GETVERSION = 0x80087601
_FSID_MASK = (1 << 64) - 1
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RESOLVE_STRICT = _RESOLVE_NO_XDEV | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH
_SYS_QUOTACTL_FD = 443  # x86_64
_Q_GETQUOTA = 0x800007
_Q_XGETQSTATV = (ord("X") << 8) | 8
_USRQUOTA, _GRPQUOTA = 0, 1
#: FS_QUOTA_UDQ_ACCT | FS_QUOTA_UDQ_ENFD | FS_QUOTA_GDQ_ACCT | FS_QUOTA_GDQ_ENFD
_QUOTA_ENFORCED = 0x1 | 0x2 | 0x4 | 0x8
_DQBLK = struct.Struct("<QQQQQQQQI")  # struct if_dqblk (limits in 1 KiB blocks, space in bytes)
_CAP_CHOWN, _CAP_FOWNER = 0, 3


class StoreError(Exception):
    """One refused operation: a code, a cause, and (after effects) what was left."""

    def __init__(self, code: str, detail: str, *, errno_: Optional[int] = None,
                 effects: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.errno = errno_
        self.effects = effects or {}

    def to_wire(self) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": self.code, "detail": self.detail}
        if self.errno is not None:
            error["errno"] = self.errno
        if self.effects:
            error["effects"] = self.effects
        return {"ok": False, "error": error}


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL("libc.so.6", use_errno=True)


def _safe_component(name: Any, *, what: str) -> str:
    if not isinstance(name, str) or not _SAFE_COMPONENT.match(name) or name in (".", ".."):
        raise StoreError(E_NAME, f"{what} is not a single safe directory component: {name!r}")
    return name


def _safe_leaf(name: Any) -> str:
    if (not isinstance(name, str) or not name or name in (".", "..")
            or "/" in name or "\0" in name or len(name) > 255
            or name.startswith(LOG_STAGE_PREFIX) or name.startswith(STAGE_PREFIX)):
        raise StoreError(E_NAME, f"the publication leaf is not a usable file name: {name!r}")
    return name


def _fsid_of_fd(fd: int) -> str:
    """Mirror of ``slot_identity._fsid_of_fd`` (kept standalone on purpose)."""
    fsid = os.statvfs(f"/proc/self/fd/{fd}").f_fsid
    if isinstance(fsid, int):
        return f"{fsid & _FSID_MASK:x}"
    return ":".join(f"{int(part) & 0xFFFFFFFF:x}" for part in tuple(fsid))


def _inode_generation(fd: int) -> Optional[int]:
    """Mirror of ``slot_identity._inode_generation``."""
    try:
        buf = bytearray(8)
        fcntl.ioctl(fd, _FS_IOC_GETVERSION, buf, True)
    except OSError:
        return None
    return struct.unpack("<I", bytes(buf[:4]))[0]


def _openat2(dir_fd: int, name: str, *, resolve: int, flags: int = _DIR_FLAGS) -> int:
    """openat2 with resolution flags; the kernel refuses what the flags name."""
    how = struct.pack("QQQ", flags, 0, resolve)
    buf = ctypes.create_string_buffer(how, len(how))
    rc = _libc().syscall(_SYS_OPENAT2, dir_fd, os.fsencode(name), buf, len(how))
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), name)
    return rc


def _renameat2(old_fd: int, old: str, new_fd: int, new: str, flags: int) -> None:
    rc = _libc().renameat2(old_fd, os.fsencode(old), new_fd, os.fsencode(new), flags)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), old)


def _linkat_empty(fd: int, dir_fd: int, name: str) -> None:
    rc = _libc().linkat(fd, b"", dir_fd, os.fsencode(name), _AT_EMPTY_PATH)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), name)


def _lock_holder_pid(dev: int, ino: int) -> Optional[int]:
    """The pid /proc/locks names as exclusive flock holder of one inode, or None.

    The broker reads the init-namespace procfs; SO_PEERCRED pids are translated
    into that same namespace, so the comparison binds the lock to the peer.
    """
    return _read_lock_holder(dev, ino)[1]


def _read_lock_holder(dev: int, ino: int) -> Tuple[bool, Optional[int]]:
    """``(readable, holder)``: whether /proc/locks could be read, and the exclusive flock
    holder of the inode it names (``None`` = no holder). A revocation decision needs
    ``readable``; a read failure is no evidence that a holder released."""
    try:
        with open("/proc/locks", "r", encoding="ascii") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6 or parts[1] != "FLOCK" or parts[3] != "WRITE":
                    continue
                try:
                    maj, mino, inode = parts[5].split(":")
                    lock_dev = os.makedev(int(maj, 16), int(mino, 16))
                    if lock_dev == dev and int(inode) == ino:
                        return True, int(parts[4])
                except ValueError:
                    continue
    except OSError:
        return False, None
    return True, None


def _holder_starttime(pid: int) -> Optional[int]:
    """The holder task's start time (``/proc/<pid>/stat`` field 22), or ``None``.

    A pid alone can be reused after its holder dies; the start time is the generation
    that distinguishes a fresh holder incarnation from a recycled pid, so rotation
    fires exactly when the owning incarnation changes.
    """
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
        return int(raw[raw.rindex(b")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _ppid_of(pid: int) -> Optional[int]:
    """The parent pid ``/proc/<pid>/status`` reports, or ``None`` when it cannot be read."""
    try:
        with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("PPid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _is_ancestor(ancestor: int, pid: int) -> bool:
    """Whether ``ancestor`` is ``pid`` itself or an ancestor of it by the kernel PPid chain.

    A read-only birth-boundary fact for credential attestation: the control-flock holder must
    descend from the process whose user namespace the credential helper maps, so a hostile
    same-uid process cannot attach a foreign owner's flock to its own namespace. The chain is
    kernel-assigned and unforgeable; an owner's death reparents its children to init, breaking
    the chain, so revocation after owner death is preserved.
    """
    if ancestor <= 1 or pid <= 0:
        return False
    seen = set()
    cur = pid
    for _ in range(64):
        if cur == ancestor:
            return True
        if cur <= 1 or cur in seen:
            return False
        seen.add(cur)
        parent = _ppid_of(cur)
        if parent is None:
            return False
        cur = parent
    return False


def _pidfd_exited(pidfd: int) -> bool:
    """Whether the pidfd's process has exited: a pidfd becomes readable when its process
    exits, for ANY process. (``waitid`` would only work for the broker's own children —
    which no holder is — and so could never report a holder's death.)"""
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(0))


def _user_attributes(fd: int) -> List[str]:
    """The ``user.*`` attribute names on one directory (none where the filesystem has none)."""
    try:
        return [name for name in os.listxattr(fd) if name.startswith("user.")]
    except OSError as exc:
        if exc.errno == errno.ENOTSUP:
            return []
        raise


def _quotactl_fd(fd: int, cmd: int, qtype: int, qid: int, buf: Any) -> None:
    rc = _libc().syscall(_SYS_QUOTACTL_FD, ctypes.c_uint(fd), ctypes.c_uint((cmd << 8) | qtype),
                         ctypes.c_uint(qid), buf)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _quota_flags(fd: int) -> int:
    """The kernel's quota state of ``fd``'s filesystem (``Q_XGETQSTATV``; needs no privilege)."""
    buf = ctypes.create_string_buffer(256)
    buf[0] = b"\x01"  # FS_QSTATV_VERSION1
    _quotactl_fd(fd, _Q_XGETQSTATV, _USRQUOTA, 0, buf)
    return struct.unpack_from("<H", buf.raw, 2)[0]


def _quota_usage(fd: int, qtype: int, qid: int) -> Dict[str, int]:
    """One quota's kernel limits and usage (``Q_GETQUOTA``): the caller must be root, the user,
    or a member of the group (the broker is a member of every quarantine group it charges).
    An id the filesystem keeps no quota record for (``ENOENT``: never limited, nothing charged)
    reads as no limit and no usage; every caller refuses a missing limit."""
    buf = ctypes.create_string_buffer(_DQBLK.size + 8)
    try:
        _quotactl_fd(fd, _Q_GETQUOTA, qtype, qid, buf)
    except FileNotFoundError:
        return {"bytes_limit": 0, "bytes_used": 0, "inodes_limit": 0, "inodes_used": 0}
    bhard, _bsoft, used, ihard, _isoft, inodes, _btime, _itime, _valid = _DQBLK.unpack_from(buf.raw, 0)
    return {"bytes_limit": bhard * 1024, "bytes_used": used, "inodes_limit": ihard, "inodes_used": inodes}


def _fs_magic(fd: int) -> int:
    """``f_type`` of ``fstatfs`` (the first word of ``struct statfs``)."""
    buf = ctypes.create_string_buffer(256)
    if _libc().fstatfs(fd, buf) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return struct.unpack_from("<q", buf.raw, 0)[0]


def _effective_capabilities() -> int:
    with open("/proc/self/status", "rb") as handle:
        for line in handle:
            if line.startswith(b"CapEff:"):
                return int(line.split()[1], 16)
    return 0


def _mounts_of_device(dev: int, mountinfo: str = "/proc/self/mountinfo") -> List[Tuple[str, str]]:
    """``(mount point, root within the filesystem)`` of every mount of device ``dev``."""
    want = f"{os.major(dev)}:{os.minor(dev)}"

    def unescape(field: str) -> str:
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)

    found: List[Tuple[str, str]] = []
    with open(mountinfo, "rb") as handle:
        for raw in handle:
            fields = raw.decode("utf-8", "surrogateescape").split()
            if len(fields) > 4 and fields[2] == want:
                found.append((unescape(fields[4]), unescape(fields[3])))
    return found


def _subordinate_gid_ranges(path: str = "/etc/subgid") -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.strip().split(":")
                if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                    ranges.append((int(parts[1]), int(parts[2])))
    except FileNotFoundError:
        pass
    return ranges


def _store_capacity(store_fd: int, parent_dev: int, store_root: str) -> Dict[str, Any]:
    """The kernel-enforced capacity of the store, or a refusal: the broker serves no other store.

    A filesystem of its own (not a directory of its parent's filesystem), XFS, mounted nowhere but
    at the store root (no other name can link into it), user and group quotas both accounted and
    enforced, and the broker able to re-own retired content (CAP_CHOWN, and CAP_FOWNER so the
    re-own is never refused by a set-id bit or a full group). Any other answer fails closed."""
    st = os.fstat(store_fd)
    if st.st_dev == parent_dev:
        raise StoreError(E_GEOMETRY, "the store root is a directory of its parent's filesystem, not a "
                         "filesystem of its own: nothing bounds what a retained descriptor adds to it")
    try:
        magic = _fs_magic(store_fd)
    except OSError as exc:
        raise StoreError(E_GEOMETRY, f"the store filesystem type cannot be read: {exc}") from exc
    if magic != XFS_SUPER_MAGIC:
        raise StoreError(E_GEOMETRY, f"the store filesystem (magic {magic:#x}) is not the qualified XFS store")
    mounts = _mounts_of_device(st.st_dev)
    elsewhere = sorted({mount for mount in mounts if mount != (store_root, "/")})
    if not mounts or elsewhere:
        raise StoreError(E_GEOMETRY, "the store filesystem is not mounted only at the store root "
                         f"({elsewhere[:3] or 'no mount found'}): a name outside the store could link into it")
    try:
        flags = _quota_flags(store_fd)
    except OSError as exc:
        raise StoreError(E_GEOMETRY, f"the store filesystem enforces no quota ({exc})") from exc
    if flags & _QUOTA_ENFORCED != _QUOTA_ENFORCED:
        raise StoreError(E_GEOMETRY, "user and group quotas are not both accounted and enforced on the "
                         f"store (quota state {flags:#x})")
    caps = _effective_capabilities()
    missing = [name for bit, name in ((_CAP_CHOWN, "CAP_CHOWN"), (_CAP_FOWNER, "CAP_FOWNER"))
               if not caps & (1 << bit)]
    if missing:
        raise StoreError(E_GEOMETRY, f"the broker lacks {' and '.join(missing)}: retired content could not "
                         "always be re-owned into its slot's quarantine group")
    vfs = os.fstatvfs(store_fd)
    return {"device": f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}", "fstype": "xfs",
            "bytes": vfs.f_blocks * vfs.f_frsize, "quota_state": flags}


def _file_capability(dir_fd: int, name: str) -> Optional[str]:
    """The ``security.capability`` value of one entry (read by path, never opened), hex or None."""
    try:
        return os.getxattr(f"/proc/self/fd/{dir_fd}/{name}", "security.capability",
                           follow_symlinks=False).hex()
    except OSError:
        return None


class _Origins:
    """What each quarantined directory, and each retired inode the broker re-owned, was before the
    broker took it, one JSON line each.

    A line is written to the generation's broker-private ``ORIGINS.jsonl`` BEFORE that inode's
    owner or mode is touched, so a broker that dies mid-seal still has it (it is synced with the
    seal). The inodes already recorded are the idempotence key of a resumed seal; the first few
    records are kept for the manifest's top-level list. Re-owning a non-directory makes the
    kernel clear its set-user-ID and set-group-ID bits and its file capability: the line keeps
    the mode and the capability it had."""

    _KEPT = 4096

    def __init__(self, qfd: int) -> None:
        self.seen: set = set()
        self.first: Dict[int, Dict[str, Any]] = {}
        self._fd = os.open(QUARANTINE_ORIGINS, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                           0o600, dir_fd=qfd)
        last = b""
        with os.fdopen(os.dup(self._fd), "rb") as handle:
            for last in handle:
                try:
                    record = json.loads(last)
                except ValueError:
                    continue
                if isinstance(record, dict) and isinstance(record.get("ino"), int):
                    self._keep(record)
        if last and not last.endswith(b"\n"):
            os.write(self._fd, b"\n")  # the torn last line of an interrupted seal

    def _keep(self, record: Dict[str, Any]) -> None:
        self.seen.add(record["ino"])
        if len(self.first) < self._KEPT:
            self.first[record["ino"]] = record

    def record(self, path: str, st: os.stat_result, *, interrupted: bool,
               inode: bool = False, fcap: Optional[str] = None) -> Dict[str, Any]:
        record: Dict[str, Any] = {"path": path, "ino": st.st_ino, "mode": oct(stat.S_IMODE(st.st_mode))}
        if inode:
            record.update(type=stat.S_IFMT(st.st_mode), nlink=st.st_nlink, size=st.st_size,
                          blocks=st.st_blocks)
            if fcap is not None:
                record["fcap"] = fcap
        if interrupted:
            record["interrupted"] = True  # taken before, its record lost: owner and group unknown
        else:
            record.update(uid=st.st_uid, gid=st.st_gid)
        os.write(self._fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
        self._keep(record)
        return record

    def close(self) -> None:
        try:
            os.fsync(self._fd)
        finally:
            os.close(self._fd)


def _utcnow() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Journal:
    """Append-only effect record: intent before the first name, outcome after the last."""

    def __init__(self, directory_fd: int) -> None:
        self._dir_fd = directory_fd
        self._fd = os.open("journal.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC,
                           0o600, dir_fd=directory_fd)
        self._seq = 0
        self._lock = threading.Lock()  # the event loop and generation builds both append

    def append(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            line = json.dumps({"seq": self._seq, "ts": _utcnow(), **record}, sort_keys=True)
            os.write(self._fd, (line + "\n").encode("utf-8"))
            os.fsync(self._fd)

    def close(self) -> None:
        os.close(self._fd)

    @staticmethod
    def read(directory_fd: int) -> List[Dict[str, Any]]:
        try:
            fd = os.open("journal.jsonl", os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory_fd)
        except FileNotFoundError:
            return []
        try:
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        records = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        return records


def _private_root_directory(st: os.stat_result) -> bool:
    """The deployment invariant: store ancestry is root-owned and private.

    A single predicate so the invariant is stated once; the unit lane
    exercises the protocol under a test principal by substituting it, while
    the default refuses every geometry the cell does not provision.
    """
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o022)


class Store:
    """The broker's pinned geometry and its serialized mutations.

    Every descriptor is opened once through a no-follow chain from ``/`` and
    held for the process lifetime; operations resolve names only relative to
    these descriptors.  The broker is the sole writer of the protected names,
    so its own chain cannot be substituted by any other principal.
    """

    def __init__(self, store_root: str, *, store_uid: Optional[int] = None,
                 owner_uid: Optional[int] = None, owner_gid: Optional[int] = None,
                 max_copy_bytes: int = MAX_COPY_BYTES_DEFAULT,
                 max_quarantine_entries: int = MAX_QUARANTINE_ENTRIES,
                 max_quarantine_bytes: int = MAX_QUARANTINE_BYTES,
                 min_free_bytes: int = MIN_STORE_FREE_BYTES) -> None:
        self.store_root = os.path.normpath(store_root)
        self.pool_spelling = self.store_root + "/pool"
        self.meta_spelling = self.pool_spelling + "/" + META_DIRNAME
        self.evidence_spelling = self.store_root + "/evidence"
        self.store_uid = os.geteuid() if store_uid is None else store_uid
        self.owner_uid = owner_uid if owner_uid is not None else pwd.getpwnam("vtcu").pw_uid
        self.owner_gid = owner_gid if owner_gid is not None else grp.getgrnam("vtcu").gr_gid
        self.max_copy_bytes = max_copy_bytes
        self.max_quarantine_entries = max_quarantine_entries
        self.max_quarantine_bytes = max_quarantine_bytes
        self.min_free_bytes = min_free_bytes
        self._fds: Dict[str, int] = {}
        self._identities: Dict[str, Tuple[int, int]] = {}
        self._dev: Optional[int] = None
        self.journal: Optional[Journal] = None
        self.recovery: Dict[str, Any] = {"ran": False}
        #: slot_id -> (dev, ino) of its control lock, populated as owners ensure control.
        #: Read-only attestation (ATTEST_CONTROL) walks these; never a grant of authority.
        self._control_locks: Dict[str, Tuple[int, int]] = {}
        self._parent_dev: Optional[int] = None
        self._open_geometry()
        try:
            #: What bounds the store, proven before anything is served (``_store_capacity``).
            self.capacity = _store_capacity(self._fds["store"], self._parent_dev, self.store_root)
        except BaseException:
            self._release_geometry()
            raise
        #: Per-incarnation credential state: a monotonic counter, the broker-only quarantine
        #: gid and, per slot, its generation gid, completion, state and bound holder.
        #: Persisted in the broker's own journal directory (sole writer) so a restart never
        #: re-uses a gid a stale namespace may still hold. Guarded by ``_state_lock`` (the
        #: event loop and generation-build threads both read and write it). ``_quarantine_usage``
        #: caches, per slot, what its retired generations hold (read from their manifests once).
        self._state_lock = threading.RLock()
        self._builds: Dict[str, threading.Thread] = {}
        self._pending: List[str] = []
        self.last_build: Dict[str, Dict[str, Any]] = {}
        self._quarantine_usage: Dict[str, Dict[str, Any]] = {}
        self._quarantine_scanned = False
        #: slot_id -> the cause of its current capacity refusal episode, journalled once
        #: (``_require_admission_capacity``).
        self._capacity_refused: Dict[str, str] = {}
        self._incarnations: Dict[str, Any] = {"counter": 0, "slots": {}}
        self._load_incarnations()
        self._recover_incarnations()

    # ── geometry ────────────────────────────────────────────────────

    def _open_geometry(self) -> None:
        if os.geteuid() != self.store_uid:
            raise StoreError(E_GEOMETRY, f"the broker must run as uid {self.store_uid}, not {os.geteuid()}")
        if self.store_uid == 0:
            raise StoreError(E_GEOMETRY, "the storage principal must not be root")
        ancestors: List[int] = []
        fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for name in self.store_root.split("/")[1:]:
                child = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                st = os.fstat(child)
                if not _private_root_directory(st):
                    os.close(child)
                    raise StoreError(E_GEOMETRY, f"store ancestor {name} is not a root-owned private directory")
                ancestors.append(fd)
                fd = child
            # The store root itself: root-owned, not group/other writable.
            st = os.fstat(fd)
            if not _private_root_directory(st):
                raise StoreError(E_GEOMETRY, "the store root is not a root-owned private directory")
            self._dev = st.st_dev
            self._parent_dev = os.fstat(ancestors[-1]).st_dev if ancestors else None
            # The pool is
            # other-SEARCHABLE but not listable (0751). bubblewrap's --bind-fd resolves the
            # source via realpath("/proc/self/fd/N"), which canonicalizes every ancestor of the
            # real store path; the worker sandbox namespace maps only the worker's primary
            # (incarnation) gid, not the owner-group gid that owns the pool, so a 0750 pool is
            # unsearchable there and the mount fails EACCES. Search (x) is all realpath needs;
            # read (r) would only let every local principal enumerate slot names. The content
            # roots below stay generation-gid-protected (other=0) and the pool stays
            # owner/group-write-only, so no principal but the broker mutates protected names.
            for key, name, mode in (
                ("pool", "pool", 0o751),
                ("evidence", "evidence", 0o750),
            ):
                child = self._open_store_dir(fd, name, mode)
                self._fds[key] = child
                child_st = os.fstat(child)
                self._identities[key] = (child_st.st_dev, child_st.st_ino)
            meta = self._open_store_dir(self._fds["pool"], META_DIRNAME, 0o750)
            self._fds["meta"] = meta
            meta_st = os.fstat(meta)
            self._identities["meta"] = (meta_st.st_dev, meta_st.st_ino)
            journal_dir = self._open_store_dir(fd, JOURNAL_DIRNAME, 0o700, group=self.store_uid)
            self._fds["journal"] = journal_dir
            self.journal = Journal(journal_dir)
        except BaseException:
            for held in ancestors:
                os.close(held)
            os.close(fd)
            for held in self._fds.values():
                os.close(held)
            self._fds.clear()
            raise
        for held in ancestors:
            os.close(held)
        self._fds["store"] = fd
        self._identities["store"] = (st.st_dev, st.st_ino)

    def _open_store_dir(self, parent_fd: int, name: str, mode: int, *, group: Optional[int] = None) -> int:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        st = os.fstat(fd)
        want_gid = self.owner_gid if group is None else group
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != self.store_uid or st.st_gid != want_gid
                or stat.S_IMODE(st.st_mode) != mode or st.st_dev != self._dev):
            os.close(fd)
            raise StoreError(
                E_GEOMETRY,
                f"{name} is not the provisioned store directory "
                f"(uid {st.st_uid}, gid {st.st_gid}, mode {stat.S_IMODE(st.st_mode):04o}, dev {st.st_dev})",
            )
        return fd

    def close(self) -> None:
        # A build is never cut off under its descriptors; one still running at the deadline
        # is simply resumed by the next start's recovery (its state is journalled).
        self.wait_transitions(timeout=60.0)
        self._release_geometry()

    def _release_geometry(self) -> None:
        if self.journal is not None:
            self.journal.close()
            self.journal = None
        for fd in self._fds.values():
            os.close(fd)
        self._fds.clear()

    def status(self) -> Dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "broker_uid": self.store_uid,
            "owner_uid": self.owner_uid,
            "store_root": self.store_root,
            "pool": {"spelling": self.pool_spelling, "identity": list(self._identities["pool"])},
            "meta": {"spelling": self.meta_spelling, "identity": list(self._identities["meta"])},
            "evidence": {"spelling": self.evidence_spelling, "identity": list(self._identities["evidence"])},
            "recovery": self.recovery,
            "capacity": self.capacity_status(),
        }

    def capacity_status(self) -> Dict[str, Any]:
        """What bounds the store and, per recorded slot, its quarantine group's kernel usage.
        Read-only; a slot whose group cannot be read reports why instead of failing the reply."""
        with self._state_lock:
            slot_ids = sorted(self._incarnations["slots"])
        slots: Dict[str, Any] = {}
        for slot_id in slot_ids:
            try:
                slots[slot_id] = self._quarantine_headroom(slot_id)
            except StoreError as exc:
                slots[slot_id] = {"error": exc.code, "detail": exc.detail[:200]}
        return {"store": self.capacity, "quarantine": slots}

    # ── recovery ────────────────────────────────────────────────────

    def recover(self) -> Dict[str, Any]:
        """Restart semantics: no enrollment survives; staging is reconciled, never adopted."""
        assert self.journal is not None
        records = Journal.read(self._fds["journal"])
        intents: Dict[str, Dict[str, Any]] = {}
        outcomes: set[str] = set()
        for record in records:
            token = record.get("token")
            if not isinstance(token, str):
                continue
            if record.get("kind") == "intent":
                intents[token] = record
            elif record.get("kind") == "outcome":
                outcomes.add(token)
        cleaned: List[Dict[str, Any]] = []
        left: List[Dict[str, Any]] = []
        # Route staging: an intent without an outcome is an interrupted
        # publication.  Remove the staging name only while it still names the
        # journalled inode; never complete the rename, never touch the final.
        self._recover_route_dir(self._fds["evidence"], self.evidence_spelling,
                                intents, outcomes, cleaned, left, depth=0)
        # Slot staging in meta: an intent without an outcome may still be
        # published by its live owner after re-enrollment; leave it and record
        # it.  Orphan staging (no intent) is reaped when it is an empty tree.
        for name in self._listdir(self._fds["meta"]):
            if not name.startswith(STAGE_PREFIX):
                continue
            token = f"establish:{name}"
            if token in intents and token not in outcomes:
                left.append({"name": name, "where": "meta", "reason": "interrupted_establish_left_for_owner"})
                continue
            if token in outcomes:
                continue
            removed = self._reap_empty_tree(self._fds["meta"], name)
            cleaned.append({"name": name, "where": "meta", "orphan": True, "removed": removed})
        # Generation staging an older broker left (it copied content into ``rot-`` trees, in
        # its generations directory or in the pool's metadata directory, where it would make
        # every client refuse to adopt that directory) is former-owner content: it is moved
        # into the quarantine as it is, never reaped and never completed.
        legacy = self._quarantine_legacy_staging()
        if legacy["moved"] or legacy["left"]:
            cleaned.append({"where": "legacy_generation_staging", "quarantined": legacy["moved"],
                            "left": legacy["left"][:20]})
        self.recovery = {
            "ran": True, "at": _utcnow(), "journal_records": len(records),
            "cleaned": cleaned, "left": left,
        }
        self.journal.append({"kind": "recovery", "cleaned": cleaned, "left": left})
        return self.recovery

    def _recover_route_dir(self, fd: int, path: str, intents: Dict[str, Dict[str, Any]],
                           outcomes: set[str], cleaned: List[Dict[str, Any]],
                           left: List[Dict[str, Any]], *, depth: int) -> None:
        if depth > MAX_ROUTE_DEPTH:
            return
        for entry in self._listdir(fd):
            if entry.startswith(LOG_STAGE_PREFIX):
                token = f"publish:{path}:{entry}"
                intent = intents.get(token)
                if intent is not None and token not in outcomes:
                    self._clean_interrupted_staging(fd, entry, intent, cleaned, left)
                elif intent is None:
                    st = self._stat_at(fd, entry)
                    if st is not None and stat.S_ISREG(st.st_mode):
                        try:
                            os.unlink(entry, dir_fd=fd)
                            cleaned.append({"name": entry, "where": path, "orphan": True, "removed": True})
                        except OSError as exc:
                            left.append({"name": entry, "where": path, "reason": f"orphan_cleanup_failed:{exc.errno}"})
            else:
                st = self._stat_at(fd, entry)
                if st is not None and stat.S_ISDIR(st.st_mode):
                    try:
                        child = _openat2(fd, entry,
                                         resolve=_RESOLVE_NO_XDEV | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH)
                    except OSError:
                        continue
                    try:
                        self._recover_route_dir(child, f"{path}/{entry}", intents, outcomes,
                                                cleaned, left, depth=depth + 1)
                    finally:
                        os.close(child)

    def _clean_interrupted_staging(self, fd: int, entry: str, intent: Dict[str, Any],
                                   cleaned: List[Dict[str, Any]], left: List[Dict[str, Any]]) -> None:
        expected = intent.get("staging_identity")
        st = self._stat_at(fd, entry)
        if st is None:
            cleaned.append({"name": entry, "reason": "absent_at_recovery", "removed": False})
            return
        if isinstance(expected, list) and [st.st_dev, st.st_ino] == expected:
            try:
                os.unlink(entry, dir_fd=fd)
                cleaned.append({"name": entry, "identity": expected, "removed": True,
                                "reason": "interrupted_publication"})
            except OSError as exc:
                left.append({"name": entry, "reason": f"cleanup_failed:{exc.errno}"})
        else:
            left.append({"name": entry, "reason": "identity_mismatch_at_recovery",
                         "observed": [st.st_dev, st.st_ino]})

    def _reap_empty_tree(self, parent_fd: int, name: str, *, depth: int = 0) -> bool:
        if depth > 4:
            return False
        try:
            fd = _openat2(parent_fd, name, resolve=_RESOLVE_NO_XDEV | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH)
        except OSError:
            return False
        try:
            for entry in self._listdir(fd):
                st = self._stat_at(fd, entry)
                if st is None:
                    return False
                if stat.S_ISDIR(st.st_mode):
                    if not self._reap_empty_tree(fd, entry, depth=depth + 1):
                        return False
                else:
                    return False
            try:
                os.rmdir(name, dir_fd=parent_fd)
                return True
            except OSError:
                return False
        finally:
            os.close(fd)

    # ── small helpers ───────────────────────────────────────────────

    @staticmethod
    def _listdir(fd: int) -> List[str]:
        fresh = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
        try:
            return sorted(os.listdir(fresh))
        finally:
            os.close(fresh)

    @staticmethod
    def _stat_at(fd: int, name: str) -> Optional[os.stat_result]:
        try:
            return os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _slot_fd(self, slot_id: str) -> int:
        fd = os.open(slot_id, _DIR_FLAGS, dir_fd=self._fds["pool"])
        if os.fstat(fd).st_dev != self._dev:
            os.close(fd)
            raise StoreError(E_GEOMETRY, f"slot {slot_id} is not on the store filesystem")
        return fd

    def _key_for(self, slot_id: str) -> str:
        import hashlib
        spelling = f"{self.pool_spelling}/{slot_id}"
        return "slot-" + hashlib.sha256(spelling.encode("utf-8")).hexdigest()[:32]

    def _require_control_holder(self, key: str, peer_pid: int) -> Tuple[int, int]:
        """Kernel-attested binding: the peer must hold this slot's control flock."""
        name = key + ".lock"
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._fds["meta"])
        except OSError as exc:
            raise StoreError(E_SLOT_AUTH, f"the control lock {name} cannot be opened: {exc}", errno_=exc.errno) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise StoreError(E_SLOT_AUTH, f"the control lock {name} is not a regular file")
            holder = _lock_holder_pid(st.st_dev, st.st_ino)
            if holder != peer_pid:
                raise StoreError(
                    E_SLOT_AUTH,
                    f"the control lock {name} is not flocked by the requesting process "
                    f"(holder {holder}, peer {peer_pid})",
                )
            return st.st_dev, st.st_ino
        finally:
            os.close(fd)

    # ── operations ──────────────────────────────────────────────────

    def ensure_control(self, slot_id: str) -> Dict[str, Any]:
        key = self._key_for(slot_id)
        name = key + ".lock"
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o640, dir_fd=self._fds["meta"])
        except FileExistsError:
            st = self._stat_at(self._fds["meta"], name)
            if st is None or not stat.S_ISREG(st.st_mode):
                raise StoreError(E_SLOT_CONFLICT, f"the control lock name {name} is not a regular file")
            self._control_locks[slot_id] = (st.st_dev, st.st_ino)
            return {"created": False, "identity": [st.st_dev, st.st_ino]}
        os.close(fd)
        st = self._stat_at(self._fds["meta"], name)
        assert st is not None
        self._control_locks[slot_id] = (st.st_dev, st.st_ino)
        return {"created": True, "identity": [st.st_dev, st.st_ino]}

    def attest_control(self, target_pid: int) -> Dict[str, Any]:
        """Read-only: the slots whose control flock is held by ``target_pid`` or a descendant.

        This grants nothing. It reports the kernel-attested flock holder (``/proc/locks``) of
        each known control lock and keeps only those whose holder descends from ``target_pid``
        by the PPid chain. The credential helper maps a namespace only for the slots attested
        for its own parent, so a hostile same-uid process — which holds no foreign control flock
        and is no ancestor of a foreign owner — is attested no foreign slot. A slot whose holder
        has died (flock released) or been reparented away is not attested: revocation is preserved.
        """
        slots: List[str] = []
        for slot_id, (dev, ino) in list(self._control_locks.items()):
            holder = _lock_holder_pid(dev, ino)
            if holder is None:
                continue
            if _is_ancestor(target_pid, holder):
                slots.append(slot_id)
        return {"slots": sorted(slots)}

    # ── per-incarnation slot credentials: transactional generations ──
    #
    # A slot's content belongs to one generation gid. A holder is BOUND to a generation
    # only once that generation is complete (``gen_complete == gid``); a generation is
    # built only while no holder is bound. Release (deregistration), loss of the control
    # flock and holder death revoke at once: the slot moves to a fresh, never-mapped gid
    # and a worker thread retires the former content into the quarantine, leaving the
    # live generation empty (fresh-generation isolation). Nothing about
    # the build is decided by the next holder, and no attestation returns a gid whose
    # generation is not complete (fail closed, retryable); a build that cannot finish
    # quarantines that slot only.

    def _load_incarnations(self) -> None:
        try:
            fd = os.open(INCARNATION_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=self._fds["journal"])
        except FileNotFoundError:
            return
        try:
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        try:
            state = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise StoreError(E_GEOMETRY, f"the incarnation state is unreadable: {exc}") from exc
        if (not isinstance(state, dict) or not isinstance(state.get("counter"), int)
                or not isinstance(state.get("slots"), dict)):
            raise StoreError(E_GEOMETRY, "the incarnation state is not a bounded object")
        for rec in state["slots"].values():
            if isinstance(rec, dict) and rec.get("state") not in _SLOT_STATES:
                # A record written before transactional generations: a bound holder is
                # "assigned" (re-proven against /proc/locks at startup), else "free".
                rec["state"] = "assigned" if rec.get("holder_pid") is not None else "free"
        self._incarnations = state

    def _persist_incarnations(self) -> None:
        """Atomically record the incarnation state before any effect it authorizes lands."""
        with self._state_lock:
            staged = INCARNATION_FILE + ".tmp"
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self._fds["journal"])
            try:
                os.write(fd, json.dumps(self._incarnations, sort_keys=True).encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(staged, INCARNATION_FILE, src_dir_fd=self._fds["journal"],
                      dst_dir_fd=self._fds["journal"])

    def _alloc_gid(self) -> int:
        """A fresh incarnation gid: monotonic, never reused, exhaustion fails closed."""
        counter = self._incarnations["counter"] + 1
        if counter > INCARNATION_COUNT:
            raise StoreError(
                E_GEOMETRY,
                "the per-incarnation credential gid range is exhausted; a fresh credential "
                "cannot be allocated without reusing a gid a stale namespace may hold")
        self._incarnations["counter"] = counter
        return INCARNATION_BASE + counter - 1

    def _quarantine_gid(self) -> int:
        """The broker-only gid quarantined and in-flight content carries: allocated once from
        the incarnation range and never attested, so no namespace can ever map it."""
        with self._state_lock:
            gid = self._incarnations.get("quarantine_gid")
            if not isinstance(gid, int):
                gid = self._alloc_gid()
                self._incarnations["quarantine_gid"] = gid
                self._persist_incarnations()
            return gid

    def _journal(self, record: Dict[str, Any]) -> None:
        if self.journal is not None:
            self.journal.append(record)

    def _control_lock_identity(self, slot_id: str) -> Optional[Tuple[int, int]]:
        known = self._control_locks.get(slot_id)
        if known is not None:
            return known
        st = self._stat_at(self._fds["meta"], self._key_for(slot_id) + ".lock")
        if st is None or not stat.S_ISREG(st.st_mode):
            return None
        return st.st_dev, st.st_ino

    def _holder_still_holds(self, slot_id: str, rec: Dict[str, Any]) -> bool:
        """Whether the bound holder incarnation still holds the slot's control flock
        (an unreadable /proc/locks is not evidence of release: it answers True)."""
        identity = self._control_lock_identity(slot_id)
        if identity is None:
            return False
        readable, holder = _read_lock_holder(*identity)
        if not readable:
            return True
        if holder is None or holder != rec.get("holder_pid"):
            return False
        return _holder_starttime(holder) == rec.get("holder_start")

    def _recover_incarnations(self) -> None:
        """Startup: re-prove every bound holder; plan a generation build for every slot whose
        holder is gone or whose generation is incomplete. Never raises for one slot and never
        touches content here: the builds run once the broker serves (``start_pending``)."""
        pending: List[str] = []
        with self._state_lock:
            for slot_id, rec in list(self._incarnations["slots"].items()):
                if not isinstance(rec, dict) or not isinstance(rec.get("gid"), int):
                    continue
                if self._stat_at(self._fds["pool"], slot_id) is None:
                    continue
                state = rec.get("state")
                complete = rec.get("gen_complete") == rec["gid"]
                if state == "assigned" and complete:
                    if self._holder_still_holds(slot_id, rec):
                        continue
                    self._begin_revocation_locked(slot_id, cause="restart_holder_gone", start=False)
                elif state == "free" and complete:
                    continue
                elif state not in ("revoking", "quarantined"):
                    # A bound-but-incomplete record (written by a rotation that persisted the new
                    # holder before its swap): that gid may already be mapped, so it is never
                    # completed; the slot is revoked to a fresh gid nobody holds.
                    self._begin_revocation_locked(slot_id, cause="restart_incomplete_generation", start=False)
                pending.append(slot_id)
        self._pending = sorted(set(pending))
        self.recovery["incarnations"] = len(self._incarnations["slots"])
        self.recovery["pending_generations"] = list(self._pending)

    def start_pending(self) -> List[str]:
        """Start the generation builds startup recovery planned (after the broker listens)."""
        started: List[str] = []
        for slot_id in self._pending:
            with self._state_lock:
                self._ensure_build_locked(slot_id)
            started.append(slot_id)
        self._pending = []
        return started

    def wait_transitions(self, timeout: float = 120.0) -> bool:
        """Join every running generation build (unit lanes, shutdown); whether all ended."""
        deadline = time.monotonic() + timeout
        while True:
            with self._state_lock:
                threads = list(self._builds.values())
            if not threads:
                return True
            for thread in threads:
                thread.join(max(0.0, deadline - time.monotonic()))
            if time.monotonic() >= deadline:
                with self._state_lock:
                    return not self._builds

    def slot_state(self, slot_id: str) -> Dict[str, Any]:
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            return dict(rec) if isinstance(rec, dict) else {}

    def _bind_holder(self, slot_id: str, holder_pid: int, holder_start: Optional[int]) -> int:
        """The complete generation gid this kernel-attested holder may map, or a refusal.

        Binds a free, complete generation to the holder (O(1): no content work happens on
        behalf of the next holder). A slot whose generation is being built, or whose build
        failed (quarantined), refuses for every holder, including the same one, and the
        build is (re)started; a bound slot whose holder changed without an observed release
        is revoked first. Nothing is ever mapped for an incomplete generation. A free slot
        whose quarantine group lacks headroom, or a store below its reserve, admits nobody
        (``slot_quarantined``; nothing changes, the next attestation reads the kernel again):
        a holder is never admitted into a slot that could not retire what it writes."""
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            if rec is None:
                if self._stat_at(self._fds["pool"], slot_id) is None:
                    raise StoreError(E_SLOT_UNKNOWN, f"slot {slot_id} is not established")
                self._begin_revocation_locked(slot_id, cause="unrecorded_generation")
                raise StoreError(E_TRANSITION, f"slot {slot_id} is building its first recorded generation")
            state = rec.get("state")
            complete = rec.get("gen_complete") == rec.get("gid")
            if state == "assigned" and complete:
                if rec.get("holder_pid") == holder_pid and rec.get("holder_start") == holder_start:
                    return rec["gid"]
                self._begin_revocation_locked(slot_id, cause="reassignment")
                raise StoreError(E_TRANSITION,
                                 f"slot {slot_id} was held by another incarnation; it is being revoked")
            if state == "free" and complete:
                self._require_admission_capacity(slot_id)
                rec["holder_pid"] = holder_pid
                rec["holder_start"] = holder_start
                rec["state"] = "assigned"
                self._persist_incarnations()
                self._journal({"kind": "outcome", "op": "bind_generation", "slot_id": slot_id,
                               "gid": rec["gid"], "holder_pid": holder_pid})
                return rec["gid"]
            if state == "quarantined":
                self._ensure_build_locked(slot_id)
                raise StoreError(E_QUARANTINE, f"slot {slot_id} is quarantined "
                                 f"({rec.get('reason', 'generation build failed')}); its build is retried")
            self._ensure_build_locked(slot_id)
            raise StoreError(E_TRANSITION, f"slot {slot_id} is building generation {rec.get('gid')}")

    def revoke_holder(self, slot_id: str, holder_pid: int, *, cause: str) -> Dict[str, Any]:
        """Revoke ``slot_id`` now if it is bound to ``holder_pid`` (release / death).

        ``revoked`` is true only when the revocation was ENFORCED before this returns: the
        fresh-gid record is durable and every structural directory was re-gowned, so the
        former credential walks into nothing. ``pending`` names what is still owed when the
        slot is bound to this holder and that could not be shown. It is ``None`` when
        nothing of this holder is owed: its revocation was enforced, or no credential of
        the slot is bound to it (the slot is bound to nobody, or to another holder, whose
        binding already revoked any earlier one by moving the slot to a fresh gid)."""
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            state = rec.get("state") if isinstance(rec, dict) else None
            if state != "assigned" or rec.get("holder_pid") != holder_pid:
                return {"revoked": False, "state": state, "pending": None}
            enforced = self._begin_revocation_locked(slot_id, cause=cause)
            return {"revoked": enforced, "state": "revoking",
                    "pending": None if enforced else "structural_regown_deferred_to_build"}

    def revoke_dead_holder(self, holder_pid: int) -> List[str]:
        """Revoke every slot bound to a holder that has exited (owner death)."""
        revoked: List[str] = []
        with self._state_lock:
            for slot_id, rec in list(self._incarnations["slots"].items()):
                if isinstance(rec, dict) and rec.get("state") == "assigned" and rec.get("holder_pid") == holder_pid:
                    self._begin_revocation_locked(slot_id, cause="holder_death")
                    revoked.append(slot_id)
        return revoked

    def scan_released(self) -> List[str]:
        """Revoke every bound slot whose holder no longer holds its control flock."""
        revoked: List[str] = []
        with self._state_lock:
            for slot_id, rec in list(self._incarnations["slots"].items()):
                if not isinstance(rec, dict) or rec.get("state") != "assigned":
                    continue
                if not self._holder_still_holds(slot_id, rec):
                    self._begin_revocation_locked(slot_id, cause="flock_released")
                    revoked.append(slot_id)
        return revoked

    def transitioning(self, slot_id: str) -> bool:
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            return slot_id in self._builds or (
                isinstance(rec, dict) and rec.get("state") in ("revoking", "quarantined"))

    def _begin_revocation_locked(self, slot_id: str, *, cause: str, start: bool = True) -> bool:
        """Move the slot to a fresh, never-mapped generation gid and retire its content.

        The state is persisted before any content effect: from here on no attestation
        returns any gid for this slot until the new generation is complete. The structural
        directories are re-gowned here, synchronously (O(roots)), so a former credential can
        no longer walk into the slot once the release/death event has been handled; the
        retirement of the former content follows in the build thread. Returns whether that
        re-gown is done (a slot already being revoked answers for its own build)."""
        rec = self._incarnations["slots"].get(slot_id)
        enforced = True
        if not (isinstance(rec, dict) and rec.get("state") in ("revoking", "quarantined")):
            from_gid = rec.get("gid") if isinstance(rec, dict) else None
            gid = self._alloc_gid()
            rec = {"gid": gid, "gen_complete": None, "holder_pid": None, "holder_start": None,
                   "state": "revoking", "cause": cause, "from_gid": from_gid,
                   "token": secrets.token_hex(8), "begun": _utcnow()}
            self._incarnations["slots"][slot_id] = rec
            self._persist_incarnations()
            self._journal({"kind": "intent", "op": "revoke_generation", "slot_id": slot_id,
                           "from_gid": from_gid, "gid": gid, "cause": cause})
            enforced = self._revoke_structure_now(slot_id, gid)
        if start:
            self._ensure_build_locked(slot_id)
        return enforced

    def _revoke_structure_now(self, slot_id: str, gid: int) -> bool:
        """Re-gown the slot's structural directories to ``gid``; whether that is done. The
        build repeats it (and fails the slot closed) if anything here could not be done."""
        structural: List[Tuple[str, int, frozenset]] = []
        try:
            slot_fd = self._slot_fd(slot_id)
        except FileNotFoundError:
            return True  # no structure exists: there is nothing a former credential could reach
        except (OSError, StoreError) as exc:
            self._journal({"kind": "outcome", "op": "revoke_structure", "slot_id": slot_id, "gid": gid,
                           "result": "deferred_to_build", "error": str(exc)[:200]})
            return False
        try:
            self._regown_structure(slot_fd, gid, structural, None)
            return True
        except OSError as exc:
            self._journal({"kind": "outcome", "op": "revoke_structure", "slot_id": slot_id, "gid": gid,
                           "result": "deferred_to_build", "errno": exc.errno})
            return False
        finally:
            for _label, fd, _skip in structural:
                os.close(fd)
            os.close(slot_fd)

    def _regown_structure(self, slot_fd: int, gid: int, structural: List[Tuple[str, int, frozenset]],
                          strays: Optional[List[str]]) -> None:
        """Re-gown the slot directory, its roots and runtime_dir's x11/run (inodes preserved:
        record pins and granted descriptors bind them) to ``gid`` with their broker modes.
        Appends each opened structural directory to ``structural`` (the caller closes them)
        and every other name of the slot directory to ``strays``."""
        os.fchown(slot_fd, self.store_uid, gid)
        for entry in self._listdir(slot_fd):
            st = self._stat_at(slot_fd, entry)
            if st is None:
                continue
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.store_uid:
                if strays is not None:
                    strays.append(entry)
                continue
            root_fd = _openat2(slot_fd, entry, resolve=_RESOLVE_STRICT)
            skip = frozenset({"x11", "run"}) if entry == "runtime_dir" else frozenset()
            structural.append((entry, root_fd, skip))
            os.fchown(root_fd, self.store_uid, gid)
            os.fchmod(root_fd, 0o750 if entry == "runtime_dir" else 0o770)
            for child in sorted(skip):
                cst = self._stat_at(root_fd, child)
                if cst is None:
                    continue
                if not stat.S_ISDIR(cst.st_mode) or cst.st_uid != self.store_uid:
                    raise OSError(errno.ENOTDIR, f"{entry}/{child} is not the broker's structural directory")
                cfd = _openat2(root_fd, child, resolve=_RESOLVE_STRICT)
                structural.append((f"{entry}/{child}", cfd, frozenset()))
                os.fchown(cfd, self.store_uid, gid)
                os.fchmod(cfd, 0o770)

    def _ensure_build_locked(self, slot_id: str) -> None:
        """Start the slot's generation build in a worker thread unless one is running."""
        if slot_id in self._builds:
            return
        rec = self._incarnations["slots"][slot_id]
        changed = False
        if rec.get("state") == "quarantined":
            rec["state"] = "revoking"
            rec["retry"] = int(rec.get("retry", 0)) + 1
            changed = True
        if not (isinstance(rec.get("token"), str) and _SAFE_COMPONENT.match(rec["token"])):
            # The token names this generation's quarantine directory: durable before the
            # build, so an interrupted retirement resumes into the same directory.
            rec["token"] = secrets.token_hex(8)
            changed = True
        if changed:
            self._persist_incarnations()
        thread = threading.Thread(target=self._build_main, args=(slot_id, rec["gid"]),
                                  name=f"vtcu-generation-{slot_id}", daemon=True)
        self._builds[slot_id] = thread
        thread.start()

    def _build_main(self, slot_id: str, gid: int) -> None:
        try:
            result = self._build_generation(slot_id, gid)
        except BaseException as exc:  # a failed build quarantines this slot, never the broker
            detail = f"{type(exc).__name__}: {exc}"
            with self._state_lock:
                rec = self._incarnations["slots"].get(slot_id)
                if isinstance(rec, dict) and rec.get("gid") == gid:
                    rec["state"] = "quarantined"
                    rec["reason"] = detail[:400]
                    self._persist_incarnations()
                self._journal({"kind": "outcome", "op": "revoke_generation", "slot_id": slot_id,
                               "gid": gid, "result": "quarantined", "error": detail[:400]})
                self._builds.pop(slot_id, None)
            return
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            if isinstance(rec, dict) and rec.get("gid") == gid:
                rec["gen_complete"] = gid
                rec["state"] = "free"
                rec.pop("reason", None)
                self._persist_incarnations()
            self._journal({"kind": "outcome", "op": "revoke_generation", "slot_id": slot_id,
                           "gid": gid, "result": "complete", "summary": result["summary"],
                           "quarantine": result["quarantine"]})
            self.last_build[slot_id] = result
            self._builds.pop(slot_id, None)

    # ── the generation build (worker thread): fresh generation, quarantined history ──

    def _build_generation(self, slot_id: str, gid: int) -> Dict[str, Any]:
        """Give ``slot_id`` a fresh, empty live generation under ``gid`` and retire the former one.

        Fresh-generation isolation: the content of a former
        ownership incarnation is never copied or promoted into its successor's live generation.

        1. Structural revocation: the slot directory, its roots and runtime_dir's x11/run keep
           their inodes (record pins and granted descriptors bind them) and are re-gowned to
           ``gid``. From then on no former credential can add a name to any of them.
        2. Retirement: every name directly below a structural directory is renamed - the same
           inode, never a copy - into this generation's broker-only quarantine directory.
           A descriptor, writable mapping, directory handle or external link its former owner
           kept, in whatever process, now names an inode of the quarantine.
        3. Freshness: every structural directory is listed again and must hold nothing (and
           carry no ``user.*`` attribute a former holder set on it) before the retirement is
           made durable.
        4. Seal: the quarantined tree is frozen top-down (each directory owned by the broker, the
           slot's quarantine group, 0700, the owner and mode it had recorded on it), so no
           retained directory handle can add, remove or rename a quarantined name, and every
           other inode the former incarnation owned is re-owned to the broker and the slot's
           quarantine group (``chown`` by name: never opened, read or copied). The kernel then
           charges every byte a kept handle writes to that group and refuses it at the group's
           hard limit; the tree is charged to the slot's quarantine budget too.

        The generation is complete - and a holder can be bound - only after all four. A crash
        anywhere resumes into the same quarantine directory, which the durable record names;
        nothing is deleted on any path. A retained descriptor or mapping can still change the
        BYTES of a quarantined file within that limit: the quarantine is untrusted by contract."""
        with self._state_lock:
            rec = dict(self._incarnations["slots"].get(slot_id) or {})
        from_gid = rec.get("from_gid")
        qname = f"{slot_id}-g{from_gid if isinstance(from_gid, int) else 0}-{rec['token']}"
        result: Dict[str, Any] = {"slot_id": slot_id, "gid": gid, "from_gid": from_gid,
                                  "cause": rec.get("cause", ""), "quarantine": None, "summary": {}}
        if self._stat_at(self._fds["pool"], slot_id) is None:
            result["summary"] = {"absent": True}
            return result
        qgid = self._quarantine_gid()
        slot_fd = self._slot_fd(slot_id)
        structural: List[Tuple[str, int, frozenset]] = []
        strays: List[str] = []
        try:
            self._regown_structure(slot_fd, gid, structural, strays)
            # Nothing is retired into a slot whose quarantine group is not provisioned with
            # kernel limits: the build fails, the slot stays revoked and admits nobody.
            slot_qgid = self._quarantine_group(slot_id)
            retired = self._retire_live_names(slot_id, slot_fd, structural, strays, qname, qgid, slot_qgid)
            attributes = self._retire_structural_attributes(slot_fd, structural, qname, qgid)
            self._require_fresh(slot_fd, structural)
            for _label, sfd, _skip in structural:
                os.fsync(sfd)
            os.fsync(slot_fd)
        finally:
            for _label, sfd, _skip in structural:
                os.close(sfd)
            os.close(slot_fd)
        sealed = self._seal_quarantine(slot_id, qname, qgid, slot_qgid, rec, gid)
        self._require_store_reserve()
        result["quarantine"] = None if sealed is None else f"{JOURNAL_DIRNAME}/{QUARANTINE_DIRNAME}/{qname}"
        result["summary"] = {"retired_names": retired, "structural_attributes": attributes,
                             **({} if sealed is None else sealed["totals"])}
        return result

    def _private_subdir(self, parent_fd: int, name: str, qgid: int, *, create: bool = True) -> Optional[int]:
        """A broker-private directory below ``parent_fd`` (owner the broker, group the quarantine
        gid, 0700), created when asked; ``None`` when absent and not created."""
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=parent_fd)
                os.chown(name, self.store_uid, qgid, dir_fd=parent_fd, follow_symlinks=False)
            except FileExistsError:
                pass
        try:
            fd = _openat2(parent_fd, name, resolve=_RESOLVE_STRICT)
        except FileNotFoundError:
            return None
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.store_uid or stat.S_IMODE(st.st_mode) != 0o700:
            os.close(fd)
            raise StoreError(E_GEOMETRY, f"the broker work directory {name} is not broker-private")
        return fd

    def _broker_dir(self, name: str, qgid: int, *, create: bool = True) -> Optional[int]:
        """A broker-private work directory under the journal directory."""
        return self._private_subdir(self._fds["journal"], name, qgid, create=create)

    def _quarantine_dir(self, qname: str, qgid: int, *, create: bool) -> Optional[int]:
        """One retired generation's directory in the quarantine, or ``None`` when absent."""
        qroot = self._broker_dir(QUARANTINE_DIRNAME, qgid, create=create)
        if qroot is None:
            return None
        try:
            return self._private_subdir(qroot, qname, qgid, create=create)
        finally:
            os.close(qroot)

    def _freeze_directory(self, pfd: int, name: str, st: os.stat_result, slot_qgid: int,
                          origins: "_Origins", path: str) -> Optional[Dict[str, Any]]:
        """Take one directory from its former owner: owner the broker, group the slot's quarantine
        group, mode 0700, after the owner, group and mode it was found with are in the origins
        record.

        From then on nobody but the broker can add, remove or rename a name in it, whatever
        handle a former owner kept, and its blocks are charged to the slot's quarantine group.
        Idempotent by the record: a resumed seal neither records a directory twice nor leaves
        one it had recorded open. Returns the record (``None`` for one recorded beyond the few
        the walk keeps in memory)."""
        record = origins.first.get(st.st_ino)
        if st.st_ino not in origins.seen:
            # Already the broker's with no record: only a store that lost the record's tail
            # (power loss) shows this, and the record then says the origin is unknown.
            record = origins.record(path, st,
                                    interrupted=(st.st_uid == self.store_uid and st.st_gid == slot_qgid))
        if st.st_uid != self.store_uid or st.st_gid != slot_qgid:
            os.chown(name, self.store_uid, slot_qgid, dir_fd=pfd, follow_symlinks=False)
        opath = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
        try:
            held = os.fstat(opath)
            if (held.st_dev, held.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISDIR(held.st_mode):
                raise StoreError(E_IO, f"{name} changed inside a frozen directory")
            if stat.S_IMODE(held.st_mode) != 0o700:
                os.chmod(f"/proc/self/fd/{opath}", 0o700)
        finally:
            os.close(opath)
        return record

    def _retire_live_names(self, slot_id: str, slot_fd: int, structural: List[Tuple[str, int, frozenset]],
                           strays: List[str], qname: str, qgid: int, slot_qgid: int) -> int:
        """Rename every name below the slot's structural directories into its quarantine.

        Only names move, within the store filesystem: no content inode is opened, copied or
        read, so a lease, a FIFO or a hostile mode steers nothing (the seal re-owns the former
        incarnation's inodes afterwards, by name). A directory moves to a new parent only with
        write permission on itself, so each one directly below a structural directory is
        frozen first; one owned by neither the owner principal nor the broker is not taken,
        and fails this slot closed."""
        sources: List[Tuple[str, int, List[str]]] = []
        for label, sfd, skip in structural:
            names = [name for name in self._listdir(sfd) if name not in skip]
            if names:
                sources.append((label, sfd, names))
        if strays:
            sources.append(("@slot", slot_fd, list(strays)))
        if not sources:
            return 0
        where = f"{JOURNAL_DIRNAME}/{QUARANTINE_DIRNAME}/{qname}"
        self._journal({"kind": "intent", "op": "retire_generation", "slot_id": slot_id, "where": where,
                       "names": sum(len(names) for _label, _fd, names in sources)})
        qfd = self._quarantine_dir(qname, qgid, create=True)
        assert qfd is not None
        moved = 0
        origins: Optional[_Origins] = None
        try:
            content = self._private_subdir(qfd, QUARANTINE_CONTENT, qgid)
            assert content is not None
            try:
                for label, sfd, names in sources:
                    # A root's directory name never holds "@" (``_SAFE_COMPONENT``).
                    stored = label.replace("/", "@")
                    dest = self._private_subdir(content, stored, qgid)
                    assert dest is not None
                    try:
                        for name in names:
                            st = os.stat(name, dir_fd=sfd, follow_symlinks=False)
                            if stat.S_ISDIR(st.st_mode):
                                if st.st_uid not in (self.owner_uid, self.store_uid):
                                    raise StoreError(
                                        E_IO, f"{label}/{name} is a directory of uid {st.st_uid}: it is "
                                        "neither taken nor moved, so the slot gets no fresh generation")
                                if origins is None:
                                    origins = _Origins(qfd)
                                self._freeze_directory(sfd, name, st, slot_qgid, origins, f"{stored}/{name}")
                            _renameat2(sfd, name, dest, name, _RENAME_NOREPLACE)
                            moved += 1
                        os.fsync(dest)
                    finally:
                        os.close(dest)
                os.fsync(content)
            finally:
                os.close(content)
                if origins is not None:
                    origins.close()
            os.fsync(qfd)
        finally:
            os.close(qfd)
        return moved

    def _retire_structural_attributes(self, slot_fd: int, structural: List[Tuple[str, int, frozenset]],
                                      qname: str, qgid: int) -> int:
        """Move every ``user.*`` attribute off the structural directories into the quarantine.

        A structural directory outlives its generation, and a holder could write such an
        attribute on it through its group. Each value is recorded durably beside the retired
        names before it is removed, so it neither reaches the successor nor is discarded."""
        found: Dict[str, Dict[str, str]] = {}
        for label, fd in [("@slot", slot_fd)] + [(label, sfd) for label, sfd, _skip in structural]:
            for name in _user_attributes(fd):
                found.setdefault(label, {})[name] = os.getxattr(fd, name).hex()
        if not found:
            return 0
        qfd = self._quarantine_dir(qname, qgid, create=True)
        assert qfd is not None
        try:
            kept: Dict[str, Any] = {}
            try:
                kept = json.loads(self._read_small(qfd, "STRUCTURAL_XATTRS.json"))
            except (FileNotFoundError, ValueError):
                pass
            for label, values in found.items():
                kept.setdefault(label, {}).update(values)
            self._write_atomic(qfd, "STRUCTURAL_XATTRS.json", json.dumps(kept, sort_keys=True).encode("utf-8"))
        finally:
            os.close(qfd)
        by_label = {"@slot": slot_fd, **{label: sfd for label, sfd, _skip in structural}}
        for label, values in found.items():
            for name in values:
                os.removexattr(by_label[label], name)
        return sum(len(values) for values in found.values())

    def _require_fresh(self, slot_fd: int, structural: List[Tuple[str, int, frozenset]]) -> None:
        """Refuse unless the live generation is empty: nothing below any structural directory,
        nothing in the slot directory but its roots, no ``user.*`` attribute on any of them."""
        roots = set()
        for label, sfd, skip in structural:
            if "/" not in label:
                roots.add(label)
            left = [name for name in self._listdir(sfd) if name not in skip]
            if left:
                raise StoreError(E_IO, f"{label} still holds {len(left)} name(s) after its retirement "
                                 f"({left[:5]}); the generation is not fresh")
            if _user_attributes(sfd):
                raise StoreError(E_IO, f"{label} still carries a former holder's attribute")
        extra = [name for name in self._listdir(slot_fd) if name not in roots]
        if extra:
            raise StoreError(E_IO, f"the slot directory still holds {extra[:5]} beside its roots")
        if _user_attributes(slot_fd):
            raise StoreError(E_IO, "the slot directory still carries a former holder's attribute")

    @staticmethod
    def _read_small(dir_fd: int, name: str) -> bytes:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            if os.fstat(fd).st_size > MAX_MESSAGE_BYTES:
                raise ValueError(f"{name} is not a bounded record")
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    return raw
                raw += chunk
        finally:
            os.close(fd)

    @staticmethod
    def _write_atomic(dir_fd: int, name: str, payload: bytes) -> None:
        staged = name + ".tmp"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=dir_fd)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(staged, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)

    def _seal_quarantine(self, slot_id: str, qname: str, qgid: int, slot_qgid: int, rec: Dict[str, Any],
                         gid: int) -> Optional[Dict[str, Any]]:
        """Freeze, re-own and count one retired generation, write its manifest and charge the
        slot's quarantine budget; ``None`` when the generation retired nothing (no directory is
        kept).

        Over budget, the manifest is still written - the content is sealed and stays - and the
        build fails: the slot is refused until a separately authorized disposition."""
        qfd = self._quarantine_dir(qname, qgid, create=False)
        if qfd is None:
            return None
        try:
            content = self._private_subdir(qfd, QUARANTINE_CONTENT, qgid, create=False)
            prior = self._quarantine_usage_of(slot_id, qgid, exclude=qname)
            walked: Dict[str, Any] = {"totals": {"entries": 0, "directories": 0, "regular_bytes": 0,
                                                 "unfrozen": 0, "reowned": 0, "foreign": 0},
                                      "unfrozen": [], "top_level": []}
            if content is not None:
                origins = _Origins(qfd)
                try:
                    walked = self._freeze_tree(content, slot_qgid,
                                               self.max_quarantine_entries - prior["entries"], origins)
                finally:
                    origins.close()
                    os.close(content)
            totals = walked["totals"]
            try:
                kernel: Dict[str, Any] = {"gid": slot_qgid, **self._quarantine_usage_kernel(slot_qgid)}
            except StoreError as exc:
                kernel = {"gid": slot_qgid, "error": exc.detail[:200]}
            manifest = {
                "schema": QUARANTINE_SCHEMA, "trust": QUARANTINE_TRUST, "slot_id": slot_id,
                "from_gid": rec.get("from_gid"), "gid": gid, "token": rec.get("token"),
                "cause": rec.get("cause"), "begun": rec.get("begun"), "sealed": _utcnow(),
                "content": QUARANTINE_CONTENT, "origins": QUARANTINE_ORIGINS, "totals": totals,
                "unfrozen": walked["unfrozen"], "top_level": walked["top_level"],
                "structural_attributes": self._stat_at(qfd, "STRUCTURAL_XATTRS.json") is not None,
                "quarantine_group": kernel,
            }
            self._write_atomic(qfd, QUARANTINE_MANIFEST, json.dumps(manifest, sort_keys=True).encode("utf-8"))
        finally:
            os.close(qfd)
        with self._state_lock:
            self._quarantine_usage[qname] = {"slot_id": slot_id, "entries": totals["entries"],
                                             "bytes": totals["regular_bytes"]}
        self._journal({"kind": "outcome", "op": "retire_generation", "slot_id": slot_id, "gid": gid,
                       "where": f"{JOURNAL_DIRNAME}/{QUARANTINE_DIRNAME}/{qname}", "totals": totals})
        entries = prior["entries"] + totals["entries"]
        size = prior["bytes"] + totals["regular_bytes"]
        if entries > self.max_quarantine_entries or size > self.max_quarantine_bytes:
            raise StoreError(
                E_SIZE, f"slot {slot_id}'s quarantine is over budget ({entries} names of "
                f"{self.max_quarantine_entries}, {size} bytes of {self.max_quarantine_bytes}): its retired "
                "content is kept and no holder is admitted until a separately authorized disposition")
        return {"totals": totals}

    def _freeze_tree(self, top_fd: int, slot_qgid: int, allowance: int, origins: "_Origins") -> Dict[str, Any]:
        """Freeze every directory of one quarantined tree, top-down, re-own the former
        incarnation's other inodes, and count it.

        A directory is frozen before it is listed, so its listing is final: a name can enter
        or leave it only through a directory that is not frozen yet, and every such directory
        is listed after its own freeze. ``top_fd`` and its children are the broker's own
        (the content directory and one directory per structural label). A directory of a
        foreign uid is counted, never taken and never descended; an inode of a foreign uid is
        counted and never re-owned. Refuses past ``allowance`` names or
        ``MAX_QUARANTINE_DEPTH`` levels: the walk itself is bounded."""
        totals = {"entries": 0, "directories": 0, "regular_bytes": 0, "unfrozen": 0, "reowned": 0, "foreign": 0}
        unfrozen: List[str] = []
        top_level: List[Dict[str, Any]] = []
        linked: set = set()
        classified: set = set()  # non-directory inodes this walk has re-owned or counted
        pending: List[Tuple[str, ...]] = [()]
        while pending:
            route = pending.pop()
            dfd = os.dup(top_fd)
            try:
                for component in route:
                    child = _openat2(dfd, component, resolve=_RESOLVE_STRICT)
                    os.close(dfd)
                    dfd = child
                for name in self._listdir(dfd):
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    is_dir = stat.S_ISDIR(st.st_mode)
                    if not route:
                        if is_dir:
                            pending.append((name,))
                        continue
                    totals["entries"] += 1
                    if totals["entries"] > allowance:
                        raise StoreError(E_SIZE, "the retired generation exceeds the slot's quarantine entry "
                                         f"budget ({max(allowance, 0)} names were left of "
                                         f"{self.max_quarantine_entries})")
                    origin: Optional[Dict[str, Any]] = None
                    if stat.S_ISREG(st.st_mode):
                        key = (st.st_dev, st.st_ino)
                        if st.st_nlink == 1 or key not in linked:
                            totals["regular_bytes"] += st.st_blocks * 512
                            if st.st_nlink > 1 and len(linked) < 65536:
                                linked.add(key)
                    elif is_dir:
                        totals["directories"] += 1
                        if st.st_uid not in (self.owner_uid, self.store_uid):
                            totals["unfrozen"] += 1
                            if len(unfrozen) < 20:
                                unfrozen.append("/".join(route + (name,)))
                        elif len(route) >= MAX_QUARANTINE_DEPTH:
                            raise StoreError(E_SIZE, f"the retired generation is deeper than {MAX_QUARANTINE_DEPTH}")
                        else:
                            origin = self._freeze_directory(dfd, name, st, slot_qgid, origins,
                                                            "/".join(route + (name,)))
                            pending.append(route + (name,))
                    if not is_dir and st.st_ino not in classified:
                        classified.add(st.st_ino)
                        path = "/".join(route + (name,))
                        ours = st.st_uid == self.store_uid and st.st_gid == slot_qgid
                        if st.st_uid == self.owner_uid:
                            origin = self._reown(dfd, name, st, slot_qgid, origins, path)
                            ours = True
                        elif ours and st.st_ino not in origins.seen:
                            # Re-owned before with its record lost (power loss): origin unknown.
                            origin = origins.record(path, st, interrupted=True, inode=True)
                        totals["reowned" if ours else "foreign"] += 1
                    if len(route) == 1 and len(top_level) < 200:
                        top_level.append({
                            "path": f"{route[0]}/{name}", "type": stat.S_IFMT(st.st_mode), "ino": st.st_ino,
                            "size": st.st_size, "nlink": st.st_nlink,
                            **({"origin": origin} if origin is not None else
                               {"uid": st.st_uid, "gid": st.st_gid, "mode": oct(stat.S_IMODE(st.st_mode))})})
            finally:
                os.close(dfd)
        return {"totals": totals, "unfrozen": unfrozen, "top_level": top_level}

    def _reown(self, dfd: int, name: str, st: os.stat_result, slot_qgid: int,
               origins: "_Origins", path: str) -> Optional[Dict[str, Any]]:
        """Re-own one retired inode of the former incarnation to the broker and the slot's
        quarantine group, after its origin is recorded.

        ``chown`` by name, no-follow, in a frozen broker directory: the inode is never opened
        or read, so a lease, a FIFO or a hostile mode steers nothing; the kernel clears its
        set-id bits and file capability (the record keeps them). The store is a filesystem of
        its own (``_store_capacity``), so every other name the inode may have is a name of the
        store. With CAP_FOWNER the transfer is forced: neither a set-id bit nor a full group
        refuses it, so nothing the former incarnation owned stays in the owner's live quota,
        and the group's hard limit then refuses every further byte."""
        record = origins.first.get(st.st_ino)
        if st.st_ino not in origins.seen:
            record = origins.record(path, st, interrupted=False, inode=True,
                                    fcap=_file_capability(dfd, name))
        os.chown(name, self.store_uid, slot_qgid, dir_fd=dfd, follow_symlinks=False)
        return record

    def _quarantine_usage_of(self, slot_id: str, qgid: int, *, exclude: str) -> Dict[str, int]:
        """What the slot's sealed retired generations hold (``exclude`` is the one being
        sealed). Read from their manifests once, then kept current by each seal; a manifest of
        the older item-list form is charged by its items. Disposition is not the broker's: a
        directory removed under a separate authorization is seen at the next start."""
        with self._state_lock:
            scanned = self._quarantine_scanned
        if not scanned:
            usage: Dict[str, Dict[str, Any]] = {}
            qroot = self._broker_dir(QUARANTINE_DIRNAME, qgid, create=False)
            if qroot is not None:
                try:
                    for name in self._listdir(qroot):
                        try:
                            sub = _openat2(qroot, name, resolve=_RESOLVE_STRICT)
                        except OSError:
                            continue
                        try:
                            manifest = json.loads(self._read_small(sub, QUARANTINE_MANIFEST))
                        except (OSError, ValueError):
                            continue
                        finally:
                            os.close(sub)
                        if not isinstance(manifest, dict) or not isinstance(manifest.get("slot_id"), str):
                            continue
                        totals = manifest.get("totals")
                        items = manifest.get("items")
                        if isinstance(totals, dict):
                            entries, size = int(totals.get("entries", 0)), int(totals.get("regular_bytes", 0))
                        elif isinstance(items, list):
                            entries = len(items)
                            size = sum(int(item.get("size", 0)) for item in items
                                       if isinstance(item, dict) and item.get("type") == stat.S_IFREG)
                        else:
                            continue
                        usage[name] = {"slot_id": manifest["slot_id"], "entries": entries, "bytes": size}
                finally:
                    os.close(qroot)
            with self._state_lock:
                for name, charged in usage.items():
                    self._quarantine_usage.setdefault(name, charged)
                self._quarantine_scanned = True
        with self._state_lock:
            mine = [charged for name, charged in self._quarantine_usage.items()
                    if name != exclude and charged["slot_id"] == slot_id]
        return {"generations": len(mine), "entries": sum(charged["entries"] for charged in mine),
                "bytes": sum(charged["bytes"] for charged in mine)}

    def _store_reserve_problem(self) -> Optional[str]:
        vfs = os.fstatvfs(self._fds["journal"])
        free = vfs.f_bavail * vfs.f_frsize
        if free < self.min_free_bytes:
            return f"the store filesystem has {free} bytes free, below its {self.min_free_bytes} byte reserve"
        return None

    def _require_store_reserve(self) -> None:
        """Refuse to complete a generation while the store filesystem is below its reserve."""
        problem = self._store_reserve_problem()
        if problem is not None:
            raise StoreError(E_SIZE, f"{problem}: no generation is completed and nothing is deleted to make room")

    def _quarantine_group(self, slot_id: str) -> int:
        """The slot's quarantine group ``vtcu-q-<slot_id>``: the broker re-owns the slot's retired
        content to it, and its kernel limits are the slot's quarantine ceiling.

        Provisioned in the cell with block and inode hard limits, held by no account, namespace
        or subordinate gid range (the root-side ``--verify-capacity`` gate proves those at every
        broker start); the broker is a member, which is what lets it read the group's usage. An
        absent group, or one whose kernel limits cannot be read or are unset, fails closed."""
        name = QUARANTINE_GROUP_PREFIX + slot_id
        try:
            gid = grp.getgrnam(name).gr_gid
        except KeyError:
            raise StoreError(E_GEOMETRY, f"the quarantine group {name} is not provisioned") from None
        usage = self._quarantine_usage_kernel(gid)
        if usage["bytes_limit"] <= 0 or usage["inodes_limit"] <= 0:
            raise StoreError(E_GEOMETRY, f"the quarantine group {name} has no kernel block and inode limit: "
                             "nothing would bound what its retired content grows to")
        return gid

    def _quarantine_usage_kernel(self, gid: int) -> Dict[str, int]:
        try:
            return _quota_usage(self._fds["store"], _GRPQUOTA, gid)
        except OSError as exc:
            raise StoreError(E_GEOMETRY, f"the kernel accounting of quarantine group {gid} cannot be read: "
                             f"{exc}", errno_=exc.errno) from exc

    def _quarantine_headroom(self, slot_id: str) -> Dict[str, Any]:
        """The slot's quarantine group as the kernel accounts it, and whether it admits a holder:
        at least 1/``QUARANTINE_HEADROOM_DIVISOR`` of each limit (and the minimums) still free.
        Usage above the limit is possible after a forced re-own; it admits nobody."""
        gid = self._quarantine_group(slot_id)
        usage = self._quarantine_usage_kernel(gid)
        free_bytes = usage["bytes_limit"] - usage["bytes_used"]
        free_inodes = usage["inodes_limit"] - usage["inodes_used"]
        need_bytes = max(MIN_QUARANTINE_HEADROOM_BYTES, usage["bytes_limit"] // QUARANTINE_HEADROOM_DIVISOR)
        need_inodes = max(MIN_QUARANTINE_HEADROOM_INODES, usage["inodes_limit"] // QUARANTINE_HEADROOM_DIVISOR)
        return {"gid": gid, **usage, "headroom_bytes": need_bytes, "headroom_inodes": need_inodes,
                "admits": free_bytes >= need_bytes and free_inodes >= need_inodes}

    def _require_admission_capacity(self, slot_id: str) -> None:
        """Refuse to bind a holder to ``slot_id`` while its quarantine group lacks headroom or the
        store is below its reserve (``slot_quarantined``; nothing is deleted to make room).

        One journal record per refusal episode and cause, not per refusal: the credential
        helper repeats a refused attestation every 100 ms for 25 s, and a former holder can
        change the usage a refusal reports whenever it likes (by writing through a kept
        descriptor), so neither may grow the broker's journal, which no quota charges."""
        room = self._quarantine_headroom(slot_id)
        cause: Optional[str] = None
        problem = ""
        if not room["admits"]:
            cause = "quarantine_headroom"
            problem = (f"slot {slot_id}'s quarantine group is at its kernel limit ({room['bytes_used']} of "
                       f"{room['bytes_limit']} bytes, {room['inodes_used']} of {room['inodes_limit']} inodes; a "
                       f"holder needs {room['headroom_bytes']} bytes and {room['headroom_inodes']} inodes free): "
                       "nobody is admitted and nothing is deleted until capacity is restored under a separate "
                       "authorization")
        else:
            reserve = self._store_reserve_problem()
            if reserve is not None:
                cause = "store_reserve"
                problem = f"{reserve}: nobody is admitted and nothing is deleted to make room"
        if cause is None:
            self._capacity_refused.pop(slot_id, None)
            return
        if self._capacity_refused.get(slot_id) != cause:
            self._capacity_refused[slot_id] = cause
            self._journal({"kind": "outcome", "op": "bind_generation", "slot_id": slot_id, "result": "refused",
                           "code": E_QUARANTINE, "cause": cause, "capacity": room, "detail": problem})
        raise StoreError(E_QUARANTINE, problem)

    def _quarantine_legacy_staging(self) -> Dict[str, Any]:
        """Move every generation-staging tree an older broker left into the quarantine.

        Such a tree holds copies of, and after an interrupted exchange the originals of, a
        former owner's content. It is neither completed nor reaped: it is renamed into the
        quarantine root as it is. What cannot be moved is reported and left."""
        moved: List[str] = []
        left: List[str] = []
        generations = self._broker_dir(GENERATIONS_DIRNAME, 0, create=False)
        parents = [self._fds["meta"]] if generations is None else [generations, self._fds["meta"]]
        qroot: Optional[int] = None
        try:
            for parent in parents:
                for name in self._listdir(parent):
                    if not name.startswith(ROT_STAGE_PREFIX):
                        continue
                    st = self._stat_at(parent, name)
                    if st is None or not stat.S_ISDIR(st.st_mode) or st.st_uid != self.store_uid:
                        continue
                    try:
                        if qroot is None:
                            qroot = self._broker_dir(QUARANTINE_DIRNAME, self._quarantine_gid())
                        os.chmod(name, 0o700, dir_fd=parent)
                        _renameat2(parent, name, qroot, f"legacy-staging-{name}", _RENAME_NOREPLACE)
                        moved.append(f"legacy-staging-{name}")
                    except OSError as exc:
                        left.append(f"{name}: errno {exc.errno}")
        finally:
            if qroot is not None:
                os.close(qroot)
            if generations is not None:
                os.close(generations)
        return {"moved": moved, "left": left}

    def attest_credential(self, target_pid: int) -> Dict[str, Any]:
        """The complete-generation gids for the slots ``target_pid`` (or a descendant) holds.

        Bound to the kernel-attested flock holder. Every held slot must have a complete
        generation bound to that holder; one that is being built (or quarantined) refuses
        the whole attestation — a write-once map is never written with a partial or stale
        set. A slot with no live holder is attested nothing."""
        slots: List[str] = []
        gids: List[int] = []
        for slot_id, (dev, ino) in list(self._control_locks.items()):
            holder = _lock_holder_pid(dev, ino)
            if holder is None or not _is_ancestor(target_pid, holder):
                continue
            gids.append(self._bind_holder(slot_id, holder, _holder_starttime(holder)))
            slots.append(slot_id)
        order = sorted(range(len(slots)), key=lambda i: slots[i])
        return {"slots": [slots[i] for i in order],
                "credential_gids": [gids[i] for i in order]}

    def slot_credential_gid(self, slot_id: str) -> Dict[str, Any]:
        """Read-only: the slot's bound, complete generation gid, or ``None``.

        The gid is not a secret and grants nothing by itself: authority is the helper's
        attestation-gated mapping of it plus DAC on the content. ``None`` while the slot is
        free, revoking or quarantined, so no caller treats an incomplete generation as usable.
        """
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            if (not isinstance(rec, dict) or rec.get("state") != "assigned"
                    or rec.get("gen_complete") != rec.get("gid")):
                return {"gid": None}
            return {"gid": rec["gid"]}

    def _slot_group(self, slot_id: str) -> int:
        """The per-slot content group: ``vtcu-<slot_id>``, provisioned in the cell.

        Content authority binds to this group, not the shared owner group: the
        legitimate worker carries it as its host primary gid (subgid mapping),
        while hostile host T3 (uid 1000, group vtcu only) is not a member and
        meets ``other=0`` on every content root. An absent group is fail-closed;
        the broker never falls back to the shared group grant.
        """
        name = "vtcu-" + slot_id
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            raise StoreError(E_GEOMETRY, f"the per-slot content group {name} is not provisioned") from None

    def _content_gid(self, slot_id: str) -> int:
        """The gid new content roots carry: the slot's generation gid. A slot that has no
        generation yet gets a fresh, complete one (it is being created empty) before any
        root exists; the broker never falls back to the shared owner group. A slot whose
        quarantine group is not provisioned is never established: it could retire nothing."""
        self._slot_group(slot_id)  # the per-slot group must still be provisioned
        self._quarantine_group(slot_id)
        with self._state_lock:
            rec = self._incarnations["slots"].get(slot_id)
            if isinstance(rec, dict) and isinstance(rec.get("gid"), int):
                return rec["gid"]
            gid = self._alloc_gid()
            self._incarnations["slots"][slot_id] = {
                "gid": gid, "gen_complete": gid, "holder_pid": None, "holder_start": None, "state": "free"}
            self._persist_incarnations()
            self._journal({"kind": "outcome", "op": "first_generation", "slot_id": slot_id, "gid": gid})
            return gid

    def establish_slot(self, slot_id: str, declaration: Dict[str, Any], *, create: bool,
                       peer_pid: int) -> Dict[str, Any]:
        """Build the slot skeleton in meta staging; the slot name is published separately.

        Idempotent for an existing slot whose record matches the declaration.
        The staging inode becomes the slot inode (RENAME_NOREPLACE), so the
        lifetime lock file is named after it before publication.
        """
        if declaration.get("pool_root") != self.pool_spelling:
            raise StoreError(E_NAME, "the declaration's pool is not this broker's store pool")
        roots = declaration.get("roots")
        if not isinstance(roots, list) or not roots:
            raise StoreError(E_PROTOCOL, "the declaration names no roots")
        seen: set[str] = set()
        for root in roots:
            if not isinstance(root, dict):
                raise StoreError(E_PROTOCOL, "a declared root is not an object")
            _safe_component(root.get("name"), what="a root key")
            _safe_component(root.get("dirname"), what="a root directory name")
            if root["dirname"] in seen:
                raise StoreError(E_NAME, "two declared roots share one directory name")
            seen.add(root["dirname"])
        runtime = next((r for r in roots if r.get("name") == "runtime_dir"), None)
        key = self._key_for(slot_id)
        existing = self._stat_at(self._fds["pool"], slot_id)
        if existing is not None:
            if not stat.S_ISDIR(existing.st_mode):
                raise StoreError(E_SLOT_CONFLICT, f"the slot name {slot_id} is not a directory")
            record = self._read_record(key)
            if record is None:
                raise StoreError(E_SLOT_CONFLICT, f"slot {slot_id} exists without an identity record; it is not adopted")
            if (record.get("slot_id") != slot_id or record.get("pool_root") != self.pool_spelling
                    or record.get("slot_root") != f"{self.pool_spelling}/{slot_id}"):
                raise StoreError(E_SLOT_CONFLICT, f"the identity record of {slot_id} does not match the declaration")
            slot_fd = self._slot_fd(slot_id)
            try:
                self._verify_record_pins(record, slot_fd)
                st = os.fstat(slot_fd)
                return {"created": False, "staged": False, "identity": [st.st_dev, st.st_ino], "record": record}
            finally:
                os.close(slot_fd)
        if not create:
            raise StoreError(E_SLOT_UNKNOWN, f"slot {slot_id} does not exist and creation was not allowed")
        self._require_control_holder(key, peer_pid)
        stage_name = f"{STAGE_PREFIX}{key[len('slot-'):]}-{secrets.token_hex(16)}"
        token = f"establish:{stage_name}"
        assert self.journal is not None
        self.journal.append({"kind": "intent", "token": token, "op": "establish", "slot_id": slot_id})
        stage_fd = -1
        root_fds: Dict[str, int] = {}
        try:
            os.mkdir(stage_name, 0o700, dir_fd=self._fds["meta"])
            os.chmod(stage_name, 0o700, dir_fd=self._fds["meta"])
            stage_fd = os.open(stage_name, _DIR_FLAGS, dir_fd=self._fds["meta"])
            stage_st = os.fstat(stage_fd)
            if stage_st.st_dev != self._dev:
                raise StoreError(E_GEOMETRY, "the staging directory is not on the store filesystem")
            root_identities: Dict[str, List[int]] = {}
            slot_gid = self._content_gid(slot_id)
            for root in roots:
                # runtime_dir is a protected parent (group search/read, no
                # write) so the x11 and run names below it are immutable to every
                # principal but the broker. Every root carries the per-slot
                # content group, not the shared owner group.
                mode = 0o750 if root["name"] == "runtime_dir" else 0o770
                os.mkdir(root["dirname"], mode, dir_fd=stage_fd)
                os.chmod(root["dirname"], mode, dir_fd=stage_fd)
                os.chown(root["dirname"], self.store_uid, slot_gid, dir_fd=stage_fd)
                rfd = os.open(root["dirname"], _DIR_FLAGS, dir_fd=stage_fd)
                root_fds[root["name"]] = rfd
                rst = os.fstat(rfd)
                root_identities[root["name"]] = [rst.st_dev, rst.st_ino]
            x11_identity: Optional[List[int]] = None
            if runtime is not None:
                runtime_fd = root_fds["runtime_dir"]
                # The separately authorized writable child (run) holds the
                # Xauthority, session-bus and XDG_RUNTIME_DIR; x11 holds the X
                # socket. Both names are protected by the 0750 runtime_dir parent.
                for child in ("run", "x11"):
                    os.mkdir(child, 0o770, dir_fd=runtime_fd)
                    os.chmod(child, 0o770, dir_fd=runtime_fd)
                    os.chown(child, self.store_uid, slot_gid, dir_fd=runtime_fd)
                xfd = os.open("x11", _DIR_FLAGS, dir_fd=runtime_fd)
                try:
                    xst = os.fstat(xfd)
                    x11_identity = [xst.st_dev, xst.st_ino]
                finally:
                    os.close(xfd)
            lifetime_name = f"inode-{stage_st.st_dev}-{stage_st.st_ino}.lock"
            try:
                lfd = os.open(lifetime_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o640, dir_fd=self._fds["meta"])
                os.close(lfd)
            except FileExistsError:
                lst = self._stat_at(self._fds["meta"], lifetime_name)
                if lst is None or not stat.S_ISREG(lst.st_mode):
                    raise StoreError(E_SLOT_CONFLICT, f"the lifetime lock name {lifetime_name} is not a regular file")
            self.journal.append({"kind": "intent", "token": token, "op": "establish",
                                 "slot_id": slot_id, "staging_identity": [stage_st.st_dev, stage_st.st_ino]})
            return {"created": True, "staged": True, "stage_name": stage_name,
                    "staging_identity": [stage_st.st_dev, stage_st.st_ino],
                    "root_identities": root_identities, "x11_identity": x11_identity,
                    "lifetime_name": lifetime_name}
        except BaseException as failure:
            for rfd in root_fds.values():
                os.close(rfd)
            if stage_fd >= 0:
                os.close(stage_fd)
            self._reap_empty_tree(self._fds["meta"], stage_name)
            self.journal.append({"kind": "outcome", "token": token, "op": "establish",
                                 "result": "failed", "error": str(failure)})
            raise

    def _read_record(self, key: str) -> Optional[Dict[str, Any]]:
        name = key + RECORD_SUFFIX
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._fds["meta"])
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MESSAGE_BYTES:
                raise StoreError(E_SLOT_CONFLICT, f"the identity record {name} is not a bounded regular file")
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise StoreError(E_SLOT_CONFLICT, f"the identity record {name} is unreadable: {exc}") from exc
        if not isinstance(record, dict):
            raise StoreError(E_SLOT_CONFLICT, f"the identity record {name} is not an object")
        return record

    def _verify_record_pins(self, record: Dict[str, Any], slot_fd: int) -> None:
        paths = record.get("paths")
        if not isinstance(paths, list) or not paths:
            raise StoreError(E_SLOT_CONFLICT, "the identity record pins no path")
        slot_basename = os.path.basename(str(record.get("slot_root", "")))
        by_name: Dict[str, Dict[str, Any]] = {}
        for pin in paths:
            if not isinstance(pin, dict) or pin.get("kind") != "dir":
                raise StoreError(E_SLOT_CONFLICT, "the identity record holds a non-directory pin")
            name = pin.get("name")
            if not isinstance(name, str) or name in by_name:
                raise StoreError(E_SLOT_CONFLICT, "the identity record pins one name twice")
            by_name[name] = pin
        runtime_pin = by_name.get("runtime_dir")
        runtime_dirname = None
        if runtime_pin is not None and isinstance(runtime_pin.get("path"), str):
            runtime_dirname = os.path.basename(runtime_pin["path"])
        for name, pin in by_name.items():
            if name == "@pool":
                fd = os.open(".", _DIR_FLAGS, dir_fd=self._fds["pool"])
            elif name == "@slot":
                fd = os.open(".", _DIR_FLAGS, dir_fd=slot_fd)
            elif name == "@x11":
                if runtime_dirname is None:
                    raise StoreError(E_SLOT_CONFLICT, "the record pins x11 without its runtime root")
                runtime_fd = os.open(runtime_dirname, _DIR_FLAGS, dir_fd=slot_fd)
                try:
                    fd = os.open("x11", _DIR_FLAGS, dir_fd=runtime_fd)
                finally:
                    os.close(runtime_fd)
            else:
                # root pins resolve by their recorded path's basename, a direct
                # child of the slot and nothing deeper.
                path = pin.get("path")
                if not isinstance(path, str) or not path.startswith(f"{self.pool_spelling}/"):
                    raise StoreError(E_SLOT_CONFLICT, f"pin {name} is not spelled inside the store pool")
                rel = path[len(self.pool_spelling) + 1:].split("/")
                if len(rel) != 2 or rel[0] != slot_basename or not _SAFE_COMPONENT.match(rel[1]):
                    raise StoreError(E_SLOT_CONFLICT, f"pin {name} is not a direct root of the slot")
                fd = os.open(rel[1], _DIR_FLAGS, dir_fd=slot_fd)
            try:
                st = os.fstat(fd)
                if [st.st_dev, st.st_ino] != [pin.get("st_dev"), pin.get("st_ino")]:
                    raise StoreError(E_SLOT_CONFLICT, f"pin {name} no longer names its recorded inode")
                if _fsid_of_fd(fd) != pin.get("fsid"):
                    raise StoreError(E_SLOT_CONFLICT, f"pin {name} is on another filesystem than recorded")
                generation = _inode_generation(fd)
                if pin.get("generation") is not None and generation != pin.get("generation"):
                    raise StoreError(E_SLOT_CONFLICT, f"pin {name} has another inode generation than recorded")
            finally:
                os.close(fd)

    # ── publication ─────────────────────────────────────────────────

    def publish(self, route_fd: int, route_path: str, leaf: str, expected: Optional[List[int]],
                memfd: int, *, peer_pid: int) -> Dict[str, Any]:
        """Copy a sealed unnamed inode into the route and give it its final name.

        The broker is the sole writer of these names: the identity comparison
        immediately before the rename races no other principal.  The journal
        records the intent before the first name exists and the outcome after
        the last; an interruption between them is a recorded uncertainty.
        """
        _safe_leaf(leaf)
        st = os.fstat(memfd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 0:
            raise StoreError(E_FD, "the handed descriptor is not an unnamed regular inode")
        if st.st_size > self.max_copy_bytes:
            raise StoreError(E_SIZE, f"the payload log exceeds the broker copy cap {self.max_copy_bytes}")
        try:
            seals = fcntl.fcntl(memfd, fcntl.F_GET_SEALS)
        except (OSError, AttributeError) as exc:
            raise StoreError(E_SEAL, f"the handed inode's seals cannot be read: {exc}") from exc
        if seals & _SEAL_ALL != _SEAL_ALL:
            raise StoreError(E_SEAL, f"the handed inode is not fully sealed (seals {seals:#x})")
        staging = LOG_STAGE_PREFIX + secrets.token_hex(16)
        token = f"publish:{route_path}:{staging}"
        effects: Dict[str, Any] = {"created": [], "surviving": [], "removed": [], "cleanup": []}
        assert self.journal is not None
        tmp_fd = os.open(".", os.O_RDWR | os.O_TMPFILE | os.O_CLOEXEC, 0o640, dir_fd=route_fd)
        os.fchmod(tmp_fd, 0o640)
        written_identity: Optional[List[int]] = None
        staged = False
        try:
            os.lseek(memfd, 0, os.SEEK_SET)
            remaining = st.st_size
            while remaining > 0:
                chunk = os.read(memfd, min(65536, remaining))
                if not chunk:
                    raise StoreError(E_IO, "the sealed inode shrank while it was copied")
                os.write(tmp_fd, chunk)
                remaining -= len(chunk)
            os.fsync(tmp_fd)
            tmp_st = os.fstat(tmp_fd)
            written_identity = [tmp_st.st_dev, tmp_st.st_ino]
            self.journal.append({
                "kind": "intent", "token": token, "op": "publish", "leaf": leaf,
                "expected": expected, "staging_identity": written_identity, "peer_pid": peer_pid,
            })
            _linkat_empty(tmp_fd, route_fd, staging)
            staged = True
            effects["surviving"].append({"kind": "staging_name", "path": f"{route_path}/{staging}",
                                         "identity": written_identity})
            final_st = self._stat_at(route_fd, leaf)
            if expected is None:
                if final_st is not None:
                    raise StoreError(E_OCCUPIED, f"{route_path}/{leaf} appeared before publication",
                                     effects=effects)
                _renameat2(route_fd, staging, route_fd, leaf, _RENAME_NOREPLACE)
            else:
                if final_st is None or [final_st.st_dev, final_st.st_ino] != expected:
                    raise StoreError(
                        E_IDENTITY,
                        f"{route_path}/{leaf} is not the expected object "
                        f"(observed {None if final_st is None else [final_st.st_dev, final_st.st_ino]}, "
                        f"expected {expected})",
                        effects=effects,
                    )
                _renameat2(route_fd, staging, route_fd, leaf, 0)
            published_st = os.stat(leaf, dir_fd=route_fd, follow_symlinks=False)
            published = [published_st.st_dev, published_st.st_ino]
            os.fsync(route_fd)
            effects["surviving"] = [{"kind": "final_name", "path": f"{route_path}/{leaf}",
                                     "identity": published}]
            self.journal.append({"kind": "outcome", "token": token, "op": "publish",
                                 "result": "published", "identity": published})
            return {"published": published, "verified_at": _utcnow(), "effects": effects}
        except StoreError as refused:
            self._cleanup_staging(route_fd, staging, written_identity, staged, effects)
            self.journal.append({"kind": "outcome", "token": token, "op": "publish",
                                 "result": "refused", "code": refused.code})
            raise StoreError(refused.code, refused.detail, errno_=refused.errno, effects=effects) from refused
        except OSError as exc:
            self._cleanup_staging(route_fd, staging, written_identity, staged, effects)
            self.journal.append({"kind": "outcome", "token": token, "op": "publish",
                                 "result": "io_error", "errno": exc.errno})
            raise StoreError(E_IO, f"publication failed: {exc}", errno_=exc.errno, effects=effects) from exc
        finally:
            os.close(tmp_fd)

    def _cleanup_staging(self, route_fd: int, staging: str, identity: Optional[List[int]],
                         staged: bool, effects: Dict[str, Any]) -> None:
        if not staged:
            return
        st = self._stat_at(route_fd, staging)
        entry = {"kind": "staging_name", "path": staging, "identity": identity}
        if st is None:
            effects["surviving"] = [e for e in effects["surviving"] if e.get("kind") != "staging_name"]
            effects["cleanup"].append({"uncertain": "absent_at_cleanup", "path": staging})
            return
        if identity is not None and [st.st_dev, st.st_ino] == identity:
            try:
                os.unlink(staging, dir_fd=route_fd)
                effects["surviving"] = [e for e in effects["surviving"] if e.get("kind") != "staging_name"]
                effects["removed"].append(entry)
                effects["cleanup"].append({"uncertain": "removed_unverified", "path": staging})
            except OSError as exc:
                effects["cleanup"].append({"uncertain": "cleanup_failed", "path": staging, "errno": exc.errno})
        else:
            effects["cleanup"].append({"uncertain": "cleanup_failed", "path": staging, "reason": "identity_mismatch"})

    def unlink_staging(self, route_fd: int, route_path: str, staging: str,
                       expected: List[int]) -> Dict[str, Any]:
        if (not staging.startswith(LOG_STAGE_PREFIX) or "/" in staging or "\0" in staging
                or staging in (".", "..")):
            raise StoreError(E_NAME, "only broker staging names may be unlinked here")
        st = self._stat_at(route_fd, staging)
        if st is None:
            return {"removed": False, "absent": True}
        if [st.st_dev, st.st_ino] != expected:
            raise StoreError(E_IDENTITY, f"{route_path}/{staging} is not the expected inode", errno_=errno.ESTALE)
        os.unlink(staging, dir_fd=route_fd)
        return {"removed": True, "absent": False, "identity": expected}

    # ── reset ───────────────────────────────────────────────────────

    def wipe_roots(self, slot_id: str, names: List[str], root_dirs: Dict[str, str],
                   *, preserve_x11: bool) -> Dict[str, Any]:
        """Remove everything inside the selected roots; root inodes survive.

        Content validation retained from the product's reset: no symlink is
        ever traversed, no mount is crossed, every descent and removal is
        identity-checked.  Contents remain hostile ground; the checks bound
        what a wipe can touch, they do not make contents trusted.
        """
        slot_fd = self._slot_fd(slot_id)
        errors: List[str] = []
        try:
            for name in names:
                dirname = root_dirs.get(name)
                if dirname is None:
                    errors.append(f"root {name} is not declared")
                    continue
                try:
                    fd = _openat2(slot_fd, dirname,
                                  resolve=_RESOLVE_NO_XDEV | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH)
                except OSError as exc:
                    errors.append(f"root {name} cannot be opened on the slot mount: {exc}")
                    continue
                try:
                    preserve = {"x11", "run"} if preserve_x11 and name == "runtime_dir" else set()
                    self._wipe_dir(slot_fd, fd, dirname, errors, preserve)
                finally:
                    os.close(fd)
        finally:
            os.close(slot_fd)
        return {"errors": errors}

    def _wipe_dir(self, root_fd: int, fd: int, label: str, errors: List[str],
                  preserve: Optional[set[str]] = None) -> None:
        try:
            entries = self._listdir(fd)
        except OSError as exc:
            errors.append(f"{label} cannot be listed: {exc}")
            return
        for entry in entries:
            st = self._stat_at(fd, entry)
            if st is None:
                continue
            try:
                if stat.S_ISDIR(st.st_mode):
                    try:
                        child = _openat2(fd, entry,
                                         resolve=_RESOLVE_NO_XDEV | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH)
                    except OSError as exc:
                        errors.append(f"{label}/{entry} cannot be descended: {exc}")
                        continue
                    try:
                        held = os.fstat(child)
                        if (st.st_dev, st.st_ino) != (held.st_dev, held.st_ino):
                            errors.append(f"{label}/{entry} changed before descent")
                            continue
                        before = len(errors)
                        self._wipe_dir(root_fd, child, f"{label}/{entry}", errors)
                        if len(errors) == before and (not preserve or entry not in preserve):
                            now = self._stat_at(fd, entry)
                            if now is not None and (now.st_dev, now.st_ino) == (held.st_dev, held.st_ino):
                                os.rmdir(entry, dir_fd=fd)
                            else:
                                errors.append(f"{label}/{entry} changed before removal")
                    finally:
                        os.close(child)
                else:
                    now = self._stat_at(fd, entry)
                    if now is not None and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino):
                        os.unlink(entry, dir_fd=fd)
                    elif now is not None:
                        errors.append(f"{label}/{entry} changed before removal")
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"{label}/{entry} cannot be removed: {exc}")

    def open_slot_grant(self, slot_id: str, roots: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Open the slot, its roots, x11 and run for the attested control holder.

        The owner has no per-slot content group: it cannot open the content
        roots by pathname. The broker — which owns them — hands the kernel-attested
        control-flock holder readable descriptors so the owner can pin, flock,
        prepare and mount its own slot. Where a record exists its pins are verified
        first; a freshly published slot is granted as created. The broker retains
        nothing (descriptor custody): the caller sends and closes these. A process
        that does not hold the slot's control flock never receives a descriptor.
        """
        key = self._key_for(slot_id)
        record = self._read_record(key)
        slot_fd = self._slot_fd(slot_id)
        fds: List[int] = [slot_fd]
        names: List[str] = ["@slot"]
        identities: Dict[str, List[int]] = {}
        try:
            if record is not None:
                self._verify_record_pins(record, slot_fd)
            st = os.fstat(slot_fd)
            identities["@slot"] = [st.st_dev, st.st_ino]
            runtime_fd: Optional[int] = None
            for root in roots:
                name = _safe_component(root.get("name"), what="a root key")
                dirname = _safe_component(root.get("dirname"), what="a root directory name")
                rfd = os.open(dirname, _DIR_FLAGS, dir_fd=slot_fd)
                fds.append(rfd)
                names.append(name)
                rst = os.fstat(rfd)
                identities[name] = [rst.st_dev, rst.st_ino]
                if name == "runtime_dir":
                    runtime_fd = rfd
            if runtime_fd is not None:
                for child, pin in (("x11", "@x11"), ("run", "@run")):
                    cfd = os.open(child, _DIR_FLAGS, dir_fd=runtime_fd)
                    fds.append(cfd)
                    names.append(pin)
                    cst = os.fstat(cfd)
                    identities[pin] = [cst.st_dev, cst.st_ino]
            return {"fds": fds, "names": names, "identities": identities}
        except BaseException:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise


class Broker:
    """The serialized event loop: enrollments, registrations, routes, operations."""

    def __init__(self, store: Store, socket_path: str) -> None:
        self.store = store
        self.socket_path = socket_path
        self._selector = selectors.DefaultSelector()
        self._enrollments: Dict[str, Dict[str, Any]] = {}
        self._connections: Dict[int, Dict[str, Any]] = {}
        self._registrations: Dict[str, Dict[str, Any]] = {}  # slot_id -> registration
        #: Bounded credential issuer: credential_token -> single-use issuance
        #: bound to the live kernel-attested control-flock holder. In-memory only: a broker
        #: restart revokes every token (enrollments die), never re-issues a live credential.
        self._credential_tokens: Dict[str, Dict[str, Any]] = {}
        self._routes: Dict[str, Dict[str, Any]] = {}  # route_id -> route
        self._listener: Optional[socket.socket] = None
        self._running = False
        self._closed = False
        self._generation = 0

    # ── lifecycle ───────────────────────────────────────────────────

    def listen(self) -> None:
        directory = os.path.dirname(self.socket_path)
        st = os.stat(directory)
        if st.st_mode & 0o022:
            raise StoreError(E_GEOMETRY, "the socket directory is writable by group or other")
        try:
            existing = os.lstat(self.socket_path)
            if stat.S_ISSOCK(existing.st_mode) and existing.st_uid == self.store.store_uid:
                os.unlink(self.socket_path)  # stale socket of a crashed broker of ours
            else:
                raise StoreError(E_GEOMETRY, "the socket path is occupied by a foreign entry")
        except FileNotFoundError:
            pass
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(self.socket_path)
        os.chmod(self.socket_path, 0o660)
        os.chown(self.socket_path, self.store.store_uid, self.store.owner_gid)
        listener.listen(64)
        listener.setblocking(False)
        self._listener = listener
        self._selector.register(listener, selectors.EVENT_READ, {"kind": "listener"})

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._running = False
        for key in list(self._selector.get_map().values()):
            self._selector.unregister(key.fileobj)
            if key.data.get("kind") == "conn":
                try:
                    key.fileobj.close()
                except OSError:
                    pass
        if self._listener is not None:
            self._listener.close()
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        for enrollment in self._enrollments.values():
            os.close(enrollment["pidfd"])
        self._enrollments.clear()
        for route in self._routes.values():
            os.close(route["fd"])
        self._routes.clear()
        self._registrations.clear()
        self.store.close()

    def serve_forever(self) -> None:
        self._running = True
        while self._running:
            for key, _ in self._selector.select(timeout=RELEASE_SCAN_S):
                if key.data["kind"] == "listener":
                    self._accept()
                elif key.data["kind"] == "pidfd":
                    self._check_death(key.data["enrollment"])
                else:
                    self._serve_connection(key.fileobj, key.data)
            # A holder that dropped its control flock without deregistering (or whose
            # connection outlives it) is revoked here, within one scan period.
            self.store.scan_released()
        # drain nothing: a stopped broker refuses by absence (fail-closed)

    def _accept(self) -> None:
        assert self._listener is not None
        try:
            conn, _ = self._listener.accept()
        except OSError:
            return
        conn.setblocking(False)
        self._selector.register(conn, selectors.EVENT_READ, {"kind": "conn", "enrollment": None})
        self._connections[conn.fileno()] = {"socket": conn}

    def _drop_connection(self, conn: socket.socket, data: Dict[str, Any]) -> None:
        try:
            self._selector.unregister(conn)
        except (KeyError, ValueError):
            pass
        enrollment_id = data.get("enrollment")
        if enrollment_id is not None:
            self._revoke_enrollment(enrollment_id)
        self._connections.pop(conn.fileno(), None)
        conn.close()

    def _revoke_enrollment(self, enrollment_id: str) -> None:
        enrollment = self._enrollments.pop(enrollment_id, None)
        if enrollment is None:
            return
        try:
            self._selector.unregister(enrollment["pidfd"])
        except (KeyError, ValueError):
            pass
        dead = _pidfd_exited(enrollment["pidfd"])
        os.close(enrollment["pidfd"])
        for slot_id in list(self._registrations):
            if self._registrations[slot_id]["enrollment"] == enrollment_id:
                del self._registrations[slot_id]
        for cred_token in list(self._credential_tokens):
            if self._credential_tokens[cred_token]["enrollment"] == enrollment_id:
                del self._credential_tokens[cred_token]
        for route_id in list(self._routes):
            if self._routes[route_id]["enrollment"] == enrollment_id:
                os.close(self._routes[route_id]["fd"])
                del self._routes[route_id]
        if dead:
            # Owner death revokes at once: its slots move to fresh generations now, never
            # when (or if) another holder acquires them.
            self.store.revoke_dead_holder(enrollment["pid"])

    def _check_death(self, enrollment_id: str) -> None:
        enrollment = self._enrollments.get(enrollment_id)
        if enrollment is None:
            return
        if _pidfd_exited(enrollment["pidfd"]):
            self._revoke_enrollment(enrollment_id)

    # ── request handling ────────────────────────────────────────────

    def _serve_connection(self, conn: socket.socket, data: Dict[str, Any]) -> None:
        try:
            message, ancdata, flags, _ = conn.recvmsg(MAX_MESSAGE_BYTES, socket.CMSG_SPACE(4 * 4))
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._drop_connection(conn, data)
            return
        if not message or flags & getattr(socket, "MSG_CTRUNC", 0):
            if not message:
                self._drop_connection(conn, data)
                return
            self._reply(conn, StoreError(E_PROTOCOL, "ancillary data was truncated").to_wire())
            return
        fds: List[int] = []
        for level, ctype, cdata in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                count = len(cdata) // 4
                fds.extend(struct.unpack(f"{count}i", cdata[: count * 4]))
        try:
            request = json.loads(message.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("not an object")
        except (ValueError, UnicodeDecodeError):
            for fd in fds:
                os.close(fd)
            self._reply(conn, StoreError(E_PROTOCOL, "the request is not a JSON object").to_wire())
            return
        try:
            response = self.handle(request, conn, data, fds)
        except StoreError as exc:
            response = exc.to_wire()
        except OSError as exc:
            response = StoreError(E_IO, f"broker I/O failure: {exc}", errno_=exc.errno).to_wire()
        except Exception as exc:  # a malformed request never crashes the broker
            response = StoreError(E_PROTOCOL, f"the request could not be handled: {exc}").to_wire()
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
        grant_fds = data.pop("grant_fds", None)
        if grant_fds:
            self._reply_with_fds(conn, response, grant_fds)
        else:
            self._reply(conn, response)

    @staticmethod
    def _reply(conn: socket.socket, response: Dict[str, Any]) -> None:
        try:
            conn.sendall(json.dumps(response, sort_keys=True).encode("utf-8"))
        except OSError:
            pass

    @staticmethod
    def _reply_with_fds(conn: socket.socket, response: Dict[str, Any], fds: List[int]) -> None:
        payload = json.dumps(response, sort_keys=True).encode("utf-8")
        try:
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]
            conn.sendmsg([payload], ancillary)
        except OSError:
            pass
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _peer(self, conn: socket.socket) -> Tuple[int, int, int]:
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, gid = struct.unpack("3i", cred)
        return pid, uid, gid

    def handle(self, request: Dict[str, Any], conn: socket.socket, data: Dict[str, Any],
               fds: List[int]) -> Dict[str, Any]:
        op = request.get("op")
        if not isinstance(op, str):
            raise StoreError(E_PROTOCOL, "the request names no operation")
        if op == "ENROLL":
            return self._enroll(conn, data)
        enrollment_id = data.get("enrollment")
        if enrollment_id is None or enrollment_id not in self._enrollments:
            raise StoreError(E_ENROLLMENT, "this connection holds no live enrollment")
        enrollment = self._enrollments[enrollment_id]
        if request.get("enrollment") != enrollment_id:
            raise StoreError(E_ENROLLMENT, "the request names a foreign enrollment")
        pid = enrollment["pid"]
        if op == "STATUS":
            return {"ok": True, **self.store.status()}
        if op == "ENSURE_CONTROL":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            return {"ok": True, **self.store.ensure_control(slot_id)}
        if op == "ATTEST_CONTROL":
            target = request.get("pid")
            if not isinstance(target, int) or isinstance(target, bool) or target <= 1:
                raise StoreError(E_PROTOCOL, "ATTEST_CONTROL names no valid target pid")
            return {"ok": True, **self.store.attest_control(target)}
        if op == "ATTEST_CREDENTIAL":
            target = request.get("pid")
            if not isinstance(target, int) or isinstance(target, bool) or target <= 1:
                raise StoreError(E_PROTOCOL, "ATTEST_CREDENTIAL names no valid target pid")
            return {"ok": True, **self.store.attest_credential(target)}
        if op == "SLOT_CREDENTIAL_GID":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            return {"ok": True, **self.store.slot_credential_gid(slot_id)}
        if op == "ATTEST_CREDENTIAL_TOKEN":
            cred_token = request.get("token")
            if not isinstance(cred_token, str) or not cred_token:
                raise StoreError(E_PROTOCOL, "ATTEST_CREDENTIAL_TOKEN names no token")
            return {"ok": True, **self._attest_credential_token(cred_token)}
        if op == "ESTABLISH_SLOT":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            declaration = request.get("declaration")
            if not isinstance(declaration, dict):
                raise StoreError(E_PROTOCOL, "ESTABLISH_SLOT names no declaration")
            return {"ok": True, **self.store.establish_slot(
                slot_id, declaration, create=bool(request.get("create")), peer_pid=pid)}
        if op == "REGISTER_SLOT":
            return self._register_slot(request, enrollment, fds)
        if op == "DEREGISTER_SLOT":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            registration = self._registrations.get(slot_id)
            if registration is not None and registration["enrollment"] == enrollment["id"]:
                self._registration(slot_id, request, enrollment)
                del self._registrations[slot_id]
                for cred_token in list(self._credential_tokens):
                    if self._credential_tokens[cred_token]["slot_id"] == slot_id:
                        del self._credential_tokens[cred_token]
                for route_id in list(self._routes):
                    if self._routes[route_id]["slot_id"] == slot_id:
                        os.close(self._routes[route_id]["fd"])
                        del self._routes[route_id]
            elif registration is not None:
                raise StoreError(E_SLOT_OTHER, f"slot {slot_id} is registered to another live authority")
            else:
                # No registration survives a broker restart, but the kernel-attested holder of
                # the slot's control flock may still give its own slot back: it proves the
                # flock, never a token, and the only authority that ends is its own.
                self.store._require_control_holder(self.store._key_for(slot_id), pid)
            # Release revokes now, whether or not anyone ever acquires the slot again.
            # ``revoked`` is true only if the fresh-gid record is durable and every structural
            # directory was re-gowned BEFORE this reply; ``pending`` names what a bound slot
            # still owes otherwise. The fresh generation itself completes later (``state``):
            # until then every attestation refuses ``slot_transition_pending``.
            return {"ok": True, **self.store.revoke_holder(slot_id, pid, cause="release")}
        if op == "REAP_STAGES":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            self.store._require_control_holder(self.store._key_for(slot_id), pid)
            removed = self._reap_stages(slot_id)
            return {"ok": True, "removed": removed}
        if op == "PUBLISH_SLOT":
            return self._publish_slot(request, enrollment, pid)
        if op == "WRITE_RECORD":
            return self._write_record(request, enrollment)
        if op == "ENSURE_ROUTE":
            return self._ensure_route(request, enrollment)
        if op == "PUBLISH":
            return self._publish(request, enrollment, fds, pid)
        if op == "UNLINK_STAGING":
            registration, route = self._route_for(request, enrollment)
            staging = request.get("staging")
            expected = request.get("expected")
            if not isinstance(staging, str) or not isinstance(expected, list) or len(expected) != 2:
                raise StoreError(E_PROTOCOL, "UNLINK_STAGING needs a staging name and expected identity")
            return {"ok": True, **self.store.unlink_staging(route["fd"], route["path"], staging, expected)}
        if op == "WIPE_ROOTS":
            registration = self._registration(_safe_component(request.get("slot_id"), what="slot_id"),
                                              request, enrollment)
            if self.store.transitioning(registration["slot_id"]):
                raise StoreError(E_TRANSITION, f"slot {registration['slot_id']} is building a fresh "
                                 "generation; nothing was wiped")
            names = request.get("names")
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise StoreError(E_PROTOCOL, "WIPE_ROOTS names no root list")
            root_dirs = {r["name"]: r["dirname"] for r in registration["roots"]}
            return {"ok": True, **self.store.wipe_roots(
                registration["slot_id"], names, root_dirs,
                preserve_x11=bool(request.get("preserve_x11", True)))}
        if op == "GRANT_SLOT_FD":
            slot_id = _safe_component(request.get("slot_id"), what="slot_id")
            self.store._require_control_holder(self.store._key_for(slot_id), pid)
            declaration = request.get("declaration")
            if not isinstance(declaration, dict) or declaration.get("pool_root") != self.store.pool_spelling:
                raise StoreError(E_PROTOCOL, "GRANT_SLOT_FD names no declaration of this store pool")
            roots = declaration.get("roots")
            if not isinstance(roots, list) or not roots:
                raise StoreError(E_PROTOCOL, "GRANT_SLOT_FD names no roots")
            grant = self.store.open_slot_grant(slot_id, roots)
            data["grant_fds"] = grant["fds"]
            return {"ok": True, "names": grant["names"], "identities": grant["identities"]}
        raise StoreError(E_PROTOCOL, f"unknown operation {op!r}")

    # ── enrollment & registration ───────────────────────────────────

    def _enroll(self, conn: socket.socket, data: Dict[str, Any]) -> Dict[str, Any]:
        if data.get("enrollment") is not None:
            raise StoreError(E_PROTOCOL, "this connection is already enrolled")
        pid, uid, _gid = self._peer(conn)
        if uid != self.store.owner_uid:
            raise StoreError(E_PEER_UID, f"peer uid {uid} is not the owner principal {self.store.owner_uid}")
        pidfd = conn.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, 4)
        fd = struct.unpack("i", pidfd)[0]
        if fd < 0:
            raise StoreError(E_PROTOCOL, "SO_PEERPIDFD returned no descriptor")
        self._generation += 1
        enrollment_id = secrets.token_hex(16)
        self._enrollments[enrollment_id] = {
            "id": enrollment_id, "pidfd": fd, "pid": pid, "uid": uid, "generation": self._generation,
        }
        data["enrollment"] = enrollment_id
        self._selector.register(fd, selectors.EVENT_READ, {"kind": "pidfd", "enrollment": enrollment_id})
        return {"ok": True, "enrollment": enrollment_id, "generation": self._generation,
                "protocol": PROTOCOL_VERSION, "broker_uid": self.store.store_uid}

    def _registration(self, slot_id: Any, request: Dict[str, Any],
                      enrollment: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(slot_id, str):
            raise StoreError(E_PROTOCOL, "the request names no slot")
        registration = self._registrations.get(slot_id)
        if registration is None:
            raise StoreError(E_TOKEN, f"slot {slot_id} is not registered to any live authority")
        if registration["enrollment"] != enrollment["id"]:
            raise StoreError(E_SLOT_OTHER, f"slot {slot_id} is registered to another live authority")
        if request.get("slot_token") != registration["token"]:
            raise StoreError(E_TOKEN, f"the slot token for {slot_id} is stale")
        return registration

    def _register_slot(self, request: Dict[str, Any], enrollment: Dict[str, Any],
                       fds: List[int]) -> Dict[str, Any]:
        slot_id = _safe_component(request.get("slot_id"), what="slot_id")
        declaration = request.get("declaration")
        if not isinstance(declaration, dict) or declaration.get("pool_root") != self.store.pool_spelling:
            raise StoreError(E_PROTOCOL, "REGISTER_SLOT names no declaration of this store pool")
        roots = declaration.get("roots")
        if not isinstance(roots, list) or not roots:
            raise StoreError(E_PROTOCOL, "the registration names no roots")
        if len(fds) != 1:
            raise StoreError(E_PROTOCOL, "REGISTER_SLOT must pass exactly one control descriptor")
        control_fd = fds[0]
        fds.clear()  # ownership transfers to this method
        key = self.store._key_for(slot_id)
        try:
            st = os.fstat(control_fd)
            if not stat.S_ISREG(st.st_mode):
                raise StoreError(E_SLOT_AUTH, "the control descriptor is not a regular file")
            expected_ino = self.store._stat_at(self.store._fds["meta"], key + ".lock")
            if expected_ino is None or (st.st_dev, st.st_ino) != (expected_ino.st_dev, expected_ino.st_ino):
                raise StoreError(E_SLOT_AUTH, "the control descriptor is not this slot's control lock file")
            holder = _lock_holder_pid(st.st_dev, st.st_ino)
            if holder != enrollment["pid"]:
                raise StoreError(
                    E_SLOT_AUTH,
                    f"the control lock is held by pid {holder}, not the peer {enrollment['pid']}",
                )
            # The received description must itself be the locked one: with the
            # peer's exclusive flock alive, an unlocked description would EAGAIN.
            try:
                fcntl.flock(control_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise StoreError(E_SLOT_AUTH, "the passed descriptor does not carry the control flock",
                                 errno_=exc.errno) from exc
            existing = self._registrations.get(slot_id)
            if existing is not None and existing["enrollment"] != enrollment["id"]:
                other = self._enrollments.get(existing["enrollment"])
                if other is not None and not _pidfd_exited(other["pidfd"]):
                    raise StoreError(E_SLOT_OTHER, f"slot {slot_id} is registered to another live authority")
                del self._registrations[slot_id]
            record = self.store._read_record(key)
            if record is None:
                raise StoreError(E_SLOT_CONFLICT, f"slot {slot_id} has no identity record to register against")
            slot_fd = self.store._slot_fd(slot_id)
            try:
                self.store._verify_record_pins(record, slot_fd)
                slot_st = os.fstat(slot_fd)
            finally:
                os.close(slot_fd)
            self._generation += 1
            token = secrets.token_hex(16)
            self._registrations[slot_id] = {
                "slot_id": slot_id, "enrollment": enrollment["id"], "token": token,
                "generation": self._generation, "roots": roots,
                "control_identity": [st.st_dev, st.st_ino],
                "slot_identity": [slot_st.st_dev, slot_st.st_ino],
                "record": record,
            }
            # Bounded credential issuer: a single-use token bound to this
            # kernel-attested control-flock holder. The incarnation gid is resolved when
            # the token is attested (rotating + re-gowning then, so a credential is minted
            # exactly once per holder incarnation); registration itself re-gowns nothing.
            # A re-registration retires any prior token for this slot.
            holder_start = _holder_starttime(enrollment["pid"])
            for prior in list(self._credential_tokens):
                if self._credential_tokens[prior]["slot_id"] == slot_id:
                    del self._credential_tokens[prior]
            cred_token = secrets.token_hex(16)
            self._credential_tokens[cred_token] = {
                "slot_id": slot_id, "enrollment": enrollment["id"],
                "holder_pid": enrollment["pid"], "holder_start": holder_start,
                "control_identity": [st.st_dev, st.st_ino], "used": False,
            }
            return {"ok": True, "slot_token": token, "credential_token": cred_token,
                    "generation": self._generation,
                    "slot_identity": [slot_st.st_dev, slot_st.st_ino]}
        finally:
            os.close(control_fd)  # the broker never retains a slot lock

    def _attest_credential_token(self, cred_token: str) -> Dict[str, Any]:
        """The complete generation gid a single-use credential token names, or a refusal.

        Bound to the live kernel-attested control-flock holder: the token is valid only
        while it is unconsumed, its holder enrollment is live (pidfd not exited), the
        holder still holds the slot's control flock (``/proc/locks`` holder == the
        enrollment pid, starttime matching). Only a complete generation is ever bound
        and returned; while the slot's generation is being built (or its build failed)
        the attestation refuses retryably and the token stays unconsumed. A successful
        attestation consumes it (single-use). Holder death, flock release, reassignment,
        re-registration and broker restart all retire it.
        """
        issuance = self._credential_tokens.get(cred_token)
        if issuance is None:
            raise StoreError(E_CRED_TOKEN, "the credential token is unknown or already retired")
        if issuance["used"]:
            raise StoreError(E_CRED_TOKEN, "the credential token was already consumed (single-use)")
        enrollment = self._enrollments.get(issuance["enrollment"])
        if enrollment is None:
            del self._credential_tokens[cred_token]
            raise StoreError(E_CRED_TOKEN, "the credential token's holder enrollment is no longer live")
        if _pidfd_exited(enrollment["pidfd"]):
            del self._credential_tokens[cred_token]
            raise StoreError(E_CRED_TOKEN, "the credential token's holder process has exited")
        slot_id = issuance["slot_id"]
        dev, ino = issuance["control_identity"]
        holder = _lock_holder_pid(dev, ino)
        if holder != enrollment["pid"] or _holder_starttime(holder) != issuance["holder_start"]:
            del self._credential_tokens[cred_token]
            raise StoreError(E_CRED_TOKEN,
                             "the credential token's holder no longer holds the slot's control flock")
        gid = self.store._bind_holder(slot_id, enrollment["pid"], issuance["holder_start"])
        issuance["used"] = True
        return {"slot_id": slot_id, "gid": gid}

    # ── slot publication & records ──────────────────────────────────

    def _publish_slot(self, request: Dict[str, Any], enrollment: Dict[str, Any],
                      pid: int) -> Dict[str, Any]:
        slot_id = _safe_component(request.get("slot_id"), what="slot_id")
        stage_name = request.get("stage_name")
        expected = request.get("staging_identity")
        if (not isinstance(stage_name, str) or not stage_name.startswith(STAGE_PREFIX)
                or "/" in stage_name or "\0" in stage_name
                or not isinstance(expected, list) or len(expected) != 2):
            raise StoreError(E_PROTOCOL, "PUBLISH_SLOT needs a staging name and identity")
        key = self.store._key_for(slot_id)
        self.store._require_control_holder(key, pid)
        st = self.store._stat_at(self.store._fds["meta"], stage_name)
        if st is None or not stat.S_ISDIR(st.st_mode) or [st.st_dev, st.st_ino] != expected:
            raise StoreError(E_IDENTITY, "the staging directory is not the expected inode", errno_=errno.ESTALE)
        token = f"establish:{stage_name}"
        assert self.store.journal is not None
        # The staging inode becomes the slot directory: world-searchable (0755)
        # so a worker whose host primary gid is its per-slot content group
        # (subgid worker-primary-gid) traverses it via `other`; the content roots
        # below carry the per-slot group, so host T3 (gid 1000) still meets
        # other=0 on every foreign root. The slot name itself stays broker-owned.
        os.chmod(stage_name, 0o755, dir_fd=self.store._fds["meta"])
        try:
            _renameat2(self.store._fds["meta"], stage_name, self.store._fds["pool"], slot_id, _RENAME_NOREPLACE)
        except FileExistsError as exc:
            self.store.journal.append({"kind": "outcome", "token": token, "result": "occupied"})
            raise StoreError(E_OCCUPIED, f"the slot name {slot_id} appeared; it is not adopted") from exc
        os.fsync(self.store._fds["pool"])
        slot_fd = self.store._slot_fd(slot_id)
        try:
            slot_st = os.fstat(slot_fd)
        finally:
            os.close(slot_fd)
        self.store.journal.append({"kind": "outcome", "token": token, "result": "published",
                                   "identity": [slot_st.st_dev, slot_st.st_ino]})
        return {"ok": True, "identity": [slot_st.st_dev, slot_st.st_ino]}

    def _write_record(self, request: Dict[str, Any], enrollment: Dict[str, Any]) -> Dict[str, Any]:
        slot_id = _safe_component(request.get("slot_id"), what="slot_id")
        # Establishment-phase operation: bound to the kernel-attested control
        # flock holder (the first record is written before registration exists).
        self.store._require_control_holder(self.store._key_for(slot_id), enrollment["pid"])
        record = request.get("record")
        if not isinstance(record, dict):
            raise StoreError(E_PROTOCOL, "WRITE_RECORD names no record")
        if (record.get("slot_id") != slot_id or record.get("pool_root") != self.store.pool_spelling
                or record.get("slot_root") != f"{self.store.pool_spelling}/{slot_id}"):
            raise StoreError(E_SLOT_CONFLICT, "the record does not match the declared slot")
        slot_fd = self.store._slot_fd(slot_id)
        try:
            self.store._verify_record_pins(record, slot_fd)
        finally:
            os.close(slot_fd)
        key = self.store._key_for(slot_id)
        name = key + RECORD_SUFFIX
        temp = f"{name}.tmp-{secrets.token_hex(6)}"
        payload = json.dumps(record, sort_keys=True).encode("utf-8")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o640, dir_fd=self.store._fds["meta"])
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(temp, name, src_dir_fd=self.store._fds["meta"], dst_dir_fd=self.store._fds["meta"])
        os.fsync(self.store._fds["meta"])
        registration = self._registrations.get(slot_id)
        if registration is not None and registration["enrollment"] == enrollment["id"]:
            registration["record"] = record
        return {"ok": True}

    def _reap_stages(self, slot_id: str) -> List[str]:
        key = self.store._key_for(slot_id)
        prefix = f"{STAGE_PREFIX}{key[len('slot-'):]}-"
        removed = []
        for name in self.store._listdir(self.store._fds["meta"]):
            if name.startswith(prefix) and self.store._reap_empty_tree(self.store._fds["meta"], name):
                removed.append(name)
        return removed

    # ── routes ──────────────────────────────────────────────────────

    def _route_for(self, request: Dict[str, Any], enrollment: Dict[str, Any]
                   ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        route_id = request.get("route_id")
        route = self._routes.get(route_id) if isinstance(route_id, str) else None
        if route is None or route["enrollment"] != enrollment["id"]:
            raise StoreError(E_ROUTE, "the route is not registered to this live authority")
        registration = self._registration(route["slot_id"], request, enrollment)
        return registration, route

    def _ensure_route(self, request: Dict[str, Any], enrollment: Dict[str, Any]) -> Dict[str, Any]:
        slot_id = _safe_component(request.get("slot_id"), what="slot_id")
        registration = self._registration(slot_id, request, enrollment)
        parts = request.get("parts")
        if not isinstance(parts, list) or len(parts) > MAX_ROUTE_DEPTH:
            raise StoreError(E_PROTOCOL, "ENSURE_ROUTE needs a bounded component list")
        for part in parts:
            _safe_component(part, what="a route component")
        fd = os.open(".", _DIR_FLAGS, dir_fd=self.store._fds["evidence"])
        path = self.store.evidence_spelling
        created: List[Dict[str, Any]] = []
        try:
            for part in parts:
                parent_st = os.fstat(fd)
                st = self.store._stat_at(fd, part)
                if st is None:
                    os.mkdir(part, 0o750, dir_fd=fd)
                    os.chmod(part, 0o750, dir_fd=fd)
                    child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                    child_st = os.fstat(child)
                    created.append({
                        "path": f"{path}/{part}", "identity": [child_st.st_dev, child_st.st_ino],
                        "parent_identity": [parent_st.st_dev, parent_st.st_ino],
                    })
                elif stat.S_ISDIR(st.st_mode):
                    child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                else:
                    raise StoreError(E_ROUTE, f"{path}/{part} is not a directory")
                if os.fstat(child).st_dev != os.fstat(self.store._fds["evidence"]).st_dev:
                    os.close(child)
                    raise StoreError(E_GEOMETRY, f"{path}/{part} crosses the store mount")
                os.close(fd)
                fd = child
                path = f"{path}/{part}"
            route_id = secrets.token_hex(16)
            self._routes[route_id] = {
                "enrollment": enrollment["id"], "slot_id": slot_id, "fd": fd, "path": path,
            }
            fd = -1
            st = os.fstat(self._routes[route_id]["fd"])
            return {"ok": True, "route_id": route_id, "path": path,
                    "identity": [st.st_dev, st.st_ino], "created": created}
        finally:
            if fd >= 0:
                os.close(fd)

    def _publish(self, request: Dict[str, Any], enrollment: Dict[str, Any],
                 fds: List[int], pid: int) -> Dict[str, Any]:
        _registration, route = self._route_for(request, enrollment)
        leaf = request.get("leaf")
        if not isinstance(leaf, str):
            raise StoreError(E_PROTOCOL, "PUBLISH names no leaf")
        expected = request.get("expected")
        if expected is not None and (not isinstance(expected, list) or len(expected) != 2):
            raise StoreError(E_PROTOCOL, "expected must be null or a [dev, ino] pair")
        if len(fds) != 1:
            raise StoreError(E_PROTOCOL, "PUBLISH must pass exactly one sealed descriptor")
        memfd = fds[0]
        fds.clear()
        try:
            result = self.store.publish(route["fd"], route["path"], leaf, expected, memfd, peer_pid=pid)
        finally:
            os.close(memfd)
        return {"ok": True, **result}


def verify_capacity(store_root: str, *, owner_uid: int, owner_gid: int, min_free_bytes: int,
                    mountinfos: Tuple[str, ...] = ("/proc/self/mountinfo", "/proc/1/mountinfo")) -> Dict[str, Any]:
    """The root-side capacity gate (``ExecStartPre=+``): what the unprivileged broker cannot read.

    Run as root before every broker start; any problem keeps the broker from starting. Proves
    the store is the qualified bounded filesystem (its own XFS filesystem, mounted only at the
    store root in this and in init's mount namespace, user and group quotas enforced); that the
    owner principal's user quota has block and inode hard limits; that every quarantine group
    has them, is held by nobody (no member, no account's primary group, not the owner's group)
    and lies outside every delegated subordinate gid range; and that the worst case fits: the
    owner's limit, every quarantine group's limit plus one forced overshoot of at most the
    owner's limit each, the reserve, and the inode space of every inode limit."""
    store_root = os.path.normpath(store_root)
    problems: List[str] = []
    report: Dict[str, Any] = {"store": store_root, "problems": problems}
    if os.geteuid() != 0:
        problems.append("the capacity gate must run as root: it reads the owner principal's user quota")
        return report
    try:
        fd = os.open(store_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        problems.append(f"the store root cannot be opened: {exc}")
        return report
    try:
        st = os.fstat(fd)
        if st.st_dev == os.stat(os.path.dirname(store_root) or "/").st_dev:
            problems.append("the store root is a directory of its parent's filesystem, not a filesystem of its own")
        try:
            magic: Optional[int] = _fs_magic(fd)
        except OSError as exc:
            magic = None
            problems.append(f"the store filesystem type cannot be read: {exc}")
        if magic is not None and magic != XFS_SUPER_MAGIC:
            problems.append(f"the store filesystem (magic {magic:#x}) is not XFS")
        for path in mountinfos:
            try:
                mounts = _mounts_of_device(st.st_dev, path)
            except OSError as exc:
                problems.append(f"{path} cannot be read: {exc}")
                continue
            elsewhere = sorted({mount for mount in mounts if mount != (store_root, "/")})
            if not mounts or elsewhere:
                problems.append(f"{path}: the store filesystem is not mounted only at the store root "
                                f"({elsewhere[:3] or 'no mount found'})")
        try:
            flags = _quota_flags(fd)
        except OSError as exc:
            flags = 0
            problems.append(f"the store filesystem enforces no quota ({exc})")
        if flags & _QUOTA_ENFORCED != _QUOTA_ENFORCED:
            problems.append(f"user and group quotas are not both accounted and enforced (state {flags:#x})")
        vfs = os.fstatvfs(fd)
        capacity = vfs.f_blocks * vfs.f_frsize
        report.update(device=f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}", quota_state=flags,
                      capacity_bytes=capacity, min_free_bytes=min_free_bytes)
        owner: Optional[Dict[str, int]] = None
        try:
            owner = _quota_usage(fd, _USRQUOTA, owner_uid)
            report["owner"] = {"uid": owner_uid, **owner}
            if owner["bytes_limit"] <= 0 or owner["inodes_limit"] <= 0:
                problems.append(f"the owner principal (uid {owner_uid}) has no block and inode hard limit")
        except OSError as exc:
            problems.append(f"the owner principal's user quota cannot be read: {exc}")
        subordinate = _subordinate_gid_ranges()
        primaries = {account.pw_gid for account in pwd.getpwall()}
        groups = sorted((g for g in grp.getgrall() if g.gr_name.startswith(QUARANTINE_GROUP_PREFIX)),
                        key=lambda g: g.gr_name)
        if not groups:
            problems.append(f"no quarantine group ({QUARANTINE_GROUP_PREFIX}<slot>) is provisioned")
        limited: Dict[str, Dict[str, int]] = {}
        for group in groups:
            if group.gr_mem:
                problems.append(f"{group.gr_name} lists members {group.gr_mem}: a quarantine group is held by nobody")
            if group.gr_gid in primaries or group.gr_gid == owner_gid:
                problems.append(f"{group.gr_name} ({group.gr_gid}) is an account's primary group")
            if any(start <= group.gr_gid < start + count for start, count in subordinate):
                problems.append(f"{group.gr_name} ({group.gr_gid}) lies in a delegated subordinate gid range")
            try:
                usage = _quota_usage(fd, _GRPQUOTA, group.gr_gid)
            except OSError as exc:
                problems.append(f"{group.gr_name}'s group quota cannot be read: {exc}")
                continue
            if usage["bytes_limit"] <= 0 or usage["inodes_limit"] <= 0:
                problems.append(f"{group.gr_name} has no block and inode hard limit")
                continue
            limited[group.gr_name] = {"gid": group.gr_gid, **usage}
        report["quarantine_groups"] = limited
        if owner is not None and owner["bytes_limit"] > 0 and limited and len(limited) == len(groups):
            worst = ((1 + len(limited)) * owner["bytes_limit"]
                     + sum(entry["bytes_limit"] for entry in limited.values()) + min_free_bytes
                     + (owner["inodes_limit"] + sum(entry["inodes_limit"] for entry in limited.values()))
                     * STORE_INODE_BYTES)
            report["worst_case_bytes"] = worst
            if worst > capacity:
                problems.append(f"the limits are overcommitted: the worst case is {worst} bytes on a "
                                f"{capacity} byte store")
    finally:
        os.close(fd)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VT-CU protected-storage broker (sole writer of the store)")
    parser.add_argument("--store", default=STORE_ROOT_DEFAULT)
    parser.add_argument("--socket", default=SOCKET_PATH_DEFAULT)
    parser.add_argument("--owner-uid", type=int, default=None)
    parser.add_argument("--owner-gid", type=int, default=None)
    parser.add_argument("--max-copy-bytes", type=int, default=MAX_COPY_BYTES_DEFAULT)
    parser.add_argument("--max-quarantine-entries", type=int, default=MAX_QUARANTINE_ENTRIES)
    parser.add_argument("--max-quarantine-bytes", type=int, default=MAX_QUARANTINE_BYTES)
    parser.add_argument("--min-free-bytes", type=int, default=MIN_STORE_FREE_BYTES)
    parser.add_argument("--verify-capacity", action="store_true",
                        help="root-side capacity gate (ExecStartPre=+): print the report, exit 0 or 78")
    args = parser.parse_args(argv)
    if args.verify_capacity:
        try:
            owner_uid = args.owner_uid if args.owner_uid is not None else pwd.getpwnam("vtcu").pw_uid
            owner_gid = args.owner_gid if args.owner_gid is not None else grp.getgrnam("vtcu").gr_gid
        except KeyError as exc:
            sys.stderr.write(f"vtcu-storaged: capacity gate: the owner principal is not provisioned: {exc}\n")
            return 78
        report = verify_capacity(args.store, owner_uid=owner_uid, owner_gid=owner_gid,
                                 min_free_bytes=args.min_free_bytes)
        sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
        return 78 if report["problems"] else 0
    try:
        store = Store(args.store, owner_uid=args.owner_uid, owner_gid=args.owner_gid,
                      max_copy_bytes=args.max_copy_bytes,
                      max_quarantine_entries=args.max_quarantine_entries,
                      max_quarantine_bytes=args.max_quarantine_bytes,
                      min_free_bytes=args.min_free_bytes)
    except (StoreError, OSError, KeyError) as exc:
        sys.stderr.write(f"vtcu-storaged: store geometry refused: {exc}\n")
        return 78
    broker = Broker(store, args.socket)
    try:
        store.recover()
        broker.listen()
    except (StoreError, OSError) as exc:
        sys.stderr.write(f"vtcu-storaged: refusing to serve: {exc}\n")
        broker.close()
        return 78
    # Slots whose generation is incomplete, or whose bound holder is gone, are rebuilt in
    # the background while every other slot is already served; one that cannot be rebuilt
    # is quarantined (refused, journalled), never a reason to stop serving the store.
    pending = store.start_pending()

    def _stop(_number: int, _frame: Any) -> None:
        broker._running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    sys.stderr.write(f"vtcu-storaged: serving {args.socket} as uid {store.store_uid}"
                     f" (rebuilding {pending or 'no'} slot generations)\n")
    try:
        broker.serve_forever()
    finally:
        broker.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
