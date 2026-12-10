"""Stable slot identity and exclusive cross-process ownership (C1).

Every operation on a worker slot runs under one *authority*: an exclusive,
identity-pinned claim on that slot.  This module is the one implementation of
that authority; the runtime and the supervisor both use it, a standalone
runtime owns its own, and the supervisor shares its authority with every
envelope it builds.

The authority has four properties.

Pinned.  The pool, the slot and every declared root are recorded by durable
kernel identity — the filesystem id (``statvfs().f_fsid``) plus the inode
number plus, where the filesystem publishes one (``FS_IOC_GETVERSION``), the
inode generation — in pool-local metadata the first time the slot is
established.  Later checks compare the live path and the retained descriptor
with that record.  A changed identity is refused permanently for that
authority.  On filesystems without an inode generation, filesystem id and
inode alone do not distinguish deletion followed by inode-number reuse.  A reboot
that renumbers raw devices does not latch a false refusal, because the
record's stable filesystem id — not the raw device number — is what is
compared.  A path the record does not pin yet (a root on a slot that was
never established, or the X11 directory that appears later) is pinned once.
A loaded record that omits the pool, the slot or a declared root is refused,
never completed or re-pinned from the host.

Exclusive.  Three advisory locks are taken non-blocking: one is ``flock`` on
the slot directory's own inode (the authoritative, alias-proof exclusion — a
second spelling of the same directory takes the same inode lock, and a
directory that replaced the path is a different inode that can never inherit
or cancel it), one on a stable pool-local control file keyed by the lexical
slot path (which guards the identity record and covers a slot whose directory
is about to be created), and one on a regular pool-local lock file keyed by
the slot's ``(st_dev, st_ino)`` — the sandbox-lifetime lock.  The directory
lock is held by this process only: a directory descriptor handed to a sandbox
is an escape (the payload reaches it through ``/proc/<pid>/fd`` and walks out
to the whole host), so what a sandbox inherits through ``--sync-fd`` is a
duplicate of the regular lifetime lock file, which grants no directory
traversal, no record write, and no way to release the directory lock, and
whose own flock keeps the slot excluded for as long as a sandbox it launched
is still alive.  Two supervisors, a supervisor and a standalone runtime, two
aliases of one inode, and a fresh authority taken while a former owner's
sandbox is still running therefore cannot both own the slot — and replacing
a metadata lock file cannot unlock it.  Every other pinned directory (each
declared root and the X11 directory) carries the same exclusive directory
lock for the authority's whole life, so a writer that meets an owner's root
through a route that never passes the slot directory still finds it locked.

Bounded.  The evidence is one small JSON record per slot under
``<pool>/.vtcu-slot-identity/`` plus its control lock file.  No service, no
daemon, no new infrastructure.  Nothing a payload can write — the slot itself
— is ever read as authority: the record lives outside the read-write grant.

Directory-anchored.  Declarations are lexical, with a single leading slash.
The pool's complete component chain must be real directories, not symlinks;
search-only ancestors are traversed with O_PATH.  Initial pool, slot and root
descriptors are retained through locking, pinning, record writing and mutation.
Later name observations may refuse a changed inode, never replace a held one.
Root creation and host cleanup are relative to these held directories.

Created, not adopted.  ``mkdir`` returns no descriptor, so a directory made
under a name and then opened by that name could be an exchanged one.  The slot
is therefore built — every declared root and the X11 directory included — in a
private staging directory inside the pool's 0700 metadata directory, locked,
and only then published with ``renameat2(RENAME_NOREPLACE)``. An existing
name is never replaced or adopted. If the filesystem cannot publish the held
directory without replacement, creation refuses. Directories made directly
(pool components, the metadata directory, a root added to a slot
that already exists) are judged after they are opened: owned by this user,
writable by no one else, and empty.  The metadata directory, which cannot
pin itself, is additionally refused when it holds anything but identity
records, locks and staging directories, and its name is compared with the
held directory on every verification.  Trust boundary: a writer of the pool
directory is the adversary these steps are built against; a same-user actor
with write access inside the 0700 metadata or slot directories can exchange
what this module creates or opens there between two system calls and is not
excluded — an empty, owner-matching directory placed at a created name by
such an actor is indistinguishable from the one this authority made.

Descriptors handed to a sandbox are owned by the command that names them: each
``payload_command()`` opens one verified descriptor per mount source plus one
duplicate of the regular sandbox-lifetime lock file (never of the slot
directory), verifies every one against the inode it was opened for, and closes
them all in ``close()`` (idempotent, with a finalizer backstop).  No
process-wide descriptor table exists, so nothing is retained between commands
and no number outlives the sandbox it was opened for.

Recovery from a changed durable pin is manual. New readers compare the
recorded identity; the record is not a durable history of earlier refusals.
A fresh reader can recognize the restored original. An operator who intentionally
replaces a slot (or intentionally discards a pool's history) removes that
slot's record, control file and lifetime lock file under
``<pool>/.vtcu-slot-identity/`` themselves, with no process holding the
authority; the next acquisition then pins the new inode once.  Nothing here
deletes a record on a refusal, on ``close()`` or on ``shutdown()``.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import pwd
import secrets
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Protocol, Sequence, Tuple, Union

from .contracts import REQUIRED_XDG_ROOTS
from .descriptor_custody import (
    UNCERTAIN,
    CustodyEntry,
    CustodyError,
    CustodyRoot,
    capture_dup,
    capture_adopt,
    capture_lock,
    capture_open,
    identify,
    release,
    release_all,
)
from .evidence_guard import open_reset_directory, remove_slot_entry, require_same_mount
from .lock_custody import CustodyLock, holding
from . import store_client
from ..cell_a2 import cell_required as _cell_required

#: Pool-local metadata directory holding the identity records and their locks.
META_DIRNAME = ".vtcu-slot-identity"

#: On-disk record format version.  A record this version does not understand
#: is refused, never reinterpreted.  Version 2 pins the durable identity (a
#: stable filesystem id and, where published, the inode generation) beside
#: the raw device/inode observation.  The version 1 records of the
#: uncommitted intermediate state were never shipped, so there is no
#: migration path: they are refused like any foreign record.
RECORD_VERSION = 2

#: Stable refusal prefixes.  Receipts and refusals carry these verbatim, so a
#: changed identity and a competing owner stay machine-distinguishable.
IDENTITY_REFUSED = "slot identity refused: "
OWNERSHIP_REFUSED = "slot ownership refused: "

#: The refusal of an authority whose holder latched it unknown
#: (``AuthorityLatch``): a finish could not show that the authority retains
#: the copies of its lock whose close is uncertain (F1).  A constant, so a
#: refusal check that meets the latch builds nothing to say so.
AUTHORITY_UNKNOWN_REFUSAL = (
    IDENTITY_REFUSED + "the slot authority is unknown: an operation's finish could not show that it retains the "
    "copies of its lock whose close is uncertain; nothing new is built on it and it is never released as held"
)

#: The pin name of the X11 interface directory inside the runtime root.
X11_PIN = "@x11"

#: The pin name of the pool directory itself.
POOL_PIN = "@pool"

#: The pin name of the slot directory itself.
SLOT_PIN = "@slot"

#: The roots every worker declaration names beside the pool and slot pins
#: (``contracts.REQUIRED_XDG_ROOTS`` plus the artifact root).  An authority
#: compares its frozen declaration instead; this fixed set is what a reader
#: that holds only a record can require without one — the evidence route's
#: owner enumeration reads other slots' records and must not under-count a
#: recorded owner from a truncated one.  The optional ``@x11`` pin is not
#: required: it appears only once the interface directory exists.
RECORD_ROOT_NAMES: Tuple[str, ...] = (*REQUIRED_XDG_ROOTS, "artifact_root")

#: Every pin a complete version-2 record carries, by contract schema.
REQUIRED_RECORD_PINS: frozenset[str] = frozenset((POOL_PIN, SLOT_PIN, *RECORD_ROOT_NAMES))


class SlotIdentityRefused(RuntimeError):
    """A slot cannot be used under this authority.

    Raised before anything is created, launched or removed: a relative
    declaration, a missing or unreachable pool, an identity that is not the
    one this authority pinned, or another live owner of the same slot.
    """


def _refuse(detail: str) -> "SlotIdentityRefused":
    return SlotIdentityRefused(detail if detail.startswith((IDENTITY_REFUSED, OWNERSHIP_REFUSED))
                              else IDENTITY_REFUSED + detail)


def _revocation_outcome(reply: Dict[str, Any]) -> Dict[str, str]:
    """Read the broker's ``DEREGISTER_SLOT`` reply as a release outcome, never generously.

    ``acknowledged`` needs ``revoked`` to be exactly true (the broker says so only after the
    fresh-gid record is durable and the structure re-gowned).  ``nothing_bound`` needs an
    explicit ``pending: null``: no credential of the slot is bound to this authority.
    Anything else - a reply of an older broker that carries no ``pending``, a re-gown the
    broker deferred to its build - is ``unacknowledged``."""
    state = reply.get("state")
    if reply.get("revoked") is True:
        return {"state": "acknowledged",
                "detail": "the broker revoked the slot's credential and re-gowned its structure before its reply"}
    if "pending" in reply and reply["pending"] is None:
        return {"state": "nothing_bound",
                "detail": f"no credential of the slot is bound to this authority (slot state {state})"}
    return {"state": "unacknowledged",
            "detail": f"the broker did not show an enforced revocation (slot state {state}, "
                      f"pending {reply.get('pending', 'not reported')})"}


# ── Declarations ─────────────────────────────────────────────────────────

def absolute_declaration(name: str, value: Any) -> Path:
    """Freeze an absolute spelling without consulting or resolving the filesystem.

    The authority opens the resulting real component chain with O_NOFOLLOW.
    Resolving links here would separate the declaration's validation from the
    object later locked.  Linux's double-leading slash spells the same root,
    so collapse it too: existing single-slash record keys remain authoritative.
    """
    if not isinstance(value, str) or not value:
        raise _refuse(f"the {name} declaration must be a non-empty path, got {value!r}")
    if "\0" in value:
        raise _refuse(f"the {name} declaration contains a NUL byte")
    if not os.path.isabs(value):
        raise _refuse(
            f"the {name} declaration {value!r} is a relative path; "
            "a worker root must be declared as one frozen absolute path"
        )
    return Path(os.path.normpath("/" + value.lstrip("/")))


def declared_roots(spec: Any) -> Tuple[Tuple[str, Path], ...]:
    """Freeze distinct direct-child roots; a reset must never clear artifacts via another name."""
    roots: List[Tuple[str, Path]] = [
        (str(name), absolute_declaration(f"xdg_roots.{name}", value))
        for name, value in spec.xdg_roots.items()
    ]
    roots.append(("artifact_root", absolute_declaration("artifact_root", spec.artifact_root)))
    missing = set(RECORD_ROOT_NAMES).difference(name for name, _ in roots)
    if missing:
        raise _refuse(f"the declaration does not name the required roots: {', '.join(sorted(missing))}")
    by_path: dict[Path, str] = {}
    for name, path in roots:
        if path in by_path:
            raise _refuse(f"{by_path[path]} and {name} name {path}; each root must be a distinct directory")
        by_path[path] = name
    return tuple(sorted(roots, key=lambda item: item[0]))


def slot_root_for(spec: Any) -> Path:
    """The one directory a worker owns: the parent of every root its spec names.

    Each XDG root and the artifact root must be an absolute, lexical direct
    child of the same directory.  That directory is the worker's slot,
    bound read-write; its parent is the pool of its siblings, never granted.
    Actual directory components are judged by the authority's held descriptors,
    not by resolving links in the declaration.
    """
    roots = declared_roots(spec)
    return _slot_parent(roots, spec.slot_id)


def _slot_parent(roots: Tuple[Tuple[str, Path], ...], slot_id: str) -> Path:
    parents = {path.parent for _, path in roots}
    if len(parents) != 1:
        named = ", ".join(f"{name} {path}" for name, path in roots)
        raise _refuse(
            f"worker {slot_id}'s roots are not all direct children "
            f"of one slot directory ({named})"
        )
    return parents.pop()


@dataclass(frozen=True)
class SlotDeclaration:
    """One worker's declaration, frozen: the paths this authority speaks for."""

    slot_id: str
    pool_root: Path
    slot_root: Path
    roots: Tuple[Tuple[str, Path], ...]

    def root_path(self, name: str) -> Path:
        for key, path in self.roots:
            if key == name:
                return path
        raise KeyError(name)

    def evidence(self) -> Dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "pool_root": str(self.pool_root),
            "slot_root": str(self.slot_root),
            "roots": {name: str(path) for name, path in self.roots},
        }


def freeze_declaration(spec: Any, *, pool: Union[str, os.PathLike[str]]) -> SlotDeclaration:
    """The frozen declaration of one worker in its declared pool.

    The pool is the operator's statement of the directory holding every slot
    whose worker must not reach another; it is never inferred from the slot.
    Both the slots and the pool must be absolute, so the declaration means
    the same thing in every process that reads it.
    No filesystem observation belongs to the declaration itself.  The
    acquisition retains the descriptors used to validate its real shape;
    a symlink is refused there, never resolved into another declaration.
    """
    pool_root = pool_declaration(pool)
    roots = declared_roots(spec)
    slot_root = _slot_parent(roots, spec.slot_id)
    if slot_root.parent != pool_root:
        raise _refuse(
            f"worker {spec.slot_id}'s slot {slot_root} is not a direct child of its declared pool {pool_root}"
        )
    reserved = pool_root / META_DIRNAME
    inside = [
        str(path) for path in [slot_root, *(path for _, path in roots)]
        if path == reserved or reserved in path.parents
    ]
    if inside:
        raise _refuse(
            f"the pool's identity metadata directory {reserved} holds every slot's record "
            f"and locks and is never a worker resource; the declaration names it or a path "
            f"inside it ({', '.join(inside)})"
        )
    return SlotDeclaration(
        slot_id=str(spec.slot_id), pool_root=pool_root, slot_root=slot_root, roots=roots,
    )


def pool_declaration(pool: Union[str, os.PathLike[str]]) -> Path:
    """Freeze the pool's absolute, lexical spelling without resolving links."""
    if not isinstance(pool, (str, os.PathLike)) or not os.fspath(pool):
        raise _refuse("the pool declaration must name the directory holding every worker slot")
    return absolute_declaration("pool", os.fspath(pool))


# ── Identity evidence ────────────────────────────────────────────────────

@dataclass(frozen=True)
class PinnedPath:
    """One path this authority pinned: what it was, and which inode it is.

    ``fsid`` is the durable filesystem identity (``statvfs().f_fsid``) and
    ``generation`` the inode generation where the filesystem publishes one
    (``FS_IOC_GETVERSION``); verification compares that durable triple, so
    an inode reused by a delete-and-recreate is refused while a reboot that
    renumbers raw devices is not.  ``st_dev``/``st_ino`` are recorded as
    observed but never compared against a record.
    """

    name: str
    path: str
    kind: str  # "dir" | "file" | "socket"
    st_dev: int
    st_ino: int
    fsid: str = ""
    generation: Optional[int] = None

    def evidence(self) -> Dict[str, Any]:
        return {
            "name": self.name, "path": self.path, "kind": self.kind,
            "st_dev": self.st_dev, "st_ino": self.st_ino,
            "fsid": self.fsid, "generation": self.generation,
        }


@dataclass(frozen=True)
class SlotIdentity:
    """The identity this authority pinned for one slot (device + inode)."""

    slot_id: str
    pool_root: str
    slot_root: str
    paths: Tuple[PinnedPath, ...]

    def pinned(self, name: str) -> Optional[PinnedPath]:
        for item in self.paths:
            if item.name == name:
                return item
        return None

    def evidence(self) -> Dict[str, Any]:
        slot = self.pinned(SLOT_PIN)
        pool = self.pinned(POOL_PIN)
        return {
            "slot_id": self.slot_id,
            "pool_root": self.pool_root,
            "slot_root": self.slot_root,
            "slot": slot.evidence() if slot else None,
            "pool": pool.evidence() if pool else None,
            "paths": [item.evidence() for item in self.paths],
        }

    def to_record(self) -> Dict[str, Any]:
        return {
            "version": RECORD_VERSION,
            "slot_id": self.slot_id,
            "pool_root": self.pool_root,
            "slot_root": self.slot_root,
            "paths": [item.evidence() for item in self.paths],
        }


def _pinned_from_evidence(item: Any) -> PinnedPath:
    if not isinstance(item, dict):
        raise _refuse(f"the slot identity record holds a malformed path entry: {item!r}")
    try:
        pinned = PinnedPath(**{key: item[key] for key in (
            "name", "path", "kind", "st_dev", "st_ino", "fsid", "generation",
        )})
    except KeyError as exc:
        raise _refuse(f"the slot identity record omits a pin field: {exc}") from exc
    if (any(type(field) is not str or not field for field in (pinned.name, pinned.path, pinned.fsid))
            or any(type(field) is not int or field < 0 for field in (pinned.st_dev, pinned.st_ino))
            or (pinned.generation is not None and
                (type(pinned.generation) is not int or pinned.generation < 0))):
        raise _refuse("the slot identity record contains a malformed directory pin")
    if pinned.kind not in ("dir", "file", "socket"):
        raise _refuse(f"the slot identity record names an unexpected path kind {pinned.kind!r}")
    return pinned


def identity_from_record(record: Any) -> SlotIdentity:
    """The identity one record states, or a refusal: a record is never guessed at."""
    if not isinstance(record, dict):
        raise _refuse("the slot identity record is not a JSON object")
    if type(record.get("version")) is not int or record["version"] != RECORD_VERSION:
        raise _refuse(
            f"the slot identity record is version {record.get('version')!r}; "
            f"this authority only reads version {RECORD_VERSION}"
        )
    try:
        slot_id, pool_root, slot_root = (record[key] for key in ("slot_id", "pool_root", "slot_root"))
        raw_paths = record["paths"]
    except (KeyError, TypeError) as exc:
        raise _refuse(f"the slot identity record is incomplete: {exc}") from exc
    if any(type(field) is not str or not field for field in (slot_id, pool_root, slot_root)):
        raise _refuse("the slot identity record has a malformed declaration")
    if not isinstance(raw_paths, list) or not raw_paths:
        raise _refuse("the slot identity record pins no path")
    paths = tuple(_pinned_from_evidence(item) for item in raw_paths)
    names = [item.name for item in paths]
    if len(set(names)) != len(names):
        raise _refuse("the slot identity record pins one name twice")
    # Every reader — the authority that will use the slot and an evidence
    # owner enumerating a pool's other slots — gets the same rule: a record
    # missing a contract pin is truncated or forged, never completed from the
    # host it is meant to refuse.  Refusing it keeps an owner set from being
    # under-counted and a slot from being re-pinned to a replacement.
    missing = sorted(REQUIRED_RECORD_PINS - set(names))
    if missing:
        raise _refuse(
            f"the slot identity record does not pin {', '.join(missing)}; an "
            "incomplete record is refused, never completed, re-pinned or rewritten from the host"
        )
    return SlotIdentity(slot_id=slot_id, pool_root=pool_root, slot_root=slot_root, paths=paths)


# ── Durable identity ─────────────────────────────────────────────────────

#: ``FS_IOC_GETVERSION``: the inode generation, where the filesystem publishes one.
_FS_IOC_GETVERSION = 0x80087601  # _IOR('v', 1, long): the inode generation

#: Mask for the two 32-bit halves ``statvfs().f_fsid`` is published as.
_FSID_MASK = (1 << 64) - 1


def _fsid_of_fd(fd: int) -> str:
    """The stable filesystem identity of the filesystem an open fd is on.

    Read through ``/proc/self/fd`` so the identity comes from the open
    descriptor itself — from the inode that was verified — never from a path
    that could have been swapped in the meantime.  The value survives a
    reboot that renumbers raw devices; the raw ``st_dev`` does not.
    """
    try:
        fsid = os.statvfs(f"/proc/self/fd/{fd}").f_fsid
    except OSError as exc:
        raise _refuse(
            f"the filesystem identity of an open descriptor cannot be read: {exc.strerror or exc}"
        ) from exc
    if isinstance(fsid, int):
        return f"{fsid & _FSID_MASK:x}"
    return ":".join(f"{int(part) & 0xFFFFFFFF:x}" for part in tuple(fsid))


def _inode_generation(fd: int) -> Optional[int]:
    """The inode generation an open descriptor names, or ``None``.

    ``None`` when the filesystem does not publish a generation: the durable
    pair is then the filesystem id plus the inode number alone.
    """
    try:
        buf = bytearray(8)
        fcntl.ioctl(fd, _FS_IOC_GETVERSION, buf, True)
    except OSError:
        return None
    return struct.unpack("<I", bytes(buf[:4]))[0]


def _check_durable_identity(pinned: PinnedPath, st: os.stat_result, fsid: str,
                            generation: Optional[int], label: str) -> None:
    """Refuse unless the live entry is the durable identity the record pins.

    The comparison uses the filesystem id, the inode number and — where the
    record pinned one — the generation: an inode reused after a
    delete-and-recreate fails on the generation (or filesystem), while a
    rebooted raw device number is never part of the comparison at all.
    """
    if (fsid, st.st_ino) != (pinned.fsid, pinned.st_ino) or (
        pinned.generation is not None and generation != pinned.generation
    ):
        detail = (
            f"the {label} is now inode {st.st_dev}:{st.st_ino} in filesystem {fsid}, "
            f"not the pinned durable identity {pinned.fsid} inode {pinned.st_ino}"
        )
        if pinned.generation is not None:
            detail += f" generation {pinned.generation}"
        raise _refuse(detail + "; this slot is refused permanently")


# ── Descriptor discipline ────────────────────────────────────────────────

_OPEN_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | _OPEN_FLAGS


def _close_quietly(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _kind_matches(mode: int, kind: Optional[str]) -> bool:
    if kind is None:
        return True
    if kind == "dir":
        return stat.S_ISDIR(mode)
    if kind == "file":
        return stat.S_ISREG(mode)
    if kind == "socket":
        return stat.S_ISSOCK(mode)
    return False


def _child_open_refusal(label: str, exc: OSError) -> "SlotIdentityRefused":
    if exc.errno in (errno.ENOTDIR, errno.ELOOP):
        return _refuse(
            f"{label} is a symlink or not a directory; every component must be a real directory"
        )
    return _refuse(f"{label} cannot be opened: {exc.strerror or exc}")


def _release_on_failure(entries: Iterable[CustodyEntry]) -> None:
    """Close what a failing operation still holds; raise the cleanup's first interruption.

    Every held entry is attempted even when one attempt is interrupted, then
    the first interruption is raised — from inside the caller's handler, so
    the failure it interrupted stays its context.  Whatever an interruption
    leaves held stays registered in its custody root.  The caller calls this
    inside a ``try`` of its own and lets what it raised take the failure's
    place only when it outranks that failure (its admission's ``prevailing``):
    an original interruption keeps its precedence over this one, and
    both are kept by the custody root with the entries.
    """
    interrupted = release_all(entries)
    if interrupted:
        raise interrupted[0]


def _open_child_entry(custody: CustodyRoot, parent_fd: int, name: str, label: str, *,
                      create: bool = False, readable: bool = True,
                      missing_ok: bool = False) -> Optional[CustodyEntry]:
    """Open a real component once, into ``custody``; a missing one may be created or reported."""
    flags = (os.O_RDONLY if readable else os.O_PATH) | os.O_DIRECTORY | _OPEN_FLAGS
    entry = custody.entry(f"directory {name}")
    try:
        capture_open(entry, name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if create:
            return _create_fresh_entry(custody, parent_fd, name, label)
        if missing_ok:
            return None
        raise _refuse(f"{label} does not exist") from None
    except OSError as exc:
        raise _child_open_refusal(label, exc) from exc
    return entry


def open_directory_chain(path: Path, *, custody: CustodyRoot, create: bool = False,
                         label: Optional[str] = None) -> CustodyEntry:
    """A readable directory descriptor for ``path``, reached without following any symlink.

    Ancestors require search permission, not read permission: O_PATH keeps
    traversal compatible with arbitrary real placements under search-only
    directories.  Only the returned directory needs a readable descriptor.
    Every component is registered in ``custody`` before it is opened, and
    each ancestor is released once its child is held.  The returned entry
    stays in ``custody``, where the caller owns it.
    """
    path = absolute_declaration("directory", os.fspath(path))
    subject = label or str(path)
    admitted = custody.admit()
    current = custody.entry("directory /")
    capture_open(current, "/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        components = path.parts[1:]
        for index, component in enumerate(components):
            child = _open_child_entry(
                custody, current.fd, component, subject, create=create,
                readable=index == len(components) - 1,
            )
            assert child is not None
            release(current)
            current = child
        if not components:
            child = _open_at_entry(custody, current.fd, ".", os.O_RDONLY | os.O_DIRECTORY)
            release(current)
            current = child
        return current
    except BaseException as failure:
        try:
            _release_on_failure((current,))
        except BaseException as cleanup:
            if admitted.prevailing(failure, cleanup, current) is cleanup:
                raise
        raise


def refuse_symlinked_pool(pool_root: Path, *, custody: CustodyRoot) -> None:
    """Read-only preflight; absent suffixes are permitted, symlink ancestors are not.

    Every component is opened ``O_PATH`` into ``custody`` before its syscall
    runs and released once its child is held (or the walk ends), each
    exactly once: an interruption anywhere leaves what it reached registered
    in the caller's root, never in a local alone, and no number is closed
    twice.
    """
    pool_root = pool_declaration(pool_root)
    admitted = custody.admit()
    current = custody.entry("pool preflight /")
    capture_open(current, "/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in pool_root.parts[1:]:
            child = _open_child_entry(
                custody, current.fd, component, f"the declared pool {pool_root}",
                readable=False, missing_ok=True,
            )
            if child is None:
                break
            release(current)
            current = child
    except BaseException as failure:
        try:
            _release_on_failure((current,))
        except BaseException as cleanup:
            if admitted.prevailing(failure, cleanup, current) is cleanup:
                raise
        raise
    release(current)


def _check_held_directory(parent_fd: int, child: str, held_fd: int, label: str) -> None:
    """A name may be re-observed only to compare it, never to adopt its new inode."""
    current = stat_at(parent_fd, child)
    held = os.fstat(held_fd)
    if current is None or not stat.S_ISDIR(current.st_mode) or (
        current.st_dev, current.st_ino
    ) != (held.st_dev, held.st_ino):
        raise _refuse(f"the {label} changed from its initially opened directory")


def open_verified_fd(
    path: Union[str, os.PathLike[str]],
    *,
    expected_dev: int,
    expected_ino: int,
    kind: Optional[str] = None,
    label: Optional[str] = None,
) -> int:
    """Open one verified inode as a fresh descriptor the caller owns and closes.

    The descriptor names the inode itself (``O_PATH``), and it is checked
    against the expected device/ino (and kind) before it is returned, so a
    path that was swapped for another directory between planning and opening
    is refused, never mounted.  Nothing is cached process-wide: the descriptor
    lives exactly as long as the command built from it.
    """
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        raise _refuse(
            f"the verified {label or 'path'} {path} cannot be opened for mounting: {exc.strerror or exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
            raise _refuse(
                f"the {label or 'path'} {path} is now inode {st.st_dev}:{st.st_ino}, "
                f"not the pinned {expected_dev}:{expected_ino}"
            )
        if not _kind_matches(st.st_mode, kind):
            raise _refuse(
                f"the {label or 'path'} {path} is no longer a {kind}; it was not mounted"
            )
    except BaseException:
        _close_quietly(fd)
        raise
    return fd


def observed_fd(path: Union[str, os.PathLike[str]], *, kind: str = "file",
                label: Optional[str] = None) -> int:
    """A fresh descriptor for the regular file or directory at ``path``.

    Used for grants whose identity is not an authority boundary (the
    read-only system files): the inode is observed and verified, and the
    descriptor the caller mounts is exactly that inode.  The caller closes it.
    """
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise _refuse(f"the {label or kind} {path} cannot be observed: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _refuse(f"the {label or kind} {path} is a symlink; only the file itself is a grant")
    if kind == "dir" and not stat.S_ISDIR(st.st_mode):
        raise _refuse(f"the {label or kind} {path} is not a directory")
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        raise _refuse(f"the {label or kind} {path} is not a regular file")
    return open_verified_fd(
        path, expected_dev=st.st_dev, expected_ino=st.st_ino, kind=kind,
        label=label or str(path),
    )


def descriptor_identity(fd: int) -> Tuple[int, int]:
    """The ``(st_dev, st_ino)`` an already-open descriptor names, or a refusal."""
    try:
        st = os.fstat(fd)
    except OSError as exc:
        raise _refuse(f"the descriptor {fd} a command carries is no longer open: {exc}") from exc
    return (st.st_dev, st.st_ino)


def open_at(dir_fd: int, name: str, flags: int, mode: int = 0o600) -> int:
    """``openat`` with ``O_NOFOLLOW``: never a symlink at the final component."""
    try:
        return os.open(name, flags | _OPEN_FLAGS, mode, dir_fd=dir_fd)
    except OSError as exc:
        raise _refuse(f"{name} cannot be opened without following a symlink: {exc.strerror or exc}") from exc


def _open_at_entry(custody: CustodyRoot, dir_fd: int, name: str, flags: int, mode: int = 0o600, *,
                   role: Optional[str] = None) -> CustodyEntry:
    """:func:`open_at` into ``custody``: the descriptor is registered before it is opened."""
    entry = custody.entry(role or name)
    try:
        capture_open(entry, name, flags | _OPEN_FLAGS, mode, dir_fd=dir_fd)
    except OSError as exc:
        raise _refuse(f"{name} cannot be opened without following a symlink: {exc.strerror or exc}") from exc
    return entry


def open_pinned_entry(custody: CustodyRoot, pinned: PinnedPath, *,
                      label: Optional[str] = None) -> CustodyEntry:
    """A fresh descriptor for one pinned path, held in ``custody``, verified durably.

    The durable twin of :func:`open_verified_fd` for record-sourced pins: the
    comparison is the filesystem id plus inode plus recorded generation —
    never the record's raw ``st_dev``, which a reboot may renumber.  Only
    pinned directories can be opened this way; records pin directories only.
    A refused descriptor is released before the refusal is raised.
    """
    if pinned.kind != "dir":
        raise _refuse(f"the pinned path {pinned.name} is not a directory")
    name = label or pinned.path
    admitted = custody.admit()
    entry = custody.entry(f"pinned {pinned.name}")
    try:
        capture_open(entry, pinned.path, os.O_RDONLY | os.O_DIRECTORY | _OPEN_FLAGS)
    except OSError as exc:
        raise _refuse(f"the {name} cannot be opened: {exc.strerror or exc}") from exc
    try:
        st = identify(entry)
        if st.st_ino != pinned.st_ino:
            raise _refuse(
                f"the {name} is now inode {st.st_dev}:{st.st_ino}, not the pinned "
                f"{pinned.fsid} inode {pinned.st_ino}"
            )
        _check_durable_identity(pinned, st, _fsid_of_fd(entry.fd), _inode_generation(entry.fd), name)
    except BaseException as failure:
        try:
            _release_on_failure((entry,))
        except BaseException as cleanup:
            if admitted.prevailing(failure, cleanup, entry) is cleanup:
                raise
        raise
    return entry


def stat_at(dir_fd: int, name: str) -> Optional[os.stat_result]:
    """``lstat`` relative to a descriptor; ``None`` when nothing is there."""
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _refuse(f"{name} cannot be observed: {exc.strerror or exc}") from exc


def mkdir_at(dir_fd: int, name: str, mode: int = 0o700) -> bool:
    """Create one directory relative to a descriptor; True when it was created."""
    try:
        os.mkdir(name, mode, dir_fd=dir_fd)
        return True
    except FileExistsError:
        return False
    except OSError as exc:
        raise _refuse(f"{name} cannot be created: {exc.strerror or exc}") from exc


#: ``renameat2`` flag: refuse to replace whatever already has the new name.
_RENAME_NOREPLACE = 1
_RENAMEAT2: Any = None

#: Prefix of the private staging directories a slot is built in.
STAGE_PREFIX = "stage-"


def _renameat2_function() -> Any:
    """libc's ``renameat2``, or a typed refusal: nothing is staged without it."""
    global _RENAMEAT2
    if _RENAMEAT2 is None:
        try:
            function = ctypes.CDLL(None, use_errno=True).renameat2
        except (AttributeError, OSError) as exc:
            raise _refuse(
                "this host provides no renameat2: a slot cannot be created atomically, "
                "so it is not created"
            ) from exc
        function.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
        ]
        function.restype = ctypes.c_int
        _RENAMEAT2 = function
    return _RENAMEAT2


def rename_noreplace(old_dir_fd: int, old: str, new_dir_fd: int, new: str) -> None:
    """Publish the held directory without replacing even an empty destination."""
    function = _renameat2_function()
    if function(old_dir_fd, os.fsencode(old), new_dir_fd, os.fsencode(new), _RENAME_NOREPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), new)


def _require_fresh_directory(fd: int, label: str) -> None:
    """Refuse unless an opened directory is the private, empty one just created."""
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise _refuse(
            f"{label} is not a private directory owned by this user "
            f"(owner {st.st_uid}, mode {stat.S_IMODE(st.st_mode):04o}); it is not adopted"
        )
    try:
        entries = os.listdir(fd)
    except OSError as exc:
        raise _refuse(f"{label} cannot be listed: {exc.strerror or exc}") from exc
    if entries:
        raise _refuse(f"{label} was not empty when it was created; it is not adopted")


#: The only names the pool's metadata directory may hold: identity records and
#: control locks (``slot-``), sandbox-lifetime locks (``inode-``) and the private
#: staging directories slots are built in.
_METADATA_NAME_PREFIXES = ("slot-", "inode-", STAGE_PREFIX)


def _require_metadata_content(fd: int) -> None:
    """Refuse a directory at the metadata name that holds anything but metadata.

    The metadata directory is opened by its name, which a writer of the pool
    directory can point at another directory.  Whatever stands there is the
    authority's record store, lock ground and staging area from then on, so a
    directory that carries other content (a slot, a root, someone's files) is
    never adopted as one.
    """
    try:
        entries = os.listdir(fd)
    except OSError as exc:
        raise _refuse(f"the pool's slot identity directory cannot be listed: {exc.strerror or exc}") from exc
    foreign = sorted(name for name in entries if not name.startswith(_METADATA_NAME_PREFIXES))
    if foreign:
        shown = ", ".join(foreign[:5]) + (", ..." if len(foreign) > 5 else "")
        raise _refuse(
            f"the pool's slot identity directory holds entries that are not identity records, "
            f"locks or staging directories ({shown}); it is not adopted"
        )


def _create_fresh_entry(custody: CustodyRoot, parent_fd: int, name: str, label: str) -> CustodyEntry:
    """Create ``name`` under ``parent_fd`` and hold a readable descriptor for it in ``custody``.

    The new entry has to be opened by name, so what is held is judged, never
    assumed: it must be owned by this user, writable by no one else, and
    empty.  A directory that already carried anything — or belongs to anyone
    else — is not one this authority created and is refused.
    """
    admitted = custody.admit()
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError as exc:
        raise _refuse(f"{label} appeared while its directory was being created") from exc
    except OSError as exc:
        raise _refuse(f"{label} cannot be created: {exc.strerror or exc}") from exc
    entry = custody.entry(f"created directory {name}")
    try:
        capture_open(entry, name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise _refuse(f"{label} cannot be opened after it was created: {exc.strerror or exc}") from exc
    try:
        _require_fresh_directory(entry.fd, label)
    except BaseException as failure:
        try:
            _release_on_failure((entry,))
        except BaseException as cleanup:
            if admitted.prevailing(failure, cleanup, entry) is cleanup:
                raise
        raise
    return entry


# ── Ownership ────────────────────────────────────────────────────────────

class AuthorityLatch(Protocol):
    """The holder's record of an authority, read by every refusal check of it.

    ``authority_unknown`` is the holder's one latch: once a store makes it
    true - the holder can no longer show the authority it holds is sound -
    nothing clears it, and every refusal check of the authority that reads it
    afterwards refuses (``AUTHORITY_UNKNOWN_REFUSAL``), exactly as the
    holder's own gates do.  There is no second state to tell afterwards, so
    nothing that runs after that store - a record, a report, an allocation
    refused at a call's entry - can leave the authority answering a direct
    holder while its holder refuses.  The supervisor's holder is the slot's
    ``SlotState``; an authority acquired with no holder is held under a latch
    of its own that nothing sets (``_HolderlessLatch``).
    """

    authority_unknown: bool


class _HolderlessLatch:
    """The latch of an authority acquired with no holder (a standalone runtime's): never set."""

    __slots__ = ("authority_unknown",)

    def __init__(self) -> None:
        self.authority_unknown = False


def _store_declaration(declaration: "SlotDeclaration") -> Dict[str, Any]:
    """The broker's view of a frozen declaration: names, never pathnames alone.

    The broker binds requests to its own pinned store geometry; the pool
    spelling must equal the broker's, and every root is one safe component
    directly under the slot (``freeze_declaration`` already judged that).
    """
    return {
        "pool_root": str(declaration.pool_root),
        "slot_root": str(declaration.slot_root),
        "slot_id": declaration.slot_id,
        "roots": [{"name": name, "dirname": path.name} for name, path in declaration.roots],
    }


def _store_refusal(exc: store_client.StoreClientError, context: str) -> SlotIdentityRefused:
    """A broker refusal or loss as the product's typed slot refusal (fail-closed)."""
    return _refuse(
        f"protected-storage broker refused {context}: [{exc.code}] {exc.detail}"
    )


class SlotOwnership:
    """Exclusive, identity-pinned authority over one worker slot.

    Held for as long as the authority exists — across claims, leases,
    generations, reaps and resets — and only released when the owner is done
    (``close()``) or the process exits.  A refusal latches: once this
    authority has observed a slot that is not the one it pinned, or a
    competitor holding the slot, every later call raises the same refusal.
    Every refusal check also reads the holder's latch (``AuthorityLatch``):
    once its holder latched the authority unknown, every check that reads it
    afterwards refuses.  A check that read it before - a duplicate, a wipe or
    a command already admitted - is not cancelled, and a descriptor handed
    out before is not revoked.
    """

    def __init__(self, declaration: SlotDeclaration, *, custody: CustodyRoot,
                 pool: CustodyEntry, meta: CustodyEntry, controls: Tuple[CustodyEntry, ...],
                 slot: Optional[CustodyEntry], identity: Optional[SlotIdentity], record_name: str,
                 holder: str = "", refusal: Optional[str] = None,
                 dirs: Optional[Dict[str, CustodyEntry]] = None,
                 latch: Optional[AuthorityLatch] = None) -> None:
        self._declaration = declaration
        #: Every descriptor this authority takes is registered here before its
        #: syscall runs and is released only through it (``descriptor_custody``):
        #: a descriptor an interruption keeps from its field below is still
        #: here.  The integer fields (``_pool_fd``, ``_lock_fds``...) are views
        #: of held entries — borrowed numbers, never close capabilities.
        self._custody = custody
        self._pool_entry = pool
        self._meta_entry = meta
        #: The stable path-control lock file: it guards the identity record and
        #: keeps the authority of a slot whose directory is being created.
        self._control_entries = controls
        #: The lock on the slot directory's own inode: the authoritative,
        #: alias-proof exclusion (a second spelling of the same directory takes
        #: the same inode lock, and replacing the path gives a different inode).
        self._slot_entry = slot
        #: The sandbox-lifetime lock: a regular pool-local file keyed by the
        #: slot's ``(st_dev, st_ino)``, flocked while the directory lock is
        #: held.  Its duplicates are what a sandbox inherits — never a
        #: directory descriptor.
        self._lifetime_entry: Optional[CustodyEntry] = None
        self._identity = identity
        self._record_name = record_name
        self._holder = holder
        self._refusal = refusal
        #: The holder's record of this authority (``AuthorityLatch``), read by
        #: every refusal check: the one state the holder latches it unknown by.
        self._latch: AuthorityLatch = latch if latch is not None else _HolderlessLatch()
        self._closed = False
        #: Descriptors retained from the first shape validation, never re-adopted.
        self._dir_entries: Dict[str, CustodyEntry] = dict(dirs) if dirs is not None else {}
        #: Duplicates of this authority's lock-bearing descriptors, held by a
        #: command or an operation, whose close outcome is uncertain
        #: (``retain_uncertain``): retained here for as long as the authority.
        self._doubted: List[CustodyEntry] = []
        # A custody lock (``lock_custody``): no interruption leaves it held;
        # ``close()`` and ``retain_uncertain()`` take it through ``holding``.
        self._lock = CustodyLock()
        #: Protected-storage binding (cell mode): the enrolled broker client
        #: and this authority's registration token.  ``None`` outside a cell,
        #: where the legacy unprivileged posture applies and makes no D4/C1
        #: claim.  The broker never holds a slot lock; these are the owner's
        #: proof-bound channel, not a descriptor the broker keeps.
        self._store: Optional[store_client.StoreClient] = None
        self._store_token: Optional[str] = None
        #: What the broker answered when this authority gave its slot back (cell mode):
        #: ``None`` before a release and outside a cell, else ``{"state", "detail"}`` with
        #: state ``acknowledged`` (the broker revoked the slot's credential and re-gowned its
        #: structure before it replied), ``nothing_bound`` (no credential of the slot was bound,
        #: so there was nothing to revoke) or ``unacknowledged`` (no such reply: revocation is
        #: left to the broker observing the released flock, and ``close()`` refuses).
        self._revocation: Optional[Dict[str, str]] = None
        #: The single-use broker credential token issued at registration,
        #: used to mint a slot-credential init for a late-acquired slot. ``None`` when
        #: the slot needs no remote credential namespace.
        self._credential_token: Optional[str] = None
        #: Delegated authority: a slot-credential init holds this authority
        #: under the main owner's control flock + registration, via shared descriptors.
        #: It skips the cell-impossible pathname re-observation of content roots (the
        #: broker attests those for the holder) and never creates protected names or
        #: performs registration-bound broker mutations itself.
        self._delegated = False

    @property
    def _pool_fd(self) -> int:
        return self._pool_entry.fd

    @property
    def _meta_fd(self) -> int:
        return self._meta_entry.fd

    @property
    def _lock_fds(self) -> Tuple[int, ...]:
        return tuple(entry.fd for entry in self._control_entries)

    @property
    def _slot_lock_fd(self) -> Optional[int]:
        return self._slot_entry.fd if self._slot_entry is not None else None

    @property
    def _lifetime_lock_fd(self) -> Optional[int]:
        return self._lifetime_entry.fd if self._lifetime_entry is not None else None

    @property
    def _dir_fds(self) -> Dict[str, int]:
        return {name: entry.fd for name, entry in self._dir_entries.items()}

    # ── Construction ────────────────────────────────────────────────

    @classmethod
    def acquire(
        cls,
        spec: Any,
        *,
        pool: Union[str, os.PathLike[str]],
        create: bool = False,
        holder: str = "",
        custody: CustodyRoot,
        latch: Optional[AuthorityLatch] = None,
    ) -> "SlotOwnership":
        """Take the authority over ``spec``'s slot in ``pool``.

        ``create`` allows this authority to create the slot directory and its
        bookkeeping when the slot does not exist yet (the first claim of a
        fresh pool); without it an existing slot is required.  Two owners of
        the same slot — same path, a second spelling of the same directory, or
        a directory that replaced it — are refused non-blocking, never queued
        behind each other.

        Every descriptor is registered, before it is opened, in this
        authority's own custody root, a child of the caller's ``custody``.
        The caller's root is required: an acquisition that never returns
        (refused, failed, or interrupted at any point) leaves each descriptor
        it took either closed or accountable to that caller, whose root
        outlives the call - never to a root nothing can reach.  A failed
        acquisition releases exactly what it took.

        ``latch`` is the holder's record of the authority (``AuthorityLatch``):
        from its construction on, every refusal check of the authority reads
        it, so once the holder latches it unknown no direct use of the
        authority is admitted - the holder's own latch, never a copy of it
        told later.  Without one, the authority is held under a latch of its
        own that nothing sets.
        """
        if not isinstance(custody, CustodyRoot):
            raise TypeError(
                "custody must be the caller's CustodyRoot: an authority is acquired only into one, "
                f"not {type(custody).__name__}"
            )
        declaration = freeze_declaration(spec, pool=pool)
        owner = f"slot authority {declaration.slot_id}"
        own = custody.child(owner)
        admitted = own.admit()
        key = "slot-" + hashlib.sha256(
            str(declaration.slot_root).encode("utf-8")
        ).hexdigest()[:32]
        try:
            if _cell_required():
                return cls._acquire_brokered(
                    declaration, custody=own, admitted=admitted, create=create,
                    holder=holder, latch=latch, key=key,
                )
            pool_entry = cls._open_pool(declaration.pool_root, custody=own, create=create)
            held = cls._validate_declared_shape(pool_entry.fd, declaration, own)
            meta_entry, _created_meta = cls._open_meta(pool_entry.fd, create=True, custody=own)
            control = cls._lock_control_file(meta_entry.fd, key + ".lock", declaration, holder, own)
            cls._reap_stale_stages(meta_entry.fd, key, own)
            slot_entry = held.pop(SLOT_PIN, None)
            ownership = cls(
                declaration, custody=own, pool=pool_entry, meta=meta_entry, controls=(control,),
                slot=slot_entry, identity=None, record_name=key + ".json",
                holder=holder, dirs=held, latch=latch,
            )
        except BaseException as failure:
            try:
                _release_on_failure(own.entries)
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *own.entries) is cleanup:
                    raise
            raise
        try:
            ownership._verify_held_paths()
            ownership._load_record()
            if ownership._identity is not None:
                # Check the retained initial descriptors against prior records
                # before locking a directory or creating its lifetime lock.
                ownership.verify()
            if slot_entry is not None:
                # This is the very descriptor used for the initial shape
                # validation, not another open of the now-exchangeable name.
                cls._flock_slot_fd(slot_entry, declaration, holder)
                held_slot = identify(slot_entry)
                ownership._ensure_lifetime_lock(dev=held_slot.st_dev, ino=held_slot.st_ino)
                # Every pinned root the shape validation held carries the same
                # exclusive directory lock the slot does.
                for held_name, held_dir in list(ownership._dir_entries.items()):
                    ownership._lock_pinned_directory(held_dir, held_name)
            if ownership._identity is None and not create:
                # No record and no permission to create: pin whatever the
                # host already presents, and refuse a declaration it does not
                # satisfy.
                ownership.establish(create=False)
            # With create=True and no record the slot and its roots are
            # established by the caller: acquire() takes the authority, it
            # does not decide when the slot comes into existence.
            return ownership
        except BaseException as failure:
            # A failed acquisition releases exactly what it took, lifetime
            # lock included.  A release it cannot establish complete is
            # latched on this authority and stays in the caller's custody
            # (uncertain, never forgotten).  What the release raises - its
            # refusal, or an interruption of it - takes the failure's place
            # only when it outranks it: an interruption of the release
            # propagates in place of an ordinary failure, never in place of an
            # original interruption, which keeps its precedence; an
            # ordinary failure of the release never replaces either.  Both are
            # kept by the acquisition's custody with what the release was given.
            try:
                ownership.close()
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *own.entries) is cleanup:
                    raise
            raise

    @classmethod
    def _acquire_brokered(
        cls, declaration: "SlotDeclaration", *, custody: CustodyRoot, admitted: Any,
        create: bool, holder: str, latch: Optional[AuthorityLatch], key: str,
    ) -> "SlotOwnership":
        """Cell-mode acquisition: every protected name mutation is the broker's.

        The owner keeps exactly the authority it holds outside a cell — the
        control flock, the slot-inode flock, the root flocks, the sandbox
        lifetime lock, the pinned identity — but opens every protected object
        read-only and creates nothing itself.  Establishment, staging
        publication, record writes, reset and staging cleanup are broker
        operations bound to the kernel-attested control flock holder; the
        registration that binds later operations is proven with the locked
        control descriptor itself (``/proc/locks`` holder == peer pid).
        """
        try:
            client = store_client.owner_client()
            status = client.status()
            if str(declaration.pool_root) != status["pool"]["spelling"]:
                raise _refuse(
                    f"the declared pool {declaration.pool_root} is not the protected store pool "
                    f"{status['pool']['spelling']}; a cell admits no other pool"
                )
            problem = store_client.verify_store_ancestry(
                str(declaration.pool_root), client.broker_uid, attested=client.store_status,
            )
            if problem is not None:
                raise _refuse(f"the declared pool is not protectable: {problem}")
            decl = _store_declaration(declaration)
            try:
                pool_entry = cls._open_pool(declaration.pool_root, custody=custody, create=False)
                meta_entry, _created_meta = cls._open_meta(pool_entry.fd, create=False, custody=custody)
                client.ensure_control(declaration.slot_id)
                control = cls._lock_control_file(meta_entry.fd, key + ".lock", declaration, holder, custody)
                client.reap_stages(declaration.slot_id)
                established = client.establish_slot(declaration.slot_id, decl, create=create)
                if established.get("staged"):
                    client.publish_slot(
                        declaration.slot_id, established["stage_name"], established["staging_identity"],
                    )
                held = cls._grant_slot_entries(client, declaration, decl, custody)
                slot_entry = held.pop(SLOT_PIN, None)
                if slot_entry is None:
                    raise _refuse(
                        f"the declared slot {declaration.slot_root} is absent after broker establishment"
                    )
                ownership = cls(
                    declaration, custody=custody, pool=pool_entry, meta=meta_entry, controls=(control,),
                    slot=slot_entry, identity=None, record_name=key + ".json",
                    holder=holder, dirs=held, latch=latch,
                )
            except BaseException as failure:
                try:
                    _release_on_failure(custody.entries)
                except BaseException as cleanup:
                    if admitted.prevailing(failure, cleanup, *custody.entries) is cleanup:
                        raise
                raise
            ownership._store = client
            try:
                ownership._verify_held_paths()
                ownership._load_record()
                if ownership._identity is not None:
                    ownership.verify()
                cls._flock_slot_fd(slot_entry, declaration, holder)
                held_slot = identify(slot_entry)
                ownership._ensure_lifetime_lock(dev=held_slot.st_dev, ino=held_slot.st_ino)
                for held_name, held_dir in list(ownership._dir_entries.items()):
                    ownership._lock_pinned_directory(held_dir, held_name)
                if ownership._identity is None:
                    # A freshly established slot: pin what the broker created
                    # and write its first record through the broker.
                    ownership.establish(create=False)
                registered = client.register_slot(declaration.slot_id, decl, control.fd)
                ownership._store_token = registered["slot_token"]
                ownership._credential_token = registered.get("credential_token")
                return ownership
            except BaseException as failure:
                try:
                    ownership.close()
                except BaseException as cleanup:
                    if admitted.prevailing(failure, cleanup, *custody.entries) is cleanup:
                        raise
                raise
        except store_client.StoreClientError as exc:
            raise _store_refusal(exc, f"slot {declaration.slot_id}") from exc

    @staticmethod
    def _open_pool(pool_root: Path, *, custody: CustodyRoot, create: bool = False) -> CustodyEntry:
        """Open the declared real component chain, with search-only ancestors, into ``custody``."""
        return open_directory_chain(
            pool_root, custody=custody, create=create, label=f"the declared pool {pool_root}",
        )

    @staticmethod
    def _validate_declared_shape(pool_fd: int, declaration: SlotDeclaration,
                                 custody: CustodyRoot) -> Dict[str, CustodyEntry]:
        """Retain every existing directory used for initial shape validation.

        Nothing is created here.  Missing directories have no identity yet;
        present ones remain held through the lock, record and every mutation.
        Discarding these fds and reopening the names would admit a real-directory
        exchange just as surely as resolving a symlink would.
        """
        admitted = custody.admit()
        held: Dict[str, CustodyEntry] = {}
        try:
            slot = _open_child_entry(
                custody, pool_fd, declaration.slot_root.name, f"slot {declaration.slot_root}",
                missing_ok=True,
            )
            if slot is None:
                return held
            held[SLOT_PIN] = slot
            for name, path in declaration.roots:
                entry = _open_child_entry(
                    custody, slot.fd, path.name, f"root {name} ({path})", missing_ok=True,
                )
                if entry is not None:
                    held[name] = entry
            runtime = held.get("runtime_dir")
            if runtime is not None:
                entry = _open_child_entry(
                    custody, runtime.fd, "x11", "X11 interface directory", missing_ok=True,
                )
                if entry is not None:
                    held[X11_PIN] = entry
            return held
        except BaseException as failure:
            try:
                _release_on_failure(held.values())
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *held.values()) is cleanup:
                    raise
            raise

    @staticmethod
    def _grant_slot_entries(client: "store_client.StoreClient", declaration: SlotDeclaration,
                            decl: Dict[str, Any], custody: CustodyRoot) -> Dict[str, CustodyEntry]:
        """Adopt the broker-granted slot/root/x11/run descriptors into ``custody``.

        The content roots carry a per-slot group the owner (uid 1000, group vtcu)
        is not a member of, so the owner cannot open them by pathname. The
        broker — which owns them — hands the kernel-attested control-flock holder
        readable descriptors for the slot, every declared root, the X11 interface
        and the runtime ``run`` child. This authority adopts them (a
        ``/proc/self/fd`` reopen re-checks DAC and fails) and verifies each against
        the broker's attested identity; a substituted inode is refused, never
        adopted. ``flock``/``fstat`` on these held fds work without a DAC re-check;
        only path-walk name re-observation is skipped in cell mode (the broker
        attests the name→inode binding). Keys: ``@slot``, root names, ``@x11``, ``@run``.
        """
        admitted = custody.admit()
        response, fds = client.grant_slot_fd(declaration.slot_id, decl)
        names = response.get("names")
        identities = response.get("identities")
        held: Dict[str, CustodyEntry] = {}
        try:
            if not isinstance(names, list) or not isinstance(identities, dict) or len(names) != len(fds):
                raise _refuse("the broker grant named a different number of descriptors than it sent")
            for name, fd in zip(names, fds):
                entry = custody.entry(f"broker-granted {name}")
                held[name] = entry
                capture_adopt(entry, fd)
            for name, entry in held.items():
                st = identify(entry)
                want = identities.get(name)
                if not isinstance(want, list) or [st.st_dev, st.st_ino] != want:
                    raise _refuse(f"the broker-granted {name} is not the attested inode")
            return held
        except BaseException as failure:
            adopted = {entry.rec[0] for entry in held.values() if entry.rec}
            for fd in fds:
                if fd not in adopted:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            try:
                _release_on_failure(held.values())
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *held.values()) is cleanup:
                    raise
            raise

    @staticmethod
    def _open_meta(pool_fd: int, *, create: bool, custody: CustodyRoot) -> Tuple[CustodyEntry, bool]:
        """Open (creating when absent) the pool's identity directory.

        It holds this pool's lock files and identity records and nothing else:
        exclusion exists from the moment an authority is taken, before
        anything about the slot is decided, so the directory is created as
        part of taking the authority (never by a pure environment query).
        """
        admitted = custody.admit()
        brokered = _cell_required()
        created = False if brokered else mkdir_at(pool_fd, META_DIRNAME, 0o700)
        entry = custody.entry("slot identity directory")
        try:
            capture_open(entry, META_DIRNAME, _DIR_FLAGS, dir_fd=pool_fd)
        except OSError as exc:
            raise _refuse(
                f"the pool's slot identity directory cannot be opened: {exc.strerror or exc}"
            ) from exc
        try:
            st = identify(entry)
            if not stat.S_ISDIR(st.st_mode):
                raise _refuse("the pool's slot identity entry is not a directory")
            if brokered:
                # Ownership is attested by the broker (init userns): inside the
                # owner's user namespace the storage principal's uid is unmapped.
                # Bind the spelling to the attested identity; judge the mode locally.
                attested_meta = (store_client.owner_client().store_status or {}).get("meta")
                if st.st_mode & 0o022 or (
                    attested_meta and [st.st_dev, st.st_ino] != attested_meta["identity"]
                ):
                    raise _refuse(
                        f"the pool's slot identity directory is not the broker-attested private store "
                        f"(mode {stat.S_IMODE(st.st_mode):04o}, identity {st.st_dev}:{st.st_ino})"
                    )
            elif st.st_uid != os.geteuid() or st.st_mode & 0o022:
                raise _refuse(
                    f"the pool's slot identity directory is not this user's private directory "
                    f"(owner {st.st_uid}, mode {stat.S_IMODE(st.st_mode):04o})"
                )
            if created:
                _require_fresh_directory(entry.fd, "the pool's slot identity directory")
            else:
                _require_metadata_content(entry.fd)
        except BaseException as failure:
            try:
                _release_on_failure((entry,))
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, entry) is cleanup:
                    raise
            raise
        return entry, created

    @staticmethod
    def _lock_control_file(meta_fd: int, name: str, declaration: SlotDeclaration,
                           holder: str, custody: CustodyRoot) -> CustodyEntry:
        admitted = custody.admit()
        control_flags = os.O_RDONLY if _cell_required() else os.O_RDWR | os.O_CREAT
        entry = _open_at_entry(custody, meta_fd, name, control_flags, 0o600,
                               role=f"control lock {name}")
        try:
            st = identify(entry)
            if not stat.S_ISREG(st.st_mode):
                raise _refuse(f"the slot ownership lock {name} is not a regular file")
            try:
                capture_lock(entry, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    who = f" ({holder})" if holder else ""
                    raise SlotIdentityRefused(
                        f"{OWNERSHIP_REFUSED}slot {declaration.slot_root}{who} is owned by another "
                        "live authority; nothing was created, launched or removed"
                    ) from exc
                raise _refuse(
                    f"the slot ownership lock {name} cannot be taken: {exc.strerror or exc}"
                ) from exc
        except BaseException as failure:
            try:
                _release_on_failure((entry,))
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, entry) is cleanup:
                    raise
            raise
        return entry

    @staticmethod
    def _flock_slot_fd(entry: CustodyEntry, declaration: SlotDeclaration, holder: str) -> None:
        """Lock the actual, already-validated directory inode exclusively.

        Never open its pathname here: even a real directory may have replaced
        it since shape validation.  The lock is taken through ``entry``'s held
        right and recorded with it; the caller retains and releases the entry.
        """
        try:
            capture_lock(entry, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                who = f" ({holder})" if holder else ""
                raise SlotIdentityRefused(
                    f"{OWNERSHIP_REFUSED}slot directory {declaration.slot_root}{who} is owned by "
                    "another live authority; nothing was created, launched or removed"
                ) from exc
            raise _refuse(
                f"the slot directory lock {declaration.slot_root} cannot be taken: {exc.strerror or exc}"
            ) from exc

    def _lock_pinned_directory(self, entry: CustodyEntry, label: str) -> None:
        """Give one pinned root or X11 directory the lock the slot directory carries.

        An evidence writer that meets one of this owner's roots through a route
        that never passes the slot directory sees no slot in its ancestry; the
        root's own lock is what tells it the ground is owned.  A directory the
        filesystem cannot lock at all is skipped: no owner can hold a lock there.
        """
        try:
            capture_lock(entry, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                who = f" ({self._holder})" if self._holder else ""
                raise SlotIdentityRefused(
                    f"{OWNERSHIP_REFUSED}{label} of slot {self._declaration.slot_root}{who} is locked "
                    "by another live process; nothing was created, launched or removed"
                ) from exc
            if exc.errno in (errno.ENOLCK, errno.ENOSYS, errno.EOPNOTSUPP):
                return
            raise _refuse(
                f"the {label} lock of slot {self._declaration.slot_root} cannot be taken: "
                f"{exc.strerror or exc}"
            ) from exc

    def _load_record(self) -> None:
        record_stat = stat_at(self._meta_fd, self._record_name)
        if record_stat is None:
            return
        if stat.S_ISLNK(record_stat.st_mode) or not stat.S_ISREG(record_stat.st_mode):
            raise _refuse(f"the slot identity record {self._record_name} is not a regular file")
        admitted = self._custody.admit()
        entry = _open_at_entry(self._custody, self._meta_fd, self._record_name, os.O_RDONLY,
                               role="identity record (read)")
        try:
            raw = b""
            while True:
                chunk = os.read(entry.fd, 65536)
                if not chunk:
                    break
                raw += chunk
        except BaseException as failure:
            try:
                release(entry)
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, entry) is cleanup:
                    raise
            raise
        release(entry)
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise _refuse(f"the slot identity record {self._record_name} is unreadable: {exc}") from exc
        identity = identity_from_record(record)
        if identity.slot_id != self._declaration.slot_id:
            raise _refuse(
                f"the slot identity record belongs to slot {identity.slot_id!r}, "
                f"not {self._declaration.slot_id!r}"
            )
        if identity.pool_root != str(self._declaration.pool_root):
            raise _refuse(
                f"the slot identity record pins pool {identity.pool_root}, "
                f"but this authority declares {self._declaration.pool_root}"
            )
        if identity.slot_root != str(self._declaration.slot_root):
            raise _refuse(
                f"the slot identity record pins slot {identity.slot_root}, "
                f"but this authority declares {self._declaration.slot_root}"
            )
        # A record this authority wrote pins the pool, the slot and every
        # declared root before it is renamed into place.  A record that
        # carries fewer pins is truncated or forged: accepting it would let
        # ``establish`` pin the missing paths from whatever the host presents
        # now and rewrite the record to adopt them, which is the substitution
        # the record exists to refuse.  The X11 pin stays optional because it
        # is added only when the interface directory appears.
        required = {POOL_PIN, SLOT_PIN, *(name for name, _ in self._declaration.roots)}
        missing = sorted(required - {pinned.name for pinned in identity.paths})
        if missing:
            raise _refuse(
                f"the slot identity record {self._record_name} does not pin "
                f"{', '.join(missing)}; an incomplete record is refused, never "
                "completed, re-pinned or rewritten from the host"
            )
        self._identity = identity

    # ── State ───────────────────────────────────────────────────────

    @property
    def declaration(self) -> SlotDeclaration:
        return self._declaration

    @property
    def custody(self) -> CustodyRoot:
        """This authority's custody root: every descriptor it holds, or holds uncertainly."""
        return self._custody

    @property
    def pool_root(self) -> Path:
        return self._declaration.pool_root

    @property
    def slot_root(self) -> Path:
        return self._declaration.slot_root

    def roots(self) -> Dict[str, Path]:
        return {name: path for name, path in self._declaration.roots}

    def root_path(self, name: str) -> Path:
        """The frozen absolute path of one declared root."""
        return self._declaration.root_path(name)

    def identity(self) -> SlotIdentity:
        """The identity this authority pinned, or a refusal before ``establish``."""
        self._refuse_latched()
        if self._identity is None:
            raise _refuse(f"the slot {self._declaration.slot_root} has no pinned identity yet")
        return self._identity

    def refusal(self) -> Optional[str]:
        """The latched refusal of this authority, or ``None`` while it holds.

        Its own refusal - what it observed itself - names its first cause;
        otherwise its holder's latch (``AuthorityLatch``) refuses it as
        unknown (``AUTHORITY_UNKNOWN_REFUSAL``).  Neither is ever cleared.
        """
        own = self._refusal
        if own:
            return own
        if self._latch.authority_unknown:
            return AUTHORITY_UNKNOWN_REFUSAL
        return None

    def _refuse_latched(self) -> None:
        """Raise the latched refusal (``refusal()``): every check that admits a use of this authority makes it.

        The holder's latch is read here, at the check itself, so a check made
        after the holder's one store that latched it refuses - whatever the
        holder does or fails to do after that store.
        """
        refusal = self.refusal()
        if refusal is not None:
            raise SlotIdentityRefused(refusal)

    def lock_fds(self) -> Tuple[int, ...]:
        return self._lock_fds

    def dup_sync_fd(self, custody: CustodyRoot) -> Tuple[int, Tuple[int, int]]:
        """A duplicate of the regular-file lifetime lock for a sandbox to inherit.

        Returns ``(caller-owned fd >= 3, CLOEXEC; (st_dev, st_ino) of the
        regular-file lifetime lock)``.  Taken and verified atomically under
        ``self._lock``; :class:`SlotIdentityRefused` when the authority is
        closed, refused, or has no lifetime lock yet.  NEVER a directory fd:
        the authoritative slot-directory lock stays in this process, and the
        one descriptor a sandbox carries (``bwrap --sync-fd``) is this
        regular pool-local file — a payload that reaches it through
        ``/proc/<pid>/fd`` gains no directory traversal, no record write,
        and no way to release the flock.  The expected identity is the one
        the held descriptor was acquired as — never read from the duplicate
        and never from a request — and the duplicate is only taken while the
        held descriptor still names it, so a caller can prove what it is
        about to inherit, and there is no fallback to the directory
        descriptor.  The duplicate is registered in the caller's ``custody``
        before it is taken: a return value an interruption discards is still
        accountable there.  A duplicate whose refusal check ran before the
        holder latched the authority unknown completes into that custody;
        one checked after refuses.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            source = self._lifetime_entry
            if source is None:
                raise _refuse(
                    f"the slot {self._declaration.slot_root} holds no sandbox-lifetime lock yet"
                )
            held = identify(source)
            duplicate = self._duplicate(source, "sandbox-lifetime lock duplicate", custody)
            return duplicate, (held.st_dev, held.st_ino)

    def dup_dir_fd(self, name: str, custody: CustodyRoot) -> int:
        """A caller-owned CLOEXEC verified directory descriptor (fd >= 3) for
        one pinned path, registered in the caller's ``custody``.

        The duplicate names the same verified inode as the authority's held
        descriptor; the caller closes it and the authority's own copy is
        unaffected.  Host-side helpers only — a sandbox never receives any
        of these (``dup_sync_fd`` is the one sandbox-lifetime descriptor,
        and it is a regular file, never a directory).
        """
        with self._lock:
            source = self.dir_fd(name)
            if not stat.S_ISDIR(os.fstat(source).st_mode):
                raise _refuse(f"the pinned path {name!r} is not a directory")
            held = self._held_entry(name)
            assert held is not None
            return self._duplicate(held, f"pinned {name} duplicate", custody)

    def dup_meta_fd(self, custody: CustodyRoot) -> int:
        """A caller-owned CLOEXEC duplicate of the held identity-metadata directory.

        Readers of this pool's records (the evidence sink's owner enumeration)
        use this very directory, never the metadata name: a name can be
        exchanged after the authority adopted its directory.  The duplicate
        is registered in the caller's ``custody``.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            return self._duplicate(self._meta_entry, "slot identity directory duplicate", custody)

    @staticmethod
    def _duplicate(source: CustodyEntry, role: str, custody: CustodyRoot) -> int:
        """A close-on-exec duplicate of a held entry at fd 3 or above, taken into ``custody``.

        One ``F_DUPFD_CLOEXEC`` call: there is no intermediate descriptor
        below 3 to move and close.  A duplicate always lands in its caller's
        reachable root: there is no bare-number form whose record nobody
        could find.  A held entry that no longer names the inode it was
        acquired as is refused (``descriptor_custody.capture_dup``).
        """
        try:
            return capture_dup(custody.entry(role, parent=source), source)
        except CustodyError as exc:
            raise _refuse(f"the {role} cannot be taken: {exc}") from exc

    def retain_uncertain(self, entries: Iterable[CustodyEntry]) -> None:
        """Keep accountability for duplicates of this authority's locks whose close is in doubt.

        A duplicate of a lock-bearing descriptor (the sandbox-lifetime lock a
        command carries) shares its lock: when its close outcome is uncertain
        the lock may still be held through it, wherever it lives.  The
        authority retains those records, latches a refusal before any new
        command, duplicate, verification or claim, and names them when it is
        closed.  Nothing clears it: a later close, shutdown or free lock is
        not proof the duplicate is gone.
        """
        holding(self._lock, self._retain_uncertain, entries)

    def _retain_uncertain(self, entries: Iterable[CustodyEntry]) -> None:
        """``retain_uncertain`` under the authority's lock."""
        own = list(self._custody.walk())
        for entry in entries:
            if entry.state != UNCERTAIN or entry.closing:
                continue  # not a settled doubt (a close still under way elsewhere settles itself)
            if all(entry is not known for known in (*self._doubted, *own)):
                self._doubted.append(entry)
        if self._doubted and not self._refusal:
            self._refusal = (
                IDENTITY_REFUSED + "a duplicate of this authority's lock has an uncertain close outcome ("
                + ", ".join(f"{entry.role} fd {entry.number}" for entry in self._doubted)
                + "); the lock may still be held through it, so nothing new is built on this authority; "
                "descriptor numbers are not retry capabilities"
            )

    def doubted(self) -> List[CustodyEntry]:
        """Every record whose close outcome is uncertain: this authority's own and retained duplicates."""
        return [*self._custody.uncertain(), *self._doubted]

    def evidence(self) -> Dict[str, Any]:
        return {
            **self._declaration.evidence(),
            "identity": self._identity.evidence() if self._identity is not None else None,
            "locks": (
                len(self._lock_fds)
                + (1 if self._slot_lock_fd is not None else 0)
                + (1 if self._lifetime_lock_fd is not None else 0)
            ),
            "record": f"{self._declaration.pool_root / META_DIRNAME / self._record_name}",
            "refusal": self.refusal(),
        }

    # ── Establishment and verification ──────────────────────────────

    def establish(self, *, create: bool = False) -> SlotIdentity:
        """Pin the slot, its declared roots and the X11 directory; idempotent.

        A slot that already carries a record is verified against it and only
        paths the record does not pin yet are added — an existing pin is never
        replaced, and a record missing a required pin is refused by
        ``_load_record`` before it gets here.  ``create`` lets this authority
        create what is missing (the first start of a slot); without it a
        missing path is a refusal.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            try:
                self._establish(create=create)
            except SlotIdentityRefused as exc:
                self._refusal = str(exc)
                raise
            return self.identity()

    def _establish(self, *, create: bool) -> None:
        # Names are only compared with the initially held descriptors.  Neither
        # pinning nor creating children may acquire a replacement directory.
        self._verify_held_paths()
        pins: Dict[str, PinnedPath] = {}
        if self._identity is not None:
            self._verify_identity(self._identity)
            pins = {item.name: item for item in self._identity.paths}

        pins[POOL_PIN] = self._pin_fd(POOL_PIN, self._pool_fd, existing=pins.get(POOL_PIN))
        slot_fd = self._directory_fd(
            SLOT_PIN, self._pool_fd, self._declaration.slot_root.name,
            existing=pins.get(SLOT_PIN), create=create,
        )
        pins[SLOT_PIN] = self._pin_fd(SLOT_PIN, slot_fd, existing=pins.get(SLOT_PIN))
        held_slot = os.fstat(slot_fd)
        self._ensure_lifetime_lock(dev=held_slot.st_dev, ino=held_slot.st_ino)

        for root_name, root_path in self._declaration.roots:
            root_fd = self._directory_fd(
                root_name, slot_fd, root_path.name, existing=pins.get(root_name), create=create,
            )
            pins[root_name] = self._pin_fd(root_name, root_fd, existing=pins.get(root_name))

        runtime_fd = self._dir_fds.get("runtime_dir")
        if runtime_fd is not None and (create or X11_PIN in pins or X11_PIN in self._dir_fds):
            x11_fd = self._directory_fd(
                X11_PIN, runtime_fd, "x11", existing=pins.get(X11_PIN), create=create,
            )
            pins[X11_PIN] = self._pin_fd(X11_PIN, x11_fd, existing=pins.get(X11_PIN))

        self._verify_held_paths()

        identity = SlotIdentity(
            slot_id=self._declaration.slot_id,
            pool_root=str(self._declaration.pool_root),
            slot_root=str(self._declaration.slot_root),
            paths=tuple(pins[key] for key in sorted(pins)),
        )
        if identity.paths != (self._identity.paths if self._identity else ()):
            self._write_record(identity)
        self._identity = identity

    def _root_or_none(self, name: str) -> Optional[Path]:
        for key, path in self._declaration.roots:
            if key == name:
                return path
        return None

    def _held_entry(self, name: str) -> Optional[CustodyEntry]:
        if name == POOL_PIN:
            return self._pool_entry
        if name == SLOT_PIN:
            return self._slot_entry
        return self._dir_entries.get(name)

    def _held_fd(self, name: str) -> Optional[int]:
        held = self._held_entry(name)
        return held.fd if held is not None else None

    def _directory_fd(self, name: str, parent_fd: int, child: str, *,
                      existing: Optional[PinnedPath], create: bool) -> int:
        """Keep an initial descriptor, or create a previously absent directory once."""
        if self._store is not None:
            # Protected names are the broker's to create; this authority pins
            # what establishment already published and refuses anything absent.
            create = False
        held = self._held_fd(name)
        if held is not None:
            # In a cell the content roots carry a per-slot group the owner lacks:
            # a path-walk name re-observation is EACCES. The broker attests the
            # name→inode binding (it granted this fd against the record); the held
            # fd's durable identity is checked by _verify_identity.
            if self._store is None and not self._delegated:
                _check_held_directory(parent_fd, child, held, name)
            return held
        if existing is not None:
            raise _refuse(f"the pinned {name} is gone; nothing re-creates it")
        if not create:
            raise _refuse(f"the declared {name} does not exist")
        if name == SLOT_PIN:
            self._create_slot()
            assert self._slot_lock_fd is not None
            return self._slot_lock_fd
        admitted = self._custody.admit()
        entry = _create_fresh_entry(self._custody, parent_fd, child, f"the declared {name}")
        try:
            self._lock_pinned_directory(entry, name)
        except BaseException as failure:
            try:
                _release_on_failure((entry,))
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, entry) is cleanup:
                    raise
            raise
        self._dir_entries[name] = entry
        return entry.fd

    def _create_slot(self) -> None:
        """Create the slot, every declared root and the X11 directory, held before named.

        The layout is built inside a private staging directory of the pool's
        0700 metadata directory, where only this authority has an entry, then
        locked, then given its declared name with ``RENAME_NOREPLACE``.  The
        inode that appears under the slot's name is therefore the inode held,
        locked, pinned and recorded here; a slot name that already exists —
        however it got there — is refused, never replaced or adopted.
        """
        declaration = self._declaration
        _renameat2_function()
        stage_name = f"{STAGE_PREFIX}{self._record_name[len('slot-'):-len('.json')]}-{secrets.token_hex(16)}"
        stage: Optional[CustodyEntry] = None
        entries: Dict[str, CustodyEntry] = {}
        published = False
        # Two cleanups, two contests at most: the discard's and the release's.
        admitted = self._custody.admit(2)
        try:
            stage = _create_fresh_entry(self._custody, self._meta_fd, stage_name, "the slot staging directory")
            for root_name, root_path in declaration.roots:
                entries[root_name] = _create_fresh_entry(
                    self._custody, stage.fd, root_path.name, f"the declared {root_name}",
                )
            runtime = entries.get("runtime_dir")
            if runtime is not None:
                entries[X11_PIN] = _create_fresh_entry(
                    self._custody, runtime.fd, "x11", "the X11 interface directory",
                )
            self._flock_slot_fd(stage, declaration, self._holder)
            for held_name, held in entries.items():
                self._lock_pinned_directory(held, held_name)
            _check_held_directory(self._meta_fd, stage_name, stage.fd, "the slot staging directory")
            try:
                rename_noreplace(self._meta_fd, stage_name, self._pool_fd, declaration.slot_root.name)
            except FileExistsError as exc:
                raise _refuse(
                    f"the declared slot {declaration.slot_root} appeared after initial shape "
                    "validation; it is not adopted"
                ) from exc
            except OSError as exc:
                raise _refuse(
                    f"the declared slot {declaration.slot_root} cannot be published atomically: "
                    f"{exc.strerror or exc}"
                ) from exc
            published = True
            _check_held_directory(
                self._pool_fd, declaration.slot_root.name, stage.fd, f"slot {declaration.slot_root}",
            )
            for root_name, root_path in declaration.roots:
                _check_held_directory(stage.fd, root_path.name, entries[root_name].fd, f"root {root_name}")
            if X11_PIN in entries:
                _check_held_directory(
                    entries["runtime_dir"].fd, "x11", entries[X11_PIN].fd, "X11 interface directory",
                )
        except BaseException as failure:
            # Each cleanup's exception takes the failure's place only when it outranks it; one that does not
            # leaves the next cleanup to run, and what neither finished stays in this authority's custody, which
            # keeps each contest with the staged entries.  A discard that did not finish may leave the
            # staging tree's names behind: its contest owes that residue, whatever the release settles.
            if not published:
                try:
                    self._discard_stage(
                        stage.fd if stage is not None else None, stage_name,
                        {held_name: held.fd for held_name, held in entries.items()},
                    )
                except BaseException as cleanup:
                    if admitted.prevailing(
                        failure, cleanup, *entries.values(), *([stage] if stage is not None else []),
                        residue=stage_name,
                    ) is cleanup:
                        raise
            try:
                _release_on_failure([*entries.values(), *([stage] if stage is not None else [])])
            except BaseException as cleanup:
                if admitted.prevailing(
                    failure, cleanup, *entries.values(), *([stage] if stage is not None else []),
                ) is cleanup:
                    raise
            raise
        self._slot_entry = stage
        self._dir_entries.update(entries)

    def _discard_stage(self, stage_fd: Optional[int], stage_name: str, fds: Dict[str, int]) -> None:
        """Remove what an unpublished staging directory holds; only empty directories go.

        Refuse an already-changed name; confine the actual removal to this
        metadata directory. Unlink by name is not an atomic inode comparison.
        """

        def remove(parent_fd: int, name: str, held_fd: int) -> None:
            try:
                remove_slot_entry(self._meta_fd, parent_fd, name, os.fstat(held_fd))
            except OSError:
                pass

        runtime_fd = fds.get("runtime_dir")
        if X11_PIN in fds and runtime_fd is not None:
            remove(runtime_fd, "x11", fds[X11_PIN])
        if stage_fd is not None:
            for root_name, root_path in self._declaration.roots:
                if root_name in fds:
                    remove(stage_fd, root_path.name, fds[root_name])
            remove(self._meta_fd, stage_name, stage_fd)

    @staticmethod
    def _reap_stale_stages(meta_fd: int, key: str, custody: CustodyRoot) -> None:
        """Drop empty staging trees a crashed creation of this very slot left behind.

        Called only while the slot's control lock is held, so no other creation
        of this slot can be in flight.  Anything that is not an empty directory
        tree is left alone.
        """
        prefix = f"{STAGE_PREFIX}{key[len('slot-'):]}-"
        try:
            names = [name for name in os.listdir(meta_fd) if name.startswith(prefix)]
        except OSError:
            return

        def remove(parent: int, name: str, depth: int) -> None:
            if depth > 4:
                return
            admitted = custody.admit()
            child = custody.entry(f"stale staging directory {name}")
            try:
                capture_open(child, name, _DIR_FLAGS, dir_fd=parent)
            except OSError:
                return
            try:
                try:
                    require_same_mount(parent, child.fd)
                except OSError:
                    pass  # a different or unknown mount is not stale-stage custody
                else:
                    for item in os.listdir(child.fd):
                        remove(child.fd, item, depth + 1)
                    try:
                        remove_slot_entry(meta_fd, parent, name, identify(child))
                    except OSError:
                        pass  # nonempty, changed, or not within this metadata root
            except BaseException as failure:
                try:
                    release(child)
                except BaseException as cleanup:
                    if admitted.prevailing(failure, cleanup, child) is cleanup:
                        raise
                raise
            release(child)

        for name in names:
            remove(meta_fd, name, 0)

    def _ensure_lifetime_lock(self, *, dev: int, ino: int) -> None:
        """Take the sandbox-lifetime lock for the slot's inode (idempotent).

        A regular pool-local file named after the slot's ``(st_dev, st_ino)``
        is opened through ``open_at`` (``O_NOFOLLOW``, 0600) and flocked
        non-blocking while the slot directory's inode lock is held.  A
        sandbox inherits a duplicate of this regular file — never a directory
        descriptor, which would let the payload walk out of its mounts
        through ``/proc/<pid>/fd`` — so the authority stays held for the
        sandbox's lifetime without granting the payload any traversal, any
        record write, or any way to release the flock (another process's
        ``open`` is a different open file description, and unlocking needs
        this one).  A fresh authority is refused while a former owner's
        sandbox still holds it.  There is no fallback to the directory
        descriptor.
        """
        if self._lifetime_entry is not None:
            return
        name = f"inode-{dev}-{ino}.lock"
        admitted = self._custody.admit()
        lifetime_flags = os.O_RDONLY if self._store is not None else os.O_RDWR | os.O_CREAT
        entry = _open_at_entry(self._custody, self._meta_fd, name, lifetime_flags, 0o600,
                               role="sandbox-lifetime lock")
        try:
            st = identify(entry)
            if not stat.S_ISREG(st.st_mode):
                raise _refuse(f"the sandbox-lifetime lock {name} is not a regular file")
            try:
                capture_lock(entry, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    who = f" ({self._holder})" if self._holder else ""
                    raise SlotIdentityRefused(
                        f"{OWNERSHIP_REFUSED}slot {self._declaration.slot_root}{who} is still "
                        "held by a live sandbox of a former authority; nothing was created, "
                        "launched or removed"
                    ) from exc
                raise _refuse(
                    f"the sandbox-lifetime lock {name} cannot be taken: {exc.strerror or exc}"
                ) from exc
        except BaseException as failure:
            try:
                _release_on_failure((entry,))
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, entry) is cleanup:
                    raise
            raise
        self._lifetime_entry = entry

    def _pin_fd(self, name: str, fd: int, *, existing: Optional[PinnedPath]) -> PinnedPath:
        """Read all pin fields from the retained descriptor, including its own fsid."""
        st = os.fstat(fd)
        fsid, generation = _fsid_of_fd(fd), _inode_generation(fd)
        if existing is not None:
            _check_durable_identity(existing, st, fsid, generation, name)
            return existing
        if name == POOL_PIN:
            path = self._declaration.pool_root
        elif name == SLOT_PIN:
            path = self._declaration.slot_root
        elif name == X11_PIN:
            path = self._declaration.root_path("runtime_dir") / "x11"
        else:
            path = self._declaration.root_path(name)
        return PinnedPath(
            name=name, path=str(path), kind="dir", st_dev=st.st_dev, st_ino=st.st_ino,
            fsid=fsid, generation=generation,
        )

    def _write_record(self, identity: SlotIdentity) -> None:
        if self._store is not None:
            try:
                self._store.write_record(self._declaration.slot_id, identity.to_record())
            except store_client.StoreClientError as exc:
                raise _store_refusal(exc, "the identity record") from exc
            return
        name = self._record_name
        temp = f"{name}.tmp-{secrets.token_hex(6)}"
        payload = json.dumps(identity.to_record(), sort_keys=True).encode("utf-8")
        # Two cleanups, two contests at most: the unwritten record's release and the name's unlink.
        admitted = self._custody.admit(2)
        entry = _open_at_entry(self._custody, self._meta_fd, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                               0o600, role="identity record (write)")
        try:
            try:
                written = 0
                while written < len(payload):
                    written += os.write(entry.fd, payload[written:])
                os.fsync(entry.fd)
            except BaseException as unwritten:
                try:
                    release(entry)
                except BaseException as cleanup:
                    if admitted.prevailing(unwritten, cleanup, entry) is cleanup:
                        raise
                raise
            release(entry)
            os.rename(temp, name, src_dir_fd=self._meta_fd, dst_dir_fd=self._meta_fd)
        except BaseException as failure:
            try:
                os.unlink(temp, dir_fd=self._meta_fd)
            except BaseException as cleanup:
                # The temporary record's name, kept with its descriptor's entry: an unlink that did not
                # finish leaves that name, never a descriptor, behind - a residue its contest owes after the
                # entry is settled, unless the unlink found no such name.
                if admitted.prevailing(failure, cleanup, entry, residue=temp) is cleanup:
                    raise
            raise

    def verify(self) -> SlotIdentity:
        """Re-check every pinned path against the live host; refuse on any change.

        Uses the retained descriptors and comparison-only name observations,
        with no command or allocation of host state, before every dispatch,
        claim and wipe: a slot replaced after its proof never gets
        a payload.  The comparison is the durable identity — filesystem id,
        inode number, and generation where the record pinned one — never the
        raw device number a reboot may renumber.  The authority's lock is held
        through ``holding`` (``lock_custody``): ``stop()`` asks this on its way
        down (``dir_fd``), and no interruption leaves a level behind for another
        thread's dispatch, close or finalizer to wait on.
        """
        return holding(self._lock, self._verify_held)

    def _verify_held(self) -> SlotIdentity:
        """``verify`` under the authority's lock."""
        if self._closed:
            raise _refuse("this slot authority is closed")
        self._refuse_latched()
        if self._identity is None:
            return self.establish(create=False)
        try:
            self._verify_identity(self._identity)
        except SlotIdentityRefused as exc:
            self._refusal = str(exc)
            raise
        return self._identity

    def verify_declaration(self, spec: Any) -> SlotDeclaration:
        """Refuse a spec that no longer declares the paths this authority froze.

        The declaration is judged by the same rule that froze it (absolute,
        lexical, all roots direct children of one slot), then compared with
        the frozen paths: a spec mutated after the authority was taken — a
        root re-pointed inside the same slot, a slot re-pointed inside the
        same pool — is refused instead of being planned around.  A closed
        authority and an already-latched refusal are honoured first, under
        the authority's lock.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            try:
                current = declared_roots(spec)
                slot_root = slot_root_for(spec)
            except SlotIdentityRefused as exc:
                self._refusal = str(exc)
                raise
            if current != self._declaration.roots or slot_root != self._declaration.slot_root:
                detail = (
                    f"{IDENTITY_REFUSED}the declaration now names slot {slot_root} with roots "
                    f"{ {name: str(path) for name, path in current} }; this authority froze slot "
                    f"{self._declaration.slot_root} with roots "
                    f"{ {name: str(path) for name, path in self._declaration.roots} }"
                )
                self._refusal = detail
                raise SlotIdentityRefused(detail)
            return self._declaration

    def _verify_held_paths(self) -> None:
        """Compare live names with retained inodes without ever switching authority."""
        self._release_leftovers()
        admitted = self._custody.admit()
        live_pool = self._open_pool(self._declaration.pool_root, custody=self._custody)
        try:
            if descriptor_identity(live_pool.fd) != descriptor_identity(self._pool_fd):
                raise _refuse("the declared pool changed from its initially opened directory")
        except BaseException as failure:
            try:
                release(live_pool)
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, live_pool) is cleanup:
                    raise
            raise
        release(live_pool)
        self._refuse_uncertain_custody()
        _check_held_directory(
            self._pool_fd, META_DIRNAME, self._meta_fd, "the pool's slot identity directory",
        )
        slot_fd = self._slot_lock_fd
        if slot_fd is None:
            return
        _check_held_directory(
            self._pool_fd, self._declaration.slot_root.name, slot_fd,
            f"slot {self._declaration.slot_root}",
        )
        if self._store is None and not self._delegated:
            for name, path in self._declaration.roots:
                held = self._dir_fds.get(name)
                if held is not None:
                    _check_held_directory(slot_fd, path.name, held, f"root {name} ({path})")
            x11_fd = self._dir_fds.get(X11_PIN)
            if x11_fd is not None:
                runtime_fd = self._dir_fds.get("runtime_dir")
                if runtime_fd is None:
                    raise _refuse("the held X11 directory has no held runtime root")
                _check_held_directory(runtime_fd, "x11", x11_fd, "X11 interface directory")
        # In a cell the per-slot content group denies the owner a path-walk
        # re-observation of roots/x11; the broker attests those name→inode
        # bindings and _verify_identity checks each held fd's durable identity.

    def _verify_identity(self, identity: SlotIdentity) -> None:
        self._verify_held_paths()
        for pinned in identity.paths:
            fd = self._held_fd(pinned.name)
            if fd is None:
                raise _refuse(f"the pinned {pinned.name} path {pinned.path} is gone")
            _check_durable_identity(
                pinned, os.fstat(fd), _fsid_of_fd(fd), _inode_generation(fd),
                f"pinned {pinned.name} path {pinned.path}",
            )

    # ── Descriptors and cleanup ─────────────────────────────────────

    def dir_fd(self, name: str) -> int:
        """A verified descriptor for one pinned path, owned by this authority.

        Borrowed for the authority's lifetime and closed by ``close()``: it is
        never used as a mount source (each command opens its own descriptors),
        so a caller must not close it.  The authority's lock is held through
        ``holding``, as in ``verify``: ``stop()`` and ``revoke()`` ask this
        about the display socket.
        """
        return holding(self._lock, self._dir_fd_held, name)

    def _dir_fd_held(self, name: str) -> int:
        """``dir_fd`` under the authority's lock."""
        identity = self.verify()
        pinned = identity.pinned(name)
        if pinned is None:
            raise _refuse(f"the slot authority pins no path named {name!r}")
        held = self._held_fd(name)
        if held is None:
            raise _refuse(f"the pinned {name} has no retained descriptor")
        return held

    def root_fd(self, name: str) -> int:
        """The verified descriptor for one declared root."""
        if self._root_or_none(name) is None:
            raise _refuse(f"the worker declares no root named {name!r}")
        return self.dir_fd(name)

    def held_dir_fd(self, name: str) -> int:
        """A held broker-granted directory descriptor without a record pin (``@run``).

        The runtime ``run`` child is content-grant ground, not a pinned root; the
        owner reaches it only through the descriptor the broker granted. Borrowed
        for the authority's lifetime (closed by ``close()``); the caller passes it
        to a flock-bound content executor and never closes it itself.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            self.verify()
            held = self._held_fd(name)
            if held is None:
                raise _refuse(f"the slot authority holds no descriptor named {name!r}")
            return held

    def wipe_roots(self, *, names: Optional[Sequence[str]] = None) -> List[str]:
        """Remove everything inside the selected declared roots; report what could not go.

        ``names=None`` selects every declared root except ``artifact_root``:
        a reset clears the worker's XDG state and spares the artifacts the
        worker produced.  Explicit ``names`` must all be declared roots — an
        unknown name is refused before anything is removed at all.

        Never follows a symlink: a symlink inside a root is unlinked, not
        traversed, so a payload cannot point the wipe at another owner's
        tree.  Only the pinned roots are touched, through a readable
        descriptor opened relative to the pinned slot or, for the X11
        directory's parent, kept open around the pinned interface directory
        (whose own inode is never removed, only its contents are cleared —
        and only at the top level of the root that holds it).  A slot (or
        root) that is no longer the pinned inode raises
        ``SlotIdentityRefused`` and nothing is removed at all: a substituted
        tree is never wiped.  The returned list is the per-child removal
        failures met inside an identity-verified root.
        """
        with self._lock:
            if names is None:
                selected: List[str] = [
                    root_name for root_name, _ in self._declaration.roots
                    if root_name != "artifact_root"
                ]
            else:
                declared = {root_name for root_name, _ in self._declaration.roots}
                for name in names:
                    if name not in declared:
                        raise _refuse(f"the worker declares no root named {name!r}")
                selected = list(dict.fromkeys(names))
            identity = self.verify()
            errors: List[str] = []
            x11_pin = identity.pinned(X11_PIN)
            if self._store is not None:
                if self._store_token is None:
                    raise _refuse(
                        "this slot authority holds no protected-storage registration; nothing was wiped"
                    )
                try:
                    wiped = self._store.wipe_roots(
                        self._declaration.slot_id, self._store_token, selected,
                        preserve_x11=x11_pin is not None,
                    )
                except store_client.StoreClientError as exc:
                    raise _store_refusal(exc, "the reset") from exc
                return list(wiped.get("errors", []))
            for root_name in selected:
                pinned = identity.pinned(root_name)
                if pinned is None:
                    errors.append(f"root {root_name} has no pinned identity; nothing was wiped")
                    continue
                preserve = {"x11"} if (
                    x11_pin is not None and Path(x11_pin.path).parent == Path(pinned.path)
                ) else set()
                try:
                    fd = self._readable_root(pinned, identity, root_name)
                except SlotIdentityRefused as exc:
                    errors.append(str(exc))
                    continue
                try:
                    self._wipe_dir(fd, fd, pinned.path, errors, preserve)
                finally:
                    _close_quietly(fd)
            return errors

    def _readable_root(self, pinned: PinnedPath, identity: SlotIdentity, root_name: str) -> int:
        """A readable descriptor for one pinned root, verified against its pin.

        ``O_PATH`` descriptors cannot be listed, so the wipe opens the root
        read-only relative to its pinned parent and checks the resulting inode
        before anything is removed: the tree that is wiped is the one the
        record pins, not whatever the pathname names now.
        """
        if pinned.name == POOL_PIN or pinned.name == X11_PIN:
            raise _refuse(f"the {pinned.name} pin is not a declared root")
        slot_pin = identity.pinned(SLOT_PIN)
        if slot_pin is None:
            raise _refuse("the slot identity record pins a root without its slot")
        parent = self.dir_fd(SLOT_PIN)
        try:
            fd = open_reset_directory(parent, Path(pinned.path).name)
        except OSError as exc:
            raise _refuse(f"pinned root {root_name} cannot be opened on the slot mount: {exc}") from exc
        try:
            st = os.fstat(fd)
            _check_durable_identity(
                pinned, st, _fsid_of_fd(fd), _inode_generation(fd),
                f"pinned root {root_name} ({pinned.path})",
            )
        except BaseException:
            _close_quietly(fd)
            raise
        return fd

    def _wipe_dir(self, root: int, fd: int, label: str, errors: List[str],
                  preserve: Optional[set[str]] = None) -> None:
        try:
            entries = sorted(os.listdir(fd))
        except OSError as exc:
            errors.append(f"{label} cannot be listed: {exc.strerror or exc}")
            return
        for entry in entries:
            try:
                st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"{label}/{entry} cannot be observed: {exc.strerror or exc}")
                continue
            try:
                if stat.S_ISDIR(st.st_mode):
                    child = open_reset_directory(fd, entry)
                    try:
                        held = os.fstat(child)
                        if (st.st_dev, st.st_ino) != (held.st_dev, held.st_ino):
                            raise OSError(errno.ESTALE, "directory changed before descent")
                        # The preserve set is a top-level-only decision: the
                        # pinned X11 interface directory's inode survives, its
                        # contents do not — a nested "x11" is payload state
                        # like any other and is wiped.
                        before = len(errors)
                        self._wipe_dir(root, child, f"{label}/{entry}", errors)
                        if len(errors) == before and (not preserve or entry not in preserve):
                            remove_slot_entry(root, fd, entry, held)
                    finally:
                        _close_quietly(child)
                else:
                    remove_slot_entry(root, fd, entry, st)
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"{label}/{entry} cannot be removed: {exc.strerror or exc}")

    def _held_entries(self) -> List[CustodyEntry]:
        """The descriptors this authority holds as itself, in release order."""
        return [
            *self._control_entries,
            *(() if self._slot_entry is None else (self._slot_entry,)),
            *(() if self._lifetime_entry is None else (self._lifetime_entry,)),
            *self._dir_entries.values(), self._meta_entry, self._pool_entry,
        ]

    def _release_leftovers(self) -> None:
        """Release what an interrupted operation of this authority left registered.

        Every operation of an authority runs under its lock, so a registered
        entry that is none of its held descriptors belongs to an operation an
        interruption kept from releasing it (a probe, record or stale-stage
        descriptor).  It was accountable all along; this returns it at the
        next operation instead of at ``close()``.
        """
        held = self._held_entries()
        leftovers = [entry for entry in self._custody.entries if entry.held and all(entry is not own for own in held)]
        if leftovers:
            interrupted = release_all(leftovers)
            if interrupted:
                raise interrupted[0]

    def _refuse_uncertain_custody(self) -> None:
        """Refuse once a descriptor of this authority has an uncertain close outcome.

        A close that failed, or a number that no longer named the descriptor
        it was taken for, may leave a lock or a directory held where this
        authority cannot see it: the slot fails closed instead.  The same
        holds for a retained duplicate of one of its locks (``retain_uncertain``).
        """
        uncertain = self.doubted()
        if uncertain:
            raise _refuse(
                "a descriptor close outcome of this authority is uncertain ("
                + ", ".join(f"{entry.role} fd {entry.number}" for entry in uncertain)
                + "); descriptor numbers are not retry capabilities"
            )

    def export_grant(self) -> Dict[str, Any]:
        """Lend the held descriptors a slot-credential init needs.

        The main owner keeps its control flock and registration; it lends the
        pool/meta/slot/root/x11/run/lifetime descriptors (their open file descriptions
        are shared over SCM_RIGHTS, so the flocks travel) and the record name. The
        init adopts them into a delegated authority and reads the record itself. This
        authority's own copies are unaffected; the caller closes only its duplicates.
        """
        with self._lock:
            if self._closed:
                raise _refuse("this slot authority is closed")
            self._refuse_latched()
            self.verify()
            entries: Dict[str, Optional[CustodyEntry]] = {
                POOL_PIN: self._pool_entry,
                "@meta": self._meta_entry,
                SLOT_PIN: self._slot_entry,
                "@lifetime": self._lifetime_entry,
            }
            entries.update(self._dir_entries)
            fds: Dict[str, int] = {}
            identities: Dict[str, List[int]] = {}
            for name, entry in entries.items():
                if entry is None:
                    continue
                st = identify(entry)
                fds[name] = entry.fd
                identities[name] = [st.st_dev, st.st_ino]
            return {"slot_id": self._declaration.slot_id, "record_name": self._record_name,
                    "fds": fds, "identities": identities}

    def revocation(self) -> Optional[Dict[str, str]]:
        """The broker's answer to this authority's release (see ``_revocation``)."""
        return None if self._revocation is None else dict(self._revocation)

    def close(self) -> None:
        """Release this authority's descriptors, never retrying an attempted fd.

        ``_closed`` rejects new uses; it does not certify that cleanup
        completed.  Every descriptor this authority took is in its custody
        root, so one that never reached a field (an acquisition or a creation
        interrupted halfway) is released here as well.  Each close takes the
        descriptor's right before ``close(2)`` runs: no number is closed
        twice, and none is judged by whatever occupies it now.  An
        interruption cannot land inside an attempt, and one that lands
        inside an attempt's identity check does not stop the others; one
        delivered between attempts propagates at once.  Either way a
        descriptor it reached before its attempt stays held and is attempted
        by the next ``close()``, which is the re-entry point for an
        interrupted release.  A close that failed, a number that no longer
        named its descriptor, and a retained duplicate of one of its locks
        whose close is in doubt are uncertain: that obligation stays visible
        on every later close.  Sandbox copies of the lifetime lock may still
        outlive this process's copies.

        Completion boundary (cell mode).  A return without an exception means
        the broker answered the release BEFORE this authority's control flock
        was given up: it either revoked the slot's credential - the fresh-gid
        record durable, every structural directory re-gowned - or had bound
        none.  It does not mean the slot's next generation is ready: that
        completes later, and until then every claim of the slot is refused
        ``slot_transition_pending``.  Without that answer (the broker was
        lost, refused, or could not re-gown the structure in time) the
        descriptors are released all the same - the broker revokes when it
        observes the released flock, or at its next start - and this and
        every later ``close()`` refuses: the release is never reported
        complete on an unacknowledged revocation.
        """
        holding(self._lock, self._release_held)

    def _release_held(self) -> None:
        """``close()`` under the authority's lock."""
        if self._store is not None and self._store_token is not None:
            # Asked while the control flock is still held, so the broker revokes for the
            # holder it can still attest. Its answer is kept; no answer is never read as one.
            try:
                reply = self._store.deregister_slot(self._declaration.slot_id, self._store_token)
            except (store_client.StoreClientError, OSError) as exc:
                self._revocation = {
                    "state": "unacknowledged",
                    "detail": f"{getattr(exc, 'code', type(exc).__name__)}: {exc}",
                }
            else:
                self._revocation = _revocation_outcome(reply)
            self._store_token = None
        self._closed = True
        ordered = self._held_entries()
        self._control_entries = ()
        self._slot_entry = self._lifetime_entry = None
        self._dir_entries = {}
        others = [entry for entry in self._custody.entries if all(entry is not known for known in ordered)]
        interrupted = release_all([*ordered, *others])
        uncertain = self.doubted()
        if uncertain:
            attempted = [entry.number for entry in uncertain if entry.attempted]
            self._refusal = (
                IDENTITY_REFUSED + "authority release incomplete: close outcome is uncertain for "
                f"descriptor(s) {[entry.number for entry in uncertain]} (attempted: {attempted}; any other "
                "was given up unattempted because its number no longer named, or never verifiably named, "
                "the descriptor it was acquired as); descriptor numbers are not retry capabilities"
            )
        if interrupted:
            first = interrupted[0]
            held = self._custody.held()
            first.add_note(
                "slot authority release interrupted: every other held descriptor was attempted once"
                + (f"; {len(held)} never attempted stay held for the next close()" if held else "")
            )
            for other in interrupted[1:]:
                first.add_note(f"also interrupted during authority close: {type(other).__name__}: {other}")
            raise first
        if uncertain:
            raise _refuse(self._refusal)
        if self._revocation is not None and self._revocation["state"] == "unacknowledged":
            raise _refuse(
                "authority release is not complete: the control flock and every descriptor were given "
                f"up, but the broker did not acknowledge revoking the slot's credential "
                f"({self._revocation['detail']}); revocation is left to the broker observing the released "
                "flock or to its next start, and this release is not reported as revoked"
            )


class DelegatedSlotOwnership(SlotOwnership):
    """A slot-credential init's authority under the main owner's flock.

    Adopts the descriptors the main owner lent (sharing their flocks), reads the
    pinned record, and verifies identity — but never acquires the control flock,
    re-flocks, creates protected names, or performs registration-bound broker
    mutations: those stay with the main owner, which holds the registration token.
    """

    @classmethod
    def adopt(cls, declaration: SlotDeclaration, *, custody: CustodyRoot,
              fds: Dict[str, int], identities: Dict[str, List[int]],
              record_name: str, holder: str = "") -> "DelegatedSlotOwnership":
        admitted = custody.admit()
        held: Dict[str, CustodyEntry] = {}
        try:
            for name, fd in fds.items():
                entry = custody.entry(f"delegated {name}")
                held[name] = entry
                capture_adopt(entry, fd)
            for name, entry in held.items():
                st = identify(entry)
                want = identities.get(name)
                if not isinstance(want, list) or [st.st_dev, st.st_ino] != want:
                    raise _refuse(f"the delegated {name} is not the attested inode")
            pool = held.get(POOL_PIN)
            meta = held.get("@meta")
            slot = held.get(SLOT_PIN)
            if pool is None or meta is None or slot is None:
                raise _refuse("the delegated grant is missing the pool, meta or slot descriptor")
            dirs = {name: entry for name, entry in held.items()
                    if name not in (POOL_PIN, "@meta", SLOT_PIN, "@lifetime")}
            ownership = cls(declaration, custody=custody, pool=pool, meta=meta, controls=(),
                            slot=slot, identity=None, record_name=record_name, holder=holder, dirs=dirs)
            ownership._delegated = True
            ownership._lifetime_entry = held.get("@lifetime")
            ownership._load_record()
            if ownership._identity is None:
                raise _refuse(f"the delegated slot {declaration.slot_id} has no identity record")
            ownership.verify()
            return ownership
        except BaseException as failure:
            try:
                _release_on_failure(held.values())
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *held.values()) is cleanup:
                    raise
            raise

    def establish(self, *, create: bool = False) -> SlotIdentity:
        # The main owner already established and flocked this slot; a delegated
        # authority verifies the pinned identity, never creates or re-flocks.
        return self.verify()


def host_homes() -> Tuple[Path, ...]:
    """The host user's home directories, symlinks resolved.

    The passwd home is authoritative and is never replaced by ``$HOME``; an
    environment ``$HOME`` naming a different directory is protected as well,
    because applications keep their private state wherever it points.
    """
    candidates: List[str] = []
    try:
        candidates.append(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        pass
    if os.environ.get("HOME"):
        candidates.append(os.environ["HOME"])
    if not candidates:
        raise _refuse("the host home cannot be determined (no passwd entry, no $HOME)")
    homes: List[Path] = []
    for candidate in candidates:
        path = Path(candidate)
        if path.is_absolute() and path.is_dir():
            homes.append(path.resolve())
    return tuple(dict.fromkeys(homes))
