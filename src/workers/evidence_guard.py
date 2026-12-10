"""Linux operation-time guards for bounded publication and slot reset."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
from functools import cache
from pathlib import Path


@cache
def _library() -> ctypes.CDLL:
    try:
        return _load_library()
    except (OSError, AttributeError) as exc:
        raise GuardUnavailable(errno.ENOSYS, f"native evidence guard unavailable: {exc}") from exc


def _load_library() -> ctypes.CDLL:
    lib = ctypes.CDLL(str(Path(__file__).with_name("_evidence_guard.so")))
    number, pointer, identity = ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_ulonglong
    for fn, args in (
        (lib.vtcu_watch_open, [pointer]),
        (lib.vtcu_watch_directory, [number, number, pointer]),
        (lib.vtcu_watch_directory_optional, [number, number, pointer, pointer]),
        (lib.vtcu_watch_status, [number, pointer]),
        (lib.vtcu_watch_close, [pointer]),
        (lib.vtcu_mkdir_beneath, [number, number, number, pointer, ctypes.c_char_p, pointer]),
        (lib.vtcu_link_beneath, [number, number, number, pointer, number, ctypes.c_char_p, pointer]),
        (
            lib.vtcu_replace_beneath,
            [number, number, number, pointer, number, ctypes.c_char_p, ctypes.c_char_p, number, pointer],
        ),
        (lib.vtcu_unlink_beneath, [number, number, number, pointer, number, ctypes.c_char_p, pointer]),
        (lib.vtcu_open_unnamed_beneath, [number, number, number, pointer, pointer]),
        (lib.vtcu_open_reset_directory, [number, ctypes.c_char_p]),
        (lib.vtcu_require_same_mount, [number, number]),
        (lib.vtcu_remove_reset_entry, [number, number, ctypes.c_char_p, number, identity, identity]),
    ):
        fn.argtypes = args
        fn.restype = number
    return lib


class GuardUnavailable(OSError):
    """No evidence that the kernel could enforce or observe this operation."""


def _require(result: int) -> None:
    if result:
        raise GuardUnavailable(result, os.strerror(result))


def _entry(name: str) -> bytes:
    """One directory entry name, never a spelling that can resolve elsewhere."""
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise ValueError("expected one directory entry name")
    return os.fsencode(name)


def open_reset_directory(parent: int, name: str) -> int:
    """Open one reset directory without traversing a symlink or crossing a mount."""
    fd = _library().vtcu_open_reset_directory(parent, _entry(name))
    if fd < 0:
        raise OSError(-fd, os.strerror(-fd), name)
    return fd


def require_same_mount(parent: int, child: int) -> None:
    """Reject a mount boundary between two pinned directory descriptors."""
    _require(_library().vtcu_require_same_mount(parent, child))


def remove_slot_entry(root: int, parent: int, name: str, observed: os.stat_result) -> None:
    """Remove an observed entry with kernel REMOVE authority over this one root."""
    rc = _library().vtcu_remove_reset_entry(
        root, parent, _entry(name), stat.S_ISDIR(observed.st_mode), observed.st_dev, observed.st_ino,
    )
    if rc:
        raise OSError(rc, os.strerror(rc), name)


class EvidenceGuard:
    """One nonblocking, latched inode-event queue, owned until the route closes.

    Every mutation additionally runs in a joined native thread that Landlock
    restricts to the rights that operation needs beneath the held evidence
    root. The thread borrows the operation's descriptors for its duration.
    The VFS enforces containment of the parent, not the root's host location.
    """

    def __init__(self) -> None:
        self._watch = ctypes.c_int(-1)
        self._failure = ctypes.c_int()

    def watch(self, directory: int) -> None:
        lib = self._queue()
        _require(lib.vtcu_watch_directory(self._watch, directory, ctypes.byref(self._failure)))

    def watch_ancestor(self, directory: int) -> bool:
        """Watch an above-root ancestor for self-move/delete; ``False`` is a documented skip.

        The same inode events and descriptor spelling as ``watch`` are used.
        A search-only ancestor may make ``inotify_add_watch`` fail with
        ``EACCES``; that is returned as ``False``, with no watch added and
        nothing latched.  A skipped watch is not custody and not
        authorization: the caller keeps its readable identity walk, and a
        route must still hold and ``watch`` its own directories.  Every other
        failure latches the guard and raises ``GuardUnavailable``.
        """
        lib = self._queue()
        watched = ctypes.c_int()
        _require(lib.vtcu_watch_directory_optional(
            self._watch, directory, ctypes.byref(self._failure), ctypes.byref(watched),
        ))
        return bool(watched.value)

    def _queue(self) -> ctypes.CDLL:
        lib = _library()
        if self._watch.value == -1:
            _require(lib.vtcu_watch_open(ctypes.byref(self._watch)))
        return lib

    def open_unnamed(self, root: int, parent: int, fd: ctypes.c_int) -> None:
        """Create the operation's unnamed writer in the held parent beneath ``root``.

        O_TMPFILE creates no directory entry, but the kernel checks
        ``WRITE_FILE`` on the parent directory, so the joined native thread is
        confined to that right beneath the held root: a parent outside it is
        denied by the VFS (``EACCES``), leaving the caller without a usable
        writable descriptor and with no published entry. (This does not claim
        what the filesystem does internally when refusing the operation.)

        The descriptor is stored into the caller's ``fd`` cell by that thread
        before this returns, so a caller interrupted on the way out still owns
        (and must close or adopt) it; a negative cell means no usable writer
        was returned. A positive result is a custody failure without a usable
        writer; a negative one is the open's errno.
        """
        rc = _library().vtcu_open_unnamed_beneath(
            root, parent, self._watch, ctypes.byref(self._failure), ctypes.byref(fd),
        )
        if rc < 0:
            raise OSError(-rc, os.strerror(-rc))
        _require(rc)

    def check(self) -> None:
        _require(_library().vtcu_watch_status(self._watch, ctypes.byref(self._failure)))

    def mkdir(self, root: int, parent: int, name: str, made: ctypes.c_int) -> None:
        # Only a single component may be resolved beneath the held parent.
        encoded = _entry(name)
        rc = _library().vtcu_mkdir_beneath(
            root, parent, self._watch, ctypes.byref(self._failure), encoded, ctypes.byref(made),
        )
        if rc < 0:
            raise OSError(-rc, os.strerror(-rc), name)
        _require(rc)

    def link(self, root: int, parent: int, reader: int, name: str, linked: ctypes.c_int) -> None:
        """Publish the exact unnamed inode behind ``reader`` as ``name``.

        ``linkat(..., AT_EMPTY_PATH)`` links a verified read-only alias of
        ``reader`` opened by the confined thread. Only an unnamed regular
        inode may acquire a name. The thread is confined to regular-file
        creation beneath the held ``root``, so a ``parent`` outside it is
        denied by the VFS. ``reader`` must stay open until this returns and
        ``linked`` is set by that thread as soon as the name exists, so a
        caller interrupted on return still knows what it made.
        """
        encoded = _entry(name)
        rc = _library().vtcu_link_beneath(
            root, parent, self._watch, ctypes.byref(self._failure), reader, encoded, ctypes.byref(linked),
        )
        if rc < 0:
            raise OSError(-rc, os.strerror(-rc), name)
        _require(rc)

    def replace(
        self, root: int, parent: int, reader: int, staging: str, final: str,
        replaced: ctypes.c_int, initial: int,
    ) -> None:
        """Rename ``staging`` to ``final`` in the same held parent.

        The thread checks the staging name against ``reader`` immediately
        before publication; a name already observed to be another inode is
        left alone (``ESTALE``). ``initial`` is the initial final-name proof: ``-1`` when
        no final name existed, so the rename is ``RENAME_NOREPLACE`` and a
        late occupant makes it fail ``EEXIST`` untouched; otherwise a held,
        non-writing descriptor of the initial object. Holding that descriptor
        keeps its inode allocated, so its ``st_dev``/``st_ino`` cannot be
        reused while the proof is alive; the native thread compares
        ``fstat(initial)`` with the final name immediately before a plain
        replacement and refuses a distinct occupant (``ESTALE``). If that
        initial name is vacant at publication, the rename is also
        ``RENAME_NOREPLACE``: it creates the name atomically when still
        vacant and leaves a late occupant untouched (``EEXIST``). An
        unobserved name (any other negative value) is refused rather than
        replaced blindly. Ordinary VFS still has no atomic inode-CAS on an
        existing target: the comparison is not atomic with the rename, and a
        swap after it is not seen. The thread is confined to regular-file
        creation and file removal beneath the held ``root``; ``replaced`` is
        set as soon as the final name exists, so an interrupted caller still
        knows the rename happened.
        """
        if not isinstance(initial, int) or isinstance(initial, bool) or initial < -1:
            raise ValueError("replace needs -1 or a held initial-object descriptor")
        source, destination = _entry(staging), _entry(final)
        rc = _library().vtcu_replace_beneath(
            root, parent, self._watch, ctypes.byref(self._failure), reader, source, destination,
            initial, ctypes.byref(replaced),
        )
        if rc < 0:
            raise OSError(-rc, os.strerror(-rc), staging)
        _require(rc)

    def unlink(self, root: int, parent: int, reader: int, name: str, removed: ctypes.c_int) -> None:
        """Require a staging-name match with ``reader`` immediately before unlinking.

        A name observed to be another inode is left alone (``ESTALE``) and a
        missing one raises ``FileNotFoundError``; neither removes anything.
        The residual race between that comparison and ``unlinkat`` in the same
        native thread is not closable with an ordinary VFS primitive. The
        thread is confined to file removal beneath the held ``root``;
        ``removed`` is set as soon as the name is gone, so an interrupted
        caller still knows the cleanup happened.
        """
        encoded = _entry(name)
        rc = _library().vtcu_unlink_beneath(
            root, parent, self._watch, ctypes.byref(self._failure), reader, encoded, ctypes.byref(removed),
        )
        if rc < 0:
            raise OSError(-rc, os.strerror(-rc), name)
        _require(rc)

    def close(self) -> None:
        if self._watch.value != -1:
            _require(_library().vtcu_watch_close(ctypes.byref(self._watch)))
