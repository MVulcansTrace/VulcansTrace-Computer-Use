"""The name boundaries must deny an out-of-root descriptor at the VFS, not just report it."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import time
from contextlib import ExitStack, contextmanager

import pytest

from src.workers.evidence_guard import EvidenceGuard, GuardUnavailable


def _unnamed_reader(parent: int) -> int:
    """The exact read-only description of a fresh unnamed inode created in ``parent``."""
    writer = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        return os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(writer)


def _identity(path: os.PathLike[str], dir_fd: int | None = None) -> tuple[int, int]:
    held = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    return held.st_dev, held.st_ino


def _fd_identity(fd: int) -> tuple[int, int]:
    held = os.fstat(fd)
    return held.st_dev, held.st_ino


@contextmanager
def _boundary(tmp_path):
    """A guard watching ``root``, with one writable directory inside and outside it."""
    root = tmp_path / "allowed"
    inside = root / "work"
    inside.mkdir(parents=True)
    outside = tmp_path / "not-granted"
    outside.mkdir()
    with ExitStack() as stack:
        def directory(path):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            return fd

        guard = EvidenceGuard()
        stack.callback(guard.close)
        base, permitted, excluded = (directory(path) for path in (root, inside, outside))
        guard.watch(base)
        yield guard, (root, inside, outside), (base, permitted, excluded)


def test_mkdir_is_confined_to_the_held_root_even_with_another_writable_fd(tmp_path):
    # Static, independently writable directories on the same filesystem.
    # No racing actor or pathname substitution is needed to test the VFS rule.
    root = tmp_path / "allowed"
    inside = root / "work"
    inside.mkdir(parents=True)
    outside = tmp_path / "not-granted"
    outside.mkdir()
    with ExitStack() as stack:
        def directory(path):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            return fd

        guard = EvidenceGuard()
        stack.callback(guard.close)
        base, permitted, excluded = map(directory, (root, inside, outside))
        guard.watch(base)
        made = ctypes.c_int()
        with pytest.raises(PermissionError) as denied:
            guard.mkdir(base, excluded, "entry", made)
        assert denied.value.errno == errno.EACCES and not made.value
        assert list(outside.iterdir()) == []
        guard.mkdir(base, permitted, "entry", made)
        assert made.value and stat.S_IMODE((inside / "entry").stat().st_mode) == 0o700
        # The submitting thread did not acquire the helper thread's irreversible policy.
        (outside / "ordinary").mkdir()


def test_an_unknown_directory_cannot_become_a_clean_watch(tmp_path):
    with ExitStack() as stack:
        fd = os.open(tmp_path, os.O_DIRECTORY | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        guard = EvidenceGuard()
        stack.callback(guard.close)
        with pytest.raises(GuardUnavailable):
            guard.watch(-1)
        with pytest.raises(GuardUnavailable):
            guard.watch(fd)
        with pytest.raises(GuardUnavailable):
            guard.check()


def test_link_publishes_only_the_exact_unnamed_inode_beneath_the_held_root(tmp_path):
    # Static, independently writable directories on one filesystem: the VFS
    # rule must deny the out-of-root parent without a racing actor.
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        reader = _unnamed_reader(permitted)
        try:
            linked = ctypes.c_int()
            with pytest.raises(PermissionError) as denied:
                guard.link(base, excluded, reader, "entry", linked)
            assert denied.value.errno == errno.EACCES and linked.value == 0
            assert list(outside.iterdir()) == []
            guard.link(base, permitted, reader, "entry", linked)
            published = _identity(inside / "entry")
            assert linked.value == 1
            assert published == _fd_identity(reader)
            assert os.stat(inside / "entry", follow_symlinks=False).st_nlink == 1
            # The exact description is linked: a by-name contender is not involved.
            assert (inside / "entry").read_bytes() == b""
            # Only an unnamed regular inode may become evidence.
            named = inside / "already-named"
            named.write_bytes(b"not evidence")
            named_reader = os.open(named, os.O_RDONLY | os.O_CLOEXEC)
            try:
                second = ctypes.c_int()
                with pytest.raises(OSError) as refused:
                    guard.link(base, permitted, named_reader, "second", second)
                assert refused.value.errno == errno.EINVAL and second.value == 0
            finally:
                os.close(named_reader)
            assert not (inside / "second").exists()
        finally:
            os.close(reader)


def test_replace_is_confined_and_never_renames_a_staging_name_that_is_not_ours(tmp_path):
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        final = inside / "payload.log"
        final.write_bytes(b"old bytes")
        initial_fd = os.open(final, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        reader = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, reader, "staging", ctypes.c_int())
            replaced = ctypes.c_int()
            # The same inode is also named outside the root, so the rename's
            # VFS check (not name lookup) is what must deny it.
            os.link(f"/proc/self/fd/{reader}", "staging", dst_dir_fd=excluded, follow_symlinks=True)
            try:
                with pytest.raises(PermissionError) as denied:
                    guard.replace(base, excluded, reader, "staging", "payload.log", replaced, initial_fd)
                assert denied.value.errno == errno.EACCES and replaced.value == 0
            finally:
                os.unlink("staging", dir_fd=excluded)
            assert (inside / "staging").exists() and final.read_bytes() == b"old bytes"
            # Normal replacement: the initial object is still the final name.
            guard.replace(base, permitted, reader, "staging", "payload.log", replaced, initial_fd)
            assert replaced.value == 1 and _identity(final) == _fd_identity(reader)
            assert final.read_bytes() == b"" and not (inside / "staging").exists()
            # Normal create: no final name existed.
            created_reader = _unnamed_reader(permitted)
            try:
                guard.link(base, permitted, created_reader, "staging-2", ctypes.c_int())
                replaced = ctypes.c_int()
                guard.replace(base, permitted, created_reader, "staging-2", "created.log", replaced, -1)
                assert replaced.value == 1
                assert _identity(inside / "created.log") == _fd_identity(created_reader)
            finally:
                os.close(created_reader)
            # A staging name swapped for another inode is left alone, and the
            # final name keeps its bytes and identity.
            foreign_reader = _unnamed_reader(permitted)
            try:
                guard.link(base, permitted, foreign_reader, "staging-3", ctypes.c_int())
                os.unlink(inside / "staging-3")
                (inside / "staging-3").write_bytes(b"someone else")
                before = (_identity(final), final.read_bytes())
                replaced = ctypes.c_int()
                with pytest.raises(OSError) as refused:
                    guard.replace(
                        base, permitted, foreign_reader, "staging-3", "payload.log", replaced, initial_fd,
                    )
                assert refused.value.errno == errno.ESTALE and replaced.value == 0
                assert (inside / "staging-3").read_bytes() == b"someone else"
                assert (_identity(final), final.read_bytes()) == before
            finally:
                os.close(foreign_reader)
        finally:
            os.close(reader)
            os.close(initial_fd)


def test_cleanup_unlinks_only_the_identity_matched_staging_name(tmp_path):
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        reader = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, reader, "staging", ctypes.c_int())
            removed = ctypes.c_int()
            # The name exists outside the root and is the same inode, so the
            # unlink's VFS check (not its absence) is what must deny it.
            os.link(f"/proc/self/fd/{reader}", "staging", dst_dir_fd=excluded, follow_symlinks=True)
            try:
                with pytest.raises(PermissionError) as denied:
                    guard.unlink(base, excluded, reader, "staging", removed)
                assert denied.value.errno == errno.EACCES and removed.value == 0
            finally:
                os.unlink("staging", dir_fd=excluded)
            assert (inside / "staging").exists()
            # The name is swapped for an inode this reader never described.
            os.unlink(inside / "staging")
            (inside / "staging").write_bytes(b"someone else")
            with pytest.raises(OSError) as refused:
                guard.unlink(base, permitted, reader, "staging", removed)
            assert refused.value.errno == errno.ESTALE and removed.value == 0
            assert (inside / "staging").read_bytes() == b"someone else"
            # A fresh unnamed inode cleans up normally (a first link clears
            # the kernel's I_LINKABLE mark, so the old one is not relinkable).
            ours = _unnamed_reader(permitted)
            try:
                guard.link(base, permitted, ours, "ours", ctypes.c_int())
                removed = ctypes.c_int()
                guard.unlink(base, permitted, ours, "ours", removed)
                assert removed.value == 1 and not (inside / "ours").exists()
            finally:
                os.close(ours)
            with pytest.raises(FileNotFoundError):
                guard.unlink(base, permitted, reader, "missing", ctypes.c_int())
        finally:
            os.close(reader)


def test_a_latched_guard_refuses_publication_and_cleanup_without_mutating(tmp_path):
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        reader = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, reader, "staging", ctypes.c_int())
            os.rename(root, tmp_path / "moved")
            deadline = time.monotonic() + 2.0
            latched_errno: int | None = None
            while latched_errno is None:
                try:
                    guard.check()
                except GuardUnavailable as latched:
                    latched_errno = latched.errno
                    break
                if time.monotonic() >= deadline:
                    pytest.fail("the kernel did not report the watched directory's move")
                time.sleep(0.01)
            assert latched_errno == errno.ESTALE
            before = sorted(os.listdir(permitted))
            for operation in (
                lambda: guard.link(base, permitted, reader, "second", ctypes.c_int()),
                lambda: guard.replace(
                    base, permitted, reader, "staging", "final", ctypes.c_int(), -1,
                ),
                lambda: guard.unlink(base, permitted, reader, "staging", ctypes.c_int()),
            ):
                with pytest.raises(GuardUnavailable) as refused:
                    operation()
                assert refused.value.errno == errno.ESTALE
            writer = ctypes.c_int(-1)
            with pytest.raises(GuardUnavailable) as refused:
                guard.open_unnamed(base, permitted, writer)
            assert refused.value.errno == errno.ESTALE and writer.value == -1
            assert sorted(os.listdir(permitted)) == before
        finally:
            os.close(reader)


def test_unnamed_writer_is_offered_only_beneath_the_held_root(tmp_path):
    # Static controls on two independently writable directories: the VFS rule
    # decides whether a usable writer is returned, and no name is published.
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        refused = ctypes.c_int(-1)
        with pytest.raises(PermissionError) as denied:
            guard.open_unnamed(base, excluded, refused)
        assert denied.value.errno == errno.EACCES and refused.value == -1
        assert list(outside.iterdir()) == []
        writer = ctypes.c_int(-1)
        try:
            guard.open_unnamed(base, permitted, writer)
            held = os.fstat(writer.value)
            assert writer.value != -1 and stat.S_ISREG(held.st_mode) and held.st_nlink == 0
            assert list(inside.iterdir()) == [], "an unnamed writer created a directory entry"
        finally:
            if writer.value != -1:
                os.close(writer.value)


def test_replace_honours_the_observed_destination_state(tmp_path):
    with _boundary(tmp_path) as (guard, (root, inside, outside), (base, permitted, excluded)):
        final = inside / "payload.log"
        # Absent arm: a late normal authored occupant makes the atomic
        # no-replace fail and is never touched.
        reader = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, reader, "staging", ctypes.c_int())
            final.write_bytes(b"late occupant\n")
            occupant = _identity(final)
            replaced = ctypes.c_int()
            with pytest.raises(OSError) as refused:
                guard.replace(base, permitted, reader, "staging", "payload.log", replaced, -1)
            assert refused.value.errno == errno.EEXIST and replaced.value == 0
            assert _identity(final) == occupant and final.read_bytes() == b"late occupant\n"
            assert (inside / "staging").exists()
            os.unlink(final)
            guard.replace(base, permitted, reader, "staging", "payload.log", replaced, -1)
            assert replaced.value == 1 and _identity(final) == _fd_identity(reader)
        finally:
            os.close(reader)
        # Same-object arm: the held initial descriptor is replaced legitimately.
        same_fd = os.open(final, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        second = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, second, "staging-2", ctypes.c_int())
            replaced = ctypes.c_int()
            guard.replace(base, permitted, second, "staging-2", "payload.log", replaced, same_fd)
            assert replaced.value == 1 and _identity(final) == _fd_identity(second)
        finally:
            os.close(second)
            os.close(same_fd)
        # Distinct-occupant arm: a normal authored file takes the name while
        # the held descriptor keeps the initial inode allocated, so its number
        # cannot be reused; the distinct object is refused and not replaced.
        held_initial = os.open(final, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        unrelated = inside / "unrelated.log"
        unrelated.write_bytes(b"an unrelated authored file\n")
        os.replace(unrelated, final)
        occupant = _identity(final)
        third = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, third, "staging-3", ctypes.c_int())
            replaced = ctypes.c_int()
            with pytest.raises(OSError) as refused:
                guard.replace(base, permitted, third, "staging-3", "payload.log", replaced, held_initial)
            assert refused.value.errno == errno.ESTALE and replaced.value == 0
            assert _identity(final) == occupant and final.read_bytes() == b"an unrelated authored file\n"
            assert (inside / "staging-3").exists()
        finally:
            os.close(third)
        # Vacant-initial arm: the held object's name is gone, so publication
        # uses RENAME_NOREPLACE and still creates the name when it is vacant.
        os.unlink(final)
        fourth = _unnamed_reader(permitted)
        try:
            guard.link(base, permitted, fourth, "staging-4", ctypes.c_int())
            replaced = ctypes.c_int()
            guard.replace(base, permitted, fourth, "staging-4", "payload.log", replaced, held_initial)
            assert replaced.value == 1 and _identity(final) == _fd_identity(fourth)
        finally:
            os.close(fourth)
            os.close(held_initial)
