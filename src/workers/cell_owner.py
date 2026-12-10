"""Owner-bound execution of one trusted Python L6 driver.

The L6 product code (``WorkerRuntime``, ``Supervisor``) refuses to create an
envelope or take a slot authority unless the calling process is the cell's
admitted owner.  A cell admits that owner only as the namespace init the
production launcher builds, so a driver that will create workers is started
through this module:

    python -m src.workers.cell_l6 /absolute/root-owned/driver.py [args...]

The cell entry reads the root-custodied script **before** unsharing and
executes those bytes as ``__main__`` only after kernel binding. No script
path is reopened under the identity map, where host root is unmapped.
Ordinary hosts do not acquire a secure-cell contract through this entry.

The owner's user namespace is born on the way in by the host-side
``vtcu-userns-map`` helper (root-owned, ``cap_setuid,cap_setgid=ep`` only), which creates it
with euid ``vtcu-nsown`` so no same-uid host process owns it, maps the owner's own ids and the
provisioned per-slot content gids for the namespace, and execs the package's continuation -
judged here, in root custody, before the user map, exactly as this entry judges the driver; see
:mod:`src.workers._sandbox_launcher` and :mod:`src.workers._owner_resume`.
"""

from __future__ import annotations

import fcntl
import os
import stat
import sys
from pathlib import Path
from types import ModuleType
from typing import Optional, Sequence

from ._owner_resume import KIND_DRIVER

__all__ = ["EXIT_REFUSED", "run_owned_driver"]

#: Usage error, a refusal before control is handed over, or a custody finding.
EXIT_REFUSED = 64

#: Make the captured driver source unchangeable before it rides across the helper's ``execve``.
_F_ADD_SEALS = 1033
_F_SEAL_ALL = 0x1 | 0x2 | 0x4 | 0x8  # SEAL, SHRINK, GROW, WRITE


def _custody_refusal(path: Path, *, require_root: bool) -> Optional[str]:
    """Why ``path`` may not be handed control, judging the file and (in a cell) its route.

    ``require_root`` is the host-side cell judgment, made before the user map:
    the file and every directory above it must be root-owned and closed to
    group and others.  Without it, a regular non-setuid file no one but its
    owner can write is required.
    """
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"{path} cannot be read ({exc.strerror or exc})"
    if not stat.S_ISREG(info.st_mode):
        return f"{path} is not a regular file"
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        return f"{path} carries a setuid or setgid bit"
    if info.st_mode & 0o022:
        return f"{path} is writable by group or others"
    if not require_root:
        return None
    if info.st_uid != 0:
        return f"{path} is owned by uid {info.st_uid}, not root"
    for parent in path.parents:
        try:
            above = os.lstat(parent)
        except OSError as exc:
            return f"{parent} cannot be read ({exc.strerror or exc})"
        if not stat.S_ISDIR(above.st_mode):
            return f"{parent} is not a directory"
        if above.st_mode & 0o022:
            # A sticky world-writable directory still lets its owner replace a
            # name, and a driver is a name; only root custody is accepted.
            return f"{parent} is writable by group or others"
        if above.st_uid != 0:
            return f"{parent} is owned by uid {above.st_uid}, not root"
    return None


def _read_pinned(path: Path, *, require_root: bool) -> tuple[Optional[bytes], Optional[str]]:
    """Read ``path``'s bytes from one descriptor whose identity matches the path."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return None, f"{path} cannot be opened ({exc.strerror or exc})"
    try:
        held = os.fstat(fd)
        try:
            named = os.lstat(path)
        except OSError as exc:
            return None, f"{path} disappeared while it was opened ({exc.strerror or exc})"
        if (held.st_dev, held.st_ino, held.st_uid, held.st_mode) != (
            named.st_dev, named.st_ino, named.st_uid, named.st_mode,
        ):
            return None, f"{path} changed while it was opened; nothing was executed"
        if require_root and held.st_uid != 0:
            return None, f"{path} is owned by uid {held.st_uid}, not root"
        if not stat.S_ISREG(held.st_mode) or held.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022):
            return None, f"{path} is not a protected regular file"
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(), None
    finally:
        os.close(fd)


def driver_refusal(driver: str, *, require_root: bool) -> Optional[str]:
    """Why the driver at ``driver`` may not run, or ``None``.

    ``require_root`` is true when the host-side cell judgment must hold: the
    driver and every directory above it root-owned and closed to group and
    others.  It is made before ``run_owned`` enters the user map, where root
    would no longer be this file's owner.
    """
    path = Path(driver)
    if not path.is_absolute():
        return f"{driver} is not an absolute path"
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        return f"{path} is a symbolic link; a driver is executed by its own name only"
    return _custody_refusal(path, require_root=require_root)


def _execute(source: bytes, argv: list[str]) -> int:
    path = Path(argv[0])
    module = ModuleType("__main__")
    module.__file__ = str(path)
    previous = sys.modules["__main__"], sys.argv, sys.path
    sys.modules["__main__"], sys.argv, sys.path = module, argv, [str(path.parent), *sys.path]
    try:
        exec(compile(source, str(path), "exec", dont_inherit=True), module.__dict__)
    finally:
        sys.modules["__main__"], sys.argv, sys.path = previous
    return 0


def _sealed_source(source: bytes) -> int:
    """The driver source in an unchangeable, inheritable memfd; the descriptor to hand over."""
    fd = os.memfd_create("vtcu-driver-source", os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(source)
        while view:
            view = view[os.write(fd, view):]
        fcntl.fcntl(fd, _F_ADD_SEALS, _F_SEAL_ALL)
        os.set_inheritable(fd, True)
    except OSError:
        os.close(fd)
        raise
    return fd


def run_owned_driver(driver: str, argv: Sequence[str] = ()) -> int:
    """Judge ``driver`` on the host side and run it under the admitted owner in a cell.

    The root-custody judgment and the one read of the driver's bytes happen
    here, on this side of the user map.  The bound owner executes that
    captured source - never a path reopened after unshare - so a replacement
    between judgment and execution cannot be what runs.  The bytes ride to the
    continuation as a sealed memfd (a callable cannot cross ``execve``), and
    ``run_owned`` returns the owner's real exit status.
    """
    from .. import cell_a2  # noqa: PLC0415 - the contract is the one owner of admission

    in_cell = cell_a2.cell_required()
    if in_cell and cell_a2.owner_refusal(namespace_init=True) is None:
        sys.stderr.write("cell_owner: select the trusted driver before entering the cell namespace\n")
        return EXIT_REFUSED
    refusal = driver_refusal(driver, require_root=in_cell)
    if refusal is not None:
        sys.stderr.write(f"cell_owner: refusing {driver}: {refusal}\n")
        return EXIT_REFUSED
    source, reason = _read_pinned(Path(driver), require_root=in_cell)
    if source is None:
        sys.stderr.write(f"cell_owner: refusing {driver}: {reason}\n")
        return EXIT_REFUSED
    args = [driver, *argv]
    if not in_cell:
        return _execute(source, args)
    try:
        source_fd = _sealed_source(source)
    except OSError as exc:
        sys.stderr.write(f"cell_owner: refusing {driver}: the captured source cannot be sealed ({exc})\n")
        return EXIT_REFUSED
    try:
        return cell_a2.run_owned(KIND_DRIVER, args, namespace_init=True, source_fd=source_fd)
    finally:
        os.close(source_fd)
