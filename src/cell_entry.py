"""Entry enforcement for the secure (WSL2 ``vtcu-cell``) cell.

The installed package must not grant desktop authority to a process that is
not the cell's owner-bound launch. ``src.cell_a2`` owns that launch (the
``U`` -> ``I`` -> ``W`` chain of ``src/workers/_sandbox_launcher.py``); this
module decides which CLI invocations need it, validates what can be judged
*before* authority exists, and provides the callable ``W`` runs.

Two judgments belong here because they are properties of the cell, not of the
command:

* **Session state.** ``python -m src session``, ``mcp`` and ``daemon`` default
  ``--output`` and ``--selector-memory`` to paths relative to the working
  directory. In the cell an unwritable working directory fails an effect
  *after* it was applied, and a shared one puts the owner's learned selectors
  where the desktop principal can create them first. A session's state root
  and selector store must be the caller's own and writable by nobody else;
  otherwise the entry refuses (exit 64) before the launch.
* **The display credential.** ``XAUTHORITY`` names the cookie the X server
  admits, or the cell's own :data:`CREDENTIAL` when the caller names none -
  the path is then pinned into the environment so libX11 never falls back to
  ``~/.Xauthority``. An account the accessibility bus does not admit that can
  read the cookie can inject input the bus would refuse; anyone but its owner
  who can write it, or create entries beside it, can replace it at the next
  start. Every account that can read the cookie must be admitted by the bus
  policy named in ``BUS_POLICY``; a cookie that is not there refuses like one
  that is exposed. Otherwise the entry refuses (exit 64) before the launch.

The admission proof itself is never taken from here: no environment variable,
CLI flag or file marker makes a process owned. ``cell_a2.owner_refusal()`` is
the only authority question asked, and it reports the kernel binding. This
module only routes to it or refuses.

``ops/cell_custody.py`` keeps the root-facing audit and correction commands and
imports the custody primitives from here, so the wheel and the checkout judge
the same way.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import xml.etree.ElementTree as ElementTree

try:  # Unix-only; the custody primitives are never called on a non-cell host.
    import grp
    import pwd
except ImportError:  # pragma: no cover - Windows has no secure cell
    grp = None  # type: ignore[assignment]
    pwd = None  # type: ignore[assignment]

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

#: Refusal before launch: a usage error, a state root or a display credential
#: this invocation must not use. The same status ``ops/cell_a2_session.py``
#: documents.
EXIT_REFUSED = 64

#: The cell desktop's X11 credential, unless ``XAUTHORITY`` names another.
CREDENTIAL = "/var/lib/vtcu-share/Xauthority"
#: The D-Bus policy whose ``<allow user="..."/>`` rules admit accounts at connect.
BUS_POLICY = "/etc/vtcu/a11y-bus.conf"

OTHERS = "others"
READ, WRITE = 4, 2

#: Commands that can start the isolated AT-SPI worker or perform an effect on
#: the display. On a cell they run only inside the owner-bound launch.
AUTHORITY_COMMANDS = frozenset(
    {
        "act",
        "capabilities",
        "capture-templates",
        "daemon",
        "discover",
        "doctor",
        "mcp",
        "observe",
        "run",
        "screenshot",
        "session",
        "templates-check",
    }
)


def _grants_authority(command: str, args: argparse.Namespace) -> bool:
    """Whether this *parsed* invocation reaches the display, the bus or the AT-SPI worker.

    Parsed attributes - never a lexical scan of argv - decide the cases where
    the command returns before any authority exists: a dry run logs a trace,
    and ``templates-check --frame`` judges a file.
    """
    if getattr(args, "dry_run", False):
        return False
    if getattr(args, "frame", None):
        return False
    return command in AUTHORITY_COMMANDS


#: Authority commands whose session state is pinned before the launch.
PINNED_COMMANDS = frozenset({"daemon", "mcp", "session"})
#: Development harnesses that do not run inside the secure cell: each creates
#: its own desktop/cell or needs host interop the cell does not expose.
CELL_REFUSED = {
    "compositor-capture": "the private GNOME compositor harness is not available in the secure cell",
    "compositor-session": "the private GNOME compositor harness is not available in the secure cell",
    "nested-wayland-cell": "the nested Wayland development cell is not available in the secure cell",
    "windows-companion": "the secure cell exposes no Windows companion",
}


# ---------------------------------------------------------------------------
# Custody primitives shared by the wheel entry and ``ops/cell_custody.py``.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    """One filesystem entry as ``lstat`` shows it."""

    path: str
    uid: int
    gid: int
    mode: int
    kind: str
    device: int
    inode: int

    def record(self) -> dict[str, object]:
        return {**asdict(self), "mode": f"{self.mode:04o}"}


@dataclass(frozen=True)
class Finding:
    """An entry that is not in root's custody, and why. ``found`` is ``None`` when it could not be read."""

    path: str
    reason: str
    found: Optional[Entry] = None
    writers: tuple[str, ...] = ()

    def record(self) -> dict[str, object]:
        seen = self.found.record() if self.found else {}
        return {**seen, "path": self.path, "open": self.reason, "writers": list(self.writers)}


def _entry(path: str, info: os.stat_result) -> Entry:
    kinds = ((stat.S_ISDIR, "directory"), (stat.S_ISREG, "file"), (stat.S_ISLNK, "symlink"))
    kind = next((name for test, name in kinds if test(info.st_mode)), "other")
    return Entry(path, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), kind, info.st_dev, info.st_ino)


def entry(path: str) -> Entry:
    return _entry(path, os.lstat(path))


def _members(gid: int) -> set[str]:
    """Every account in group ``gid``, by primary group or by membership."""
    names = {account.pw_name for account in pwd.getpwall() if account.pw_gid == gid}
    try:
        names.update(grp.getgrgid(gid).gr_mem)
    except KeyError:
        pass
    return names


def _roots() -> set[str]:
    return {account.pw_name for account in pwd.getpwall() if account.pw_uid == 0}


def owner(found: Entry) -> set[str]:
    """The account that owns ``found``, unless that is root."""
    try:
        return {pwd.getpwuid(found.uid).pw_name} - _roots()
    except KeyError:
        return {f"uid {found.uid}"}


def holders(found: Entry, access: int) -> set[str]:
    """The accounts other than root that hold ``access`` (``READ`` or ``WRITE``) on ``found``.

    The owner always does: it can change the mode. ``OTHERS`` stands for every
    account the owner and group do not name.
    """
    who = owner(found)
    if found.mode & (access << 3):
        who |= _members(found.gid) - _roots()
    if found.mode & access:
        who.add(OTHERS)
    return who


def lineage(path: str) -> list[str]:
    """``path`` and every directory above it, ``/`` first."""
    above = [os.path.normpath(path)]
    while above[-1] != "/":
        above.append(os.path.dirname(above[-1]))
    return above[::-1]


def configuration_findings(paths: Iterable[str]) -> list[Finding]:
    """Every entry on the way to ``paths`` that an account other than root can modify or replace, ``/`` first."""
    findings: dict[str, Finding] = {}
    for path in paths:
        for step in lineage(path):
            try:
                found = entry(step)
            except OSError as exc:
                findings[step] = Finding(step, f"cannot be read ({exc.strerror})")
                break
            if found.kind == "symlink":
                findings[step] = Finding(step, "is a symbolic link, which is not followed", found)
                break
            writers = tuple(sorted(holders(found, WRITE)))
            if writers:
                findings[step] = Finding(step, f"can be modified or replaced by {', '.join(writers)}", found, writers)
    return sorted(findings.values(), key=lambda finding: lineage(finding.path))


def bus_admitted(policy: str) -> set[str]:
    """The users a D-Bus policy document admits at connect (``<allow user="..."/>``)."""
    rules = ElementTree.fromstring(policy).iter("allow")
    return {rule.attrib["user"] for rule in rules if "user" in rule.attrib}


def credential_findings(path: Optional[str] = None) -> list[str]:
    """Every way the X11 credential at ``path`` (default ``CREDENTIAL``) reaches an account the display is not for."""
    path = path or CREDENTIAL
    try:
        found = entry(path)
        directory = entry(os.path.dirname(path))
        with open(BUS_POLICY, encoding="utf-8") as policy:
            admitted = bus_admitted(policy.read())
    except (OSError, ElementTree.ParseError) as exc:
        return [f"{path} cannot be judged ({exc})"]
    if found.kind != "file":
        return [f"{path} is a {found.kind}, not a regular file"]
    faults: list[str] = []
    unadmitted = sorted(holders(found, READ) - admitted)
    if unadmitted:
        faults.append(
            f"{path} (mode {found.mode:04o}) can be read by {', '.join(unadmitted)}, "
            + "which the accessibility bus does not admit"
        )
    writers = sorted(holders(found, WRITE) - owner(found))
    if writers:
        faults.append(f"{path} (mode {found.mode:04o}) can be written by {', '.join(writers)}")
    intruders = sorted(holders(directory, WRITE) - owner(found))
    if intruders:
        faults.append(
            f"entries of {directory.path} (mode {directory.mode:04o}) can be created or replaced by "
            + ", ".join(intruders)
        )
    return faults


# ---------------------------------------------------------------------------
# State pinning.
# ---------------------------------------------------------------------------


def _replaceable_by_others(directory: Path) -> Optional[str]:
    """Why a principal other than the caller could write or replace ``directory``, else ``None``.

    ``directory`` is a resolved path. It must be the caller's own and writable by
    nobody else; each ancestor must belong to the caller or root and be either
    closed to group and others or sticky (``/tmp``), so no one can swap an entry
    on the way down.
    """
    uid = os.geteuid()
    current = directory
    while True:
        info = os.lstat(current)
        state_dir = current == directory
        if not stat.S_ISDIR(info.st_mode):
            return f"{current} is not a directory"
        if info.st_uid != uid and (state_dir or info.st_uid != 0):
            return f"{current} is owned by uid {info.st_uid}, not by the caller (uid {uid})"
        if info.st_mode & 0o022 and (state_dir or not info.st_mode & stat.S_ISVTX):
            return f"{current} is writable by group or others"
        if current.parent == current:
            return None
        current = current.parent


def _private_state_dir(raw: str) -> tuple[Optional[Path], Optional[str]]:
    """Resolve and, if absent, create the caller-private directory ``raw``; or why it cannot hold state."""
    path = Path(os.path.realpath(os.path.expanduser(raw)))
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        reason = _replaceable_by_others(path)
    except OSError as exc:
        return None, f"{path} cannot be used ({exc.strerror})"
    return (None, reason) if reason else (path, None)


def pin_session_state(argv: list[str]) -> tuple[Optional[list[str]], Optional[str]]:
    """The ``session``/``mcp``/``daemon`` arguments with state pinned, or why this refuses."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--output", "-o")
    parser.add_argument("--selector-memory")
    parser.add_argument("--no-selector-memory", action="store_true")
    state, passthrough = parser.parse_known_args(argv)
    if not state.output:
        return None, (
            "--output <dir> is required (spelled in full): the session default is relative to the "
            "working directory"
        )
    output, reason = _private_state_dir(state.output)
    if output is None:
        return None, f"session state root: {reason}"
    pinned = [*passthrough, "--output", str(output)]
    if state.no_selector_memory:
        return [*pinned, "--no-selector-memory"], None
    selectors, reason = _private_state_dir(state.selector_memory or str(output / "selectors"))
    if selectors is None:
        return None, f"selector store: {reason}"
    return [*pinned, "--selector-memory", str(selectors)], None


def pin_evidence_dir(argv: list[str], *, label: str) -> tuple[Optional[list[str]], Optional[str]]:
    """The arguments with ``--output`` required and pinned to a caller-private directory."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--output", "-o")
    state, passthrough = parser.parse_known_args(argv)
    if not state.output:
        return None, (
            f"{label}: --output <dir> is required (spelled in full): the default is relative to the "
            "working directory"
        )
    output, reason = _private_state_dir(state.output)
    if output is None:
        return None, f"{label}: {reason}"
    return [*passthrough, "--output", str(output)], None


def credential_refusal(credential: Optional[str] = None) -> Optional[str]:
    """Why the display credential must not be used for this invocation, else ``None``.

    A cell authority launch always judges a credential: ``XAUTHORITY`` when the
    caller set it, otherwise the cell's own :data:`CREDENTIAL`. Absence is not
    a pass - libX11 would fall back to ``~/.Xauthority``, which the cell never
    judged, so the caller pins ``XAUTHORITY`` to :data:`CREDENTIAL` and a
    credential that is not there refuses like one that is exposed.
    """
    path = credential if credential is not None else os.environ.get("XAUTHORITY") or CREDENTIAL
    faults = credential_findings(path)
    return "; ".join(faults) if faults else None


def _pin_credential_environment() -> str:
    """Point ``XAUTHORITY`` at the cell credential when the caller named none; return the path."""
    path = os.environ.get("XAUTHORITY") or CREDENTIAL
    os.environ["XAUTHORITY"] = path
    return path


# ---------------------------------------------------------------------------
# Entry routing.
# ---------------------------------------------------------------------------


def _dispatch(argv: list[str]) -> int:
    """Run one parsed CLI command; the predecessor entry's whole body."""
    from .cli import _dispatch as dispatch

    return dispatch(argv)


def _refuse(detail: str) -> int:
    sys.stderr.write(f"vtcu: refusing to start: {detail}\n")
    return EXIT_REFUSED


def _parse(argv: list[str]) -> tuple[Optional[argparse.Namespace], Optional[int]]:
    """Parse with the product parser; a help or usage exit is returned, never re-dispatched.

    The parser decides every lexical ambiguity (``--help``, ``--``, an
    abbreviation-looking value). A successful parse names the command the
    product will actually run; a ``SystemExit`` means argparse already
    produced the only output there is and no command may run.
    """
    from .cli import build_parser

    try:
        return build_parser().parse_args(argv), None
    except SystemExit as exc:
        return None, exc.code if isinstance(exc.code, int) else 0


def _cell_only_refusal(command: str, args: argparse.Namespace) -> Optional[str]:
    """Why ``command`` cannot run at all inside the secure cell, else ``None``."""
    refusal = CELL_REFUSED.get(command)
    if refusal is not None:
        return refusal
    if command in {"mcp", "session"} and getattr(args, "federate_windows", False):
        return "federated Windows sessions need host interop, which the secure cell does not expose"
    return None


def _prepare(
    command: str, args: argparse.Namespace, argv: list[str]
) -> tuple[Optional[list[str]], Optional[str]]:
    """Validate the parsed invocation before any authority exists; ``(prepared argv, None)`` or a reason."""
    _pin_credential_environment()
    exposed = credential_refusal()
    if exposed is not None:
        return None, f"X11 credential: {exposed}"
    if command in PINNED_COMMANDS:
        return pin_session_state(argv)
    if command == "doctor" and getattr(args, "self_test", False):
        return pin_evidence_dir(argv, label="self-test report")
    return argv, None


def main(argv: Optional[list[str]] = None) -> int:
    """The installed entry: route to the owner-bound launch, or refuse, on a cell."""
    argv = list(sys.argv[1:] if argv is None else argv)
    from . import cell_a2

    if not cell_a2.cell_required():
        return _dispatch(argv)
    if cell_a2.owner_refusal() is None:
        return _refuse("select the operation before entering the secure-cell owner")
    args, code = _parse(argv)
    if args is None:
        return code if code is not None else 0
    command = args.command
    cell_refusal = _cell_only_refusal(command, args)
    if cell_refusal is not None:
        return _refuse(cell_refusal)
    if not _grants_authority(command, args):
        # The parsed command returns before any display, bus or worker access
        # (a dry run, a frame file, a listing); it runs as the caller.
        return _dispatch(argv)
    prepared, reason = _prepare(command, args, argv)
    if prepared is None:
        return _refuse(reason or "the invocation is not valid in the secure cell")
    from .workers._owner_resume import KIND_CLI

    return cell_a2.run_owned(KIND_CLI, prepared)


def _run(argv: Optional[list[str]] = None) -> int:
    """What ``W`` executes: the validated CLI command, refusing a direct call.

    ``run_owned`` reaches this with the kernel binding in force. Called any
    other way on a cell, ``owner_refusal()`` states why the caller is not the
    admitted owner, and nothing is dispatched.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    from . import cell_a2

    if cell_a2.cell_required():
        refusal = cell_a2.owner_refusal()
        if refusal is not None:
            sys.stderr.write(
                "vtcu: refusing to run the cell entry outside the owner-bound launch: "
                f"{refusal}\n"
            )
            return EXIT_REFUSED
    return _dispatch(argv)


__all__ = [
    "BUS_POLICY",
    "CREDENTIAL",
    "Entry",
    "EXIT_REFUSED",
    "Finding",
    "bus_admitted",
    "configuration_findings",
    "credential_findings",
    "credential_refusal",
    "entry",
    "holders",
    "lineage",
    "main",
    "owner",
    "pin_evidence_dir",
    "pin_session_state",
]
