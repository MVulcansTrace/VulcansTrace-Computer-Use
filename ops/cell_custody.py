"""Custody of the WSL2 cell's privileged configuration and of its display credential.

Two things in the cell decide who may act on the desktop the subject and the
A2 session share, and neither is VT-CU's own code:

* The configuration that root, systemd and the desktop session read or execute
  (``CONFIGURATION``). An entry is in root's custody when it and every
  directory above it belong to root and are closed to group and others. An
  account that owns one of them, or may write one, can replace what root
  consumes, whatever the entry's own mode says.
* The X11 credential of the cell display (``CREDENTIAL``). The X server admits
  whoever presents it, so an account that can read it can inject input the
  accessibility bus would refuse. Every account that can read it must be one
  the bus policy admits at connect; only its owner may write it; only its
  owner may create or replace entries in its directory.

``audit`` only reads. ``correct`` hands entries to root: one ``chown
root:root`` for each entry the audit found owned by another account, applied
to the inode the audit saw and to nothing beneath it. ``/`` and ``/etc``
themselves are changed only when named with ``--authorized``. Modes are never
changed here, and neither is the credential: the desktop session writes a new
one at every start (``ops/cell/vtcu-desktop-session.sh``).

Run as root inside the cell::

    python3 ops/cell_custody.py audit [PATH ...]
    python3 ops/cell_custody.py correct [PATH ...] [--authorized / --authorized /etc]

``PATH`` adds entries to judge beside ``CONFIGURATION``. Each command prints
one JSON report. Exit status: 0 nothing is open; 1 something is.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterable
from pathlib import Path

# The custody primitives live in the installed package: the wheel's entry
# judges the same credential the audit does. Running this file from a checkout
# needs the repository root on the path; the installed package is already on
# it.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import cell_entry  # noqa: E402

#: What root, systemd or the desktop session reads or executes to build the
#: cell's desktop, and what names its principals.
CONFIGURATION = (
    "/etc/wsl.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/systemd/system/vtcu-desktop.service",
    "/etc/systemd/system/vtcu-x11dir.service",
    "/etc/vtcu/a11y-bus.conf",
    "/usr/local/bin/vtcu-desktop-session.sh",
    "/usr/local/bin/vtcu-a11y-bus-provider.py",
    "/usr/local/bin/vtcu-app.py",
)
CREDENTIAL = cell_entry.CREDENTIAL
BUS_POLICY = cell_entry.BUS_POLICY
#: Directories whose ownership is changed only on the owner's separate authorization.
GUARDED = ("/", "/etc")
OTHERS = cell_entry.OTHERS
READ, WRITE = cell_entry.READ, cell_entry.WRITE

EXIT_OPEN = 1

#: The custody primitives, re-exported: the wheel entry and this audit judge
#: one implementation. ``entry``/``credential_findings`` keep their names for
#: callers of this module; the implementations live in ``src.cell_entry``.
Entry = cell_entry.Entry
Finding = cell_entry.Finding
entry = cell_entry.entry
owner = cell_entry.owner
holders = cell_entry.holders
lineage = cell_entry.lineage
configuration_findings = cell_entry.configuration_findings
bus_admitted = cell_entry.bus_admitted
credential_findings = cell_entry.credential_findings


def open_findings(desktop_user: str) -> list[str]:
    """Why the cell's configuration or display credential is not in custody (empty when both are)."""
    faults = [f"{finding.path} {finding.reason}" for finding in configuration_findings(CONFIGURATION)]
    faults += credential_findings()
    try:
        if cell_entry.entry(CREDENTIAL).uid != cell_entry.pwd.getpwnam(desktop_user).pw_uid:
            faults.append(f"{CREDENTIAL} does not belong to the desktop user {desktop_user}")
    except (OSError, KeyError):
        pass  # an unreadable credential is already a finding
    return faults


def hand_to_root(found: Entry) -> str | None:
    """Give the inode the audit saw as ``found`` to root: ``None`` when done, else why nothing was changed."""
    descriptor = os.open(found.path, os.O_PATH | os.O_NOFOLLOW)
    try:
        if cell_entry._entry(found.path, os.fstat(descriptor)) != found:
            return "is not the entry the audit saw"
        os.chown(f"/proc/self/fd/{descriptor}", 0, 0)
    finally:
        os.close(descriptor)
    return None


def correct(paths: Iterable[str], authorized: Iterable[str]) -> dict[str, list[dict[str, object]]]:
    """Hand to root each entry on the way to ``paths`` that another account owns; report what was not changed."""
    allowed = set(authorized)
    report: dict[str, list[dict[str, object]]] = {"handed_to_root": [], "withheld": [], "left": []}
    for finding in configuration_findings(paths):
        found = finding.found
        if found is None or found.kind == "symlink" or found.uid == 0:
            report["left"].append({**finding.record(), "why": "not an ownership fault: it needs a decision"})
        elif finding.path in GUARDED and finding.path not in allowed:
            report["withheld"].append({**finding.record(), "why": f"changed only with --authorized {finding.path}"})
        else:
            refusal = hand_to_root(found)
            if refusal:
                report["left"].append({**finding.record(), "why": refusal})
            else:
                report["handed_to_root"].append(
                    {"before": found.record(), "after": cell_entry.entry(finding.path).record()}
                )
    return report


def audit(paths: Iterable[str]) -> tuple[bool, dict[str, object]]:
    """Whether anything is open, and the report."""
    configuration = [finding.record() for finding in configuration_findings(paths)]
    credential: dict[str, object] = {"path": CREDENTIAL, "open": credential_findings()}
    try:
        found = cell_entry.entry(CREDENTIAL)
        credential.update(found.record(), readers=sorted(cell_entry.holders(found, READ)))
        with open(BUS_POLICY, encoding="utf-8") as policy:
            credential["bus_admitted"] = sorted(cell_entry.bus_admitted(policy.read()))
    except (OSError, ElementTree.ParseError):
        pass  # already reported under "open"
    return bool(configuration or credential["open"]), {"configuration": configuration, "credential": credential}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Custody of the cell's configuration and display credential.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("audit", "correct"):
        command = commands.add_parser(name)
        _ = command.add_argument("paths", nargs="*", metavar="PATH", help="entries to judge beside the configuration")
        if name == "correct":
            _ = command.add_argument("--authorized", action="append", default=[], choices=GUARDED, metavar="DIR")
    args = parser.parse_args(argv)
    paths: list[str] = [*CONFIGURATION, *args.paths]
    report: dict[str, object] = {"judged": paths}
    if args.command == "correct":
        report["corrected"] = correct(paths, args.authorized)
    is_open, found = audit(paths)
    print(json.dumps({**report, **found}, sort_keys=True))
    return EXIT_OPEN if is_open else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
