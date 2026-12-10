"""Custody of the cell's privileged configuration and of its display credential.

In the cell as it was provisioned, the owner principal (uid 1000) owned ``/``,
``/etc``, both unit files, the bus policy and the desktop session script, and
the X11 cookie was mode 0644: uid 1000 could replace what root executes, and an
account the accessibility bus refuses could read the cookie and type into the
subject. These tests hold the audit to both findings and to their corrected
states, and hold the correction to one inode-bound ``chown`` per entry.
"""
from __future__ import annotations

import grp
import os
import pwd
from pathlib import Path

import pytest

from ops import cell_custody as custody
from src import cell_entry

ACCOUNTS = [("root", 0, 0), ("vtcu-store", 999, 999), ("vtcu", 1000, 1000), ("vtcu-desk", 1002, 1002)]
GROUPS = {
    0: ("root", []),
    50: ("staff", ["vtcu-store"]),
    996: ("vtcu-x11", ["vtcu-desk", "vtcu"]),
    999: ("vtcu-store", []),
    1000: ("vtcu", []),
    1002: ("vtcu-desk", []),
}
#: The cell's bus policy, as installed (its comment names the principal it does not admit).
POLICY = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=/var/lib/vtcu-share/a11y-bus.sock</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <!-- Without these, dbus admits only the bus-owner uid. vtcu-store has no
         admission rule: <allow user="vtcu-store"/> is deliberately absent. -->
    <allow user="vtcu-desk"/>
    <allow user="vtcu"/>
    <allow send_destination="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""
OVERLAY = [
    "/", "/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/vtcu-desktop.service",
    "/etc/systemd/system/vtcu-x11dir.service", "/etc/vtcu", "/etc/vtcu/a11y-bus.conf", "/usr", "/usr/local",
    "/usr/local/bin", "/usr/local/bin/vtcu-a11y-bus-provider.py", "/usr/local/bin/vtcu-app.py",
    "/usr/local/bin/vtcu-desktop-session.sh",
]
PACKAGED = ["/etc/group", "/etc/passwd", "/etc/wsl.conf"]


class _Accounts:
    """The cell's account database, in place of the host's."""

    struct_passwd = pwd.struct_passwd

    @staticmethod
    def getpwall():
        return [pwd.struct_passwd((name, "x", uid, gid, "", f"/home/{name}", "/bin/bash")) for name, uid, gid in ACCOUNTS]

    @classmethod
    def getpwuid(cls, uid):
        for account in cls.getpwall():
            if account.pw_uid == uid:
                return account
        raise KeyError(uid)

    @classmethod
    def getpwnam(cls, name):
        for account in cls.getpwall():
            if account.pw_name == name:
                return account
        raise KeyError(name)

    @staticmethod
    def getgrgid(gid):
        name, members = GROUPS[gid]
        return grp.struct_group((name, "x", gid, members))


def _entry(path: str, uid: int, gid: int, mode: int, kind: str = "directory") -> custody.Entry:
    return custody.Entry(path, uid, gid, mode, kind, device=2096, inode=abs(hash(path)) % 100000)


def _configuration(owner: int) -> dict[str, custody.Entry]:
    """The cell's configuration with the overlay's entries owned by ``owner``."""
    table = {path: _entry(path, owner, owner, 0o755 if "." not in path else 0o644, "directory" if "." not in path else "file")
             for path in OVERLAY}
    table.update({path: _entry(path, 0, 0, 0o644, "file") for path in PACKAGED})
    return table


@pytest.fixture
def cell(monkeypatch, tmp_path):
    """A table of entries in place of the filesystem, the cell's accounts and its bus policy; returns the table."""
    table: dict[str, custody.Entry] = {}

    def lookup(path: str) -> custody.Entry:
        if path not in table:
            raise FileNotFoundError(2, "No such file or directory", path)
        return table[path]

    policy = tmp_path / "a11y-bus.conf"
    policy.write_text(POLICY)
    # The primitives live in the installed package; the audit re-exports them.
    # Patch the implementation so both the audit and the wheel entry see the
    # cell's table and accounts.
    monkeypatch.setattr(cell_entry, "entry", lookup)
    monkeypatch.setattr(cell_entry, "pwd", _Accounts)
    monkeypatch.setattr(cell_entry, "grp", _Accounts)
    monkeypatch.setattr(cell_entry, "BUS_POLICY", str(policy))
    monkeypatch.setattr(cell_entry, "CREDENTIAL", custody.CREDENTIAL)
    return table


def test_the_cell_as_provisioned_lets_the_owner_principal_replace_what_root_consumes(cell):
    cell.update(_configuration(owner=1000))

    findings = custody.configuration_findings(custody.CONFIGURATION)

    assert [finding.path for finding in findings] == sorted(OVERLAY, key=custody.lineage)
    assert findings[0].path == "/"
    assert {finding.writers for finding in findings} == {("vtcu",)}


def test_the_corrected_cell_has_no_open_configuration(cell):
    cell.update(_configuration(owner=0))

    assert custody.configuration_findings(custody.CONFIGURATION) == []


def test_a_root_owned_file_is_open_through_a_directory_another_account_owns(cell):
    cell.update(_configuration(owner=0))
    cell["/etc"] = _entry("/etc", 1000, 1000, 0o755)

    (finding,) = custody.configuration_findings(["/etc/wsl.conf"])

    assert finding.path == "/etc" and finding.writers == ("vtcu",)


@pytest.mark.parametrize(
    ("gid", "mode", "writers"),
    [
        (50, 0o775, ("vtcu-store",)),   # group-writable for a group with a member
        (0, 0o757, ("others",)),         # world-writable
        (0, 0o1777, ("others",)),        # sticky does not keep others from creating entries
    ],
)
def test_a_root_owned_directory_another_account_may_write_is_open(cell, gid, mode, writers):
    cell.update(_configuration(owner=0))
    cell["/etc/vtcu"] = _entry("/etc/vtcu", 0, gid, mode)

    (finding,) = custody.configuration_findings(custody.CONFIGURATION)

    assert finding.path == "/etc/vtcu" and finding.writers == writers


def test_group_write_for_a_group_of_root_alone_is_not_open(cell):
    cell.update(_configuration(owner=0))
    cell["/etc/vtcu"] = _entry("/etc/vtcu", 0, 0, 0o775)

    assert custody.configuration_findings(custody.CONFIGURATION) == []


def test_a_symbolic_link_or_an_unreadable_entry_on_the_way_is_open_and_nothing_beneath_it_is_judged(cell):
    cell.update(_configuration(owner=0))
    cell["/etc/systemd"] = _entry("/etc/systemd", 0, 0, 0o777, "symlink")
    del cell["/usr/local"]

    findings = custody.configuration_findings(custody.CONFIGURATION)

    assert [(finding.path, finding.found is None) for finding in findings] == [("/etc/systemd", False), ("/usr/local", True)]


def test_the_bus_policy_admits_the_users_it_allows_and_not_the_one_its_comment_names(cell):
    assert custody.bus_admitted(POLICY) == {"vtcu-desk", "vtcu"}


def _credential(cell, *, uid=1002, gid=996, mode=0o640, kind="file", share=(0, 1002, 0o775)):
    cell[custody.CREDENTIAL] = _entry(custody.CREDENTIAL, uid, gid, mode, kind)
    cell["/var/lib/vtcu-share"] = _entry("/var/lib/vtcu-share", *share)


def test_the_credential_as_provisioned_reaches_accounts_the_bus_refuses(cell):
    _credential(cell, gid=1002, mode=0o644, share=(0, 0, 0o1777))

    readable, directory = custody.credential_findings()

    assert "can be read by others, which the accessibility bus does not admit" in readable
    assert "entries of /var/lib/vtcu-share (mode 1777) can be created or replaced by others" in directory


def test_the_corrected_credential_is_open_to_nobody_the_bus_refuses(cell):
    _credential(cell)

    assert custody.credential_findings() == []


@pytest.mark.parametrize(
    ("change", "fault"),
    [
        ({"gid": 50}, "can be read by vtcu-store, which the accessibility bus does not admit"),
        ({"mode": 0o660}, "can be written by vtcu"),
        ({"mode": 0o604}, "can be read by others"),
        ({"share": (0, 0, 0o1777)}, "can be created or replaced by others"),
        ({"share": (1000, 1000, 0o755)}, "can be created or replaced by vtcu"),
        ({"kind": "symlink"}, "is a symlink, not a regular file"),
    ],
)
def test_each_way_the_credential_reaches_another_account_is_a_fault(cell, change, fault):
    _credential(cell, **change)

    (found,) = custody.credential_findings()

    assert fault in found


def test_a_credential_or_a_policy_that_cannot_be_read_cannot_pass(cell, monkeypatch):
    assert "cannot be judged" in custody.credential_findings()[0]

    _credential(cell)
    monkeypatch.setattr(cell_entry, "BUS_POLICY", "/nonexistent/a11y-bus.conf")
    assert "cannot be judged" in custody.credential_findings()[0]


def test_custody_is_open_while_the_credential_is_not_the_desktop_users(cell):
    cell.update(_configuration(owner=0))
    _credential(cell, uid=1000, gid=1000, mode=0o600, share=(1000, 1000, 0o755))

    assert custody.open_findings("vtcu-desk") == [f"{custody.CREDENTIAL} does not belong to the desktop user vtcu-desk"]

    _credential(cell)
    assert custody.open_findings("vtcu-desk") == []


def _owned_by_another_account(path: Path) -> custody.Finding:
    return custody.Finding(str(path), "can be modified or replaced by vtcu", custody.entry(str(path)), ("vtcu",))


@pytest.fixture
def chowned(monkeypatch):
    """Every ``chown`` asked for, as (the entry the descriptor names, uid, gid); nothing is changed."""
    calls: list[tuple[str, int, int]] = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: calls.append((os.readlink(path), uid, gid)))
    return calls


def test_correction_hands_exactly_the_named_inodes_to_root_and_nothing_beneath_them(tmp_path, monkeypatch, chowned):
    directory = tmp_path / "etc-vtcu"
    directory.mkdir()
    child = directory / "a11y-bus.conf"
    child.write_text("policy")
    unit = tmp_path / "vtcu-desktop.service"
    unit.write_text("[Unit]")
    monkeypatch.setattr(custody, "configuration_findings", lambda paths: [_owned_by_another_account(directory), _owned_by_another_account(unit)])

    report = custody.correct([str(unit)], authorized=[])

    assert chowned == [(str(directory), 0, 0), (str(unit), 0, 0)]
    assert [done["before"]["path"] for done in report["handed_to_root"]] == [str(directory), str(unit)]
    assert report["withheld"] == report["left"] == []


def test_an_entry_replaced_since_the_audit_is_left_alone(tmp_path, monkeypatch, chowned):
    unit = tmp_path / "vtcu-desktop.service"
    unit.write_text("[Unit]")
    audited = _owned_by_another_account(unit)
    swapped = tmp_path / "swapped-in"
    swapped.write_text("[Unit]\n# renamed over the entry after the audit")
    swapped.rename(unit)
    monkeypatch.setattr(custody, "configuration_findings", lambda paths: [audited])

    report = custody.correct([str(unit)], authorized=[])

    assert chowned == []
    assert [left["why"] for left in report["left"]] == ["is not the entry the audit saw"]


@pytest.mark.parametrize(("authorized", "handed", "withheld"), [([], [], ["/", "/etc"]), (["/"], ["/"], ["/etc"]), (["/", "/etc"], ["/", "/etc"], [])])
def test_the_root_and_etc_directories_change_only_when_authorized_by_name(monkeypatch, authorized, handed, withheld):
    guarded = [custody.Finding(path, "can be modified or replaced by vtcu", _entry(path, 1000, 1000, 0o755), ("vtcu",)) for path in ("/", "/etc")]
    done: list[str] = []
    monkeypatch.setattr(custody, "configuration_findings", lambda paths: guarded)
    monkeypatch.setattr(custody, "hand_to_root", lambda found: done.append(found.path))

    report = custody.correct(custody.CONFIGURATION, authorized=authorized)

    assert done == handed
    assert [finding["path"] for finding in report["withheld"]] == withheld


def test_a_fault_that_is_not_ownership_is_reported_and_not_changed(monkeypatch, chowned):
    faults = [
        custody.Finding("/etc/vtcu", "can be modified or replaced by others", _entry("/etc/vtcu", 0, 0, 0o757), ("others",)),
        custody.Finding("/etc/systemd", "is a symbolic link, which is not followed", _entry("/etc/systemd", 1000, 1000, 0o777, "symlink")),
        custody.Finding("/usr/local", "cannot be read (No such file or directory)"),
    ]
    monkeypatch.setattr(custody, "configuration_findings", lambda paths: faults)

    report = custody.correct(custody.CONFIGURATION, authorized=list(custody.GUARDED))

    assert chowned == []
    assert [left["path"] for left in report["left"]] == ["/etc/vtcu", "/etc/systemd", "/usr/local"]
