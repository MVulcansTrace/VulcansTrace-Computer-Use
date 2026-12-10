"""The cell subject launcher copies the desktop unit's confinement or starts nothing.

The Avalonia subject is the untrusted desktop population of the WSL2 cell. It
must run under the confinement of the approved desktop unit, taken from that
unit at launch, and the process that actually runs must show it in the kernel's
own record. These tests cover the decisions that carry that: whether the
desktop unit is the approved cell, whether the cell's configuration and display
credential are in custody, what the launch command asks systemd for, and
whether a running process falls short.
"""
from __future__ import annotations

import argparse
import pwd
from pathlib import Path

import pytest

from ops import cell_subject_unit as subject

APPROVED = {
    "ActiveState": "active",
    "User": "vtcu-desk",
    "Group": "vtcu-desk",
    "PrivateNetwork": "yes",
    "NoNewPrivileges": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectProc": "invisible",
    "InaccessiblePaths": "/mnt/wslg /mnt/wsl /run/WSL",
}

CONFINED = {
    "pid": 4242,
    "uid": 1002,
    "no_new_privs": "1",
    "seccomp": "2",
    "cap_eff": "0000000000000000",
    "private_network": True,
    "host_pid_namespace": True,
    "masked": ["/mnt/wsl", "/mnt/wslg", "/run/WSL"],
}


@pytest.fixture
def desk_account(monkeypatch):
    account = pwd.struct_passwd(("vtcu-desk", "x", 1002, 1002, "", "/home/vtcu-desk", "/bin/bash"))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: account)


def test_the_approved_desktop_unit_yields_its_whole_confinement():
    confinement, reason = subject.desktop_confinement(APPROVED)

    assert reason is None
    assert confinement == {name: value for name, value in APPROVED.items() if name != "ActiveState"}


@pytest.mark.parametrize(
    "weakened",
    [
        {"PrivateNetwork": "no"},
        {"NoNewPrivileges": "no"},
        {"RestrictAddressFamilies": "AF_UNIX AF_INET"},
        {"RestrictAddressFamilies": ""},
        {"ProtectProc": "default"},
        {"InaccessiblePaths": "/mnt/wslg /mnt/wsl"},
        {"InaccessiblePaths": ""},
        {"User": "root"},
        {"User": ""},
        {"ActiveState": "inactive"},
    ],
)
def test_a_desktop_unit_weaker_than_the_approved_cell_is_refused(weakened):
    confinement, reason = subject.desktop_confinement({**APPROVED, **weakened})

    assert confinement is None
    assert subject.DESKTOP_UNIT in reason


def test_the_launch_asks_systemd_for_every_copied_property_and_the_canonical_app_command():
    confinement, _ = subject.desktop_confinement(APPROVED)
    app_dir = Path("/opt/vtcu-subject/pin")

    command = subject.launch_command("vtcu-subject-avalonia.service", confinement, app_dir, Path("/home/vtcu-desk"))

    assert command[0] == "systemd-run"
    for name, value in confinement.items():
        assert f"--property={name}={value}" in command
    assert command[-2:] == ["/usr/bin/dotnet", str(app_dir / "VulcansTrace.Linux.Avalonia.dll")]
    assert "--setenv=WSL_INTEROP=" in command
    assert "--setenv=VT_MACHINE_MODE=1" in command


def test_a_confined_process_has_no_faults(desk_account):
    assert subject.unconfined(CONFINED, "vtcu-desk") == []


@pytest.mark.parametrize(
    "shortfall",
    [
        {"uid": 1000},
        {"no_new_privs": "0"},
        {"seccomp": "0"},
        {"private_network": False},
        {"masked": ["/mnt/wsl", "/mnt/wslg"]},
    ],
)
def test_each_kernel_level_shortfall_is_a_fault(desk_account, shortfall):
    assert len(subject.unconfined({**CONFINED, **shortfall}, "vtcu-desk")) == 1


def test_only_systemd_inaccessible_mounts_over_the_required_paths_count_as_masked():
    # The three masks as the subject's own mount table showed them in the cell, an ordinary mount of one of the
    # required paths, and an inaccessible mount over a path that is not required.
    mountinfo = "\n".join([
        "1657 1604 0:149 /systemd/inaccessible/dir /mnt/wsl ro,nosuid,nodev,noexec shared:789 master:516 - tmpfs none rw,mode=755",
        "1658 1604 0:149 /systemd/inaccessible/dir /mnt/wslg ro,nosuid,nodev,noexec shared:790 master:516 - tmpfs none rw,mode=755",
        "1631 1632 0:149 /systemd/inaccessible/dir /run/WSL ro,nosuid,nodev,noexec shared:782 master:516 - tmpfs none rw,mode=755",
        "1659 1604 0:162 / /proc rw,nosuid,nodev,noexec,relatime shared:791 - proc proc rw,hidepid=invisible",
        "1700 1604 0:149 /systemd/inaccessible/dir /srv ro,nosuid,nodev,noexec - tmpfs none rw,mode=755",
    ])

    assert subject.masked_mounts(mountinfo) == ["/mnt/wsl", "/mnt/wslg", "/run/WSL"]
    assert subject.masked_mounts("697 701 0:34 / /mnt/wsl rw,relatime shared:1 - tmpfs none rw") == []


def test_nothing_is_started_while_the_cells_configuration_or_credential_is_out_of_custody(tmp_path, monkeypatch):
    app_dir = tmp_path / "pin"
    app_dir.mkdir()
    (app_dir / subject.APP_ENTRY).write_text("")
    shown = {subject.SUBJECT_UNIT: {"MainPID": "0"}, subject.DESKTOP_UNIT: APPROVED}
    monkeypatch.setattr(subject, "_show", lambda unit, *names: shown[unit])
    monkeypatch.setattr(subject.cell_custody, "open_findings", lambda user: [f"/etc can be modified or replaced by vtcu (desktop user {user})"])
    commands: list[list[str]] = []
    monkeypatch.setattr(subject.subprocess, "run", lambda command, **kwargs: commands.append(command))

    code, report = subject.start(argparse.Namespace(app_dir=str(app_dir), unit=subject.SUBJECT_UNIT, home=None, wait=1.0, title="VulcansTrace"))

    assert code == subject.EXIT_REFUSED
    assert report["custody"] == ["/etc can be modified or replaced by vtcu (desktop user vtcu-desk)"]
    assert commands == []
