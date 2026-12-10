"""Run the Avalonia test subject in the WSL2 cell as the untrusted desktop principal.

The subject (VulcansTrace Linux Edition, prebuilt outputs staged in the cell)
is started as a transient systemd unit that runs under the *same* confinement
as the approved desktop unit ``vtcu-desktop.service``. The property values are
read from that unit at launch and copied, so the subject cannot run under a
weaker set than the desktop it joins; a desktop unit that lacks any
load-bearing property is not the approved cell and nothing is started. Nor is
anything started while the configuration that builds that desktop, or the
credential of its display, is out of custody (``cell_custody``): the subject
would join a desktop another account can rebuild or type into.

After the start the confinement is read back from the kernel for the process
that actually runs (``/proc/<pid>``: credentials, ``NoNewPrivs``, seccomp, the
network namespace, the masked mounts) and the subject's window is awaited on
the cell display. A subject that is not confined as required is stopped.

Run as root inside the cell (``systemd-run`` sets the unit's user), from a
directory that holds this file and ``cell_custody.py`` under ``ops/``::

    python3 ops/cell_subject_unit.py start --app-dir /opt/vtcu-subject/<pin>
    python3 ops/cell_subject_unit.py status
    python3 ops/cell_subject_unit.py stop

Each command prints one JSON report. Exit status: 0 done; 1 the subject is not
running confined and ready (a start that ends so is stopped); 2 refused before
anything started.

The launch is ``dotnet <outputs>/VulcansTrace.Linux.Avalonia.dll`` with the
app environment below. This is the cell's shared cross-UID desktop, not the
hermetic worker envelope (``src/workers/runtime.py``); nothing here uses it.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ops import cell_custody  # noqa: E402

APP_TITLE = "VulcansTrace"
APP_LAUNCH_WAIT = 35.0
#: Environment the subject is launched with.
APP_ENV = {
    "VT_MACHINE_MODE": "1",
    "DOTNET_NOLOGO": "1",
}

DESKTOP_UNIT = "vtcu-desktop.service"
SUBJECT_UNIT = "vtcu-subject-avalonia.service"
SHARE = "/var/lib/vtcu-share"
DISPLAY = ":99"
APP_ENTRY = "VulcansTrace.Linux.Avalonia.dll"
DOTNET = "/usr/bin/dotnet"

#: What the desktop unit must say for this to be the approved cell. The paths
#: are the WSL interop and WSLg surfaces the desktop principal must not reach.
REQUIRED = {
    "PrivateNetwork": "yes",
    "NoNewPrivileges": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectProc": "invisible",
}
MASKED_PATHS = ("/mnt/wslg", "/mnt/wsl", "/run/WSL")

EXIT_FAILED = 1
EXIT_REFUSED = 2


def _show(unit: str, *names: str) -> dict[str, str]:
    """``systemctl show`` properties of ``unit`` as a mapping."""
    argv = ["systemctl", "show", unit, *(f"--property={name}" for name in names)]
    lines = subprocess.run(argv, capture_output=True, text=True, check=True).stdout.splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def desktop_confinement(properties: dict[str, str]) -> tuple[dict[str, str] | None, str | None]:
    """The confinement to copy from the desktop unit's ``properties``, or why it is not the approved cell."""
    if properties.get("ActiveState") != "active":
        return None, f"{DESKTOP_UNIT} is not active"
    user = properties.get("User", "")
    if not user or user == "root":
        return None, f"{DESKTOP_UNIT} does not run as an unprivileged desktop user"
    for name, value in REQUIRED.items():
        if properties.get(name) != value:
            return None, f"{DESKTOP_UNIT} has {name}={properties.get(name, '')!r}, not {value!r}"
    masked = properties.get("InaccessiblePaths", "").split()
    missing = [path for path in MASKED_PATHS if path not in masked]
    if missing:
        return None, f"{DESKTOP_UNIT} does not mask {' '.join(missing)}"
    confinement = {name: properties[name] for name in REQUIRED}
    confinement.update(User=user, Group=properties.get("Group") or user, InaccessiblePaths=" ".join(masked))
    return confinement, None


def launch_command(unit: str, confinement: dict[str, str], app_dir: Path, home: Path) -> list[str]:
    """The ``systemd-run`` command that starts the subject under ``confinement``."""
    bus = f"unix:path={SHARE}/a11y-bus.sock"
    environment = {
        "WSL_INTEROP": "",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(home),
        "DISPLAY": DISPLAY,
        "XAUTHORITY": f"{SHARE}/Xauthority",
        "AT_SPI_BUS": bus,
        "DBUS_SESSION_BUS_ADDRESS": bus,
        **APP_ENV,
    }
    return [
        "systemd-run", f"--unit={unit}", "--collect", "--quiet",
        *(f"--property={name}={value}" for name, value in confinement.items()),
        f"--property=WorkingDirectory={app_dir}",
        *(f"--setenv={name}={value}" for name, value in environment.items()),
        DOTNET, str(app_dir / APP_ENTRY),
    ]


def _status_fields(pid: int) -> dict[str, str]:
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return {name: value.strip() for name, value in (line.split(":", 1) for line in lines if ":" in line)}


def masked_mounts(mountinfo: str) -> list[str]:
    """The required paths a mount table (``/proc/<pid>/mountinfo``) covers with systemd's inaccessible node."""
    mounts = (line.split() for line in mountinfo.splitlines())
    return sorted(
        fields[4] for fields in mounts
        if len(fields) > 4 and fields[4] in MASKED_PATHS and fields[3].startswith("/systemd/inaccessible/")
    )


def process_facts(pid: int) -> dict[str, object]:
    """What the kernel says about the running subject."""
    status = _status_fields(pid)
    return {
        "pid": pid,
        "uid": int(status["Uid"].split()[0]),
        "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"),
        "cap_eff": status.get("CapEff"),
        "private_network": os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/1/ns/net"),
        "host_pid_namespace": os.readlink(f"/proc/{pid}/ns/pid") == os.readlink("/proc/1/ns/pid"),
        "masked": masked_mounts(Path(f"/proc/{pid}/mountinfo").read_text()),
    }


def unconfined(facts: dict[str, object], user: str) -> list[str]:
    """Every way the running subject falls short of the desktop confinement (empty when it does not)."""
    faults = []
    if facts["uid"] != pwd.getpwnam(user).pw_uid:
        faults.append(f"runs as uid {facts['uid']}, not {user}")
    if facts["no_new_privs"] != "1":
        faults.append("NoNewPrivs is not set")
    if facts["seccomp"] != "2":
        faults.append("no seccomp filter is installed")
    if not facts["private_network"]:
        faults.append("shares the host network namespace")
    if facts["masked"] != sorted(MASKED_PATHS):
        faults.append(f"masked mounts are {facts['masked']}")
    return faults


def _main_pid(unit: str) -> int:
    return int(_show(unit, "MainPID").get("MainPID") or 0)


def _executing(pid: int, program: str) -> bool:
    """Whether ``pid`` has become ``program``; until then it is systemd's executor, not yet confined."""
    try:
        return os.path.samefile(f"/proc/{pid}/exe", program)
    except OSError:
        return False


def _window(title: str, pid: int) -> str | None:
    """The top-level X11 window titled ``title`` that names ``pid`` as its client: readiness, not identity."""
    environment = dict(os.environ, DISPLAY=DISPLAY, XAUTHORITY=f"{SHARE}/Xauthority")
    tree = subprocess.run(["xwininfo", "-root", "-children"], capture_output=True, text=True, env=environment)
    for line in tree.stdout.splitlines():
        if f'"{title}"' not in line:
            continue
        owner = subprocess.run(
            ["xprop", "-id", line.split()[0], "_NET_WM_PID"], capture_output=True, text=True, env=environment
        ).stdout
        if owner.strip().endswith(f"= {pid}"):
            return line.strip()
    return None


def _stop(unit: str) -> None:
    subprocess.run(["systemctl", "stop", unit], capture_output=True)
    subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)


def start(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    app_dir = Path(args.app_dir).resolve()
    if not (app_dir / APP_ENTRY).is_file():
        return EXIT_REFUSED, {"refused": f"{app_dir / APP_ENTRY} is not a file"}
    if _main_pid(args.unit):
        return EXIT_REFUSED, {"refused": f"{args.unit} is already running"}
    names = ("ActiveState", "User", "Group", "InaccessiblePaths", *REQUIRED)
    confinement, reason = desktop_confinement(_show(DESKTOP_UNIT, *names))
    if confinement is None:
        return EXIT_REFUSED, {"refused": reason}
    custody = cell_custody.open_findings(confinement["User"])
    if custody:
        refused = "the cell's configuration or display credential is not in custody"
        return EXIT_REFUSED, {"refused": refused, "custody": custody}
    account = pwd.getpwnam(confinement["User"])
    home = Path(args.home or account.pw_dir)
    if not home.is_dir():
        home.mkdir(mode=0o700, parents=True)
        os.chown(home, account.pw_uid, account.pw_gid)
    command = launch_command(args.unit, confinement, app_dir, home)
    report: dict[str, object] = {"unit": args.unit, "command": command, "confinement": confinement}
    launched = subprocess.run(command, capture_output=True, text=True)
    if launched.returncode != 0:
        return EXIT_FAILED, {**report, "failed": launched.stderr.strip()}
    deadline = time.monotonic() + args.wait
    pid = _main_pid(args.unit)
    # systemd confines its forked child and only then executes the command: the process is judged once it is
    # the application, never while it is still the executor.
    while pid and not _executing(pid, DOTNET) and time.monotonic() < deadline:
        time.sleep(0.05)
        pid = _main_pid(args.unit)
    try:
        facts = process_facts(pid)
    except (OSError, KeyError) as exc:
        _stop(args.unit)
        return EXIT_FAILED, {**report, "failed": f"the subject exited at start ({exc})"}
    report["process"] = facts
    faults = unconfined(facts, confinement["User"])
    if faults:
        _stop(args.unit)
        return EXIT_FAILED, {**report, "failed": "the subject is not confined as the desktop unit is", "faults": faults}
    while time.monotonic() < deadline and _main_pid(args.unit) == pid:
        window = _window(args.title, pid)
        if window:
            return 0, {**report, "window": window}
        time.sleep(0.25)
    _stop(args.unit)
    return EXIT_FAILED, {**report, "failed": f"no '{args.title}' window of pid {pid} within {args.wait} s"}


def status(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    pid = _main_pid(args.unit)
    if not pid:
        return EXIT_FAILED, {"unit": args.unit, "running": False}
    facts = process_facts(pid)
    user = _show(args.unit, "User")["User"]
    faults = unconfined(facts, user)
    custody = cell_custody.open_findings(user)
    window = _window(args.title, pid)
    code = 0 if window and not faults and not custody else EXIT_FAILED
    return code, {
        "unit": args.unit, "running": True, "process": facts,
        "faults": faults, "custody": custody, "window": window,
    }


def stop(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    _stop(args.unit)
    return 0, {"unit": args.unit, "running": bool(_main_pid(args.unit))}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run the Avalonia test subject under the cell desktop confinement.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, handler in (("start", start), ("status", status), ("stop", stop)):
        command = commands.add_parser(name)
        command.set_defaults(handler=handler)
        command.add_argument("--unit", default=SUBJECT_UNIT)
        command.add_argument("--title", default=APP_TITLE)
        if name == "start":
            command.add_argument("--app-dir", required=True, help="staged prebuilt outputs of the subject")
            command.add_argument("--home", help="HOME of the subject (default: the desktop user's)")
            command.add_argument("--wait", type=float, default=APP_LAUNCH_WAIT)
    args = parser.parse_args(argv)
    code, report = args.handler(args)
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
