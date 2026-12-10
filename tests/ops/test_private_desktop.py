"""A lane whose subject runs on a display and a session bus of its own."""
from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Mapping

import pytest

from ops import fresh_pair_round, fresh_pair_tasks
from ops.fresh_pair_round import desktop_is_clean, lane_desktop, reap_lane_leftovers
from ops.fresh_pair_tasks import TaskDefinition, vtle_identity


def _record(lane_root: Path) -> dict[str, Any]:
    return json.loads((lane_root / "private-desktop.json").read_text())


def _running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _sleep() -> str:
    return subprocess.check_output(["sh", "-c", "command -v sleep"], text=True).strip()


def test_a_private_desktop_is_a_display_and_a_bus_of_the_lane_s_own(tmp_path: Path) -> None:
    with lane_desktop(tmp_path, private=True) as desktop:
        environment = {**os.environ, **desktop}
        assert desktop["DISPLAY"] not in (":0", os.environ.get("DISPLAY"))
        geometry = subprocess.run(["xdotool", "getdisplaygeometry"], env=environment,
                                  capture_output=True, text=True)
        assert geometry.stdout.split() == ["2048", "1280"], geometry.stderr
        answered = subprocess.run(
            ["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus",
             "/org/freedesktop/DBus", "org.freedesktop.DBus.GetId"],
            env=environment, capture_output=True, text=True)
        assert answered.returncode == 0, answered.stderr
        # A socket's path holds 107 bytes.
        socket = desktop["DBUS_SESSION_BUS_ADDRESS"].removeprefix("unix:path=")
        assert Path(socket).is_socket() and len(socket) < 100
        started = _record(tmp_path)
        assert started["stopped"] is None, "the record exists while the desktop is up"
        assert set(started["pids"]) == {"display", "bus"}

    assert not any(_running(pid) for pid in started["pids"].values())
    assert not Path(desktop["XDG_RUNTIME_DIR"]).exists()
    assert [row["what"] for row in _record(tmp_path)["stopped"]] == ["bus", "display"]


def test_a_task_on_the_operator_s_desktop_starts_nothing(tmp_path: Path) -> None:
    with lane_desktop(tmp_path, private=False) as desktop:
        assert desktop == {}
    assert list(tmp_path.iterdir()) == []


def test_what_still_runs_on_the_desktop_is_stopped_before_its_bus_and_display(
        tmp_path: Path) -> None:
    stranger = subprocess.Popen([_sleep(), "120"])
    try:
        with lane_desktop(tmp_path, private=True) as desktop:
            leftover = subprocess.Popen([_sleep(), "120"], env={**os.environ, **desktop})
        assert leftover.wait(timeout=5) is not None
        stopped = _record(tmp_path)["stopped"]
        assert [row["what"] for row in stopped] == ["leftover", "bus", "display"]
        assert stopped[0]["pid"] == leftover.pid
        assert stranger.poll() is None
    finally:
        stranger.kill()
        stranger.wait()


def test_a_cancelled_lane_stops_its_desktop(tmp_path: Path) -> None:
    before = signal.getsignal(signal.SIGTERM)
    pids: dict[str, int] = {}
    with pytest.raises(KeyboardInterrupt, match="round_driver_signal"):
        with lane_desktop(tmp_path, private=True):
            pids = _record(tmp_path)["pids"]
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)

    assert set(pids) == {"display", "bus"}
    assert not any(_running(pid) for pid in pids.values())
    assert signal.getsignal(signal.SIGTERM) is before


def test_a_lane_whose_subject_never_starts_still_stops_its_desktop(
        tmp_path: Path, monkeypatch) -> None:
    seen: dict[str, Any] = {}

    def never_starts(lane_root: Path, environment: Mapping[str, str]) -> dict[str, Any]:
        seen.update(environment)
        seen["pids"] = _record(lane_root)["pids"]
        raise RuntimeError("the subject never started")

    task = TaskDefinition(
        name="desktop-of-its-own", description="", goal_text="",
        task_text=lambda lane_root, limit: "", stage_fixture=lambda lane_root: {},
        launch_subject=never_starts, drive_scripted_lane=lambda *a, **k: {},
        score_lane=lambda *a, **k: {}, private_desktop=True,
        subject_identity=lambda: {"build": "abc"},
    )
    monkeypatch.setattr(fresh_pair_round, "TASKS", {**fresh_pair_round.TASKS, task.name: task})

    with pytest.raises(RuntimeError, match="never started"):
        fresh_pair_round.main([
            "--output", str(tmp_path / "round"), "--lane", "a", "--task", task.name,
            "--model", "scripted/deterministic", "--mcp-python", sys.executable,
            "--allow-dirty-desktop"])

    lane = tmp_path / "round" / "a"
    # The subject was started on the lane's display and bus, not the operator's.
    assert seen["DISPLAY"] not in (":0", os.environ.get("DISPLAY"))
    assert seen["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={seen['XDG_RUNTIME_DIR']}/bus"
    assert json.loads((lane / "environment.json").read_text())["DISPLAY"] == seen["DISPLAY"]
    assert not any(_running(pid) for pid in seen["pids"].values())
    assert [row["what"] for row in _record(lane)["stopped"]] == ["bus", "display"]
    admission = json.loads((lane / "admission.json").read_text())
    assert admission["private_desktop"] is True
    assert admission["subject"] == {"build": "abc"}


def test_a_vulcanstrace_left_running_blocks_a_round_and_the_lane_s_own_is_stopped(
        tmp_path: Path) -> None:
    environment = {"XDG_CONFIG_HOME": str(tmp_path / "config")}
    # `dotnet <dll>`, as a lane starts the application, with a shell standing in.
    stand_in = subprocess.Popen(
        ["bash", "-c", 'exec -a dotnet sh -c "sleep 120; :" "$0"',
         "/nowhere/VulcansTrace.Linux.Avalonia.dll"],
        env={**os.environ, **environment}, start_new_session=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and desktop_is_clean()[0]:
            time.sleep(0.1)
        clean, found = desktop_is_clean()
        assert not clean
        assert r"VulcansTrace\.Linux\.Avalonia\.dll" in found

        reaped = reap_lane_leftovers(environment, grace=5.0)
        assert [(row["pid"], row["argv"][0]) for row in reaped] == [(stand_in.pid, "dotnet")]
        assert stand_in.wait(timeout=5) is not None
    finally:
        try:
            os.killpg(stand_in.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_the_admission_s_subject_is_the_checkout_and_the_built_dll(
        tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "VulcansTrace_Linux_Edition"
    dll = repo / "bin" / "VulcansTrace.Linux.Avalonia.dll"
    dll.parent.mkdir(parents=True)
    dll.write_bytes(b"built by hand")
    source = repo / "App.cs"
    source.write_text("class App {}\n")

    def git(*arguments: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
             *arguments], capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    git("add", "App.cs")
    git("commit", "-q", "-m", "first")
    monkeypatch.setattr(fresh_pair_tasks, "VTLE_REPO", repo)
    monkeypatch.setattr(fresh_pair_tasks, "VTLE_DLL", dll)

    identity = vtle_identity()
    assert identity["commit"] == git("rev-parse", "HEAD")
    assert identity["modified_files"] == 0, "the build output is not a change to the sources"
    assert identity["dll_sha256"] == hashlib.sha256(b"built by hand").hexdigest()

    source.write_text("class App { int changed; }\n")
    assert vtle_identity()["modified_files"] == 1
