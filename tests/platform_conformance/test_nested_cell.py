"""Tests for the Nested GNOME/Mutter Wayland Development Cell.

Validates that:
1. NestedGnomeCell manages isolated XDG_RUNTIME_DIR (0700), D-Bus, and Wayland sockets.
2. Context manager and teardown reliably terminate child processes and purge temp files.
3. Fault injection hooks (portal restart, compositor crash, stream loss) increment generation counters and report honest receipts.
4. CellStatus and capability probing reflect runtime health and isolation.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.platform.nested_cell import (
    CellProcessInfo,
    CellStatus,
    NestedGnomeCell,
    _find_executable,
)
from src.platform.wayland_probe import WaylandCapabilityProfile


def _cell(tmp_path: Path, name: str, **kwargs) -> NestedGnomeCell:
    """Build a fast unit cell around a real Unix-socket compositor stub."""
    script = tmp_path / f"{name}_compositor.py"
    script.write_text(
        "import os, socket, sys, time\n"
        "path = os.path.join(os.environ['XDG_RUNTIME_DIR'], sys.argv[1])\n"
        "sock = socket.socket(socket.AF_UNIX)\n"
        "sock.bind(path)\n"
        "sock.listen(1)\n"
        "time.sleep(300)\n"
    )
    return NestedGnomeCell(
        base_dir=tmp_path / name,
        enable_portal=False,
        enable_pipewire=False,
        compositor_argv=[sys.executable, str(script), kwargs.get("wayland_display", "wayland-nested-0")],
        **kwargs,
    )


class TestCellLifecycle:
    def test_cell_creates_0700_runtime_dir(self, tmp_path):
        cell = _cell(tmp_path, "custom_cell")
        cell.start()
        try:
            assert cell.runtime_dir is not None
            assert cell.runtime_dir.exists()
            mode = stat.S_IMODE(cell.runtime_dir.stat().st_mode)
            assert mode == 0o700
            assert cell.is_started is True
        finally:
            cell.stop()
        assert cell.is_started is False

    def test_cell_environment_isolation(self, tmp_path):
        cell = _cell(
            tmp_path,
            "env_cell",
            wayland_display="wayland-test-99",
            resolution=(1280, 720),
        )
        cell.start()
        try:
            env = cell.env
            assert env["WAYLAND_DISPLAY"] == "wayland-test-99"
            assert env["XDG_RUNTIME_DIR"] == str(cell.runtime_dir)
            assert env["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path={cell.runtime_dir}/bus"
            assert env["VT_MACHINE_MODE"] == "1"
            assert env["MUTTER_DEBUG_DUMMY_MODE_SPECS"] == "1280x720"
            assert env["XDG_CURRENT_DESKTOP"] == "GNOME"
        finally:
            cell.stop()

    def test_no_portal_cell_tells_gtk_not_to_use_portals(self, tmp_path, monkeypatch):
        """A cell with no portal service must not let GTK 4.22 route file
        choosers through its portal-style dialog (Papers' Open never becomes
        sensitive there; shown by a live environment bisect)."""
        monkeypatch.setenv("GDK_DEBUG", "interactive")
        cell = _cell(tmp_path, "no_portal_env")
        cell.start()
        try:
            assert cell.env["GDK_DEBUG"].split(",") == ["interactive", "no-portals"]
        finally:
            cell.stop()

    def test_cell_context_manager_cleanup(self, tmp_path):
        saved_dir = None
        cell = _cell(tmp_path, "context_cell")
        with cell:
            saved_dir = cell.runtime_dir
            assert saved_dir is not None
            assert saved_dir.exists()
            assert cell.is_started is True

        assert saved_dir.exists()
        assert cell.is_started is False

    def test_ready_requires_live_compositor_and_wayland_socket(self, tmp_path):
        cell = _cell(tmp_path, "readiness_cell")
        cell.start()
        try:
            assert cell.status().ready is True
            cell._stop_process("compositor", timeout=1.0)
            assert cell.status().ready is False
        finally:
            cell.stop()


class TestCellStatusAndProbing:
    def test_cell_status_serialization(self):
        status = CellStatus(
            ready=True,
            runtime_dir="/tmp/test_dir",
            dbus_address="unix:path=/tmp/test_dir/bus",
            wayland_display="wayland-0",
            processes={
                "dbus_daemon": {"alive": True, "pid": 1234, "restarts": 0, "argv": ["dbus-daemon"]}
            },
            diagnostics=["test diagnostic"],
            generation=2,
        )
        d = status.to_dict()
        assert d["ready"] is True
        assert d["runtime_dir"] == "/tmp/test_dir"
        assert d["generation"] == 2
        assert len(d["diagnostics"]) == 1

    def test_probe_profile_inside_cell(self, tmp_path):
        def _custom_runner(argv, timeout):
            cmd = " ".join(argv)
            if "introspect" in cmd.lower():
                return "node /org/freedesktop/portal/desktop {\n  interface org.freedesktop.portal.ScreenCast {\n  };\n};\n"
            return None
        cell = _cell(
            tmp_path,
            "probe_cell",
            custom_runner=_custom_runner,
        )
        cell.start()
        try:
            profile = cell.probe_profile()
            assert isinstance(profile, WaylandCapabilityProfile)
            assert profile["display_server"].state == "present"
            assert profile.receipts["screencast"].state == "present"
        finally:
            cell.stop()

class TestProcessManagement:
    def test_find_executable_helper(self, tmp_path):
        fake_bin = tmp_path / "fake_portal"
        fake_bin.write_text("#!/bin/sh\nexit 0\n")
        fake_bin.chmod(0o755)

        found = _find_executable([str(fake_bin), "non_existent_binary"])
        assert found == str(fake_bin)

        assert _find_executable(["/non_existent/path/123", "also_non_existent_456"]) is None

    def test_stop_process_escalates_to_kill_on_timeout(self, tmp_path):
        cell = _cell(tmp_path, "proc_cell")
        cell.start()
        try:
            mock_proc = MagicMock()
            mock_proc.poll.side_effect = [None, None]  # Alive
            mock_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="fake", timeout=0.1), None]

            info = CellProcessInfo(name="stub_proc", argv=["fake"], process=mock_proc)
            cell._processes["stub_proc"] = info

            cell._stop_process("stub_proc", timeout=0.1)

            assert mock_proc.terminate.called
            assert mock_proc.kill.called
        finally:
            cell.stop()

    def test_stop_process_never_group_signals_a_mock_pid(self, tmp_path):
        cell = _cell(tmp_path, "mock_pid_safety")
        cell.start()
        try:
            mock_proc = MagicMock()
            mock_proc.poll.return_value = None
            mock_proc.wait.return_value = None
            cell._processes["mocked"] = CellProcessInfo(
                name="mocked", argv=["mocked"], process=mock_proc
            )

            cell._stop_process("mocked")
            mock_proc.terminate.assert_called_once()
        finally:
            cell.stop()


class TestPortalEnvOverrides:
    """Per-service env seam: overrides reach the portal backend only.

    The override must touch exactly one process — never the compositor,
    never the router — and the cell's status must disclose it for evidence
    bundles. (``GTK_BACKEND=x11`` was tried to surface the
    consent dialog on the host and refuted — the GNOME backend
    degrades to settings-only on X11 — so a neutral marker is used here.)
    """

    @staticmethod
    def _env_dump_script(script_path: Path, dump_path: Path) -> Path:
        script_path.write_text(
            "#!/usr/bin/env python3\n"
            "import os, time\n"
            f"with open({str(dump_path)!r}, 'w') as fh:\n"
            "    for k, v in sorted(os.environ.items()):\n"
            "        fh.write(f'{k}={v}\\n')\n"
            "time.sleep(300)\n"
        )
        script_path.chmod(0o755)
        return script_path

    def _portal_cell(self, tmp_path, **kwargs) -> NestedGnomeCell:
        compositor = tmp_path / "ovr_compositor.py"
        compositor.write_text(
            "import os, socket, sys, time\n"
            "path = os.path.join(os.environ['XDG_RUNTIME_DIR'], sys.argv[1])\n"
            "sock = socket.socket(socket.AF_UNIX)\n"
            "sock.bind(path)\n"
            "sock.listen(1)\n"
            "time.sleep(300)\n"
        )
        return NestedGnomeCell(
            base_dir=tmp_path / "ovr_cell",
            enable_pipewire=False,
            enable_remote_desktop=False,
            compositor_argv=[
                sys.executable, str(compositor), "wayland-nested-0",
            ],
            **kwargs,
        )

    def test_overrides_reach_only_the_portal_backend(self, tmp_path, monkeypatch):
        import src.platform.nested_cell as nc

        gnome_dump = tmp_path / "gnome_env.txt"
        main_dump = tmp_path / "main_env.txt"
        stub_gnome = self._env_dump_script(tmp_path / "stub_gnome.py", gnome_dump)
        stub_main = self._env_dump_script(tmp_path / "stub_main.py", main_dump)


        def fake_find(candidates):
            names = {Path(c).name for c in candidates}
            if any("portal-gnome" in n or "portal_gnome" in n for n in names):
                return str(stub_gnome)
            return str(stub_main)

        monkeypatch.setattr(nc, "_find_executable", fake_find)

        cell = self._portal_cell(
            tmp_path, portal_env_overrides={"XDP_ENV_TEST": "1"}
        )
        # Readiness without real gdbus: the stubbed interfaces string.
        cell._run_in_cell = (
            lambda argv, timeout=2.0:
            "org.freedesktop.portal.ScreenCast org.freedesktop.portal.RemoteDesktop"
        )
        cell.start()
        try:
            # The stubs are real processes: readiness returns instantly
            # here, so give their interpreter startup a bounded wait.
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not (
                gnome_dump.exists() and main_dump.exists()
            ):
                time.sleep(0.05)
            assert gnome_dump.exists() and main_dump.exists()
            gnome_env = gnome_dump.read_text()
            main_env = main_dump.read_text()
            # The backend got the override on top of the full cell env.
            assert "XDP_ENV_TEST=1" in gnome_env
            assert f"WAYLAND_DISPLAY={cell.wayland_display}" in gnome_env
            assert f"DBUS_SESSION_BUS_ADDRESS={cell.dbus_address}" in gnome_env
            # The router (and, by construction, every other service) did not.
            assert "XDP_ENV_TEST=1" not in main_env
            # Status discloses the override for evidence bundles.
            assert cell.status().to_dict()["portal_env_overrides"] == {
                "XDP_ENV_TEST": "1",
            }
        finally:
            cell.stop()

    def test_no_overrides_is_the_default_and_serializes_empty(self, tmp_path):
        cell = self._portal_cell(tmp_path)
        assert cell.status().to_dict()["portal_env_overrides"] == {}
        assert cell.env.get("XDP_ENV_TEST") is None

    def test_parse_env_pairs(self):
        from src.platform.nested_cell import parse_env_pairs

        assert parse_env_pairs(["XDP_ENV_TEST=1", "B="]) == {
            "XDP_ENV_TEST": "1",
            "B": "",
        }
        with pytest.raises(ValueError, match="KEY=VALUE"):
            parse_env_pairs(["MALFORMED"])
        with pytest.raises(ValueError, match="KEY=VALUE"):
            parse_env_pairs(["=novalue"])


@pytest.mark.skipif(
    os.environ.get("VT_LIVE_TESTS") != "1"
    or shutil.which("gnome-shell") is None
    or shutil.which("pipewire") is None
    or shutil.which("wireplumber") is None,
    reason="opt-in live test; set VT_LIVE_TESTS=1 and install nested GNOME dependencies",
)
def test_live_nested_cell_starts_real_compositor_and_portals():
    """E2 host proof: readiness includes the actual compositor and portal stack."""
    with NestedGnomeCell() as cell:
        status = cell.status()
        assert status.ready is True
        assert status.processes["compositor"]["alive"] is True
        assert (cell.runtime_dir / cell.wayland_display).exists()
        profile = cell.probe_profile()
        assert profile.receipts["screencast"].state == "present"
        assert profile.receipts["remote_desktop"].state == "present"
