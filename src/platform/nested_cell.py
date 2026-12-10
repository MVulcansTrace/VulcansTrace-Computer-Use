"""Nested GNOME/Mutter Wayland Development Cell (L4.E).

Provides an isolated, reproducible development cell for Wayland capability
engineering on Linux hosts.

Key capabilities:
1. Isolated Environment: Creates private XDG_RUNTIME_DIR (0700), dedicated
   session D-Bus daemon, and private Wayland socket.
2. Deterministic Execution: Configures VT_MACHINE_MODE, disables window animations,
   and manages process lifetimes strictly.
3. Portal Service Management: Orchestrates xdg-desktop-portal, xdg-desktop-portal-gnome,
   and gnome-remote-desktop-daemon behind the isolated session bus.
4. Fault Injection: Exposes explicit hooks for portal restart, compositor restart,
   stream loss, and D-Bus disruption to test fail-closed resilience.
5. Clean Teardown: Exact tracked-child termination with terminate->kill escalation
   and temporary filesystem scrubbing. Process-group signaling is forbidden.
6. Opt-in Capture Broker: with ``enable_capture_broker=True`` (only under the
   VTCU_NATIVE_CAPTURE_CELL=1 gate) stages a packaged GNOME Shell 50 extension
   into the cell's private XDG_DATA_HOME before compositor start, enables it
   through the Shell Extensions D-Bus API, waits for the broker's bus name,
   and re-enables it across compositor restarts. Host extension and config
   directories are never touched.

Evidence Classification: E2 (development cell). Nested cell
runs do NOT prove stock compositor qualification (which requires E3/E4 on bare-metal/VM).
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .wayland_probe import WaylandCapabilityProfile, probe_wayland_profile

log = logging.getLogger(__name__)

# Default timeouts
DEFAULT_START_TIMEOUT = 15.0
DEFAULT_STOP_TIMEOUT = 5.0

# Known portal and daemon executable search candidates
PORTAL_BIN_CANDIDATES = [
    "/usr/libexec/xdg-desktop-portal",
    "/usr/lib/xdg-desktop-portal",
    "xdg-desktop-portal",
]

PORTAL_GNOME_CANDIDATES = [
    "/usr/libexec/xdg-desktop-portal-gnome",
    "/usr/lib/xdg-desktop-portal-gnome",
    "xdg-desktop-portal-gnome",
]

GNOME_SHELL_CANDIDATES = [
    "gnome-shell",
]

PIPEWIRE_CANDIDATES = [
    "pipewire",
]

WIREPLUMBER_CANDIDATES = [
    "wireplumber",
]

GNOME_REMOTE_DESKTOP_CANDIDATES = [
    "/usr/libexec/gnome-remote-desktop-daemon",
    "/usr/lib/gnome-remote-desktop-daemon",
    "gnome-remote-desktop-daemon",
]


def _find_executable(candidates: List[str]) -> Optional[str]:
    """Find the first reachable executable path from candidates."""
    for cand in candidates:
        if os.path.isabs(cand) and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        resolved = shutil.which(cand)
        if resolved:
            return resolved
    return None


@dataclass
class CellProcessInfo:
    """Metadata and handle for a managed service process."""

    name: str
    argv: List[str]
    process: Optional[subprocess.Popen[bytes]] = None
    started_at: float = 0.0
    restarts: int = 0

    @property
    def pid(self) -> Optional[int]:
        return self.process.pid if self.process is not None else None

    @property
    def is_alive(self) -> bool:
        if self.process is None:
            return False
        return self.process.poll() is None


@dataclass
class CellStatus:
    """Snapshot of the nested development cell's runtime state."""

    ready: bool
    runtime_dir: str
    dbus_address: str
    wayland_display: str
    processes: Dict[str, Dict[str, Any]]
    diagnostics: List[str] = field(default_factory=list)
    generation: int = 1
    portal_env_overrides: Dict[str, str] = field(default_factory=dict)
    capture_broker: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ready": self.ready,
            "runtime_dir": self.runtime_dir,
            "dbus_address": self.dbus_address,
            "wayland_display": self.wayland_display,
            "processes": self.processes,
            "diagnostics": list(self.diagnostics),
            "generation": self.generation,
            "portal_env_overrides": dict(self.portal_env_overrides),
            "capture_broker": dict(self.capture_broker),
        }


class NestedGnomeCell:
    """Context manager and controller for a nested GNOME Wayland development cell."""

    def __init__(
        self,
        *,
        base_dir: Optional[Path] = None,
        wayland_display: str = "wayland-nested-0",
        resolution: Tuple[int, int] = (1920, 1080),
        enable_portal: bool = True,
        enable_remote_desktop: bool = True,
        enable_pipewire: bool = True,
        enable_capture_broker: bool = False,
        enable_keyboard_input: bool = False,
        compositor_argv: Optional[List[str]] = None,
        custom_runner: Optional[Callable[[List[str], float], Optional[str]]] = None,
        portal_env_overrides: Optional[Dict[str, str]] = None,
    ) -> None:
        if enable_keyboard_input and not enable_capture_broker:
            raise ValueError("keyboard input requires the private capture broker")
        self._base_dir = base_dir
        self._wayland_display = wayland_display
        self._resolution = resolution
        self._enable_portal = enable_portal
        self._enable_remote_desktop = enable_remote_desktop
        self._enable_pipewire = enable_pipewire
        # Opt-in compositor-side capture broker. Gated on the
        # VTCU_NATIVE_CAPTURE_CELL=1 environment plus a cell-private session
        # bus; stages a packaged GNOME Shell 50 extension and never touches
        # the host's extension/config directories. See _stage_capture_broker.
        self._enable_capture_broker = enable_capture_broker
        self._enable_keyboard_input = enable_keyboard_input
        self._compositor_argv = list(compositor_argv) if compositor_argv else None
        self._custom_runner = custom_runner
        # Dev-cell affordance: environment overrides applied ONLY to the
        # portal backend process. The GNOME backend
        # refuses an X11 GDK backend ("Non-compatible display server,
        # exposing settings only") and a settings-only instance then loses
        # the bus name to a D-Bus-activated replacement without the
        # overrides — so ``GTK_BACKEND=x11`` does NOT make the consent
        # dialog visible. The override stays as a generic per-service env
        # seam; visible consent from a headless cell goes through the
        # cell's gnome-remote-desktop RDP route.
        # Stock E3/E4 needs no override.
        self._portal_env_overrides: Dict[str, str] = dict(
            portal_env_overrides or {}
        )

        self._temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._runtime_dir: Optional[Path] = None
        self._dbus_address: Optional[str] = None
        self._env: Dict[str, str] = {}
        self._processes: Dict[str, CellProcessInfo] = {}
        self._generation: int = 1
        self._started: bool = False
        self._portal_ready: bool = False
        self._diagnostics: List[str] = []
        self._broker_ready: bool = False
        self._staged_broker_dir: Optional[Path] = None
        self._keyboard_guard: Optional[Path] = None

    @property
    def runtime_dir(self) -> Optional[Path]:
        return self._runtime_dir

    @property
    def dbus_address(self) -> Optional[str]:
        return self._dbus_address

    @property
    def wayland_display(self) -> str:
        return self._wayland_display

    @property
    def env(self) -> Dict[str, str]:
        return dict(self._env)

    @property
    def is_started(self) -> bool:
        return self._started

    # ── Context Manager Lifecycle ───────────────────────────────────────

    def __enter__(self) -> "NestedGnomeCell":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    # ── Startup & Orchestration ─────────────────────────────────────────

    def start(self, timeout: float = DEFAULT_START_TIMEOUT) -> None:
        """Bootstrap the isolated environment, D-Bus session, and daemons."""
        if self._started:
            return

        self._diagnostics.clear()
        try:
            self._setup_filesystem()
            self._setup_environment()
            if self._enable_capture_broker:
                # Stage the packaged extension before the compositor starts so
                # GNOME Shell discovers it in its own XDG_DATA_HOME.
                self._stage_capture_broker()
            if not self._start_dbus_daemon(timeout=min(timeout, 3.0)):
                raise RuntimeError("private session D-Bus did not become ready")
            if not self._start_compositor(timeout=timeout):
                raise RuntimeError("GNOME/Mutter did not create its Wayland socket")
            if self._enable_capture_broker and not self._start_capture_broker(
                timeout=min(timeout, 5.0)
            ):
                raise RuntimeError(
                    "capture broker did not become ready on the private session bus"
                )
            if self._enable_pipewire and not self._start_pipewire(timeout=min(timeout, 5.0)):
                raise RuntimeError("private PipeWire service did not become ready")
            if self._enable_portal and not self._start_portals(timeout=min(timeout, 10.0)):
                raise RuntimeError("desktop portal services did not become ready")
            self._started = True
        except Exception:
            detail = "; ".join(self._diagnostics)
            self.stop()
            suffix = f": {detail}" if detail else ""
            raise RuntimeError(f"nested GNOME cell startup failed{suffix}") from None
        log.info(
            "Nested GNOME development cell started in %s (DBus: %s, Wayland: %s)",
            self._runtime_dir,
            self._dbus_address,
            self._wayland_display,
        )

    def stop(self, timeout: float = DEFAULT_STOP_TIMEOUT) -> None:
        """Gracefully terminate all cell services and clean up temporary assets."""
        if not self._started and self._runtime_dir is None:
            return

        log.info("Stopping nested GNOME cell and tearing down processes...")
        if self._enable_capture_broker:
            # Broker first, while the private bus is still alive: disable the
            # extension (releases org.vtcu.NativeCapture) and drop staged state.
            self._teardown_capture_broker(timeout=timeout)
        # Terminate in reverse order (portals -> compositor -> dbus)
        for name in reversed(list(self._processes.keys())):
            self._stop_process(name, timeout=timeout / max(1, len(self._processes)))

        self._processes.clear()

        # Clean up temporary directory
        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except Exception as exc:
                log.warning("Failed to clean up runtime dir %s: %s", self._runtime_dir, exc)
            self._temp_dir = None

        self._runtime_dir = None
        self._dbus_address = None
        self._env.clear()
        self._started = False
        self._portal_ready = False
        log.info("Nested GNOME development cell stopped.")

    # ── Process Management ──────────────────────────────────────────────

    def _setup_filesystem(self) -> None:
        """Create mode 0700 runtime directory."""
        if self._base_dir is not None:
            self._runtime_dir = Path(self._base_dir).resolve()
            self._runtime_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self._runtime_dir, 0o700)
        else:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="vtcu_gnome_cell_")
            self._runtime_dir = Path(self._temp_dir.name).resolve()
            os.chmod(self._runtime_dir, 0o700)

        # Create standard runtime subdirectories
        (self._runtime_dir / "dconf").mkdir(mode=0o700, exist_ok=True)
        (self._runtime_dir / "glib-2.0").mkdir(mode=0o700, exist_ok=True)

    def _setup_environment(self) -> None:
        """Build the isolated environment variables."""
        assert self._runtime_dir is not None
        dbus_socket = self._runtime_dir / "bus"
        self._dbus_address = f"unix:path={dbus_socket}"

        # Copy parent environment but override runtime paths and session variables
        env = dict(os.environ)
        env.update(
            {
                "XDG_RUNTIME_DIR": str(self._runtime_dir),
                "XDG_CONFIG_HOME": str(self._runtime_dir / "config"),
                "XDG_DATA_HOME": str(self._runtime_dir / "data"),
                "DBUS_SESSION_BUS_ADDRESS": self._dbus_address,
                "WAYLAND_DISPLAY": self._wayland_display,
                "XDG_SESSION_TYPE": "wayland",
                "XDG_CURRENT_DESKTOP": "GNOME",
                "GNOME_DESKTOP_SESSION_ID": "this-is-deprecated",
                "MUTTER_DEBUG_DUMMY_MODE_SPECS": f"{self._resolution[0]}x{self._resolution[1]}",
                "GSETTINGS_BACKEND": "memory",
                "VT_MACHINE_MODE": "1",
                "NO_AT_BRIDGE": "0",
                # "native" is not a valid GTK4 a11y backend (GTK 4.22 warns
                # "Unrecognized accessibility backend" and drops the bridge,
                # so GTK4 apps never appear on the cell's AT-SPI bus).
                # "atspi" is the explicit GTK4 value; GTK3 apps ignore it.
                "GTK_A11Y": "atspi",
            }
        )
        # Never inherit another cell's input opt-in through the parent shell.
        env.pop("VTCU_NATIVE_KEYBOARD_CELL", None)
        if not self._enable_portal:
            # No portal service exists on this bus. Left to its default, GTK
            # 4.22 still routes file choosers through its portal-style dialog,
            # which in Papers exposes an Open button that never becomes
            # sensitive from the location entry (environment bisect). The documented cell contract is
            # GDK_DEBUG=no-portals; set it rather than rely on the caller.
            flags = [flag for flag in env.get("GDK_DEBUG", "").split(",") if flag]
            if "no-portals" not in flags:
                flags.append("no-portals")
            env["GDK_DEBUG"] = ",".join(flags)
        if self._enable_capture_broker:
            from ..backends.linux.mutter_broker import GATE_ENV

            # Broker gate: the extension refuses to own its bus name unless
            # this flag is set in the nested shell's environment.
            env[GATE_ENV] = "1"
            env["TMPDIR"] = str(self._runtime_dir)
            if self._enable_keyboard_input:
                env["VTCU_NATIVE_KEYBOARD_CELL"] = "1"
        self._env = env

    def _wait_for_process_resource(
        self,
        process_name: str,
        resource: Path,
        timeout: float,
    ) -> bool:
        """Wait for both a live managed process and its Unix socket/resource."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            info = self._processes.get(process_name)
            if info is None or not info.is_alive:
                self._diagnostics.append(f"{process_name} exited before {resource.name} was ready")
                return False
            if resource.exists():
                return True
            time.sleep(0.05)
        self._diagnostics.append(f"timed out waiting for {resource}")
        return False

    def _start_dbus_daemon(self, timeout: float = 3.0) -> bool:
        """Launch the private session D-Bus daemon."""
        assert self._runtime_dir is not None
        dbus_bin = shutil.which("dbus-daemon")
        if not dbus_bin:
            self._diagnostics.append("dbus-daemon executable not found on host")
            return False

        dbus_socket = self._runtime_dir / "bus"
        argv = [
            dbus_bin,
            "--session",
            f"--address=unix:path={dbus_socket}",
            "--nofork",
            "--nopidfile",
        ]
        if not self._spawn_process("dbus_daemon", argv):
            return False
        return self._wait_for_process_resource("dbus_daemon", dbus_socket, timeout)

    def _default_compositor_argv(self) -> Optional[List[str]]:
        shell = _find_executable(GNOME_SHELL_CANDIDATES)
        if shell is None:
            return None
        width, height = self._resolution
        return [
            shell,
            "--wayland",
            "--headless",
            f"--virtual-monitor={width}x{height}",
            "--no-x11",
            f"--wayland-display={self._wayland_display}",
        ]

    def _start_compositor(self, timeout: float = DEFAULT_START_TIMEOUT) -> bool:
        """Launch a real headless GNOME Shell/Mutter Wayland compositor."""
        assert self._runtime_dir is not None
        argv = self._compositor_argv or self._default_compositor_argv()
        if not argv:
            self._diagnostics.append("gnome-shell executable not found on host")
            return False
        compositor_env = dict(self._env)
        if self._enable_keyboard_input:
            if self._keyboard_guard is None:
                raise RuntimeError("native keyboard dispatch guard was not staged")
            compositor_env["LD_PRELOAD"] = str(self._keyboard_guard)
        if not self._spawn_process("compositor", list(argv), env=compositor_env):
            return False
        socket_path = self._runtime_dir / self._wayland_display
        return self._wait_for_process_resource("compositor", socket_path, timeout)

    def _start_pipewire(self, timeout: float = 5.0) -> bool:
        """Launch private PipeWire and WirePlumber processes for portal streams."""
        assert self._runtime_dir is not None
        pipewire = _find_executable(PIPEWIRE_CANDIDATES)
        if pipewire is None:
            self._diagnostics.append("pipewire executable not found on host")
            return False
        if not self._spawn_process("pipewire", [pipewire]):
            return False
        if not self._wait_for_process_resource(
            "pipewire", self._runtime_dir / "pipewire-0", timeout
        ):
            return False
        wireplumber = _find_executable(WIREPLUMBER_CANDIDATES)
        if wireplumber is None:
            self._diagnostics.append("wireplumber executable not found on host")
            return False
        if not self._spawn_process("wireplumber", [wireplumber]):
            return False
        time.sleep(0.1)
        info = self._processes.get("wireplumber")
        if info is None or not info.is_alive:
            self._diagnostics.append("wireplumber exited during startup")
            return False
        return True

    def _start_portals(self, timeout: float = 5.0) -> bool:
        """Launch portals and wait for their real D-Bus interfaces."""
        self._portal_ready = False
        # 1. GNOME Portal Backend
        gnome_portal_bin = _find_executable(PORTAL_GNOME_CANDIDATES)
        if gnome_portal_bin:
            portal_env = dict(self._env)
            if self._portal_env_overrides:
                # Only this process gets the overrides — see __init__.
                portal_env.update(self._portal_env_overrides)
            if not self._spawn_process(
                "portal_gnome", [gnome_portal_bin], env=portal_env
            ):
                return False
        else:
            self._diagnostics.append("xdg-desktop-portal-gnome not found")

        # 2. GNOME Remote Desktop Daemon
        if self._enable_remote_desktop:
            grd_bin = _find_executable(GNOME_REMOTE_DESKTOP_CANDIDATES)
            if grd_bin:
                self._spawn_process("remote_desktop", [grd_bin])
            else:
                self._diagnostics.append("gnome-remote-desktop-daemon not found")

        # 3. Main xdg-desktop-portal router
        portal_bin = _find_executable(PORTAL_BIN_CANDIDATES)
        if portal_bin:
            if not self._spawn_process("portal_main", [portal_bin, "--verbose"]):
                return False
        else:
            self._diagnostics.append("xdg-desktop-portal not found")
            return False

        deadline = time.monotonic() + timeout
        required = ("portal_gnome", "portal_main")
        while time.monotonic() < deadline:
            remaining = max(0.1, deadline - time.monotonic())
            output = self._run_in_cell(
                [
                    "gdbus",
                    "introspect",
                    "--session",
                    "--dest",
                    "org.freedesktop.portal.Desktop",
                    "--object-path",
                    "/org/freedesktop/portal/desktop",
                ],
                timeout=min(1.0, remaining),
            )
            required_interfaces = ["org.freedesktop.portal.ScreenCast"]
            if self._enable_remote_desktop:
                required_interfaces.append("org.freedesktop.portal.RemoteDesktop")
            if output and all(name in output for name in required_interfaces):
                self._portal_ready = True
                return True
            time.sleep(0.1)
        exited = [
            name
            for name in required
            if not self._processes.get(name) or not self._processes[name].is_alive
        ]
        if exited:
            self._diagnostics.append(
                "portal launcher exited before D-Bus readiness: "
                + ", ".join(exited)
            )
        self._diagnostics.append(
            "timed out waiting for org.freedesktop.portal.Desktop "
            "ScreenCast/RemoteDesktop interfaces"
        )
        return False

    # ── Opt-in Capture Broker (VTCU_NATIVE_CAPTURE_CELL=1) ──────────────

    def _stage_capture_broker(self) -> None:
        """Stage the packaged broker extension into the cell's private data dir.

        Runs BEFORE the compositor starts so GNOME Shell discovers the
        extension from its own ``XDG_DATA_HOME``; the host's extension and
        config directories are never read or written.
        """
        from ..backends.linux.mutter_broker import EXTENSION_UUID, broker_extension_dir

        assert self._runtime_dir is not None
        staged = (
            self._runtime_dir / "data" / "gnome-shell" / "extensions" / EXTENSION_UUID
        )
        staged.parent.mkdir(parents=True, exist_ok=True)
        if staged.exists():
            shutil.rmtree(staged)
        shutil.copytree(broker_extension_dir(), staged)
        self._staged_broker_dir = staged
        if self._enable_keyboard_input:
            compiler = shutil.which("cc")
            if compiler is None:
                raise RuntimeError("--keyboard-input requires a C compiler (cc)")
            self._keyboard_guard = self._runtime_dir / "keyboard-input-guard.so"
            compiled = subprocess.run(
                [compiler, "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                 str(staged / "input-guard.c"), "-o", str(self._keyboard_guard), "-ldl"],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if compiled.returncode:
                raise RuntimeError(f"native keyboard guard compilation failed: {compiled.stderr}")
        log.info("Staged capture broker extension %s -> %s", EXTENSION_UUID, staged)

    def _start_capture_broker(self, timeout: float = 5.0) -> bool:
        """Enable the broker via the Shell Extensions API and await real readiness.

        Readiness is the broker actually owning ``org.vtcu.NativeCapture`` on
        the private session bus AND answering ``ListWindows`` — never an
        assumption from the enable call's return value. A fresh shell starts
        with an empty in-memory enabled-extensions list, so this must run on
        every compositor start (initial and post-restart alike).
        """
        from ..backends.linux.mutter_broker import (
            BROKER_DBUS_NAME,
            BROKER_INTERFACE,
            BROKER_OBJECT_PATH,
            EXTENSION_UUID,
        )

        self._broker_ready = False
        deadline = time.monotonic() + timeout
        enabled = False
        while time.monotonic() < deadline:
            remaining = max(0.2, deadline - time.monotonic())
            if not enabled:
                output = self._run_in_cell(
                    [
                        "gdbus", "call", "--session",
                        "--dest", "org.gnome.Shell",
                        "--object-path", "/org/gnome/Shell",
                        "--method", "org.gnome.Shell.Extensions.EnableExtension",
                        EXTENSION_UUID,
                    ],
                    timeout=min(2.0, remaining),
                )
                if output and output.strip().startswith("(true"):
                    enabled = True
                    self._diagnostics.append(
                        f"capture broker extension {EXTENSION_UUID} enabled "
                        "via Shell Extensions API"
                    )
                    continue
            else:
                owner = self._run_in_cell(
                    [
                        "gdbus", "call", "--session",
                        "--dest", "org.freedesktop.DBus",
                        "--object-path", "/org/freedesktop/DBus",
                        "--method", "org.freedesktop.DBus.GetNameOwner",
                        BROKER_DBUS_NAME,
                    ],
                    timeout=min(2.0, remaining),
                )
                if owner:
                    listing = self._run_in_cell(
                        [
                            "gdbus", "call", "--session",
                            "--dest", BROKER_DBUS_NAME,
                            "--object-path", BROKER_OBJECT_PATH,
                            "--method", f"{BROKER_INTERFACE}.ListWindows",
                        ],
                        timeout=min(2.0, remaining),
                    )
                    if (listing and "compositor_instance" in listing and
                            (not self._enable_keyboard_input or '"keyboard_ready":true' in listing)):
                        self._broker_ready = True
                        log.info(
                            "Capture broker ready: %s owned on the private session bus",
                            BROKER_DBUS_NAME,
                        )
                        return True
            time.sleep(0.05)
        stage = "enable" if not enabled else "bus-name/list readiness"
        self._diagnostics.append(f"timed out waiting for capture broker {stage}")
        return False

    def _capture_broker_name_owned(self) -> bool:
        """Live-check that the broker still owns its name on the cell bus."""
        from ..backends.linux.mutter_broker import BROKER_DBUS_NAME

        output = self._run_in_cell(
            [
                "gdbus", "call", "--session",
                "--dest", "org.freedesktop.DBus",
                "--object-path", "/org/freedesktop/DBus",
                "--method", "org.freedesktop.DBus.GetNameOwner",
                BROKER_DBUS_NAME,
            ],
            timeout=1.0,
        )
        # GetNameOwner exits non-zero (NameHasNoOwner) when unowned, so any
        # output means a live owner.
        return bool(output)

    def _teardown_capture_broker(self, timeout: float = 1.0) -> None:
        """Disable the broker extension and clear staged state (fail closed)."""
        from ..backends.linux.mutter_broker import EXTENSION_UUID

        self._broker_ready = False
        dbus_daemon = self._processes.get("dbus_daemon")
        if self._started and dbus_daemon is not None and dbus_daemon.is_alive:
            # Best effort: the compositor is about to be terminated anyway;
            # disable first so the extension's disable() releases the bus name.
            self._run_in_cell(
                [
                    "gdbus", "call", "--session",
                    "--dest", "org.gnome.Shell",
                    "--object-path", "/org/gnome/Shell",
                    "--method", "org.gnome.Shell.Extensions.DisableExtension",
                    EXTENSION_UUID,
                ],
                timeout=min(1.0, timeout),
            )
        if self._staged_broker_dir is not None:
            shutil.rmtree(self._staged_broker_dir, ignore_errors=True)
            self._staged_broker_dir = None
        if self._keyboard_guard is not None:
            self._keyboard_guard.unlink(missing_ok=True)
            self._keyboard_guard = None

    def _spawn_process(
        self, name: str, argv: List[str], env: Optional[Dict[str, str]] = None
    ) -> bool:
        """Spawn a managed child process with isolated environment."""
        try:
            proc = subprocess.Popen(
                argv,
                env=env if env is not None else self._env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                # Isolate terminal signals, but always stop the exact Popen
                # child below; never signal this process group by PID.
                start_new_session=True,
            )
            self._processes[name] = CellProcessInfo(
                name=name,
                argv=argv,
                process=proc,
                started_at=time.monotonic(),
            )
            return True
        except Exception as exc:
            self._diagnostics.append(f"failed to spawn {name} ({argv[0]}): {exc}")
            log.warning("Failed to spawn %s: %s", name, exc)
            return False

    def _stop_process(self, name: str, timeout: float = 1.0) -> None:
        """Terminate a specific child process cleanly."""
        info = self._processes.get(name)
        if info is None or info.process is None:
            return

        proc = info.process
        if proc.poll() is not None:
            return

        try:
            # Signal only the exact Popen child.  Process-group signaling is
            # intentionally forbidden here: a malformed process double or PID
            # coercion must never be able to target the caller's terminal or an
            # unrelated service group.
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        except Exception as exc:
            log.debug("Error while stopping %s: %s", name, exc)

    # ── Health & Diagnostics ────────────────────────────────────────────

    def status(self) -> CellStatus:
        """Report live status of the development cell."""
        proc_status: Dict[str, Dict[str, Any]] = {}
        for name, info in self._processes.items():
            proc_status[name] = {
                "alive": info.is_alive,
                "pid": info.pid,
                "restarts": info.restarts,
                "argv": info.argv,
            }

        dbus_alive = bool(
            self._runtime_dir and (self._runtime_dir / "bus").exists()
        )
        wayland_socket = bool(
            self._runtime_dir and (self._runtime_dir / self._wayland_display).exists()
        )
        compositor_alive = bool(
            self._processes.get("compositor") and self._processes["compositor"].is_alive
        )
        required_alive = compositor_alive and bool(
            self._processes.get("dbus_daemon") and self._processes["dbus_daemon"].is_alive
        )
        if self._enable_pipewire:
            required_alive = required_alive and bool(
                self._processes.get("pipewire") and self._processes["pipewire"].is_alive
            )
        if self._enable_portal:
            # D-Bus service ownership is authoritative. The session bus may
            # activate/adopt the portal after an explicit launcher exits; an
            # alive launcher PID is not proof the interface is callable.
            required_alive = required_alive and self._portal_ready
        capture_broker: Dict[str, Any] = {
            "enabled": bool(self._enable_capture_broker),
            "ready": False,
            "owned": False,
        }
        if self._enable_capture_broker:
            # Same authority rule as portals: broker readiness is D-Bus name
            # ownership, live-checked and fail-closed. A dead compositor can
            # never report a ready broker.
            owned = bool(
                self._started
                and compositor_alive
                and self._capture_broker_name_owned()
            )
            broker_ready = bool(self._broker_ready and owned)
            capture_broker["ready"] = broker_ready
            capture_broker["owned"] = owned
            required_alive = required_alive and broker_ready
        ready = self._started and dbus_alive and wayland_socket and required_alive

        return CellStatus(
            ready=ready,
            runtime_dir=str(self._runtime_dir or ""),
            dbus_address=str(self._dbus_address or ""),
            wayland_display=self._wayland_display,
            processes=proc_status,
            diagnostics=list(self._diagnostics),
            generation=self._generation,
            portal_env_overrides=dict(self._portal_env_overrides),
            capture_broker=capture_broker,
        )



    def probe_profile(self) -> WaylandCapabilityProfile:
        """Probe the Wayland capability profile inside the isolated cell."""
        runner = self._custom_runner or self._run_in_cell
        return probe_wayland_profile(
            runner=runner,
            env=self._env,
            runtime_dir=self._runtime_dir,
        )

    def _run_in_cell(self, argv: List[str], timeout: float = 2.0) -> Optional[str]:
        """Execute a diagnostic command inside the cell's environment."""
        try:
            res = subprocess.run(
                argv,
                env=self._env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return res.stdout if res.returncode == 0 else None
        except Exception:
            return None


def parse_env_pairs(pairs: List[str]) -> Dict[str, str]:
    """Parse ``KEY=VALUE`` strings into an env-override mapping.

    Raises ``ValueError`` naming the malformed entry, so CLI callers can
    fail loudly instead of silently dropping a broken override.
    """
    overrides: Dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise ValueError(
                f"invalid environment override (expected KEY=VALUE): {pair!r}"
            )
        overrides[key] = value
    return overrides
