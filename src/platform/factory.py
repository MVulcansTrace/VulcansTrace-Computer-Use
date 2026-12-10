"""Authoritative construction and runtime capability probing.

Every production CLI, session, and executor obtains its backend here. Linux
construction starts the isolated AT-SPI worker before any accessibility
discovery or event registration and attaches the worker supervisor to the
backend. Portal Gio transport may run in the parent, but libatspi never does.
"""

from __future__ import annotations

import os
import platform as _platform
import re
import shutil
import subprocess
from typing import Any, Optional

from .contracts import PlatformCapabilities, WorkerError


class Platform:
    """Backend plus the live services and capabilities that support it."""

    def __init__(
        self,
        backend: Any,
        capabilities: PlatformCapabilities,
        *,
        a11y_client: Any = None,
    ) -> None:
        self.backend = backend
        self.capabilities = capabilities
        self.a11y_client = a11y_client

    def close(self) -> None:
        """Release owned platform services."""
        client = self.a11y_client
        close_backend = getattr(self.backend, "close_platform_services", None)
        if callable(close_backend):
            close_backend()
        elif client is not None:
            client.stop()
        self.a11y_client = None
        if getattr(self.backend, "_a11y_client", None) is client:
            self.backend._a11y_client = None
            self.backend._atspi = False
            self.backend._input_router = None
        if getattr(self.backend, "_platform_owner", None) is self:
            self.backend._platform_owner = None


def detect_display_server() -> str:
    """Return the desktop session type without hiding XWayland availability."""
    if _platform.system() == "Windows":
        return "win32"
    session_type = os.environ.get("XDG_SESSION_TYPE", "").casefold()
    if session_type in {"wayland", "x11"}:
        return session_type
    if os.environ.get("WAYLAND_DISPLAY"):
        return "wayland"
    if os.environ.get("DISPLAY"):
        return "x11"
    return "unknown"


def _is_linux_backend(backend: Any) -> bool:
    return (
        _platform.system() == "Linux"
        and type(backend).__module__.startswith("src.backends.linux")
    )


def _start_a11y_client() -> tuple[Any, Optional[str]]:
    from .a11y_client import A11yClient

    client = A11yClient()
    try:
        client.start()
        client.health(deadline_ms=3_000)
        return client, None
    except Exception as exc:
        client.stop()
        return None, str(exc)


def ensure_backend_services(backend: Any) -> Platform:
    """Attach production platform services to an explicitly supplied backend.

    Tests and custom callers can still supply fake backends.  A LinuxBackend is
    upgraded exactly once and marked as factory-managed.
    """
    existing = getattr(backend, "_platform_owner", None)
    if isinstance(existing, Platform):
        return existing

    display_server = detect_display_server()
    a11y_client = None
    a11y_error = None
    managed_linux = _is_linux_backend(backend)
    if managed_linux:
        a11y_client, a11y_error = _start_a11y_client()
        if a11y_client is not None:
            backend.attach_a11y_client(a11y_client)
        backend._platform_managed = True

    capabilities = (
        probe_capabilities(
            display_server,
            a11y_client=a11y_client,
            a11y_error=a11y_error,
        )
        if managed_linux or display_server == "win32"
        else PlatformCapabilities(platform=display_server)
    )
    platform_bundle = Platform(
        backend,
        capabilities,
        a11y_client=a11y_client,
    )
    try:
        backend._platform_owner = platform_bundle
    except Exception:
        pass
    return platform_bundle


def create_platform(backend: Optional[Any] = None) -> Platform:
    """Create the platform backend and all live supporting services."""
    display_server = detect_display_server()
    if backend is None:
        if display_server in {"x11", "wayland"}:
            from ..backends.linux import LinuxBackend

            backend = LinuxBackend()
        elif display_server == "win32":
            from ..backends.win import WinBackend

            backend = WinBackend()
        else:
            raise RuntimeError(
                f"Unsupported display server: {display_server!r}. "
                "Set XDG_SESSION_TYPE, DISPLAY, or WAYLAND_DISPLAY."
            )
    return ensure_backend_services(backend)


def probe_capabilities(
    display_server: str,
    *,
    a11y_client: Any = None,
    a11y_error: Optional[str] = None,
) -> PlatformCapabilities:
    """Report implemented and currently reachable capabilities.

    Installing a future driver or portal is not enough: unimplemented paths
    are intentionally omitted.
    """
    temporary_client = None
    if display_server in {"x11", "wayland"} and a11y_client is None:
        temporary_client, a11y_error = _start_a11y_client()
        a11y_client = temporary_client

    caps = PlatformCapabilities(platform=display_server)
    caps.display = (
        os.environ.get("WAYLAND_DISPLAY", "")
        if display_server == "wayland"
        else os.environ.get("DISPLAY", "")
    )
    x11_display = os.environ.get("DISPLAY", "")

    if a11y_client is not None:
        caps.atspi_available = True
        caps.atspi_worker_alive = bool(a11y_client.alive)
        caps.atspi_worker_generation = int(a11y_client.generation)
        try:
            apps = a11y_client.list_apps()
            caps.registered_apps = len(apps)
            unread = [app for app in apps if str(app.get("read") or "complete") != "complete"]
            if unread:
                kinds = ", ".join(sorted({str(app.get("read")) for app in unread}))
                caps.diagnostics.append(
                    f"AT-SPI registry read: {len(unread)} registered application(s) not read "
                    f"({kinds}); the registry, bus and worker answered"
                )
        except WorkerError as exc:
            caps.diagnostics.append(f"AT-SPI application probe failed: {exc}")
    elif a11y_error:
        caps.diagnostics.append(f"AT-SPI worker unavailable: {a11y_error}")
    if display_server == "win32":
        from .windows_display_provider import ensure_windows_dpi_awareness

        dpi = ensure_windows_dpi_awareness()
        if not dpi.resolved:
            caps.diagnostics.append(
                "Windows Per-Monitor-V2 awareness is unresolved: "
                f"{dpi.status}/{dpi.observed_after}"
            )
        try:
            import uiautomation  # noqa: F401

            caps.input_drivers.append("uia")
            caps.window_enumeration = "uia"
        except ImportError:
            caps.diagnostics.append("uiautomation is not importable")

    if caps.atspi_worker_alive:
        caps.input_drivers.append("atspi_action")
    if x11_display and shutil.which("xdotool"):
        caps.input_drivers.append("xdotool")

    if display_server == "wayland":
        try:
            from ..backends.linux.portal_client import PortalRemoteDesktopClient

            portal_input = PortalRemoteDesktopClient()
            if portal_input.is_available() and portal_input.transport_ready:
                caps.input_drivers.append("portal_remote_desktop")
                caps.diagnostics.append(
                    "portal RemoteDesktop is available; first raw input requests user consent"
                )
        except Exception as exc:
            caps.diagnostics.append(f"portal RemoteDesktop transport unavailable: {exc}")

    try:
        import mss  # noqa: F401

        caps.capture_providers.append("mss")
    except ImportError:
        caps.diagnostics.append("mss is not importable")
    if x11_display:
        try:
            from ..vision.xshm_capture import is_xshm_available

            if is_xshm_available():
                caps.capture_providers.append("xshm_ctypes")
        except Exception as exc:
            caps.diagnostics.append(f"xshm ctypes probe failed: {exc}")
    if x11_display and shutil.which("xwd") and shutil.which("convert"):
        caps.capture_providers.append("xwd")

    if display_server == "wayland":
        try:
            from ..backends.linux.portal_client import PortalScreenCastClient

            portal_capture = PortalScreenCastClient()
            if portal_capture.is_available() and portal_capture.transport_ready:
                caps.capture_providers.append("portal_pipewire")
                caps.diagnostics.append(
                    "portal ScreenCast is available; first capture requests user consent"
                )
        except Exception as exc:
            caps.diagnostics.append(f"portal ScreenCast transport unavailable: {exc}")

    native_wayland = (
        display_server == "wayland"
        and os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
    )
    if display_server == "win32":
        if "uia" not in caps.input_drivers:
            caps.window_enumeration = "none"
    elif native_wayland and caps.atspi_worker_alive:
        if x11_display and shutil.which("xdotool"):
            caps.window_enumeration = "ewmh+atspi"
        else:
            caps.window_enumeration = "atspi"
        caps.diagnostics.append(
            "native Wayland application discovery uses AT-SPI and returns "
            "an accessibility-sourced attach selector; EWMH handles only "
            "XWayland clients"
        )
    elif native_wayland:
        caps.window_enumeration = "none"
        caps.diagnostics.append(
            "arbitrary native Wayland window enumeration is unsupported "
            "without a live AT-SPI provider"
        )
    elif x11_display and shutil.which("xdotool"):
        caps.window_enumeration = "ewmh"
    elif caps.atspi_worker_alive:
        caps.window_enumeration = "atspi"
    else:
        caps.window_enumeration = "none"
        if display_server == "wayland":
            caps.diagnostics.append(
                "arbitrary Wayland window enumeration is unsupported; "
                "no compositor-specific adapter is configured"
            )

    if display_server in {"x11", "wayland"}:
        _probe_accessibility_bus(caps)
    if display_server == "wayland":
        try:
            from .wayland_probe import probe_wayland_profile

            caps.wayland_profile = probe_wayland_profile().to_dict()
        except Exception as exc:
            caps.diagnostics.append(f"wayland profile probe failed: {exc}")
    if not caps.accessibility_enabled:
        caps.diagnostics.append(
            "desktop accessibility is disabled; already-running applications "
            "may need a relaunch. VTCU-launched Avalonia children receive "
            "AVALONIA_ACCESSIBILITY=1."
        )
    if temporary_client is not None:
        temporary_client.stop()
    return caps


def _probe_accessibility_bus(caps: PlatformCapabilities) -> None:
    """Read the standard session-bus ``org.a11y.Status`` object."""
    if not shutil.which("dbus-send"):
        caps.diagnostics.append("dbus-send is unavailable")
        return
    try:
        result = subprocess.run(
            [
                "dbus-send",
                "--session",
                "--dest=org.a11y.Bus",
                "--print-reply",
                "/org/a11y/bus",
                "org.freedesktop.DBus.Properties.Get",
                "string:org.a11y.Status",
                "string:IsEnabled",
            ],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if result.returncode == 0:
            caps.accessibility_enabled = bool(
                re.search(r"\bboolean\s+true\b", result.stdout, re.IGNORECASE)
            )
        else:
            detail = (result.stderr or result.stdout).strip()
            caps.diagnostics.append(
                f"org.a11y.Status probe failed: {detail or result.returncode}"
            )
    except Exception as exc:
        caps.diagnostics.append(f"org.a11y.Status probe failed: {exc}")

    caps.accessibility_bus = _get_accessibility_bus_address()


def _get_accessibility_bus_address() -> str:
    """Ask ``org.a11y.Bus`` for the private AT-SPI registry address."""
    try:
        result = subprocess.run(
            [
                "dbus-send",
                "--session",
                "--dest=org.a11y.Bus",
                "--print-reply",
                "/org/a11y/bus",
                "org.a11y.Bus.GetAddress",
            ],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if result.returncode == 0:
            match = re.search(r'\bstring\s+"([^"]+)"', result.stdout)
            if match:
                return match.group(1)
    except Exception:
        pass

    env_address = os.environ.get("AT_SPI_BUS", "")
    if env_address:
        return env_address
    return ""
