"""Tests for Wayland Auto-Negotiation and Platform Ingestion.

Validates that:
1. Wayland capability profiles auto-negotiate with the runtime platform factory.
2. Portal ScreenCast and RemoteDesktop availability dynamically configure CaptureBroker and InputRouter.
3. Negative fixtures (e.g. WSLg without portals) fail closed honestly with typed Refusals.
4. Positive matrices (e.g. GNOME/Mutter with ScreenCast/RemoteDesktop) expose real portal routes.
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch
import pytest

from src.platform.contracts import PlatformCapabilities, CaptureError, InputResult, InputError
from src.platform.factory import probe_capabilities, detect_display_server, Platform
from src.platform import authority
from src.platform.capture_broker import CaptureBroker
from src.platform.input_router import InputRouter
from src.platform.portal_contracts import RefusalReason, ConsentState
from src.platform.wayland_probe import probe_wayland_profile, WaylandCapabilityProfile
from src.backends.linux import LinuxBackend
from src.backends.linux.portal_client import PortalRemoteDesktopClient, PortalScreenCastClient
from src.session_authority import admit_standalone
from tests.platform_conformance._portal_fake import FakePortalTransport


WSLG_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.Account {
  };
  interface org.freedesktop.portal.FileChooser {
  };
  interface org.freedesktop.portal.Settings {
  };
};
"""

GNOME_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.FileChooser {
  };
  interface org.freedesktop.portal.ScreenCast {
  };
  interface org.freedesktop.portal.RemoteDesktop {
  };
  interface org.freedesktop.portal.Settings {
  };
};
"""


def _mock_runner(introspection: str):
    def runner(argv: list[str], timeout: float) -> str | None:
        cmd = " ".join(argv)
        if "introspect" in cmd:
            return introspection
        if "org.a11y.Bus.GetAddress" in cmd:
            return "('unix:abstract=/tmp/dbus-a11y-AAAA,guid=bbbb',)\n"
        if "pipewire" in cmd:
            return "Compiled with libpipewire 1.6.2\n"
        if "CreateSession" in cmd:
            return "('/org/freedesktop/portal/desktop/request/1_23/vtcu_token',)"
        if "ConnectToEIS" in cmd:
            return "(handle 42,)"
        if "Session.Close" in cmd:
            return "()"
        return None

    return runner


def test_wayland_auto_negotiation_wslg_negative_fixture(monkeypatch):
    """Under WSLg (no ScreenCast/RemoteDesktop), probe_capabilities fails closed."""
    runner = _mock_runner(WSLG_PORTAL_INTROSPECTION)
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.delenv("DISPLAY", raising=False)

    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )
    with patch("src.platform.wayland_probe.probe_wayland_profile", return_value=profile):
        with patch("src.backends.linux.portal_client.probe_wayland_profile", return_value=profile):
            caps = probe_capabilities("wayland")
            assert caps.platform == "wayland"
            assert "portal_pipewire" not in caps.capture_providers
            assert "portal_remote_desktop" not in caps.input_drivers
            assert caps.wayland_profile is not None
            assert caps.wayland_profile["receipts"]["screencast"]["state"] == "absent"
            assert caps.wayland_profile["receipts"]["remote_desktop"]["state"] == "absent"


def test_wayland_auto_negotiation_gnome_positive_fixture(monkeypatch):
    """Under GNOME/Mutter with portals, probe_capabilities auto-negotiates portal providers."""
    runner = _mock_runner(GNOME_PORTAL_INTROSPECTION)
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.delenv("DISPLAY", raising=False)

    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0", "GNOME_SETUP_DISPLAY": ":1"},
    )
    with patch("src.platform.wayland_probe.probe_wayland_profile", return_value=profile):
        with patch("src.backends.linux.portal_client.probe_wayland_profile", return_value=profile):
                caps = probe_capabilities("wayland")
                assert caps.platform == "wayland"
                assert "portal_pipewire" in caps.capture_providers
                assert "portal_remote_desktop" in caps.input_drivers
                assert caps.wayland_profile is not None
                assert caps.wayland_profile["receipts"]["screencast"]["state"] == "present"
                assert caps.wayland_profile["receipts"]["remote_desktop"]["state"] == "present"


def test_input_router_probes_portal_route_on_wayland_portal_available(monkeypatch):
    """InputRouter discovers and actually uses the RemoteDesktop route."""
    runner = _mock_runner(GNOME_PORTAL_INTROSPECTION)
    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )
    monkeypatch.delenv("DISPLAY", raising=False)

    portal = PortalRemoteDesktopClient(
        profile=profile,
        transport=FakePortalTransport(),
    )
    router = InputRouter(backend=MagicMock(), a11y_client=None, portal_client=portal)
    assert "portal_remote_desktop" in router.drivers
    assert "xdotool" not in router.drivers
    # Dispatch is an effect: it executes only inside an admitted operation.
    operation = admit_standalone(
        "act",
        {"mode": "best_effort", "action": {"type": "click", "coords": [100, 200]}},
        authority.GrantLedger(),
    )
    with authority.executing(operation.context):
        result = router.click(100, 200)
    assert result.driver == "portal_remote_desktop"
    assert result.outcome == "applied"
    router.close()


def test_native_wayland_prefers_portal_even_when_xwayland_display_exists(monkeypatch):
    """An XWayland DISPLAY must not divert native coordinates to xdotool."""
    runner = _mock_runner(GNOME_PORTAL_INTROSPECTION)
    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr("src.platform.input_router.shutil.which", lambda name: f"/usr/bin/{name}")

    portal = PortalRemoteDesktopClient(
        profile=profile,
        transport=FakePortalTransport(),
    )
    backend = MagicMock()
    router = InputRouter(backend=backend, portal_client=portal)
    assert "portal_remote_desktop" in router.drivers
    assert "xdotool" in router.drivers

    # Dispatch is an effect: it executes only inside an admitted operation.
    operation = admit_standalone(
        "act",
        {"mode": "best_effort", "action": {"type": "click", "coords": [100, 200]}},
        authority.GrantLedger(),
    )
    with authority.executing(operation.context):
        result = router.click(100, 200)

    assert result.driver == "portal_remote_desktop"
    backend.click_at.assert_not_called()
    router.close()


def test_input_router_refuses_raw_coordinates_when_wayland_drivers_absent(monkeypatch):
    """InputRouter returns unsupported receipt when no coordinate driver exists on Wayland."""
    monkeypatch.delenv("DISPLAY", raising=False)
    runner = _mock_runner(WSLG_PORTAL_INTROSPECTION)
    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )

    with patch("src.backends.linux.portal_client.probe_wayland_profile", return_value=profile):
        mock_backend = MagicMock()
        mock_backend.click_at.side_effect = RuntimeError("xdotool not available")
        router = InputRouter(backend=mock_backend, a11y_client=None)

        # Without DISPLAY and without portals, drivers fallback to unsupported
        assert "xdotool" not in router.drivers
        assert "portal_remote_desktop" not in router.drivers

        with pytest.raises(InputError) as exc_info:
            router.click(x=100, y=200)
        assert exc_info.value.outcome == "not_applied"
        assert "xdotool not available" in str(exc_info.value)


def test_capture_broker_routes_to_portal_pipewire(monkeypatch):
    runner = _mock_runner(GNOME_PORTAL_INTROSPECTION)
    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )

    portal = PortalScreenCastClient(
        profile=profile,
        transport=FakePortalTransport(),
        frame_reader=lambda fd, node, timeout: __import__("numpy").full(
            (5, 7, 3), 80, dtype="uint8"
        ),
    )
    broker = CaptureBroker(portal_client=portal)
    monkeypatch.setattr(broker, "_providers", ["portal_pipewire"])
    result = broker.capture_window()
    assert result.provider == "portal_pipewire"
    assert result.frame_size == [7, 5]
    broker.close()


def test_native_wayland_prefers_portal_capture_over_importable_mss(monkeypatch):
    """Native sessions use the consented desktop stream, not XWayland pixels."""
    runner = _mock_runner(GNOME_PORTAL_INTROSPECTION)
    profile = probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    portal = PortalScreenCastClient(
        profile=profile,
        transport=FakePortalTransport(),
        frame_reader=lambda fd, node, timeout: __import__("numpy").full(
            (5, 7, 3), 80, dtype="uint8"
        ),
    )
    broker = CaptureBroker(portal_client=portal)
    monkeypatch.setattr(broker, "_providers", ["mss", "portal_pipewire"])
    mss_capture = MagicMock()
    monkeypatch.setattr(broker, "_capture_mss_full", mss_capture)

    result = broker.capture_window()

    assert result.provider == "portal_pipewire"
    mss_capture.assert_not_called()
    broker.close()


def test_native_wayland_portal_capture_failure_does_not_fall_back_to_mss(monkeypatch):
    """Consent/stream failure is explicit; partial XWayland capture is unsafe."""
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    portal = MagicMock()
    portal.capture_frame.side_effect = RuntimeError("consent denied")
    broker = CaptureBroker(portal_client=portal)
    monkeypatch.setattr(broker, "_providers", ["mss", "portal_pipewire"])
    mss_capture = MagicMock()
    monkeypatch.setattr(broker, "_capture_mss_full", mss_capture)

    with pytest.raises(CaptureError, match="refusing an XWayland-only fallback"):
        broker.capture_window()

    mss_capture.assert_not_called()


def test_native_wayland_without_portal_never_falls_back_to_mss(monkeypatch):
    """Missing portal support is not permission to capture XWayland pixels."""
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    broker = CaptureBroker(portal_client=None)
    monkeypatch.setattr(broker, "_portal_client", None)
    monkeypatch.setattr(broker, "_providers", ["mss"])
    mss_capture = MagicMock()
    monkeypatch.setattr(broker, "_capture_mss_full", mss_capture)

    with pytest.raises(CaptureError, match="portal capture is unavailable"):
        broker.capture_window()

    mss_capture.assert_not_called()


def test_native_wayland_shallow_probe_does_not_open_consent(monkeypatch):
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    portal = MagicMock()
    broker = CaptureBroker(portal_client=portal, allow_portal_consent=False)
    monkeypatch.setattr(broker, "_providers", ["portal_pipewire"])

    with pytest.raises(CaptureError, match="consent was not requested"):
        broker.capture_window()

    portal.capture_frame.assert_not_called()


def test_native_wayland_inventory_includes_atspi_attach_selector(monkeypatch):
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    backend = LinuxBackend()
    monkeypatch.setattr(backend, "_atspi", True)
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: [
        {"name": "Native Demo", "pid": 4242, "windows": ["Native Demo"]}
    ])
    monkeypatch.setattr(
        "src.backends.linux.windows._helpers._window_stacking_order", lambda: {}
    )
    monkeypatch.setattr(
        "src.backends.linux.windows._helpers._xdotool",
        MagicMock(side_effect=RuntimeError("no XWayland windows")),
    )

    windows = backend.list_desktop_windows()

    assert len(windows) == 1
    assert windows[0]["source"] == "atspi"
    assert windows[0]["native_window_id"] is None
    assert windows[0]["attach"] == {"title": "Native Demo", "pid": 4242}


def test_native_wayland_attach_uses_unique_atspi_registration(monkeypatch):
    backend = LinuxBackend()
    monkeypatch.setattr(backend, "resolve_window", lambda **kwargs: [])
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: [
        {"name": "Native Demo", "pid": 4242, "windows": ["Native Demo"]}
    ])

    backend.find_window(title="Native Demo")
    info = backend.get_window_info()

    assert info["window_id"] is None
    assert info["title"] == "Native Demo"
    assert info["source"] == "atspi"
    assert info["identity"]["authoritative"] == "atspi_registration"
