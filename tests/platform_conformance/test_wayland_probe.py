"""Unit tests for src/platform/wayland_probe.py (L4.A capability profile).

All host interaction is injected: ``runner`` fakes subprocess output,
``env``/``runtime_dir``/``which``/``find_library`` fake the rest.  The WSLg
fixture mirrors the live probe on a WSLg session — a correct
probe must report ScreenCast and RemoteDesktop as absent there.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from src.platform.wayland_probe import (
    AXES,
    WAYLAND_PROFILE_VERSION,
    WaylandCapabilityProfile,
    parse_portal_interfaces,
    probe_wayland_profile,
    profile_to_axes,
)

# The 19 interfaces observed on the WSLg session bus.
# ScreenCast and RemoteDesktop are NOT among them.
WSLG_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.Account {
  };
  interface org.freedesktop.portal.Camera {
  };
  interface org.freedesktop.portal.DynamicLauncher {
  };
  interface org.freedesktop.portal.Email {
  };
  interface org.freedesktop.portal.FileChooser {
  };
  interface org.freedesktop.portal.GameMode {
  };
  interface org.freedesktop.portal.Inhibit {
  };
  interface org.freedesktop.portal.Location {
  };
  interface org.freedesktop.portal.MemoryMonitor {
  };
  interface org.freedesktop.portal.NetworkMonitor {
  };
  interface org.freedesktop.portal.Notification {
  };
  interface org.freedesktop.portal.OpenURI {
  };
  interface org.freedesktop.portal.PowerProfileMonitor {
  };
  interface org.freedesktop.portal.Print {
  };
  interface org.freedesktop.portal.ProxyResolver {
  };
  interface org.freedesktop.portal.Realtime {
  };
  interface org.freedesktop.portal.Settings {
  };
  interface org.freedesktop.portal.Trash {
  };
  interface org.freedesktop.portal.WebExtensions {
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

SWAY_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.ScreenCast {
  };
  interface org.freedesktop.portal.Screenshot {
  };
};
"""

ATSPI_ADDRESS_REPLY = "('unix:abstract=/tmp/dbus-a11y-AAAA,guid=bbbb',)\n"

GNOME_WAYLAND_INFO = """
interface: 'wl_compositor', version: 6, name: 1
interface: 'zxdg_output_manager_v1', version: 3, name: 20
interface: 'xdg_activation_v1', version: 1, name: 33
"""

SWAY_WAYLAND_INFO = """
interface: 'wl_compositor', version: 6, name: 1
interface: 'zwlr_foreign_toplevel_manager_v1', version: 3, name: 12
interface: 'zwp_virtual_keyboard_manager_v1', version: 1, name: 15
interface: 'zxdg_output_manager_v1', version: 3, name: 20
interface: 'xdg_activation_v1', version: 1, name: 33
"""


def _runner_factory(
    *,
    portal: Optional[str],
    atspi: Optional[str] = ATSPI_ADDRESS_REPLY,
    wayland_info: Optional[str] = None,
    pipewire_version: Optional[str] = "Compiled with libpipewire 1.6.2\n",
) -> "object":
    def runner(argv: List[str], timeout: float) -> Optional[str]:
        if "introspect" in argv:
            return portal
        if "org.a11y.Bus.GetAddress" in argv:
            return atspi
        if argv[0] == "pipewire":
            return pipewire_version
        if argv[0] == "wayland-info":
            return wayland_info
        return None

    return runner


def _which_factory(wayland_info: bool) -> "object":
    def which(name: str) -> Optional[str]:
        if name == "wayland-info":
            return "/usr/bin/wayland-info" if wayland_info else None
        return f"/usr/bin/{name}"

    return which


def _profile(
    tmp_path,
    *,
    env: Dict[str, str],
    portal: Optional[str],
    atspi: Optional[str] = ATSPI_ADDRESS_REPLY,
    wayland_info: Optional[str] = None,
    libei: bool = True,
    pipewire_socket: bool = True,
) -> WaylandCapabilityProfile:
    runtime_dir = tmp_path / "run"
    runtime_dir.mkdir(exist_ok=True)
    if pipewire_socket:
        (runtime_dir / "pipewire-0").touch()
    return probe_wayland_profile(
        env=env,
        runner=_runner_factory(
            portal=portal, atspi=atspi, wayland_info=wayland_info,
        ),
        which=_which_factory(wayland_info is not None),
        find_library=lambda name: f"lib{name}.so.1" if libei else None,
        runtime_dir=str(runtime_dir),
    )


WSLG_ENV = {
    "WAYLAND_DISPLAY": "wayland-0",
    "XDG_RUNTIME_DIR": "/run/user/1000",
}

GNOME_ENV = {
    "WAYLAND_DISPLAY": "wayland-0",
    "XDG_SESSION_TYPE": "wayland",
    "XDG_CURRENT_DESKTOP": "GNOME",
    "XDG_RUNTIME_DIR": "/run/user/1000",
}

SWAY_ENV = {
    "WAYLAND_DISPLAY": "wayland-1",
    "XDG_SESSION_TYPE": "wayland",
    "XDG_CURRENT_DESKTOP": "sway",
    "XDG_RUNTIME_DIR": "/run/user/1000",
}


class TestWslgNegativeFixture:
    """WSLg is the negative fixture."""

    def test_screencast_and_remote_desktop_absent(self, tmp_path):
        profile = _profile(tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION)
        assert profile["display_server"].value == "wayland"
        assert profile["compositor"].state == "unknown"
        assert profile["portal"].state == "present"
        assert profile["screencast"].state == "absent"
        assert profile["remote_desktop"].state == "absent"
        assert profile["pipewire"].state == "present"
        assert profile["pipewire"].version == "1.6.2"

    def test_no_consented_input_route_resolves(self, tmp_path):
        # AT-SPI present gives a semantic route even on WSLg; raw routes
        # must NOT resolve without the RemoteDesktop portal.
        profile = _profile(tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION)
        route = profile["input_route"]
        assert "semantic:atspi_action" in route.value
        assert "raw:" not in route.value

    def test_atspi_unresolved_and_no_portal_input_route(self, tmp_path):
        profile = _profile(
            tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION, atspi=None,
        )
        assert profile["atspi"].state == "unknown"
        assert profile["input_route"].state == "absent"

    def test_axes_never_resolve_to_a_portal_cell(self, tmp_path):
        profile = _profile(tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION)
        ds, compositor, a11y = profile_to_axes(profile)
        assert ds == "wayland"
        assert compositor == "none"
        assert a11y == "atspi_alive"  # never xdg_portal without both consented routes


class TestGnomeShape:
    def test_full_portal_profile(self, tmp_path):
        profile = _profile(
            tmp_path, env=GNOME_ENV, portal=GNOME_PORTAL_INTROSPECTION,
            wayland_info=GNOME_WAYLAND_INFO,
        )
        assert profile["compositor"].value == "gnome"
        assert profile["screencast"].state == "present"
        assert profile["remote_desktop"].state == "present"
        assert profile["activation"].value == "xdg_activation_v1"
        assert profile["topology_provider"].value == "zxdg_output_manager_v1"
        # GNOME exposes no foreign-toplevel protocol: honest absent, not guess.
        assert profile["window_discovery"].state == "absent"
        routes = profile["input_route"].value
        assert "semantic:atspi_action" in routes
        assert "raw:portal_remote_desktop" in routes

    def test_axes_resolve_to_portal_cell(self, tmp_path):
        profile = _profile(
            tmp_path, env=GNOME_ENV, portal=GNOME_PORTAL_INTROSPECTION,
            wayland_info=GNOME_WAYLAND_INFO,
        )
        assert profile_to_axes(profile) == ("wayland", "gnome", "xdg_portal")


class TestSwayShape:
    def test_wlroots_routes(self, tmp_path):
        profile = _profile(
            tmp_path, env=SWAY_ENV, portal=SWAY_PORTAL_INTROSPECTION,
            wayland_info=SWAY_WAYLAND_INFO,
        )
        assert profile["compositor"].value == "sway"
        assert profile["screencast"].state == "present"
        assert profile["remote_desktop"].state == "absent"
        assert profile["window_discovery"].value == "zwlr_foreign_toplevel_manager_v1"
        assert "raw:virtual_keyboard(compositor-authorized)" in profile["input_route"].value
        # Screencast without RemoteDesktop is not a consented portal cell.
        assert profile_to_axes(profile) == ("wayland", "sway", "atspi_alive")


class TestUnreachablePortal:
    def test_unknown_not_absent(self, tmp_path):
        profile = _profile(tmp_path, env=GNOME_ENV, portal=None)
        assert profile["portal"].state == "unknown"
        assert profile["screencast"].state == "unknown"
        assert profile["remote_desktop"].state == "unknown"
        # unknown consent routes never promote to xdg_portal
        assert profile_to_axes(profile)[2] == "atspi_alive"


class TestX11Session:
    def test_wayland_axes_absent_on_x11(self, tmp_path):
        profile = _profile(
            tmp_path,
            env={"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11"},
            portal=WSLG_PORTAL_INTROSPECTION,
        )
        assert profile["display_server"].value == "x11"
        assert profile["compositor"].state == "absent"
        # wayland-info is never consulted off a Wayland session
        assert profile["window_discovery"].state == "unknown"
        ds, compositor, _ = profile_to_axes(profile)
        assert (ds, compositor) == ("x11", "auto")


class TestContract:
    def test_round_trip(self, tmp_path):
        profile = _profile(
            tmp_path, env=GNOME_ENV, portal=GNOME_PORTAL_INTROSPECTION,
            wayland_info=GNOME_WAYLAND_INFO,
        )
        restored = WaylandCapabilityProfile.from_dict(profile.to_dict())
        assert set(restored.receipts) == set(profile.receipts)
        for axis in AXES:
            assert restored[axis] == profile[axis]
        assert restored.schema_version == WAYLAND_PROFILE_VERSION

    def test_every_axis_produces_a_receipt(self, tmp_path):
        profile = _profile(tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION)
        for axis in AXES:
            assert profile[axis].state in {"present", "absent", "unknown"}
            assert profile[axis].method

    def test_parse_portal_interfaces(self):
        names = parse_portal_interfaces(WSLG_PORTAL_INTROSPECTION)
        assert len(names) == 19
        assert "ScreenCast" not in names
        assert "RemoteDesktop" not in names
