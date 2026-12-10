"""Composable Wayland capability profile probe (L4.A).

Probes each L4.A axis *independently* and records a receipt per
axis — never a monolithic ``gnome.py``/``kde.py`` verdict.  A profile is the
resolved combination of compositor, portal, toolkit, topology, and capability
receipts.

Every receipt is one of ``present`` / ``absent`` / ``unknown`` plus the probe
method that produced it.  ``unknown`` is distinct from ``absent``: the axis
could not be interrogated (tool missing, bus unreachable), so no claim is
made either way.

The probe is read-only and lazy: it runs subprocesses (``gdbus``,
``wayland-info``, ``pipewire --version``) and environment/socket checks, and
mutates nothing.  All host interaction goes through injectable seams
(``runner``, ``env``, ``which``, ``find_library``, ``runtime_dir``) so unit
tests cover the full compositor matrix without a Wayland session.

On WSLg this module is the negative fixture: a correct probe reports
ScreenCast and RemoteDesktop as ``absent`` (the gtk portal backend does not
expose them).

Schema is versioned as profile version 1.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, asdict
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

WAYLAND_PROFILE_VERSION = 1

# Fixed axis order.  Extending this list is additive;
# renaming an axis is a schema bump.
AXES: Tuple[str, ...] = (
    "display_server",
    "compositor",
    "portal",
    "screencast",
    "remote_desktop",
    "pipewire",
    "libei",
    "atspi",
    "window_discovery",
    "activation",
    "input_route",
    "topology_provider",
)

# Wayland protocols that give a compositor-backed window-discovery route.
_DISCOVERY_PROTOCOLS = (
    "zwlr_foreign_toplevel_manager_v1",
    "ext_foreign_toplevel_list_v1",
)
_ACTIVATION_PROTOCOL = "xdg_activation_v1"
_VIRTUAL_KEYBOARD_PROTOCOL = "zwp_virtual_keyboard_manager_v1"
_TOPOLOGY_PROTOCOL = "zxdg_output_manager_v1"

# A subprocess invocation -> stdout, or None on any failure.
Runner = Callable[[List[str], float], Optional[str]]


@dataclass
class ProbeReceipt:
    """One axis of the composable Wayland capability profile.

    ``value`` carries the axis identity when one was resolved (compositor
    name, route name, protocol name); ``version`` carries a probed version
    string.  ``method`` records how the receipt was produced so a later
    audit can re-run exactly that probe.
    """

    axis: str
    state: str  # "present" | "absent" | "unknown"
    value: str = ""
    version: str = ""
    method: str = ""
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProbeReceipt":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class WaylandCapabilityProfile:
    """The resolved combination of independently probed L4.A axes."""

    receipts: Dict[str, ProbeReceipt]
    schema_version: int = WAYLAND_PROFILE_VERSION
    probed_at: float = 0.0  # time.time()

    def __getitem__(self, axis: str) -> ProbeReceipt:
        return self.receipts[axis]

    def receipt(self, axis: str) -> Optional[ProbeReceipt]:
        """Return the receipt for an axis, or None if not probed."""
        return self.receipts.get(axis)
    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "probed_at": self.probed_at,
            "receipts": {axis: r.to_dict() for axis, r in self.receipts.items()},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WaylandCapabilityProfile":
        return cls(
            receipts={
                axis: ProbeReceipt.from_dict(r)
                for axis, r in data.get("receipts", {}).items()
            },
            schema_version=int(data.get("schema_version", WAYLAND_PROFILE_VERSION)),
            probed_at=float(data.get("probed_at", 0.0)),
        )


# ── Default host seams ──────────────────────────────────────────────────


def _default_runner(argv: List[str], timeout: float) -> Optional[str]:
    """Run a probe command and return stdout, or None on any failure."""
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass
    return None


# ── Individual axis probes ──────────────────────────────────────────────


def _probe_display_server(env: Mapping[str, str]) -> ProbeReceipt:
    xdg = env.get("XDG_SESSION_TYPE", "").casefold()
    wayland = env.get("WAYLAND_DISPLAY", "")
    display = env.get("DISPLAY", "")
    if xdg == "wayland" or (wayland and not xdg):
        return ProbeReceipt(
            "display_server", "present", value="wayland", method="env",
            detail=f"WAYLAND_DISPLAY={wayland or '(unset)'} XDG_SESSION_TYPE={xdg or '(unset)'}",
        )
    if xdg == "x11" or display:
        return ProbeReceipt(
            "display_server", "present", value="x11", method="env",
            detail=f"DISPLAY={display or '(unset)'} XDG_SESSION_TYPE={xdg or '(unset)'}",
        )
    return ProbeReceipt(
        "display_server", "unknown", method="env",
        detail="no WAYLAND_DISPLAY, DISPLAY, or XDG_SESSION_TYPE",
    )


def _probe_compositor(env: Mapping[str, str], display_server: ProbeReceipt) -> ProbeReceipt:
    if display_server.value != "wayland":
        return ProbeReceipt(
            "compositor", "absent", method="env",
            detail="not a Wayland session",
        )
    desktop = env.get("XDG_CURRENT_DESKTOP", "").casefold()
    if "gnome" in desktop:
        value = "gnome"
    elif "sway" in desktop or "wlroots" in desktop:
        value = "sway"
    elif "kde" in desktop or "plasma" in desktop:
        value = "kde"
    else:
        return ProbeReceipt(
            "compositor", "unknown", method="env",
            detail=(
                "XDG_CURRENT_DESKTOP unset or unrecognized "
                f"({env.get('XDG_CURRENT_DESKTOP', '')!r}); WSLg weston sessions "
                "do not set it"
            ),
        )
    return ProbeReceipt(
        "compositor", "present", value=value, method="env",
        detail=f"XDG_CURRENT_DESKTOP={env.get('XDG_CURRENT_DESKTOP', '')}",
    )


_INTERFACE_RE = re.compile(r"interface\s+org\.freedesktop\.portal\.(\w+)")


def parse_portal_interfaces(introspection: str) -> List[str]:
    """Parse ``gdbus introspect`` output into portal interface short names."""
    return sorted(set(_INTERFACE_RE.findall(introspection)))


def _probe_portal(
    runner: Runner,
) -> Tuple[ProbeReceipt, ProbeReceipt, ProbeReceipt]:
    out = runner(
        [
            "gdbus", "introspect", "--session",
            "--dest", "org.freedesktop.portal.Desktop",
            "--object-path", "/org/freedesktop/portal/desktop",
        ],
        timeout=5.0,
    )
    if out is None:
        unavailable = ProbeReceipt(
            "portal", "unknown", method="gdbus_introspect:session",
            detail="org.freedesktop.portal.Desktop unreachable on the session bus",
        )
        return (
            unavailable,
            ProbeReceipt("screencast", "unknown", method="gdbus_introspect:session",
                         detail="portal unreachable; interface presence undetermined"),
            ProbeReceipt("remote_desktop", "unknown", method="gdbus_introspect:session",
                         detail="portal unreachable; interface presence undetermined"),
        )
    interfaces = parse_portal_interfaces(out)
    portal = ProbeReceipt(
        "portal", "present", method="gdbus_introspect:session",
        detail=f"{len(interfaces)} interfaces exposed",
    )

    def _iface(axis: str, name: str) -> ProbeReceipt:
        if name in interfaces:
            return ProbeReceipt(
                axis, "present", value=f"org.freedesktop.portal.{name}",
                method="gdbus_introspect:session",
            )
        return ProbeReceipt(
            axis, "absent", method="gdbus_introspect:session",
            detail=(
                f"org.freedesktop.portal.{name} not among the "
                f"{len(interfaces)} exposed interfaces"
            ),
        )

    return portal, _iface("screencast", "ScreenCast"), _iface("remote_desktop", "RemoteDesktop")


def _probe_pipewire(
    runner: Runner, env: Mapping[str, str], runtime_dir: Optional[str],
) -> ProbeReceipt:
    base = runtime_dir if runtime_dir is not None else env.get("XDG_RUNTIME_DIR", "")
    socket_path = os.path.join(base, "pipewire-0") if base else ""
    if socket_path and os.path.exists(socket_path):
        version = ""
        out = runner(["pipewire", "--version"], timeout=3.0)
        if out:
            match = re.search(r"(\d+\.\d+\.\d+)", out)
            if match:
                version = match.group(1)
        return ProbeReceipt(
            "pipewire", "present", version=version, method="runtime_socket",
            detail=f"socket {socket_path}",
        )
    if shutil.which("pipewire"):
        return ProbeReceipt(
            "pipewire", "unknown", method="runtime_socket",
            detail="pipewire installed but no session socket (daemon not running for this session)",
        )
    return ProbeReceipt("pipewire", "absent", method="runtime_socket")


def _probe_libei(find_library: Callable[[str], Optional[str]]) -> ProbeReceipt:
    ei = find_library("ei")
    eis = find_library("eis")
    if ei:
        detail = f"libei={ei}"
        if eis:
            detail += f" libeis={eis}"
        return ProbeReceipt("libei", "present", method="find_library", detail=detail)
    return ProbeReceipt(
        "libei", "absent", method="find_library",
        detail="libei client library not found; consented raw input route unavailable",
    )


def _probe_atspi(runner: Runner) -> ProbeReceipt:
    out = runner(
        [
            "gdbus", "call", "--session",
            "--dest", "org.a11y.Bus",
            "--object-path", "/org/a11y/bus",
            "--method", "org.a11y.Bus.GetAddress",
        ],
        timeout=3.0,
    )
    if out and "unix:" in out:
        return ProbeReceipt("atspi", "present", method="gdbus_call:org.a11y.Bus.GetAddress")
    return ProbeReceipt(
        "atspi", "unknown", method="gdbus_call:org.a11y.Bus.GetAddress",
        detail="org.a11y.Bus did not return a registry address",
    )


def _probe_wayland_protocols(
    runner: Runner, which: Callable[[str], Optional[str]],
) -> Optional[str]:
    """Return ``wayland-info`` output listing compositor globals, or None."""
    if which("wayland-info") is None:
        return None
    return runner(["wayland-info"], timeout=5.0)


def _protocol_receipt(
    axis: str,
    protocols: Tuple[str, ...],
    globals_text: Optional[str],
    present_detail: str,
    absent_detail: str,
) -> ProbeReceipt:
    if globals_text is None:
        return ProbeReceipt(
            axis, "unknown", method="wayland-info",
            detail="wayland-info unavailable; compositor globals not enumerated",
        )
    for proto in protocols:
        if proto in globals_text:
            return ProbeReceipt(
                axis, "present", value=proto, method="wayland-info",
                detail=present_detail,
            )
    return ProbeReceipt(axis, "absent", method="wayland-info", detail=absent_detail)


def _derive_input_route(
    atspi: ProbeReceipt,
    remote_desktop: ProbeReceipt,
    globals_text: Optional[str],
    display_server: ProbeReceipt,
) -> ProbeReceipt:
    """Resolve semantic-vs-raw input routes from the other axes.

    Semantic AT-SPI actions stay preferred wherever the target exposes them;
    consented raw input requires the RemoteDesktop portal.  ``libei`` is
    probed separately because merely having the client library does not prove
    that this process connected to EIS or dispatched through it.
    ``xdotool`` is X11-only and never appears here.
    """
    routes: List[str] = []
    if atspi.state == "present":
        routes.append("semantic:atspi_action")
    if remote_desktop.state == "present":
        routes.append("raw:portal_remote_desktop")
    if globals_text is not None and _VIRTUAL_KEYBOARD_PROTOCOL in globals_text:
        routes.append("raw:virtual_keyboard(compositor-authorized)")
    if routes:
        return ProbeReceipt(
            "input_route", "present", value=",".join(routes), method="derived",
            detail="semantic preferred; raw routes are consented/compositor-authorized only",
        )
    state = "unknown" if display_server.value not in {"wayland", "x11"} else "absent"
    return ProbeReceipt(
        "input_route", state, method="derived",
        detail="no semantic (AT-SPI) or consented raw RemoteDesktop route resolved",
    )


# ── Top-level probe ─────────────────────────────────────────────────────


def probe_wayland_profile(
    *,
    env: Optional[Mapping[str, str]] = None,
    runner: Optional[Runner] = None,
    which: Callable[[str], Optional[str]] = shutil.which,
    find_library: Optional[Callable[[str], Optional[str]]] = None,
    runtime_dir: Optional[str] = None,
) -> WaylandCapabilityProfile:
    """Probe every L4.A axis independently and return the resolved profile.

    Read-only and side-effect free.  Injectable seams let tests cover the
    full compositor matrix (GNOME/KDE/Sway-shaped responses, WSLg negative
    fixture) without a Wayland session.
    """
    if env is None:
        env = os.environ
    if runner is None:
        runner = _default_runner
    if find_library is None:
        from ctypes.util import find_library as _ctypes_find_library

        find_library = _ctypes_find_library

    receipts: Dict[str, ProbeReceipt] = {}

    display_server = _probe_display_server(env)
    receipts["display_server"] = display_server
    receipts["compositor"] = _probe_compositor(env, display_server)

    portal, screencast, remote_desktop = _probe_portal(runner)
    receipts["portal"] = portal
    receipts["screencast"] = screencast
    receipts["remote_desktop"] = remote_desktop

    receipts["pipewire"] = _probe_pipewire(runner, env, runtime_dir)
    receipts["libei"] = _probe_libei(find_library)
    receipts["atspi"] = _probe_atspi(runner)

    globals_text: Optional[str] = None
    if display_server.value == "wayland":
        globals_text = _probe_wayland_protocols(runner, which)

    receipts["window_discovery"] = _protocol_receipt(
        "window_discovery", _DISCOVERY_PROTOCOLS, globals_text,
        present_detail="compositor exposes a foreign-toplevel protocol",
        absent_detail=(
            "no foreign-toplevel protocol; stock discovery needs a "
            "compositor-specific adapter (L4.D)"
        ),
    )
    receipts["activation"] = _protocol_receipt(
        "activation", (_ACTIVATION_PROTOCOL,), globals_text,
        present_detail="xdg_activation_v1 available",
        absent_detail="no xdg_activation_v1; focus route is compositor policy (L4.D)",
    )
    receipts["topology_provider"] = _protocol_receipt(
        "topology_provider", (_TOPOLOGY_PROTOCOL,), globals_text,
        present_detail="zxdg_output_manager_v1 feeds DisplayOutput.source='wayland' (L4.B/D)",
        absent_detail="no xdg-output protocol; DisplayModel falls back to portal stream geometry",
    )
    receipts["input_route"] = _derive_input_route(
        receipts["atspi"], remote_desktop, globals_text, display_server,
    )

    return WaylandCapabilityProfile(receipts=receipts, probed_at=time.time())


# ── Capability-matrix mapping ─────────────────────────────────


def profile_to_axes(profile: WaylandCapabilityProfile) -> Tuple[str, str, str]:
    """Map a profile to ``(display_server, compositor, a11y)`` matrix axes.

    Returns the stable string values owned by
    :mod:`src.platform.capability_registry`.
    The a11y axis resolves to ``xdg_portal`` only when *both* consented routes
    (ScreenCast capture and RemoteDesktop input) are present — a portal
    that exposes neither is not a portal capability.
    """
    ds = profile["display_server"].value or "unknown"
    if ds == "wayland":
        compositor = profile["compositor"].value or "none"
    else:
        compositor = "auto"

    consented = (
        profile["screencast"].state == "present"
        and profile["remote_desktop"].state == "present"
    )
    atspi = profile["atspi"].state
    if consented:
        a11y = "xdg_portal"
    elif atspi == "present":
        a11y = "atspi_alive"
    elif atspi == "unknown":
        a11y = "atspi_partial"
    else:
        a11y = "none"
    return ds, compositor, a11y
