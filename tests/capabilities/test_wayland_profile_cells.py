"""L4 profile-to-registry wiring without synthetic qualification promotion."""
from __future__ import annotations

from pathlib import Path

import pytest

from src.platform.capability_registry import (
    CAPABILITY_MATRIX,
    AccessibilityProvider,
    CellStatus,
    Compositor,
    DisplayServer,
    QualificationStatus,
    Topology,
    lookup_cell,
)
from src.platform.wayland_probe import profile_to_axes
from tests.platform_conformance.test_wayland_probe import (
    GNOME_ENV,
    GNOME_PORTAL_INTROSPECTION,
    GNOME_WAYLAND_INFO,
    WSLG_ENV,
    WSLG_PORTAL_INTROSPECTION,
    _profile,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_wslg_profile_never_manufactures_portal_capability(tmp_path):
    profile = _profile(tmp_path, env=WSLG_ENV, portal=WSLG_PORTAL_INTROSPECTION)
    display_server, compositor, a11y = profile_to_axes(profile)
    assert (display_server, compositor, a11y) == (
        DisplayServer.WAYLAND.value,
        Compositor.NONE.value,
        AccessibilityProvider.ATSPI_ALIVE.value,
    )
    cell = lookup_cell(
        DisplayServer(display_server),
        Compositor(compositor),
        AccessibilityProvider(a11y),
        Topology.SINGLE_DPI_SINGLE_DISPLAY,
    )
    assert cell.status is CellStatus.MATURE
    assert cell.qualification is QualificationStatus.QUALIFIED


def test_fully_shaped_gnome_profile_resolves_to_unqualified_portal_claim(tmp_path):
    profile = _profile(
        tmp_path,
        env=GNOME_ENV,
        portal=GNOME_PORTAL_INTROSPECTION,
        wayland_info=GNOME_WAYLAND_INFO,
    )
    display_server, compositor, a11y = profile_to_axes(profile)
    assert (display_server, compositor, a11y) == (
        "wayland", "gnome", "xdg_portal",
    )
    cell = lookup_cell(
        DisplayServer(display_server),
        Compositor(compositor),
        AccessibilityProvider(a11y),
        Topology.SINGLE_DPI_SINGLE_DISPLAY,
    )
    assert cell.status is CellStatus.PARTIAL
    assert cell.qualification is QualificationStatus.IMPLEMENTED_UNQUALIFIED


@pytest.mark.parametrize(
    "compositor", [Compositor.GNOME, Compositor.SWAY, Compositor.KDE],
)
def test_portal_implementation_never_claims_stock_qualification(compositor):
    cell = lookup_cell(
        DisplayServer.WAYLAND,
        compositor,
        AccessibilityProvider.XDG_PORTAL,
        Topology.SINGLE_DPI_SINGLE_DISPLAY,
    )
    assert cell.qualification is QualificationStatus.IMPLEMENTED_UNQUALIFIED
    assert all((REPO_ROOT / ref).exists() for ref in cell.evidence_ref)


def test_no_portal_cell_is_marked_qualified():
    portal_cells = [
        cell
        for cell in CAPABILITY_MATRIX
        if cell.display_server is DisplayServer.WAYLAND
        and cell.a11y is AccessibilityProvider.XDG_PORTAL
    ]
    assert portal_cells
    assert all(
        cell.qualification is QualificationStatus.IMPLEMENTED_UNQUALIFIED
        for cell in portal_cells
    )
