"""Production capability-registry invariants for the truth model."""
from __future__ import annotations

from pathlib import Path

import pytest

from src.platform.capability_registry import (
    CAPABILITY_MATRIX,
    CAPABILITY_MATRIX_BY_AXIS,
    AccessibilityProvider,
    CellStatus,
    Compositor,
    DisplayServer,
    QualificationStatus,
    Topology,
    lookup_cell,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


def _lookup(
    display_server: DisplayServer,
    compositor: Compositor,
    a11y: AccessibilityProvider,
    topology: Topology = Topology.SINGLE_DPI_SINGLE_DISPLAY,
):
    return lookup_cell(display_server, compositor, a11y, topology)


def test_stable_axis_and_status_values():
    assert [item.value for item in DisplayServer] == [
        "x11", "wayland", "win32", "headless", "unknown",
    ]
    assert [item.value for item in Compositor] == [
        "auto", "gnome", "sway", "kde", "none",
    ]
    assert [item.value for item in AccessibilityProvider] == [
        "atspi_alive", "atspi_partial", "xdg_portal", "uia", "none",
    ]
    assert [item.value for item in Topology] == [
        "single_dpi_single_display", "mixed_dpi", "multi_display",
        "fractional_scale", "rotated", "hotplug",
    ]
    assert [item.value for item in CellStatus] == [
        "mature", "partial", "degraded", "blocked", "planned_l4",
    ]


def test_qualification_is_orthogonal_and_explicit():
    assert [item.value for item in QualificationStatus] == [
        "qualified", "development_evidence",
        "implemented_unqualified", "not_implemented",
    ]
    for cell in CAPABILITY_MATRIX:
        assert isinstance(cell.qualification, QualificationStatus)
        assert cell.evidence_class
        assert cell.evidence_ref


def test_matrix_has_no_duplicate_cells_and_index_matches():
    assert len(CAPABILITY_MATRIX_BY_AXIS) == len(CAPABILITY_MATRIX)
    for cell in CAPABILITY_MATRIX:
        key = tuple(axis.value for axis in cell.axes)
        assert CAPABILITY_MATRIX_BY_AXIS[key] is cell


def test_evidence_references_are_checkout_owned_and_exist():
    for cell in CAPABILITY_MATRIX:
        for ref in cell.evidence_ref:
            assert not Path(ref).is_absolute(), (
                f"{cell.claim_id} must not depend on a host-local evidence path"
            )
            assert (REPO_ROOT / ref).exists(), (
                f"{cell.claim_id} references missing evidence {ref}"
            )


def test_lookup_is_exact_and_never_borrows_x11_claim():
    cell = _lookup(
        DisplayServer.X11,
        Compositor.AUTO,
        AccessibilityProvider.ATSPI_ALIVE,
    )
    assert cell.display_server is DisplayServer.X11
    with pytest.raises(KeyError, match="no exact capability claim"):
        _lookup(
            DisplayServer.WAYLAND,
            Compositor.KDE,
            AccessibilityProvider.ATSPI_ALIVE,
            Topology.MULTI_DISPLAY,
        )


def test_x11_single_display_is_the_qualified_headline_cell():
    cell = _lookup(
        DisplayServer.X11,
        Compositor.AUTO,
        AccessibilityProvider.ATSPI_ALIVE,
    )
    assert cell.status is CellStatus.MATURE
    assert cell.qualification is QualificationStatus.QUALIFIED


@pytest.mark.parametrize(
    "topology",
    [
        Topology.MULTI_DISPLAY,
        Topology.MIXED_DPI,
        Topology.FRACTIONAL_SCALE,
        Topology.ROTATED,
        Topology.HOTPLUG,
    ],
)
def test_l3_topologies_remain_partial_without_live_hardware(topology):
    cell = _lookup(
        DisplayServer.X11,
        Compositor.AUTO,
        AccessibilityProvider.ATSPI_ALIVE,
        topology,
    )
    assert cell.status is CellStatus.PARTIAL
    assert cell.qualification is QualificationStatus.DEVELOPMENT_EVIDENCE


def test_gnome_wayland_atspi_records_development_cell_evidence():
    cell = _lookup(
        DisplayServer.WAYLAND,
        Compositor.GNOME,
        AccessibilityProvider.ATSPI_ALIVE,
    )
    assert cell.status is CellStatus.PARTIAL
    assert cell.qualification is QualificationStatus.DEVELOPMENT_EVIDENCE


@pytest.mark.parametrize("compositor", [Compositor.SWAY, Compositor.KDE])
def test_unqualified_wayland_atspi_claims_are_visible(compositor):
    cell = _lookup(
        DisplayServer.WAYLAND,
        compositor,
        AccessibilityProvider.ATSPI_ALIVE,
    )
    assert cell.status is CellStatus.PARTIAL
    assert cell.qualification is QualificationStatus.IMPLEMENTED_UNQUALIFIED


@pytest.mark.parametrize(
    "compositor", [Compositor.GNOME, Compositor.SWAY, Compositor.KDE],
)
def test_portal_routes_are_implemented_but_not_live_qualified(compositor):
    cell = _lookup(
        DisplayServer.WAYLAND,
        compositor,
        AccessibilityProvider.XDG_PORTAL,
    )
    assert cell.status is CellStatus.PARTIAL
    assert cell.qualification is QualificationStatus.IMPLEMENTED_UNQUALIFIED
    assert any("consumed deep frame" in item for item in cell.diagnostics)


def test_test_package_no_longer_owns_product_claims():
    text = (REPO_ROOT / "tests" / "capabilities" / "__init__.py").read_text(
        encoding="utf-8"
    )
    assert "class DisplayServer" not in text
    assert "CAPABILITY_MATRIX =" not in text


