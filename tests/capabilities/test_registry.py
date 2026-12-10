"""Behavioral tests for runtime-fact and support-claim separation."""
from __future__ import annotations

from src.platform.capability_registry import (
    CAPABILITY_REPORT_VERSION,
    QualificationStatus,
    Topology,
    build_capability_report,
    classify_topology,
    compact_capability_report,
)
from src.platform.contracts import PlatformCapabilities
from src.platform.display_contracts import DisplayModel, DisplayOutput


def _model(*outputs: DisplayOutput) -> DisplayModel:
    return DisplayModel(outputs=outputs, source="test")


def _output(
    name: str = "display-1",
    *,
    scale: float = 1.0,
    rotation: int = 0,
) -> DisplayOutput:
    return DisplayOutput(
        provider_id=name,
        name=name,
        logical_width=1280,
        logical_height=720,
        physical_width=int(1280 * scale),
        physical_height=int(720 * scale),
        scale=scale,
        rotation=rotation,
        enabled=True,
    )


def test_topology_classification_is_conservative():
    assert classify_topology(None) is None
    assert classify_topology(_model()) is None
    assert classify_topology(_model(_output())) is Topology.SINGLE_DPI_SINGLE_DISPLAY
    assert classify_topology(_model(_output(scale=1.25))) is Topology.FRACTIONAL_SCALE
    assert classify_topology(
        _model(_output("a"), _output("b"))
    ) is Topology.MULTI_DISPLAY
    assert classify_topology(
        _model(_output("a", scale=1.0), _output("b", scale=1.5))
    ) is Topology.MIXED_DPI
    assert classify_topology(
        _model(_output(rotation=90))
    ) is Topology.ROTATED


def test_report_keeps_runtime_and_claim_facets_separate():
    caps = PlatformCapabilities(
        platform="x11",
        display=":0",
        atspi_available=True,
        atspi_worker_alive=True,
        input_drivers=["atspi_action"],
        capture_providers=["xshm_ctypes"],
        diagnostics=["runtime note"],
    )
    report = build_capability_report(caps, _model(_output()))

    assert report["schema_version"] == CAPABILITY_REPORT_VERSION
    assert report["runtime"]["display"] == ":0"
    assert report["runtime"]["input_drivers"] == ["atspi_action"]
    assert report["runtime"]["topology"]["outputs"][0]["provider_id"] == "display-1"
    assert report["axes"] == {
        "display_server": "x11",
        "compositor": "auto",
        "accessibility_provider": "atspi_alive",
        "topology": "single_dpi_single_display",
    }
    assert report["support_claim"] == {
        "resolved": True,
        "id": "x11.auto.atspi_alive.single_dpi_single_display",
        "status": "mature",
    }
    assert report["qualification"]["status"] == QualificationStatus.QUALIFIED.value
    assert "runtime note" in report["limitations"]


def test_missing_topology_is_explicitly_unresolved():
    caps = PlatformCapabilities(platform="x11", atspi_worker_alive=True)
    report = build_capability_report(caps, None)

    assert report["axes"] is None
    assert report["support_claim"]["resolved"] is False
    assert "topology" in report["support_claim"]["reason"]
    assert report["qualification"] is None
    assert report["evidence"] == []


def test_unregistered_exact_tuple_never_borrows_another_claim():
    caps = PlatformCapabilities(
        platform="x11",
        atspi_available=True,
        atspi_worker_alive=True,
    )
    report = build_capability_report(
        caps,
        _model(_output("a"), _output("b", scale=1.5)),
    )
    assert report["axes"]["topology"] == "mixed_dpi"
    assert report["support_claim"]["resolved"] is True

    no_a11y = PlatformCapabilities(platform="headless")
    unresolved = build_capability_report(no_a11y, _model(_output()))
    assert unresolved["support_claim"]["resolved"] is False
    assert "no exact capability claim" in unresolved["support_claim"]["reason"]


def test_win32_claim_tracks_live_uia_availability():
    model = _model(_output())
    no_uia = PlatformCapabilities(platform="win32", capture_providers=["mss"])
    degraded = build_capability_report(no_uia, model)
    assert degraded["axes"]["accessibility_provider"] == "none"
    assert degraded["support_claim"]["status"] == "degraded"

    live_uia = PlatformCapabilities(
        platform="win32",
        input_drivers=["uia"],
        capture_providers=["mss"],
        window_enumeration="uia",
    )
    mature = build_capability_report(live_uia, model)
    assert mature["axes"]["accessibility_provider"] == "uia"
    assert mature["support_claim"]["status"] == "mature"
    assert mature == build_capability_report(live_uia, model)


def test_win32_equal_effective_dpi_uses_single_and_multi_display_axes() -> None:
    caps = PlatformCapabilities(
        platform="win32",
        input_drivers=["uia"],
        capture_providers=["mss"],
        window_enumeration="uia",
    )

    single = build_capability_report(caps, _model(_output(scale=1.25)))
    same_dpi_multi = build_capability_report(
        caps,
        _model(_output("a", scale=1.25), _output("b", scale=1.25)),
    )
    mixed_dpi = build_capability_report(
        caps,
        _model(_output("a", scale=1.0), _output("b", scale=1.25)),
    )

    assert single["axes"]["topology"] == "single_dpi_single_display"
    assert single["support_claim"]["resolved"] is True
    assert same_dpi_multi["axes"]["topology"] == "multi_display"
    assert same_dpi_multi["support_claim"]["resolved"] is False
    assert mixed_dpi["axes"]["topology"] == "mixed_dpi"
    assert mixed_dpi["support_claim"]["resolved"] is False


def test_compact_report_keeps_the_claim_and_names_what_it_drops() -> None:
    caps = PlatformCapabilities(
        platform="wayland",
        display="wayland-0",
        atspi_available=True,
        atspi_worker_alive=True,
        window_enumeration="ewmh",
    )
    full = build_capability_report(caps, _model(_output()))
    compact = compact_capability_report(full)

    # The facts that can decide a next command survive verbatim.
    assert compact["axes"] == full["axes"]
    assert compact["support_claim"] == full["support_claim"]
    assert compact["qualification"] == full["qualification"]
    assert compact["limitations"] == full["limitations"]
    assert compact["runtime"]["capture_providers"] == (
        full["runtime"]["capture_providers"]
    )

    # Static provenance is named, never silently dropped.
    assert "agent_navigation_claims" not in compact
    assert "mission_workflows" not in compact
    assert "wayland_profile" not in compact["runtime"]
    assert compact["omitted_fields"] == [
        "agent_navigation_claims",
        "mission_workflows",
        "runtime.topology",
        "runtime.wayland_profile",
    ]
    assert "capabilities" in compact["omitted_fields_available_from"]

    # Projecting never mutates the report it was given.
    assert build_capability_report(caps, _model(_output())) == full
    assert len(repr(compact)) < len(repr(full))
