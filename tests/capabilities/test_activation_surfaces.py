"""Tests for Windows activation surface capability claims and reporting."""
from __future__ import annotations
from typing import Any
from pathlib import Path
import pytest

from src.platform.capability_registry import (
    WIN32_ACTIVATION_SURFACES,
    WIN32_ACTIVATION_SURFACES_BY_NAME,
    ActivationSurfaceClaim,
    CellStatus,
    QualificationStatus,
    build_capability_report,
    lookup_activation_surface,
)
from src.platform.contracts import PlatformCapabilities
from src.platform.display_contracts import DisplayModel, DisplayOutput


REPO_ROOT = Path(__file__).resolve().parents[2]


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

def test_activation_surface_catalog_contains_expected_surfaces() -> None:
    expected_surfaces = {"app_execution_alias", "shell_file", "aumid"}
    surfaces = {claim.surface for claim in WIN32_ACTIVATION_SURFACES}
    assert surfaces == expected_surfaces
    assert len(WIN32_ACTIVATION_SURFACES_BY_NAME) == 3

    for claim in WIN32_ACTIVATION_SURFACES:
        assert isinstance(claim, ActivationSurfaceClaim)
        assert claim.status is CellStatus.MATURE
        # Recorded live on an earlier build; contract tests cover it today.
        assert claim.qualification is QualificationStatus.DEVELOPMENT_EVIDENCE
        assert claim.evidence_class == "E1 contract"
        assert claim.evidence_ref
        assert "Not re-run on this build" in claim.limitations[0]


def test_activation_surface_lifecycle_and_cleanup_invariants() -> None:
    alias_claim = lookup_activation_surface("app_execution_alias")
    assert alias_claim.possible_lifecycles == ("owned_job",)
    assert "close_launch" in alias_claim.cleanup_authority
    assert alias_claim.foreground_behavior == "foreground_preserved"

    shell_claim = lookup_activation_surface("shell_file")
    assert shell_claim.possible_lifecycles == (
        "brokered_new_process",
        "reused_existing_instance",
        "unresolved",
    )
    assert "close_activation" in shell_claim.cleanup_authority
    assert shell_claim.foreground_behavior == "foreground_restored"

    aumid_claim = lookup_activation_surface("aumid")
    assert aumid_claim.possible_lifecycles == (
        "brokered_new_process",
        "reused_existing_instance",
        "unresolved",
    )
    assert "close_activation" in aumid_claim.cleanup_authority
    assert aumid_claim.foreground_behavior == "foreground_restored"


def test_activation_surface_evidence_references_exist() -> None:
    for claim in WIN32_ACTIVATION_SURFACES:
        for ref in claim.evidence_ref:
            assert not Path(ref).is_absolute(), (
                f"{claim.surface} must not depend on a host-local evidence path"
            )
            assert (REPO_ROOT / ref).exists(), (
                f"{claim.surface} references missing evidence {ref}"
            )


def test_lookup_activation_surface_is_exact() -> None:
    for name in ("app_execution_alias", "shell_file", "aumid"):
        claim = lookup_activation_surface(name)
        assert claim.surface == name

    with pytest.raises(KeyError, match="no exact activation surface claim"):
        _ = lookup_activation_surface("unknown_surface")

def test_activation_surfaces_reported_for_win32_platform() -> None:
    caps = PlatformCapabilities(
        platform="win32",
        capture_providers=["mss"],
        input_drivers=["uia"],
    )
    report = build_capability_report(caps, _model(_output()))

    assert "activation_surfaces" in report
    surfaces: list[dict[str, Any]] = report["activation_surfaces"]
    assert len(surfaces) == 3
    surface_names = {s["surface"] for s in surfaces}
    assert surface_names == {"app_execution_alias", "shell_file", "aumid"}

    for surface in surfaces:
        assert surface["status"] == "mature"
        assert surface["qualification"]["status"] == "development_evidence"
        assert surface["qualification"]["evidence_class"] == "E1 contract"
        assert surface["evidence"]
        assert surface["runtime_availability"]["status"] == "unresolved"
        assert surface["runtime_availability"]["available"] is None

def test_activation_surfaces_empty_for_non_win32_platforms() -> None:
    for plat in ("x11", "wayland", "headless"):
        caps = PlatformCapabilities(platform=plat)
        report = build_capability_report(caps, _model(_output()))
        assert report["activation_surfaces"] == []


def test_activation_surface_to_dict_serialization() -> None:
    claim = lookup_activation_surface("app_execution_alias")
    serialized = claim.to_dict()

    assert serialized["surface"] == "app_execution_alias"
    assert serialized["status"] == "mature"
    assert serialized["qualification"] == {
        "status": "development_evidence",
        "evidence_class": "E1 contract",
    }
    assert serialized["request_kind"] == "exact_executable_alias"
    assert serialized["possible_lifecycles"] == ["owned_job"]
    assert "close_launch" in serialized["cleanup_authority"]
    assert serialized["foreground_behavior"] == "foreground_preserved"
    assert serialized["runtime_availability"]["status"] == "unresolved"
    assert serialized["runtime_availability"]["available"] is None
    assert isinstance(serialized["evidence"], list)
    assert isinstance(serialized["limitations"], list)


