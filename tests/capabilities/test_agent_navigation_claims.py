"""Behavioral contracts for the installed-qualified W8 navigation claim."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.platform.capability_registry import (
    AGENT_NAVIGATION_CLAIMS,
    AGENT_NAVIGATION_CLAIMS_BY_NAME,
    AgentNavigationClaim,
    CellStatus,
    QualificationStatus,
    build_capability_report,
    lookup_agent_navigation_claim,
)
from src.platform.contracts import PlatformCapabilities


REPO_ROOT = Path(__file__).resolve().parents[2]
CLAIM_NAME = "windows_wslg_agent_native_navigation"


def test_navigation_catalog_contains_exact_qualified_claim() -> None:
    assert len(AGENT_NAVIGATION_CLAIMS) == 1
    assert tuple(AGENT_NAVIGATION_CLAIMS_BY_NAME) == (CLAIM_NAME,)

    claim = AGENT_NAVIGATION_CLAIMS[0]
    assert isinstance(claim, AgentNavigationClaim)
    assert claim.claim == CLAIM_NAME
    assert claim.status is CellStatus.MATURE
    # Recorded live on an earlier build; contract tests cover it today.
    assert claim.qualification is QualificationStatus.DEVELOPMENT_EVIDENCE
    assert claim.evidence_class == "E1 contract"
    assert "Not re-run on this build" in claim.limitations[0]
    assert claim.protocol == 11
    assert claim.platforms == ("wslg", "federation", "windows")
    assert claim.commands == (
        "brief",
        "find",
        "navigation_route",
        "act",
        "mission_run",
    )
    assert claim.qualified_tasks == (
        "N1-orientation",
        "N2-visible-and-ambiguous",
        "N3-deep-location-states",
        "N4-blocker-truth",
        "N5-identity-drift",
        "N6-federated-route",
    )


def test_navigation_claim_binds_passed_v23_evidence_and_effectiveness() -> None:
    claim = lookup_agent_navigation_claim(CLAIM_NAME)

    assert claim.source_commit == "dbef276dd880e1569f84ccc4d802232b888516f6"
    assert claim.app_commit == "318f22794cd6ce565743704f0085eb3af40c5970"
    assert claim.package_version == "2026.08.26-w8.6-dbef276"
    assert claim.registration_sha256 == (
        "4f91ec4eb96a9939c89f27ca48841edacc1427d968af41ece76e7db53f9e43ff"
    )
    assert claim.smoke_sha256 == (
        "bab4068c21d3b734859682c0425d70dfbf6893f86d632746b95e01206666a5ba"
    )
    assert claim.matrix_sha256 == (
        "6a205075dcb3fc04a9276bc21f158a690025ff8f4b0a75551ab8e5149c6075ec"
    )
    assert claim.validator_sha256 == (
        "56c7ffc95a03214107133802cabed77c6f8ef94833e191b6bdd5e7bc032cd299"
    )
    assert claim.response_bytes_median_reduction == pytest.approx(0.5980369408)
    assert claim.response_bytes_p95_reduction == pytest.approx(0.5291878954)
    assert claim.largest_response_p95_reduction == pytest.approx(0.6024384267)
    assert claim.request_count_median_reduction >= 0.25
    assert claim.request_count_p95_reduction >= 0.20
    assert claim.latency_median_ratio <= 1.25
    assert claim.latency_p95_ratio <= 1.35
    assert claim.evidence_ref
    assert all((REPO_ROOT / ref).is_file() for ref in claim.evidence_ref)


def test_navigation_claim_is_reported_without_inventing_runtime_availability() -> None:
    for platform in ("x11", "wayland", "win32", "headless"):
        report = build_capability_report(PlatformCapabilities(platform=platform), None)
        claims: list[dict[str, Any]] = report["agent_navigation_claims"]
        assert len(claims) == 1
        projected = claims[0]
        assert projected["claim"] == CLAIM_NAME
        assert projected["status"] == "mature"
        assert projected["qualification"] == {
            "status": "development_evidence",
            "evidence_class": "E1 contract",
        }
        assert projected["runtime_availability"]["status"] == "unresolved"
        assert projected["runtime_availability"]["available"] is None
        assert projected["effectiveness"]["response_bytes_median_reduction"] > 0.55
        assert projected["effectiveness"]["response_bytes_p95_reduction"] > 0.50
        assert projected["effectiveness"]["largest_response_p95_reduction"] > 0.40


def test_unknown_navigation_claim_fails_closed() -> None:
    with pytest.raises(KeyError, match="no exact agent-navigation claim"):
        lookup_agent_navigation_claim("other_navigation")
