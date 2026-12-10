"""Behavioral contracts for the qualified cross-OS mission workflow claim."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.platform.capability_registry import (
    CROSS_OS_MISSION_WORKFLOWS,
    CROSS_OS_MISSION_WORKFLOWS_BY_NAME,
    CellStatus,
    MissionWorkflowClaim,
    QualificationStatus,
    build_capability_report,
    lookup_mission_workflow,
)
from src.platform.contracts import PlatformCapabilities


REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_NAME = "windows_wslg_verifiable_qa_mission"


def test_mission_workflow_catalog_contains_exact_qualified_claim() -> None:
    assert len(CROSS_OS_MISSION_WORKFLOWS) == 1
    assert tuple(CROSS_OS_MISSION_WORKFLOWS_BY_NAME) == (WORKFLOW_NAME,)

    claim = CROSS_OS_MISSION_WORKFLOWS[0]
    assert isinstance(claim, MissionWorkflowClaim)
    assert claim.workflow == WORKFLOW_NAME
    assert claim.status is CellStatus.MATURE
    # Recorded live on an earlier build; contract tests cover it today.
    assert claim.qualification is QualificationStatus.DEVELOPMENT_EVIDENCE
    assert claim.evidence_class == "E1 contract"
    assert "Not re-run on this build" in claim.limitations[0]
    assert claim.protocol == 11
    assert claim.platforms == ("wslg", "federation", "windows")
    assert claim.commands == (
        "mission_validate",
        "mission_run",
        "mission_status",
        "mission_resume",
    )
    assert claim.qualified_workflows == ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")


def test_mission_workflow_claim_binds_accepted_w74_evidence() -> None:
    claim = lookup_mission_workflow(WORKFLOW_NAME)

    assert claim.host_scope == "registered_single_display_windows_11_build_26200_wslg_cell"
    assert claim.windows_os_caption == "Microsoft Windows 11 Pro"
    assert claim.windows_os_version == "10.0.26200"
    assert claim.source_commit == "3965419dacdbab2135448ea45a44d104f8e6a009"
    assert claim.app_commit == "318f22794cd6ce565743704f0085eb3af40c5970"
    assert claim.package_version == "2026.08.25-w7.4-3965419"
    assert claim.package_archive_sha256 == (
        "9c3b3c62f65059c7f68698e75afd4ddac5dd522b61eb49a0c08b8f189acdab5e"
    )
    assert claim.package_manifest_sha256 == (
        "e5aba5de2e376f2f8d7a3e6bb5637d63f5458a74d7409f416219366104c811d2"
    )
    assert claim.registration_sha256 == (
        "393f453481c836185106c8651fed90657ed4cdf3583c540bb8eb4bd0b9d4f915"
    )
    assert claim.smoke_sha256 == (
        "95f11df63813fe0752d36e4662857cfdadcf5dfac40ca22999b0842a1de87573"
    )
    assert claim.matrix_sha256 == (
        "8731d29969d7cea1b0584ede3c5718caab263566d8743b225ab2ff1c33240681"
    )
    assert claim.validator_sha256 == (
        "12abb47d6b52767dbc710c45dd26ec6e3397d8253f0bab591e47006143ed2119"
    )


def test_mission_workflow_evidence_references_are_checkout_owned() -> None:
    claim = lookup_mission_workflow(WORKFLOW_NAME)
    assert claim.evidence_ref
    for ref in claim.evidence_ref:
        assert not Path(ref).is_absolute()
        assert (REPO_ROOT / ref).is_file(), ref


def test_mission_workflow_lookup_is_exact() -> None:
    assert lookup_mission_workflow(WORKFLOW_NAME).workflow == WORKFLOW_NAME
    with pytest.raises(KeyError, match="no exact mission workflow claim"):
        _ = lookup_mission_workflow("generic_cross_os_automation")


def test_capability_report_exposes_static_claim_without_runtime_promotion() -> None:
    serialized_by_platform: list[list[dict[str, Any]]] = []
    for platform in ("x11", "wayland", "win32", "headless"):
        report = build_capability_report(PlatformCapabilities(platform=platform), None)
        workflows: list[dict[str, Any]] = report["mission_workflows"]
        assert len(workflows) == 1
        workflow = workflows[0]
        assert workflow["workflow"] == WORKFLOW_NAME
        assert workflow["status"] == "mature"
        assert workflow["qualification"] == {
            "status": "development_evidence",
            "evidence_class": "E1 contract",
        }
        assert workflow["runtime_availability"]["status"] == "unresolved"
        assert workflow["runtime_availability"]["available"] is None
        assert workflow["qualified_cell"]["windows_os_version"] == "10.0.26200"
        assert workflow["provenance"]["matrix_sha256"].startswith("8731d299")
        serialized_by_platform.append(workflows)

    assert serialized_by_platform.count(serialized_by_platform[0]) == 4
