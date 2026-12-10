"""Typed runtime SDK, local daemon, and telemetry contracts.

Contract modules here carry no heavy imports (stdlib only); the in-process
client, the daemon transport and telemetry wire them. Requests are
validated against their types at the dispatch boundary.
"""

from __future__ import annotations

from .contracts import (
    CancellationOutcome,
    DesktopClient,
    ErrorPayload,
    Request,
    Response,
    SdkRefusalReason,
    ServerCapabilities,
    Transport,
    VersionCompat,
)
from .client import InProcessClient
from .daemon_client import DaemonClient
from .federated_client import FederatedDesktopClient
from .mission import (
    MISSION_MANIFEST_JSON_SCHEMA,
    MISSION_MANIFEST_SCHEMA,
    MISSION_RECEIPT_SCHEMA,
    MISSION_STEP_SCHEMA,
    MissionResumeError,
    MissionManifestValidator,
    MissionRunner,
    MissionValidation,
    MissionValidationError,
)
from .mission_checkpoint import (
    MISSION_CHECKPOINT_SCHEMA,
    LoadedMissionCheckpoint,
    MissionCheckpointError,
    MissionCheckpointJournal,
)
from .mission_evidence import (
    MISSION_BUNDLE_SCHEMA,
    MISSION_GATE_REPORT_SCHEMA,
    MISSION_PRIVACY_SCHEMA,
    MissionEvidenceError,
    MissionProofValidation,
    create_mission_proof_bundle,
    validate_mission_proof_bundle,
    write_mission_html_report,
)
from .deep_find import DeepFindRefusal, FindBudget, RealizationPolicy
from .navigation_contract import (
    BLOCKER_TRUTH_SCHEMA,
    DEEP_FIND_SCHEMA,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_CONTRACT_MANIFEST,
    NAVIGATION_ROUTE_SCHEMA,
    SEMANTIC_HANDLE_SCHEMA,
    NavigationContractError,
    navigation_contract_sha256,
    validate_navigation_payload,
    validate_navigation_request,
)
from .navigation_route import (
    NavigationRouteRefusal,
    RouteBudget,
    propose_navigation_route,
    route_digest,
    verify_route_digest,
)
from .navigation_target import (
    SemanticHandleRefusal,
    mint_semantic_handle,
    revalidate_semantic_handle,
)
from .stdio_process_client import StdioProcessClient
from .windows_companion_client import WindowsCompanionClient
from .otel import OtelExporter, export_runjournal_to_otel

__all__ = [
    "Request",
    "Response",
    "ErrorPayload",
    "ServerCapabilities",
    "Transport",
    "SdkRefusalReason",
    "CancellationOutcome",
    "VersionCompat",
    "DesktopClient",
    "InProcessClient",
    "DaemonClient",
    "FederatedDesktopClient",
    "MISSION_CHECKPOINT_SCHEMA",
    "LoadedMissionCheckpoint",
    "MissionCheckpointError",
    "MissionCheckpointJournal",
    "MISSION_BUNDLE_SCHEMA",
    "MISSION_GATE_REPORT_SCHEMA",
    "MISSION_PRIVACY_SCHEMA",
    "MissionEvidenceError",
    "MissionProofValidation",
    "create_mission_proof_bundle",
    "validate_mission_proof_bundle",
    "write_mission_html_report",
    "MISSION_MANIFEST_JSON_SCHEMA",
    "MISSION_MANIFEST_SCHEMA",
    "MISSION_RECEIPT_SCHEMA",
    "MISSION_STEP_SCHEMA",
    "MissionManifestValidator",
    "MissionRunner",
    "MissionValidation",
    "MissionValidationError",
    "MissionResumeError",
    "DeepFindRefusal",
    "FindBudget",
    "RealizationPolicy",
    "BLOCKER_TRUTH_SCHEMA",
    "DEEP_FIND_SCHEMA",
    "NAVIGATION_BRIEF_SCHEMA",
    "NAVIGATION_CONTRACT_MANIFEST",
    "NAVIGATION_ROUTE_SCHEMA",
    "SEMANTIC_HANDLE_SCHEMA",
    "NavigationContractError",
    "navigation_contract_sha256",
    "validate_navigation_payload",
    "validate_navigation_request",
    "NavigationRouteRefusal",
    "RouteBudget",
    "propose_navigation_route",
    "route_digest",
    "verify_route_digest",
    "SemanticHandleRefusal",
    "mint_semantic_handle",
    "revalidate_semantic_handle",
    "StdioProcessClient",
    "WindowsCompanionClient",
    "OtelExporter",
    "export_runjournal_to_otel",
]
