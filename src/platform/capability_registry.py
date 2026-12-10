"""Production-owned support claims for desktop capability cells.

Runtime availability, checkout support, and qualification evidence are separate
facts.  This module owns the stable matrix vocabulary and never imports from
``tests``.  Unknown cells fail closed instead of borrowing a claim from a
different platform.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Mapping, Optional, Tuple

from .contracts import PlatformCapabilities


CAPABILITY_REPORT_VERSION = 1


class DisplayServer(str, Enum):
    X11 = "x11"
    WAYLAND = "wayland"
    WIN32 = "win32"
    HEADLESS = "headless"
    UNKNOWN = "unknown"


class Compositor(str, Enum):
    AUTO = "auto"
    GNOME = "gnome"
    SWAY = "sway"
    KDE = "kde"
    NONE = "none"


class AccessibilityProvider(str, Enum):
    ATSPI_ALIVE = "atspi_alive"
    ATSPI_PARTIAL = "atspi_partial"
    XDG_PORTAL = "xdg_portal"
    UIA = "uia"
    NONE = "none"


class Topology(str, Enum):
    SINGLE_DPI_SINGLE_DISPLAY = "single_dpi_single_display"
    MIXED_DPI = "mixed_dpi"
    MULTI_DISPLAY = "multi_display"
    FRACTIONAL_SCALE = "fractional_scale"
    ROTATED = "rotated"
    HOTPLUG = "hotplug"


class CellStatus(str, Enum):
    """Stable support-claim values retained from the Phase-0 matrix."""

    MATURE = "mature"
    PARTIAL = "partial"
    DEGRADED = "degraded"
    BLOCKED = "blocked"
    PLANNED_L4 = "planned_l4"


class QualificationStatus(str, Enum):
    """Evidence state, deliberately orthogonal to :class:`CellStatus`."""

    QUALIFIED = "qualified"
    DEVELOPMENT_EVIDENCE = "development_evidence"
    IMPLEMENTED_UNQUALIFIED = "implemented_unqualified"
    NOT_IMPLEMENTED = "not_implemented"


@dataclass(frozen=True)
class CapabilityCell:
    display_server: DisplayServer
    compositor: Compositor
    a11y: AccessibilityProvider
    topology: Topology
    status: CellStatus
    qualification: QualificationStatus
    evidence_class: str
    evidence_ref: Tuple[str, ...]
    diagnostics: Tuple[str, ...]

    @property
    def axes(self) -> Tuple[DisplayServer, Compositor, AccessibilityProvider, Topology]:
        return (self.display_server, self.compositor, self.a11y, self.topology)

    @property
    def claim_id(self) -> str:
        return ".".join(axis.value for axis in self.axes)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.claim_id,
            "status": self.status.value,
            "qualification": self.qualification.value,
            "evidence_class": self.evidence_class,
            "evidence": list(self.evidence_ref),
            "limitations": list(self.diagnostics),
        }

@dataclass(frozen=True)
class ActivationSurfaceClaim:
    surface: str
    status: CellStatus
    qualification: QualificationStatus
    evidence_class: str
    request_kind: str
    possible_lifecycles: Tuple[str, ...]
    cleanup_authority: str
    foreground_behavior: str
    evidence_ref: Tuple[str, ...]
    limitations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "surface": self.surface,
            "status": self.status.value,
            "qualification": {
                "status": self.qualification.value,
                "evidence_class": self.evidence_class,
            },
            "request_kind": self.request_kind,
            "possible_lifecycles": list(self.possible_lifecycles),
            "cleanup_authority": self.cleanup_authority,
            "foreground_behavior": self.foreground_behavior,
            "runtime_availability": {
                "status": "unresolved",
                "available": None,
                "reason": (
                    "Static capability reporting never borrows installed-app "
                    "authority; call applications and replay its exact current "
                    "inventory/association object."
                ),
            },
            "evidence": list(self.evidence_ref),
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class MissionWorkflowClaim:
    workflow: str
    status: CellStatus
    qualification: QualificationStatus
    evidence_class: str
    protocol: int
    platforms: Tuple[str, ...]
    commands: Tuple[str, ...]
    qualified_workflows: Tuple[str, ...]
    host_scope: str
    windows_os_caption: str
    windows_os_version: str
    wsl_distro: str
    wsl_kernel: str
    topology_fingerprint: str
    source_commit: str
    app_commit: str
    package_version: str
    package_archive_sha256: str
    package_manifest_sha256: str
    registration_sha256: str
    smoke_sha256: str
    matrix_sha256: str
    validator_sha256: str
    evidence_ref: Tuple[str, ...]
    limitations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workflow": self.workflow,
            "status": self.status.value,
            "qualification": {
                "status": self.qualification.value,
                "evidence_class": self.evidence_class,
            },
            "protocol": self.protocol,
            "platforms": list(self.platforms),
            "commands": list(self.commands),
            "qualified_workflows": list(self.qualified_workflows),
            "runtime_availability": {
                "status": "unresolved",
                "available": None,
                "reason": (
                    "Static capability reporting cannot prove a current federated "
                    "session, installed companion, native identities, or resource "
                    "authority; establish them through the public "
                    "--federate-windows session."
                ),
            },
            "qualified_cell": {
                "scope": self.host_scope,
                "windows_os_caption": self.windows_os_caption,
                "windows_os_version": self.windows_os_version,
                "wsl_distro": self.wsl_distro,
                "wsl_kernel": self.wsl_kernel,
                "topology_fingerprint": self.topology_fingerprint,
            },
            "provenance": {
                "source_commit": self.source_commit,
                "app_commit": self.app_commit,
                "package_version": self.package_version,
                "package_archive_sha256": self.package_archive_sha256,
                "package_manifest_sha256": self.package_manifest_sha256,
                "registration_sha256": self.registration_sha256,
                "smoke_sha256": self.smoke_sha256,
                "matrix_sha256": self.matrix_sha256,
                "validator_sha256": self.validator_sha256,
            },
            "evidence": list(self.evidence_ref),
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class AgentNavigationClaim:
    claim: str
    status: CellStatus
    qualification: QualificationStatus
    evidence_class: str
    protocol: int
    platforms: Tuple[str, ...]
    commands: Tuple[str, ...]
    qualified_tasks: Tuple[str, ...]
    host_scope: str
    windows_os_caption: str
    windows_os_version: str
    wsl_distro: str
    wsl_kernel: str
    topology_fingerprint: str
    response_bytes_median_reduction: float
    response_bytes_p95_reduction: float
    largest_response_p95_reduction: float
    request_count_median_reduction: float
    request_count_p95_reduction: float
    latency_median_ratio: float
    latency_p95_ratio: float
    source_commit: str
    app_commit: str
    package_version: str
    package_archive_sha256: str
    package_manifest_sha256: str
    registration_sha256: str
    smoke_sha256: str
    matrix_sha256: str
    validator_sha256: str
    evidence_ref: Tuple[str, ...]
    limitations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "claim": self.claim,
            "status": self.status.value,
            "qualification": {
                "status": self.qualification.value,
                "evidence_class": self.evidence_class,
            },
            "protocol": self.protocol,
            "platforms": list(self.platforms),
            "commands": list(self.commands),
            "qualified_tasks": list(self.qualified_tasks),
            "effectiveness": {
                "response_bytes_median_reduction": self.response_bytes_median_reduction,
                "response_bytes_p95_reduction": self.response_bytes_p95_reduction,
                "largest_response_p95_reduction": self.largest_response_p95_reduction,
                "request_count_median_reduction": self.request_count_median_reduction,
                "request_count_p95_reduction": self.request_count_p95_reduction,
                "latency_median_ratio": self.latency_median_ratio,
                "latency_p95_ratio": self.latency_p95_ratio,
            },
            "runtime_availability": {
                "status": "unresolved",
                "available": None,
                "reason": (
                    "Static capability reporting cannot prove a current "
                    "federated session, installed companion, exact attachments, "
                    "provider freshness, or route authority; establish them "
                    "through the public --federate-windows session."
                ),
            },
            "qualified_cell": {
                "scope": self.host_scope,
                "windows_os_caption": self.windows_os_caption,
                "windows_os_version": self.windows_os_version,
                "wsl_distro": self.wsl_distro,
                "wsl_kernel": self.wsl_kernel,
                "topology_fingerprint": self.topology_fingerprint,
            },
            "provenance": {
                "source_commit": self.source_commit,
                "app_commit": self.app_commit,
                "package_version": self.package_version,
                "package_archive_sha256": self.package_archive_sha256,
                "package_manifest_sha256": self.package_manifest_sha256,
                "registration_sha256": self.registration_sha256,
                "smoke_sha256": self.smoke_sha256,
                "matrix_sha256": self.matrix_sha256,
                "validator_sha256": self.validator_sha256,
            },
            "evidence": list(self.evidence_ref),
            "limitations": list(self.limitations),
        }


def _cell(
    display_server: DisplayServer,
    compositor: Compositor,
    a11y: AccessibilityProvider,
    topology: Topology,
    status: CellStatus,
    qualification: QualificationStatus,
    evidence_class: str,
    evidence_ref: Tuple[str, ...],
    diagnostics: Tuple[str, ...] = (),
) -> CapabilityCell:
    return CapabilityCell(
        display_server=display_server,
        compositor=compositor,
        a11y=a11y,
        topology=topology,
        status=status,
        qualification=qualification,
        evidence_class=evidence_class,
        evidence_ref=evidence_ref,
        diagnostics=diagnostics,
    )


#: The Windows results were recorded live on earlier builds. Nothing in the
#: repository re-runs them, so each Windows claim states contract evidence.
_RECORDED_EARLIER = (
    "Not re-run on this build: the result described here was recorded live "
    "on an earlier build, and only contract tests cover it today."
)

CAPABILITY_MATRIX: Tuple[CapabilityCell, ...] = (
    _cell(
        DisplayServer.X11, Compositor.AUTO, AccessibilityProvider.ATSPI_ALIVE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.MATURE,
        QualificationStatus.QUALIFIED, "E3 live",
        ("tests/platform_conformance/test_display_transform.py",),
    ),
    _cell(
        DisplayServer.X11, Compositor.AUTO, AccessibilityProvider.ATSPI_ALIVE,
        Topology.MULTI_DISPLAY, CellStatus.PARTIAL,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("tests/platform_conformance/test_display_transform.py",),
        ("DisplayModel is implemented; live multi-display hardware qualification remains open.",),
    ),
    _cell(
        DisplayServer.WIN32, Compositor.AUTO, AccessibilityProvider.UIA,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.MATURE,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("tests/backends/win/test_public_api.py",),
        (_RECORDED_EARLIER, "Production WPF (PDFgear 2.1.14) and classic Win32 (Notepad++ 8.9.7) are live-qualified through P1–P6 in 5 cold runs each on Windows 11 Pro build 26200 / CPython 3.11.14 / protocol-10 companion; other applications, toolkits, or display topologies are not implied."),
    ),
    *(
        _cell(
            DisplayServer.X11, Compositor.AUTO, AccessibilityProvider.ATSPI_ALIVE,
            topology, CellStatus.PARTIAL,
            QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
            ("tests/platform_conformance/test_display_transform.py",),
            ("Implemented and contract-tested; the required live topology was unavailable.",),
        )
        for topology in (
            Topology.MIXED_DPI,
            Topology.FRACTIONAL_SCALE,
            Topology.ROTATED,
            Topology.HOTPLUG,
        )
    ),
    _cell(
        DisplayServer.HEADLESS, Compositor.AUTO, AccessibilityProvider.ATSPI_PARTIAL,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.PARTIAL,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 CI",
        ("scripts/gtk_xvfb_cell.sh",),
        ("Checked against the bundled GTK4 fixture under Xvfb, not a physical desktop claim.",),
    ),
    _cell(
        DisplayServer.WAYLAND, Compositor.NONE, AccessibilityProvider.ATSPI_ALIVE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.MATURE,
        QualificationStatus.QUALIFIED, "E1 WSLg live",
        ("tests/platform_conformance/test_wayland_probe.py",),
        (
            "WSLg exposes Wayland environment identity without a stock compositor "
            "name; semantic input and XWayland capture/input routes are qualified.",
        ),
    ),
    _cell(
        DisplayServer.WAYLAND, Compositor.GNOME, AccessibilityProvider.ATSPI_ALIVE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.PARTIAL,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E2 development cell",
        ("tests/platform_conformance/test_nested_cell.py",),
        ("Nested GNOME/Mutter semantic input is qualified; stock-compositor E3/E4 remains open.",),
    ),
    *(
        _cell(
            DisplayServer.WAYLAND, compositor, AccessibilityProvider.ATSPI_ALIVE,
            Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.PARTIAL,
            QualificationStatus.IMPLEMENTED_UNQUALIFIED, "E1 contract",
            ("tests/platform_conformance/test_wayland_probe.py",),
            ("AT-SPI attachment is implemented; this compositor has no retained live qualification.",),
        )
        for compositor in (Compositor.SWAY, Compositor.KDE)
    ),
    *(
        _cell(
            DisplayServer.WAYLAND, compositor, AccessibilityProvider.XDG_PORTAL,
            Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.PARTIAL,
            QualificationStatus.IMPLEMENTED_UNQUALIFIED, "E1 contract",
            ("src/backends/linux/portal_client.py",),
            ("Portal routes are implemented; a consumed deep frame and stock-compositor qualification remain open.",),
        )
        for compositor in (Compositor.GNOME, Compositor.SWAY, Compositor.KDE)
    ),
    _cell(
        DisplayServer.X11, Compositor.AUTO, AccessibilityProvider.ATSPI_PARTIAL,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.DEGRADED,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("src/platform/factory.py", "tests/test_platform.py"),
        ("Some applications are absent from AT-SPI; fresh polling and non-semantic fallbacks may be required.",),
    ),
    _cell(
        DisplayServer.X11, Compositor.AUTO, AccessibilityProvider.NONE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.DEGRADED,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("src/platform/factory.py", "tests/test_platform.py"),
        ("Capture may remain available, but semantic input is unavailable.",),
    ),
    _cell(
        DisplayServer.WAYLAND, Compositor.AUTO, AccessibilityProvider.NONE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.DEGRADED,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("src/platform/factory.py", "tests/platform_conformance/test_wayland_probe.py"),
        ("No semantic provider is live; portal routes require explicit consent and availability.",),
    ),
    _cell(
        DisplayServer.WIN32, Compositor.AUTO, AccessibilityProvider.NONE,
        Topology.SINGLE_DPI_SINGLE_DISPLAY, CellStatus.DEGRADED,
        QualificationStatus.DEVELOPMENT_EVIDENCE, "E1 contract",
        ("src/platform/factory.py", "tests/backends/win/test_public_api.py"),
        ("UI Automation is unavailable; native semantic actions cannot run.",),
    ),
)


def _cell_key(
    display_server: DisplayServer,
    compositor: Compositor,
    a11y: AccessibilityProvider,
    topology: Topology,
) -> tuple[str, str, str, str]:
    return (
        display_server.value,
        compositor.value,
        a11y.value,
        topology.value,
    )


CAPABILITY_MATRIX_BY_AXIS: Mapping[Tuple[str, str, str, str], CapabilityCell] = {
    _cell_key(*cell.axes): cell for cell in CAPABILITY_MATRIX
}


def lookup_cell(
    display_server: DisplayServer,
    compositor: Compositor,
    a11y: AccessibilityProvider,
    topology: Topology,
) -> CapabilityCell:
    """Return the exact registered cell; never borrow another platform's claim."""

    key = _cell_key(display_server, compositor, a11y, topology)
    try:
        return CAPABILITY_MATRIX_BY_AXIS[key]
    except KeyError as exc:
        raise KeyError(f"no exact capability claim for axes {key!r}") from exc

WIN32_ACTIVATION_SURFACES: Tuple[ActivationSurfaceClaim, ...] = (
    ActivationSurfaceClaim(
        surface="app_execution_alias",
        status=CellStatus.MATURE,
        qualification=QualificationStatus.DEVELOPMENT_EVIDENCE,
        evidence_class="E1 contract",
        request_kind="exact_executable_alias",
        possible_lifecycles=("owned_job",),
        cleanup_authority="close_launch (Job Object graceful close / force fallback)",
        foreground_behavior="foreground_preserved",
        evidence_ref=("tests/backends/win/test_activation_commands.py",),
        limitations=(
            _RECORDED_EARLIER,
            "Qualified 5/5 on Windows 11 Pro build 26200 for packaged notepad.exe "
            "alias launch through the unchanged protocol-10 owned launch/close_launch "
            "contract. Other aliases or non-Job-Object targets remain unqualified.",
        ),
    ),
    ActivationSurfaceClaim(
        surface="shell_file",
        status=CellStatus.MATURE,
        qualification=QualificationStatus.DEVELOPMENT_EVIDENCE,
        evidence_class="E1 contract",
        request_kind="shell_file",
        possible_lifecycles=("brokered_new_process", "reused_existing_instance", "unresolved"),
        cleanup_authority="close_activation (created-window-only graceful close, no force/termination)",
        foreground_behavior="foreground_restored",
        evidence_ref=("tests/backends/win/test_activation_commands.py",),
        limitations=(
            _RECORDED_EARLIER,
            "Qualified 5/5 on Windows 11 Pro build 26200 for a run-owned .txt "
            "document through the registered packaged Notepad 11.2606.15.0 "
            "association under protocol 11 matrix 8986b64a…. Other extensions, "
            "handlers, hosts, and non-open verbs remain unqualified.",
        ),
    ),
    ActivationSurfaceClaim(
        surface="aumid",
        status=CellStatus.MATURE,
        qualification=QualificationStatus.DEVELOPMENT_EVIDENCE,
        evidence_class="E1 contract",
        request_kind="aumid",
        possible_lifecycles=("brokered_new_process", "reused_existing_instance", "unresolved"),
        cleanup_authority="close_activation (created-window-only graceful close, no force/termination)",
        foreground_behavior="foreground_restored",
        evidence_ref=("tests/backends/win/test_activation_commands.py",),
        limitations=(
            _RECORDED_EARLIER,
            "Qualified 5/5 on Windows 11 Pro build 26200 for packaged Calculator "
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App under protocol 11 "
            "matrix ecd73daa…. Other AUMIDs, hosts, or general WinUI/UWP "
            "toolkits remain unqualified.",
        ),
    ),
)

WIN32_ACTIVATION_SURFACES_BY_NAME: Mapping[str, ActivationSurfaceClaim] = {
    claim.surface: claim for claim in WIN32_ACTIVATION_SURFACES
}


def lookup_activation_surface(name: str) -> ActivationSurfaceClaim:
    """Return the exact registered activation surface claim."""
    try:
        return WIN32_ACTIVATION_SURFACES_BY_NAME[name]
    except KeyError as exc:
        raise KeyError(f"no exact activation surface claim for name {name!r}") from exc


CROSS_OS_MISSION_WORKFLOWS: Tuple[MissionWorkflowClaim, ...] = (
    MissionWorkflowClaim(
        workflow="windows_wslg_verifiable_qa_mission",
        status=CellStatus.MATURE,
        qualification=QualificationStatus.DEVELOPMENT_EVIDENCE,
        evidence_class="E1 contract",
        protocol=11,
        platforms=("wslg", "federation", "windows"),
        commands=(
            "mission_validate",
            "mission_run",
            "mission_status",
            "mission_resume",
        ),
        qualified_workflows=("Q1", "Q2", "Q3", "Q4", "Q5", "Q6"),
        host_scope="registered_single_display_windows_11_build_26200_wslg_cell",
        windows_os_caption="Microsoft Windows 11 Pro",
        windows_os_version="10.0.26200",
        wsl_distro="Ubuntu-26.04",
        wsl_kernel="6.18.33.2-microsoft-standard-WSL2",
        topology_fingerprint=(
            "2ea402b57b6cdd69d932d3e3c50690380b58d9dc23de13937d063899a63873be"
        ),
        source_commit="3965419dacdbab2135448ea45a44d104f8e6a009",
        app_commit="318f22794cd6ce565743704f0085eb3af40c5970",
        package_version="2026.08.25-w7.4-3965419",
        package_archive_sha256=(
            "9c3b3c62f65059c7f68698e75afd4ddac5dd522b61eb49a0c08b8f189acdab5e"
        ),
        package_manifest_sha256=(
            "e5aba5de2e376f2f8d7a3e6bb5637d63f5458a74d7409f416219366104c811d2"
        ),
        registration_sha256=(
            "393f453481c836185106c8651fed90657ed4cdf3583c540bb8eb4bd0b9d4f915"
        ),
        smoke_sha256=(
            "95f11df63813fe0752d36e4662857cfdadcf5dfac40ca22999b0842a1de87573"
        ),
        matrix_sha256=(
            "8731d29969d7cea1b0584ede3c5718caab263566d8743b225ab2ff1c33240681"
        ),
        validator_sha256=(
            "12abb47d6b52767dbc710c45dd26ec6e3397d8253f0bab591e47006143ed2119"
        ),
        evidence_ref=("tests/sdk/test_mission.py",),
        limitations=(
            _RECORDED_EARLIER,
            "Qualified only for the registered Q1-Q6 workflow using the "
            "VulcansTrace Linux Edition STIX export and the registered .txt "
            "association on the exact Windows 11 Pro build 26200 / WSLg "
            "single-display cell.",
            "Recovery qualification covers one registered watcher-generation "
            "fault and one installed-companion response-loss boundary; it does "
            "not cover arbitrary crashes, reboot, logoff, or power loss.",
            "No multi-display, mixed-DPI, stock native Wayland, elevated desktop, "
            "new activation subject, public release, or support promise is implied.",
        ),
    ),
)

CROSS_OS_MISSION_WORKFLOWS_BY_NAME: Mapping[str, MissionWorkflowClaim] = {
    claim.workflow: claim for claim in CROSS_OS_MISSION_WORKFLOWS
}


def lookup_mission_workflow(name: str) -> MissionWorkflowClaim:
    """Return the exact registered cross-OS mission workflow claim."""
    try:
        return CROSS_OS_MISSION_WORKFLOWS_BY_NAME[name]
    except KeyError as exc:
        raise KeyError(f"no exact mission workflow claim for name {name!r}") from exc


AGENT_NAVIGATION_CLAIMS: Tuple[AgentNavigationClaim, ...] = (
    AgentNavigationClaim(
        claim="windows_wslg_agent_native_navigation",
        status=CellStatus.MATURE,
        qualification=QualificationStatus.DEVELOPMENT_EVIDENCE,
        evidence_class="E1 contract",
        protocol=11,
        platforms=("wslg", "federation", "windows"),
        commands=("brief", "find", "navigation_route", "act", "mission_run"),
        qualified_tasks=(
            "N1-orientation",
            "N2-visible-and-ambiguous",
            "N3-deep-location-states",
            "N4-blocker-truth",
            "N5-identity-drift",
            "N6-federated-route",
        ),
        host_scope="registered_single_display_windows_11_build_26200_wslg_cell",
        windows_os_caption="Microsoft Windows 11 Pro",
        windows_os_version="10.0.26200",
        wsl_distro="Ubuntu-26.04",
        wsl_kernel="6.18.33.2-microsoft-standard-WSL2",
        topology_fingerprint=(
            "2ea402b57b6cdd69d932d3e3c50690380b58d9dc23de13937d063899a63873be"
        ),
        response_bytes_median_reduction=0.5980369407833674,
        response_bytes_p95_reduction=0.5291878953930458,
        largest_response_p95_reduction=0.6024384266633991,
        request_count_median_reduction=0.33333333333333337,
        request_count_p95_reduction=0.32499999999999996,
        latency_median_ratio=0.32596419319861436,
        latency_p95_ratio=0.35934115136400685,
        source_commit="dbef276dd880e1569f84ccc4d802232b888516f6",
        app_commit="318f22794cd6ce565743704f0085eb3af40c5970",
        package_version="2026.08.26-w8.6-dbef276",
        package_archive_sha256=(
            "e2a3adad64ce204f748ead1ee93a6ce771240819b65b33082b7b6c372d462ce1"
        ),
        package_manifest_sha256=(
            "4974eab3a8eec5e747d6de42b63d789a9967e5cd90158222ebd039becd9fcd45"
        ),
        registration_sha256=(
            "4f91ec4eb96a9939c89f27ca48841edacc1427d968af41ece76e7db53f9e43ff"
        ),
        smoke_sha256=(
            "bab4068c21d3b734859682c0425d70dfbf6893f86d632746b95e01206666a5ba"
        ),
        matrix_sha256=(
            "6a205075dcb3fc04a9276bc21f158a690025ff8f4b0a75551ab8e5149c6075ec"
        ),
        validator_sha256=(
            "56c7ffc95a03214107133802cabed77c6f8ef94833e191b6bdd5e7bc032cd299"
        ),
        evidence_ref=(
            "tests/sdk/test_navigation_brief.py",
            "tests/sdk/test_navigation_route.py",
            "tests/sdk/test_deep_find.py",
        ),
        limitations=(
            _RECORDED_EARLIER,
            "Qualified only for N1-N6 on the registered Windows 11 Pro build "
            "26200 / Ubuntu 26.04 WSLg single-display cell and its exact WPF, "
            "packaged Windows, and VulcansTrace Linux Edition subjects.",
            "Effectiveness is qualified only against the frozen W8.1 task "
            "population and thresholds; other agents, prompts, workloads, "
            "hosts, topologies, and toolkits remain unqualified.",
            "No Windows Graphics Capture, background input, stock native "
            "Wayland, multi-display, mixed-DPI, public release, or support "
            "promise is implied.",
        ),
    ),
)

AGENT_NAVIGATION_CLAIMS_BY_NAME: Mapping[str, AgentNavigationClaim] = {
    claim.claim: claim for claim in AGENT_NAVIGATION_CLAIMS
}


def lookup_agent_navigation_claim(name: str) -> AgentNavigationClaim:
    """Return the exact registered agent-navigation claim."""
    try:
        return AGENT_NAVIGATION_CLAIMS_BY_NAME[name]
    except KeyError as exc:
        raise KeyError(f"no exact agent-navigation claim for name {name!r}") from exc


def _value(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


def classify_topology(display_model: Any) -> Optional[Topology]:
    """Conservatively map one DisplayModel snapshot onto the frozen axis."""

    if display_model is None:
        return None
    outputs = [
        output for output in (_value(display_model, "outputs", ()) or ())
        if bool(_value(output, "enabled", True))
    ]
    if not outputs:
        return None
    if any(int(_value(output, "rotation", 0) or 0) % 360 for output in outputs):
        return Topology.ROTATED
    scales = [float(_value(output, "scale", 1.0) or 1.0) for output in outputs]
    if len(outputs) > 1 and max(scales) - min(scales) > 1e-9:
        return Topology.MIXED_DPI
    if any(abs(scale - round(scale)) > 1e-9 for scale in scales):
        return Topology.FRACTIONAL_SCALE
    if len(outputs) > 1:
        return Topology.MULTI_DISPLAY
    return Topology.SINGLE_DPI_SINGLE_DISPLAY

def _classify_runtime_topology(
    caps: PlatformCapabilities,
    display_model: Any,
) -> Optional[Topology]:
    """Apply platform semantics without changing the frozen generic classifier.

    Windows effective DPI values such as 120/125% are ordinary single-DPI
    outputs, not the compositor fractional-scale axis used by X11/Wayland.
    Likewise, multiple Windows outputs at one equal effective DPI are the
    registered multi-display axis regardless of whether that DPI is 96.
    """
    if caps.platform != DisplayServer.WIN32.value:
        return classify_topology(display_model)
    outputs = [
        output for output in (_value(display_model, "outputs", ()) or ())
        if bool(_value(output, "enabled", True))
    ]
    if not outputs:
        return None
    if any(int(_value(output, "rotation", 0) or 0) % 360 for output in outputs):
        return Topology.ROTATED
    scales = [float(_value(output, "scale", 1.0) or 1.0) for output in outputs]
    if len(outputs) > 1 and max(scales) - min(scales) > 1e-9:
        return Topology.MIXED_DPI
    if len(outputs) > 1:
        return Topology.MULTI_DISPLAY
    return Topology.SINGLE_DPI_SINGLE_DISPLAY



def resolve_runtime_axes(
    caps: PlatformCapabilities,
    display_model: Any,
) -> Tuple[Optional[Tuple[DisplayServer, Compositor, AccessibilityProvider, Topology]], Tuple[str, ...], Optional[str]]:
    """Resolve claim axes from already-probed runtime facts and topology."""

    topology = _classify_runtime_topology(caps, display_model)
    if topology is None:
        return None, ("runtime",), "display topology could not be resolved"
    try:
        display_server = DisplayServer(caps.platform)
    except ValueError:
        return None, ("runtime",), f"unknown display server {caps.platform!r}"

    if display_server is DisplayServer.WAYLAND:
        if not isinstance(caps.wayland_profile, dict):
            return None, ("runtime",), "Wayland capability profile is unavailable"
        try:
            from .wayland_probe import WaylandCapabilityProfile, profile_to_axes

            profile = WaylandCapabilityProfile.from_dict(caps.wayland_profile)
            ds, compositor, a11y = profile_to_axes(profile)
            axes = (
                DisplayServer(ds),
                Compositor(compositor),
                AccessibilityProvider(a11y),
                topology,
            )
            return axes, ("runtime", "wayland_profile", "display_model"), None
        except (KeyError, TypeError, ValueError) as exc:
            return None, ("runtime", "wayland_profile"), f"Wayland axes are unresolved: {exc}"

    compositor = Compositor.AUTO
    if display_server is DisplayServer.WIN32:
        a11y = (
            AccessibilityProvider.UIA
            if "uia" in caps.input_drivers or caps.window_enumeration == "uia"
            else AccessibilityProvider.NONE
        )
    elif caps.atspi_worker_alive:
        a11y = AccessibilityProvider.ATSPI_ALIVE
    elif caps.atspi_available:
        a11y = AccessibilityProvider.ATSPI_PARTIAL
    else:
        a11y = AccessibilityProvider.NONE
    return (display_server, compositor, a11y, topology), ("runtime", "display_model"), None


def build_capability_report(
    caps: PlatformCapabilities,
    display_model: Any,
) -> Dict[str, Any]:
    """Build the v1 report without probing or mutating host state."""

    axes, sources, unresolved = resolve_runtime_axes(caps, display_model)
    runtime = caps.to_dict()
    topology_receipt = (
        display_model.to_dict()
        if display_model is not None
        and callable(getattr(display_model, "to_dict", None))
        else None
    )
    runtime["topology"] = topology_receipt
    is_win32 = (axes is not None and axes[0] is DisplayServer.WIN32) or (caps.platform == "win32")
    activation_surfaces = (
        [claim.to_dict() for claim in WIN32_ACTIVATION_SURFACES]
        if is_win32
        else []
    )
    mission_workflows = [claim.to_dict() for claim in CROSS_OS_MISSION_WORKFLOWS]
    agent_navigation_claims = [
        claim.to_dict() for claim in AGENT_NAVIGATION_CLAIMS
    ]
    if axes is None:
        return {
            "schema_version": CAPABILITY_REPORT_VERSION,
            "runtime": runtime,
            "axes": None,
            "axes_resolved_from": list(sources),
            "support_claim": {"resolved": False, "reason": unresolved or "unresolved"},
            "qualification": None,
            "evidence": [],
            "limitations": [*caps.diagnostics, unresolved or "capability claim unresolved"],
            "activation_surfaces": activation_surfaces,
            "mission_workflows": mission_workflows,
            "agent_navigation_claims": agent_navigation_claims,
        }

    axes_dict = {
        "display_server": axes[0].value,
        "compositor": axes[1].value,
        "accessibility_provider": axes[2].value,
        "topology": axes[3].value,
    }
    try:
        cell = lookup_cell(*axes)
    except KeyError as exc:
        reason = str(exc)
        return {
            "schema_version": CAPABILITY_REPORT_VERSION,
            "runtime": runtime,
            "axes": axes_dict,
            "axes_resolved_from": list(sources),
            "support_claim": {"resolved": False, "reason": reason},
            "qualification": None,
            "evidence": [],
            "limitations": [*caps.diagnostics, reason],
            "activation_surfaces": activation_surfaces,
            "mission_workflows": mission_workflows,
            "agent_navigation_claims": agent_navigation_claims,
        }

    return {
        "schema_version": CAPABILITY_REPORT_VERSION,
        "runtime": runtime,
        "axes": axes_dict,
        "axes_resolved_from": list(sources),
        "support_claim": {
            "resolved": True,
            "id": cell.claim_id,
            "status": cell.status.value,
        },
        "qualification": {
            "status": cell.qualification.value,
            "evidence_class": cell.evidence_class,
        },
        "evidence": list(cell.evidence_ref),
        "limitations": [*cell.diagnostics, *caps.diagnostics],
        "activation_surfaces": activation_surfaces,
        "mission_workflows": mission_workflows,
        "agent_navigation_claims": agent_navigation_claims,
    }


#: Report fields a compact projection omits: static qualification
#: provenance that cannot change within a session.
_COMPACT_OMITTED_REPORT_FIELDS = ("agent_navigation_claims", "mission_workflows")
#: Runtime fields a compact projection omits: axis-resolution receipts for
#: axes the report already states, and a topology receipt the session
#: publishes beside this one under its own ``topology`` key.
_COMPACT_OMITTED_RUNTIME_FIELDS = ("wayland_profile", "topology")


def compact_capability_report(report: Mapping[str, Any]) -> Dict[str, Any]:
    """Project the report onto the facts that can decide a next command.

    Two thirds of the full report is static qualification provenance and
    axis-resolution receipts: audit evidence that is identical on every
    call of a session and cannot change what an agent does next, yet is
    paid for on the cold-start banner before the first command.  What is
    dropped is named in ``omitted_fields`` rather than silently removed,
    and the full report stays verbatim under full verbosity and in the
    ``capabilities`` CLI command.
    """
    compact: Dict[str, Any] = {
        key: value
        for key, value in report.items()
        if key not in _COMPACT_OMITTED_REPORT_FIELDS
    }
    omitted = [key for key in _COMPACT_OMITTED_REPORT_FIELDS if key in report]
    runtime = report.get("runtime")
    if isinstance(runtime, Mapping):
        compact["runtime"] = {
            key: value
            for key, value in runtime.items()
            if key not in _COMPACT_OMITTED_RUNTIME_FIELDS
        }
        omitted.extend(
            f"runtime.{key}"
            for key in _COMPACT_OMITTED_RUNTIME_FIELDS
            if key in runtime
        )
    if omitted:
        compact["omitted_fields"] = sorted(omitted)
        compact["omitted_fields_available_from"] = (
            "unchanged static provenance; read it with verbosity 'full' "
            "or the `capabilities` CLI command"
        )
    return compact


def probe_capability_report(caps: PlatformCapabilities) -> Dict[str, Any]:
    """Probe only topology, then join it to already-collected runtime facts."""

    try:
        from .display_providers import probe_display_model

        model = probe_display_model()
    except Exception:
        model = None
    return build_capability_report(caps, model)


__all__ = [
    "AccessibilityProvider",
    "ActivationSurfaceClaim",
    "AGENT_NAVIGATION_CLAIMS",
    "AGENT_NAVIGATION_CLAIMS_BY_NAME",
    "AgentNavigationClaim",
    "CROSS_OS_MISSION_WORKFLOWS",
    "CROSS_OS_MISSION_WORKFLOWS_BY_NAME",
    "CAPABILITY_MATRIX",
    "CAPABILITY_MATRIX_BY_AXIS",
    "CAPABILITY_REPORT_VERSION",
    "CapabilityCell",
    "MissionWorkflowClaim",
    "CellStatus",
    "Compositor",
    "DisplayServer",
    "QualificationStatus",
    "Topology",
    "WIN32_ACTIVATION_SURFACES",
    "WIN32_ACTIVATION_SURFACES_BY_NAME",
    "build_capability_report",
    "classify_topology",
    "compact_capability_report",
    "lookup_activation_surface",
    "lookup_agent_navigation_claim",
    "lookup_mission_workflow",
    "lookup_cell",
    "probe_capability_report",
    "resolve_runtime_axes",
]
