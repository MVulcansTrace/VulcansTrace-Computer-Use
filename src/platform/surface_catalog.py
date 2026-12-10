"""What this build can do on this host, named in one place.

A capability the caller cannot find does not exist.  An external
evaluator drove this tool for a day and concluded it had no benchmark
corpus, no permission model and no Windows lane, while all three were
installed -- because nothing answers the question "what is here?".  The
runtime report answers *which support cell this host resolves to*, which
is a different question and was never a substitute.

Every entry names a real module or command and resolves its availability
live.  Nothing here advertises an unproven capability: a surface that
cannot run on this host says so and says why, and ``qualification``
carries the same scope language as the evidence it points at -- never a
release, host or toolkit claim.
"""
from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple


SURFACE_CATALOG_VERSION = 1


@dataclass(frozen=True, slots=True)
class Surface:
    """One reachable capability, with the exact way to reach it."""

    id: str
    purpose: str
    reach: str
    #: Import path proving the surface ships in this build, or ``None``
    #: for surfaces that live in the development tree only.
    module: Optional[str]
    #: Scope-honest qualification language, or ``None`` when the surface
    #: carries no qualification claim of its own.
    qualification: Optional[str] = None
    #: Extra live condition. Returns ``None`` when usable here, or the
    #: reason it is not.
    blocked_here: Optional[Callable[[], Optional[str]]] = None


def _requires_windows() -> Optional[str]:
    if os.name == "nt":
        return None
    return (
        "this host is not Windows; reach it from WSL by building the "
        "companion and running `session --federate-windows`"
    )


def _requires_dev_tree() -> Optional[str]:
    if (Path(__file__).resolve().parents[2] / "ops").is_dir():
        return None
    return "development tree only; not part of the installed wheel"


SURFACES: Tuple[Surface, ...] = (
    Surface(
        id="agent_tool_surface",
        purpose=(
            "The bounded default MCP/session tool surface: 14 tools, with "
            "7 further compositor tools admitted only by explicit opt-in."
        ),
        reach="`mcp` or `session`; opt-in via --compositor-tools/--keyboard-input",
        module="src.mcp_surface",
    ),
    Surface(
        id="benchmark_corpus",
        purpose=(
            "Export a self-contained trajectory corpus entry per run: "
            "per-artifact SHA-256, a redaction manifest, and a consent "
            "gate that refuses to emit screenshots without "
            "allow_unredacted_visuals."
        ),
        reach="src.bench.corpus.export_corpus / verify_corpus",
        module="src.bench.corpus",
    ),
    Surface(
        id="approval_tokens",
        purpose=(
            "Per-action risk classification and operator approval. A "
            "refused high-risk action comes back with an approval request "
            "id; an approval admits that one exact action, once."
        ),
        reach="`approve` (lists pending requests, or approves one by id)",
        module="src.safety.classifier",
    ),
    Surface(
        id="mission_evidence",
        purpose=(
            "Mission runs with a privacy gate over their evidence bundle: "
            "modes structured / redacted_visual / ephemeral_visual, where "
            "visual classes require explicit registration."
        ),
        reach="`mission_validate` / `mission_run` on the full tool surface",
        module="src.sdk.mission",
    ),
    Surface(
        id="run_journal_redaction",
        purpose=(
            "Field-policy redaction on every journalled request: no secret "
            "reaches the journal, and bounded text is replaced by a length "
            "and a content hash."
        ),
        reach="src.runjournal_redaction.redact_request",
        module="src.runjournal_redaction",
    ),
    Surface(
        id="windows_federation",
        purpose=(
            "Drive native Windows windows from one WSL session through the "
            "Windows companion, with current-frame HWND correlation."
        ),
        reach="`session --federate-windows --windows-python <exe>`",
        module="src.windows_companion",
        blocked_here=_requires_windows,
    ),
    Surface(
        id="task_exit_bar",
        purpose=(
            "Score a task round on seven required gates and assign an owner "
            "to every stop, rather than reporting a pass rate: control "
            "lane, open tool defect, a passing model lane, shared build, "
            "untriaged stop, served-model verification, required route."
        ),
        reach="ops/fresh_pair_round.py::evaluate_task_exit (vtcu.task_exit_bar/6)",
        module=None,
        qualification=(
            "Qualifies one task on one recorded build in one cell; never a "
            "release, host, toolkit or reliability claim."
        ),
        blocked_here=_requires_dev_tree,
    ),
)


def _installed(module: Optional[str]) -> bool:
    if module is None:
        return True
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def build_surface_catalog() -> Dict[str, Any]:
    """Resolve every shipped surface against this host, without probing it.

    Availability is decided from import resolution and host facts only.
    Running a surface to find out whether it works would make a read-only
    report mutate the machine it describes.
    """
    surfaces = []
    for surface in SURFACES:
        if not _installed(surface.module):
            status, reason = "absent", f"{surface.module} is not importable"
        else:
            blocked = surface.blocked_here() if surface.blocked_here else None
            status = "unavailable_here" if blocked else "available"
            reason = blocked
        entry: Dict[str, Any] = {
            "id": surface.id,
            "status": status,
            "purpose": surface.purpose,
            "reach": surface.reach,
        }
        if surface.module:
            entry["module"] = surface.module
        if surface.qualification:
            entry["qualification"] = surface.qualification
        if reason:
            entry["reason"] = reason
        surfaces.append(entry)
    return {
        "schema_version": SURFACE_CATALOG_VERSION,
        "surfaces": surfaces,
        "available": sorted(
            item["id"] for item in surfaces if item["status"] == "available"
        ),
    }


__all__ = [
    "SURFACES",
    "SURFACE_CATALOG_VERSION",
    "Surface",
    "build_surface_catalog",
]
