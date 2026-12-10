"""Deterministic evaluators for VulcansTrace Bench.

Evaluators read **application/desktop-owned state** from the live scene,
never agent self-report. Each evaluator receives the
post-task scene graph and returns an ``EvaluationResult``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class EvaluationResult:
    """Outcome of evaluating a benchmark task against live state."""

    passed: bool
    score: float
    evidence: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "score": self.score,
            "evidence": list(self.evidence),
            "details": dict(self.details),
        }


def _scene_nodes(scene: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract the nodes dict from a scene graph (handles both dict and file-path)."""
    if scene is None:
        return {}
    if isinstance(scene, dict):
        return scene.get("nodes") or {}
    return {}


def _node_identity(node: Dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(node.get("name") or "").casefold(),
        str(node.get("role") or "").casefold(),
        str(node.get("automation_id") or "").casefold(),
    )


def control_appeared(
    scene: Optional[Dict[str, Any]],
    *,
    query: Optional[Dict[str, Any]] = None,
    before_scene: Optional[Dict[str, Any]] = None,
    require_new: bool = False,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether a control matching the query exists in the scene.

    Reads the actual desktop scene — not the agent's claim that it clicked
    something. If the control is present, the task passed.
    """
    if not isinstance(query, dict) or not any(
        str(query.get(key) or "") for key in ("name", "role")
    ):
        return EvaluationResult(
            passed=False,
            score=0.0,
            evidence=["control_appeared requires a non-empty name or role query"],
        )
    nodes = _scene_nodes(scene)
    before_identities = Counter(
        _node_identity(node) for node in _scene_nodes(before_scene).values()
    )
    after_occurrences: Counter[tuple[str, str, str]] = Counter()
    target_name = ""
    target_role = ""
    if query:
        target_name = str(query.get("name") or "").casefold()
        target_role = str(query.get("role") or "").casefold()

    matches: List[str] = []
    for nid, node in nodes.items():
        name = str(node.get("name") or "").casefold()
        role = str(node.get("role") or "").casefold()
        if target_name and target_name not in name:
            continue
        if target_role and target_role != role:
            continue
        identity = _node_identity(node)
        after_occurrences[identity] += 1
        if (
            require_new
            and after_occurrences[identity] <= before_identities[identity]
        ):
            continue
        matches.append(nid)

    if matches:
        return EvaluationResult(
            passed=True,
            score=1.0,
            evidence=[f"Found control(s): {', '.join(matches[:5])}"],
            details={"match_count": len(matches), "matches": matches[:10]},
        )
    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"No control matching query {query!r} in scene ({len(nodes)} nodes)"],
    )


def text_present(
    scene: Optional[Dict[str, Any]],
    *,
    text: str = "",
    before_scene: Optional[Dict[str, Any]] = None,
    require_new: bool = False,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether specific text exists anywhere in the scene graph."""
    nodes = _scene_nodes(scene)
    target = text.casefold().strip()
    if not target:
        return EvaluationResult(
            passed=False,
            score=0.0,
            evidence=["text_present requires non-empty text"],
        )
    before_matches = Counter(
        _node_identity(node)
        for node in _scene_nodes(before_scene).values()
        if target in str(node.get("name") or "").casefold()
    )
    after_occurrences: Counter[tuple[str, str, str]] = Counter()
    matches: List[str] = []

    for nid, node in nodes.items():
        name = str(node.get("name") or "").casefold()
        if target not in name:
            continue
        identity = _node_identity(node)
        after_occurrences[identity] += 1
        if require_new and after_occurrences[identity] <= before_matches[identity]:
            continue
        matches.append(f"{nid}: {node.get('name')!r}")

    if matches:
        return EvaluationResult(
            passed=True,
            score=1.0,
            evidence=matches[:5],
            details={"match_count": len(matches)},
        )
    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"Text {text!r} not found in any scene node ({len(nodes)} nodes)"],
    )


def tree_changed(
    scene: Optional[Dict[str, Any]],
    *,
    revision_before: int = 0,
    revision_after: int = 0,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether the scene revision advanced (structural change occurred)."""
    if revision_after > revision_before:
        return EvaluationResult(
            passed=True,
            score=1.0,
            evidence=[f"Revision advanced: {revision_before} → {revision_after}"],
            details={"revision_delta": revision_after - revision_before},
        )
    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"No revision change ({revision_before} → {revision_after})"],
    )


def finding_verified(
    scene: Optional[Dict[str, Any]],
    *,
    finding_id: str = "D9-TEST-FINDING",
    before_scene: Optional[Dict[str, Any]] = None,
    require_new: bool = True,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether a finding verification message appears in the scene.

    Looks for the app-posted chat message confirming verification (e.g.
    'Verify D9-TEST-FINDING').
    """
    nodes = _scene_nodes(scene)
    target = finding_id.casefold().strip()
    if not target:
        return EvaluationResult(False, 0.0, ["finding_id must be non-empty"])
    verify_msg = f"verify {target}".casefold()
    before_identities = Counter(
        _node_identity(node)
        for node in _scene_nodes(before_scene).values()
        if (
            verify_msg in str(node.get("name") or "").casefold()
            or (
                target in str(node.get("name") or "").casefold()
                and "verify" in str(node.get("name") or "").casefold()
            )
        )
    )
    after_occurrences: Counter[tuple[str, str, str]] = Counter()

    for nid, node in nodes.items():
        name = str(node.get("name") or "").casefold()
        if not (verify_msg in name or (target in name and "verify" in name)):
            continue
        identity = _node_identity(node)
        after_occurrences[identity] += 1
        if (
            require_new
            and after_occurrences[identity] <= before_identities[identity]
        ):
            continue
        return EvaluationResult(
            passed=True,
            score=1.0,
            evidence=[f"Verification message found: {nid}: {node.get('name')!r}"],
        )
    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"No verification message for {finding_id!r} in scene"],
    )
def multi_control_present(
    scene: Optional[Dict[str, Any]],
    *,
    queries: Optional[List[Dict[str, Any]]] = None,
    before_scene: Optional[Dict[str, Any]] = None,
    require_new: bool = False,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether all queries match at least one control in the scene."""
    if not queries or not isinstance(queries, list):
        return EvaluationResult(
            passed=False,
            score=0.0,
            evidence=["queries must be a non-empty list of query dicts"],
        )

    evidence: List[str] = []
    unmatched: List[str] = []

    for i, q in enumerate(queries):
        sub_res = control_appeared(
            scene,
            query=q,
            require_new=require_new,
            before_scene=before_scene,
        )
        if sub_res.passed:
            evidence.extend(sub_res.evidence)
        else:
            unmatched.append(f"query #{i+1} {q}: {'; '.join(sub_res.evidence)}")

    if not unmatched:
        return EvaluationResult(passed=True, score=1.0, evidence=evidence)

    passed_count = len(queries) - len(unmatched)
    score = max(0.0, passed_count / len(queries))
    return EvaluationResult(
        passed=False,
        score=score,
        evidence=[f"Unmatched {len(unmatched)}/{len(queries)} queries:"] + unmatched + evidence,
    )


def data_grid_populated(
    scene: Optional[Dict[str, Any]],
    *,
    query: Optional[Dict[str, Any]] = None,
    min_children: int = 1,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether a target DataGrid control exists and is populated."""
    if not isinstance(query, dict):
        return EvaluationResult(False, 0.0, ["query must be a dict"])
    if (
        isinstance(min_children, bool)
        or not isinstance(min_children, int)
        or min_children < 1
    ):
        return EvaluationResult(
            False,
            0.0,
            ["min_children must be an integer >= 1 for a populated grid"],
        )

    grid_res = control_appeared(scene, query=query)
    if not grid_res.passed:
        return EvaluationResult(
            passed=False,
            score=0.0,
            evidence=[f"DataGrid matching {query} not found in scene"] + grid_res.evidence,
        )

    nodes = _scene_nodes(scene)
    target_name = str(query.get("name") or "").casefold()
    target_role = str(query.get("role") or "").casefold()

    for nid, node in nodes.items():
        name = str(node.get("name") or "").casefold()
        role = str(node.get("role") or "").casefold()
        if target_name and target_name not in name:
            continue
        if target_role and target_role != role:
            continue

        children = node.get("children", [])
        child_count = len(children) if isinstance(children, list) else 0
        if child_count == 0:
            child_count = sum(1 for other in nodes.values() if other.get("parent_id") == nid)

        if child_count >= min_children:
            return EvaluationResult(
                passed=True,
                score=1.0,
                evidence=[f"DataGrid {nid} ({node.get('name')!r}) found with {child_count} children"],
            )

    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"DataGrid found but has fewer than {min_children} children"],
    )


def selection_verified(
    scene: Optional[Dict[str, Any]],
    *,
    query: Optional[Dict[str, Any]] = None,
    expected_selected: bool = True,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether a target control has the expected selection state."""
    if not isinstance(query, dict):
        return EvaluationResult(False, 0.0, ["query must be a dict"])

    nodes = _scene_nodes(scene)
    target_name = str(query.get("name") or "").casefold()
    target_role = str(query.get("role") or "").casefold()

    for nid, node in nodes.items():
        name = str(node.get("name") or "").casefold()
        role = str(node.get("role") or "").casefold()
        if target_name and target_name not in name:
            continue
        if target_role and target_role != role:
            continue

        states = node.get("states", [])
        if isinstance(states, list):
            is_selected = "selected" in states or node.get("selected") is True
        else:
            is_selected = node.get("selected") is True

        if is_selected == expected_selected:
            return EvaluationResult(
                passed=True,
                score=1.0,
                evidence=[f"Control {nid} selection state {is_selected} matches expected {expected_selected}"],
            )
        return EvaluationResult(
            passed=False,
            score=0.0,
            evidence=[f"Control {nid} selection state {is_selected} != expected {expected_selected}"],
        )

    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"No control matching {query} found in scene"],
    )


def modal_state_resolved(
    scene: Optional[Dict[str, Any]],
    *,
    expected_modal_count: int = 0,
    **kwargs: Any,
) -> EvaluationResult:
    """Check whether modal dialogs have resolved to the expected count (default 0)."""
    if scene is None:
        return EvaluationResult(False, 0.0, ["scene is None"])

    modal_stack = scene.get("modal_stack", [])
    actual_count = len(modal_stack) if isinstance(modal_stack, list) else 0
    if actual_count == expected_modal_count:
        return EvaluationResult(
            passed=True,
            score=1.0,
            evidence=[f"Modal count {actual_count} matches expected {expected_modal_count}"],
        )
    return EvaluationResult(
        passed=False,
        score=0.0,
        evidence=[f"Modal count {actual_count} does not match expected {expected_modal_count} (stack: {modal_stack})"],
    )


# ── Evaluator registry ─────────────────────────────────────────────────

EVALUATORS = {
    "control_appeared": control_appeared,
    "text_present": text_present,
    "tree_changed": tree_changed,
    "finding_verified": finding_verified,
    "multi_control_present": multi_control_present,
    "data_grid_populated": data_grid_populated,
    "selection_verified": selection_verified,
    "modal_state_resolved": modal_state_resolved,
}


def run_evaluator(
    name: str,
    scene: Optional[Dict[str, Any]],
    **kwargs: Any,
) -> EvaluationResult:
    """Dispatch to a named evaluator with keyword arguments."""
    if name not in EVALUATORS:
        raise ValueError(
            f"unknown evaluator {name!r}; available: {sorted(EVALUATORS.keys())}"
        )
    return EVALUATORS[name](scene, **kwargs)
