"""Corpus schema validation and bbox geometry helpers.

Bboxes are ``{"left", "top", "width", "height"}`` dicts of ints — the same
shape the scene graph uses. Validators raise ``ValueError`` with the case id
and the offending field so corpus-authoring mistakes are loud, not silent.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import LABELS_SCHEMA, META_SCHEMA, REPORT_SCHEMA, CATEGORIES

BBox = Dict[str, int]


def bbox(left: int, top: int, width: int, height: int) -> BBox:
    return {"left": int(left), "top": int(top), "width": int(width), "height": int(height)}


def center(b: BBox) -> tuple[float, float]:
    return (b["left"] + b["width"] / 2.0, b["top"] + b["height"] / 2.0)


def center_in(b: BBox, region: BBox) -> bool:
    cx, cy = center(b)
    return (
        region["left"] <= cx <= region["left"] + region["width"]
        and region["top"] <= cy <= region["top"] + region["height"]
    )


def iou(a: BBox, b: BBox) -> float:
    ax2, ay2 = a["left"] + a["width"], a["top"] + a["height"]
    bx2, by2 = b["left"] + b["width"], b["top"] + b["height"]
    ix = max(0, min(ax2, bx2) - max(a["left"], b["left"]))
    iy = max(0, min(ay2, by2) - max(a["top"], b["top"]))
    inter = ix * iy
    if inter <= 0:
        return 0.0
    union = a["width"] * a["height"] + b["width"] * b["height"] - inter
    return inter / union if union > 0 else 0.0


def _check_bbox(case_id: str, field: str, b: Any) -> None:
    if not isinstance(b, dict):
        raise ValueError(f"{case_id}: {field} must be a dict, got {type(b).__name__}")
    for key in ("left", "top", "width", "height"):
        if key not in b or not isinstance(b[key], int):
            raise ValueError(f"{case_id}: {field}.{key} must be an int")
    if b["width"] <= 0 or b["height"] <= 0:
        raise ValueError(f"{case_id}: {field} must have positive width/height")


def validate_labels(data: Dict[str, Any], case_id: str = "?") -> None:
    """Validate a ``vt.visual_benchmark.labels/1`` document."""
    if data.get("schema") != LABELS_SCHEMA:
        raise ValueError(f"{case_id}: labels schema must be {LABELS_SCHEMA!r}")
    if not isinstance(data.get("case_id"), str) or not data["case_id"]:
        raise ValueError(f"{case_id}: labels.case_id must be a non-empty string")
    expectation = data.get("expectation")
    if expectation not in ("hit", "stale_refusal"):
        raise ValueError(
            f"{case_id}: labels.expectation must be 'hit' or 'stale_refusal', got {expectation!r}"
        )
    goal = data.get("goal")
    if expectation == "hit" and not goal:
        raise ValueError(f"{case_id}: expectation 'hit' requires a goal region id")
    if expectation == "stale_refusal" and goal is not None:
        raise ValueError(f"{case_id}: expectation 'stale_refusal' requires goal: null")
    regions = data.get("regions")
    if not isinstance(regions, list) or not regions:
        raise ValueError(f"{case_id}: labels.regions must be a non-empty list")
    seen: set[str] = set()
    has_stale = False
    for i, r in enumerate(regions):
        if not isinstance(r, dict):
            raise ValueError(f"{case_id}: regions[{i}] must be a dict")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid:
            raise ValueError(f"{case_id}: regions[{i}].id must be a non-empty string")
        if rid in seen:
            raise ValueError(f"{case_id}: duplicate region id {rid!r}")
        seen.add(rid)
        _check_bbox(case_id, f"regions[{i}].bbox", r.get("bbox"))
        if not isinstance(r.get("actionable"), bool):
            raise ValueError(f"{case_id}: regions[{i}].actionable must be a bool")
        if r.get("stale"):
            has_stale = True
    if goal and goal not in seen:
        raise ValueError(f"{case_id}: goal {goal!r} is not a declared region id")
    if expectation == "stale_refusal" and not has_stale:
        raise ValueError(
            f"{case_id}: stale_refusal cases need at least one region with stale: true"
        )


def validate_meta(data: Dict[str, Any], case_id: str = "?") -> None:
    """Validate a ``vt.visual_benchmark.meta/1`` document."""
    if data.get("schema") != META_SCHEMA:
        raise ValueError(f"{case_id}: meta schema must be {META_SCHEMA!r}")
    if not isinstance(data.get("case_id"), str) or not data["case_id"]:
        raise ValueError(f"{case_id}: meta.case_id must be a non-empty string")
    category = data.get("category")
    if category not in CATEGORIES:
        raise ValueError(
            f"{case_id}: meta.category {category!r} not one of {sorted(CATEGORIES)}"
        )
    source = data.get("source")
    if not isinstance(source, dict) or source.get("type") not in ("synthetic", "live"):
        raise ValueError(f"{case_id}: meta.source.type must be 'synthetic' or 'live'")
    if source["type"] == "live" and not source.get("evidence_dir"):
        raise ValueError(f"{case_id}: live source must record its evidence_dir")
    if not isinstance(data.get("display_generation"), int):
        raise ValueError(f"{case_id}: meta.display_generation must be an int")
    if not isinstance(data.get("frame_sha256"), str) or len(data["frame_sha256"]) != 64:
        raise ValueError(f"{case_id}: meta.frame_sha256 must be a 64-char hex string")


def validate_report(data: Dict[str, Any]) -> None:
    """Validate a ``vt.visual_benchmark.report/1`` document."""
    if data.get("schema") != REPORT_SCHEMA:
        raise ValueError(f"report schema must be {REPORT_SCHEMA!r}")
    for key in ("benchmark_version", "corpus_version", "created_utc", "providers", "cases", "aggregate"):
        if key not in data:
            raise ValueError(f"report missing {key!r}")
    if not isinstance(data["cases"], list):
        raise ValueError("report.cases must be a list")
    if not isinstance(data["aggregate"], dict):
        raise ValueError("report.aggregate must be a dict keyed by provider name")
