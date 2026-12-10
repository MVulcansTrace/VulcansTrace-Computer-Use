"""Text-anchored composite proposals.

A recurring UI grounding pattern the deterministic provider trio could
not express: a compact graphic (a status dot, a legend swatch, a gauge
dial) named by an *adjacent* text label rather than by text inside it.
OCR reads the label but proposes the label's own region; contours
proposes the graphic but labellessly. Neither alone grounds "the
<name> dot/swatch/dial" — the fused set needs the composite: the anchor
label transferred onto the adjacent graphic it names.

Rules (deliberately conservative; wrong-target is a hard zero):

- **Anchors** are OCR text proposals with non-empty labels.
- **Candidates** are unlabeled contours regions that are compact
  graphics — max edge ≤ 96 px, aspect 0.6..1.67 — so dots, swatches and
  dials qualify while wide button/row backgrounds do not — and that
  overlap no text proposal (a graphic under text is that text's own
  hitbox; compositing it would only create ambiguity ties).
- **Pairing** takes the nearest anchor↔candidate per side: axis gap
  ≤ 24 px with perpendicular overlap ≥ 50 % of the smaller extent —
  same row, or a label directly under/over its dial. One-to-one.
- **Replacement, not addition**: the anchor text proposal is replaced
  by the composite (label kept, region = the graphic, confidence ×0.9,
  kind ``anchored_region``, source ``composite``). Keeping both would
  tie on label specificity and refuse as ambiguous — the anti-guess
  rule — everywhere the text itself already matches.

Empirical blast radius on the frozen corpus (34 cases): exactly the
three tagged spatial-grounding misses convert to hits
(``syn_canvas_legend_swatch``, ``syn_missing_peers_dial_cluster``,
``syn_missing_peers_status_rows``); no other case's intent outcome
moves; wrong-target stays zero.
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

from .contracts import ProposalSource, RegionProposal

#: Compact-graphic ceiling on the longer edge (px).
MAX_EDGE = 96
#: Compact-graphic aspect window (width/height).
ASPECT_LO, ASPECT_HI = 0.6, 1.67
#: Maximum empty gap between an anchor text box and its graphic (px).
MAX_GAP = 24
#: Minimum perpendicular overlap, as a fraction of the smaller extent.
PERP_MIN = 0.5
#: A candidate overlapping any text proposal more than this is that
#: text's own hitbox, not an adjacent named graphic.
TEXT_OVERLAP_MAX = 0.1
#: Composite confidence multiplier vs the anchor (never outranks it).
CONFIDENCE_FACTOR = 0.9

#: provider_id for fused composites (not a provider — a fusion product).
COMPOSITE_PROVIDER_ID = "fusion:anchor_composite"


def _iou(a: Dict[str, int], b: Dict[str, int]) -> float:
    ax1, ay1 = a["left"] + a["width"], a["top"] + a["height"]
    bx1, by1 = b["left"] + b["width"], b["top"] + b["height"]
    ix = min(ax1, bx1) - max(a["left"], b["left"])
    iy = min(ay1, by1) - max(a["top"], b["top"])
    if ix <= 0 or iy <= 0:
        return 0.0
    inter = ix * iy
    union = a["width"] * a["height"] + b["width"] * b["height"] - inter
    return inter / union if union > 0 else 0.0


def _axis_gap(a: Dict[str, int], b: Dict[str, int]) -> Tuple[float, str] | None:
    """(gap, axis) between two boxes on the axis they adjoin, or None.

    None means the boxes are diagonal (or overlapping) — adjacent means
    adjoining along exactly one axis.
    """
    ax1, ay1 = a["left"] + a["width"], a["top"] + a["height"]
    bx1, by1 = b["left"] + b["width"], b["top"] + b["height"]
    gx = max(b["left"] - ax1, a["left"] - bx1)
    gy = max(b["top"] - ay1, a["top"] - by1)
    if gx > 0 and gy > 0:
        return None
    return (gx, "x") if gx > gy else (gy, "y")


def _perp_overlap(a: Dict[str, int], b: Dict[str, int], axis: str) -> float:
    """Overlap fraction along the perpendicular axis (min extent = 1.0)."""
    if axis == "x":
        a0, a1 = a["top"], a["top"] + a["height"]
        b0, b1 = b["top"], b["top"] + b["height"]
    else:
        a0, a1 = a["left"], a["left"] + a["width"]
        b0, b1 = b["left"], b["left"] + b["width"]
    ov = min(a1, b1) - max(a0, b0)
    return ov / max(1, min(a1 - a0, b1 - b0))


def _is_compact_graphic(region: Dict[str, int]) -> bool:
    w, h = region["width"], region["height"]
    if w <= 0 or h <= 0 or max(w, h) > MAX_EDGE:
        return False
    return ASPECT_LO <= w / h <= ASPECT_HI


def anchor_adjacent_graphics(
    proposals: Sequence[RegionProposal],
) -> List[RegionProposal]:
    """Apply the text-anchored composite pass to a deduped fused list.

    Returns a new list; the input is never mutated. Anchors chosen for
    compositing are replaced in place (list position preserved — the
    fused order consumers see, including the blind top-1 lens, changes
    only where grounding actually moved onto the graphic).
    """
    indexed = list(enumerate(proposals))
    anchors = [
        (i, p)
        for i, p in indexed
        if p.kind == "text" and p.source == ProposalSource.OCR.value and p.label.strip()
    ]
    if not anchors:
        return list(proposals)
    text_regions = [p.region for _, p in anchors]
    candidates: List[Tuple[int, RegionProposal]] = []
    for i, p in indexed:
        if p.source != ProposalSource.CONTOURS.value or p.label.strip():
            continue
        if not _is_compact_graphic(p.region):
            continue
        if any(_iou(p.region, tr) > TEXT_OVERLAP_MAX for tr in text_regions):
            continue
        candidates.append((i, p))
    if not candidates:
        return list(proposals)

    pairs = []
    for ai, anchor in anchors:
        for ci, cand in candidates:
            gap_axis = _axis_gap(anchor.region, cand.region)
            if gap_axis is None:
                continue
            gap, axis = gap_axis
            if gap > MAX_GAP:
                continue
            if _perp_overlap(anchor.region, cand.region, axis) < PERP_MIN:
                continue
            pairs.append((gap, ai, ci, anchor, cand))
    # Deterministic nearest-first greedy one-to-one pairing.
    pairs.sort(key=lambda t: (t[0], t[1], t[2]))
    used_anchors: set = set()
    used_candidates: set = set()
    composites: Dict[int, RegionProposal] = {}
    for gap, ai, ci, anchor, cand in pairs:
        if ai in used_anchors or ci in used_candidates:
            continue
        used_anchors.add(ai)
        used_candidates.add(ci)
        composites[ai] = RegionProposal(
            region=dict(cand.region),
            source=ProposalSource.COMPOSITE.value,
            provider_id=COMPOSITE_PROVIDER_ID,
            frame_sha256=anchor.frame_sha256,
            display_generation=anchor.display_generation,
            label=anchor.label,
            kind="anchored_region",
            confidence=round(anchor.confidence * CONFIDENCE_FACTOR, 6),
        )
    if not composites:
        return list(proposals)
    return [composites.get(i, p) for i, p in indexed]
