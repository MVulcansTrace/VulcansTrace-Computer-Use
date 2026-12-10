"""Geometric glyph labeling.

The contours provider deliberately emits *unlabeled* regions (
candidates for fusion, never intent-selectable).  This module is the
vocabulary layer for that tier: a conservative classical-CV shape
classifier that labels small contour regions with the glyph they depict
(``play``, ``star``, ``gear``, ``trash``, ``folder``, ``search``,
``ellipse``, ``rect``, ``polygon``).  It is the deterministic answer to
the frozen tagged-population misses that lack any vocabulary source —
shape-glyph tools and icon-only toolbars, including muted/low-contrast
themes where template matching has no registered entry and OCR has no
text.

Pipeline per candidate region: crop → upscale-normalize → Otsu stroke
mask (polarity from the border, so light/dark/muted themes classify
identically) → largest contour → structural features (vertex count at two
approximation epsilons, extent, solidity, aspect) → an ordered,
abstain-first rule table.  The classifier reads only frame pixels —
never corpus labels — and the features are scale- and theme-invariant.

Guards (each pinned by tests):

* **Glyph-sized regions only** (10–64 px edges): icons and tool glyphs
  are small; canvas art and button chrome are not.  Keeps decoration out
  of the vocabulary.
* **Contours-sourced, unlabeled proposals only.**  Proposals that already
  carry vocabulary (template/OCR/composite) are never relabeled.
* **Duplicate-label suppression.**  A glyph label that already names a
  containing labeled proposal adds no information — it would tie on
  label specificity and force an ambiguity refusal (the anti-guess rule).
  Such labels are suppressed.
* **Abstain on any rule miss.**  Better a no-target than a wrong-target;
  an abstention leaves the proposal exactly as found.

The pass adds no proposals and reorders none — the blind lens is
untouched; only the intent lens sees new vocabulary.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, List, Optional, Sequence

from .contracts import ProposalSource, RegionProposal

#: Glyph candidate window (px on region edges): icons/tool glyphs live
#: here; canvas art and button chrome do not.
GLYPH_MIN_EDGE = 10
GLYPH_MAX_EDGE = 64

#: provider_id stamped on glyph-labeled proposals (a fusion product, not
#: a provider — mirrors ``fusion:anchor_composite``).
GLYPH_PROVIDER_ID = "fusion:glyph_labeler"

#: Context padding (px) around the proposal region when cropping for
#: classification.  Contour bounds clip anti-aliased stroke edges; a few
#: pixels of margin keep the stroke mask faithful.  Classification only —
#: the proposal region itself is never widened.
CROP_PAD = 3

#: Long-edge normalization for feature stability across scales.
_NORM_EDGE = 96.0


def _glyph_mask(crop_bgr: Any) -> Any:
    """Stroke mask for one tight glyph crop, or None.

    Otsu binarization with polarity from the crop border (the border is
    background by construction — contour regions bound the glyph).  The
    fill-ratio check guards degenerate polarity flips on near-balanced
    crops.
    """
    import cv2
    import numpy as np

    if crop_bgr is None or crop_bgr.size == 0:
        return None
    h, w = crop_bgr.shape[:2]
    scale = _NORM_EDGE / max(h, w)
    up = cv2.resize(crop_bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    gray = cv2.cvtColor(up, cv2.COLOR_BGR2GRAY)
    blur = cv2.GaussianBlur(gray, (3, 3), 0)
    _, mask = cv2.threshold(blur, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    border = np.concatenate([mask[0, :], mask[-1, :], mask[:, 0], mask[:, -1]])
    if border.mean() < 128:
        mask = 255 - mask
    if (mask > 0).mean() > 0.5:
        mask = 255 - mask
    return mask


def _features(mask: Any) -> Optional[Dict[str, float]]:
    """Structural features of the mask's dominant contour.

    Returns aspect (w/h), extent (area / bbox area), solidity (area /
    convex-hull area), vertex count at 4% perimeter approximation
    (``v4``), and ``defects`` — convexity-defect count at ≥ 8% bbox-
    diagonal depth, the stroke-thickness-invariant key that separates
    the concave classes (star 5, gear 8, trash/search 2, folder 1).
    None when no usable contour exists.
    """
    import cv2

    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None
    main = max(contours, key=cv2.contourArea)
    area = cv2.contourArea(main)
    if area < 40:
        return None
    perimeter = cv2.arcLength(main, True)
    _, _, w, h = cv2.boundingRect(main)
    hull = cv2.convexHull(main)
    hull_area = cv2.contourArea(hull)
    hull_idx = cv2.convexHull(main, returnPoints=False)
    defects = 0
    if len(hull_idx) >= 4:
        found = cv2.convexityDefects(main, hull_idx)
        if found is not None:
            diag = (w * w + h * h) ** 0.5
            defects = sum(1 for d in found[:, 0] if d[3] / 256.0 > 0.08 * diag)
    return {
        "aspect": w / h,
        "extent": area / (w * h),
        "solidity": area / hull_area if hull_area else 0.0,
        "v4": len(cv2.approxPolyDP(main, 0.04 * perimeter, True)),
        "defects": defects,
    }


def classify_glyph_crop(crop_bgr: Any) -> Optional[str]:
    """Classify one tight glyph crop, or abstain (None).

    Ordered rules keyed on convexity-defect counts — invariant to stroke
    thickness, unlike raw extent/solidity windows.  Each class owns a
    region of feature space with an abstention gap to its neighbours;
    anything unclaimed returns None.  Order resolves the near
    neighbours: ``trash`` and ``search`` share two defects but aspect
    separates them; ``play``/``rect`` share low vertex counts but extent
    separates them.
    """
    f = _features(_glyph_mask(crop_bgr))
    if f is None:
        return None
    a, e, s = f["aspect"], f["extent"], f["solidity"]
    v4, d = f["v4"], f["defects"]
    if d == 0 and v4 <= 4 and 0.45 <= e <= 0.65 and s >= 0.92:
        return "play"
    if d == 0 and v4 == 4 and e >= 0.85:
        return "rect"
    if a >= 1.6 and d == 2 and 0.45 <= e <= 0.75:
        return "trash"
    if d == 1 and e >= 0.70 and s >= 0.88:
        return "folder"
    if d == 0 and v4 == 5 and s >= 0.90 and e <= 0.72:
        return "polygon"
    if d == 0 and v4 >= 6 and s >= 0.955 and 0.68 <= e <= 0.85:
        return "ellipse"
    if d >= 7:
        return "gear"
    if 4 <= d <= 6:
        return "star"
    if d == 2 and 0.85 <= a <= 1.25 and 0.30 <= e <= 0.55:
        return "search"
    return None


def _center(region: Dict[str, int]) -> tuple:
    return (region["left"] + region["width"] / 2, region["top"] + region["height"] / 2)


def _contains(outer: Dict[str, int], point: tuple) -> bool:
    return (
        outer["left"] <= point[0] <= outer["left"] + outer["width"]
        and outer["top"] <= point[1] <= outer["top"] + outer["height"]
    )


def _label_words(label: str) -> set:
    import re

    return set(re.findall(r"[a-z0-9]+", label.lower()))


def _duplicates_containing_label(
    label: str, proposal: RegionProposal, proposals: Sequence[RegionProposal]
) -> bool:
    """True when another proposal already carries this word and contains
    the candidate's center — the vocabulary is already grounded there."""
    center = _center(proposal.region)
    for other in proposals:
        if other is proposal or not other.label:
            continue
        if label in _label_words(other.label) and _contains(other.region, center):
            return True
    return False


def label_glyph_regions(
    proposals: Sequence[RegionProposal], frame: Any
) -> List[RegionProposal]:
    """Label unlabeled contour glyph regions in a fused proposal list.

    Pure enrichment: same proposals in the same order, never a new or
    dropped entry — only an accepted glyph label rewrites the proposal
    (``kind="glyph"``, ``provider_id=GLYPH_PROVIDER_ID``, source stays
    ``contours`` so downstream admission lists are unchanged).
    """
    if frame is None or not hasattr(frame, "shape"):
        return list(proposals)
    frame_h, frame_w = frame.shape[:2]
    out: List[RegionProposal] = []
    for proposal in proposals:
        relabeled = proposal
        if proposal.source == ProposalSource.CONTOURS.value and not proposal.label:
            region = proposal.region
            w, h = region["width"], region["height"]
            if GLYPH_MIN_EDGE <= min(w, h) and max(w, h) <= GLYPH_MAX_EDGE:
                left = max(0, region["left"] - CROP_PAD)
                top = max(0, region["top"] - CROP_PAD)
                right = min(frame_w, region["left"] + w + CROP_PAD)
                bottom = min(frame_h, region["top"] + h + CROP_PAD)
                crop = frame[top:bottom, left:right]
                label = classify_glyph_crop(crop)
                if label is not None and not _duplicates_containing_label(
                    label, proposal, proposals
                ):
                    relabeled = replace(
                        proposal,
                        label=label,
                        kind="glyph",
                        provider_id=GLYPH_PROVIDER_ID,
                    )
        out.append(relabeled)
    return out
