"""Deterministic proposal providers.

Three ``RegionProposalProvider`` implementations:

* ``TemplateRegistryProvider`` — registered templates (``templates.py``),
  matching reused unchanged from ``src/vision/template.py``.  Emits *all*
  matches per entry (``find_all_templates``); near-duplicate disambiguation
  is the consumer's job (SOM numbering / intent selection), not the
  matcher's.
* ``OcrLinesProvider`` — one proposal per OCR text line, adapted over
  ``src/vision/ocr.py::list_text`` with zero behavior change.
* ``ContoursProvider`` — classical cv2 edge contours for icon-only/canvas
  regions.  Deliberately conservative (tight size/aspect/extent filters):
  better a no-target than a wrong-target.  Proposals are
  unlabeled — they are candidates for fusion, never intent-selectable.

Heavy imports (cv2/numpy/rapidocr) stay inside ``propose`` so importing this
module is cheap and safe anywhere.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .contracts import ProposalSource, RegionProposal, hash_frame
from .templates import TemplateRegistry


def _clamp01(v: float) -> float:
    return max(0.0, min(1.0, float(v)))


def proposal_to_match(proposal: RegionProposal) -> Dict[str, Any]:
    """Translate a proposal back to the legacy template-match dict shape.

    Exact inverse of the ``find_template`` return contract (left/top/right/
    bottom/width/height/center_x/center_y/confidence) so the ``--visual``
    shim is byte-compatible with the pre-registry path.
    """
    r = proposal.region
    return {
        "left": r["left"],
        "top": r["top"],
        "right": r["left"] + r["width"],
        "bottom": r["top"] + r["height"],
        "width": r["width"],
        "height": r["height"],
        "center_x": r["left"] + r["width"] // 2,
        "center_y": r["top"] + r["height"] // 2,
        "confidence": proposal.confidence,
    }


class TemplateRegistryProvider:
    """Proposals from a :class:`TemplateRegistry` (source ``template``)."""

    source = ProposalSource.TEMPLATE.value
    provider_id = "template_registry"

    def __init__(
        self,
        registry: TemplateRegistry,
        *,
        confidence: float = 0.8,
        region: Optional[Dict[str, int]] = None,
        multiscale: bool = False,
        match_all: bool = True,
        scope: Optional[str] = None,
        max_results: int = 50,
        verify: bool = True,
    ):
        if multiscale and match_all:
            raise ValueError(
                "multiscale is single-best only (find_template_multiscale); "
                "use match_all=False"
            )
        self._registry = registry
        self._confidence = confidence
        self._region = region
        self._multiscale = multiscale
        self._match_all = match_all
        self._scope = scope
        self._max_results = max_results
        if verify:
            registry.verify()

    def propose(self, frame: Any, *, display_generation: int) -> List[RegionProposal]:
        from .template import (
            find_all_templates,
            find_template,
            find_template_multiscale,
        )

        sha = hash_frame(frame)
        out: List[RegionProposal] = []
        for entry in self._registry.entries(scope=self._scope):
            template = entry.load()
            if self._match_all:
                matches = find_all_templates(
                    template,
                    frame,
                    confidence=self._confidence,
                    region=self._region,
                    max_results=self._max_results,
                )
            elif self._multiscale:
                m = find_template_multiscale(
                    template, frame, confidence=self._confidence, region=self._region
                )
                matches = [m] if m else []
            else:
                m = find_template(
                    template, frame, confidence=self._confidence, region=self._region
                )
                matches = [m] if m else []
            for m in matches:
                out.append(
                    RegionProposal(
                        region={
                            "left": int(m["left"]),
                            "top": int(m["top"]),
                            "width": int(m["width"]),
                            "height": int(m["height"]),
                        },
                        source=self.source,
                        provider_id=self.provider_id,
                        frame_sha256=sha,
                        display_generation=display_generation,
                        label=entry.name,
                        kind="template",
                        confidence=_clamp01(m["confidence"]),
                    )
                )
        return out


def ocr_line_to_proposal(
    line: Dict[str, Any], *, frame_sha256: str, display_generation: int
) -> RegionProposal:
    """Map one ``list_text`` line to a proposal (single mapping point).

    Used by :class:`OcrLinesProvider` and by the observe pipeline, which
    reuses the OCR lines it already computed instead of running inference
    twice.
    """
    return RegionProposal(
        region={
            "left": int(line["left"]),
            "top": int(line["top"]),
            "width": int(line["width"]),
            "height": int(line["height"]),
        },
        source=ProposalSource.OCR.value,
        provider_id=OcrLinesProvider.provider_id,
        frame_sha256=frame_sha256,
        display_generation=display_generation,
        label=str(line.get("text") or ""),
        kind="text",
        confidence=_clamp01(line.get("confidence", 0.0)),
    )


class OcrLinesProvider:
    """One proposal per OCR text line (source ``ocr``).

    Pure adapter over ``src/vision/ocr.py::list_text`` — same call, same
    confidence floor, no behavior change to the OCR path.
    """

    source = ProposalSource.OCR.value
    provider_id = "ocr_lines"

    def __init__(self, min_confidence: float = 0.5):
        self._min_confidence = min_confidence

    def propose(self, frame: Any, *, display_generation: int) -> List[RegionProposal]:
        from .ocr import list_text

        sha = hash_frame(frame)
        return [
            ocr_line_to_proposal(
                line, frame_sha256=sha, display_generation=display_generation
            )
            for line in list_text(frame, min_confidence=self._min_confidence)
        ]


class ContoursProvider:
    """Classical cv2 contour proposals for icon/canvas regions.

    Conservative by construction: tight size, aspect, and
    extent filters; deterministic Canny + morphology pipeline; confidence
    is the contour's bbox fill (``extent``), a pure geometry function.
    Proposals carry no label — an intent-driven consumer can never select
    them directly; they exist so fusion can ground regions that
    have no text and no registered template.
    """

    source = ProposalSource.CONTOURS.value
    provider_id = "contours_cv2"

    def __init__(
        self,
        *,
        min_side: int = 12,
        max_side_ratio: float = 0.5,
        min_area_ratio: float = 2e-4,
        max_area_ratio: float = 0.2,
        min_aspect: float = 0.2,
        max_aspect: float = 5.0,
        min_extent: float = 0.3,
        max_proposals: int = 50,
    ):
        self._min_side = min_side
        self._max_side_ratio = max_side_ratio
        self._min_area_ratio = min_area_ratio
        self._max_area_ratio = max_area_ratio
        self._min_aspect = min_aspect
        self._max_aspect = max_aspect
        self._min_extent = min_extent
        self._max_proposals = max_proposals

    def propose(self, frame: Any, *, display_generation: int) -> List[RegionProposal]:
        import cv2
        import numpy as np

        sha = hash_frame(frame)
        h, w = frame.shape[:2]
        frame_area = float(w * h)

        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        blur = cv2.GaussianBlur(gray, (3, 3), 0)
        edges = cv2.Canny(blur, 50, 150)
        closed = cv2.morphologyEx(edges, cv2.MORPH_CLOSE, np.ones((3, 3), np.uint8))
        contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

        candidates = []
        for c in contours:
            x, y, cw, ch = cv2.boundingRect(c)
            if cw < self._min_side or ch < self._min_side:
                continue
            if cw > self._max_side_ratio * w or ch > self._max_side_ratio * h:
                continue
            bbox_area = float(cw * ch)
            if not (self._min_area_ratio * frame_area <= bbox_area <= self._max_area_ratio * frame_area):
                continue
            aspect = cw / ch
            if not (self._min_aspect <= aspect <= self._max_aspect):
                continue
            extent = float(cv2.contourArea(c)) / bbox_area
            if extent < self._min_extent:
                continue
            candidates.append(
                (x, y, cw, ch, round(extent, 6))
            )

        # Deterministic order: fill desc, then reading order.
        candidates.sort(key=lambda c: (-c[4], c[1], c[0]))
        return [
            RegionProposal(
                region={"left": x, "top": y, "width": cw, "height": ch},
                source=self.source,
                provider_id=self.provider_id,
                frame_sha256=sha,
                display_generation=display_generation,
                label="",
                kind="region",
                confidence=_clamp01(extent),
            )
            for x, y, cw, ch, extent in candidates[: self._max_proposals]
        ]
