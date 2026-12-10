"""Text-anchored composite proposals — unit tests.

The guarded rules are the contract: only compact graphics that overlap no
text, only near-axis adjacency with real perpendicular alignment, one-to-
one nearest pairing, replacement (never addition) so label ties cannot
manufacture ambiguity refusals.
"""

from __future__ import annotations

from typing import Any, List

import pytest

from src.vision.composite import anchor_adjacent_graphics
from src.vision.contracts import (
    RegionProposal,
    collect_proposals,
)

SHA = "a" * 64


def _text(left: int, top: int, width: int, height: int, label: str, conf: float = 0.8,
          sha: str = SHA, generation: int = 7):
    return RegionProposal(
        region={"left": left, "top": top, "width": width, "height": height},
        source="ocr",
        provider_id="ocr_lines",
        frame_sha256=sha,
        display_generation=generation,
        label=label,
        kind="text",
        confidence=conf,
    )


def _graphic(left: int, top: int, width: int, height: int, conf: float = 0.6,
             generation: int = 7):
    return RegionProposal(
        region={"left": left, "top": top, "width": width, "height": height},
        source="contours",
        provider_id="contours_cv2",
        frame_sha256=SHA,
        display_generation=generation,
        label="",
        kind="region",
        confidence=conf,
    )


def _labels_only(proposals) -> List[str]:
    return [p.label for p in proposals]


class TestAnchoring:
    def test_label_beside_compact_graphic_becomes_composite(self):
        out = anchor_adjacent_graphics([
            _text(84, 104, 90, 24, "High"),        # legend label
            _graphic(40, 100, 28, 28),             # its swatch
        ])
        assert len(out) == 2
        composite = out[0]
        assert composite.source == "composite"
        assert composite.kind == "anchored_region"
        assert composite.label == "High"
        assert composite.region == {"left": 40, "top": 100, "width": 28, "height": 28}
        assert composite.confidence == pytest.approx(0.8 * 0.9)
        assert composite.frame_sha256 == SHA
        assert composite.display_generation == 7

    def test_label_below_large_dial_becomes_composite(self):
        out = anchor_adjacent_graphics([
            _graphic(346, 66, 88, 88),             # dial
            _text(360, 166, 60, 24, "DISK"),       # its label underneath
        ])
        assert out[1].source == "composite"
        assert out[1].region["top"] == 66

    def test_graphic_under_text_is_that_texts_hitbox(self):
        # The contours box overlaps the text itself (a button background).
        proposals = [_text(20, 20, 96, 36, "Save"), _graphic(22, 22, 92, 32)]
        out = anchor_adjacent_graphics(proposals)
        assert _labels_only(out) == _labels_only(proposals)
        assert all(p.source != "composite" for p in out)

    def test_wide_region_is_not_a_compact_graphic(self):
        proposals = [_text(20, 20, 60, 20, "row"), _graphic(120, 8, 200, 44)]
        out = anchor_adjacent_graphics(proposals)
        assert all(p.source != "composite" for p in out)

    def test_distant_graphic_is_not_anchored(self):
        proposals = [_text(20, 20, 60, 20, "far"), _graphic(400, 20, 28, 28)]
        out = anchor_adjacent_graphics(proposals)
        assert all(p.source != "composite" for p in out)

    def test_diagonal_neighbor_is_not_adjacent(self):
        proposals = [_text(20, 20, 60, 20, "diag"), _graphic(140, 140, 28, 28)]
        out = anchor_adjacent_graphics(proposals)
        assert all(p.source != "composite" for p in out)

    def test_misaligned_perpendicular_is_not_adjacent(self):
        # Same rows, but the graphic only grazes the text's vertical band.
        proposals = [_text(20, 20, 60, 20, "graze"), _graphic(100, 34, 16, 16)]
        out = anchor_adjacent_graphics(proposals)
        assert all(p.source != "composite" for p in out)

    def test_nearest_anchor_wins_one_to_one(self):
        proposals = [
            _text(20, 20, 60, 20, "near", conf=0.9),
            _text(200, 20, 60, 20, "far", conf=0.9),
            _graphic(100, 16, 28, 28),
        ]
        out = anchor_adjacent_graphics(proposals)
        composites = [p for p in out if p.source == "composite"]
        assert len(composites) == 1
        assert composites[0].label == "near"
    def test_input_not_mutated(self):
        proposals = [_text(84, 104, 90, 24, "High"), _graphic(40, 100, 28, 28)]
        anchor_adjacent_graphics(proposals)
        assert proposals[0].source == "ocr"
        assert proposals[1].source == "contours"


class _StubOcr:
    source = "ocr"
    provider_id = "ocr_lines"

    def propose(self, frame: Any, display_generation: int = 0):
        return [
            _text(84, 104, 90, 24, "High", generation=display_generation)
        ]



class _StubContours:
    source = "contours"
    provider_id = "contours_cv2"

    def propose(self, frame: Any, display_generation: int = 0):
        return [_graphic(40, 100, 28, 28, generation=display_generation)]


class TestFusionIntegration:
    def test_collect_proposals_applies_composite_tail(self):
        proposal_set = collect_proposals(
            frame=object(),
            providers=[_StubContours(), _StubOcr()],
            frame_sha256=SHA,
            display_generation=3,
        )
        sources = [p.source for p in proposal_set.proposals]
        assert "composite" in sources
        composite = next(p for p in proposal_set.proposals if p.source == "composite")
        assert composite.label == "High"
        assert "ocr" not in sources  # replaced, not added
