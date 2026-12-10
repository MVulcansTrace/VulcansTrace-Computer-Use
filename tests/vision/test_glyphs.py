"""Geometric glyph labeling — unit tests.

The guarded rules are the contract: only glyph-sized unlabeled contour
proposals are labeled, the classifier abstains on feature misses, a label
already grounded by a containing proposal is suppressed (never an
ambiguity-tie factory), and the pass adds/drops/reorders nothing.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

import pytest

cv2 = pytest.importorskip("cv2")
np = pytest.importorskip("numpy")

from src.vision.contracts import RegionProposal
from src.vision.glyphs import (
    GLYPH_PROVIDER_ID,
    classify_glyph_crop,
    label_glyph_regions,
)

SHA = "b" * 64


def _draw(kind: str, img: Any, cx: int, cy: int, r: int, color: int, thickness: int = 2) -> None:
    """Independent glyph renderer for tests (not the corpus generator)."""
    if kind == "rect":
        cv2.rectangle(img, (cx - r, cy - 2 * r // 3), (cx + r, cy + 2 * r // 3), color, thickness)
    elif kind == "ellipse":
        cv2.ellipse(img, (cx, cy), (r, 2 * r // 3), 0, 0, 360, color, thickness)
    elif kind == "polygon":
        pts = []
        for k in range(5):
            a = -np.pi / 2 + k * 2 * np.pi / 5
            pts.append([int(cx + r * np.cos(a)), int(cy + r * np.sin(a))])
        cv2.polylines(img, [np.array(pts, np.int32)], True, color, thickness)
    elif kind == "play":
        pts = np.array([[cx - r // 2, cy - r], [cx - r // 2, cy + r], [cx + r, cy]], np.int32)
        cv2.polylines(img, [pts], True, color, thickness)
    elif kind == "star":
        pts = []
        for k in range(10):
            rr = r if k % 2 == 0 else int(r * 0.45)
            a = -np.pi / 2 + k * np.pi / 5
            pts.append([int(cx + rr * np.cos(a)), int(cy + rr * np.sin(a))])
        cv2.polylines(img, [np.array(pts, np.int32)], True, color, thickness)
    elif kind == "gear":
        cv2.circle(img, (cx, cy), r // 2, color, thickness)
        for k in range(8):
            a = k * np.pi / 4
            cv2.line(
                img,
                (int(cx + r // 2 * np.cos(a)), int(cy + r // 2 * np.sin(a))),
                (int(cx + r * np.cos(a)), int(cy + r * np.sin(a))),
                color,
                thickness,
            )
    elif kind == "folder":
        cv2.rectangle(img, (cx - r, cy - r // 2), (cx + r, cy + r // 2), color, thickness)
        cv2.line(img, (cx - r, cy - r // 2), (cx - r // 3, cy - r), color, thickness)
        cv2.line(img, (cx - r // 3, cy - r), (cx, cy - r // 2), color, thickness)
    elif kind == "trash":
        cv2.rectangle(img, (cx - r // 2, cy - r // 2), (cx + r // 2, cy + r // 2), color, thickness)
        cv2.line(img, (cx - r, cy - r // 2), (cx + r, cy - r // 2), color, thickness)
    elif kind == "search":
        cv2.circle(img, (cx - r // 4, cy - r // 4), r // 2, color, thickness)
        cv2.line(img, (cx + r // 8, cy + r // 8), (cx + r, cy + r), color, thickness)
    else:  # pragma: no cover - test helper guard
        raise ValueError(kind)


def _scene(kind: str, *, theme: str = "light", cell: int = 48) -> Any:
    """One glyph centered on a themed background cell.

    Proportions mirror real toolbar icons: glyph radius ~1/3 of the cell,
    3 px strokes — the band the contours tier actually emits.
    """
    bg, fg = {
        "light": ((250, 250, 250), (60, 62, 68)),
        "dark": ((24, 26, 32), (170, 175, 186)),
        "muted": ((140, 142, 148), (108, 110, 116)),
    }[theme]
    img = np.full((cell * 3, cell * 3, 3), bg, np.uint8)
    _draw(kind, img, cell * 3 // 2, cell * 3 // 2, cell // 3, fg, thickness=3)
    return img


def _contour(region: Dict[str, int], *, label: str = "", conf: float = 0.6) -> RegionProposal:
    return RegionProposal(
        region=region,
        source="contours",
        provider_id="contours_cv2",
        frame_sha256=SHA,
        display_generation=3,
        label=label,
        kind="region",
        confidence=conf,
    )


def _template(region: Dict[str, int], label: str, conf: float = 0.95) -> RegionProposal:
    return RegionProposal(
        region=region,
        source="template",
        provider_id="template_registry",
        frame_sha256=SHA,
        display_generation=3,
        label=label,
        kind="template",
        confidence=conf,
    )


ALL_GLYPHS = ("play", "star", "gear", "trash", "folder", "search", "ellipse", "rect", "polygon")


class TestClassifyGlyphCrop:
    @pytest.mark.parametrize("kind", ALL_GLYPHS)
    def test_each_glyph_classifies(self, kind: str) -> None:
        assert classify_glyph_crop(_scene(kind)) == kind

    @pytest.mark.parametrize("theme", ("light", "dark", "muted"))
    def test_theme_invariance(self, theme: str) -> None:
        for kind in ("play", "gear", "trash"):
            assert classify_glyph_crop(_scene(kind, theme=theme)) == kind

    @pytest.mark.parametrize("cell", (36, 48, 64))
    def test_scale_invariance(self, cell: int) -> None:
        for kind in ("star", "search", "ellipse"):
            assert classify_glyph_crop(_scene(kind, cell=cell)) == kind

    def test_abstains_on_irregular_scribble(self) -> None:
        # Open wavy scribble: no closed geometry, extent far below any rule.
        img = np.full((144, 144, 3), (250, 250, 250), np.uint8)
        pts = np.array(
            [[20, 72], [45, 30], [72, 100], [99, 44], [124, 84]], np.int32
        )
        cv2.polylines(img, [pts], False, (60, 62, 68), 3)
        assert classify_glyph_crop(img) is None

    def test_empty_crop_abstains(self) -> None:
        assert classify_glyph_crop(np.zeros((0, 0, 3), np.uint8)) is None


class TestLabelGlyphRegions:
    def _frame_with_gear(self) -> Any:
        return _scene("gear")

    def test_labels_unlabeled_contour_in_window(self) -> None:
        frame = self._frame_with_gear()
        # The gear glyph occupies roughly the middle third of the 144px scene.
        region = {"left": 56, "top": 56, "width": 32, "height": 32}
        out = label_glyph_regions([_contour(region)], frame)
        assert out[0].label == "gear"
        assert out[0].kind == "glyph"
        assert out[0].provider_id == GLYPH_PROVIDER_ID
        assert out[0].source == "contours"
        assert out[0].confidence == pytest.approx(0.6)

    def test_never_adds_drops_or_reorders(self) -> None:
        frame = self._frame_with_gear()
        regions = [
            _contour({"left": 56, "top": 56, "width": 32, "height": 32}),
            _contour({"left": 0, "top": 0, "width": 5, "height": 5}),
            _template({"left": 10, "top": 10, "width": 20, "height": 20}, "kept"),
        ]
        out = label_glyph_regions(regions, frame)
        assert [p.region for p in out] == [p.region for p in regions]
        assert out[1].label == ""
        assert out[2].label == "kept"

    def test_oversized_region_untouched(self) -> None:
        frame = np.full((300, 300, 3), (250, 250, 250), np.uint8)
        cv2.ellipse(frame, (150, 150), (90, 60), 0, 0, 360, (60, 62, 68), 2)
        region = {"left": 60, "top": 90, "width": 180, "height": 120}
        out = label_glyph_regions([_contour(region)], frame)
        assert out[0].label == ""
        assert out[0].kind == "region"

    def test_labeled_proposal_never_relabeled(self) -> None:
        frame = self._frame_with_gear()
        region = {"left": 56, "top": 56, "width": 32, "height": 32}
        out = label_glyph_regions([_contour(region, label="existing")], frame)
        assert out[0].label == "existing"

    def test_non_contours_source_untouched(self) -> None:
        frame = self._frame_with_gear()
        region = {"left": 56, "top": 56, "width": 32, "height": 32}
        learned = RegionProposal(
            region=region,
            source="learned",
            provider_id="learned_x",
            frame_sha256=SHA,
            display_generation=3,
            label="",
            kind="region",
            confidence=0.4,
            model_version="test-model",
        )
        out = label_glyph_regions([learned], frame)
        assert out[0].label == ""

    def test_duplicate_label_suppressed_when_contained(self) -> None:
        frame = self._frame_with_gear()
        button = {"left": 40, "top": 40, "width": 64, "height": 64}
        glyph = {"left": 56, "top": 56, "width": 32, "height": 32}
        out = label_glyph_regions([_template(button, "gear"), _contour(glyph)], frame)
        assert out[1].label == ""

    def test_distinct_label_on_contained_glyph_survives(self) -> None:
        frame = self._frame_with_gear()
        button = {"left": 40, "top": 40, "width": 64, "height": 64}
        glyph = {"left": 56, "top": 56, "width": 32, "height": 32}
        out = label_glyph_regions([_template(button, "settings"), _contour(glyph)], frame)
        assert out[1].label == "gear"

    def test_same_label_elsewhere_does_not_suppress(self) -> None:
        frame = self._frame_with_gear()
        far = {"left": 0, "top": 0, "width": 10, "height": 10}
        glyph = {"left": 56, "top": 56, "width": 32, "height": 32}
        out = label_glyph_regions([_template(far, "gear"), _contour(glyph)], frame)
        assert out[1].label == "gear"

    def test_frame_none_passthrough(self) -> None:
        region = {"left": 56, "top": 56, "width": 32, "height": 32}
        proposals = [_contour(region)]
        assert label_glyph_regions(proposals, None) == proposals

    def test_out_of_frame_region_clamped(self) -> None:
        frame = self._frame_with_gear()
        region = {"left": 130, "top": 130, "width": 40, "height": 40}
        out = label_glyph_regions([_contour(region)], frame)  # must not raise
        assert len(out) == 1
