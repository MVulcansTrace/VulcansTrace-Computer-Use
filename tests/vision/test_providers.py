"""Deterministic provider tests.

Covers the template registry, the three contract providers, and the
legacy ``--visual`` shim.  Corpus-backed cases read the frozen
corpus; OCR-backed tests skip when RapidOCR is unavailable.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.vision.contracts import (
    ProposalSource,
    RegionProposalProvider,
    collect_proposals,
    hash_frame,
)
from src.vision.providers import (
    ContoursProvider,
    OcrLinesProvider,
    TemplateRegistryProvider,
    proposal_to_match,
)
from src.vision.templates import TEMPLATES_SCHEMA, TemplateRegistry

CORPUS = Path(__file__).resolve().parent.parent / "visual_benchmark" / "corpus"

cv2 = pytest.importorskip("cv2")


def _frame(case_id: str):
    frame = cv2.imread(str(CORPUS / case_id / "frame.png"), cv2.IMREAD_COLOR)
    assert frame is not None
    return frame


def _registry_for(case_id: str) -> TemplateRegistry:
    registry = TemplateRegistry()
    tdir = CORPUS / case_id / "templates"
    if tdir.is_dir():
        registry.load_dir(tdir)
    return registry


# ── Template registry ──────────────────────────────────────────────────────

class TestTemplateRegistry:
    def test_add_computes_hash_and_default_name(self):
        reg = TemplateRegistry()
        entry = reg.add(CORPUS / "syn_icon_only_light" / "templates" / "gear.png")
        assert entry.name == "gear"
        assert len(entry.sha256) == 64

    def test_entries_sorted_and_scope_filtered(self, tmp_path):
        reg = TemplateRegistry()
        reg.add(CORPUS / "syn_icon_only_light" / "templates" / "gear.png", name="b")
        reg.add(CORPUS / "syn_icon_only_dark" / "templates" / "star.png", name="a", scope="dark")
        assert [e.name for e in reg.entries()] == ["a", "b"]
        assert [e.name for e in reg.entries(scope="dark")] == ["a", "b"]  # "" scope is global
        assert [e.name for e in reg.entries(scope="light")] == ["b"]

    def test_verify_detects_tamper(self, tmp_path):
        import shutil

        src = CORPUS / "syn_icon_only_light" / "templates" / "gear.png"
        copy = tmp_path / "gear.png"
        shutil.copy(src, copy)
        reg = TemplateRegistry()
        reg.add(copy)
        reg.verify()  # clean
        copy.write_bytes(b"tampered")
        with pytest.raises(ValueError, match="drifted"):
            reg.verify()

    def test_verify_detects_missing(self, tmp_path):
        import shutil

        copy = tmp_path / "t.png"
        shutil.copy(CORPUS / "syn_icon_only_light" / "templates" / "gear.png", copy)
        reg = TemplateRegistry()
        reg.add(copy)
        copy.unlink()
        with pytest.raises(FileNotFoundError, match="missing"):
            reg.verify()

    def test_manifest_round_trip(self):
        reg = TemplateRegistry()
        reg.load_dir(CORPUS / "syn_icon_only_light" / "templates")
        manifest = reg.to_manifest()
        assert manifest["schema"] == TEMPLATES_SCHEMA
        restored = TemplateRegistry.from_manifest(manifest)
        assert [e.name for e in restored.entries()] == [e.name for e in reg.entries()]

    def test_from_manifest_rejects_wrong_schema(self):
        with pytest.raises(ValueError, match="schema"):
            TemplateRegistry.from_manifest({"schema": "nope", "entries": []})

    def test_add_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            TemplateRegistry().add("/nonexistent/template.png")


# ── Template provider ──────────────────────────────────────────────────────

class TestTemplateRegistryProvider:
    def test_protocol_conformance(self):
        provider = TemplateRegistryProvider(TemplateRegistry())
        assert isinstance(provider, RegionProposalProvider)
        assert provider.source == ProposalSource.TEMPLATE.value

    def test_single_match_on_icon_case(self):
        frame = _frame("syn_icon_only_light")
        provider = TemplateRegistryProvider(_registry_for("syn_icon_only_light"))
        proposals = provider.propose(frame, display_generation=1)
        assert len(proposals) == 1
        p = proposals[0]
        assert p.label == "gear"
        assert p.kind == "template"
        assert p.frame_sha256 == hash_frame(frame)
        assert p.display_generation == 1
        assert p.model_version == ""

    def test_match_all_emits_every_near_duplicate(self):
        frame = _frame("syn_repeated_icons")
        provider = TemplateRegistryProvider(_registry_for("syn_repeated_icons"))
        proposals = provider.propose(frame, display_generation=1)
        # The 3x4 grid of identical stars: the matcher reports what it sees;
        # near-duplicate disambiguation belongs to the consumer, not here.
        assert len(proposals) == 12
        assert {p.label for p in proposals} == {"star"}

    def test_single_best_mode(self):
        frame = _frame("syn_repeated_icons")
        provider = TemplateRegistryProvider(
            _registry_for("syn_repeated_icons"), match_all=False
        )
        assert len(provider.propose(frame, display_generation=1)) == 1

    def test_empty_registry_proposes_nothing(self):
        provider = TemplateRegistryProvider(TemplateRegistry())
        assert provider.propose(_frame("syn_theme_dark"), display_generation=1) == []

    def test_multiscale_match_all_rejected(self):
        with pytest.raises(ValueError, match="multiscale"):
            TemplateRegistryProvider(TemplateRegistry(), multiscale=True, match_all=True)

    def test_proposal_to_match_matches_legacy_shape(self):
        frame = _frame("syn_icon_only_light")
        template_path = CORPUS / "syn_icon_only_light" / "templates" / "gear.png"
        from src.vision.template import find_template, load_template

        legacy = find_template(load_template(str(template_path)), frame, confidence=0.8)
        provider = TemplateRegistryProvider(_registry_for("syn_icon_only_light"))
        match = proposal_to_match(provider.propose(frame, display_generation=1)[0])
        assert match == legacy


# ── Legacy --visual shim ───────────────────────────────────────────────────

class TestLegacyShim:
    def test_find_visual_in_matches_direct_template_call(self):
        from src.vision import find_visual_in
        from src.vision.template import find_template, load_template

        frame = _frame("syn_icon_only_light")
        template_path = str(CORPUS / "syn_icon_only_light" / "templates" / "gear.png")
        via_shim = find_visual_in(template_path, frame, confidence=0.8)
        direct = find_template(load_template(template_path), frame, confidence=0.8)
        assert via_shim == direct

    def test_find_visual_in_no_match_returns_none(self):
        from src.vision import find_visual_in

        frame = _frame("syn_theme_high_contrast")
        template_path = str(CORPUS / "syn_icon_only_light" / "templates" / "gear.png")
        assert find_visual_in(template_path, frame, confidence=0.99) is None


# ── OCR provider ───────────────────────────────────────────────────────────

rapidocr = pytest.importorskip("rapidocr_onnxruntime")


class TestOcrLinesProvider:
    def test_protocol_and_stamps(self):
        frame = _frame("syn_theme_high_contrast")
        provider = OcrLinesProvider()
        assert isinstance(provider, RegionProposalProvider)
        proposals = provider.propose(frame, display_generation=7)
        assert proposals, "OCR should read the high-contrast frame"
        for p in proposals:
            assert p.source == "ocr"
            assert p.kind == "text"
            assert p.frame_sha256 == hash_frame(frame)
            assert p.display_generation == 7
        labels = {p.label for p in proposals}
        assert any("OK" in label for label in labels)

    def test_zero_behavior_change_vs_list_text(self):
        from src.vision.ocr import list_text

        frame = _frame("syn_theme_high_contrast")
        proposals = OcrLinesProvider().propose(frame, display_generation=1)
        lines = list_text(frame, min_confidence=0.5)
        assert [p.label for p in proposals] == [str(l.get("text") or "") for l in lines]


# ── Contours provider ──────────────────────────────────────────────────────

class TestContoursProvider:
    def test_protocol_and_unlabeled(self):
        provider = ContoursProvider()
        assert isinstance(provider, RegionProposalProvider)
        proposals = provider.propose(_frame("syn_icon_only_light"), display_generation=1)
        assert proposals, "icon toolbar should yield contour candidates"
        for p in proposals:
            assert p.source == "contours"
            assert p.label == ""  # unlabeled: never intent-selectable
            assert p.kind == "region"

    def test_blank_frame_is_silent(self):
        import numpy as np

        blank = np.full((200, 300, 3), 255, dtype=np.uint8)
        assert ContoursProvider().propose(blank, display_generation=1) == []

    def test_deterministic(self):
        frame = _frame("syn_canvas_graph")
        a = ContoursProvider().propose(frame, display_generation=1)
        b = ContoursProvider().propose(frame, display_generation=1)
        assert a == b

    def test_conservative_filters_keep_proposals_in_frame(self):
        frame = _frame("syn_virtualized_grid")
        h, w = frame.shape[:2]
        for p in ContoursProvider().propose(frame, display_generation=1):
            r = p.region
            assert 0 <= r["left"] and r["left"] + r["width"] <= w
            assert 0 <= r["top"] and r["top"] + r["height"] <= h


# ── Fusion through collect_proposals ───────────────────────────────────────

class TestContractFusion:
    def test_precedence_and_receipts(self):
        frame = _frame("syn_icon_only_light")
        providers = [
            OcrLinesProvider(),
            TemplateRegistryProvider(_registry_for("syn_icon_only_light")),
            ContoursProvider(),
        ]
        result = collect_proposals(
            frame, providers, frame_sha256=hash_frame(frame), display_generation=1
        )
        assert [r.provider_id for r in result.provider_receipts] == [
            "template_registry",
            "ocr_lines",
            "contours_cv2",
        ]
        # Template precedence: the gear match leads the fused set.
        assert result.proposals[0].source == "template"
