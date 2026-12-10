"""SOM rendering and agent grounding tests.

Pure rendering tests (numbering, colors, brief section, caps) plus
``capture_state_bundle`` integration: one proposal pass per observe,
``proposals.json`` artifact, compact-only brief section, degraded receipts.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pytest

from src.observability import capture_state_bundle, render_agent_brief
from src.vision.contracts import (
    ProposalSet,
    ProviderReceipt,
    RegionProposal,
    hash_frame,
)
from src.vision.som import (
    SOM_CAP,
    SOURCE_COLORS,
    draw_som_boxes,
    render_som_section,
    som_entries,
)

SHA = "a" * 64


def _prop(
    *,
    source: str = "ocr",
    provider_id: str = "ocr_lines",
    label: str = "OK",
    kind: str = "text",
    confidence: float = 0.9,
    left: int = 10,
    top: int = 10,
) -> RegionProposal:
    return RegionProposal(
        region={"left": left, "top": top, "width": 20, "height": 12},
        source=source,
        provider_id=provider_id,
        frame_sha256=SHA,
        display_generation=1,
        label=label,
        kind=kind,
        confidence=confidence,
    )


def _set(proposals, receipts=()) -> ProposalSet:
    return ProposalSet(
        frame_sha256=SHA,
        display_generation=1,
        proposals=list(proposals),
        provider_receipts=list(receipts),
    )


# ── Numbering ────────────────────────────────────────────────────────────

class TestSomEntries:
    def test_numbers_follow_set_order_from_one(self):
        entries = som_entries(_set([_prop(label="a"), _prop(label="b"), _prop(label="c")]))
        assert [e["number"] for e in entries] == [1, 2, 3]
        assert [e["label"] for e in entries] == ["a", "b", "c"]

    def test_entry_carries_grounding_fields(self):
        (entry,) = som_entries(_set([_prop(confidence=0.77)]))
        assert entry["source"] == "ocr"
        assert entry["provider_id"] == "ocr_lines"
        assert entry["kind"] == "text"
        assert entry["confidence"] == 0.77
        assert entry["region"] == {"left": 10, "top": 10, "width": 20, "height": 12}

    def test_every_source_has_a_color(self):
        for source in ("template", "ocr", "contours", "learned", "coordinate_fallback"):
            assert source in SOURCE_COLORS


# ── Overlay ──────────────────────────────────────────────────────────────

class TestDrawSomBoxes:
    def test_draws_numbered_box_pixels(self):
        frame = np.zeros((60, 60, 3), dtype=np.uint8)
        draw_som_boxes(frame, som_entries(_set([_prop()])))
        # Bottom edge pixels carry the OCR source color (the "#1" label
        # anti-aliases over the top-left corner).
        assert (frame[22, 15] == SOURCE_COLORS["ocr"]).all()

    def test_cap_limits_drawn_boxes(self):
        frame = np.zeros((100, 200, 3), dtype=np.uint8)
        entries = som_entries(_set([_prop(left=10), _prop(left=100)]))
        draw_som_boxes(frame, entries, cap=1)
        assert (frame[22, 15] == SOURCE_COLORS["ocr"]).all()
        assert not frame[22, 105].any()

    def test_template_source_uses_visual_magenta(self):
        frame = np.zeros((60, 60, 3), dtype=np.uint8)
        entries = som_entries(
            _set([_prop(source="template", provider_id="template_registry")])
        )
        draw_som_boxes(frame, entries)
        assert (frame[22, 15] == (255, 0, 255)).all()


# ── Brief section ────────────────────────────────────────────────────────

class TestRenderSomSection:
    def test_empty_set_renders_nothing(self):
        assert render_som_section(_set([])) == []

    def test_section_fields_and_frame_scope_statement(self):
        section = "\n".join(render_som_section(_set([_prop(label="Full audit")]))
        )
        assert section.startswith("## Visual Proposals (SOM)")
        assert "#1 [ocr] `Full audit` kind=text conf=0.90" in section
        assert "display generation 1" in section
        assert SHA[:12] in section
        # The not-identity rule is stated in the section itself.
        assert "never to durable selectors" in section
        assert "this frame only" in section

    def test_unlabeled_proposal_marked(self):
        section = "\n".join(
            render_som_section(
                _set([_prop(source="contours", provider_id="contours_cv2",
                            label="", kind="region", confidence=0.61)])
            )
        )
        assert "#1 [contours] `(unlabeled)` kind=region conf=0.61" in section

    def test_cap_overflow_points_at_proposals_json(self):
        props = [_prop(label=f"line {i}", top=10 + i * 20) for i in range(SOM_CAP + 5)]
        section_lines = render_som_section(_set(props))
        entries = [l for l in section_lines if l.startswith("- #")]
        assert len(entries) == SOM_CAP
        assert f"- +5 more in `proposals.json`" in section_lines

    def test_long_labels_truncated(self):
        section = "\n".join(render_som_section(_set([_prop(label="x" * 500)])))
        entry = next(l for l in section.splitlines() if l.startswith("- #"))
        assert "..." in entry
        assert len(entry) < 130

    def test_section_stays_in_compact_size_class(self):
        props = [
            _prop(label=f"label {i} " + "y" * 100, top=10 + i * 20)
            for i in range(100)
        ]
        section = "\n".join(render_som_section(_set(props)))
        # 25 capped entries + header + overflow: bounded regardless of how
        # many proposals the frame produced.
        assert len(section.encode("utf-8")) < 4096


# ── capture_state_bundle integration ─────────────────────────────────────

def _backend(frame=True, generation=None):
    backend = MagicMock()
    backend.get_window_info.return_value = {"title": "Test"}
    backend.snapshot_scene_tree.return_value = []
    backend.screenshot_region.return_value = (
        np.zeros((80, 120, 3), dtype=np.uint8) if frame else None
    )
    backend._last_tree_status = {
        "nodes": 0, "reason": "done", "truncated": False, "walk_seconds": 0.01,
    }
    if generation is not None:
        capture = MagicMock()
        capture.display_generation = generation
        capture.frame_origin = None
        capture.to_dict.return_value = {"display_generation": generation}
        backend._last_capture_result = capture
    else:
        backend._last_capture_result = None
    return backend


def _ocr_lines(n=1):
    return [
        {
            "text": f"Line {i}",
            "left": 10,
            "top": 10 + i * 20,
            "right": 60,
            "bottom": 24 + i * 20,
            "width": 50,
            "height": 14,
            "center_x": 35,
            "center_y": 17 + i * 20,
            "confidence": 0.9,
        }
        for i in range(n)
    ]


class TestBundleProposalPass:
    def test_proposals_artifact_and_brief_section(self, monkeypatch):
        monkeypatch.setattr(
            "src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(2)
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(_backend(generation=7), tmpdir)
            out = Path(tmpdir)

            assert bundle["proposal_count"] == 2
            data = json.loads((out / "proposals.json").read_text())
            assert data["display_generation"] == 7
            assert len(data["frame_sha256"]) == 64
            assert [p["label"] for p in data["proposals"]] == ["Line 0", "Line 1"]
            assert {p["source"] for p in data["proposals"]} == {"ocr"}
            # Round-trips through the contract.
            assert ProposalSet.from_dict(data).to_dict() == data
            # OCR + contours ran; no visuals → no template receipt.
            assert [r["provider_id"] for r in data["provider_receipts"]] == [
                "ocr_lines",
                "contours_cv2",
            ]
            brief = (out / "AGENT_BRIEF.md").read_text()
            assert "## Visual Proposals (SOM)" in brief
            assert "#1 [ocr] `Line 0`" in brief
            assert (out / "screenshot_annotated.png").exists()

    def test_frame_hash_matches_screenshot_content(self, monkeypatch):
        frame = np.zeros((80, 120, 3), dtype=np.uint8)
        frame[0, 0] = (1, 2, 3)
        backend = _backend()
        backend.screenshot_region.return_value = frame
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(1))
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(backend, tmpdir)
        assert bundle["proposals"]["frame_sha256"] == hash_frame(frame)

    def test_full_verbosity_omits_section(self, monkeypatch):
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(1))
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_state_bundle(_backend(), tmpdir, verbosity="full")
            brief = (Path(tmpdir) / "AGENT_BRIEF.md").read_text()
        assert "## Visual Proposals" not in brief

    def test_ocr_error_degrades_to_receipt(self, monkeypatch):
        def _boom(*a, **k):
            raise RuntimeError("ocr blew up")

        monkeypatch.setattr("src.vision.ocr.list_text", _boom)
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(_backend(), tmpdir)
        assert bundle["errors"]["ocr"] == "ocr blew up"
        receipts = {
            r["provider_id"]: r for r in bundle["proposals"]["provider_receipts"]
        }
        assert receipts["ocr_lines"]["error"] == "ocr blew up"
        assert receipts["ocr_lines"]["proposal_count"] == 0
        # The contours tier still ran — the pass degrades, never fails.
        assert receipts["contours_cv2"]["error"] == ""
        assert bundle["proposal_count"] == 0

    def test_skip_ocr_drops_ocr_tier_only(self, monkeypatch):
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(1))
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(_backend(), tmpdir, skip_ocr=True)
        receipts = bundle["proposals"]["provider_receipts"]
        assert [r["provider_id"] for r in receipts] == ["contours_cv2"]

    def test_no_frame_no_proposal_pass(self, monkeypatch):
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(1))
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(_backend(frame=False), tmpdir)
        assert bundle["proposal_count"] == 0
        assert "proposals" not in bundle
        assert not (Path(tmpdir) / "proposals.json").exists()

    def test_visual_matches_become_template_proposals(self, monkeypatch):
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])
        monkeypatch.setattr(
            "src.vision.find_visual_in",
            lambda *a, **k: {
                "left": 5, "top": 6, "right": 25, "bottom": 20,
                "width": 20, "height": 14, "center_x": 15, "center_y": 13,
                "confidence": 0.95,
            },
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(
                _backend(), tmpdir, visuals=["templates/firewall_chip.png"]
            )
        receipts = {
            r["provider_id"]: r for r in bundle["proposals"]["provider_receipts"]
        }
        assert receipts["template_registry"]["proposal_count"] == 1
        (proposal,) = [
            p for p in bundle["proposals"]["proposals"] if p["source"] == "template"
        ]
        assert proposal["label"] == "firewall_chip"
        assert proposal["region"] == {"left": 5, "top": 6, "width": 20, "height": 14}

    def test_annotated_overlay_carries_som_numbers(self, monkeypatch):
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(1))
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_state_bundle(_backend(), tmpdir)
            import cv2

            annotated = cv2.imread(str(Path(tmpdir) / "screenshot_annotated.png"))
        # The OCR-yellow proposal box landed on the blank frame.
        yellow = SOURCE_COLORS["ocr"]
        assert (annotated == yellow).all(axis=2).any()

    def test_proposals_do_not_leak_into_target_candidates(self, monkeypatch):
        # The semantic selector cascade does not move: SOM proposals are an
        # overlay/brief concern, not new candidates.
        monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: _ocr_lines(3))
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = capture_state_bundle(_backend(), tmpdir)
        assert bundle["candidate_count"] == 3  # OCR lines, unchanged behavior
        assert bundle["proposal_count"] == 3


class TestBriefFromBundleDict:
    def test_section_rebuilds_from_bundle_proposals(self):
        proposal_set = _set([_prop(label="Run")])
        brief = render_agent_brief(
            {"window": {"title": "T"}, "proposals": proposal_set.to_dict()},
            {},
        )
        assert "#1 [ocr] `Run`" in brief

    def test_corrupt_proposals_dict_ignored(self):
        brief = render_agent_brief(
            {"window": {"title": "T"}, "proposals": {"frame_sha256": "bad"}}, {}
        )
        assert "## Visual Proposals" not in brief
