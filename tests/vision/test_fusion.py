"""Resolution integration tests (fusion + duplicate resolution).

Pure scene-graph tests: proposal regions fuse as first-class ``vision:``
nodes with full provenance; proposals overlapping AT-SPI controls merge as
provenance (the semantic node wins); candidates carry stamps for the
dispatch gate.  Session-level gate tests live in ``tests/test_session.py``.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from src.observability import _fusion_regions
from src.scene import build_scene_graph, build_scene_targets
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.vision.contracts import ProposalSet, RegionProposal

SHA = "b" * 64
FRAME_ORIGIN = {"x": 100, "y": 200}


def _proposal(
    *,
    source: str = "contours",
    provider_id: str = "contours_cv2",
    label: str = "",
    kind: str = "region",
    confidence: float = 0.62,
    left: int = 10,
    top: int = 10,
    width: int = 40,
    height: int = 20,
    generation: int = 1,
    model_version: str = "",
) -> dict:
    return RegionProposal(
        region={"left": left, "top": top, "width": width, "height": height},
        source=source,
        provider_id=provider_id,
        frame_sha256=SHA,
        display_generation=generation,
        label=label,
        kind=kind,
        confidence=confidence,
        model_version=model_version,
    ).to_dict()


def _tree():
    return {
        "controls": [
            {
                "role": "button",
                "name": "Save",
                "bbox": {"left": 108, "top": 208, "width": 60, "height": 24},
            }
        ]
    }


# ── Fusion ───────────────────────────────────────────────────────────────

class TestProposalFusion:
    def test_contours_proposal_becomes_vision_node_with_provenance(self):
        scene = build_scene_graph(
            {"controls": []},
            [],
            image_regions=[{"proposal": _proposal()}],
            frame_origin=FRAME_ORIGIN,
        )
        (node,) = scene["nodes"].values()
        assert node["id"] == "vision:contours-region"
        assert node["sources"] == ["vision"]
        assert node["kind"] == "image_region"
        assert node["actionable"] is True
        # Full proposal as provenance: provider, confidence, frame hash,
        # generation.
        provenance = node["proposal"]
        assert provenance["provider_id"] == "contours_cv2"
        assert provenance["confidence"] == 0.62
        assert provenance["frame_sha256"] == SHA
        assert provenance["display_generation"] == 1
        # Frame-relative bbox translated to screen via the origin.
        assert node["bbox"]["left"] == 10
        assert node["bbox"]["top"] == 10
        assert node["bbox"]["width"] == 40
        assert node["bbox"]["height"] == 20
        assert node["screen_bbox"]["left"] == 110
        assert node["screen_bbox"]["top"] == 210

    def test_labeled_proposal_names_node(self):
        proposal = _proposal(
            label="gear", kind="icon", source="learned",
            provider_id="detector0", model_version="detector0-weights-abc123",
        )
        scene = build_scene_graph(
            {"controls": []},
            [],
            image_regions=[{"proposal": proposal}],
            frame_origin=FRAME_ORIGIN,
        )
        (node,) = scene["nodes"].values()
        assert node["id"] == "vision:gear"
        assert node["name"] == "gear"

    def test_duplicate_ids_get_suffixes(self):
        scene = build_scene_graph(
            {"controls": []},
            [],
            image_regions=[
                {"proposal": _proposal(left=10)},
                {"proposal": _proposal(left=200)},
            ],
            frame_origin=FRAME_ORIGIN,
        )
        assert set(scene["nodes"]) == {"vision:contours-region", "vision:contours-region:2"}

    def test_semantic_node_wins_overlapping_proposal(self):
        """A proposal inside an AT-SPI control merges as provenance — no
        second candidate, no vision: node."""
        # Button screen bbox (108,208,60x24) ↔ frame bbox (8,8,60x24);
        # proposal region (10,10,40x20) sits inside it in frame space.
        scene = build_scene_graph(
            _tree(),
            [],
            image_regions=[{"proposal": _proposal(left=12, top=12, width=30, height=16)}],
            frame_origin=FRAME_ORIGIN,
        )
        (node,) = scene["nodes"].values()
        assert node["id"].startswith("tree:")
        assert "vision" in node["sources"]
        assert node["proposal" if "proposal" in node else "proposals"]
        assert node["proposals"][0]["provider_id"] == "contours_cv2"
        # The proposal did not mint its own node.
        assert not any(nid.startswith("vision:") for nid in scene["nodes"])

    def test_composite_survives_generic_nonactionable_container(self):
        """A generic panel is containment, not a semantic peer for the graphic."""
        scene = build_scene_graph(
            {
                "controls": [{
                    "role": "panel",
                    "name": "Grid",
                    "bbox": {"left": 100, "top": 200, "width": 300, "height": 180},
                }]
            },
            [],
            image_regions=[{
                "proposal": _proposal(
                    source="composite",
                    provider_id="fusion:anchor_composite",
                    label="Critical swatch",
                    kind="anchored_region",
                    left=12,
                    top=12,
                    width=24,
                    height=24,
                )
            }],
            frame_origin=FRAME_ORIGIN,
        )
        vision_ids = [node_id for node_id in scene["nodes"] if node_id.startswith("vision:")]
        assert vision_ids == ["vision:critical-swatch"]
        targets = build_scene_targets(scene, {"width": 500, "height": 400})
        assert targets["vision:critical-swatch"]["kind"] == "vision_proposal"
        assert targets["vision:critical-swatch"]["proposal"]["source"] == "composite"

    def test_composite_merges_into_tight_nonactionable_image_peer(self):
        """An exact image peer prevents a duplicate coordinate candidate."""
        scene = build_scene_graph(
            {
                "controls": [{
                    "role": "image",
                    "name": "Status icon",
                    "bbox": {"left": 110, "top": 210, "width": 24, "height": 24},
                }]
            },
            [],
            image_regions=[{
                "proposal": _proposal(
                    source="composite",
                    provider_id="fusion:anchor_composite",
                    label="Status dot",
                    kind="anchored_region",
                    left=10,
                    top=10,
                    width=24,
                    height=24,
                )
            }],
            frame_origin=FRAME_ORIGIN,
        )
        assert not any(node_id.startswith("vision:") for node_id in scene["nodes"])
        assert build_scene_targets(scene, {"width": 500, "height": 400}) == {}

    def test_template_region_keeps_visual_and_gains_provenance(self):
        match = {
            "left": 5, "top": 6, "right": 25, "bottom": 20,
            "width": 20, "height": 14, "center_x": 15, "center_y": 13,
            "confidence": 0.95,
        }
        proposal = _proposal(
            source="template", provider_id="template_registry",
            label="firewall_chip", kind="template", confidence=0.95,
            left=5, top=6, width=20, height=14,
        )
        scene = build_scene_graph(
            {"controls": []},
            [],
            image_regions=[{
                "template": "templates/firewall_chip.png",
                "match": match,
                "proposal": proposal,
            }],
            frame_origin=FRAME_ORIGIN,
        )
        (node,) = scene["nodes"].values()
        assert node["id"] == "vision:firewall-chip"
        assert node["visual"] == "templates/firewall_chip.png"
        assert node["proposal"]["provider_id"] == "template_registry"


# ── Candidates ───────────────────────────────────────────────────────────

class TestProposalCandidates:
    def _scene(self, **proposal_kwargs):
        return build_scene_graph(
            {"controls": []},
            [],
            image_regions=[{"proposal": _proposal(**proposal_kwargs)}],
            frame_origin=FRAME_ORIGIN,
        )

    def test_contours_candidate_is_stamped_coords_click(self):
        scene = self._scene()
        targets = build_scene_targets(scene, {"width": 300, "height": 400})
        (target,) = targets.values()
        assert target["kind"] == "vision_proposal"
        action = target["suggested_action"]
        assert action["type"] == "click"
        # screen_bbox (110,210,40x20) center.
        assert action["coords"] == [130, 220]
        # Screen-absolute: the executor's coords default to window-relative.
        assert action["relative"] is False
        assert action["display_generation"] == 1
        # Full provenance for the gate + receipts.
        assert target["proposal"]["frame_sha256"] == SHA
        assert target["proposal"]["provider_id"] == "contours_cv2"

    def test_no_screen_bbox_no_candidate(self):
        scene = build_scene_graph(
            {"controls": []},
            [],
            image_regions=[{"proposal": _proposal()}],
            frame_origin=None,
        )
        targets = build_scene_targets(scene, {"width": 300, "height": 400})
        # Conservative: no screen coordinates, no coordinate candidate.
        assert targets == {}

    def test_merged_tree_control_keeps_semantic_candidate(self):
        scene = build_scene_graph(
            _tree(),
            [],
            image_regions=[{"proposal": _proposal(left=12, top=12, width=30, height=16)}],
            frame_origin=FRAME_ORIGIN,
        )
        targets = build_scene_targets(scene, {"width": 300, "height": 400})
        (target,) = targets.values()
        assert target["kind"] == "tree"
        # Semantic action, not coordinates: the tree node wins.
        assert target["suggested_action"].get("name") == "Save"
        assert "coords" not in target["suggested_action"]


# ── Fusion-input assembly (observability) ────────────────────────────────

class TestFusionRegions:
    def _set(self, proposals):
        return ProposalSet(
            frame_sha256=SHA,
            display_generation=1,
            proposals=[
                RegionProposal.from_dict(p) for p in proposals
            ],
        )

    def test_ocr_proposals_excluded_contours_fused(self):
        proposal_set = self._set([
            _proposal(source="ocr", provider_id="ocr_lines", label="Run", kind="text"),
            _proposal(source="contours", provider_id="contours_cv2", left=100),
        ])
        regions = _fusion_regions([], proposal_set)
        assert len(regions) == 1
        assert regions[0]["proposal"]["source"] == "contours"

    def test_template_proposal_enriches_legacy_region(self):
        proposal_set = self._set([
            _proposal(source="template", provider_id="template_registry",
                      label="firewall_chip", kind="template"),
            _proposal(source="contours", provider_id="contours_cv2", left=100),
        ])
        visual_results = [{"template": "templates/firewall_chip.png", "match": {"left": 1}}]
        regions = _fusion_regions(visual_results, proposal_set)
        assert len(regions) == 2
        legacy = next(r for r in regions if r.get("template"))
        assert legacy["proposal"]["provider_id"] == "template_registry"
        # The template proposal does not ALSO fuse as a bare proposal node.
        bare = [r for r in regions if "template" not in r]
        assert len(bare) == 1
        assert bare[0]["proposal"]["source"] == "contours"

    def test_no_proposal_set_is_legacy_passthrough(self):
        visual_results = [{"template": "t.png", "match": {"left": 1}}]
        assert _fusion_regions(visual_results, None) == visual_results


# ── Executor detail channel ──────────────────────────────────────────────

class _Backend:
    def __init__(self):
        self.click_at_calls = []

    def click_at(self, x, y, move_delay=0.0):
        self.click_at_calls.append((x, y))
        return "mock_click"


class TestExecutorProposalReceipt:
    def test_click_target_detail_names_proposal(self):
        target = {
            "label": "contours region",
            "selector": {"coords": [130, 220]},
            "suggested_action": {
                "type": "click",
                "coords": [130, 220],
                "relative": False,
                "display_generation": 1,
            },
            "proposal": _proposal(),
        }
        script = {
            "targets": {"vision:contours-region": target},
            "actions": [{"type": "click_target", "target": "vision:contours-region"}],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_path = Path(tmpdir) / "trace.jsonl"
            logger = TraceLogger(output=str(trace_path))
            executor = Executor(script, logger)
            backend = _Backend()
            executor._backend = backend
            ok = executor.run()
            logger.close()
            entries = [
                json.loads(line)
                for line in trace_path.read_text().splitlines()
                if line.strip()
            ]
        assert ok is True
        # relative=False: the screen-absolute coords pass through untranslated.
        assert backend.click_at_calls == [(130, 220)]
        entry = next(e for e in entries if e.get("action") == "click_target")
        # The detail channel names frame/provider/confidence/generation.
        proposal_detail = (entry.get("detail") or {}).get("proposal") or {}
        assert proposal_detail.get("provider_id") == "contours_cv2"
        assert proposal_detail.get("frame_sha256") == SHA
        assert proposal_detail.get("display_generation") == 1
        assert proposal_detail.get("confidence") == 0.62
        assert entry["tier"] == "tier3"
        assert entry["tier3_source"] == "contours"
