"""Corpus integrity, scoring, and runner tests.

Hermetic: no display, no D-Bus, no network. The only test touching a real
provider is the OCR smoke test, which skips when RapidOCR is unavailable.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
from pathlib import Path

import pytest

from tests.visual_benchmark import (
    CATEGORIES,
    CORPUS_VERSION,
    MIN_CASES_PER_CATEGORY,
)
from tests.visual_benchmark.build_corpus import (
    HARVEST,
    generate_synthetic_cases,
)
from tests.visual_benchmark.metrics import aggregate, score_case
from tests.visual_benchmark.run import (
    DEFAULT_CORPUS,
    discover_cases,
    load_case,
    run_benchmark,
    strip_volatile,
)
from tests.visual_benchmark.schema import (
    bbox,
    center_in,
    iou,
    validate_labels,
    validate_meta,
    validate_report,
)

CORPUS = DEFAULT_CORPUS


# ── Corpus integrity ───────────────────────────────────────────────────────

class TestCorpusIntegrity:
    def test_cases_discovered(self):
        cases = discover_cases(CORPUS)
        assert len(cases) >= len(CATEGORIES) * MIN_CASES_PER_CATEGORY

    def test_every_case_validates_and_hash_matches(self):
        for case_dir in discover_cases(CORPUS):
            case = load_case(case_dir)  # raises on any schema/hash violation
            assert case["frame_sha256"] == hashlib.sha256(
                (case_dir / "frame.png").read_bytes()
            ).hexdigest()

    def test_category_coverage(self):
        counts = {c: 0 for c in CATEGORIES}
        for case_dir in discover_cases(CORPUS):
            meta = json.loads((case_dir / "meta.json").read_text(encoding="utf-8"))
            counts[meta["category"]] += 1
        short = {c: n for c, n in counts.items() if n < MIN_CASES_PER_CATEGORY}
        assert not short, f"under-covered categories: {short}"

    def test_live_cases_harvested(self):
        live = {spec["case_id"] for spec in HARVEST}
        on_disk = {p.name for p in discover_cases(CORPUS)}
        assert live <= on_disk

    def test_live_cases_record_provenance(self):
        for spec in HARVEST:
            meta = json.loads(
                (CORPUS / spec["case_id"] / "meta.json").read_text(encoding="utf-8")
            )
            assert meta["source"]["type"] == "live"
            assert meta["source"]["evidence_dir"] == spec["source_relpath"]

    def test_synthetic_regeneration_is_deterministic(self):
        """Regenerated synthetic frames/labels byte-match the committed corpus."""
        import cv2

        regenerated = generate_synthetic_cases()
        for case_id, case in regenerated.items():
            case_dir = CORPUS / case_id
            ok, png = cv2.imencode(".png", case["frame"])
            assert ok
            assert png.tobytes() == (case_dir / "frame.png").read_bytes(), (
                f"{case_id}: frame drift — regenerate with build_corpus and re-baseline"
            )
            committed_labels = json.loads((case_dir / "labels.json").read_text(encoding="utf-8"))
            assert case["labels"] == committed_labels


# ── Schema validators ──────────────────────────────────────────────────────

def _good_labels() -> dict:
    return {
        "schema": "vt.visual_benchmark.labels/1",
        "case_id": "t",
        "expectation": "hit",
        "goal": "a",
        "regions": [
            {"id": "a", "bbox": bbox(0, 0, 10, 10), "actionable": True, "kind": "button"}
        ],
    }


class TestSchema:
    def test_labels_ok(self):
        validate_labels(_good_labels(), "t")

    def test_labels_hit_requires_goal(self):
        bad = _good_labels()
        bad["goal"] = None
        with pytest.raises(ValueError, match="goal"):
            validate_labels(bad, "t")

    def test_labels_goal_must_be_declared(self):
        bad = _good_labels()
        bad["goal"] = "ghost"
        with pytest.raises(ValueError, match="ghost"):
            validate_labels(bad, "t")

    def test_labels_stale_refusal_requires_stale_region(self):
        bad = _good_labels()
        bad["expectation"] = "stale_refusal"
        bad["goal"] = None
        with pytest.raises(ValueError, match="stale"):
            validate_labels(bad, "t")

    def test_labels_reject_zero_size_bbox(self):
        bad = _good_labels()
        bad["regions"][0]["bbox"] = bbox(0, 0, 0, 10)
        with pytest.raises(ValueError, match="width/height"):
            validate_labels(bad, "t")

    def test_meta_rejects_unknown_category(self):
        meta = {
            "schema": "vt.visual_benchmark.meta/1",
            "case_id": "t",
            "category": "not_a_category",
            "source": {"type": "synthetic"},
            "display_generation": 1,
            "frame_sha256": "0" * 64,
        }
        with pytest.raises(ValueError, match="category"):
            validate_meta(meta, "t")

    def test_meta_live_requires_evidence_dir(self):
        meta = {
            "schema": "vt.visual_benchmark.meta/1",
            "case_id": "t",
            "category": "theme",
            "source": {"type": "live"},
            "display_generation": 1,
            "frame_sha256": "0" * 64,
        }
        with pytest.raises(ValueError, match="evidence_dir"):
            validate_meta(meta, "t")


# ── Geometry + scoring (known-answer) ──────────────────────────────────────

class TestGeometry:
    def test_iou_identical(self):
        assert iou(bbox(0, 0, 10, 10), bbox(0, 0, 10, 10)) == 1.0

    def test_iou_disjoint(self):
        assert iou(bbox(0, 0, 10, 10), bbox(100, 100, 10, 10)) == 0.0

    def test_iou_partial(self):
        # 10x10 boxes overlapping 5x10 → inter 50, union 150 → 1/3.
        assert abs(iou(bbox(0, 0, 10, 10), bbox(5, 0, 10, 10)) - 1 / 3) < 1e-9

    def test_center_in(self):
        assert center_in(bbox(2, 2, 4, 4), bbox(0, 0, 10, 10))
        assert not center_in(bbox(20, 20, 4, 4), bbox(0, 0, 10, 10))


def _labels(goal="goal", extra_actionable=(), expectation="hit", stale_region=None):
    regions = [
        {"id": "goal", "bbox": bbox(100, 100, 50, 30), "actionable": True, "kind": "button"},
    ]
    for i, b in enumerate(extra_actionable):
        regions.append({"id": f"other_{i}", "bbox": b, "actionable": True, "kind": "button"})
    if stale_region is not None:
        regions.append(
            {"id": "trap", "bbox": stale_region, "actionable": True, "kind": "x", "stale": True}
        )
    return {
        "expectation": expectation,
        "goal": goal if expectation == "hit" else None,
        "regions": regions,
    }


def _prop(b, conf=0.9):
    return {"region": b, "label": "x", "kind": "text", "confidence": conf, "source": "test"}


class TestScoring:
    def test_hit_when_best_matches_goal(self):
        score = score_case(_labels(), [_prop(bbox(100, 100, 50, 30))])
        assert score["outcome"] == "hit"
        assert score["goal_rank"] == 1
        assert score["precision"] == 1.0
        assert score["recall"] == 1.0

    def test_center_in_counts_as_match(self):
        # Small OCR line inside a bigger button: low IoU, but center-in.
        score = score_case(_labels(), [_prop(bbox(110, 110, 10, 8))])
        assert score["outcome"] == "hit"

    def test_wrong_target_when_best_matches_other_actionable(self):
        labels = _labels(extra_actionable=[bbox(300, 100, 50, 30)])
        proposals = [_prop(bbox(300, 100, 50, 30)), _prop(bbox(100, 100, 50, 30), conf=0.5)]
        score = score_case(labels, proposals)
        assert score["outcome"] == "wrong_target"
        assert score["matched_region"] == "other_0"
        assert score["goal_rank"] == 2

    def test_no_target_when_nothing_matches_goal(self):
        score = score_case(_labels(), [_prop(bbox(500, 500, 20, 20))])
        assert score["outcome"] == "no_target"
        assert score["goal_rank"] is None
        assert score["precision"] == 0.0

    def test_stale_violation_when_proposal_touches_trap(self):
        labels = _labels(expectation="stale_refusal", stale_region=bbox(200, 200, 60, 40))
        score = score_case(labels, [_prop(bbox(205, 205, 30, 20))])
        assert score["outcome"] == "stale_violation"

    def test_stale_ok_when_proposals_avoid_trap(self):
        labels = _labels(expectation="stale_refusal", stale_region=bbox(200, 200, 60, 40))
        score = score_case(labels, [_prop(bbox(500, 500, 20, 20))])
        assert score["outcome"] == "stale_ok"

    def test_aggregate_counts(self):
        results = [
            {"score": {"expectation": "hit", "outcome": "hit", "precision": 1.0, "recall": 1.0},
             "timing_ms": 10.0},
            {"score": {"expectation": "hit", "outcome": "wrong_target", "precision": 0.5,
                       "recall": 0.5}, "timing_ms": 20.0},
            {"score": {"expectation": "stale_refusal", "outcome": "stale_ok", "precision": None,
                       "recall": None}, "timing_ms": 5.0},
        ]
        agg = aggregate(results)
        assert agg["cases"] == 3
        assert agg["hit"] == 1
        assert agg["wrong_target"] == 1
        assert agg["stale_ok"] == 1
        assert agg["completion"] == 0.5
        assert agg["wrong_target_rate"] == pytest.approx(1 / 3)
        assert agg["mean_timing_ms"] == pytest.approx(35 / 3)


# ── Runner ─────────────────────────────────────────────────────────────────

class _StubProvider:
    """Deterministic proposals derived from frame size — no real detection."""

    def __init__(self, name):
        self.name = name

    def propose(self, frame_bgr, case_dir):
        h, w = frame_bgr.shape[:2]
        return [
            {"region": bbox(w // 4, h // 4, 20, 12), "label": "stub_a", "kind": "text",
             "confidence": 0.9, "source": "stub"},
            {"region": bbox(w // 2, h // 2, 24, 14), "label": "stub_b", "kind": "text",
             "confidence": 0.7, "source": "stub"},
        ]


class TestRunner:
    def test_report_validates(self):
        report = run_benchmark(CORPUS, [_StubProvider("stub")])
        validate_report(report)
        assert report["corpus_version"] == CORPUS_VERSION
        assert report["providers"] == ["stub"]
        assert len(report["cases"]) == len(discover_cases(CORPUS))

    def test_proposals_carry_provenance(self):
        report = run_benchmark(CORPUS, [_StubProvider("stub")])
        for case in report["cases"]:
            for p in case["provider_results"]["stub"]["proposals"]:
                assert p["provider_id"] == "stub"
                assert len(p["frame_sha256"]) == 64
                assert isinstance(p["display_generation"], int)

    def test_determinism_stripped(self):
        a = strip_volatile(run_benchmark(CORPUS, [_StubProvider("stub")]))
        b = strip_volatile(run_benchmark(CORPUS, [_StubProvider("stub")]))
        assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    def test_proposals_sorted_by_confidence(self):
        class _Reverse(_StubProvider):
            def propose(self, frame_bgr, case_dir):
                return list(reversed(super().propose(frame_bgr, case_dir)))

        report = run_benchmark(CORPUS, [_Reverse("rev")])
        for case in report["cases"]:
            confs = [p["confidence"] for p in case["provider_results"]["rev"]["proposals"]]
            assert confs == sorted(confs, reverse=True)


class TestOcrProviderSmoke:
    @pytest.mark.skipif(
        __import__("importlib").util.find_spec("rapidocr_onnxruntime") is None,
        reason="rapidocr not installed",
    )
    def test_ocr_proposals_shape(self):
        import cv2

        from tests.visual_benchmark.providers import OcrProvider

        frame = cv2.imread(
            str(CORPUS / "syn_theme_high_contrast" / "frame.png"), cv2.IMREAD_COLOR
        )
        proposals = OcrProvider().propose(frame, CORPUS / "syn_theme_high_contrast")
        assert proposals, "OCR found no text in a high-contrast text frame"
        for p in proposals:
            assert set(p) >= {"region", "label", "kind", "confidence", "source"}
            assert p["source"] == "ocr"
            assert p["region"]["width"] > 0


def test_contract_cli_prints_nested_population_aggregates(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
) -> None:
    """The documented non-quiet contract command must not crash on its lens."""
    run_module = importlib.import_module("tests.visual_benchmark.run")
    leaf = {
        "completion": 0.6,
        "wrong_target_rate": 0.0,
        "precision_mean": 0.9,
        "recall_mean": 0.8,
    }
    report = {
        "aggregate": {
            "blind": dict(leaf),
            "intent": dict(leaf),
            "fallback_population": {
                "cases": 10,
                "blind": dict(leaf),
                "intent": dict(leaf),
            },
        }
    }
    monkeypatch.setattr(run_module, "run_benchmark", lambda *args, **kwargs: report)
    output = tmp_path / "contract.json"
    assert run_module.main(["--contract", "--output", str(output)]) == 0
    rendered = capsys.readouterr().out
    assert "fallback_population: cases=10" in rendered
    assert "  intent: completion=0.60" in rendered
    assert output.is_file()


# ── intent-lens scoring + contract report gate ────────────────

from .metrics import goal_words, score_case_intent, select_intent


def _ilabels(goal="run_audit", desc="", extra_actionable=(), expectation="hit", stale_region=None):
    regions = [
        {
            "id": goal,
            "bbox": bbox(100, 100, 50, 30),
            "actionable": True,
            "kind": "button",
            "description": desc,
        },
    ]
    for i, b in enumerate(extra_actionable):
        regions.append({"id": f"other_{i}", "bbox": b, "actionable": True, "kind": "button"})
    if stale_region is not None:
        regions.append(
            {"id": "trap", "bbox": stale_region, "actionable": True, "kind": "x", "stale": True}
        )
    return {
        "expectation": expectation,
        "goal": goal if expectation == "hit" else None,
        "regions": regions,
    }


def _iprop(b, label="", conf=0.9, source="ocr"):
    return {"region": b, "label": label, "kind": "text", "confidence": conf, "source": source}


class TestIntentScoring:
    def test_goal_words_from_id_and_description(self):
        labels = _ilabels(goal="open_5", desc="Open button of row 5")
        words = goal_words(labels)
        assert {"open", "5", "button", "row"} <= words
        assert "report" not in words

    def test_hit_when_unique_label_matches_goal(self):
        labels = _ilabels(goal="full_audit", desc="Full audit suggested action")
        proposals = [
            _iprop(bbox(0, 0, 40, 20), label="Investigate target", conf=0.99),
            _iprop(bbox(100, 100, 50, 30), label="Full audit", conf=0.80),
        ]
        score = score_case_intent(labels, proposals)
        assert score["outcome"] == "hit"
        assert score["matched_region"] == "full_audit"

    def test_specificity_beats_fused_order(self):
        # A higher-confidence single-word match must not outrank the exact
        # two-word intent (e.g. "Suggested" header vs "Full audit" button).
        labels = _ilabels(goal="full_audit", desc="Full audit suggested action")
        proposals = [
            _iprop(bbox(0, 0, 40, 20), label="Suggested", conf=0.99),
            _iprop(bbox(100, 100, 50, 30), label="Full audit", conf=0.80),
        ]
        assert score_case_intent(labels, proposals)["outcome"] == "hit"

    def test_squash_rule_absorbs_ocr_spacing(self):
        labels = _ilabels(goal="run_audit")
        proposals = [_iprop(bbox(100, 100, 50, 30), label="Runaudit")]
        assert score_case_intent(labels, proposals)["outcome"] == "hit"

    def test_ambiguous_duplicates_refuse(self):
        labels = _ilabels(goal="open_5", desc="Open button of row 5")
        proposals = [
            _iprop(bbox(100, 100, 50, 30), label="Open"),
            _iprop(bbox(300, 100, 50, 30), label="Open", conf=0.7),
        ]
        score = score_case_intent(labels, proposals)
        assert score["outcome"] == "no_target"
        assert score["ambiguous"] is True

    def test_wrong_target_when_selection_lands_on_other_control(self):
        labels = _ilabels(goal="save", extra_actionable=[bbox(300, 100, 50, 30)])
        # Label matches the intent vocabulary but the region is another control.
        proposals = [_iprop(bbox(300, 100, 50, 30), label="Save")]
        score = score_case_intent(labels, proposals)
        assert score["outcome"] == "wrong_target"
        assert score["matched_region"] == "other_0"

    def test_unlabeled_proposals_never_selected(self):
        labels = _ilabels()
        proposals = [_iprop(bbox(100, 100, 50, 30), label="", source="contours")]
        score = score_case_intent(labels, proposals)
        assert score["outcome"] == "no_target"
        assert score["match_count"] == 0

    def test_selection_on_unlabeled_region_is_no_target_not_wrong(self):
        labels = _ilabels(goal="apply")
        proposals = [_iprop(bbox(500, 400, 60, 20), label="Apply")]
        assert score_case_intent(labels, proposals)["outcome"] == "no_target"

    def test_stale_case_refuses_and_counts_trap_proposals(self):
        labels = _ilabels(expectation="stale_refusal", stale_region=bbox(50, 50, 60, 20))
        proposals = [_iprop(bbox(50, 50, 60, 20), label="Refresh")]
        score = score_case_intent(labels, proposals)
        assert score["outcome"] == "stale_ok"
        assert score["trap_proposal_count"] == 1

    def test_select_intent_empty_vocabulary_selects_nothing(self):
        result = select_intent([_iprop(bbox(0, 0, 10, 10), label="OK")], frozenset())
        assert result["proposal"] is None


BASELINE_V2 = Path(__file__).resolve().parent / "baseline_v2_contract.json"

EXPECTED_DETERMINISTIC_GAPS = {
    "syn_canvas_graph",      # no text, no template, contours can't ground letters
    "syn_missing_peers_rows",  # owner-drawn glyph, no text
    "syn_repeated_icons",    # 12 identical stars: ambiguity refuses
    "syn_repeated_rows",     # 8 identical "Open" buttons: ambiguity refuses
    # Were already deterministic no_targets, previously unpinned:
    "syn_canvas_flow",       # goal vocabulary "decision" has no visible-text bridge ("Valid?") — resolver gap
    "live_schedule_modal",   # Save button clipped at frame edge; OCR no-read
    # Corpus v2 fallback_population headroom (7 of 10 tagged cases);
    # three converted to hits by the text-anchored composite
    # fusion pass (src/vision/composite.py), and three more
    # by geometric glyph labeling (src/vision/glyphs.py) — shape-glyph
    # tools and icon-only grids/strips now carry classifier vocabulary:
    #   syn_canvas_shape_tools, syn_icon_grid_two_rows, syn_icon_only_muted.
    # What remains is the one miss with no deterministic vocabulary source:
    "syn_occlusion_banner_toolbar",    # Save's pixels are under an opaque banner; needs completion vocabulary
}


class TestContractBaseline:
    """The pinned gate report (tests/visual_benchmark/baseline_v2_contract.json)."""

    def _report(self) -> dict:
        return json.loads(BASELINE_V2.read_text(encoding="utf-8"))

    def test_report_validates(self):
        validate_report(self._report())

    def test_provider_set_is_the_contract_trio(self):
        assert self._report()["providers"] == [
            "template_registry",
            "ocr_lines",
            "contours_cv2",
        ]

    def test_report_covers_corpus(self):
        from .run import DEFAULT_CORPUS, discover_cases

        report_ids = {c["case_id"] for c in self._report()["cases"]}
        corpus_ids = {d.name for d in discover_cases(DEFAULT_CORPUS)}
        assert report_ids == corpus_ids

    def test_gate_intent_wrong_target_is_zero(self):
        # The acceptance: any wrong-target fails the task.
        intent = self._report()["aggregate"]["intent"]
        assert intent["wrong_target_rate"] == 0.0
        assert intent["stale_violation"] == 0

    def test_intent_completion_shows_tier_shift(self):
        intent = self._report()["aggregate"]["intent"]
        # Re-pinned twice: corpus v2 lowered whole-corpus
        # completion 0.727 -> 0.594, then the text-anchored composite
        # fusion pass (src/vision/composite.py) raised it to 0.6875 by
        # grounding the three spatial-grounding tagged cases. The
        # glyph labeler (src/vision/glyphs.py) raised it to 0.78125 by
        # labeling the three vocabulary-less tagged cases. The
        # frozen-report determinism test pins the exact value; this
        # guard trips on silent collapse.
        assert intent["completion"] >= 0.75

    def test_blind_lens_still_documents_dispatch_risk(self):
        # Blind top-1 on the same fused set still wrong-targets — the reason
        # region proposals exist. If this ever reads zero, re-audit the corpus traps.
        blind = self._report()["aggregate"]["blind"]
        assert blind["wrong_target_rate"] > 0.0

    def test_expected_deterministic_gaps_are_no_target(self):
        no_targets = {
            c["case_id"] for c in self._report()["cases"] if c["intent"]["outcome"] == "no_target"
        }
        assert EXPECTED_DETERMINISTIC_GAPS <= no_targets

    def test_stale_cases_record_trap_evidence_for_task_5(self):
        stale = [
            c for c in self._report()["cases"] if c["expectation"] == "stale_refusal"
        ]
        assert len(stale) == 2
        for c in stale:
            assert c["intent"]["outcome"] == "stale_ok"
            # Providers are frame-local: the trap still contains candidates.
            # The generation gate owns suppressing them at dispatch.
            assert c["intent"]["trap_proposal_count"] >= 1

    def test_every_proposal_carries_contract_provenance(self):
        for c in self._report()["cases"]:
            for p in c["proposals"]:
                assert len(p["frame_sha256"]) == 64
                assert isinstance(p["display_generation"], int)
                assert p["source"] in {
                    "template", "ocr", "contours", "composite", "learned", "coordinate_fallback"
                }
            assert [r["provider_id"] for r in c["receipts"]] == [
                "template_registry", "ocr_lines", "contours_cv2"
            ]

    def test_contract_report_deterministic(self, tmp_path):
        from .run import DEFAULT_CORPUS, run_benchmark, strip_volatile

        rerun = run_benchmark(DEFAULT_CORPUS, [], contract=True)
        assert strip_volatile(rerun) == strip_volatile(self._report())
