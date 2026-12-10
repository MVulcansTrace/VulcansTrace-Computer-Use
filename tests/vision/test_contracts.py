"""RegionProposal contract tests.

Pure construction and collection tests; no cv2/numpy frames needed (the
``frame`` argument is opaque to the contracts).
"""

from __future__ import annotations

import pytest

from src.vision.contracts import (
    SOURCE_ORDER,
    VISION_CONTRACTS_VERSION,
    ProposalSet,
    ProposalSource,
    ProviderReceipt,
    RegionProposal,
    RegionProposalProvider,
    collect_proposals,
    dedupe_proposals,
)

SHA = "a" * 64
SHA_B = "b" * 64


def _prop(**over) -> RegionProposal:
    base = dict(
        region={"left": 10, "top": 10, "width": 40, "height": 20},
        source=ProposalSource.OCR.value,
        provider_id="ocr0",
        frame_sha256=SHA,
        display_generation=1,
        label="OK",
        kind="button",
        confidence=0.9,
    )
    base.update(over)
    return RegionProposal(**base)


# ── Validation ─────────────────────────────────────────────────────────────

class TestRegionProposalValidation:
    def test_minimal_construction(self):
        p = _prop()
        assert p.source == "ocr"
        assert p.also_proposed_by == []

    def test_frame_hash_mandatory(self):
        with pytest.raises(ValueError, match="frame_sha256"):
            _prop(frame_sha256="")

    def test_frame_hash_length(self):
        with pytest.raises(ValueError, match="frame_sha256"):
            _prop(frame_sha256="abc")

    def test_generation_mandatory_int(self):
        with pytest.raises(ValueError, match="display_generation"):
            _prop(display_generation="1")

    def test_generation_rejects_bool(self):
        with pytest.raises(ValueError, match="display_generation"):
            _prop(display_generation=True)

    def test_confidence_range(self):
        with pytest.raises(ValueError, match="confidence"):
            _prop(confidence=1.5)
        with pytest.raises(ValueError, match="confidence"):
            _prop(confidence=-0.1)

    def test_learned_requires_model_version(self):
        with pytest.raises(ValueError, match="model_version"):
            _prop(source="learned")

    def test_learned_with_model_version_ok(self):
        p = _prop(source="learned", model_version="uidet-v1.2.3")
        assert p.model_version == "uidet-v1.2.3"

    def test_deterministic_rejects_model_version(self):
        with pytest.raises(ValueError, match="deterministic"):
            _prop(source="ocr", model_version="nope")

    def test_unknown_source_rejected(self):
        with pytest.raises(ValueError, match="source"):
            _prop(source="magic")

    def test_region_must_be_positive(self):
        with pytest.raises(ValueError, match="positive"):
            _prop(region={"left": 0, "top": 0, "width": 0, "height": 5})

    def test_provider_id_required(self):
        with pytest.raises(ValueError, match="provider_id"):
            _prop(provider_id="")


# ── Enum wire values ───────────────────────────────────────────────────────

class TestProposalSource:
    def test_wire_values_stable(self):
        # Journal-persistent; renaming is a schema bump.
        assert ProposalSource.TEMPLATE.value == "template"
        assert ProposalSource.OCR.value == "ocr"
        assert ProposalSource.CONTOURS.value == "contours"
        # Fusion-derived composites (text-anchored
        # graphics), not a provider — see src/vision/composite.py.
        assert ProposalSource.COMPOSITE.value == "composite"
        assert ProposalSource.LEARNED.value == "learned"
        assert ProposalSource.COORDINATE_FALLBACK.value == "coordinate_fallback"

    def test_source_order_is_master_plan_order(self):
        assert [s.value for s in SOURCE_ORDER] == [
            "template",
            "ocr",
            "contours",
            "composite",
            "learned",
            "coordinate_fallback",
        ]


# ── Serialization ──────────────────────────────────────────────────────────

class TestRoundTrip:
    def test_proposal_round_trip(self):
        p = _prop(also_proposed_by=["contours0"])
        assert RegionProposal.from_dict(p.to_dict()) == p

    def test_proposal_from_dict_ignores_unknown_keys(self):
        d = _prop().to_dict()
        d["future_field"] = 1
        p = RegionProposal.from_dict(d)
        assert not hasattr(p, "future_field")

    def test_receipt_round_trip(self):
        r = ProviderReceipt(
            provider_id="ocr0", source="ocr", proposal_count=3, latency_ms=12.5, error=""
        )
        assert ProviderReceipt.from_dict(r.to_dict()) == r

    def test_set_round_trip(self):
        s = ProposalSet(
            frame_sha256=SHA,
            display_generation=2,
            proposals=[_prop(display_generation=2)],
            provider_receipts=[
                ProviderReceipt("ocr0", "ocr", 1, 3.0),
                ProviderReceipt("learned0", "learned", 0, 0.4, error="ImportError: no model"),
            ],
        )
        assert ProposalSet.from_dict(s.to_dict()) == s

    def test_set_rejects_mixed_frames(self):
        with pytest.raises(ValueError, match="different frame"):
            ProposalSet(
                frame_sha256=SHA,
                display_generation=1,
                proposals=[_prop(frame_sha256=SHA_B)],
            )

    def test_set_rejects_mixed_generations(self):
        with pytest.raises(ValueError, match="generation"):
            ProposalSet(
                frame_sha256=SHA,
                display_generation=1,
                proposals=[_prop(display_generation=2)],
            )


# ── Dedupe ─────────────────────────────────────────────────────────────────

class TestDedupe:
    def test_overlapping_merges_with_provenance(self):
        first = _prop(provider_id="ocr0", confidence=0.9)
        dupe = _prop(provider_id="contours0", source="contours",
                     region={"left": 12, "top": 11, "width": 40, "height": 20})
        kept = dedupe_proposals([first, dupe])
        assert kept == [first]
        assert kept[0].also_proposed_by == ["contours0"]

    def test_disjoint_kept(self):
        a = _prop()
        b = _prop(region={"left": 300, "top": 300, "width": 40, "height": 20})
        assert dedupe_proposals([a, b]) == [a, b]

    def test_below_threshold_kept(self):
        a = _prop()
        # Overlap is 10x20 out of union 40x20+40x20-200 = 1400 → 0.14 < 0.5.
        b = _prop(region={"left": 40, "top": 10, "width": 40, "height": 20})
        assert len(dedupe_proposals([a, b])) == 2

    def test_deterministic(self):
        props = [_prop(provider_id=f"p{i}", confidence=0.5 + i * 0.01) for i in range(5)]
        assert dedupe_proposals(props) == dedupe_proposals(list(props))


# ── Collection ─────────────────────────────────────────────────────────────

class _StubProvider:
    def __init__(self, source, provider_id, proposals=(), raises=None):
        self.source = source
        self.provider_id = provider_id
        self._proposals = list(proposals)
        self._raises = raises

    def propose(self, frame, *, display_generation):
        if self._raises is not None:
            raise self._raises
        return list(self._proposals)


class TestCollectProposals:
    def test_protocol_check(self):
        assert isinstance(_StubProvider("ocr", "x"), RegionProposalProvider)

    def test_precedence_regardless_of_registration_order(self):
        ocr = _StubProvider("ocr", "ocr0", [_prop(provider_id="ocr0")])
        tpl = _StubProvider(
            "template", "tpl0",
            [_prop(provider_id="tpl0", source="template",
                   region={"left": 500, "top": 10, "width": 40, "height": 20})],
        )
        # Registered OCR-first; template must still win precedence.
        s = collect_proposals(None, [ocr, tpl], frame_sha256=SHA, display_generation=1)
        assert [p.provider_id for p in s.proposals] == ["tpl0", "ocr0"]
        assert [r.provider_id for r in s.provider_receipts] == ["tpl0", "ocr0"]

    def test_provider_error_degrades_not_fails(self):
        bad = _StubProvider("template", "tpl0", raises=RuntimeError("boom"))
        good = _StubProvider("ocr", "ocr0", [_prop()])
        s = collect_proposals(None, [bad, good], frame_sha256=SHA, display_generation=1)
        assert len(s.proposals) == 1
        err = s.provider_receipts[0]
        assert err.provider_id == "tpl0"
        assert err.error.startswith("RuntimeError")
        assert err.proposal_count == 0

    def test_wrong_frame_proposal_rejected(self):
        bad = _StubProvider("ocr", "ocr0", [_prop(frame_sha256=SHA_B)])
        with pytest.raises(ValueError, match="different frame"):
            collect_proposals(None, [bad], frame_sha256=SHA, display_generation=1)

    def test_wrong_generation_proposal_rejected(self):
        bad = _StubProvider("ocr", "ocr0", [_prop(display_generation=9)])
        with pytest.raises(ValueError, match="generation"):
            collect_proposals(None, [bad], frame_sha256=SHA, display_generation=1)

    def test_confidence_sorted_within_provider(self):
        low = _prop(confidence=0.4, region={"left": 300, "top": 10, "width": 40, "height": 20})
        high = _prop(confidence=0.95)
        p = _StubProvider("ocr", "ocr0", [low, high])
        s = collect_proposals(None, [p], frame_sha256=SHA, display_generation=1)
        assert [x.confidence for x in s.proposals] == [0.95, 0.4]

    def test_clock_seam_records_latency(self):
        ticks = iter([100.0, 100.0123])
        p = _StubProvider("ocr", "ocr0", [_prop()])
        s = collect_proposals(
            None, [p], frame_sha256=SHA, display_generation=1, clock=lambda: next(ticks)
        )
        assert s.provider_receipts[0].latency_ms == pytest.approx(12.3)

    def test_empty_provider_set_is_valid(self):
        s = collect_proposals(None, [], frame_sha256=SHA, display_generation=1)
        assert s.proposals == []
        assert s.provider_receipts == []


def test_version_constant():
    assert VISION_CONTRACTS_VERSION == 1
