"""Tests for ``src/platform/display_providers.py`` — display topology probing."""
from __future__ import annotations

import pytest

from src.platform.display_contracts import DisplayModel, DisplayOutput
from src.platform.display_providers import (
    _compute_global_bounds,
    parse_xrandr,
    probe_display_model,
    probe_mss_only,
    probe_xrandr,
    reconcile_with_mss,
)
from src.platform import display_providers


# ── XRandR parser ───────────────────────────────────────────────────────


_SAMPLE_SINGLE = """\
Screen 0: minimum 320 x 200, current 2560 x 1440, maximum 16384 x 16384
rdp-0 connected primary 2560x1440+0+0 (normal left inverted right x axis y axis) 677mm x 381mm
   2560x1440     59.95*+
"""

_SAMPLE_DUAL = """\
Screen 0: minimum 320 x 200, current 3840 x 1080, maximum 16384 x 16384
DP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis) 527mm x 296mm
   1920x1080     60.00*+   59.93+
HDMI-1 connected 1920x1080+1920+0 (normal left inverted right x axis y axis) 527mm x 296mm
   1920x1080     60.00*+
DP-2 disconnected (normal left inverted right x axis y axis)
"""

_SAMPLE_NEGATIVE = """\
Screen 0: minimum 320 x 200, current 3840 x 1080, maximum 16384 x 16384
DP-0 connected 1920x1080-1920+0 (normal left inverted right x axis y axis) 527mm x 296mm
   1920x1080     60.00*+
DP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis) 527mm x 296mm
   1920x1080     60.00*+
"""


class TestParseXrandr:
    def test_single_output(self):
        outputs = parse_xrandr(_SAMPLE_SINGLE)
        assert len(outputs) == 1
        out = outputs[0]
        assert out.provider_id == "rdp-0"
        assert out.primary
        assert out.physical_width == 2560
        assert out.physical_height == 1440
        assert out.mode.refresh_hz == 59.95
        assert out.source == "xrandr"

    def test_dual_output(self):
        outputs = parse_xrandr(_SAMPLE_DUAL)
        assert len(outputs) == 2  # DP-2 disconnected is skipped
        assert outputs[0].provider_id == "DP-1"
        assert outputs[0].primary
        assert outputs[1].provider_id == "HDMI-1"
        assert not outputs[1].primary
        assert outputs[1].physical_x == 1920

    def test_negative_origin(self):
        outputs = parse_xrandr(_SAMPLE_NEGATIVE)
        assert len(outputs) == 2
        assert outputs[0].provider_id == "DP-0"
        assert outputs[0].physical_x == -1920
        assert outputs[1].provider_id == "DP-1"
        assert outputs[1].physical_x == 0

    def test_empty_output(self):
        outputs = parse_xrandr("")
        assert outputs == []

    def test_disconnected_skipped(self):
        text = "DP-2 disconnected (normal left inverted right x axis y axis)\n"
        assert parse_xrandr(text) == []


# ── Global bounds computation ───────────────────────────────────────────


class TestGlobalBounds:
    def test_single(self):
        outputs = [DisplayOutput(provider_id="A", physical_width=1920, physical_height=1080)]
        bounds = _compute_global_bounds(outputs)
        assert bounds == {"left": 0, "top": 0, "width": 1920, "height": 1080}

    def test_dual_side_by_side(self):
        outputs = [
            DisplayOutput(provider_id="A", physical_x=0, physical_width=1920, physical_height=1080),
            DisplayOutput(provider_id="B", physical_x=1920, physical_width=1920, physical_height=1080),
        ]
        bounds = _compute_global_bounds(outputs)
        assert bounds["width"] == 3840

    def test_negative_origin(self):
        outputs = [
            DisplayOutput(provider_id="A", physical_x=-1920, physical_width=1920, physical_height=1080),
            DisplayOutput(provider_id="B", physical_x=0, physical_width=1920, physical_height=1080),
        ]
        bounds = _compute_global_bounds(outputs)
        assert bounds["left"] == -1920
        assert bounds["width"] == 3840

    def test_empty(self):
        assert _compute_global_bounds([]) == {"left": 0, "top": 0, "width": 0, "height": 0}


# ── Reconciliation ──────────────────────────────────────────────────────


class TestReconcileWithMss:
    def test_matching(self):
        model = DisplayModel(
            outputs=(DisplayOutput(provider_id="A", physical_width=1920, physical_height=1080),),
            global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
            source="xrandr",
        )
        mss_monitors = [
            {"left": 0, "top": 0, "width": 1920, "height": 1080},  # virtual
            {"left": 0, "top": 0, "width": 1920, "height": 1080},  # individual
        ]
        _, mismatches = reconcile_with_mss(model, mss_monitors)
        assert mismatches == []

    def test_width_mismatch(self):
        model = DisplayModel(
            outputs=(DisplayOutput(provider_id="A", physical_width=1920, physical_height=1080),),
            global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
            source="xrandr",
        )
        mss_monitors = [
            {"left": 0, "top": 0, "width": 2560, "height": 1080},
            {"left": 0, "top": 0, "width": 2560, "height": 1080},
        ]
        _, mismatches = reconcile_with_mss(model, mss_monitors)
        assert any("width" in m for m in mismatches)


# ─── probe_display_model (live) ─────────────────────────────────────────


class TestProbeDisplayModel:
    def test_returns_model(self):
        """On the test host, probe_display_model must return something."""
        model = probe_display_model()
        assert isinstance(model, DisplayModel)
        assert model.source in ("xrandr", "mss", "fallback")

    def test_xrandr_available_on_host(self):
        """The test host has xrandr — verify it's used."""
        model = probe_xrandr()
        if model is not None:
            assert model.source == "xrandr"
            assert len(model.outputs) >= 1

    def test_probe_stable_generation(self):
        """Repeated probes with unchanged topology have stable generation."""
        m1 = probe_display_model()
        m2 = probe_display_model()
        assert m1.topology_generation == m2.topology_generation

    def test_generation_increments_when_geometry_changes(self, monkeypatch):
        first = DisplayModel(
            outputs=(DisplayOutput(
                provider_id="DP-1", physical_width=1920, physical_height=1080,
            ),),
            global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
            source="xrandr",
        )
        moved = DisplayModel(
            outputs=(DisplayOutput(
                provider_id="DP-1", physical_x=-1920,
                physical_width=1920, physical_height=1080,
            ),),
            global_bounds={"left": -1920, "top": 0, "width": 1920, "height": 1080},
            source="xrandr",
        )
        models = iter((first, first, moved))
        monkeypatch.setattr(display_providers, "_last_topology_signature", None)
        monkeypatch.setattr(display_providers, "_topology_generation", 0)
        monkeypatch.setattr(display_providers, "probe_xrandr", lambda: next(models))

        generation_1 = display_providers.probe_display_model().topology_generation
        generation_1_again = display_providers.probe_display_model().topology_generation
        generation_2 = display_providers.probe_display_model().topology_generation

        assert (generation_1, generation_1_again, generation_2) == (1, 1, 2)

    def test_mss_fallback(self):
        """probe_mss_only returns a model or None — never raises."""
        model = probe_mss_only()
        if model is not None:
            assert model.source == "mss"
            assert len(model.outputs) == 1
