"""Tests for ``src/platform/capture_broker.py`` — display-generation stamping.

The broker must stamp every :class:`CaptureResult` with the live display
``topology_generation`` from :func:`probe_display_model` so downstream
consumers can map coordinate spaces. Probing failure must never break a
capture — generation 0 is the safe degradation default.
"""
from __future__ import annotations

import numpy as np
import pytest

from src.platform.capture_broker import CaptureBroker
from src.platform.contracts import CaptureResult
from src.platform.display_providers import probe_display_model
from src.platform.display_contracts import DisplayModel, DisplayOutput


def _fake_frame(width: int = 640, height: int = 480) -> np.ndarray:
    """Realistic non-black BGR frame so mss passes the black-frame check."""
    rng = np.random.default_rng(seed=0xC0FFEE)
    return rng.integers(50, 200, (height, width, 3), dtype=np.uint8)


class TestDisplayGenerationStamping:
    """display_generation on CaptureResult reflects the live probe."""

    def test_capture_window_stamps_live_generation(self, monkeypatch):
        """Real capture stamps display_generation from probe_display_model()."""
        frame = _fake_frame()
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(
            broker,
            "_capture_mss_full",
            lambda: (frame, {"x": 0, "y": 0}),
        )

        result = broker.capture_window(window_id="42")

        expected = probe_display_model().topology_generation
        assert isinstance(result, CaptureResult)
        assert result.display_generation == expected
        # coordinate_space is unchanged — still "screen_pixels" for the
        # virtual-screen mss capture path.
        assert result.coordinate_space == "screen_pixels"
        # Broker caches the model so consumers can map coordinate spaces.
        assert broker.display_model is not None
        assert broker.display_model.topology_generation == expected


    def test_capture_receipt_binds_fingerprint_outputs_dpi_and_negative_origin(
        self, monkeypatch
    ):
        frame = _fake_frame(width=3840, height=1080)
        model = DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="left",
                    physical_x=-1920,
                    physical_width=1920,
                    physical_height=1080,
                    scale=1.0,
                    effective_dpi_x=96,
                    effective_dpi_y=96,
                    generation=8,
                ),
                DisplayOutput(
                    provider_id="right",
                    physical_x=0,
                    physical_width=1920,
                    physical_height=1080,
                    scale=1.25,
                    effective_dpi_x=120,
                    effective_dpi_y=120,
                    generation=8,
                ),
            ),
            global_bounds={"left": -1920, "top": 0, "width": 3840, "height": 1080},
            topology_generation=8,
            source="win32_displayconfig",
            topology_fingerprint="c" * 64,
            provider_status="resolved",
            layout="extended",
            dpi_awareness={"resolved": True, "observed_after": "per_monitor_v2"},
        )
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(
            "src.platform.capture_broker.probe_display_model",
            lambda: model,
        )
        monkeypatch.setattr(
            broker,
            "_capture_mss_full",
            lambda: (frame, {"x": -1920, "y": 0}),
        )

        result = broker.capture_window(window_id="42", generation=3)

        assert result.display_generation == 8
        assert result.topology_fingerprint == "c" * 64
        assert result.topology_status == "resolved"
        assert result.global_bounds["left"] == -1920
        assert result.output_ids == ["left", "right"]
        assert result.dpi_awareness["observed_after"] == "per_monitor_v2"
        assert result.topology_qualified is True
        assert result.frame_origin == {"x": -1920, "y": 0}

    def test_topology_probe_precedes_frame_capture(self, monkeypatch):
        events: list[str] = []
        frame = _fake_frame()
        model = DisplayModel(
            outputs=(
                DisplayOutput(
                    provider_id="primary",
                    physical_width=640,
                    physical_height=480,
                ),
            ),
            global_bounds={"left": 0, "top": 0, "width": 640, "height": 480},
            topology_generation=1,
            source="test",
        )

        def probe():
            events.append("probe")
            return model

        def capture():
            events.append("capture")
            return frame, {"x": 0, "y": 0}

        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(
            "src.platform.capture_broker.probe_display_model",
            probe,
        )
        monkeypatch.setattr(broker, "_capture_mss_full", capture)

        broker.capture_window(window_id="42")

        assert events == ["probe", "capture"]
    def test_capture_region_stamps_live_generation(self, monkeypatch):
        """Region capture stamps display_generation identically to full capture."""
        frame = _fake_frame(width=320, height=200)
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(
            broker,
            "_capture_mss_region",
            lambda _bbox: frame,
        )

        result = broker.capture_region(
            {"left": 10, "top": 20, "width": 320, "height": 200},
            generation=5,
        )

        expected = probe_display_model().topology_generation
        assert result.display_generation == expected
        assert result.coordinate_space == "screen_pixels"
        assert result.window_generation == 5
        assert result.frame_origin == {"x": 10, "y": 20}

    def test_xwd_fallback_stamps_generation(self, monkeypatch):
        """Even degraded xwd captures carry display_generation."""
        frame = _fake_frame()
        broker = CaptureBroker(
            window_id="42",
            xwd_capture=lambda: frame,
            window_geometry=lambda: {"x": 100, "y": 200},
        )
        broker._providers = ["mss", "xwd"]
        # Force mss to produce a black frame so the broker falls through to xwd.
        monkeypatch.setattr(
            broker,
            "_capture_mss_full",
            lambda: (np.zeros((480, 640, 3), dtype=np.uint8),
                     {"x": 0, "y": 0}),
        )

        result = broker.capture_window(window_id="42")

        assert result.provider == "xwd"
        assert result.degraded_from == "mss"
        assert result.display_generation == probe_display_model().topology_generation

    def test_xwd_crop_uses_desktop_to_frame_transform(self):
        frame = _fake_frame(width=640, height=480)

        cropped = CaptureBroker._crop_screen_bbox(
            frame,
            {"left": -1820, "top": 250, "width": 100, "height": 80},
            {"x": -1920, "y": 200},
        )

        assert cropped.shape == (80, 100, 3)
        assert np.array_equal(cropped, frame[50:130, 100:200])

    def test_cached_generation_reused_across_captures(self, monkeypatch):
        """Subsequent captures reuse the cached generation (no re-probe)."""
        frame = _fake_frame()
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(
            broker,
            "_capture_mss_full",
            lambda: (frame, {"x": 0, "y": 0}),
        )

        first = broker.capture_window(window_id="a")
        cached_model = broker.display_model
        second = broker.capture_window(window_id="b")

        # Same cached DisplayModel — broker does not re-probe per capture.
        assert broker.display_model is cached_model
        assert first.display_generation == second.display_generation



class TestProbeFailureDegradesGracefully:
    """Probe failures must NOT break capture — generation 0 is the fallback."""

    def test_probe_exception_falls_back_to_zero(self, monkeypatch):
        """If probe_display_model() raises, capture still succeeds with gen=0."""
        frame = _fake_frame()

        def boom():
            raise RuntimeError("simulated probe crash")

        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(broker, "_capture_mss_full",
                            lambda: (frame, {"x": 0, "y": 0}))
        monkeypatch.setattr(
            "src.platform.capture_broker.probe_display_model",
            boom,
        )

        result = broker.capture_window(window_id="99")

        assert isinstance(result, CaptureResult)
        assert result.display_generation == 0
        # Display model stays None when probing blew up.
        assert broker.display_model is None

    def test_probe_returns_none_attribute_falls_back_to_zero(self, monkeypatch):
        """A model missing topology_generation still yields a sensible int."""
        frame = _fake_frame()

        class _Broken:
            topology_generation = None  # missing — getattr default kicks in

        monkeypatch.setattr(
            "src.platform.capture_broker.probe_display_model",
            lambda: _Broken(),
        )

        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(broker, "_capture_mss_full",
                            lambda: (frame, {"x": 0, "y": 0}))

        result = broker.capture_window(window_id="99")

        # getattr(..., 0) → 0; int(0) is fine.
        assert result.display_generation == 0

    def test_probe_success_after_prior_failure(self, monkeypatch):
        """A successful probe after a prior failure updates the cache."""
        frame = _fake_frame()
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(broker, "_capture_mss_full",
                            lambda: (frame, {"x": 0, "y": 0}))

        # First capture with broken probe.
        monkeypatch.setattr(
            "src.platform.capture_broker.probe_display_model",
            lambda: (_ for _ in ()).throw(RuntimeError("nope")),
        )
        first = broker.capture_window(window_id="a")
        assert first.display_generation == 0

        # Restore real probe; refresh should populate the cache.
        monkeypatch.undo()
        gen = broker.refresh_display_model()
        assert gen == probe_display_model().topology_generation
        assert broker.display_model is not None


class TestBackwardCompatibility:
    """Existing CaptureResult shape and to_dict/from_dict contract preserved."""

    def test_to_dict_includes_display_generation(self, monkeypatch):
        """display_generation is included in serialized receipts."""
        frame = _fake_frame()
        broker = CaptureBroker()
        broker._providers = ["mss"]
        monkeypatch.setattr(broker, "_capture_mss_full",
                            lambda: (frame, {"x": 0, "y": 0}))

        result = broker.capture_window(window_id="1")
        d = result.to_dict()
        assert "display_generation" in d
        assert isinstance(d["display_generation"], int)
        # coordinate_space string is unchanged (regression guard).
        assert d["coordinate_space"] == "screen_pixels"

    def test_from_dict_with_missing_display_generation_defaults_zero(self):
        """Old receipts without display_generation deserialize cleanly."""
        legacy = {
            "provider": "mss",
            "window_generation": 0,
            "captured_at": 1.23,
            "frame_size": [640, 480],
            "coordinate_space": "screen_pixels",
            "frame_origin": {"x": 0, "y": 0},
        }
        restored = CaptureResult.from_dict(legacy)
        assert restored.display_generation == 0
        assert restored.coordinate_space == "screen_pixels"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
