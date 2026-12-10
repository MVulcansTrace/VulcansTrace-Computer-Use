"""Windows capture boundaries: exact native window or explicit desktop."""
from __future__ import annotations

import ctypes
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win.capture import CaptureMixin  # noqa: E402


# ── mss / numpy / cv2 stubs ──────────────────────────────────────


class _FakeMSS:
    """Mimics ``mss.mss`` — exposes ``monitors`` + ``grab``."""

    def __init__(self) -> None:
        self.monitors = [
            {"left": 0, "top": 0, "width": 1920, "height": 1080},
            {"left": 0, "top": 0, "width": 1920, "height": 1080},
        ]
        self._next_frame: Any = None

    def __enter__(self) -> "_FakeMSS":
        return self

    def __exit__(self, *args: Any) -> None:
        pass

    def grab(self, monitor: dict) -> Any:
        # Build a BGR frame matching the requested size.
        import numpy as np
        w = monitor["width"]
        h = monitor["height"]
        self._next_frame = np.full((h, w, 3), 100, dtype=np.uint8)
        return self._next_frame


def _install_mss_stub(monkeypatch: Any, frame_capture: Any) -> None:
    mss_stub = types.ModuleType("mss")
    mss_stub.MSS = _FakeMSS
    monkeypatch.setitem(sys.modules, "mss", mss_stub)




# ── Bbox parsing paths ──────────────────────────────────────────


class _Host(CaptureMixin):
    """Minimal host for CaptureMixin."""


class TestScreenshotRegionBbox:
    def test_full_screen_capture_uses_virtual_desktop(self, monkeypatch):
        _install_mss_stub(monkeypatch, None)
        host = _Host()
        frame = host.screenshot_region()
        assert frame.shape == (1080, 1920, 3)
        assert host._last_capture_result.provider == "mss"

    def test_dict_bbox_left_top_width_height(self, monkeypatch):
        _install_mss_stub(monkeypatch, None)
        host = _Host()
        frame = host.screenshot_region(
            bbox={"left": 100, "top": 50, "width": 200, "height": 100}
        )
        assert frame.shape == (100, 200, 3)

    def test_dict_bbox_left_top_right_bottom(self, monkeypatch):
        """When ``right``/``bottom`` are present, derive width/height."""
        _install_mss_stub(monkeypatch, None)
        host = _Host()
        frame = host.screenshot_region(
            bbox={"left": 10, "top": 20, "right": 110, "bottom": 70}
        )
        # width = 110 - 10 = 100; height = 70 - 20 = 50.
        assert frame.shape == (50, 100, 3)

    def test_list_bbox_left_top_right_bottom(self, monkeypatch):
        _install_mss_stub(monkeypatch, None)
        host = _Host()
        frame = host.screenshot_region(bbox=[10, 20, 110, 70])
        assert frame.shape == (50, 100, 3)

    def test_minimum_one_pixel_when_bbox_zero(self, monkeypatch):
        _install_mss_stub(monkeypatch, None)
        host = _Host()
        frame = host.screenshot_region(bbox=[0, 0, 0, 0])
        # max(1, 0) keeps the monitor positive.
        assert frame.shape[0] >= 1
        assert frame.shape[1] >= 1


class TestScreenshotRegionBgraFallback:
    """When mss returns BGRA, the capture either converts with cv2 or
    strips alpha via numpy slicing."""

    def test_bgra_falls_back_to_numpy_when_no_cv2(self, monkeypatch):
        import numpy as np

        class BGRA:
            shape = (10, 20, 4)

            def __array__(self, dtype=None, copy=None) -> np.ndarray:
                return np.full((10, 20, 4), 100, dtype=np.uint8)

        class _MSS_BGRA(_FakeMSS):
            def grab(self, monitor):
                return BGRA()

        mss_stub = types.ModuleType("mss")
        mss_stub.MSS = _MSS_BGRA
        monkeypatch.setitem(sys.modules, "mss", mss_stub)

        # Do NOT install cv2 — the fallback should strip alpha via slicing.
        host = _Host()
        frame = host.screenshot_region()
        assert frame.shape == (10, 20, 3)


class TestScreenshotWrite:
    def test_screenshot_writes_png(self, monkeypatch, tmp_path):
        import cv2
        import numpy as np

        _install_mss_stub(monkeypatch, None)
        out = tmp_path / "shot.png"
        _Host().screenshot(output=str(out))
        np.testing.assert_array_equal(cv2.imread(str(out)), np.full((1080, 1920, 3), 100, dtype=np.uint8))

    def test_screenshot_without_cv2_raises(self, monkeypatch):
        _install_mss_stub(monkeypatch, None)
        monkeypatch.setitem(sys.modules, "cv2", None)
        with pytest.raises(RuntimeError, match="opencv-python"):
            _Host().screenshot(output="/tmp/should-not-exist.png")


def _native_broker(monkeypatch, native_capture):
    from src.platform.capture_broker import CaptureBroker

    broker = CaptureBroker(window_id="42")
    broker._providers = ["win32_printwindow", "mss"]
    monkeypatch.setattr(
        "src.platform.windows_window_capture.capture_windows_window", native_capture,
    )
    monkeypatch.setattr(
        broker, "_capture_mss_full",
        lambda: pytest.fail("an attached-window capture must never read the desktop"),
    )
    monkeypatch.setattr(
        broker, "_capture_mss_region",
        lambda bbox: pytest.fail("an attached region must never read desktop pixels"),
    )
    return broker


def test_native_window_capture_and_region_exclude_desktop_pixels(monkeypatch):
    import numpy as np
    from src.platform.contracts import CaptureError

    pixels = np.arange(20*30*3, dtype=np.uint8).reshape(20, 30, 3)
    identity = {
        "window_id": "42", "process_id": 7,
        "window_rect": {"left": -50, "top": 80, "width": 30, "height": 20},
    }
    broker = _native_broker(monkeypatch, lambda hwnd, **kwargs: (pixels, identity))
    result = broker.capture_window(window_id="42", window_pid=7)
    np.testing.assert_array_equal(result.frame, pixels)
    assert result.coordinate_space == "window_pixels"
    assert result.frame_origin == {"x": -50, "y": 80}
    region = broker.capture_region(
        {"left": -48, "top": 83, "width": 4, "height": 5}, window_pid=7,
    )
    np.testing.assert_array_equal(region.frame, pixels[3:8, 2:6])
    assert region.frame_origin == {"x": -48, "y": 83}
    with pytest.raises(CaptureError):
        broker.capture_region({"left": -51, "top": 80, "width": 30, "height": 20})


@pytest.mark.parametrize("changed", ["process_id", "window_rect", "black_frame"])
def test_native_renderer_refuses_unusable_or_changed_window(monkeypatch, changed):
    import numpy as np
    from src.platform import windows_window_capture as native
    from src.platform.contracts import CaptureError

    before = {
        "window_id": "42", "process_id": 7,
        "window_rect": {"left": 0, "top": 0, "width": 30, "height": 20},
    }
    after = dict(before)
    if changed == "process_id":
        after["process_id"] = 8
    elif changed == "window_rect":
        after["window_rect"] = {**before["window_rect"], "left": 1}
    renderer = MagicMock()
    renderer.identity.side_effect = [before, after]
    renderer.render.return_value = np.full(
        (20, 30, 3), 0 if changed == "black_frame" else 127, dtype=np.uint8,
    )
    monkeypatch.setattr(native, "_WindowRenderer", lambda: renderer)
    with pytest.raises(CaptureError):
        native._render_window(42, 7)


def test_failed_window_capture_retains_no_pixels_ocr_or_stale_authority(monkeypatch, tmp_path):
    import numpy as np
    from src.observability import capture_state_bundle
    from src.platform.contracts import CaptureError, CaptureResult

    def refuse(hwnd, **kwargs):
        raise CaptureError("native rendering unavailable")

    host = _Host()
    host._capture_broker = _native_broker(monkeypatch, refuse)
    host._last_capture_result = CaptureResult(
        provider="mss", frame=np.ones((40, 50, 3), dtype=np.uint8),
    )
    host.get_window_info = lambda: {"window_id": "42", "title": "Controlled window"}
    host.list_windows = lambda: []
    host.snapshot_tree = lambda: []
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda *args, **kwargs: pytest.fail("OCR must not run without scoped pixels"),
    )
    bundle = capture_state_bundle(host, tmp_path, annotate=False)
    assert "screenshot" in bundle["errors"]
    assert bundle.get("capture") is None
    assert bundle["ocr_count"] == 0
    assert not (tmp_path / "screenshot.png").exists()
    assert host.consume_capture_result() is None


def test_native_worker_timeout_refuses_instead_of_reading_the_desktop(monkeypatch):
    import subprocess
    from src.platform import windows_window_capture as native
    from src.platform.contracts import CaptureError

    def timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(native.subprocess, "run", timeout)
    broker = _native_broker(monkeypatch, native.capture_windows_window)
    with pytest.raises(CaptureError, match="worker terminated"):
        broker.capture_window(window_id="42", window_pid=7)




@pytest.mark.parametrize(
    "exists,visible,minimized,reason",
    [
        (False, True, False, "no longer exists"),
        (True, False, False, "hidden or minimized"),
        (True, True, True, "hidden or minimized"),
        (True, True, False, "identity is unavailable"),
    ],
)
def test_native_identity_refuses_missing_hidden_or_unbound_hwnd(exists, visible, minimized, reason):
    from src.platform.contracts import CaptureError
    from src.platform.windows_window_capture import _WindowRenderer

    renderer = object.__new__(_WindowRenderer)
    renderer.user = MagicMock()
    renderer.user.IsWindow.return_value = exists
    renderer.user.IsWindowVisible.return_value = visible
    renderer.user.IsIconic.return_value = minimized
    renderer.user.GetWindowThreadProcessId.return_value = 0
    with pytest.raises(CaptureError, match=reason):
        renderer.identity(42)




def test_native_receipt_binding_refuses_stale_probe_geometry(monkeypatch):
    """Worker identity disagrees with the live probe → refuse."""
    import numpy as np
    from src.platform.contracts import CaptureError
    from src.platform import windows_display_provider as provider

    pixels = np.arange(20 * 30 * 3, dtype=np.uint8).reshape(20, 30, 3)
    identity = {
        "window_id": "42", "process_id": 7,
        "window_rect": {"left": -50, "top": 80, "width": 30, "height": 20},
    }

    class _Context:
        def to_dict(self):
            return {
                "window_id": "42", "window_rect": {"left": -51, "top": 80, "width": 30, "height": 20},
                "resolved": True,
            }

        @property
        def resolved(self):
            return True

        window_rect = {"left": -51, "top": 80, "width": 30, "height": 20}

    class _DisplayModel:
        topology_generation = 1
        topology_fingerprint = "a" * 64
        provider_status = "resolved"
        global_bounds = {"left": -100, "top": 0, "width": 200, "height": 200}
        dpi_awareness = {"observed_after": "per_monitor_v2"}
        outputs: tuple = ()

    class _Host(CaptureMixin):
        window_generation = 1
        _window = SimpleNamespace(NativeWindowHandle=42)
        _window_pid = 7

    monkeypatch.setattr(provider, "probe_windows_window_context",
                        lambda *_args, **_kwargs: _Context())
    broker = _native_broker(monkeypatch, lambda hwnd, **kwargs: (pixels, identity))
    broker._display_model = _DisplayModel()
    broker._display_generation = 1
    host = _Host()
    host._capture_broker = broker
    with pytest.raises(CaptureError, match="geometry changed"):
        host.screenshot_region()
    # No successful receipt is left dangling on the host.
    assert host.consume_capture_result() is None


def test_attached_capture_cannot_fall_back_when_native_identity_is_missing(monkeypatch):
    from src.platform.contracts import CaptureError

    for hwnd, pid in ((0, 7), (42, None)):
        host = _Host()
        host._window = SimpleNamespace(NativeWindowHandle=hwnd)
        host._window_pid = pid
        host._capture_broker = _native_broker(
            monkeypatch, lambda *args, **kwargs: pytest.fail("missing identity must refuse before capture"),
        )
        with pytest.raises(CaptureError, match="exact HWND"):
            host.screenshot_region()
        assert host.consume_capture_result() is None


def test_capture_refuses_attachment_generation_change_during_render(monkeypatch):
    import numpy as np
    from src.platform.contracts import CaptureError

    host = _Host()
    host._window = SimpleNamespace(NativeWindowHandle=42)
    host._window_pid = 7
    host.window_generation = 1

    def capture(*args, **kwargs):
        host.window_generation = 2
        return np.full((20, 30, 3), 100, dtype=np.uint8), {
            "window_id": "42", "process_id": 7,
            "window_rect": {"left": 0, "top": 0, "width": 30, "height": 20},
        }

    host._capture_broker = _native_broker(monkeypatch, capture)
    with pytest.raises(CaptureError, match="attachment changed"):
        host.screenshot_region()
    assert host.consume_capture_result() is None
