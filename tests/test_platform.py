"""Tests for src/platform/contracts.py and src/platform/factory.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest
from tests.authority_helpers import best_effort_operation

from src.platform.contracts import (
    ApplicationIdentity,
    CaptureError,
    CaptureResult,
    InputError,
    InputResult,
    PlatformCapabilities,
    PlatformError,
    WindowNotFoundError,
    WindowRef,
    WorkerError,
)
from src.platform.factory import (
    Platform,
    create_platform,
    detect_display_server,
    probe_capabilities,
)


# ── WindowRef ─────────────────────────────────────────────────────────


def test_window_ref_round_trip():
    ref = WindowRef(
        platform="x11",
        native_id="0x60000f",
        generation=4,
        pid=1234,
        title="VulcansTrace",
        bbox={"left": 20, "top": 40, "width": 1280, "height": 800},
        modal=False,
        focused=True,
        source="ewmh",
    )
    d = ref.to_dict()
    restored = WindowRef.from_dict(d)
    assert restored == ref


def test_window_ref_from_dict_ignores_unknown_keys():
    d = {"platform": "x11", "native_id": "0x1", "bogus_key": 42}
    ref = WindowRef.from_dict(d)
    assert ref.platform == "x11"
    assert ref.native_id == "0x1"
    assert not hasattr(ref, "bogus_key")


def test_window_ref_json_serialisable():
    ref = WindowRef(platform="x11", native_id="0x1", generation=1)
    text = json.dumps(ref.to_dict())
    restored = WindowRef.from_dict(json.loads(text))
    assert restored == ref


def test_application_identity_keeps_pid_sources_separate():
    identity = ApplicationIdentity(
        window_id="0x60000f",
        title="VulcansTrace",
        launch_pid=37,
        agent_pid=37,
        window_pid=8037,
        atspi_pid=12037,
        provenance={
            "launch_pid": "subprocess.Popen",
            "window_pid": "X11",
            "atspi_pid": "AT-SPI title match",
        },
        relations={
            "window_pid_to_atspi_pid": (
                "namespace_mismatch_reconciled_by_title"
            )
        },
    )

    restored = ApplicationIdentity.from_dict(
        json.loads(json.dumps(identity.to_dict()))
    )

    assert restored == identity
    assert restored.authoritative == "window_id"
    assert restored.window_pid != restored.atspi_pid


# ── CaptureResult ─────────────────────────────────────────────────────


def test_capture_result_round_trip():
    cr = CaptureResult(
        provider="xwd",
        window_generation=4,
        captured_at=12345.67,
        frame_size=[1280, 800],
        coordinate_space="window_pixels",
        degraded_from="mss",
        degraded_reason="near_black_frame",
    )
    d = cr.to_dict()
    assert "frame" not in d  # numpy array excluded
    restored = CaptureResult.from_dict(d)
    assert restored.provider == "xwd"
    assert restored.degraded_from == "mss"


def test_capture_result_frame_excluded_from_dict():
    cr = CaptureResult(provider="mss", frame="fake_ndarray")
    d = cr.to_dict()
    assert "frame" not in d


# ── InputResult ───────────────────────────────────────────────────────


def test_input_result_round_trip():
    ir = InputResult(
        driver="xdotool",
        outcome="applied",
        delivery_confirmed=False,
        requested={"x": 320, "y": 240},
        resolved_screen={"x": 1140, "y": 390},
        window_generation=8,
        focus_verified=True,
        readback_verified=False,
        detail="xclip_paste:clipboard_restored",
    )
    d = ir.to_dict()
    restored = InputResult.from_dict(d)
    assert restored == ir


def test_input_result_json_serialisable():
    ir = InputResult(driver="atspi_action", outcome="applied", action="click")
    text = json.dumps(ir.to_dict())
    restored = InputResult.from_dict(json.loads(text))
    assert restored.driver == "atspi_action"


# ── PlatformCapabilities ──────────────────────────────────────────────


def test_capabilities_round_trip():
    caps = PlatformCapabilities(
        platform="x11",
        display=":0",
        atspi_available=True,
        input_drivers=["atspi_action", "xdotool"],
        capture_providers=["mss", "xwd"],
        window_enumeration="ewmh",
        accessibility_enabled=True,
        registered_apps=5,
    )
    d = caps.to_dict()
    restored = PlatformCapabilities.from_dict(d)
    assert restored == caps


def test_capabilities_defaults():
    caps = PlatformCapabilities()
    assert caps.platform == ""
    assert caps.atspi_available is False
    assert caps.input_drivers == []
    assert caps.registered_apps == 0


# ── Error hierarchy ───────────────────────────────────────────────────


def test_error_hierarchy():
    assert issubclass(WindowNotFoundError, PlatformError)
    assert issubclass(CaptureError, PlatformError)
    assert issubclass(InputError, PlatformError)
    assert issubclass(WorkerError, PlatformError)
    assert issubclass(PlatformError, Exception)


# ── Factory ───────────────────────────────────────────────────────────


def test_detect_display_server_x11(monkeypatch):
    monkeypatch.setenv("XDG_SESSION_TYPE", "x11")
    assert detect_display_server() == "x11"


def test_detect_display_server_wayland(monkeypatch):
    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    assert detect_display_server() == "wayland"


def test_detect_display_server_fallback_display(monkeypatch):
    monkeypatch.delenv("XDG_SESSION_TYPE", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    assert detect_display_server() == "x11"


def test_probe_capabilities_returns_valid_structure():
    caps = probe_capabilities("x11")
    assert isinstance(caps, PlatformCapabilities)
    assert isinstance(caps.input_drivers, list)
    assert isinstance(caps.capture_providers, list)
    d = caps.to_dict()
    assert json.dumps(d)  # must be JSON-serialisable


def test_create_platform_with_explicit_backend():
    """Passing an explicit backend skips auto-detection."""

    class _FakeBackend:
        pass

    platform = create_platform(backend=_FakeBackend())
    assert isinstance(platform, Platform)
    assert isinstance(platform.backend, _FakeBackend)
    assert isinstance(platform.capabilities, PlatformCapabilities)


def test_platform_close_detaches_worker_and_owner():
    """Closing cannot leave a dead worker client attached to its backend."""

    class _FakeClient:
        def __init__(self):
            self.stops = 0

        def stop(self):
            self.stops += 1

    class _FakeBackend:
        pass

    backend = _FakeBackend()
    client = _FakeClient()
    platform = Platform(
        backend,
        PlatformCapabilities(platform="x11"),
        a11y_client=client,
    )
    backend._a11y_client = client
    backend._atspi = True
    backend._input_router = object()
    backend._platform_owner = platform

    platform.close()

    assert client.stops == 1
    assert platform.a11y_client is None
    assert backend._a11y_client is None
    assert backend._atspi is False
    assert backend._input_router is None
    assert backend._platform_owner is None


def test_production_linux_factory_never_imports_atspi_in_parent():
    """Gio portals may run in the parent, but crash-prone libatspi may not."""
    if sys.platform != "linux":
        pytest.skip("Linux-only crash-isolation boundary")

    code = """
import json
import sys
from src.backends.linux import LinuxBackend
from src.platform.factory import ensure_backend_services

bundle = ensure_backend_services(LinuxBackend())
try:
        print(json.dumps({
            "worker_alive": bool(bundle.a11y_client and bundle.a11y_client.alive),
            "parent_has_atspi": "gi.repository.Atspi" in sys.modules,
        }))
finally:
    bundle.close()
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    boundary = json.loads(result.stdout.strip())
    assert boundary["worker_alive"] is True
    assert boundary["parent_has_atspi"] is False


# ── Launch env ────────────────────────────────────────────────────────


def test_launch_injects_avalonia_accessibility(monkeypatch):
    """LinuxBackend.launch() injects AVALONIA_ACCESSIBILITY=1."""
    import subprocess as _sp

    captured_env = {}

    class _FakePopen:
        def __init__(self, *args, **kwargs):
            captured_env.update(kwargs.get("env", {}))
            self.pid = 9999

    monkeypatch.setattr(_sp, "Popen", _FakePopen)

    from src.backends.linux import LinuxBackend

    backend = LinuxBackend()
    with best_effort_operation("launch"):
        pid = backend.launch("/bin/true", wait=0)
    assert captured_env.get("AVALONIA_ACCESSIBILITY") == "1"


def test_launch_splits_multi_word_exe(monkeypatch):
    """launch() shell-splits a multi-word exe into argv (no shell).

    The canonical scenario catalog ships ``dotnet run --project …``
    as the app exe; passing the whole string as one argv element
    fails with ENOENT (found by the first live campaign smoke).
    """
    import subprocess as _sp

    captured = {}

    class _FakePopen:
        def __init__(self, *args, **kwargs):
            # Identify the app launch by its injected env; launch()'s
            # pre-launch snapshot and window poll also spawn xdotool
            # helpers through the same patched Popen.
            env = kwargs.get("env") or {}
            if env.get("AVALONIA_ACCESSIBILITY") == "1":
                captured["cmd"] = args[0] if args else kwargs.get("args")
                captured["shell"] = kwargs.get("shell")
            self.pid = 9999

    monkeypatch.setattr(_sp, "Popen", _FakePopen)

    from src.backends.linux import LinuxBackend

    backend = LinuxBackend()
    with best_effort_operation("launch"):
        backend.launch("dotnet run --project /tmp/App/App.csproj", wait=0)
    assert captured["cmd"] == [
        "dotnet",
        "run",
        "--project",
        "/tmp/App/App.csproj",
    ]
    assert captured["shell"] is False


def test_launch_env_override_wins(monkeypatch):
    """Caller-supplied env overrides the injected default."""
    import subprocess as _sp

    captured_env = {}

    class _FakePopen:
        def __init__(self, *args, **kwargs):
            captured_env.update(kwargs.get("env", {}))
            self.pid = 9999

    monkeypatch.setattr(_sp, "Popen", _FakePopen)

    from src.backends.linux import LinuxBackend

    backend = LinuxBackend()
    with best_effort_operation("launch"):
        backend.launch("/bin/true", wait=0, env={"AVALONIA_ACCESSIBILITY": "0"})
    assert captured_env.get("AVALONIA_ACCESSIBILITY") == "0"


# ── CaptureBroker ────────────────────────────────────────────────────


def test_is_black_frame_true_for_zeros():
    """All-zero frame is detected as black."""
    import numpy as np
    from src.platform.capture_broker import is_black_frame

    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    assert is_black_frame(frame) is True


def test_is_black_frame_false_for_dark_app():
    """Dark-themed app (low mean, high variance) is NOT black."""
    import numpy as np
    from src.platform.capture_broker import is_black_frame

    # Simulate a dark UI: mostly dark pixels with some bright text/borders
    frame = np.zeros((100, 100, 3), dtype=np.uint8)
    frame[10:20, 10:90, :] = 200  # bright text line
    frame[50:55, 30:70, :] = 180  # another element
    # Mean will be low (~15) but variance will be high
    assert is_black_frame(frame) is False


def test_is_black_frame_false_for_normal():
    """Normal screenshot is not black."""
    import numpy as np
    from src.platform.capture_broker import is_black_frame

    frame = np.random.randint(50, 200, (100, 100, 3), dtype=np.uint8)
    assert is_black_frame(frame) is False


def test_capture_broker_probes_providers():
    """CaptureBroker detects available providers."""
    from src.platform.capture_broker import CaptureBroker

    broker = CaptureBroker()
    providers = broker.providers
    assert isinstance(providers, list)
    # At least one provider should be available in the test environment
    assert len(providers) >= 1


def test_capture_broker_capture_window_returns_receipt(monkeypatch):
    """capture_window returns a CaptureResult with provider info."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker
    from src.platform.contracts import CaptureResult

    fake_frame = np.random.randint(50, 200, (480, 640, 3), dtype=np.uint8)
    broker = CaptureBroker()
    broker._providers = ["mss"]
    monkeypatch.setattr(
        broker,
        "_capture_mss_full",
        lambda: (fake_frame, {"x": -10, "y": 20}),
    )
    result = broker.capture_window(window_id="12345")

    assert isinstance(result, CaptureResult)
    assert result.provider == "mss"
    assert result.frame is fake_frame
    assert result.frame_size == [640, 480]
    assert result.frame_origin == {"x": -10, "y": 20}
    assert result.coordinate_space == "screen_pixels"
    assert result.captured_at > 0


def test_capture_broker_capture_window_raises_on_failure(monkeypatch):
    """capture_window raises CaptureError when all providers fail."""
    from src.platform.capture_broker import CaptureBroker
    from src.platform.contracts import CaptureError

    def failing_capture():
        raise RuntimeError("no display")

    broker = CaptureBroker()
    broker._providers = ["mss"]
    monkeypatch.setattr(broker, "_capture_mss_full", failing_capture)
    with pytest.raises(CaptureError, match="all capture providers failed"):
        broker.capture_window()


def test_capture_broker_xwd_fallback_receipt_and_region_translation(
    monkeypatch,
):
    """xwd receipts disclose degradation and crop screen coords correctly."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    frame = np.arange(100 * 120 * 3, dtype=np.uint8).reshape(100, 120, 3)
    broker = CaptureBroker(
        window_id="42",
        xwd_capture=lambda: frame,
        window_geometry=lambda: {"x": 500, "y": 300},
    )
    broker._providers = ["mss", "xwd"]
    monkeypatch.setattr(
        broker,
        "_capture_mss_region",
        lambda _bbox: np.zeros((20, 30, 3), dtype=np.uint8),
    )

    result = broker.capture_region(
        {"left": 510, "top": 305, "width": 30, "height": 20},
        generation=7,
    )

    assert result.provider == "xwd"
    assert result.degraded_from == "mss"
    assert result.window_generation == 7
    assert result.frame_origin == {"x": 510, "y": 305}
    assert result.frame.shape == (20, 30, 3)
    assert np.array_equal(result.frame, frame[5:25, 10:40])


def test_capture_broker_prefers_xshm_when_mss_black(monkeypatch):
    """xshm_ctypes is selected over xwd when mss returns a black frame."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 127, dtype=np.uint8)
    broker = CaptureBroker(window_id="42")
    broker._providers = ["mss", "xshm_ctypes", "xwd"]
    monkeypatch.setattr(
        broker, "_capture_mss_full", lambda: (black, {"x": 0, "y": 0})
    )
    monkeypatch.setattr(broker, "_capture_xshm", lambda: content)

    result = broker.capture_window(generation=3)

    assert result.provider == "xshm_ctypes"
    assert result.frame is content
    assert result.degraded_from == "mss"
    assert result.degraded_reason == "mss: near-black frame"
    assert result.coordinate_space == "window_pixels"


def test_capture_broker_xshm_requires_managed_window_id():
    """xshm_ctypes without a managed window id fails with a truthful reason."""
    from src.platform.capture_broker import CaptureBroker
    from src.platform.contracts import CaptureError

    broker = CaptureBroker()
    broker._providers = ["xshm_ctypes"]
    with pytest.raises(CaptureError, match="managed window id"):
        broker.capture_window()


def test_capture_broker_registers_xshm_when_server_advertises_mit_shm():
    """The availability probe must reach the provider list.

    Uses xdpyinfo as an independent MIT-SHM witness so a broken probe fails
    this test instead of silently skipping it.
    """
    import os
    import shutil
    import subprocess

    from src.platform.capture_broker import CaptureBroker

    os.environ.setdefault("DISPLAY", ":0")
    xdpyinfo = shutil.which("xdpyinfo")
    if xdpyinfo is None:
        pytest.skip("xdpyinfo not installed on this host")
    try:
        out = subprocess.check_output(
            [xdpyinfo, "-queryExtensions"], text=True, timeout=10
        )
    except Exception:
        pytest.skip("cannot query the X11 extension list on this host")
    if "MIT-SHM" not in out:
        pytest.skip("X server does not advertise MIT-SHM")

    assert "xshm_ctypes" in CaptureBroker(window_id="42").providers


def test_capture_broker_falls_back_to_xwd_when_xshm_fails(monkeypatch):
    """A broken ctypes path degrades to xwd with a truthful receipt."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 200, dtype=np.uint8)
    broker = CaptureBroker(window_id="42", xwd_capture=lambda: content)
    broker._providers = ["mss", "xshm_ctypes", "xwd"]
    monkeypatch.setattr(
        broker, "_capture_mss_full", lambda: (black, {"x": 0, "y": 0})
    )

    def _broken_xshm():
        raise RuntimeError("simulated ctypes failure")

    monkeypatch.setattr(broker, "_capture_xshm", _broken_xshm)

    result = broker.capture_window()

    assert result.provider == "xwd"
    assert result.frame is content
    assert result.degraded_from == "mss"
    assert "xshm_ctypes: simulated ctypes failure" in result.degraded_reason


def test_capture_broker_rejects_black_xshm_window_frame(monkeypatch):
    """A black ctypes transport frame falls through to the true xwd provider."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((24, 42, 3), dtype=np.uint8)
    content = np.full((24, 42, 3), 180, dtype=np.uint8)
    broker = CaptureBroker(window_id="42", xwd_capture=lambda: content)
    broker._providers = ["xshm_ctypes", "xwd"]
    monkeypatch.setattr(broker, "_capture_xshm", lambda: black)

    result = broker.capture_window()

    assert result.provider == "xwd"
    assert result.frame is content
    assert result.degraded_reason == "xshm_ctypes: near-black frame"


def test_capture_broker_rejects_black_xshm_region_frame(monkeypatch):
    """Region capture also rejects a black full-window ctypes frame."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((100, 120, 3), dtype=np.uint8)
    content = np.full((100, 120, 3), 180, dtype=np.uint8)
    broker = CaptureBroker(
        window_id="42",
        xwd_capture=lambda: content,
        window_geometry=lambda: {"x": 500, "y": 300},
    )
    broker._providers = ["xshm_ctypes", "xwd"]
    monkeypatch.setattr(broker, "_capture_xshm", lambda: black)

    result = broker.capture_region(
        {"left": 510, "top": 305, "width": 30, "height": 20}
    )

    assert result.provider == "xwd"
    assert result.frame.shape == (20, 30, 3)
    assert result.degraded_reason == "xshm_ctypes: near-black frame"


def test_capture_broker_should_switch_back():
    """Bidirectional switching heuristic triggers after threshold."""
    from src.platform.capture_broker import CaptureBroker

    broker = CaptureBroker()
    broker._consecutive_degraded = 0
    assert broker.should_switch_back_to_mss(probe_interval=30) is False

    broker._consecutive_degraded = 30
    if "mss" in broker.providers:
        assert broker.should_switch_back_to_mss(probe_interval=30) is True


def test_capture_broker_skips_mss_while_verdict_cached(monkeypatch):
    """Once mss degrades, subsequent captures go straight to xshm.

    WSLg's mss transport always returns black frames; probing it on every
    observe costs a full-screen grab plus a black-check for zero
    information.
    """
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 127, dtype=np.uint8)
    broker = CaptureBroker(window_id="42")
    broker._providers = ["mss", "xshm_ctypes"]
    mss_calls = {"n": 0}

    def _mss_full():
        mss_calls["n"] += 1
        return black, {"x": 0, "y": 0}

    monkeypatch.setattr(broker, "_capture_mss_full", _mss_full)
    monkeypatch.setattr(broker, "_capture_xshm", lambda: content)

    first = broker.capture_window()
    assert first.provider == "xshm_ctypes"
    assert first.degraded_reason == "mss: near-black frame"
    assert mss_calls["n"] == 1

    for _ in range(5):
        result = broker.capture_window()
        assert result.provider == "xshm_ctypes"
    assert mss_calls["n"] == 1
    assert "cached verdict" in result.degraded_reason


def test_capture_broker_reprobes_mss_after_interval(monkeypatch):
    """A degraded mss verdict expires: the interval-th capture re-probes."""
    import numpy as np
    from src.platform.capture_broker import (
        _MSS_PROBE_INTERVAL,
        CaptureBroker,
    )

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 127, dtype=np.uint8)
    broker = CaptureBroker(window_id="42")
    broker._providers = ["mss", "xshm_ctypes"]
    mss_calls = {"n": 0}

    def _mss_full():
        mss_calls["n"] += 1
        return black, {"x": 0, "y": 0}

    monkeypatch.setattr(broker, "_capture_mss_full", _mss_full)
    monkeypatch.setattr(broker, "_capture_xshm", lambda: content)

    broker.capture_window()
    assert mss_calls["n"] == 1

    for _ in range(_MSS_PROBE_INTERVAL - 1):
        broker.capture_window()
    assert mss_calls["n"] == 1, "re-probe fired before the interval elapsed"

    broker.capture_window()
    assert mss_calls["n"] == 2, "re-probe did not fire at the interval"

    # The failed re-probe re-arms a full interval, not a per-capture probe.
    for _ in range(_MSS_PROBE_INTERVAL - 2):
        broker.capture_window()
    assert mss_calls["n"] == 2


def test_capture_broker_mss_recovery_resumes_direct_mss(monkeypatch):
    """When a re-probe finds mss healthy, captures use mss again."""
    import numpy as np
    from src.platform.capture_broker import (
        _MSS_PROBE_INTERVAL,
        CaptureBroker,
    )

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 127, dtype=np.uint8)
    broker = CaptureBroker(window_id="42")
    broker._providers = ["mss", "xshm_ctypes"]
    state = {"frame": black}

    monkeypatch.setattr(
        broker,
        "_capture_mss_full",
        lambda: (state["frame"], {"x": 0, "y": 0}),
    )
    monkeypatch.setattr(broker, "_capture_xshm", lambda: content)

    assert broker.capture_window().provider == "xshm_ctypes"

    state["frame"] = content  # transport recovered
    for _ in range(_MSS_PROBE_INTERVAL):
        result = broker.capture_window()
    assert result.provider == "mss"
    assert result.degraded_from is None
    # Healthy mss is probed every capture again (no skip gate).
    assert broker.capture_window().provider == "mss"


def test_capture_broker_region_capture_skips_mss_while_cached(monkeypatch):
    """The region path honours the same skip gate as full captures."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    black = np.zeros((240, 420, 3), dtype=np.uint8)
    content = np.full((240, 420, 3), 180, dtype=np.uint8)
    broker = CaptureBroker(
        window_id="42",
        window_geometry=lambda: {"x": 0, "y": 0},
    )
    broker._providers = ["mss", "xshm_ctypes"]
    mss_calls = {"n": 0}

    def _mss_region(_bbox):
        mss_calls["n"] += 1
        return black

    monkeypatch.setattr(broker, "_capture_mss_region", _mss_region)
    monkeypatch.setattr(broker, "_capture_xshm", lambda: content)

    region = {"left": 10, "top": 10, "width": 30, "height": 20}
    first = broker.capture_region(region)
    assert first.provider == "xshm_ctypes"
    assert mss_calls["n"] == 1

    second = broker.capture_region(region)
    assert second.provider == "xshm_ctypes"
    assert mss_calls["n"] == 1
    assert "cached verdict" in second.degraded_reason


def test_capture_broker_xshm_region_passes_window_relative_bbox(monkeypatch):
    """A region inside the window is captured directly, not cropped."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    region_frame = np.full((20, 30, 3), 180, dtype=np.uint8)
    seen = {}

    broker = CaptureBroker(
        window_id="42",
        window_geometry=lambda: {
            "x": 500,
            "y": 300,
            "width": 800,
            "height": 600,
        },
    )
    broker._providers = ["xshm_ctypes"]

    def _xshm(bbox=None):
        seen["bbox"] = bbox
        assert bbox is not None
        return region_frame

    monkeypatch.setattr(broker, "_capture_xshm", _xshm)

    result = broker.capture_region(
        {"left": 510, "top": 305, "width": 30, "height": 20},
        generation=7,
    )

    assert seen["bbox"] == {"x": 10, "y": 5, "width": 30, "height": 20}
    assert result.provider == "xshm_ctypes"
    assert result.frame is region_frame
    assert result.frame_origin == {"x": 510, "y": 305}
    assert result.window_generation == 7


def test_capture_broker_xshm_region_outside_window_raises(monkeypatch):
    """Regions outside the window keep the crop path's CaptureError."""
    import numpy as np
    import pytest as _pytest
    from src.platform.capture_broker import CaptureBroker
    from src.platform.contracts import CaptureError

    content = np.full((600, 800, 3), 180, dtype=np.uint8)
    broker = CaptureBroker(
        window_id="42",
        window_geometry=lambda: {
            "x": 500,
            "y": 300,
            "width": 800,
            "height": 600,
        },
    )
    broker._providers = ["xshm_ctypes"]
    monkeypatch.setattr(broker, "_capture_xshm", lambda bbox=None: content)

    with _pytest.raises(CaptureError, match="does not intersect"):
        broker.capture_region(
            {"left": 2000, "top": 2000, "width": 30, "height": 20}
        )

    with _pytest.raises(CaptureError, match="extends outside"):
        broker.capture_region(
            {"left": 1290, "top": 300, "width": 30, "height": 20}
        )


def test_capture_broker_xshm_region_falls_back_without_window_size(
    monkeypatch,
):
    """A geometry callback without width/height keeps full-capture + crop."""
    import numpy as np
    from src.platform.capture_broker import CaptureBroker

    frame = np.arange(100 * 120 * 3, dtype=np.uint8).reshape(100, 120, 3)
    broker = CaptureBroker(
        window_id="42",
        window_geometry=lambda: {"x": 10, "y": 5},
    )
    broker._providers = ["xshm_ctypes"]

    seen = {}

    def _xshm(bbox=None):
        seen["bbox"] = bbox
        return frame

    monkeypatch.setattr(broker, "_capture_xshm", _xshm)

    result = broker.capture_region(
        {"left": 20, "top": 10, "width": 30, "height": 20}
    )

    assert seen["bbox"] is None, "no size known: full frame must be captured"
    assert result.provider == "xshm_ctypes"
    assert result.frame.shape == (20, 30, 3)
    assert np.array_equal(result.frame, frame[5:25, 10:40])


# ── InputRouter ──────────────────────────────────────────────────────


def test_input_router_probes_drivers():
    """InputRouter detects available drivers."""
    from src.platform.input_router import InputRouter

    class _FakeBackend:
        pass

    router = InputRouter(backend=_FakeBackend())
    drivers = router.drivers
    assert isinstance(drivers, list)
    assert "xdotool" in drivers  # xdotool is installed in the test env


def test_input_router_click_returns_receipt(monkeypatch):
    """click() returns InputResult with driver and coordinates."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputResult

    click_log = []

    class _FakeBackend:
        def click_at(self, x, y, button="left", clicks=1):
            click_log.append((x, y, button, clicks))

    router = InputRouter(backend=_FakeBackend())
    with best_effort_operation("act", action_type="click"):
        result = router.click(500, 300, button="left", clicks=2)

    assert isinstance(result, InputResult)
    assert result.driver == "xdotool"
    assert result.action == "click"
    assert result.resolved_screen == {"x": 500, "y": 300}
    assert result.requested == {"x": 500, "y": 300, "button": "left", "clicks": 2}
    assert click_log == [(500, 300, "left", 2)]


def test_input_router_type_text_returns_receipt(monkeypatch):
    """type_text() returns InputResult with text metadata."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputResult

    typed = []

    class _FakeBackend:
        def type_text(self, text):
            typed.append(text)

    router = InputRouter(backend=_FakeBackend())
    with best_effort_operation("act", action_type="type_text"):
        result = router.type_text("hello world")

    assert isinstance(result, InputResult)
    assert result.driver == "xdotool"
    assert result.action == "type"
    assert result.requested == {"text_length": 11}
    assert typed == ["hello world"]


def test_input_router_type_text_long_uses_xclip(monkeypatch):
    """The receipt reports the backend's actual clipboard method."""
    from src.platform.input_router import InputRouter

    class _FakeBackend:
        def type_text(self, text):
            return "xclip_paste:clipboard_restored"

    router = InputRouter(backend=_FakeBackend())
    with best_effort_operation("act", action_type="type_text"):
        result = router.type_text("x" * 300)
    assert result.method == "xclip_paste:clipboard_restored"
    assert result.driver == "xdotool"


def test_input_router_press_key_returns_receipt(monkeypatch):
    """press_key() returns InputResult."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputResult

    keys = []

    class _FakeBackend:
        def press_key(self, key):
            keys.append(key)

    router = InputRouter(backend=_FakeBackend())
    with best_effort_operation("act", action_type="press_key"):
        result = router.press_key("Return")

    assert isinstance(result, InputResult)
    assert result.driver == "xdotool"
    assert result.action == "key"
    assert result.requested == {"key": "Return"}
    assert keys == ["Return"]


def test_input_router_click_raises_input_error(monkeypatch):
    """A failed click reports not_applied and still releases modifiers."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputError

    class _FakeBackend:
        def click_at(self, x, y, **kw):
            raise RuntimeError("no display")

    router = InputRouter(backend=_FakeBackend())
    monkeypatch.setenv("VTCU_INPUT_TIMING", "1")
    released = []
    monkeypatch.setattr(
        router,
        "_release_modifiers",
        lambda: released.append(True) or "modifiers_released",
    )

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(InputError, match="click failed") as exc_info:
            router.click(100, 200)
    assert exc_info.value.outcome == "not_applied"
    assert exc_info.value.timing["dispatch_ms"] >= 0.0
    assert exc_info.value.timing["post_release_ms"] >= 0.0
    assert released == [True]


def test_worker_spawn_timing_is_complete_and_instance_scoped():
    from src.platform.a11y_client import A11yClient

    first = A11yClient()
    second = A11yClient()
    first._record_spawn_timing(12.5, failed=False)
    first._record_spawn_timing(30.0, failed=True)
    second._record_spawn_timing(7.0, failed=False)

    assert first.consume_spawn_timing() == {
        "count": 2,
        "failures": 1,
        "total_ms": 42.5,
        "max_ms": 30.0,
        "last_spawn_ms": 30.0,
    }
    assert first.consume_spawn_timing() == {
        "count": 0,
        "failures": 0,
        "total_ms": 0.0,
        "max_ms": None,
        "last_spawn_ms": None,
    }
    assert second.consume_spawn_timing()["total_ms"] == 7.0


def test_worker_spawn_timing_records_failed_complete_attempt(monkeypatch):
    from src.platform.a11y_client import A11yClient

    client = A11yClient()
    monkeypatch.setenv("VTCU_AUTHORITY_TIMING", "1")

    def fail_spawn():
        raise RuntimeError("worker init failed")

    monkeypatch.setattr(client, "_spawn_worker", fail_spawn)
    with pytest.raises(RuntimeError, match="worker init failed"):
        client._spawn()

    timing = client.consume_spawn_timing()
    assert timing["count"] == 1
    assert timing["failures"] == 1
    assert timing["total_ms"] >= 0.0
    assert timing["max_ms"] >= 0.0


def test_input_router_atspi_action_requires_worker():
    """atspi_action raises InputError without a live worker."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputError

    class _FakeBackend:
        pass

    router = InputRouter(backend=_FakeBackend(), a11y_client=None)

    with pytest.raises(InputError, match="not available"):
        router.atspi_action(pid=1234, name="Button")


def test_input_router_scroll_returns_receipt(monkeypatch):
    """scroll() returns InputResult with direction and amount."""
    from src.platform.input_router import InputRouter
    from src.platform.contracts import InputResult

    scrolls = []

    class _FakeBackend:
        def scroll(self, **kwargs):
            scrolls.append(kwargs)

    router = InputRouter(backend=_FakeBackend())
    with best_effort_operation("act", action_type="scroll"):
        result = router.scroll(direction="up", amount=5, x=100, y=200)

    assert isinstance(result, InputResult)
    assert result.action == "scroll"
    assert result.requested == {"direction": "up", "amount": 5}
    assert scrolls == [{"direction": "up", "amount": 5, "x": 100, "y": 200}]


# ── Recording: smarter black-frame detection ─────────────────────────


def test_recording_is_black_uses_broker():
    """CaptureThread's _is_black delegates to the broker's detection."""
    import numpy as np
    from src.record.capture import _is_black

    # All-zero frame → black
    assert _is_black(np.zeros((50, 50, 3), dtype=np.uint8)) is True

    # Dark app with structure → not black
    frame = np.zeros((50, 50, 3), dtype=np.uint8)
    frame[10:20, 10:40, :] = 200
    assert _is_black(frame) is False

    # Normal frame → not black
    assert _is_black(np.full((50, 50, 3), 128, dtype=np.uint8)) is False


# ── Wayland capability stubs ─────────────────────────────────────────


def test_pure_wayland_capabilities_no_xdotool(monkeypatch):
    """Without XWayland, Wayland does not claim X11 input or capture."""
    from src.platform.factory import probe_capabilities

    monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
    monkeypatch.delenv("DISPLAY", raising=False)
    caps = probe_capabilities("wayland")
    assert caps.platform == "wayland"
    # xdotool should NOT be in drivers on Wayland
    assert "xdotool" not in caps.input_drivers
    # xwd should NOT be in capture providers on Wayland
    assert "xwd" not in caps.capture_providers


def test_wayland_window_enumeration(monkeypatch):
    """A hybrid Wayland session truthfully reports its XWayland adapter.

    The adapter's tools are stated here, not read from the host: its xwd
    capture needs both xwd and convert, and a clean install has no convert.
    """
    import shutil

    from src.platform.factory import probe_capabilities

    host_which = shutil.which
    adapter = {"xdotool", "xwd", "convert"}
    monkeypatch.setattr(
        "src.platform.factory.shutil.which",
        lambda name, *args, **kwargs: (f"/usr/bin/{name}" if name in adapter
                                       else host_which(name, *args, **kwargs)))
    monkeypatch.setenv("DISPLAY", ":99")
    caps = probe_capabilities("wayland")
    assert caps.window_enumeration == "ewmh"
    assert "xdotool" in caps.input_drivers
    assert "xwd" in caps.capture_providers


def test_x11_capabilities_include_xdotool(monkeypatch):
    """On X11, xdotool is probed as an input driver."""
    from src.platform.factory import probe_capabilities

    caps = probe_capabilities("x11")
    assert caps.platform == "x11"
    # xdotool is installed in the test environment
    assert "xdotool" in caps.input_drivers
    assert caps.window_enumeration == "ewmh"


def test_x11_capabilities_include_reachable_xshm_provider(monkeypatch):
    """Capability receipts include the same fast provider the broker can use."""
    from src.platform.factory import probe_capabilities
    from src.vision import xshm_capture as xc

    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(xc, "is_xshm_available", lambda: True)

    caps = probe_capabilities("x11")

    assert "xshm_ctypes" in caps.capture_providers


def test_win32_capabilities_report_live_uia(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", object())

    caps = probe_capabilities("win32")

    assert "uia" in caps.input_drivers
    assert caps.window_enumeration == "uia"
    assert not any("org.a11y" in item for item in caps.diagnostics)


def test_win32_capabilities_report_missing_uia(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", None)

    caps = probe_capabilities("win32")

    assert "uia" not in caps.input_drivers
    assert caps.window_enumeration == "none"
    assert "uiautomation is not importable" in caps.diagnostics
