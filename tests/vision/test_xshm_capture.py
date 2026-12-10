"""Unit tests for X11 Ctypes memory capture (XShmGetImage / XGetImage)."""

import io
import os
import shutil
import subprocess
import ctypes
from types import SimpleNamespace

import pytest
import numpy as np
import cv2

from src.vision.xshm_capture import (
    XImage,
    XShmSegmentInfo,
    XWindowAttributes,
    is_xshm_available,
    capture_window_x11_fast,
)


def test_ximage_struct_offsets():
    """Verify C struct offset alignment matches x86_64 Linux libX11 standards."""
    assert getattr(XImage, "width").offset == 0
    assert getattr(XImage, "height").offset == 4
    assert getattr(XImage, "xoffset").offset == 8
    assert getattr(XImage, "format").offset == 12
    assert getattr(XImage, "data").offset == 16
    assert getattr(XImage, "bytes_per_line").offset == 44
    assert getattr(XImage, "bits_per_pixel").offset == 48
    assert getattr(XImage, "red_mask").offset == 56
    assert getattr(XImage, "green_mask").offset == 64
    assert getattr(XImage, "blue_mask").offset == 72


def test_is_xshm_available(monkeypatch):
    """Probe must return True when the X server advertises MIT-SHM.

    xdpyinfo is an independent witness: a broken probe fails here instead of
    silently passing a boolean check, as it did while born broken.
    """
    monkeypatch.setenv("DISPLAY", ":0")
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
    assert is_xshm_available() is True


def test_is_xshm_available_false_on_unreachable_display(monkeypatch):
    """An unreachable display returns False (reason logged), never raises."""
    monkeypatch.setenv("DISPLAY", ":invalid-xshm-probe")
    assert is_xshm_available() is False


def test_invalid_window_id_raises_runtime_error():
    """Verify capturing an invalid/non-existent X11 window raises RuntimeError gracefully."""
    os.environ["DISPLAY"] = ":0"
    with pytest.raises(RuntimeError, match="Failed to query X11 window attributes"):
        capture_window_x11_fast(0x99999999)


def test_ctypes_color_conversion_logic():
    """Verify 4-channel BGRA to 3-channel BGR numpy slice logic."""
    bgra_data = np.zeros((100, 100, 4), dtype=np.uint8)
    bgra_data[:, :, 0] = 255  # Blue
    bgra_data[:, :, 1] = 128  # Green
    bgra_data[:, :, 2] = 64   # Red
    bgra_data[:, :, 3] = 200  # Alpha

    bgr = bgra_data[:, :, :3].copy()
    assert bgr.shape == (100, 100, 3)
    assert bgr[0, 0, 0] == 255
    assert bgr[0, 0, 1] == 128
    assert bgr[0, 0, 2] == 64


class _FakeShmX11:
    def __init__(self):
        self.destroy_calls = 0

    def XDestroyImage(self, _img_ptr):
        self.destroy_calls += 1
        return 0


class _FakeShmXext:
    def __init__(self, *, attach_ok=True, get_image_ok=True):
        self.attach_ok = attach_ok
        self.get_image_ok = get_image_ok
        self.attach_calls = 0
        self.detach_calls = 0
        self.get_image_calls = 0
        self.image = XImage(
            width=2,
            height=2,
            bytes_per_line=8,
            bits_per_pixel=32,
        )

    def XShmCreateImage(self, *_args):
        return ctypes.pointer(self.image)

    def XShmAttach(self, *_args):
        self.attach_calls += 1
        return int(self.attach_ok)

    def XShmGetImage(self, *_args):
        self.get_image_calls += 1
        return int(self.get_image_ok)

    def XShmDetach(self, *_args):
        self.detach_calls += 1
        return 1


class _FakeShmLibc:
    def __init__(self, *, map_failed=False):
        self.buffer = ctypes.create_string_buffer(16)
        self.map_failed = map_failed
        self.shmdt_calls = 0
        self.shmctl_calls = 0

    def shmget(self, *_args):
        return 77

    def shmat(self, *_args):
        if self.map_failed:
            return ctypes.c_void_p(-1).value
        return ctypes.addressof(self.buffer)

    def shmdt(self, *_args):
        self.shmdt_calls += 1
        return 0

    def shmctl(self, *_args):
        self.shmctl_calls += 1
        return 0


def _install_shm_fakes(
    monkeypatch,
    *,
    map_failed=False,
    attach_ok=True,
    get_image_ok=True,
):
    from src.vision import xshm_capture as xc

    x11 = _FakeShmX11()
    xext = _FakeShmXext(
        attach_ok=attach_ok,
        get_image_ok=get_image_ok,
    )
    libc = _FakeShmLibc(map_failed=map_failed)
    monkeypatch.setattr(xc, "_libX11", x11)
    monkeypatch.setattr(xc, "_libXext", xext)
    monkeypatch.setattr(xc, "_libc", libc)
    return xc, x11, xext, libc


def _capture_fake_shm_target(xc):
    return xc._capture_target_xshm(
        1,
        42,
        1,
        24,
        0,
        0,
        2,
        2,
    )


def test_xshm_map_failed_reaps_segment_without_attach(monkeypatch):
    xc, x11, xext, libc = _install_shm_fakes(monkeypatch, map_failed=True)

    assert _capture_fake_shm_target(xc) is None
    assert xext.attach_calls == 0
    assert xext.detach_calls == 0
    assert libc.shmdt_calls == 0
    assert libc.shmctl_calls == 1
    assert x11.destroy_calls == 1


def test_xshm_attach_refusal_detaches_local_memory_and_reaps_segment(monkeypatch):
    xc, x11, xext, libc = _install_shm_fakes(monkeypatch, attach_ok=False)

    assert _capture_fake_shm_target(xc) is None
    assert xext.attach_calls == 1
    assert xext.detach_calls == 0
    assert libc.shmdt_calls == 1
    assert libc.shmctl_calls == 1
    assert x11.destroy_calls == 1


def test_xshm_getimage_refusal_detaches_every_resource(monkeypatch):
    xc, x11, xext, libc = _install_shm_fakes(monkeypatch, get_image_ok=False)

    assert _capture_fake_shm_target(xc) is None
    assert xext.detach_calls == 1
    assert libc.shmdt_calls == 1
    assert libc.shmctl_calls == 1
    assert x11.destroy_calls == 1


def test_xshm_conversion_exception_still_detaches_every_resource(
    monkeypatch,
):
    xc, x11, xext, libc = _install_shm_fakes(monkeypatch)

    def _conversion_failure(_raw_bytes):
        raise RuntimeError("simulated conversion failure")

    monkeypatch.setattr(xc.np.ctypeslib, "as_array", _conversion_failure)
    with pytest.raises(RuntimeError, match="simulated conversion failure"):
        _capture_fake_shm_target(xc)

    assert xext.detach_calls == 1
    assert libc.shmdt_calls == 1
    assert libc.shmctl_calls == 1
    assert x11.destroy_calls == 1


def test_xshm_success_returns_bgr_and_detaches_every_resource(monkeypatch):
    xc, x11, xext, libc = _install_shm_fakes(monkeypatch)

    frame = _capture_fake_shm_target(xc)

    assert frame is not None
    assert frame.shape == (2, 2, 3)
    assert xext.detach_calls == 1
    assert libc.shmdt_calls == 1
    assert libc.shmctl_calls == 1
    assert x11.destroy_calls == 1


def test_xwd_helper_does_not_retry_the_ctypes_provider(monkeypatch):
    """The xwd-named boundary must always execute the xwd subprocess route."""
    from src.vision import _capture_screen_xwd
    from src.vision import xshm_capture as xc

    fast_calls = []
    popen_calls = []
    expected = np.full((3, 4, 3), 127, dtype=np.uint8)
    ok, encoded = cv2.imencode(".png", expected)
    assert ok

    def _unexpected_fast_call(*_args, **_kwargs):
        fast_calls.append(True)
        raise AssertionError("xwd helper must not retry xshm_ctypes")

    class _FakeXwdProcess:
        def __init__(self):
            self.stdout = io.BytesIO(b"xwd")
            self.stderr = io.BytesIO()

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    def _popen(argv, **_kwargs):
        popen_calls.append(argv)
        return _FakeXwdProcess()

    monkeypatch.setattr(xc, "capture_window_x11_fast", _unexpected_fast_call)
    monkeypatch.setattr(subprocess, "Popen", _popen)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=encoded.tobytes(),
            stderr=b"",
        ),
    )

    actual = _capture_screen_xwd(window_id="42", retries=0)

    assert fast_calls == []
    assert popen_calls == [["xwd", "-id", "42"]]
    assert np.array_equal(actual, expected)
