"""X11 capture benchmarks and parity coverage.

This module holds two distinct classes of tests, gated independently:

* The **host-truthfulness** benchmark (``test_capture_performance_comparison``)
  measures ctypes/XShm vs the true legacy ``xwd`` CLI fallback against a
  realistic 1800x1100 desktop window.  It is opt-in: it requires an
  explicit ``VT_LIVE_CAPTURE_TESTS=1`` because it forces ``DISPLAY=:0`` and
  paints onto whatever X server the user is running, otherwise it skips
  with a precise reason.  The test carries an explicit
  ``@pytest.mark.tier_host_truthfulness`` marker.

* The **private-display** parity coverage
  (``test_capture_parity_on_private_display``) runs entirely inside a child
  process on a brand-new private Xvfb display spawned by
  ``tests/benchmarks/_xvfb_harness.py``.  The harness owns the Xvfb
  subprocess lifecycle; the child probe owns the test window.  The host
  test process's ``os.environ`` is never modified, and no pixels are
  painted onto the user's desktop.  These tests are the default; they
  skip with a precise reason if Xvfb / xwd / convert are unavailable.

The split keeps ordinary collection quiet while still proving — without
the user's participation — that every capture route agrees on a static,
deterministic, non-black window.  The visible 1800x1100 measurement is
retained for when an operator explicitly opts in.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from tests.benchmarks._xvfb_harness import (
    PrivateXvfb,
    child_env,
    find_free_display,
    x11_tools_available,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PROBE_SCRIPT = Path(__file__).resolve().parent / "_private_capture_probe.py"

# 320x200 is the canonical small geometry: deterministic, well under any
# capture-route threshold, and identical to the proof in
# ``tests/benchmarks/_private_capture_probe.py`` defaults.
DEFAULT_PROBE_WIDTH = 320
DEFAULT_PROBE_HEIGHT = 200

# A private display range reserved for the harness so it does not collide
# with any user-managed X server on a typical developer machine.
PRIVATE_DISPLAY_RANGE = (91, 199)


# ── Host-truthfulness opt-in benchmark ─────────────────────────────────────


@pytest.mark.tier_host_truthfulness
def test_capture_performance_comparison(monkeypatch):
    """Benchmark direct ctypes capture and the true legacy xwd CLI boundary.

    Opt-in only: this test forces ``DISPLAY=:0`` and runs against whatever
    X server the user is logged into, on a real 1800x1100 window. The
    measurement is materially tied to the host (compositor, GPU, window
    manager) and would be misleading or disruptive on a developer box.
    Skipped unless ``VT_LIVE_CAPTURE_TESTS=1``.

    Run with::

        VT_LIVE_CAPTURE_TESTS=1 .venv/bin/python -m pytest \\
            tests/benchmarks/test_capture_perf.py::test_capture_performance_comparison -q

    The 30 ms regression ceiling on ``mean_ctypes`` is unchanged from the
    prior in-tree benchmark.
    """
    if os.environ.get("VT_LIVE_CAPTURE_TESTS") != "1":
        pytest.skip(
            "opt-in live capture benchmark; set VT_LIVE_CAPTURE_TESTS=1 "
            "to exercise the real 1800x1100 host X server"
        )
    if platform.system() != "Linux":
        pytest.skip("Linux only")
    if shutil.which("xwd") is None or shutil.which("convert") is None:
        pytest.skip(
            "xwd/convert not on PATH (apt install x11-apps imagemagick)"
        )

    import time

    import numpy as np

    from src.vision.xshm_capture import capture_window_x11_fast
    from src.vision import _capture_screen_xwd
    from src.platform.capture_broker import is_black_frame

    monkeypatch.setenv("DISPLAY", ":0")
    disp, wid = _spawn_static_window(width=1800, height=1100)
    try:
        ctypes_times = []
        for _ in range(20):
            t0 = time.perf_counter()
            frame_fast = capture_window_x11_fast(hex(wid))
            ctypes_times.append((time.perf_counter() - t0) * 1000.0)
            assert frame_fast is not None
            assert frame_fast.size > 0

        xwd_times = []
        for _ in range(5):
            t0 = time.perf_counter()
            frame_xwd = _capture_screen_xwd(window_id=hex(wid), retries=0)
            xwd_times.append((time.perf_counter() - t0) * 1000.0)
            assert not is_black_frame(frame_xwd)
    finally:
        _close_static_window(disp, wid)

    mean_ctypes = float(np.mean(ctypes_times))
    p95_ctypes = float(np.percentile(ctypes_times, 95))
    mean_xwd = float(np.mean(xwd_times))
    p95_xwd = float(np.percentile(xwd_times, 95))

    print(
        "\n[BENCHMARK] 1800x1100 "
        f"ctypes N=20 mean={mean_ctypes:.2f}ms p95={p95_ctypes:.2f}ms; "
        f"true-xwd N=5 mean={mean_xwd:.2f}ms p95={p95_xwd:.2f}ms"
    )

    # Operational regression ceiling; the original 8-12 ms projection is a
    # separate live materiality target and was not met by the prior run.
    assert mean_ctypes < 30.0, (
        f"Ctypes capture mean latency exceeded ceiling: {mean_ctypes:.2f}ms"
    )


# ── Shared window helpers (used only by the host-truthfulness test) ───────


def _spawn_static_window(width=320, height=200):
    """Create a mapped X11 window with a known static pattern via ctypes.

    Returns ``(display, window_id)``; the caller tears down with
    ``XDestroyWindow`` + ``XCloseDisplay``. Deterministic content lets the
    parity test assert exact pixel equality instead of tolerating animation
    on whatever live window happens to exist.
    """
    import ctypes

    from src.vision import xshm_capture as xc

    if not xc._init_libraries():
        pytest.skip("X11 ctypes libraries unavailable on this host")
    lib = xc._libX11
    lib.XCreateSimpleWindow.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_int, ctypes.c_int,
        ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
        ctypes.c_ulong, ctypes.c_ulong,
    ]
    lib.XCreateSimpleWindow.restype = ctypes.c_ulong
    lib.XMapWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    lib.XMapWindow.restype = ctypes.c_int
    lib.XCreateGC.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p
    ]
    lib.XCreateGC.restype = ctypes.c_void_p
    lib.XSetForeground.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
    lib.XSetForeground.restype = ctypes.c_int
    lib.XFillRectangle.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
        ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
    ]
    lib.XFillRectangle.restype = ctypes.c_int
    lib.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.XSync.restype = ctypes.c_int
    lib.XDestroyWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    lib.XDestroyWindow.restype = ctypes.c_int

    class _XSetWindowAttributes(ctypes.Structure):
        _fields_ = [
            ("background_pixmap", ctypes.c_ulong), ("background_pixel", ctypes.c_ulong),
            ("border_pixmap", ctypes.c_ulong), ("border_pixel", ctypes.c_ulong),
            ("bit_gravity", ctypes.c_int), ("win_gravity", ctypes.c_int),
            ("backing_store", ctypes.c_int), ("backing_planes", ctypes.c_ulong),
            ("backing_pixel", ctypes.c_ulong), ("save_under", ctypes.c_int),
            ("event_mask", ctypes.c_long), ("do_not_propagate_mask", ctypes.c_long),
            ("override_redirect", ctypes.c_int), ("colormap", ctypes.c_ulong),
            ("cursor", ctypes.c_ulong),
        ]

    lib.XChangeWindowAttributes.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.POINTER(_XSetWindowAttributes),
    ]
    lib.XChangeWindowAttributes.restype = ctypes.c_int

    disp = lib.XOpenDisplay(os.environ.get("DISPLAY", ":0").encode("utf-8"))
    if not disp:
        pytest.skip("cannot open the X11 display on this host")
    root = lib.XDefaultRootWindow(disp)
    win = lib.XCreateSimpleWindow(disp, root, 24, 24, width, height, 0, 0, 0x102030)
    if not win:
        lib.XCloseDisplay(disp)
        pytest.skip("cannot create an X11 window on this host")
    # override_redirect bypasses the WM: without it the WSLg XWM parks the
    # window at (-32768, -32768), and a fully off-screen window has an empty
    # clip region, so the server discards the band draws and every readback
    # is uniform background.
    attrs = _XSetWindowAttributes()
    attrs.override_redirect = 1
    lib.XChangeWindowAttributes(disp, win, 1 << 9, ctypes.byref(attrs))
    lib.XMapWindow(disp, win)
    lib.XSync(disp, 0)
    gc = lib.XCreateGC(disp, win, 0, None)
    bands = (0x7A2E1D, 0x1D7A2E, 0x2E1D7A)
    band_h = height // len(bands)
    for index, pixel in enumerate(bands):
        lib.XSetForeground(disp, gc, pixel)
        lib.XFillRectangle(disp, win, gc, 0, index * band_h, width, band_h + 1)
    lib.XSync(disp, 0)
    return disp, win


def _close_static_window(disp, wid):
    import ctypes

    from src.vision import xshm_capture as xc

    lib = xc._libX11
    lib.XDestroyWindow(disp, wid)
    lib.XSync(disp, 0)
    lib.XCloseDisplay(disp)


# ── Default private-display parity coverage ────────────────────────────────


def _private_probe_skip_reason() -> Optional[str]:
    """Return a precise reason to skip if the private harness cannot run."""
    base = x11_tools_available()
    if base is not None:
        return base
    if not PROBE_SCRIPT.exists():
        return f"probe script missing: {PROBE_SCRIPT}"
    if find_free_display(*PRIVATE_DISPLAY_RANGE) is None:
        return (
            f"no free :NN display in range "
            f"{PRIVATE_DISPLAY_RANGE[0]}..{PRIVATE_DISPLAY_RANGE[1]}"
        )
    return None


def _run_private_probe(
    width: int = DEFAULT_PROBE_WIDTH,
    height: int = DEFAULT_PROBE_HEIGHT,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Spawn a private Xvfb + child probe and return the JSON report.

    The probe subprocess inherits ``PATH``, ``PYTHONPATH``, ``HOME`` from
    the test process so it can import the project's modules identically.
    Its ``DISPLAY`` and ``XAUTHORITY`` are rewritten by :func:`child_env`
    to point at the private Xvfb only — the test process's environment is
    never modified.
    """
    with PrivateXvfb(width=width + 64, height=height + 64) as display:
        env = child_env(display)
        proc = subprocess.run(
            [sys.executable, str(PROBE_SCRIPT),
             "--width", str(width), "--height", str(height)],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    if proc.returncode not in (0, 1, 2):
        raise AssertionError(
            f"private probe exited {proc.returncode}: "
            f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )
    if not proc.stdout.strip():
        raise AssertionError(
            f"private probe produced no stdout (stderr={proc.stderr!r})"
        )
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"private probe produced non-JSON output: "
            f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        ) from exc


@pytest.mark.tier_scenario
def test_capture_parity_on_private_display():
    """Ctypes, XGetImage fallback, and xwd agree on a static private window.

    The harness spawns a private Xvfb on an unused ``:NN`` display, the
    child probe paints a deterministic 3-band 320x200 window, runs the
    three production capture routes (XShm, XGetImage fallback, true xwd
    CLI where available) once each, and reports JSON to stdout. The test
    process never touches ``os.environ`` and never paints onto the user's
    desktop.

    Skips with a precise reason if Xvfb, xwd/convert, or a free display
    slot is unavailable.
    """
    reason = _private_probe_skip_reason()
    if reason is not None:
        pytest.skip(reason)

    report = _run_private_probe()
    assert report["status"] == "ok", (
        f"private probe reported failure: status={report['status']!r} "
        f"errors={report['errors']!r}"
    )
    routes = report["routes"]

    # Every route must have produced a non-black frame of the expected
    # geometry — the X server painted deterministic nonuniform pixels, so
    # a black readback means the drawable was not actually visible.
    for route in ("xshm", "xgetimage"):
        assert route in routes, f"missing route: {route}"
        summary = routes[route]["summary"]
        assert not summary["black"], (
            f"{route} frame is a black transport frame; drawable not visible"
        )
        assert tuple(summary["shape"]) == (
            DEFAULT_PROBE_HEIGHT, DEFAULT_PROBE_WIDTH, 3,
        ), f"{route} shape {summary['shape']!r} != expected"

    # XShm and XGetImage fallback must agree on shape and content. On a
    # static drawable, the two capture paths are both lossless reads of
    # the same server-side pixels, so a hash mismatch is a real bug.
    assert "xshm_vs_xgetimage" in routes, "missing xshm_vs_xgetimage compare"
    cmp = routes["xshm_vs_xgetimage"]
    assert cmp["shape_equal"], (
        f"XShm and XGetImage fallback disagree on shape: "
        f"{routes['xshm']['summary']['shape']!r} vs "
        f"{routes['xgetimage']['summary']['shape']!r}"
    )
    assert cmp["sha256_equal"], (
        f"XShm and XGetImage fallback produce different bytes "
        f"(mean diff {cmp['mean_diff']:.4f}); fallback is misreading the server"
    )

    # xwd is the historical CLI fallback. Where xwd/convert are on PATH,
    # we require the same parity against XShm. Otherwise this section
    # is intentionally absent — the probe recorded the skip.
    if "skipped" not in routes.get("xwd", {}):
        assert "xshm_vs_xwd" in routes, "missing xshm_vs_xwd compare"
        xwd_cmp = routes["xshm_vs_xwd"]
        assert xwd_cmp["shape_equal"], (
            f"XShm and xwd disagree on shape: "
            f"{routes['xshm']['summary']['shape']!r} vs "
            f"{routes['xwd']['summary']['shape']!r}"
        )
        # xwd goes through xwd→convert→imdecode, which can perturb exact
        # bytes on edge pixels. We allow a small mean diff but reject
        # catastrophic divergence.
        assert xwd_cmp["sha256_equal"] or xwd_cmp["mindiff"] < 2.0, (
            f"XShm vs xwd divergence: mean diff {xwd_cmp['mindiff']:.4f}"
        )

    print(
        f"\n[PARITY-PRIVATE] display={report['display']} "
        f"window={report.get('window_id')} "
        f"xshm={routes['xshm']['ms']:.2f}ms "
        f"xgetimage={routes['xgetimage']['ms']:.2f}ms"
        + (
            f" xwd={routes['xwd'].get('ms', float('nan')):.2f}ms"
            if "skipped" not in routes.get("xwd", {})
            else " xwd=skipped"
        )
    )
