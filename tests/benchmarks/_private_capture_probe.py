"""Capture parity probe — runs in a child process on a private Xvfb display.

This module is the worker that the parent test invokes as a Python
subprocess. It receives its ``DISPLAY`` from the harness, creates a
deterministic nonuniform window, runs the three production capture routes
(XShm, XGetImage fallback, and the legacy ``xwd`` CLI fallback where the
binary is available), validates each route's frame, and writes a JSON
report to stdout.

The probe owns the test drawable's lifetime: it creates the window, flushes
the server, performs one capture per route, and destroys the window before
returning. The parent harness owns the Xvfb subprocess lifecycle; this
module only owns the drawable and the per-route library handles.

The probe's job is narrow and observable:

1. Create a 320x200 (or sized) override-redirect window with a
   deterministic 3-band pattern.
2. Capture via :func:`capture_window_x11_fast` (XShm → XGetImage fallback).
3. Capture via the same entry point with XShm forced off (monkeypatch
   ``XShmQueryExtension`` to return 0), proving the in-provider XGetImage
   path returns the same pixels as XShm on a static drawable.
4. Capture via the true ``xwd`` CLI fallback where the binary is on PATH.
5. Reject black frames on every route.
6. Report geometry, equality, and per-route timing back to the parent as
   JSON. Pixel data is summarized as hashes + per-row byte-count means so
   the parent never has to decode frames.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import sys
import time
from typing import Any, Dict, List

# Make the project's src/ importable when the probe is launched as
# ``python tests/benchmarks/_private_capture_probe.py`` from the repo root.
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from src.vision import _capture_screen_xwd  # noqa: E402
from src.vision import xshm_capture as xc  # noqa: E402
from src.platform.capture_broker import is_black_frame  # noqa: E402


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


def _init_window(width: int, height: int):
    """Create a deterministic 3-band X11 window with override_redirect.

    Returns ``(lib, disp, win)``; the caller destroys the window and
    closes the display.
    """
    lib = xc._libX11
    if lib is None:
        raise RuntimeError("libX11 not loaded")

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
    lib.XChangeWindowAttributes.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.POINTER(_XSetWindowAttributes),
    ]
    lib.XChangeWindowAttributes.restype = ctypes.c_int

    disp = lib.XOpenDisplay(os.environ.get("DISPLAY", ":0").encode("utf-8"))
    if not disp:
        raise RuntimeError("cannot open private Xvfb display in probe")
    root = lib.XDefaultRootWindow(disp)
    win = lib.XCreateSimpleWindow(disp, root, 24, 24, width, height, 0, 0, 0x102030)
    if not win:
        lib.XCloseDisplay(disp)
        raise RuntimeError("cannot create X11 window on private display")

    attrs = _XSetWindowAttributes()
    attrs.override_redirect = 1
    # CWOverrideRedirect = 1 << 9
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
    return lib, disp, win


def _destroy_window(lib, disp, win) -> None:
    try:
        lib.XDestroyWindow(disp, win)
        lib.XSync(disp, 0)
    finally:
        lib.XCloseDisplay(disp)


def _frame_summary(frame) -> Dict[str, Any]:
    """Produce a small, JSON-serializable summary of a captured frame."""
    import numpy as np

    arr = np.asarray(frame)
    digest = hashlib.sha256(arr.tobytes()).hexdigest()
    return {
        "shape": list(arr.shape),
        "mean": float(arr.mean()),
        "var": float(arr.var()),
        "sha256": digest,
        "black": bool(is_black_frame(arr)),
    }


def run_probe(width: int, height: int) -> Dict[str, Any]:
    """Create the window, run every capture route, and return the report."""
    report: Dict[str, Any] = {
        "status": "ok",
        "display": os.environ.get("DISPLAY", ""),
        "width": width,
        "height": height,
        "routes": {},
        "errors": [],
    }

    lib = disp = win = None
    try:
        lib, disp, win = _init_window(width, height)
    except Exception as exc:
        report["status"] = "init_failed"
        report["errors"].append(f"window init: {exc!r}")
        return report

    wid_hex = hex(win)
    report["window_id"] = wid_hex
    routes = report["routes"]

    # ── Route 1: XShm (or XGetImage fallback inside the provider) ─────────
    try:
        t0 = time.perf_counter()
        frame_shm = xc.capture_window_x11_fast(wid_hex)
        routes["xshm"] = {
            "summary": _frame_summary(frame_shm),
            "ms": (time.perf_counter() - t0) * 1000.0,
        }
    except Exception as exc:
        report["status"] = "capture_failed"
        report["errors"].append(f"xshm: {exc!r}")

    # ── Route 2: Force XGetImage fallback (XShm monkeypatched off) ────────
    shm_disabled = False
    original_query = None
    if xc._libXext is not None:
        original_query = xc._libXext.XShmQueryExtension
        try:
            xc._libXext.XShmQueryExtension = lambda _disp: 0
            shm_disabled = True
        except Exception:
            shm_disabled = False
    try:
        t0 = time.perf_counter()
        frame_fallback = xc.capture_window_x11_fast(wid_hex)
        routes["xgetimage"] = {
            "summary": _frame_summary(frame_fallback),
            "ms": (time.perf_counter() - t0) * 1000.0,
            "shm_forced_off": shm_disabled,
        }
    except Exception as exc:
        report["status"] = "capture_failed"
        report["errors"].append(f"xgetimage_fallback: {exc!r}")
    finally:
        if shm_disabled and original_query is not None:
            try:
                xc._libXext.XShmQueryExtension = original_query
            except Exception:
                pass

    # ── Route 3: True xwd CLI fallback (skip if xwd is unavailable) ──────
    if shutil.which("xwd") and shutil.which("convert"):
        try:
            t0 = time.perf_counter()
            frame_xwd = _capture_screen_xwd(window_id=wid_hex, retries=0)
            routes["xwd"] = {
                "summary": _frame_summary(frame_xwd),
                "ms": (time.perf_counter() - t0) * 1000.0,
            }
        except Exception as exc:
            report["status"] = "capture_failed"
            report["errors"].append(f"xwd: {exc!r}")
    else:
        routes["xwd"] = {"skipped": "xwd/convert not on PATH"}

    # ── Cross-route equality: compare already-captured frame summaries ────
    # The captures above produced one frame per route on the SAME static
    # drawable. A hash mismatch means one of the routes misread the server.
    # We compare summaries rather than re-capture to avoid extra monkeypatch
    # restore gymnastics; each route already produced its own summary.
    if "xshm" in routes and "xgetimage" in routes:
        shm_sum = routes["xshm"]["summary"]
        fb_sum = routes["xgetimage"]["summary"]
        routes["xshm_vs_xgetimage"] = {
            "shape_equal": shm_sum["shape"] == fb_sum["shape"],
            "sha256_equal": shm_sum["sha256"] == fb_sum["sha256"],
            "mean_diff": abs(float(shm_sum["mean"]) - float(fb_sum["mean"])),
        }

    if "xshm" in routes and "xwd" in routes and "skipped" not in routes["xwd"]:
        shm_sum = routes["xshm"]["summary"]
        xwd_sum = routes["xwd"]["summary"]
        routes["xshm_vs_xwd"] = {
            "shape_equal": shm_sum["shape"] == xwd_sum["shape"],
            "sha256_equal": shm_sum["sha256"] == xwd_sum["sha256"],
            "mindiff": abs(float(shm_sum["mean"]) - float(xwd_sum["mean"])),
        }

    _destroy_window(lib, disp, win)
    lib = disp = win = None
    return report


def _emit(report: Dict[str, Any]) -> None:
    json.dump(report, sys.stdout)
    sys.stdout.write("\n")
    sys.stdout.flush()


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", type=int, default=320)
    parser.add_argument("--height", type=int, default=200)
    args = parser.parse_args(argv)
    if not xc._init_libraries():
        _emit({
            "status": "libs_unavailable",
            "display": os.environ.get("DISPLAY", ""),
            "width": args.width,
            "height": args.height,
            "routes": {},
            "errors": ["libX11/libXext/libc unavailable in this interpreter"],
        })
        return 2
    report = run_probe(args.width, args.height)
    _emit(report)
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
