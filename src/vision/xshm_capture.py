"""Direct X11 ctypes capture via XShmGetImage or XGetImage.

Captures managed X11 windows into NumPy arrays without spawning the legacy
``xwd`` and ImageMagick subprocesses.  Latency depends on frame size and X
server; the live 1800x1100 WSLg measurement is documented separately rather
than promised by this module.
"""

from __future__ import annotations

import ctypes
import logging
import os
import threading
from typing import Any, Dict, Optional, Tuple

import numpy as np

log = logging.getLogger(__name__)


# ── Struct Definitions ───────────────────────────────────────────────

class XImage(ctypes.Structure):
    _fields_ = [
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("xoffset", ctypes.c_int),
        ("format", ctypes.c_int),
        ("data", ctypes.c_void_p),
        ("byte_order", ctypes.c_int),
        ("bitmap_unit", ctypes.c_int),
        ("bitmap_bit_order", ctypes.c_int),
        ("bitmap_pad", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("bytes_per_line", ctypes.c_int),
        ("bits_per_pixel", ctypes.c_int),
        ("red_mask", ctypes.c_ulong),
        ("green_mask", ctypes.c_ulong),
        ("blue_mask", ctypes.c_ulong),
        ("obdata", ctypes.c_void_p),
        ("f_create_image", ctypes.c_void_p),
        ("f_destroy_image", ctypes.c_void_p),
        ("f_get_pixel", ctypes.c_void_p),
        ("f_put_pixel", ctypes.c_void_p),
        ("f_sub_image", ctypes.c_void_p),
        ("f_add_pixel", ctypes.c_void_p),
    ]


class XShmSegmentInfo(ctypes.Structure):
    _fields_ = [
        ("shmseg", ctypes.c_ulong),
        ("shmid", ctypes.c_int),
        ("shmaddr", ctypes.c_void_p),
        ("readOnly", ctypes.c_int),
    ]


class XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("border_width", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p),
        ("root", ctypes.c_ulong),
        ("class", ctypes.c_int),
        ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int),
        ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong),
        ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int),
        ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int),
        ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long),
        ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long),
        ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p),
    ]


# ── X11 / C library Loading ─────────────────────────────────────────

# ── C library Loading ───────────────────────────────────────────────

_libX11: Optional[Any] = None
_libXext: Optional[Any] = None
_libc: Optional[Any] = None
_init_lock = threading.Lock()
_SHMAT_FAILED = ctypes.c_void_p(-1).value

ERROR_HANDLER = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


def _x11_error_handler(display_ptr: Any, error_event_ptr: Any) -> int:
    return 0


# Keep global callback reference alive so GC never frees C function pointer
_global_err_cb = ERROR_HANDLER(_x11_error_handler)


def _init_libraries() -> bool:
    """Lazy initialize C library bindings."""
    global _libX11, _libXext, _libc
    if _libX11 is not None and _libXext is not None and _libc is not None:
        return True

    with _init_lock:
        if _libX11 is not None:
            return True
        try:
            libX11 = ctypes.cdll.LoadLibrary("libX11.so.6")
            libXext = ctypes.cdll.LoadLibrary("libXext.so.6")
            libc = ctypes.cdll.LoadLibrary("libc.so.6")

            # X11 thread safety & error handling
            libX11.XInitThreads.argtypes = []
            libX11.XInitThreads.restype = ctypes.c_int
            libX11.XInitThreads()
            libX11.XSetErrorHandler.argtypes = [ERROR_HANDLER]
            libX11.XSetErrorHandler.restype = ERROR_HANDLER
            libX11.XSetErrorHandler(_global_err_cb)

            libX11.XOpenDisplay.argtypes = [ctypes.c_char_p]
            libX11.XOpenDisplay.restype = ctypes.c_void_p
            libX11.XCloseDisplay.argtypes = [ctypes.c_void_p]
            libX11.XCloseDisplay.restype = ctypes.c_int
            libX11.XDefaultScreen.argtypes = [ctypes.c_void_p]
            libX11.XDefaultScreen.restype = ctypes.c_int
            libX11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
            libX11.XDefaultRootWindow.restype = ctypes.c_ulong
            libX11.XDefaultDepth.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libX11.XDefaultDepth.restype = ctypes.c_int
            libX11.XDefaultVisual.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libX11.XDefaultVisual.restype = ctypes.c_void_p
            libX11.XGetWindowAttributes.argtypes = [
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.POINTER(XWindowAttributes),
            ]
            libX11.XGetWindowAttributes.restype = ctypes.c_int
            libX11.XGetImage.argtypes = [
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
                ctypes.c_uint,
                ctypes.c_ulong,
                ctypes.c_int,
            ]
            libX11.XGetImage.restype = ctypes.POINTER(XImage)
            libX11.XDestroyImage.argtypes = [ctypes.POINTER(XImage)]
            libX11.XDestroyImage.restype = ctypes.c_int

            # Xext functions
            libXext.XShmQueryExtension.argtypes = [ctypes.c_void_p]
            libXext.XShmQueryExtension.restype = ctypes.c_int
            libXext.XShmCreateImage.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.POINTER(XShmSegmentInfo),
                ctypes.c_uint,
                ctypes.c_uint,
            ]
            libXext.XShmCreateImage.restype = ctypes.POINTER(XImage)
            libXext.XShmAttach.argtypes = [ctypes.c_void_p, ctypes.POINTER(XShmSegmentInfo)]
            libXext.XShmAttach.restype = ctypes.c_int
            libXext.XShmDetach.argtypes = [ctypes.c_void_p, ctypes.POINTER(XShmSegmentInfo)]
            libXext.XShmDetach.restype = ctypes.c_int
            libXext.XShmGetImage.argtypes = [
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.POINTER(XImage),
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_ulong,
            ]
            libXext.XShmGetImage.restype = ctypes.c_int

            # Libc functions
            libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
            libc.shmget.restype = ctypes.c_int
            libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
            libc.shmat.restype = ctypes.c_void_p
            libc.shmdt.argtypes = [ctypes.c_void_p]
            libc.shmdt.restype = ctypes.c_int
            libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            libc.shmctl.restype = ctypes.c_int

            _libX11 = libX11
            _libXext = libXext
            _libc = libc
            return True
        except Exception:
            log.debug("xshm probe: X11 ctypes library init failed", exc_info=True)
            return False


def is_xshm_available() -> bool:
    """Return True if X11 Ctypes libraries and XShm extension are available.

    Probes with a short-lived display connection; every False verdict logs
    its reason rather than swallowing the underlying error.
    """
    if not _init_libraries():
        return False
    display_name = os.environ.get("DISPLAY", ":0")
    assert _libX11 is not None
    assert _libXext is not None
    disp = _libX11.XOpenDisplay(display_name.encode("utf-8"))
    if not disp:
        log.debug("xshm probe: XOpenDisplay failed for display %r", display_name)
        return False
    try:
        return bool(_libXext.XShmQueryExtension(disp))
    except Exception:
        log.debug("xshm probe: XShmQueryExtension failed", exc_info=True)
        return False
    finally:
        _libX11.XCloseDisplay(disp)


def _capture_target_xshm(
    disp: Any,
    draw_target: int,
    visual: Any,
    depth: int,
    start_x: int,
    start_y: int,
    width: int,
    height: int,
) -> Optional[np.ndarray]:
    """Capture one drawable through MIT-SHM with unconditional cleanup.

    ``None`` means the SHM path was unavailable or refused and the caller may
    try another drawable or the in-process ``XGetImage`` fallback.  Once a
    resource is acquired, every return and exception path releases it.
    """
    assert _libX11 is not None
    assert _libXext is not None
    assert _libc is not None

    img_ptr: Any = None
    shmid = -1
    shmaddr: Optional[int] = None
    attached = False
    shminfo = XShmSegmentInfo()
    try:
        img_ptr = _libXext.XShmCreateImage(
            disp,
            visual,
            depth,
            2,
            None,
            ctypes.byref(shminfo),
            width,
            height,
        )
        if not img_ptr:
            return None

        img = img_ptr.contents
        size = int(img.bytes_per_line) * int(img.height)
        if size <= 0:
            return None

        shmid = int(_libc.shmget(0, size, 0o1000 | 0o600))
        if shmid < 0:
            return None

        raw_addr = _libc.shmat(shmid, None, 0)
        addr_value = getattr(raw_addr, "value", raw_addr)
        if addr_value in (None, -1, 0, _SHMAT_FAILED):
            return None
        shmaddr = int(addr_value)

        shminfo.shmid = shmid
        shminfo.shmaddr = shmaddr
        shminfo.readOnly = False
        img.data = shmaddr
        if not _libXext.XShmAttach(disp, ctypes.byref(shminfo)):
            return None
        attached = True

        if not _libXext.XShmGetImage(
            disp,
            draw_target,
            img_ptr,
            start_x,
            start_y,
            0xFFFFFFFF,
        ):
            return None

        bpp = int(img.bits_per_pixel) // 8
        if bpp not in {3, 4} or int(img.bytes_per_line) < width * bpp:
            raise RuntimeError(
                "unsupported XImage layout: "
                f"bits_per_pixel={img.bits_per_pixel}, "
                f"bytes_per_line={img.bytes_per_line}, width={width}"
            )
        raw_bytes = (ctypes.c_uint8 * size).from_address(shmaddr)
        raw_arr = np.ctypeslib.as_array(raw_bytes).reshape(
            (height, int(img.bytes_per_line))
        )
        frame_raw = raw_arr[:, : width * bpp].reshape((height, width, bpp))
        return frame_raw[:, :, :3].copy() if bpp == 4 else frame_raw.copy()
    finally:
        cleanup_calls = []
        if attached:
            cleanup_calls.append(
                (
                    "XShmDetach",
                    _libXext.XShmDetach,
                    (disp, ctypes.byref(shminfo)),
                )
            )
        if img_ptr:
            cleanup_calls.append(("XDestroyImage", _libX11.XDestroyImage, (img_ptr,)))
        if shmaddr is not None:
            cleanup_calls.append(("shmdt", _libc.shmdt, (shmaddr,)))
        if shmid >= 0:
            cleanup_calls.append(("shmctl(IPC_RMID)", _libc.shmctl, (shmid, 0, None)))
        for label, cleanup, args in cleanup_calls:
            try:
                cleanup(*args)
            except Exception:
                log.debug("xshm cleanup failed: %s", label, exc_info=True)


def capture_window_x11_fast(
    window_id: int | str,
    bbox: Optional[Dict[str, int]] = None,
) -> np.ndarray:
    """Capture a managed X11 window into a BGR numpy array using direct Ctypes bindings.

    Uses XShmGetImage (shared memory) when available, falling back to XGetImage.

    Args:
        window_id: X11 window ID (integer or hex string e.g. "0x60000f").
        bbox: Optional dict with x, y, width, height relative to window client area.

    Returns:
        A BGR OpenCV-compatible numpy array.

    Raises:
        RuntimeError: If capture fails or window ID is invalid/unmapped.
    """
    if not _init_libraries():
        raise RuntimeError("X11 ctypes libraries (libX11 / libXext) unavailable")

    wid = int(window_id, 16) if isinstance(window_id, str) and window_id.startswith("0x") else int(window_id)
    display_name = os.environ.get("DISPLAY", ":0").encode("utf-8")

    assert _libX11 is not None
    assert _libXext is not None
    assert _libc is not None

    disp = _libX11.XOpenDisplay(display_name)
    if not disp:
        raise RuntimeError(f"XOpenDisplay failed for display {display_name.decode('utf-8')!r}")

    try:
        attrs = XWindowAttributes()
        if not _libX11.XGetWindowAttributes(disp, wid, ctypes.byref(attrs)):
            raise RuntimeError(f"Failed to query X11 window attributes for {hex(wid)}")

        win_w, win_h = attrs.width, attrs.height
        if win_w <= 0 or win_h <= 0:
            raise RuntimeError(f"Invalid window dimensions ({win_w}x{win_h}) for window {hex(wid)}")
        screen = _libX11.XDefaultScreen(disp)
        root = _libX11.XDefaultRootWindow(disp)
        depth = attrs.depth if attrs.depth > 0 else _libX11.XDefaultDepth(disp, screen)
        visual = attrs.visual if attrs.visual else _libX11.XDefaultVisual(disp, screen)

        # Region crop rectangle
        req_x = 0
        req_y = 0
        req_w = win_w
        req_h = win_h
        if bbox:
            req_x = max(0, int(bbox.get("x", 0)))
            req_y = max(0, int(bbox.get("y", 0)))
            req_w = min(win_w - req_x, int(bbox.get("width", win_w)))
            req_h = min(win_h - req_y, int(bbox.get("height", win_h)))

        # Primary path: XShmGetImage (try target window first, then root window)
        has_shm = bool(_libXext.XShmQueryExtension(disp))
        targets = [(wid, req_x, req_y, req_w, req_h)]
        if wid != root:
            root_attrs = XWindowAttributes()
            if _libX11.XGetWindowAttributes(disp, root, ctypes.byref(root_attrs)):
                rx = max(0, attrs.x + req_x)
                ry = max(0, attrs.y + req_y)
                rw = min(req_w, max(1, root_attrs.width - rx))
                rh = min(req_h, max(1, root_attrs.height - ry))
                targets.append((root, rx, ry, rw, rh))

        if has_shm:
            for draw_target, start_x, start_y, tw, th in targets:
                try:
                    frame = _capture_target_xshm(
                        disp,
                        draw_target,
                        visual,
                        depth,
                        start_x,
                        start_y,
                        tw,
                        th,
                    )
                    if frame is not None:
                        return frame
                except Exception:
                    log.debug("xshm drawable capture failed", exc_info=True)

        # Secondary path: XGetImage
        for draw_target, start_x, start_y, tw, th in targets:
            img_ptr = _libX11.XGetImage(disp, draw_target, start_x, start_y, tw, th, 0xFFFFFFFF, 2)
            if img_ptr:
                try:
                    img = img_ptr.contents
                    size = img.bytes_per_line * img.height
                    raw_bytes = (ctypes.c_uint8 * size).from_address(img.data)
                    raw_arr = np.ctypeslib.as_array(raw_bytes).reshape((th, img.bytes_per_line))
                    bpp = img.bits_per_pixel // 8
                    frame_raw = raw_arr[:, : tw * bpp].reshape((th, tw, bpp))
                    if bpp == 4:
                        frame = frame_raw[:, :, :3].copy()
                    else:
                        frame = frame_raw.copy()
                    return frame
                finally:
                    _libX11.XDestroyImage(img_ptr)

        raise RuntimeError(f"XGetImage failed for window {hex(wid)}")
    finally:
        _libX11.XCloseDisplay(disp)
