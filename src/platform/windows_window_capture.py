"""Bounded, background Win32 window rendering; never reads desktop pixels."""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any


from .contracts import CaptureError


class _BitmapInfoHeader(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("width", wintypes.LONG),
        ("height", wintypes.LONG), ("planes", wintypes.WORD),
        ("bit_count", wintypes.WORD), ("compression", wintypes.DWORD),
        ("image_size", wintypes.DWORD), ("x_pixels_per_meter", wintypes.LONG),
        ("y_pixels_per_meter", wintypes.LONG), ("colors_used", wintypes.DWORD),
        ("colors_important", wintypes.DWORD),
    ]


class _WindowRenderer:
    def __init__(self) -> None:
        if os.name != "nt":
            raise CaptureError("native Windows window capture is unavailable")
        from .windows_display_provider import ensure_windows_dpi_awareness

        if ensure_windows_dpi_awareness().observed_after != "per_monitor_v2":
            raise CaptureError("native window capture requires Per-Monitor V2 awareness")
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.gdi = ctypes.WinDLL("gdi32", use_last_error=True)
        signatures = (
            (self.user.IsWindow, [wintypes.HWND], wintypes.BOOL),
            (self.user.IsWindowVisible, [wintypes.HWND], wintypes.BOOL),
            (self.user.IsIconic, [wintypes.HWND], wintypes.BOOL),
            (self.user.GetWindowThreadProcessId,
             [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)], wintypes.DWORD),
            (self.user.GetWindowRect,
             [wintypes.HWND, ctypes.POINTER(wintypes.RECT)], wintypes.BOOL),
            (self.user.GetClassNameW,
             [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
            (self.user.PrintWindow,
             [wintypes.HWND, wintypes.HDC, wintypes.UINT], wintypes.BOOL),
            (self.gdi.CreateCompatibleDC, [wintypes.HDC], wintypes.HDC),
            (self.gdi.CreateDIBSection,
             [wintypes.HDC, ctypes.POINTER(_BitmapInfoHeader), wintypes.UINT,
              ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD], wintypes.HBITMAP),
            (self.gdi.SelectObject, [wintypes.HDC, wintypes.HANDLE], wintypes.HANDLE),
            (self.gdi.DeleteObject, [wintypes.HANDLE], wintypes.BOOL),
            (self.gdi.DeleteDC, [wintypes.HDC], wintypes.BOOL),
            (self.gdi.GdiFlush, [], wintypes.BOOL),
        )
        for function, arguments, result in signatures:
            function.argtypes = arguments
            function.restype = result

    def identity(self, hwnd: int) -> dict[str, Any]:
        if not self.user.IsWindow(hwnd):
            raise CaptureError("capture HWND no longer exists")
        if not self.user.IsWindowVisible(hwnd) or self.user.IsIconic(hwnd):
            raise CaptureError("capture HWND is hidden or minimized")
        pid = wintypes.DWORD()
        thread = self.user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        rect = wintypes.RECT()
        name = ctypes.create_unicode_buffer(256)
        if (not thread or not pid.value or not self.user.GetWindowRect(hwnd, ctypes.byref(rect))
                or not self.user.GetClassNameW(hwnd, name, len(name))):
            raise CaptureError("capture HWND identity is unavailable")
        return {"window_id": str(hwnd), "process_id": int(pid.value),
                "thread_id": int(thread), "native_class": name.value,
                "window_rect": {"left": rect.left, "top": rect.top,
                                "width": rect.right-rect.left, "height": rect.bottom-rect.top}}

    def render(self, hwnd: int, width: int, height: int) -> Any:
        import numpy as np

        dc = self.gdi.CreateCompatibleDC(None)
        if not dc:
            raise CaptureError("window capture memory DC allocation failed")
        bitmap = previous = None
        try:
            header = _BitmapInfoHeader()
            header.size = ctypes.sizeof(header)
            header.width, header.height = width, -height
            header.planes, header.bit_count = 1, 32
            bits = ctypes.c_void_p()
            bitmap = self.gdi.CreateDIBSection(dc, ctypes.byref(header), 0, ctypes.byref(bits), None, 0)
            if not bitmap or not bits.value:
                raise CaptureError("window capture bitmap allocation failed")
            previous = self.gdi.SelectObject(dc, bitmap)
            if not previous or previous == ctypes.c_void_p(-1).value:
                previous = None
                raise CaptureError("window capture bitmap selection failed")
            ctypes.memset(bits.value, 0, width*height*4)
            # PW_RENDERFULLCONTENT targets the HWND, including when occluded.
            # PrintWindow can block in another application's renderer, so this
            # entire operation runs in a disposable, deadline-bounded process.
            if not self.user.PrintWindow(hwnd, dc, 2):
                raise CaptureError("native window rendering failed")
            self.gdi.GdiFlush()
            pixels = (ctypes.c_ubyte * (width*height*4)).from_address(bits.value)
            return np.ascontiguousarray(np.ctypeslib.as_array(pixels).reshape(height, width, 4)[:, :, :3])
        finally:
            if previous:
                self.gdi.SelectObject(dc, previous)
            if bitmap:
                self.gdi.DeleteObject(bitmap)
            self.gdi.DeleteDC(dc)


def _render_window(hwnd: int, expected_pid: int | None) -> tuple[Any, dict[str, Any]]:
    from .capture_broker import is_black_frame

    renderer = _WindowRenderer()
    before = renderer.identity(hwnd)
    if expected_pid is not None and before["process_id"] != expected_pid:
        raise CaptureError("capture HWND no longer belongs to the attached process")
    rect = before["window_rect"]
    width, height = rect["width"], rect["height"]
    if width <= 0 or height <= 0 or width*height > 16_777_216:
        raise CaptureError("window capture dimensions are empty or exceed the pixel bound")
    frame = renderer.render(hwnd, width, height)
    if renderer.identity(hwnd) != before:
        raise CaptureError("capture HWND identity or geometry changed during rendering")
    if is_black_frame(frame):
        raise CaptureError("native window rendering returned no usable pixels")
    return frame, before


def capture_windows_window(
    hwnd: int, *, expected_pid: int | None = None, timeout_ms: int = 2000,
) -> tuple[Any, dict[str, Any]]:
    """Render one HWND in a killable worker; never fall back to screen pixels."""
    import numpy as np

    if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
        raise CaptureError("window capture requires an exact positive HWND")
    if expected_pid is not None and (
        isinstance(expected_pid, bool) or not isinstance(expected_pid, int) or expected_pid <= 0
    ):
        raise CaptureError("window capture requires a positive attached process identity")
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 0 < timeout_ms <= 2000:
        raise CaptureError("window render timeout must be between 1 and 2000 milliseconds")
    try:
        completed = subprocess.run(
            [
                sys.executable, "-I", "-c",
                "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
                "runpy.run_module('src.platform.windows_window_capture',run_name='__main__')",
                str(Path(__file__).resolve().parents[2]), str(hwnd), str(expected_pid or 0),
            ],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout_ms/1000,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptureError("native window rendering timed out; capture worker terminated") from exc
    if completed.returncode:
        reason = completed.stderr.decode("utf-8", errors="replace").strip()[:256]
        raise CaptureError(f"native window rendering refused: {reason}")
    try:
        offset = completed.stdout.index(b"\n")+1
        identity = json.loads(completed.stdout[:offset])
        rect = identity["window_rect"]
        width, height = rect["width"], rect["height"]
        if (
            identity["window_id"] != str(hwnd)
            or (expected_pid is not None and identity["process_id"] != expected_pid)
            or width <= 0 or height <= 0 or width*height > 16_777_216
            or len(completed.stdout)-offset != width*height*3
        ):
            raise ValueError("native frame identity or dimensions disagree")
        frame = np.frombuffer(completed.stdout, dtype=np.uint8, offset=offset).reshape(height, width, 3)
    except (ValueError, TypeError, KeyError) as exc:
        raise CaptureError("native window capture worker returned an invalid frame") from exc
    return frame, identity


def _main() -> int:
    try:
        hwnd, pid = int(sys.argv[1]), int(sys.argv[2])
        if hwnd <= 0 or pid < 0:
            raise CaptureError("invalid window capture identity")
        frame, identity = _render_window(hwnd, pid or None)
        sys.stdout.buffer.write(json.dumps(identity, separators=(",", ":")).encode()+b"\n")
        sys.stdout.buffer.write(memoryview(frame))
        return 0
    except CaptureError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        print(type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
