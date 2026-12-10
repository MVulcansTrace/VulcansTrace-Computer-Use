"""Capture mixin for the Linux backend."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from . import _helpers
from ...platform.contracts import CaptureUnavailableError


class CaptureMixin:
    """Screenshot and window capture operations."""

    def _require_window_capture_route(self) -> None:
        if not self.window_id and getattr(self, "_atspi_window_title", ""):
            raise CaptureUnavailableError(
                "No capture provider binds pixels to this native Wayland window. "
                "A compositor-backed capture route and exact attached-window binding "
                "are required; portal consent alone does not establish that binding. "
                "X11 or unbound monitor images cannot substitute. "
                "Use find and supported semantic actions for accessibility-only work.",
                code="native_window_capture_unavailable",
                route="find",
            )

    # ── Screenshots ──────────────────────────────────────────────────

    def screenshot(self, output: str = "screenshot.png") -> str:
        """Capture the full screen to a file."""
        frame = self.screenshot_region()
        try:
            import cv2
            cv2.imwrite(output, frame)
            return output
        except ImportError:
            try:
                from PIL import Image
                import numpy as np
                Image.fromarray(frame).save(output)
                return output
            except ImportError:
                raise RuntimeError("Need opencv-python or Pillow to save screenshots")

    def _capture_window_xwd(self):
        """Capture the managed window via xwd.

        An attached window is captured by its own id or not at all: the
        second attempt retries the same id (a capture racing a repaint), and
        nothing substitutes another window of the process or a title
        rediscovery - that silently made a sibling (or whatever later carried
        the title) the attachment, and the next visual click landed in it.
        With no window attached yet (a launched process whose window is not
        adopted) the process's windows, else a title search, are still tried.
        """
        from ...vision import _capture_screen_xwd
        import time

        if not self.window_id and getattr(self, "_atspi_window_title", ""):
            raise RuntimeError(
                "native Wayland AT-SPI attachment has no X11 window to capture via xwd"
            )
        attached = bool(self.window_id)
        last_error = None
        for attempt in range(2):
            try:
                return _capture_screen_xwd(window_id=self.window_id)
            except RuntimeError as exc:
                last_error = exc
                if attempt == 0 and not attached:
                    window_pid = getattr(
                        self, "window_process_pid", lambda: self._pid
                    )()
                    if window_pid is not None:
                        try:
                            return self._capture_any_pid_window_xwd()
                        except RuntimeError:
                            pass
                    else:
                        try:
                            self.find_window(title_re=self._find_title_re or "")
                        except RuntimeError:
                            pass
                if attempt == 0:
                    # Brief pause so a capture racing a repaint (or, with no
                    # window attached, a window creation in flight) completes
                    # before the second attempt.
                    time.sleep(0.3)
                else:
                    raise
        raise last_error or RuntimeError("xwd capture failed")

    def _capture_any_pid_window_xwd(self):
        """Capture any valid window of the managed process - only while no
        window is attached (a launch whose window is not adopted yet).

        When the process has multiple X11 windows (e.g. an old unmapped handle
        plus the current one), try each candidate until xwd succeeds.
        """
        from ...vision import _capture_screen_xwd

        if not self.window_id and getattr(self, "_atspi_window_title", ""):
            raise RuntimeError(
                "native Wayland AT-SPI attachment has no X11 window to capture via xwd"
            )
        if self.window_id:
            raise RuntimeError(
                "an attached window is captured by its own id: capture never "
                "substitutes another window of the process"
            )
        pid = getattr(self, "window_process_pid", lambda: self._pid)()
        if not pid:
            raise RuntimeError("No managed process id; cannot enumerate windows")

        try:
            wids = _helpers._xdotool("search", "--pid", str(pid)).split()
        except Exception as exc:
            raise RuntimeError(f"xdotool pid search failed: {exc}") from exc

        last_error = None
        for wid_str in wids:
            try:
                frame = _capture_screen_xwd(window_id=wid_str)
                self._window_id = int(wid_str)
                return frame
            except RuntimeError as exc:
                last_error = exc
                continue

        raise last_error or RuntimeError("xwd capture failed for all process windows")

    def _capture_window_screen(self):
        """Capture the managed window through the receipt-bearing provider chain.

        Uses the :class:`CaptureBroker` for receipt-bearing capture with
        smarter black-frame detection.  On broker failure (including
        stale-window BadWindow errors from xwd), delegates to
        ``_capture_window_xwd`` which re-discovers the window via PID
        enumeration and updates ``_window_id``.
        """
        self._last_capture_result = None
        self._require_window_capture_route()
        broker = self.capture_broker
        broker._window_id = self.window_id  # sync a recreated window id
        result = broker.capture_window(
            window_id=self.window_id,
            generation=getattr(self, "window_generation", 0),
        )
        self._last_capture_result = result
        return result.frame

    def screenshot_region(self, bbox: Optional[Dict] = None):
        """Capture a region (or full screen) as a numpy array.

        When *bbox* is provided, the :class:`CaptureBroker` can recover from a
        black mss frame through window-local ctypes capture and then the true
        xwd subprocess fallback.
        """
        if bbox is None:
            return self._capture_window_screen()

        self._last_capture_result = None
        self._require_window_capture_route()
        broker = self.capture_broker
        broker._window_id = self.window_id
        result = broker.capture_region(
            bbox,
            generation=getattr(self, "window_generation", 0),
        )
        self._last_capture_result = result
        return result.frame
