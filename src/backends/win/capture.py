"""Receipt-bearing Windows capture, isolated to the attached native window.

Unattached one-shot captures retain the explicit desktop/region contract.
Attached captures render only the named HWND; failure never falls back to
desktop pixels, including when the window is occluded.
"""
from __future__ import annotations

from typing import Any, Optional


class CaptureMixin:
    """Screen-capture primitives (BGR ndarray, optional PNG write)."""
    _capture_broker: Any = None
    _last_capture_result: Any = None

    @property
    def capture_broker(self):
        """Lazily own the receipt-bearing Windows capture broker."""
        broker = getattr(self, "_capture_broker", None)
        if broker is None:
            from ...platform.capture_broker import CaptureBroker

            window = getattr(self, "_window", None)
            hwnd = getattr(window, "NativeWindowHandle", None) if window is not None else None
            broker = CaptureBroker(window_id=str(hwnd) if hwnd else None)
            self._capture_broker = broker
        return broker

    def consume_capture_result(self):
        """Return and clear the most recent capture receipt."""
        result = getattr(self, "_last_capture_result", None)
        self._last_capture_result = None
        return result

    @staticmethod
    def _capture_bbox(bbox: Any) -> dict[str, int]:
        if isinstance(bbox, dict):
            left = int(bbox.get("left", 0))
            top = int(bbox.get("top", 0))
            if "right" in bbox and "bottom" in bbox:
                width = int(bbox["right"]) - left
                height = int(bbox["bottom"]) - top
            else:
                width = int(bbox.get("width", 1))
                height = int(bbox.get("height", 1))
        else:
            left = int(bbox[0])
            top = int(bbox[1])
            width = int(bbox[2]) - left
            height = int(bbox[3]) - top
        return {
            "left": left,
            "top": top,
            "width": max(1, width),
            "height": max(1, height),
        }

    def _bind_capture_window_context(self, result: Any) -> None:
        model = self.capture_broker.display_model
        window = getattr(self, "_window", None)
        hwnd = getattr(window, "NativeWindowHandle", None) if window is not None else None
        if model is None or not hwnd:
            result.topology_qualified = False
            return
        from ...platform.windows_display_provider import probe_windows_window_context

        context = probe_windows_window_context(
            int(hwnd),
            model,
            window_generation=int(getattr(self, "window_generation", 0)),
        )
        native_context = result.window_context or {}
        if native_context and (
            native_context.get("window_id") != str(hwnd)
            or native_context.get("window_rect") != context.window_rect
        ):
            from ...platform.contracts import CaptureError

            raise CaptureError("capture HWND geometry changed before receipt binding")
        result.window_context = {**native_context, **context.to_dict()}
        result.topology_qualified = bool(
            result.topology_qualified and context.resolved
        )

    def screenshot(self, output: str = "screenshot.png") -> str:
        """Capture the attached window (or an explicit unattached desktop).

        Returns the path that was written.
        """
        frame = self.screenshot_region()
        try:
            import cv2  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "opencv-python required: pip install opencv-python"
            ) from exc
        cv2.imwrite(output, frame)
        return output

    def screenshot_region(self, bbox: Optional[Any] = None) -> Any:
        """Capture the attached HWND, optionally cropped to physical bounds.

        A region outside that HWND refuses; it never widens to the desktop.
        Unattached one-shot callers may explicitly capture the desktop/region.
        """
        self._last_capture_result = None
        broker = self.capture_broker
        broker.refresh_display_model()
        window = getattr(self, "_window", None)
        hwnd = getattr(window, "NativeWindowHandle", None) if window is not None else None
        generation = int(getattr(self, "window_generation", 0))
        window_pid = getattr(self, "_window_pid", None) or getattr(self, "_pid", None)
        if window is not None and (not hwnd or not window_pid):
            from ...platform.contracts import CaptureError

            raise CaptureError("attached capture requires exact HWND and process identity")
        if bbox is None:
            result = broker.capture_window(
                window_id=str(hwnd) if hwnd else None,
                generation=generation,
                window_pid=window_pid,
            )
        else:
            result = broker.capture_region(
                self._capture_bbox(bbox),
                generation=generation,
                window_id=str(hwnd) if hwnd else None,
                window_pid=window_pid,
            )
        if window is not None and (
            getattr(self, "_window", None) is not window
            or getattr(window, "NativeWindowHandle", None) != hwnd
            or (getattr(self, "_window_pid", None) or getattr(self, "_pid", None)) != window_pid
            or int(getattr(self, "window_generation", 0)) != generation
        ):
            from ...platform.contracts import CaptureError

            raise CaptureError("capture attachment changed during rendering")
        self._bind_capture_window_context(result)
        self._last_capture_result = result
        return result.frame
