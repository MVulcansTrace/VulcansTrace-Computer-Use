"""Truthful capture-provider selection with coordinate-aware receipts."""

from __future__ import annotations

import logging
import os
import shutil
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .contracts import CaptureError, CaptureResult
from .display_contracts import DisplayModel
from .display_providers import probe_display_model
from .display_transform import desktop_to_frame, transform_bbox

log = logging.getLogger(__name__)

_BLACK_MEAN = 5.0
_BLACK_VAR = 1.0

#: Captures between mss re-probes once mss has degraded (e.g. WSLg black
#: frames).  The first capture always probes mss; a cached verdict only
#: ever stands for this many captures before mss is tried again.
_MSS_PROBE_INTERVAL = 30


def is_black_frame(
    frame: Any,
    mean_threshold: float = _BLACK_MEAN,
    var_threshold: float = _BLACK_VAR,
) -> bool:
    """A black transport frame has both near-zero mean and structure."""
    try:
        return (
            float(frame.mean()) <= mean_threshold
            and float(frame.var()) <= var_threshold
        )
    except Exception:
        return True


class CaptureBroker:
    """Own the platform capture chain and issue truthful receipts."""

    def __init__(
        self,
        window_id: Optional[str] = None,
        *,
        xwd_capture: Optional[Callable[[], Any]] = None,
        window_geometry: Optional[Callable[[], Dict[str, int]]] = None,
        portal_client: Any = None,
        allow_portal_consent: bool = True,
    ) -> None:
        self._window_id = window_id
        self._xwd_capture_callback = xwd_capture
        self._window_geometry_callback = window_geometry
        self._portal_client = portal_client
        self._allow_portal_consent = bool(allow_portal_consent)
        native_wayland = (
            os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        )
        if self._portal_client is None and native_wayland:
            try:
                from ..backends.linux.portal_client import PortalScreenCastClient

                candidate = PortalScreenCastClient()
                if candidate.is_available() and candidate.transport_ready:
                    self._portal_client = candidate
            except Exception:
                self._portal_client = None
        self._providers = self._probe_providers()
        self._last_provider: Optional[str] = None
        self._consecutive_degraded = 0
        # Last observed mss failure/black verdict.  Receipts quote it while
        # the skip gate holds so a suppressed probe never reads as a fresh
        # probe.
        self._last_mss_failure: Optional[str] = None
        # Cached display topology snapshot. Populated lazily on first capture;
        # ``probe_display_model`` is cheap (subprocess xrandr + mss check)
        # but we still cache to avoid hammering on tight capture loops.
        self._display_model: Optional[DisplayModel] = None
        self._display_generation: Optional[int] = None

    @property
    def providers(self) -> List[str]:
        return list(self._providers)

    @property
    def display_model(self) -> Optional[DisplayModel]:
        """Last probed :class:`DisplayModel` (cached). Populated lazily on
        first capture; ``None`` until a capture has been taken.
        """
        return self._display_model

    @property
    def allow_portal_consent(self) -> bool:
        """Whether capture may open a user-visible portal consent flow.

        Normal automation keeps this enabled.  Diagnostic callers can turn it
        off for a fast, non-interactive probe and must then report the route as
        unexercised rather than treating portal interface discovery as proof of
        a successful ScreenCast session.
        """
        return self._allow_portal_consent

    @allow_portal_consent.setter
    def allow_portal_consent(self, value: bool) -> None:
        self._allow_portal_consent = bool(value)

    @property
    def portal_request_timeout(self) -> Optional[float]:
        """Total portal session deadline, when the client exposes one."""
        value = getattr(self._portal_client, "request_timeout", None)
        return float(value) if value is not None else None

    @portal_request_timeout.setter
    def portal_request_timeout(self, value: float) -> None:
        if self._portal_client is not None and hasattr(
            self._portal_client, "request_timeout"
        ):
            self._portal_client.request_timeout = value

    def capture_window(
        self,
        window_id: Optional[str] = None,
        generation: int = 0,
        *,
        window_pid: Optional[int] = None,
    ) -> CaptureResult:
        """Capture through the session-appropriate provider chain."""
        if window_id is not None:
            self._window_id = str(window_id)
        # Bind the frame to a topology sampled before capture. Coordinate
        # dispatch performs a second fresh probe and refuses any drift.
        self._probe_display_generation()
        errors: List[str] = []
        if "win32_printwindow" in self._providers and self._window_id is not None:
            return self._capture_windows_window(generation, window_pid)

        portal_first = self._prefer_portal_capture()
        native_wayland = (
            os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        )
        if portal_first:
            if not self._allow_portal_consent:
                raise CaptureError(
                    "native Wayland portal capture consent was not requested; "
                    "enable portal consent to exercise ScreenCast"
                )
            try:
                frame = self._portal_client.capture_frame()
                self._last_provider = "portal_pipewire"
                self._consecutive_degraded = 0
                return self._result(
                    "portal_pipewire",
                    frame,
                    generation,
                    "screen_pixels",
                    self._portal_client.frame_origin,
                )
            except Exception as exc:
                raise CaptureError(
                    "native Wayland portal capture failed; refusing an "
                    f"XWayland-only fallback: {exc}"
                ) from exc
        if native_wayland:
            raise CaptureError(
                "native Wayland portal capture is unavailable; refusing an "
                "XWayland-only fallback"
            )

        if "mss" in self._providers:
            if self._skip_mss_probe():
                errors.append(self._cached_mss_reason())
            else:
                reprobe = self._consecutive_degraded > 0
                try:
                    frame, origin = self._capture_mss_full()
                    if not is_black_frame(frame):
                        self._last_provider = "mss"
                        self._consecutive_degraded = 0
                        self._last_mss_failure = None
                        return self._result(
                            "mss",
                            frame,
                            generation,
                            "screen_pixels",
                            origin,
                        )
                    errors.append("mss: near-black frame")
                    self._last_mss_failure = "near-black frame"
                except Exception as exc:
                    errors.append(f"mss: {exc}")
                    self._last_mss_failure = str(exc)
                if reprobe:
                    # Failed re-probe: restart the interval so the next
                    # probe is a full _MSS_PROBE_INTERVAL captures away.
                    self._consecutive_degraded = 0

        if "portal_pipewire" in self._providers and not portal_first:
            try:
                frame = self._portal_client.capture_frame()
                self._last_provider = "portal_pipewire"
                self._consecutive_degraded = 0
                return self._result(
                    "portal_pipewire",
                    frame,
                    generation,
                    "screen_pixels",
                    self._portal_client.frame_origin,
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"portal_pipewire: {exc}")

        if "xshm_ctypes" in self._providers:
            try:
                frame = self._capture_xshm()
                if is_black_frame(frame):
                    raise CaptureError("near-black frame")
                origin = self._window_origin()
                self._last_provider = "xshm_ctypes"
                self._consecutive_degraded += 1
                return self._result(
                    "xshm_ctypes",
                    frame,
                    generation,
                    "window_pixels",
                    origin,
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"xshm_ctypes: {exc}")

        if "xwd" in self._providers:
            try:
                frame = self._capture_xwd()
                origin = self._window_origin()
                self._last_provider = "xwd"
                self._consecutive_degraded += 1
                return self._result(
                    "xwd",
                    frame,
                    generation,
                    "window_pixels",
                    origin,
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"xwd: {exc}")
        raise CaptureError(
            "all capture providers failed"
            + (f": {'; '.join(errors)}" if errors else "")
        )

    def _capture_windows_window(
        self, generation: int, expected_pid: Optional[int] = None,
    ) -> CaptureResult:
        from .windows_window_capture import capture_windows_window

        try:
            hwnd = int(str(self._window_id))
        except (TypeError, ValueError) as exc:
            raise CaptureError("Windows capture requires an exact native HWND") from exc
        frame, identity = capture_windows_window(hwnd, expected_pid=expected_pid)
        rect = identity["window_rect"]
        result = self._result(
            "win32_printwindow", frame, generation, "window_pixels",
            {"x": rect["left"], "y": rect["top"]},
        )
        result.window_context = identity
        self._last_provider = result.provider
        return result

    def capture_region(
        self,
        bbox: Dict[str, int],
        generation: int = 0,
        *,
        window_id: Optional[str] = None,
        window_pid: Optional[int] = None,
    ) -> CaptureResult:
        """Capture one screen-coordinate region with xwd translation."""
        normalized = self._normalize_bbox(bbox)
        if window_id is not None:
            self._window_id = str(window_id)
        # Region pixels consume physical desktop coordinates, so establish
        # their topology generation before asking the capture provider.
        self._probe_display_generation()
        errors: List[str] = []
        if "win32_printwindow" in self._providers and self._window_id is not None:
            result = self._capture_windows_window(generation, window_pid)
            frame = self._crop_screen_bbox(result.frame, normalized, result.frame_origin)
            result.frame = frame
            result.frame_size = [int(frame.shape[1]), int(frame.shape[0])]
            result.frame_origin = {"x": normalized["left"], "y": normalized["top"]}
            result.output_ids = self._frame_output_ids(
                self._display_model, result.frame_origin, *result.frame_size,
            )
            return result

        portal_first = self._prefer_portal_capture()
        native_wayland = (
            os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        )
        if portal_first:
            if not self._allow_portal_consent:
                raise CaptureError(
                    "native Wayland portal capture consent was not requested; "
                    "enable portal consent to exercise ScreenCast"
                )
            try:
                frame = self._portal_client.capture_frame()
                origin = self._portal_client.frame_origin
                cropped = self._crop_screen_bbox(frame, normalized, origin)
                self._last_provider = "portal_pipewire"
                self._consecutive_degraded = 0
                return self._result(
                    "portal_pipewire",
                    cropped,
                    generation,
                    "screen_pixels",
                    {"x": normalized["left"], "y": normalized["top"]},
                )
            except Exception as exc:
                raise CaptureError(
                    "native Wayland portal region capture failed; refusing "
                    f"an XWayland-only fallback: {exc}"
                ) from exc
        if native_wayland:
            raise CaptureError(
                "native Wayland portal region capture is unavailable; "
                "refusing an XWayland-only fallback"
            )

        if "mss" in self._providers:
            if self._skip_mss_probe():
                errors.append(self._cached_mss_reason())
            else:
                reprobe = self._consecutive_degraded > 0
                try:
                    frame = self._capture_mss_region(normalized)
                    if not is_black_frame(frame):
                        self._last_provider = "mss"
                        self._consecutive_degraded = 0
                        self._last_mss_failure = None
                        return self._result(
                            "mss",
                            frame,
                            generation,
                            "screen_pixels",
                            {
                                "x": normalized["left"],
                                "y": normalized["top"],
                            },
                        )
                    errors.append("mss: near-black frame")
                    self._last_mss_failure = "near-black frame"
                except Exception as exc:
                    errors.append(f"mss: {exc}")
                    self._last_mss_failure = str(exc)
                if reprobe:
                    # Failed re-probe: restart the interval so the next
                    # probe is a full _MSS_PROBE_INTERVAL captures away.
                    self._consecutive_degraded = 0

        if "portal_pipewire" in self._providers and not portal_first:
            try:
                frame = self._portal_client.capture_frame()
                origin = self._portal_client.frame_origin
                cropped = self._crop_screen_bbox(frame, normalized, origin)
                self._last_provider = "portal_pipewire"
                self._consecutive_degraded = 0
                return self._result(
                    "portal_pipewire",
                    cropped,
                    generation,
                    "screen_pixels",
                    {"x": normalized["left"], "y": normalized["top"]},
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"portal_pipewire: {exc}")

        if "xshm_ctypes" in self._providers:
            try:
                origin = self._window_origin(required=True)
                frame = self._capture_xshm_region(normalized, origin)
                if frame is None:
                    # Window size unknown (bare geometry callback): keep the
                    # capture-full-then-crop path.
                    frame = self._capture_xshm()
                    if is_black_frame(frame):
                        raise CaptureError("near-black frame")
                    cropped = self._crop_screen_bbox(frame, normalized, origin)
                else:
                    if is_black_frame(frame):
                        raise CaptureError("near-black frame")
                    cropped = frame
                self._last_provider = "xshm_ctypes"
                self._consecutive_degraded += 1
                return self._result(
                    "xshm_ctypes",
                    cropped,
                    generation,
                    "screen_pixels",
                    {
                        "x": normalized["left"],
                        "y": normalized["top"],
                    },
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"xshm_ctypes: {exc}")

        if "xwd" in self._providers:
            try:
                frame = self._capture_xwd()
                origin = self._window_origin(required=True)
                cropped = self._crop_screen_bbox(frame, normalized, origin)
                self._last_provider = "xwd"
                self._consecutive_degraded += 1
                return self._result(
                    "xwd",
                    cropped,
                    generation,
                    "screen_pixels",
                    {
                        "x": normalized["left"],
                        "y": normalized["top"],
                    },
                    degraded_from="mss" if "mss" in self._providers else None,
                    degraded_reason=errors[-1] if errors else None,
                )
            except Exception as exc:
                errors.append(f"xwd: {exc}")
        raise CaptureError(
            f"all capture providers failed for region {normalized}: "
            f"{'; '.join(errors)}"
        )

    def should_switch_back_to_mss(self, probe_interval: int = _MSS_PROBE_INTERVAL) -> bool:
        return (
            "mss" in self._providers
            and self._consecutive_degraded >= max(1, probe_interval)
        )

    def _skip_mss_probe(self) -> bool:
        """True when mss is known-degraded and not due for a re-probe.

        Only engages after at least one degraded capture, so the very first
        capture of a session always gives mss its chance.
        """
        return (
            "mss" in self._providers
            and self._consecutive_degraded > 0
            and not self.should_switch_back_to_mss()
        )

    def _cached_mss_reason(self) -> str:
        """Receipt wording while the mss probe is suppressed."""
        verdict = self._last_mss_failure or "unavailable"
        remaining = max(
            0, _MSS_PROBE_INTERVAL - self._consecutive_degraded
        )
        return (
            f"mss: {verdict} "
            f"(cached verdict, re-probe in {remaining} captures)"
        )

    def _result(
        self,
        provider: str,
        frame: Any,
        generation: int,
        coordinate_space: str,
        origin: Optional[Dict[str, int]],
        *,
        degraded_from: Optional[str] = None,
        degraded_reason: Optional[str] = None,
        display_generation: Optional[int] = None,
    ) -> CaptureResult:
        if frame is None or getattr(frame, "size", 0) == 0:
            raise CaptureError(f"{provider} returned an empty frame")
        if display_generation is None:
            display_generation = self._probe_display_generation()
        model = self._display_model
        topology_fingerprint = str(
            getattr(model, "topology_fingerprint", "") or ""
        )
        topology_status = str(getattr(model, "provider_status", "") or "")
        global_bounds = dict(getattr(model, "global_bounds", {}) or {})
        dpi_awareness = dict(getattr(model, "dpi_awareness", {}) or {})
        output_ids = self._frame_output_ids(
            model,
            origin,
            int(frame.shape[1]),
            int(frame.shape[0]),
        )
        topology_qualified = bool(
            topology_fingerprint
            and topology_status == "resolved"
            and display_generation > 0
            and output_ids
        )
        return CaptureResult(
            provider=provider,
            frame=frame,
            window_generation=generation,
            captured_at=time.monotonic(),
            frame_size=[int(frame.shape[1]), int(frame.shape[0])],
            coordinate_space=coordinate_space,
            frame_origin=origin,
            degraded_from=degraded_from,
            degraded_reason=degraded_reason,
            display_generation=display_generation,
            topology_fingerprint=topology_fingerprint,
            topology_status=topology_status,
            global_bounds=global_bounds,
            output_ids=output_ids,
            dpi_awareness=dpi_awareness,
            topology_qualified=topology_qualified,
        )

    @staticmethod
    def _frame_output_ids(
        model: Optional[DisplayModel],
        origin: Optional[Dict[str, int]],
        width: int,
        height: int,
    ) -> List[str]:
        if model is None or origin is None or width <= 0 or height <= 0:
            return []
        left = int(origin.get("x", 0))
        top = int(origin.get("y", 0))
        right = left + width
        bottom = top + height
        output_ids: List[str] = []
        for output in model.outputs:
            output_right = output.physical_x + output.physical_width
            output_bottom = output.physical_y + output.physical_height
            if (
                max(left, output.physical_x) < min(right, output_right)
                and max(top, output.physical_y) < min(bottom, output_bottom)
            ):
                output_ids.append(output.provider_id)
        return output_ids

    def _probe_display_generation(self) -> int:
        """Probe the display topology and cache its generation.

        Returns the model's ``topology_generation`` (always an int; 0 on
        probe failure or total fallback). Never raises — display probing
        must never break a capture that has already produced a frame.
        """
        if self._display_generation is not None:
            return self._display_generation
        try:
            model = probe_display_model()
            self._display_model = model
            generation = int(getattr(model, "topology_generation", 0))
        except Exception as exc:
            log.debug("display probe failed, using generation=0: %s", exc)
            self._display_model = None
            generation = 0
        self._display_generation = generation
        return generation

    def refresh_display_model(self) -> int:
        """Force-reprobe the display topology and return its generation.

        Use when a caller suspects topology changed (hotplug, resolution
        change) and wants a fresh generation stamp on subsequent captures.
        """
        self._display_model = None
        self._display_generation = None
        return self._probe_display_generation()

    def _probe_providers(self) -> List[str]:
        providers: List[str] = []
        if os.name == "nt":
            providers.append("win32_printwindow")
        try:
            import mss  # noqa: F401

            providers.append("mss")
        except ImportError:
            pass
        try:
            from ..vision.xshm_capture import is_xshm_available

            if is_xshm_available():
                providers.append("xshm_ctypes")
        except Exception:
            pass
        if self._portal_client is not None:
            providers.append("portal_pipewire")
        if shutil.which("xwd") and shutil.which("convert"):
            providers.append("xwd")
        return providers

    def _prefer_portal_capture(self) -> bool:
        """Use the desktop-approved PipeWire stream on native Wayland.

        ``mss`` may still import and return XWayland-only or black pixels on a
        native session.  WSLg keeps the established mss/xwd path because its
        host portal does not expose the required ScreenCast interface.
        """
        return bool(
            "portal_pipewire" in self._providers
            and self._portal_client is not None
            and (
                os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
                or self._window_id is None
            )
        )

    def close(self) -> None:
        """Close any portal stream owned by this broker."""
        if self._portal_client is not None:
            self._portal_client.close()

    @staticmethod
    def _capture_mss_full() -> Tuple[Any, Dict[str, int]]:
        import mss
        import numpy as np

        constructor = getattr(mss, "MSS", None)
        if constructor is None:  # pragma: no cover - old mss compatibility
            constructor = mss.mss
        with constructor() as sct:
            monitor = dict(sct.monitors[0])
            frame = CaptureBroker._bgr(np.array(sct.grab(monitor)))
            return frame, {
                "x": int(monitor.get("left", 0)),
                "y": int(monitor.get("top", 0)),
            }

    @staticmethod
    def _capture_mss_region(bbox: Dict[str, int]) -> Any:
        import mss
        import numpy as np

        constructor = getattr(mss, "MSS", None)
        if constructor is None:  # pragma: no cover - old mss compatibility
            constructor = mss.mss
        with constructor() as sct:
            monitor = {
                "left": bbox["left"],
                "top": bbox["top"],
                "width": bbox["width"],
                "height": bbox["height"],
            }
            return CaptureBroker._bgr(np.array(sct.grab(monitor)))

    @staticmethod
    def _bgr(frame: Any) -> Any:
        import numpy as np

        if len(frame.shape) == 3 and frame.shape[2] == 4:
            return np.ascontiguousarray(frame[:, :, :3])
        return np.ascontiguousarray(frame)

    def _capture_xwd(self) -> Any:
        if self._xwd_capture_callback is not None:
            return self._xwd_capture_callback()
        from ..vision import _capture_screen_xwd

        return _capture_screen_xwd(window_id=self._window_id)

    def _capture_xshm(self, bbox: Optional[Dict[str, int]] = None) -> Any:
        from ..vision.xshm_capture import capture_window_x11_fast

        if self._window_id is None:
            raise CaptureError("xshm_ctypes capture requires a managed window id")
        return capture_window_x11_fast(self._window_id, bbox=bbox)

    def _capture_xshm_region(
        self,
        bbox: Dict[str, int],
        origin: Dict[str, int],
    ) -> Optional[Any]:
        """Capture only ``bbox`` (screen coords) through the XShm path.

        Returns ``None`` when the window's size is unknown, so the caller
        falls back to full-capture + crop.  Raises ``CaptureError`` for
        regions outside the window, matching ``_crop_screen_bbox``'s
        contract exactly.
        """
        geo = self._window_frame()
        if not geo:
            return None
        win_w = geo.get("width")
        win_h = geo.get("height")
        if not win_w or not win_h or int(win_w) <= 0 or int(win_h) <= 0:
            return None
        win_w, win_h = int(win_w), int(win_h)

        rel_x = bbox["left"] - origin["x"]
        rel_y = bbox["top"] - origin["y"]
        rel_right = rel_x + bbox["width"]
        rel_bottom = rel_y + bbox["height"]
        if rel_right <= 0 or rel_bottom <= 0 or rel_x >= win_w or rel_y >= win_h:
            raise CaptureError(
                f"region {bbox} does not intersect xshm window frame "
                f"at origin {origin} with size {win_w}x{win_h}"
            )
        if rel_x < 0 or rel_y < 0 or rel_right > win_w or rel_bottom > win_h:
            raise CaptureError(
                f"region {bbox} extends outside xshm window frame at {origin}"
            )
        return self._capture_xshm(
            bbox={
                "x": rel_x,
                "y": rel_y,
                "width": bbox["width"],
                "height": bbox["height"],
            }
        )

    def _window_frame(self) -> Optional[Dict[str, int]]:
        """Raw geometry callback result (may include width/height) or None."""
        if self._window_geometry_callback is None:
            return None
        try:
            geo = self._window_geometry_callback()
        except Exception:
            return None
        return geo or None

    def _window_origin(self, *, required: bool = False) -> Optional[Dict[str, int]]:
        geometry = None
        if self._window_geometry_callback is not None:
            try:
                geometry = self._window_geometry_callback()
            except Exception as exc:
                if required:
                    raise CaptureError(
                        "window-local region capture requires the managed window's "
                        f"screen origin: {exc}"
                    ) from exc
                log.debug("window origin unavailable for capture receipt: %s", exc)
        if geometry:
            return {
                "x": int(geometry.get("x", geometry.get("left", 0))),
                "y": int(geometry.get("y", geometry.get("top", 0))),
            }
        if required:
            raise CaptureError(
                "window-local region capture requires the managed window's "
                "screen origin"
            )
        return None

    @staticmethod
    def _normalize_bbox(bbox: Dict[str, int]) -> Dict[str, int]:
        left = int(bbox.get("left", 0))
        top = int(bbox.get("top", 0))
        width = bbox.get("width")
        height = bbox.get("height")
        if width is None and "right" in bbox:
            width = int(bbox["right"]) - left
        if height is None and "bottom" in bbox:
            height = int(bbox["bottom"]) - top
        width = int(width or 0)
        height = int(height or 0)
        if width <= 0 or height <= 0:
            raise CaptureError(f"invalid capture region: {bbox}")
        return {
            "left": left,
            "top": top,
            "width": width,
            "height": height,
        }

    @staticmethod
    def _crop_screen_bbox(
        frame: Any,
        bbox: Dict[str, int],
        origin: Dict[str, int],
    ) -> Any:
        import numpy as np

        receipt = transform_bbox(
            desktop_to_frame(origin),
            bbox,
        )
        region = receipt.resolved_region or {}
        left = int(round(region.get("left", 0)))
        top = int(round(region.get("top", 0)))
        right = left + bbox["width"]
        bottom = top + bbox["height"]
        clipped_left = max(0, left)
        clipped_top = max(0, top)
        clipped_right = min(int(frame.shape[1]), right)
        clipped_bottom = min(int(frame.shape[0]), bottom)
        if clipped_right <= clipped_left or clipped_bottom <= clipped_top:
            raise CaptureError(
                f"region {bbox} does not intersect xwd window frame "
                f"at origin {origin} with size "
                f"{frame.shape[1]}x{frame.shape[0]}"
            )
        if (
            clipped_left != left
            or clipped_top != top
            or clipped_right != right
            or clipped_bottom != bottom
        ):
            raise CaptureError(
                f"region {bbox} extends outside xwd window frame at {origin}"
            )
        return np.ascontiguousarray(
            frame[clipped_top:clipped_bottom, clipped_left:clipped_right]
        )
