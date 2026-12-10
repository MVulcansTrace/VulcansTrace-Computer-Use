"""Frame capture thread.

Runs in a background thread, grabbing screenshots at a configurable FPS
and pushing them to a queue for the encoder to consume.

Uses mss for capture (fast, cross-platform). Falls back gracefully if
mss is unavailable (e.g., headless WSL).  Black-frame detection uses
mean + variance (via :func:`src.platform.capture_broker.is_black_frame`)
to avoid false positives on dark-themed applications.  Provider switching
is bidirectional: after a configurable number of consecutive xwd frames,
mss is probed again so recovery is possible when conditions improve.
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Optional, Tuple


def _is_black(frame) -> bool:
    """Smarter black-frame detection: mean + variance.

    A truly black frame (mss on RDP/Wayland) has near-zero mean *and*
    near-zero variance.  A dark-themed app has low mean but high variance.
    """
    try:
        from ..platform.capture_broker import is_black_frame
        return is_black_frame(frame)
    except ImportError:
        # Fallback: legacy mean-only check
        try:
            return float(frame.mean()) < 5
        except Exception:
            return True


class CaptureThread(threading.Thread):
    """Background thread that captures frames into a queue."""

    def __init__(
        self,
        frame_queue: queue.Queue,
        fps: float = 15.0,
        capture_region: Optional[dict] = None,
        startup_delay: float = 0.5,
        xwd_refresh_interval: float = 1.0,
        window_id: Optional[str] = None,
        mss_probe_interval: int = 30,
    ):
        super().__init__(daemon=True)
        self.frame_queue = frame_queue
        self.fps = fps
        self.capture_region = capture_region
        self.startup_delay = startup_delay
        self.xwd_refresh_interval = xwd_refresh_interval
        self.window_id = str(window_id) if window_id is not None else None
        self.mss_probe_interval = mss_probe_interval
        self._stop_event = threading.Event()
        self._error: Optional[Exception] = None
        self._frames_captured = 0
        self._frames_dropped = 0
        self._frames_reused = 0
        self._last_drop_reason: Optional[str] = None
        self._last_good_frame: Optional = None
        self._consecutive_xwd = 0

    def stop(self) -> None:
        self._stop_event.set()

    def set_window_id(self, window_id: Optional[str]) -> None:
        """Pin capture to a specific X11 window ID instead of the active window."""
        self.window_id = str(window_id) if window_id is not None else None

    @property
    def error(self) -> Optional[Exception]:
        return self._error

    @property
    def stats(self) -> dict:
        """Capture statistics for trace reporting."""
        total = self._frames_captured + self._frames_dropped + self._frames_reused
        return {
            "frames_captured": self._frames_captured,
            "frames_dropped": self._frames_dropped,
            "frames_reused": self._frames_reused,
            "drop_rate": (
                self._frames_dropped / total
                if total > 0
                else 0.0
            ),
            "last_drop_reason": self._last_drop_reason,
        }

    def run(self) -> None:
        try:
            import mss
            import numpy as np
        except ImportError as exc:
            self._error = exc
            return

        use_xwd = False
        xwd_wid = None
        last_xwd_refresh = 0.0

        # Allow the executor's first action (launch/find_window) to activate
        # the target window before we start capturing — critical on RDP/
        # Wayland where xwd fallback captures the active window.
        if self.startup_delay > 0:
            time.sleep(self.startup_delay)

        # If no capture region or window ID was provided, wait briefly for
        # the executor to discover and pin the target window. This prevents
        # the first frames from being the desktop at a different resolution.
        wait_for_window_until = time.time() + 5.0
        while (
            not self._stop_event.is_set()
            and self.capture_region is None
            and not self.window_id
            and time.time() < wait_for_window_until
        ):
            time.sleep(0.05)

        start_time = time.time()
        target_index = 0
        fps = self.fps if self.fps > 0 else 15.0

        try:
            constructor = getattr(mss, "MSS", None)
            if constructor is None:  # pragma: no cover - old mss/test doubles
                constructor = mss.mss
            with constructor() as sct:
                monitor = self.capture_region or sct.monitors[1]

                while not self._stop_event.is_set():
                    now = time.time()
                    expected_index = int((now - start_time) * fps)

                    if expected_index <= target_index:
                        # Wait until the next frame is due.
                        target_time = start_time + (target_index + 1) / fps
                        wait = target_time - now
                        if wait > 0:
                            self._stop_event.wait(wait)
                        continue

                    # We are behind real-time — usually because xwd capture is
                    # slower than the target FPS. Capture once, then push enough
                    # duplicates to keep the video duration aligned with wall
                    # clock time.
                    frame = None
                    try:
                        if use_xwd and xwd_wid:
                            # Refresh active window ID periodically so we don't
                            # get stuck on a stale window after focus changes.
                            if now - last_xwd_refresh >= self.xwd_refresh_interval:
                                new_wid = self._get_active_window_id()
                                if new_wid:
                                    xwd_wid = new_wid
                                last_xwd_refresh = now
                            frame = self._xwd_capture(xwd_wid)
                            self._consecutive_xwd += 1

                            # Bidirectional switching: after many consecutive
                            # xwd frames, probe mss again — conditions may
                            # have improved (e.g. RDP reconnected).
                            if self._consecutive_xwd >= self.mss_probe_interval:
                                try:
                                    probe = np.array(sct.grab(monitor))
                                    if len(probe.shape) == 3 and probe.shape[2] == 4:
                                        probe = np.ascontiguousarray(probe[:, :, :3])
                                    if not _is_black(probe):
                                        use_xwd = False
                                        self._consecutive_xwd = 0
                                        frame = probe
                                except Exception:
                                    pass  # stay on xwd
                        else:
                            img = sct.grab(monitor)
                            frame = np.array(img)
                            if len(frame.shape) == 3 and frame.shape[2] == 4:
                                frame = np.ascontiguousarray(frame[:, :, :3])
                            # Smarter black-frame detection: mean + variance
                            if _is_black(frame):
                                use_xwd = True
                                self._consecutive_xwd = 0
                                xwd_wid = self._get_active_window_id()
                                last_xwd_refresh = now
                                if xwd_wid:
                                    frame = self._xwd_capture(xwd_wid)
                                    self._consecutive_xwd += 1
                                else:
                                    self._last_drop_reason = "mss black frame, no xwd window"
                                    frame = None

                        if frame is None and self._last_good_frame is not None:
                            frame = self._last_good_frame.copy()
                            self._frames_reused += 1
                    except Exception as exc:
                        self._last_drop_reason = str(exc)
                        if self._last_good_frame is not None:
                            frame = self._last_good_frame.copy()
                            self._frames_reused += 1

                    if frame is None:
                        # No frame available — skip the missed interval(s).
                        missed = expected_index - target_index
                        self._frames_dropped += missed
                        target_index = expected_index
                        continue

                    self._last_good_frame = frame
                    pushed = 0
                    while target_index < expected_index:
                        try:
                            self.frame_queue.put(frame, timeout=1.0)
                            target_index += 1
                            pushed += 1
                        except queue.Full:
                            self._frames_dropped += (expected_index - target_index)
                            self._last_drop_reason = "queue full (encoder stalled?)"
                            break
                    self._frames_captured += pushed
        except Exception as exc:
            self._error = exc

    def _get_active_window_id(self) -> Optional[str]:
        """Get the target window ID for xwd fallback.

        If a window ID was explicitly set (e.g. after find_window), use it.
        Otherwise fall back to the currently active window.
        """
        if self.window_id:
            return self.window_id
        try:
            import subprocess
            result = subprocess.run(
                ["xdotool", "getactivewindow"],
                capture_output=True, text=True, timeout=2,
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception:
            pass
        return None

    def _xwd_capture(self, wid: str, retries: int = 2):
        """Capture a window via xwd and return a BGR numpy array.

        Retries on transient X errors (e.g. BadMatch when the window is
        briefly unmapped during focus changes).
        """
        import io
        import subprocess
        import numpy as np

        last_error = None
        for attempt in range(retries + 1):
            try:
                xwd_proc = subprocess.Popen(
                    ["xwd", "-id", wid],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                png_data = subprocess.check_output(
                    ["convert", "xwd:-", "png:-"],
                    stdin=xwd_proc.stdout,
                    timeout=5,
                )
                from PIL import Image
                img = Image.open(io.BytesIO(png_data)).convert("RGB")
                arr = np.array(img)
                # Convert RGB to BGR for OpenCV
                arr = arr[:, :, ::-1]
                return np.ascontiguousarray(arr)
            except Exception as exc:
                last_error = exc
                if attempt < retries:
                    time.sleep(0.05 * (attempt + 1))

        raise last_error or RuntimeError("xwd capture failed")
