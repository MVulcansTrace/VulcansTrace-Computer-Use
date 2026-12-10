"""Recorder: orchestrates video recording during script execution.

Pipeline:
    CaptureThread → frame_queue → EncoderThread → MP4 file

The recorder runs alongside the executor. The executor calls:
    recorder.start()              — before first action
    recorder.start_segment(label) — before each action
    recorder.end_segment()        — after each action
    recorder.stop()               — after last action

Segments are tracked in a manifest file (.segments.json) alongside the
MP4. Each segment has {label, start_frame, end_frame, start_time, end_time}.

Overlay options:
    cursor_highlight: bool   — draw a colored circle at cursor position
    masks: [(l,t,r,b), ...]  — black out sensitive regions
    segment_labels: bool     — draw segment name as overlay banner
"""

from __future__ import annotations

import json
import queue
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .capture import CaptureThread
from .overlay import (
    apply_masks,
    draw_cursor_highlight,
    draw_mouse_pointer,
    draw_segment_label,
    get_cursor_pos,
)


class EncoderThread(threading.Thread):
    """Consumes frames from the queue, applies overlays, writes to MP4."""

    def __init__(
        self,
        frame_queue: queue.Queue,
        output_path: str,
        fps: float = 15.0,
        cursor_highlight: bool = True,
        cursor_style: str = "pointer",
        masks: Optional[List[Tuple[int, int, int, int]]] = None,
        segment_labels: bool = True,
        frame_size: Optional[Tuple[int, int]] = None,
    ):
        super().__init__(daemon=True)
        self.frame_queue = frame_queue
        self.output_path = output_path
        self.fps = fps
        self.cursor_highlight = cursor_highlight
        self.cursor_style = cursor_style
        self.masks = masks or []
        self.segment_labels = segment_labels
        self.frame_size = frame_size
        self._stop_event = threading.Event()
        self._error: Optional[Exception] = None
        self._frame_count = 0
        self._current_segment: Optional[str] = None
        self._segment_lock = threading.Lock()
        self._segments: List[Dict] = []
        self._segment_start_frame = 0
        self._segment_start_time = 0.0
        self._writer = None

    @property
    def frame_count(self) -> int:
        return self._frame_count

    @property
    def segments(self) -> List[Dict]:
        return self._segments

    @property
    def error(self) -> Optional[Exception]:
        return self._error

    def set_segment(self, label: Optional[str]) -> None:
        """Set or clear the current segment label (thread-safe)."""
        with self._segment_lock:
            # Close previous segment if any
            if self._current_segment is not None:
                self._segments.append({
                    "label": self._current_segment,
                    "start_frame": self._segment_start_frame,
                    "end_frame": self._frame_count,
                    "start_time": self._segment_start_time,
                    "end_time": time.time(),
                })
            self._current_segment = label
            self._segment_start_frame = self._frame_count
            self._segment_start_time = time.time()

    def stop(self) -> None:
        self._stop_event.set()
        # Close final segment
        self.set_segment(None)

    def run(self) -> None:
        try:
            import cv2
        except ImportError as exc:
            self._error = exc
            return

        try:
            # Determine frame size from first frame
            first_frame = self.frame_queue.get(timeout=10)
            h, w = first_frame.shape[:2]
            self.frame_size = (w, h)

            fourcc = cv2.VideoWriter_fourcc(*"mp4v")
            self._writer = cv2.VideoWriter(
                self.output_path, fourcc, self.fps, self.frame_size,
            )
            if not self._writer.isOpened():
                raise RuntimeError(f"Could not open VideoWriter for {self.output_path}")

            self._process_frame(first_frame)

            while not self._stop_event.is_set():
                try:
                    frame = self.frame_queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                self._process_frame(frame)

            # Drain remaining frames
            while not self.frame_queue.empty():
                try:
                    frame = self.frame_queue.get_nowait()
                    self._process_frame(frame)
                except queue.Empty:
                    break

        except Exception as exc:
            self._error = exc
        finally:
            if self._writer:
                self._writer.release()

    def _process_frame(self, frame) -> None:
        """Apply overlays and write one frame."""
        import numpy as np

        # Ensure 3-channel BGR
        if len(frame.shape) == 3 and frame.shape[2] == 4:
            try:
                import cv2
                frame = cv2.cvtColor(frame, cv2.COLOR_BGRA2BGR)
            except ImportError:
                frame = np.ascontiguousarray(frame[:, :, :3])
        elif len(frame.shape) == 2:
            frame = np.stack([frame] * 3, axis=-1)

        # Normalize frame size to match the first frame. xwd captures the
        # active window, so size can change if focus moves between windows.
        if self.frame_size is not None:
            import cv2
            fh, fw = frame.shape[:2]
            ew, eh = self.frame_size
            if (fw, fh) != (ew, eh):
                frame = cv2.resize(frame, (ew, eh), interpolation=cv2.INTER_AREA)

        # OpenCV overlay functions need C-contiguous arrays
        if not frame.flags['C_CONTIGUOUS']:
            frame = np.ascontiguousarray(frame)

        # Apply masks (black out sensitive regions)
        if self.masks:
            apply_masks(frame, self.masks)

        # Draw cursor highlight / pointer
        if self.cursor_highlight:
            cx, cy = get_cursor_pos()
            if cx > 0 or cy > 0:
                if self.cursor_style == "pointer":
                    draw_mouse_pointer(frame, cx, cy)
                else:
                    draw_cursor_highlight(frame, cx, cy)

        # Draw segment label
        if self.segment_labels:
            with self._segment_lock:
                label = self._current_segment
            if label:
                draw_segment_label(frame, label)

        if self._writer:
            self._writer.write(frame)
        self._frame_count += 1


class Recorder:
    """Public API: start/stop video recording with segments."""

    def __init__(
        self,
        output_path: str = "recording.mp4",
        fps: float = 15.0,
        cursor_highlight: bool = True,
        cursor_style: str = "pointer",
        masks: Optional[List[Tuple[int, int, int, int]]] = None,
        segment_labels: bool = True,
        capture_region: Optional[dict] = None,
        startup_delay: float = 0.5,
        window_id: Optional[str] = None,
    ):
        self.output_path = str(Path(output_path).resolve())
        self.fps = fps
        self.cursor_highlight = cursor_highlight
        self.cursor_style = cursor_style
        self.masks = masks or []
        self.segment_labels = segment_labels
        self.capture_region = capture_region
        self.startup_delay = startup_delay
        self.window_id = str(window_id) if window_id is not None else None

        self._frame_queue: queue.Queue = queue.Queue(maxsize=300)
        self._capture: Optional[CaptureThread] = None
        self._encoder: Optional[EncoderThread] = None
        self._started = False

    def set_window_id(self, window_id: Optional[str]) -> None:
        """Pin recording to a specific X11 window ID (e.g. after find_window)."""
        self.window_id = str(window_id) if window_id is not None else None
        if self._capture:
            self._capture.set_window_id(self.window_id)

    def start(self) -> None:
        """Start capture + encoder threads."""
        if self._started:
            return

        # Ensure output directory exists
        Path(self.output_path).parent.mkdir(parents=True, exist_ok=True)

        self._capture = CaptureThread(
            self._frame_queue,
            fps=self.fps,
            capture_region=self.capture_region,
            startup_delay=self.startup_delay,
            window_id=self.window_id,
        )
        self._encoder = EncoderThread(
            self._frame_queue,
            self.output_path,
            fps=self.fps,
            cursor_highlight=self.cursor_highlight,
            cursor_style=self.cursor_style,
            masks=self.masks,
            segment_labels=self.segment_labels,
        )

        self._capture.start()
        self._encoder.start()
        self._started = True

    def start_segment(self, label: str) -> None:
        """Label the next chunk of frames."""
        if self._encoder:
            self._encoder.set_segment(label)

    def end_segment(self) -> None:
        """Clear the current segment label."""
        if self._encoder:
            self._encoder.set_segment(None)

    def stop(self) -> Dict:
        """Stop threads and write the segments manifest. Returns summary."""
        if not self._started:
            return {}

        if self._capture:
            self._capture.stop()
            self._capture.join(timeout=5)

        if self._encoder:
            self._encoder.stop()
            self._encoder.join(timeout=10)

        self._started = False

        # Write segments manifest
        manifest_path = str(Path(self.output_path).with_suffix(".segments.json"))
        segments = self._encoder.segments if self._encoder else []
        manifest = {
            "video": self.output_path,
            "fps": self.fps,
            "frame_count": self._encoder.frame_count if self._encoder else 0,
            "segments": segments,
        }
        Path(manifest_path).write_text(
            json.dumps(manifest, indent=2), encoding="utf-8",
        )

        result = {
            "video": self.output_path,
            "segments_manifest": manifest_path,
            "frame_count": self._encoder.frame_count if self._encoder else 0,
            "segment_count": len(segments),
        }

        # Capture stats — surfaces dropped frames so the user knows
        # if the recording has gaps (e.g. permission issues, monitor
        # disconnect, memory pressure)
        if self._capture:
            result["capture_stats"] = self._capture.stats
            if self._capture.error:
                result["capture_error"] = str(self._capture.error)
        if self._encoder and self._encoder.error:
            result["encoder_error"] = str(self._encoder.error)

        return result
