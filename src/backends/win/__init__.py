"""Windows action backend.

Translates normalized action dicts into uiautomation calls. Uses the
selector cascade: automation_id → name → role+index → coordinate
fallback.

The class is composed of focused mixins (one responsibility each);
imports happen lazily so this module only fails at runtime, not
import time:

  - :class:`WindowMixin`  (``windows.py``) — launch, find/resolve/
    activate window, list desktop windows, native owner/foreground
    lookups, modal detection, window-type normalization.
  - :class:`UiaMixin`     (``uia.py``) — selector cascade, UIA
    pattern actions (Invoke/Value/Toggle/ExpandCollapse/
    RangeValue/SelectionItem), DataGrid helpers, and the visual
    fallback path.
  - :class:`TreeMixin`    (``tree.py``) — flat and scene tree
    snapshots over the attached window.
  - :class:`CaptureMixin`` (``capture.py``) — ``screenshot`` /
    ``screenshot_region``.
  - :class:`InputMixin`   (``input.py``) — coordinate and keyboard
    primitives (``click_at``, ``hover_at``, ``press_key``,
    ``type_text``, ``scroll``, ``drag``) plus the OCR-driven
    ``hover_text`` / ``ocr_click``.

The lazy ``uiautomation`` import and the Win32 HWND helpers
live in :mod:`. _helpers` and are re-exported here for backward
compatibility with code that did ``from src.backends.win
import _import_uia``.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional
from ...platform.windows_display_provider import ensure_windows_dpi_awareness

# This package import precedes the lazy UIA/MSS imports below. Windows process
# DPI awareness is write-once, so establish and retain it before any
# DPI-sensitive native object is created.
_dpi_awareness_receipt = ensure_windows_dpi_awareness()


from ._helpers import (
    _import_uia,
    _native_foreground_window,
    _native_owner_window,
)
from .activation import ActivationMixin
from .capture import CaptureMixin
from .input import InputMixin
from .tree import TreeMixin
from .uia import UiaMixin
from .windows import WindowMixin


class WinBackend(
    ActivationMixin,
    WindowMixin,
    UiaMixin,
    TreeMixin,
    CaptureMixin,
    InputMixin,
):
    """Composite Windows action backend (mixin-orchestrated)."""

    def __init__(self) -> None:
        # State only — no eager uiautomation import. The first
        # UIA call (find_window / list_desktop_windows / walk)
        # resolves the worker through ``_import_uia()`` and
        # raises a clear ``RuntimeError`` if the package is
        # missing on a non-Windows host.
        self.uia: Optional[Any] = None
        self._pid: Optional[int] = None
        self._launch_pid: Optional[int] = None
        self._agent_pid: Optional[int] = None
        self._window_pid: Optional[int] = None
        self._ambiguous_title_matches: list[Dict[str, Any]] = []
        self._window: Any = None  # uiautomation.Control
        self._semantic_event_watcher: Optional[Any] = None
        self._event_watcher_generation: Optional[int] = None
        self._owned_process_tree: Optional[Any] = None
        self.window_generation = 0
        self._window_identity: Optional[tuple[int, int]] = None
        self._capture_broker: Any = None
        self._last_capture_result: Any = None
        self._last_input_result: Any = None
        self._coordinate_authority_validator: Optional[Callable[..., Dict[str, Any]]] = None
        self._coordinate_capture_authority: Optional[Dict[str, Any]] = None

    def set_coordinate_authority_validator(
        self,
        validator: Optional[Callable[..., Dict[str, Any]]],
    ) -> None:
        """Install the session's immediate pre-dispatch authority callback."""
        self._coordinate_authority_validator = validator


    def set_coordinate_capture_authority(
        self,
        capture: Optional[Dict[str, Any]],
    ) -> None:
        """Bind a just-captured visual/OCR frame to the next raw dispatch."""
        self._coordinate_capture_authority = (
            dict(capture) if isinstance(capture, dict) else None
        )
    def _authorize_coordinate_dispatch(
        self,
        action: str,
        points: list[Dict[str, int]],
    ) -> Dict[str, Any]:
        initialized = hasattr(self, "_coordinate_authority_validator")
        validator = getattr(self, "_coordinate_authority_validator", None)
        capture = getattr(self, "_coordinate_capture_authority", None)
        if not initialized:
            return {
                "display_generation": 0,
                "topology_fingerprint": "",
                "qualified": False,
            }
        if callable(validator):
            return dict(
                validator(action=action, points=points, capture=capture)
            )

        from ...platform.contracts import CoordinateAuthorityError
        from ...platform.display_contracts import CoordinateReceipt
        from ...platform.windows_display_provider import probe_windows_window_context

        broker = self.capture_broker
        broker.refresh_display_model()
        model = broker.display_model
        window = self._window
        hwnd = getattr(window, "NativeWindowHandle", None) if window is not None else None
        if model is None or not hwnd:
            raise CoordinateAuthorityError(
                "coordinate_authority_unresolved",
                "fresh Windows topology/HWND authority is unavailable; re-attach and observe",
            )
        context = probe_windows_window_context(
            int(hwnd),
            model,
            window_generation=self.window_generation,
        )
        outputs = [model.output_at(point["x"], point["y"]) for point in points]
        if not context.resolved or any(output is None for output in outputs):
            raise CoordinateAuthorityError(
                "coordinate_authority_unresolved",
                "fresh Windows topology cannot bind the coordinate to an active output",
                receipt=context.to_dict(),
                generation=model.topology_generation,
            )
        if capture and (
            capture.get("display_generation") != model.topology_generation
            or capture.get("topology_fingerprint") != model.topology_fingerprint
            or capture.get("global_bounds") != model.global_bounds
        ):
            raise CoordinateAuthorityError(
                "stale_topology",
                "visual/OCR source capture differs from fresh Windows topology",
                receipt=dict(capture),
                generation=model.topology_generation,
            )
        output_ids = [output.provider_id for output in outputs if output is not None]
        output = outputs[-1] if outputs else None
        receipt = CoordinateReceipt(
            source_point=dict(points[0]) if points else None,
            resolved_point=dict(points[-1]) if points else None,
            display_generation=model.topology_generation,
            output_id=output_ids[-1] if output_ids else "",
            output_ids=output_ids,
            scale=output.scale if output is not None else 1.0,
            rotation=output.rotation if output is not None else 0,
            topology_fingerprint=model.topology_fingerprint,
            topology_status=model.provider_status,
            effective_dpi_x=output.effective_dpi_x if output is not None else 0,
            effective_dpi_y=output.effective_dpi_y if output is not None else 0,
            global_bounds=dict(model.global_bounds),
            capture_origin=dict((capture or {}).get("frame_origin") or {}),
            window_id=context.window_id,
            window_generation=context.window_generation,
            window_rect=dict(context.window_rect),
            window_output_id=context.output_id,
            window_dpi=context.window_dpi,
            window_awareness=context.window_awareness,
            qualified=bool(capture and capture.get("topology_qualified")),
            transform_path=["desktop_global", "fresh_win32_output"],
        )
        return receipt.to_dict()

    def consume_input_result(self):
        """Return and clear the most recent input receipt."""
        result = self._last_input_result
        self._last_input_result = None
        return result

    def start_event_stream(
        self,
        callback: Callable[[dict[str, Any]], None],
        *,
        lightweight: bool = False,
    ):
        """Start one exact-HWND UIA watcher after validating attachment truth."""
        del lightweight  # Protocol parity; Windows UIA remains wake-only.
        window = self._window
        pid = self._pid
        if window is None or pid is None:
            raise RuntimeError(
                "Windows UIA event identity is unresolved; attach an exact "
                "window before starting native events"
            )
        try:
            hwnd = int(getattr(window, "NativeWindowHandle"))
            window_pid = int(getattr(window, "ProcessId"))
            bound_pid = int(pid)
        except (AttributeError, TypeError, ValueError) as exc:
            raise RuntimeError(
                "Windows UIA event identity requires exact NativeWindowHandle "
                "and ProcessId values"
            ) from exc
        if hwnd <= 0 or bound_pid <= 0:
            raise RuntimeError(
                "Windows UIA event identity requires positive HWND and PID values"
            )
        retained_pid = self._window_pid
        if window_pid != bound_pid or (
            retained_pid is not None and int(retained_pid) != bound_pid
        ):
            raise RuntimeError(
                "Windows UIA event identity mismatch: "
                f"backend/window/retained PIDs are "
                f"{bound_pid}/{window_pid}/{retained_pid}"
            )

        from .events import WinUiaEventWatcher

        old_watcher = getattr(self, "_semantic_event_watcher", None)
        if old_watcher is not None:
            stop = getattr(old_watcher, "stop", None)
            if not callable(stop):
                raise RuntimeError(
                    "previous Windows UIA watcher cannot be retired"
                )
            try:
                stop()
            finally:
                self._semantic_event_watcher = None
                self._event_watcher_generation = None
            if getattr(old_watcher, "active", False):
                raise RuntimeError(
                    "previous Windows UIA watcher remained active after teardown"
                )
        watcher = WinUiaEventWatcher(hwnd, bound_pid, callback).start()
        if not watcher.active:
            raise RuntimeError(
                watcher.error or "Windows UIA event stream failed to activate"
            )
        self._semantic_event_watcher = watcher
        self._event_watcher_generation = int(watcher.generation)
        return watcher


__all__ = [
    "WinBackend",
    "WindowMixin",
    "UiaMixin",
    "TreeMixin",
    "CaptureMixin",
    "InputMixin",
    "_import_uia",
    "_native_owner_window",
    "_native_foreground_window",
]
