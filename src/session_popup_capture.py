"""Receipt-gated popup pixel capture for the session layer.

Owns the capture half of the owned-popup slice: turn a *successful* strict
native association receipt into a popup-scoped image plus a truthful
receipt, or an explicit typed refusal. This module NEVER widens a failure
into a parent-window screenshot and never falls back to a desktop capture:
ambiguous, stale, unmapped, or unassociated popups produce a limitation,
not pixels.

Association and every revalidation run in the a11y worker via
``A11yClient.backend_call("associate_popup_receipt", ...)`` — the native
``associate_popup`` refuses outside the worker, and this module performs no
direct native invocation and offers no fallback route. Revalidation is a
full re-association whose identity fields must match the original receipt.

Pixels are read as one exact X11 drawable via ``capture_window_x11_fast``
(XShmGetImage/XGetImage); the shared :class:`CaptureBroker` is never
re-pointed, so no provider health, cache, or coordinate-authority state of
the parent session is touched. Captured dimensions must match the
receipt's associated geometry.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .vision.contracts import hash_frame


# Limitation code surfaced when popup pixels cannot be delivered truthfully.
POPUP_CAPTURE_REFUSED = "popup_capture_refused"

# The association probes (xprop/xwininfo) and the XShm drawable capture are
# X11-only; other platforms are refused up front instead of running X11 tools.
_X11_PLATFORM = sys.platform.startswith("linux")


# Receipt fields that must be identical across the initial association and
# every re-association: the popup surface identity and its binding context.
# Single source of truth in the native association module, shared with the
# selection authority's arm/dispatch revalidation; imported lazily because
# the backends package init pulls the full Linux backend stack.
_IDENTITY_FIELDS = None


def _receipt_fields() -> tuple:
    global _IDENTITY_FIELDS
    if _IDENTITY_FIELDS is None:
        from .backends.linux.popup_association import POPUP_IDENTITY_FIELDS

        _IDENTITY_FIELDS = POPUP_IDENTITY_FIELDS
    return _IDENTITY_FIELDS




@dataclass
class PopupCaptureOutcome:
    """Result of one receipt-gated popup capture attempt.

    ``image`` is present only when the association receipts bracketed a
    popup-drawable-only capture with identical identity fields. On refusal,
    ``limitations`` carries the exact reason codes and ``image`` is
    ``None`` — callers must never substitute another surface's pixels.
    """

    ok: bool
    image: Optional[Any] = None  # numpy BGR array, popup drawable only
    receipt: Optional[Dict[str, Any]] = None  # strict association receipt
    capture: Optional[Dict[str, Any]] = None  # popup capture receipt
    limitations: List[Dict[str, Any]] = field(default_factory=list)
    files: Dict[str, str] = field(default_factory=dict)

    def to_summary(self) -> Dict[str, Any]:
        """Projection for the observe summary: receipt truth, no ambiguity."""
        projected: Dict[str, Any] = {
            "status": "ok" if self.ok else "refused",
            "receipt": self.receipt or {},
            "capture": self.capture or {},
        }
        if self.files:
            projected["files"] = dict(self.files)
        if self.limitations:
            projected["limitations"] = list(self.limitations)
        return projected


class PopupCaptureRefusal(RuntimeError):
    """Raised internally when popup pixels cannot be delivered truthfully."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def limitation(self, node_id: Optional[str] = None) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "code": POPUP_CAPTURE_REFUSED,
            "reason": self.code,
            "message": self.message,
        }
        if node_id:
            entry["node_id"] = node_id
        return entry


def _refused(
    reason: str, message: str, node_id: Optional[str] = None
) -> PopupCaptureOutcome:
    refusal = PopupCaptureRefusal(reason, message)
    return PopupCaptureOutcome(ok=False, limitations=[refusal.limitation(node_id)])


def _native_id(value: Any) -> Optional[int]:
    """Normalize an X11 window id (hex string, decimal string, or int)."""
    try:
        text = str(value).strip()
    except (TypeError, ValueError):
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def _associate_via_worker(
    backend: Any, *, binding_generation: Optional[int]
) -> Dict[str, Any]:
    """One strict association receipt via the a11y worker route.

    Single route, no fallback: without a worker client this refuses — the
    native association must never run on the session thread.
    """
    if binding_generation is not None and backend.window_generation != binding_generation:
        raise RuntimeError("parent binding generation changed before popup association")
    client = getattr(backend, "_a11y_client", None)
    if client is None:
        raise RuntimeError(
            "backend has no a11y worker client; association must run in the "
            "worker and popup capture refuses without it"
        )
    pid = backend.accessibility_process_pid()
    if pid is None:
        raise RuntimeError(
            "AT-SPI identity is unresolved; popup association requires the "
            "worker process"
        )
    receipt = client.backend_call(
        "associate_popup_receipt",
        pid=pid,
        window_id=backend.window_id,
        kwargs={"binding_generation": binding_generation},
        mutating=False,
    )
    if binding_generation is not None and backend.window_generation != binding_generation:
        raise RuntimeError("parent binding generation changed during popup association")
    if not isinstance(receipt, dict):
        raise RuntimeError("worker returned a non-dict association receipt")
    return receipt


def _receipts_agree(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    """True when the popup surface identity is unchanged between receipts."""
    return all(first.get(key) == second.get(key) for key in _receipt_fields())


def capture_owned_popup(
    backend: Any,
    *,
    parent_window_id: Any,
    popup_node_id: Optional[str] = None,
    binding_generation: Optional[int] = None,
) -> PopupCaptureOutcome:
    """Capture popup pixels behind a strict association receipt.

    Sequence per the shared slice contract:
    1. ``associate_popup_receipt`` in the a11y worker — refuse unless the
       backend proves one exact native relation (no invented PID/geometry-
       only ownership) for the bound parent window.
    2. Full re-association pre-capture — refuse when any identity field
       drifted.
    3. Capture ONLY the popup's X11 drawable (exact XShm/XGetImage on the
       popup window; no broker repoint, no desktop/region fallback), with
       dimensions verified against the receipt geometry.
    4. Full re-association post-capture — refuse (and discard pixels) when
       identity drifted while reading.

    Any worker error, dimension mismatch, empty frame, or capture failure
    becomes a typed refusal with no image.
    """
    if not _X11_PLATFORM:
        return _refused(
            "platform_unsupported",
            "popup capture requires an X11 Linux session; refusing rather "
            "than substituting another surface",
            popup_node_id,
        )

    try:
        initial = _associate_via_worker(
            backend, binding_generation=binding_generation
        )
    except Exception as exc:  # noqa: BLE001 — refusal boundary must be total
        return _refused(
            "association_refused",
            f"popup association refused: {exc}",
            popup_node_id,
        )

    problems = _receipt_binding_problems(initial, parent_window_id)
    if problems:
        return _refused("association_receipt_errors", problems, popup_node_id)

    # Pre-capture re-association: refuse a stale/recycled surface before
    # reading any pixels.
    try:
        pre = _associate_via_worker(backend, binding_generation=binding_generation)
    except Exception as exc:  # noqa: BLE001
        return _refused(
            "popup_stale",
            f"popup re-association failed before capture: {exc}",
            popup_node_id,
        )
    if _receipt_binding_problems(pre, parent_window_id) or not _receipts_agree(initial, pre):
        return _refused(
            "popup_stale",
            "popup identity drifted between association and capture",
            popup_node_id,
        )

    started = time.monotonic()
    try:
        frame, capture_receipt = _capture_popup_drawable(backend, receipt=pre)
    except Exception as exc:  # noqa: BLE001
        return _refused(
            "popup_capture_provider_failed",
            f"popup drawable capture failed: {type(exc).__name__}: {exc}",
            popup_node_id,
        )
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)

    # Post-capture re-association: pixels from a popup that closed, moved,
    # or was recycled mid-read are stale evidence — discarded, not delivered.
    try:
        post = _associate_via_worker(backend, binding_generation=binding_generation)
    except Exception as exc:  # noqa: BLE001
        return _refused(
            "popup_stale",
            f"popup re-association failed after capture: {exc}",
            popup_node_id,
        )
    if _receipt_binding_problems(post, parent_window_id) or not _receipts_agree(pre, post):
        return _refused(
            "popup_stale",
            "popup identity drifted during capture; pixels discarded",
            popup_node_id,
        )

    if frame is None or getattr(frame, "size", 0) == 0:
        return _refused(
            "popup_capture_provider_failed",
            "popup drawable capture returned an empty frame",
            popup_node_id,
        )
    geometry = post["popup_geometry"]
    expected_w, expected_h = int(geometry[2]), int(geometry[3])
    actual_w, actual_h = int(frame.shape[1]), int(frame.shape[0])
    if (actual_w, actual_h) != (expected_w, expected_h):
        return _refused(
            "popup_capture_dimension_mismatch",
            f"captured popup frame {actual_w}x{actual_h} disagrees with "
            f"associated geometry {expected_w}x{expected_h}; pixels discarded",
            popup_node_id,
        )

    capture_receipt.setdefault("elapsed_ms", elapsed_ms)
    capture_receipt.setdefault("binding_generation", binding_generation)
    capture_receipt["frame_sha256"] = hash_frame(frame)
    return PopupCaptureOutcome(
        ok=True,
        image=frame,
        receipt=post,
        capture=capture_receipt,
    )


def _receipt_binding_problems(
    receipt: Dict[str, Any], parent_window_id: Any
) -> Optional[str]:
    """Truth problems that make the initial receipt unusable, or None."""
    if receipt.get("errors"):
        return "association receipt carries errors: " + "; ".join(
            str(error) for error in receipt["errors"]
        )
    if receipt.get("state") != "mapped":
        return f"association state {receipt.get('state')!r} is not 'mapped'"
    popup_native_id = receipt.get("popup_native_id")
    if not popup_native_id:
        return "association receipt lacks a popup native id"
    if _native_id(receipt.get("parent_native_id")) != _native_id(parent_window_id):
        return (
            f"association receipt parent {receipt.get('parent_native_id')!r} "
            f"is not the attached window {parent_window_id!r}"
        )
    return None


def _capture_popup_drawable(
    backend: Any,
    *,
    receipt: Dict[str, Any],
):
    """Capture ONLY the popup X11 drawable; backend stays untouched.

    Uses ``capture_window_x11_fast`` (XShmGetImage with XGetImage fallback)
    on the popup's exact window id — no broker repoint, no provider-chain
    health mutation, no desktop/region capture. The frame origin is the
    popup's associated screen geometry origin.
    """
    from .vision.xshm_capture import capture_window_x11_fast

    frame = capture_window_x11_fast(receipt["popup_native_id"])
    geometry = receipt["popup_geometry"]
    capture_receipt: Dict[str, Any] = {
        "provider": "xshm_ctypes",
        "coordinate_space": "window_pixels",
        "frame_size": [int(frame.shape[1]), int(frame.shape[0])],
        "frame_origin": {"x": int(geometry[0]), "y": int(geometry[1])},
        "popup_native_id": str(receipt["popup_native_id"]),
        "parent_native_id": str(receipt["parent_native_id"]),
    }
    return frame, capture_receipt


def refusal_summary(
    refusal: PopupCaptureRefusal,
    node_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Summary projection for a refusal raised outside the capture flow."""
    return {
        "status": "refused",
        "receipt": {},
        "capture": {},
        "limitations": [refusal.limitation(node_id)],
    }


__all__ = [
    "POPUP_CAPTURE_REFUSED",
    "PopupCaptureOutcome",
    "PopupCaptureRefusal",
    "capture_owned_popup",
    "refusal_summary",
]
