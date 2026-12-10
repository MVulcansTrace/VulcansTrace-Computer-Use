"""Popup selection authority: session-side proxy for the worker-owned watch.

Bridges a receipt-scoped popup capture (:mod:`src.session_popup_capture`)
to one safe, visually-grounded click on that exact popup surface — with
**no global input injection**: delivery is the verified item's native
AT-SPI click action, dispatched inside the same worker RPC that proves it.

Native authority:

- The a11y worker owns a **one-slot selection watch**: the ``arm`` RPC
  arms a read-only X lifetime watcher (``StructureNotifyMask`` on the
  popup XID, private connection) FIRST, then re-derives the full
  association against the capture receipt and re-reads the frame against
  the capture's ``frame_sha256``, then drains the watcher — any lifetime
  event (unmap/remap/destroy/reparent/configure/circulate) during or
  after the bracket refuses, so a same-XID remap that a mere current-
  snapshot equality check would miss is caught.
- ``dispatch`` consumes the slot in one worker round-trip: lifetime
  re-drain, full association equality, frame-hash equality, then a
  bounded descent mapping the popup-local point through provider
  **WINDOW coordinates** (GTK4 per-surface SCREEN extents are
  degenerate (0, 0)-anchored; WINDOW extents share the toplevel space —
  measured on GNOME Text Editor's Main Menu, ten blank-name items with
  click actions at WINDOW [445,247,209,32] etc. under a menu at
  WINDOW [422,13,269,568]; the component point-hit API itself returns
  null there) to the unique actionable item, whose click-family action
  is dispatched by the exact selected accessible. The slot is consumed
  even when a check refuses — single-use, no retries.
- The session-side authority is a **lightweight proxy**: it retains the
  worker generation and watch token. A missing or restarted worker
  refuses; nothing re-arms or auto-retries. ``close`` releases the watch
  via RPC and is idempotent; ``dispatch`` always releases.

Outcomes: every refusal before the action dispatch is a
:class:`~src.platform.contracts.CoordinateAuthorityError`
(``outcome="not_applied"``, distinct :class:`PopupSelectionArmError` at
arm time); the worker classifies anything after the action dispatch as
``unknown`` and nothing retries.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from typing import Any, Dict, Optional

from ...platform.contracts import CoordinateAuthorityError, InputError, WorkerError

__all__ = [
    "PopupSelectionArmError",
    "PopupSelectionAuthority",
    "arm_popup_selection",
    "can_arm_popup_selection",
]


class PopupSelectionArmError(CoordinateAuthorityError):
    """``arm_popup_selection`` refused before any authority existed.

    Distinct subclass so a caller's "no selection token" path can tell an
    honest refusal (stale popup, association drift, unsupported display)
    apart from a bug. Always ``outcome="not_applied"``.
    """


def can_arm_popup_selection(backend: Any) -> bool:
    """Cheap capability probe (no display open, no worker round-trip).

    True when this process is on X11 Linux, the ctypes X11 stack the
    worker needs loads, and the backend owns an a11y worker client. The
    definitive checks run in the arm RPC (worker-side display + watch).
    """
    if not sys.platform.startswith("linux"):
        return False
    if not os.environ.get("DISPLAY"):
        return False
    if getattr(backend, "_a11y_client", None) is None:
        return False
    try:
        ctypes.cdll.LoadLibrary("libX11.so.6")
    except OSError:
        return False
    return True


def _validate_receipt(receipt: Any) -> Dict[str, Any]:
    if not isinstance(receipt, dict):
        raise PopupSelectionArmError(
            "association_refused", "popup capture receipt must be a dict"
        )
    if not receipt.get("popup_native_id"):
        raise PopupSelectionArmError(
            "association_refused", "capture receipt lacks popup_native_id"
        )
    if receipt.get("state") != "mapped":
        raise PopupSelectionArmError(
            "popup_unmapped",
            f"capture receipt state {receipt.get('state')!r} is not 'mapped'",
        )
    if receipt.get("errors"):
        raise PopupSelectionArmError(
            "association_refused",
            "capture receipt carries errors: "
            + "; ".join(str(error) for error in receipt["errors"]),
        )
    geometry = receipt.get("popup_geometry")
    if not geometry or len(geometry) != 4:
        raise PopupSelectionArmError(
            "association_refused",
            f"capture receipt popup_geometry {geometry!r} is not (x, y, w, h)",
        )
    if type(receipt.get("binding_generation")) is not int:
        raise PopupSelectionArmError("association_refused", "capture lacks a binding generation")
    return receipt


def _binding_matches(backend: Any, receipt: Dict[str, Any]) -> bool:
    try:
        return (
            int(str(backend.window_id), 0) == int(str(receipt["parent_native_id"]), 0)
            and backend.window_generation == receipt["binding_generation"]
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


class PopupSelectionAuthority:
    """Single-use closeable proxy for one visually-grounded popup click.

    Created by :func:`arm_popup_selection`; consumed by :meth:`dispatch`
    (exactly one click, popup-local coordinates) or released by
    :meth:`close`. Usable as a context manager. The watch itself lives in
    the worker; this proxy retains the worker generation and watch token
    and refuses when the worker disappeared or restarted.
    """

    def __init__(
        self,
        backend: Any,
        token: str,
        receipt: Dict[str, Any],
        frame_sha256: str,
        worker_pid: int,
    ) -> None:
        self._backend = backend
        self._client = backend._a11y_client
        self._generation = self._client.generation
        self._token = str(token)
        self._expected = dict(receipt)
        self._frame_sha256 = str(frame_sha256)
        self._worker_pid = int(worker_pid)
        geometry = receipt["popup_geometry"]
        self._geometry = (
            int(geometry[0]),
            int(geometry[1]),
            int(geometry[2]),
            int(geometry[3]),
        )
        self._lock = threading.Lock()
        self._consumed = False
        self._closed = False

    # ── lifecycle ───────────────────────────────────────────────────

    def __enter__(self) -> "PopupSelectionAuthority":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False

    def close(self) -> None:
        """Release the worker-side watch. Idempotent, best-effort.

        A dead or restarted worker needs no release; its slot died with
        the process, and dispatch would refuse anyway.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
        client = self._client
        if client is None or not client.alive or client.generation != self._generation:
            return
        try:
            client.backend_call(
                "popup_selection_close",
                pid=self._expected["parent_pid"],
                window_id=self._expected.get("parent_native_id"),
                kwargs={"token": self._token},
                mutating=True,
                deadline_ms=5_000,
                retry_read=False,
            )
        except Exception:  # noqa: BLE001 — release is best-effort by contract
            pass

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def watch_token(self) -> str:
        """The worker-minted slot token this authority armed. The session
        pins it into the admitting grant, so the worker executes
        a popup dispatch only for the exact slot the grant was issued for."""
        return self._token

    # ── helpers ─────────────────────────────────────────────────────

    def _refuse(self, code: str, message: str) -> CoordinateAuthorityError:
        return CoordinateAuthorityError(
            code,
            message,
            receipt=self._journal_receipt(),
        )

    def _journal_receipt(self) -> Dict[str, Any]:
        return {
            "popup_native_id": self._expected.get("popup_native_id"),
            "parent_native_id": self._expected.get("parent_native_id"),
            "binding_generation": self._expected.get("binding_generation"),
            "popup_geometry": list(self._geometry),
            "frame_sha256": self._frame_sha256,
            "watch_token": self._token,
        }

    @staticmethod
    def _strict_popup_int(value: Any, name: str) -> int:
        """Accept real ints only: bools, floats, and strings are refused."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(
                f"popup-local {name} must be an integer, got "
                f"{type(value).__name__}: {value!r}"
            )
        return value

    def _worker_refusal(self, exc: WorkerError) -> CoordinateAuthorityError:
        """Translate a not_applied worker refusal for the session layer."""
        return CoordinateAuthorityError(
            "popup_selection_refused",
            str(exc),
            receipt=self._journal_receipt(),
        )

    # ── dispatch ────────────────────────────────────────────────────

    def dispatch(self, *, x: int, y: int) -> Dict[str, Any]:
        """One visually-grounded click at popup-local pixel ``(x, y)``.

        ``x``/``y`` must be real ints. The worker consumes the slot and
        verifies — lifetime watch, association equality, frame-hash
        equality, unique WINDOW-bounds mapping — immediately before the
        exact accessible's click action. Any refusal before the action is
        ``not_applied``; the worker classifies post-dispatch uncertainty
        as ``unknown`` and nothing retries.
        """
        # Any dispatch attempt consumes the single-use proxy — even a
        # validation refusal — so a rejected attempt can never be re-flown.
        with self._lock:
            already_unusable = self._closed or self._consumed
            if not already_unusable:
                self._consumed = True
        if already_unusable:
            self.close()  # outside the non-reentrant lock
            raise InputError(
                "popup selection authority is single-use and already closed "
                "or consumed; refusing replay",
                outcome="not_applied",
            )
        try:
            return self._dispatch_armed(x=x, y=y)
        finally:
            self.close()

    def _dispatch_armed(self, *, x: int, y: int) -> Dict[str, Any]:
        try:
            x = self._strict_popup_int(x, "x")
            y = self._strict_popup_int(y, "y")
        except TypeError as exc:
            raise self._refuse("bad_coordinates", str(exc)) from exc

        width, height = self._geometry[2], self._geometry[3]
        if not (0 <= x < width and 0 <= y < height):
            raise self._refuse(
                "out_of_bounds",
                f"popup-local click ({x}, {y}) is outside the captured popup "
                f"surface {width}x{height}",
            )
        if not self._client.alive or self._client.generation != self._generation:
            raise self._refuse(
                "worker_restarted",
                "the a11y worker holding the selection watch disappeared or "
                "restarted; the watch is gone and the click refuses",
            )
        if not _binding_matches(self._backend, self._expected):
            raise self._refuse("popup_binding_stale", "parent binding changed since capture")

        try:
            result = self._client.backend_call(
                "popup_selection_dispatch",
                pid=self._backend.accessibility_process_pid(),
                window_id=self._expected.get("parent_native_id"),
                kwargs={"x": x, "y": y, "token": self._token},
                mutating=True,
                retry_read=False,
            )
        except WorkerError as exc:
            if getattr(exc, "outcome", "unknown") == "unknown":
                raise InputError(
                    f"popup selection dispatch outcome unknown, no retry: {exc}",
                    outcome="unknown",
                ) from exc
            raise self._worker_refusal(exc) from exc

        if not isinstance(result, dict) or not result.get("clicked"):
            raise InputError(
                "worker returned no popup selection dispatch receipt; "
                "outcome unknown, no retry",
                outcome="unknown",
            )
        if result.get("watch_token") != self._token:
            raise InputError("native dispatch returned a different watch token", outcome="unknown")
        if result.get("popup_native_id") != self._expected.get("popup_native_id"):
            raise InputError(
                "dispatch receipt names a different popup than the armed "
                "watch; outcome unknown, no retry",
                outcome="unknown",
            )
        receipt = dict(result)
        receipt.update(
            {
                "applied": True,
                "outcome": "applied",
                "x": x,
                "y": y,
                "watch_token": self._token,
            }
        )
        return receipt


# ── entry points ──────────────────────────────────────────────────────


def arm_popup_selection(
    backend: Any,
    receipt: Dict[str, Any],
    frame_sha256: str,
) -> PopupSelectionAuthority:
    """Arm the worker-owned selection watch for one captured popup surface.

    ``receipt`` is the strict association receipt retained by
    :func:`src.session_popup_capture.capture_owned_popup` and
    ``frame_sha256`` the ``frame_sha256`` of that capture. Call immediately
    after capture succeeds.

    Raises :class:`PopupSelectionArmError` (a ``CoordinateAuthorityError``,
    ``outcome="not_applied"``) whenever an authority cannot honestly exist:
    unsupported display, capture receipt problems, association drift, pixel
    drift, or any native lifetime event during the arm bracket.
    """
    if not sys.platform.startswith("linux"):
        raise PopupSelectionArmError(
            "unsupported",
            "popup selection requires X11 Linux; refusing instead of "
            "substituting desktop input",
        )
    if not os.environ.get("DISPLAY"):
        raise PopupSelectionArmError(
            "unsupported", "DISPLAY is unset; popup selection refuses"
        )
    client = getattr(backend, "_a11y_client", None)
    if client is None:
        raise PopupSelectionArmError(
            "association_refused",
            "backend has no a11y worker client; selection authority refuses",
        )
    if not client.alive:
        raise PopupSelectionArmError(
            "association_refused",
            "a11y worker is not running; selection authority refuses",
        )
    if not frame_sha256:
        raise PopupSelectionArmError(
            "frame_hash_mismatch", "arming requires the capture's frame_sha256"
        )
    receipt = _validate_receipt(receipt)
    if not _binding_matches(backend, receipt):
        raise PopupSelectionArmError("popup_binding_stale", "capture belongs to a different parent binding")
    generation = client.generation

    try:
        armed = client.backend_call(
            "popup_selection_arm",
            pid=backend.accessibility_process_pid(),
            window_id=receipt.get("parent_native_id"),
            kwargs={"receipt": receipt, "frame_sha256": frame_sha256},
            mutating=True,
            retry_read=False,
        )
    except WorkerError as exc:
        raise PopupSelectionArmError(
            "popup_selection_refused", str(exc), receipt=dict(receipt)
        ) from exc
    if not isinstance(armed, dict) or not armed.get("token"):
        raise PopupSelectionArmError(
            "popup_selection_refused",
            f"arm RPC returned no watch token: {armed!r}",
        )
    authority = PopupSelectionAuthority(
        backend, armed["token"], receipt, frame_sha256, int(armed["worker_pid"])
    )
    if client.generation != generation or not _binding_matches(backend, receipt):
        authority.close()
        raise PopupSelectionArmError("popup_binding_stale", "worker or parent binding changed while arming")
    return authority
