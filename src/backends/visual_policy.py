"""Gate ordinary pixel-to-seat input, not capture or semantic actions.

A retained selection is a reason to refuse this route, not authority to send.
Liveness and geometry reads cannot establish the recipient of a later event.
"""

from __future__ import annotations

from typing import Any, Optional

from ..platform.contracts import InputError

#: Machine-readable refusal code.
ATTACHED_VISUAL_INPUT_CODE = "attached_visual_input_unavailable"


class AttachedVisualInputRefused(InputError):
    """Pixel-derived visual/OCR input was refused on an attached backend.

    ``surface`` names the context protected by this refusal, not a recipient.
    """

    def __init__(self, message: str, *, surface: str = "") -> None:
        super().__init__(message, outcome="not_applied")
        self.code = ATTACHED_VISUAL_INPUT_CODE
        self.surface = surface


def _identity(value: Any) -> bool:
    """A retained id/identity value other than ``None``, ``False``, ``0`` or ``""``."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (dict, tuple, list)):
        return bool(value)
    return True  # an object identity: presence only, never truth-tested


def attached_surface(backend: Any) -> Optional[str]:
    """Short name of the surface ``backend`` retained, or ``None`` when unbound."""
    # A selected native window, its public id or the exact anchor beside it.
    for attr in ("window_id", "_window_id", "_exact_native_anchor"):
        value = getattr(backend, attr, None)
        if _identity(value):
            return f"native window {value}"
    # An AT-SPI-only attachment: a frame address, or the selected process that
    # recover protects even with no X11 id (native Wayland, a launched process).
    if (_identity(getattr(backend, "_atspi_frame_address", None))
            or getattr(backend, "_atspi_root", None) is not None and getattr(backend, "_atspi_path", None) is not None):
        return "an accessibility frame"
    for attr in ("_atspi_pid", "_pid"):
        if _identity(getattr(backend, attr, None)):
            return "an attached process"
    # A Windows window adopted by the selection: only presence is read.
    if getattr(backend, "_window", None) is not None:
        return "a Windows window"
    if getattr(backend, "_window_identity", None) is not None:
        return "a Windows window"
    return None


def _refusal_message(surface: str) -> str:
    return (
        f"A pixel match cannot enforce delivery to {surface}. This visual/OCR route "
        "will not activate, focus, move the pointer or click. Use a supported "
        "accessibility action, or observe without input."
    )


def require_unbound_visual_input(backend: Any) -> None:
    """Return ``None`` for an unbound backend, else refuse before any effect.

    Raises :class:`AttachedVisualInputRefused` (``InputError`` with
    ``outcome="not_applied"`` and code ``attached_visual_input_unavailable``)
    when the backend retained an attachment identity. Callers invoke this
    before capture, matching, focus, motion, buttons or cleanup.
    """
    surface = attached_surface(backend)
    if surface is None:
        return None
    raise AttachedVisualInputRefused(_refusal_message(surface), surface=surface)


__all__ = [
    "ATTACHED_VISUAL_INPUT_CODE",
    "AttachedVisualInputRefused",
    "attached_surface",
    "require_unbound_visual_input",
]
