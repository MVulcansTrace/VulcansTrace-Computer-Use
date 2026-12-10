"""Action backends, and what a backend tells the session when it refuses to select a window."""

from __future__ import annotations

from typing import Any


class MirrorWindowRefused(RuntimeError):
    """A window selection resolved to a WSLg RemoteApp (RAIL) mirror.

    The mirror is the Windows-side host of a Linux window: it exposes no application content on the Windows lane,
    so the Windows backend refuses it where the selection resolves - before the window is decided, adopted, marked
    or activated. A ``RuntimeError``, so every caller that already treats a failed window selection as
    "not selected" keeps doing so; ``attach`` reads the facts below into its structured refusal.
    """

    def __init__(self, *, window_id: Any, title: str, window_class: str) -> None:
        super().__init__(
            f"window {window_id} is a WSLg RemoteApp mirror (Win32 class {window_class}); nothing was sent to it"
        )
        self.window_id = window_id
        self.title = title
        self.window_class = window_class
