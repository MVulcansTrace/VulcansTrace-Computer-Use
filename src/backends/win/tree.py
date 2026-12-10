"""
Tree-snapshot mixin for the Windows backend.

Parallel to ``src/backends/linux/tree.py``. Houses
``snapshot_tree`` (flat snapshot used by the ``tree_change``
wait condition) and ``snapshot_scene_tree`` (deep walk used
by the LLM scene observation). Both delegate to the UIA
walkers in ``src.discover.win``.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping


class TreeMixin:
    """UIA tree snapshots over the currently attached window."""

    def snapshot_tree(self) -> List[Dict[str, Any]]:
        """Lightweight flat snapshot of the current window's controls.

        Returns a list of ``{automation_id, name, role, bbox,
        enabled}`` dicts. Used by the ``tree_change`` wait
        condition. Cheaper than ``snapshot_scene_tree`` — no
        patterns, no depth tracking, no class_name.
        """
        self._ensure_window()
        from ...discover.win import _walk_tree_fast
        return _walk_tree_fast(self._window, max_depth=15)

    def snapshot_scene_tree(self) -> List[Dict[str, Any]]:
        """Return a detailed tree for semantic scene observations.

        Walks UIA peers up to 20 levels deep, including pattern
        state (value, toggle, expand/collapse), class_name,
        depth, and parent AutomationId. Used by the LLM scene
        encoder.
        """
        self._ensure_window()
        from ...discover.win import _walk_tree
        return _walk_tree(self._window, depth=0, max_depth=20)

    def read_window_scene(
        self,
        window: Mapping[str, Any],
        *,
        deadline_ms: int = 5_000,
    ) -> Dict[str, Any]:
        """Read one exact HWND provider tree without changing attachment.

        ``deadline_ms`` is accepted for provider parity; the UIA walk is
        bounded by depth rather than time.
        """

        raw_identity = window.get("hwnd", window.get("window_id"))
        try:
            hwnd = int(raw_identity)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("known Windows surface has no exact HWND") from exc
        matches = []
        for control in self._window_controls():
            try:
                if int(control.NativeWindowHandle) == hwnd:
                    matches.append(control)
            except Exception:
                continue
        if len(matches) != 1:
            raise RuntimeError(
                "UIA window root is "
                + ("absent" if not matches else "ambiguous")
            )
        from ...discover.win import _walk_tree

        controls = _walk_tree(matches[0], depth=0, max_depth=20)
        return {
            "controls": controls,
            "provider_status": {
                "reason": "complete",
                "truncated": False,
                "nodes": len(controls),
            },
        }
