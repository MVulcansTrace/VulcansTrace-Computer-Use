"""UI tree discovery.

discover() returns a normalized JSON dict describing the app's UI:
    {
        "version": 1,
        "app": {"exe": "...", "pid": 1234},
        "window": {"title": "...", "class_name": "...", "automation_id": "..."},
        "controls": [
            {
                "automation_id": "btnScan",
                "name": "Scan",
                "role": "Button",
                "class_name": "...",
                "bbox": [left, top, right, bottom],
                "enabled": true,
                "visible": true,
                "patterns": ["Invoke"],
                "depth": 2,
                "parent_automation_id": "Toolbar"
            }
        ]
    }

Flat list with depth + parent_automation_id for structure. The AI scans
it linearly instead of navigating nested JSON.
"""

from __future__ import annotations

import platform
from typing import Any, Dict, Optional


def discover_tree(
    exe_path: Optional[str] = None,
    title: Optional[str] = None,
    title_re: Optional[str] = None,
    automation_id: Optional[str] = None,
    pid: Optional[int] = None,
    max_depth: int = 20,
    launch_wait: float = 3.0,
) -> Dict[str, Any]:
    """Discover the UI tree of a running or newly launched app.

    Either provide exe_path (launches the app) or pid/title/title_re
    (attaches to a running app).
    """
    system = platform.system()

    if system == "Windows":
        from .win import discover_tree_win
        return discover_tree_win(
            exe_path=exe_path,
            title=title,
            title_re=title_re,
            automation_id=automation_id,
            pid=pid,
            max_depth=max_depth,
            launch_wait=launch_wait,
        )
    elif system == "Linux":
        from ..platform.factory import create_platform

        platform_bundle = create_platform()
        backend = platform_bundle.backend
        _pid = pid
        if exe_path and not _pid:
            _pid = backend.launch(exe_path, wait=launch_wait)
        client = platform_bundle.a11y_client
        if client is None:
            platform_bundle.close()
            raise RuntimeError(
                "AT-SPI discovery is unavailable because the isolated worker "
                "could not start"
            )
        try:
            return client.discover(
                pid=_pid,
                window_title=title_re or title,
                max_depth=max_depth,
                timeout=launch_wait + 2.0,
                deadline_ms=max(10_000, int((launch_wait + 80.0) * 1000)),
            )
        finally:
            platform_bundle.close()
    else:
        raise NotImplementedError(f"Platform '{system}' not supported.")
