"""Windows UI tree discovery via uiautomation.

Uses yinkaisheng/Python-UIAutomation-for-Windows (uiautomation package).
Imports lazily so the rest of the codebase works on WSL/Linux.
"""

from __future__ import annotations

import re
import subprocess
import time
from typing import Any, Dict, List, Optional

from ..backends.roles import normalize_win_role
from ..platform import authority


def _import_uia():
    """Lazy import of uiautomation. Raises with a clear message if missing."""
    try:
        import uiautomation as uia
        return uia
    except ImportError as exc:
        raise RuntimeError(
            "uiautomation is required on Windows. "
            "Install with: pip install uiautomation"
        ) from exc


def _launch_and_get_pid(exe_path: str, wait: float) -> int:
    """Launch an executable and return its process ID."""
    # Starting a process is an effect like any other: it runs only inside an
    # admitted operation that lists process.launch, and the refusal comes
    # before Popen.
    with authority.effect(authority.PROCESS_LAUNCH, detail="discover launch",
                          material={"exe": exe_path}):
        proc = subprocess.Popen([exe_path])
        if wait > 0:
            time.sleep(wait)
    return proc.pid


def _find_window(
    uia,
    title: Optional[str] = None,
    title_re: Optional[str] = None,
    automation_id: Optional[str] = None,
    pid: Optional[int] = None,
    timeout: float = 10.0,
):
    """Find a top-level window by any combination of criteria."""
    deadline = time.time() + timeout

    while time.time() < deadline:
        root = uia.GetRootControl()
        for child in root.GetChildren():
            if pid and child.ProcessId != pid:
                continue
            if title and child.Name != title:
                continue
            if title_re and not re.search(title_re, child.Name or ""):
                continue
            if automation_id and child.AutomationId != automation_id:
                continue
            return child

        time.sleep(0.5)

    return None


# Patterns we try to detect on each control.
_PATTERNS = [
    "Invoke", "Value", "Toggle", "SelectionItem", "Selection",
    "ExpandCollapse", "Scroll", "RangeValue", "Text",
    "Grid", "GridItem", "Table", "TableItem",
    "Transform", "Window", "Dock",
]


# A scene is a projection, not a file reader: a control's text is carried so an
# agent can READ what it wrote, bounded so a large document cannot inflate every
# response on a payload budget with no slack.
_MAX_SCENE_VALUE_CHARS = 4096


def _get_patterns(ctrl) -> List[str]:
    """Return which UIA patterns this control supports."""
    found = []
    for name in _PATTERNS:
        getter = getattr(ctrl, f"Get{name}Pattern", None)
        if getter is None:
            continue
        try:
            if getter():
                found.append(name)
        except Exception:
            pass
    return found


def _control_to_dict(ctrl, depth: int, parent_auto_id: str = "") -> Dict[str, Any]:
    """Convert a UIA control to a normalized dict."""
    try:
        rect = ctrl.BoundingRectangle
        bbox = [rect.left, rect.top, rect.right, rect.bottom]
        # Zero-size rect = invisible
        if rect.right <= rect.left or rect.bottom <= rect.top:
            bbox = None
    except Exception:
        bbox = None

    from ..backends.win.text import NATIVE_TEXT_CLASS

    native_class = ctrl.ClassName or ""
    patterns = _get_patterns(ctrl)
    try:
        uia_identity = {
            "pid": ctrl.ProcessId,
            "hwnd": ctrl.NativeWindowHandle or 0,
            "runtime_id": list(ctrl.GetRuntimeId()),
        }
    except Exception:
        # Keep a failed Windows binding distinct from a non-UIA node.
        # Dispatch must refuse it rather than fall back to name/position.
        uia_identity = {}
    # A SelectionItem provider knows whether it is the selected tab/row, but
    # the walk used to report only that the pattern existed. Without this the
    # scene carries no `selected` flag, so every brief landmark defaults to
    # unselected and no Windows node can ever reach the "selection" group --
    # an agent cannot confirm its own click landed. Read only when the
    # pattern is present, and omit the key when the provider refuses.
    selected: Optional[bool] = None
    if "SelectionItem" in patterns:
        try:
            pattern = ctrl.GetSelectionItemPattern()
            if pattern:
                selected = bool(pattern.IsSelected)
        except Exception:
            selected = None
    # The UIA pattern that actually writes text is Value, and the walk used to
    # report only that it existed. `node_capabilities` has always honoured
    # `state.editable`, but nothing on Windows ever populated it, so the
    # editability gate fell through to a role allowlist written for the Linux
    # vocabulary ({edit, text box, ...}) and `type` refused Notepad's document
    # - a UIA Document carrying Value - with `target_not_editable` and
    # `editable_candidates: []`, contradicting this row's own `patterns`.
    # Read-only protection gets STRONGER, not weaker: `IsReadOnly` is the same
    # field the write path already refuses on (`backends/win/text.py`), so a
    # read-only Value provider now says `editable: False` instead of saying
    # nothing. Omit the key when the provider refuses, as `selected` does.
    editable: Optional[bool] = None
    value: Optional[str] = None
    if "Value" in patterns:
        try:
            pattern = ctrl.GetValuePattern()
            if pattern:
                editable = not bool(pattern.IsReadOnly)
                # The walk holds the provider that owns this control's text and
                # used to read only its read-only flag, so a document's own
                # content never reached the scene: Notepad 11's reopened buffer
                # observed as `value: null, text: ""` while `type` had just
                # written and verified it through this very pattern. An agent
                # cannot report what a document says if the observation omits
                # it. Bounded: the scene is a
                # projection, not a file reader, and the payload budget has no
                # slack - a longer document is truncated here rather than
                # silently inflating every response.
                raw_value = pattern.Value
                if isinstance(raw_value, str) and raw_value:
                    value = raw_value[:_MAX_SCENE_VALUE_CHARS]
        except Exception:
            editable = None
    return {
        "automation_id": ctrl.AutomationId or "",
        "name": ctrl.Name or "",
        # `role` is the cross-platform vocabulary `find` queries and every
        # documented example use; `_cascade_find` normalizes both sides, so a
        # selector may still carry the raw UIA type. `control_type` keeps the
        # raw name on this row for selectors built from it directly - the
        # scene graph does not propagate it, and it is deliberately not a
        # `find` query field (see SEMANTIC_QUERY_FIELDS).
        "role": normalize_win_role(0, ctrl.ControlTypeName or ""),
        "control_type": ctrl.ControlTypeName or "",
        "class_name": native_class,
        "uia_identity": uia_identity,
        "bbox": bbox,
        "enabled": ctrl.IsEnabled if hasattr(ctrl, "IsEnabled") else True,
        "visible": not ctrl.IsOffscreen if hasattr(ctrl, "IsOffscreen") else True,
        "patterns": patterns,
        **({"selected": selected} if selected is not None else {}),
        **({"editable": editable} if editable is not None else {}),
        **({"value": value} if value is not None else {}),
        **({"actions": [*patterns, "enter_text"]}
           if native_class == NATIVE_TEXT_CLASS else {}),
        "depth": depth,
        "parent_automation_id": parent_auto_id,
    }


def _walk_tree(ctrl, depth: int, max_depth: int, parent_auto_id: str = "") -> List[Dict[str, Any]]:
    """Walk the UIA tree and return a flat list of control dicts."""
    if depth > max_depth:
        return []

    results = []
    my_auto_id = ""

    try:
        my_auto_id = ctrl.AutomationId or ""
    except Exception:
        pass

    info = _control_to_dict(ctrl, depth, parent_auto_id)
    # Skip invisible zero-bbox noise but keep named controls
    if info["bbox"] or info["name"] or info["automation_id"]:
        results.append(info)

    try:
        children = ctrl.GetChildren()
    except Exception:
        children = []

    for child in children:
        results.extend(_walk_tree(child, depth + 1, max_depth, my_auto_id))

    return results


def _walk_tree_fast(ctrl, max_depth: int = 15) -> List[Dict[str, Any]]:
    """Lightweight tree walk — no patterns, no depth, no class_name.

    Used by snapshot_tree() for the tree_change wait condition.
    Returns [{automation_id, name, role, bbox, enabled}, ...]
    """
    results: List[Dict[str, Any]] = []

    def _walk(c, depth):
        if depth > max_depth:
            return
        try:
            rect = c.BoundingRectangle
            bbox = [rect.left, rect.top, rect.right, rect.bottom]
            if rect.right <= rect.left or rect.bottom <= rect.top:
                bbox = None
        except Exception:
            bbox = None
        try:
            results.append({
                "automation_id": c.AutomationId or "",
                "name": c.Name or "",
                "role": normalize_win_role(0, c.ControlTypeName or ""),
                "control_type": c.ControlTypeName or "",
                "bbox": bbox,
                "enabled": c.IsEnabled if hasattr(c, "IsEnabled") else True,
            })
        except Exception:
            pass
        try:
            children = c.GetChildren()
        except Exception:
            children = []
        for child in children:
            _walk(child, depth + 1)

    _walk(ctrl, 0)
    return results


def discover_tree_win(
    exe_path: Optional[str] = None,
    title: Optional[str] = None,
    title_re: Optional[str] = None,
    automation_id: Optional[str] = None,
    pid: Optional[int] = None,
    max_depth: int = 20,
    launch_wait: float = 3.0,
) -> Dict[str, Any]:
    """Windows-specific tree discovery.

    Either launches the app (if exe_path given) or attaches to an
    existing window (if pid/title/title_re given).
    """
    uia = _import_uia()

    app_pid = pid
    if exe_path and not app_pid:
        app_pid = _launch_and_get_pid(exe_path, launch_wait)

    # Set a reasonable global search timeout
    try:
        uia.SetGlobalSearchTimeout(5)
    except Exception:
        pass

    root_ctrl = _find_window(
        uia,
        title=title,
        title_re=title_re,
        automation_id=automation_id,
        pid=app_pid,
    )

    if not root_ctrl:
        criteria = []
        if title:
            criteria.append(f"title={title}")
        if title_re:
            criteria.append(f"title_re={title_re}")
        if automation_id:
            criteria.append(f"automation_id={automation_id}")
        if app_pid:
            criteria.append(f"pid={app_pid}")
        raise RuntimeError(
            "Window not found (" + ", ".join(criteria or ["no criteria"]) + ")"
        )

    controls = _walk_tree(root_ctrl, depth=0, max_depth=max_depth)

    return {
        "version": 1,
        "app": {"exe": exe_path or "", "pid": app_pid or 0},
        "window": {
            "title": root_ctrl.Name or "",
            "class_name": root_ctrl.ClassName or "",
            "automation_id": root_ctrl.AutomationId or "",
            "bbox": _control_to_dict(root_ctrl, 0)["bbox"],
        },
        "control_count": len(controls),
        "controls": controls,
    }
