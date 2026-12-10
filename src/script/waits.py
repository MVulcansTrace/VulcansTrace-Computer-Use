"""Smart wait conditions.

Embedded as a "wait" property on any action:

    {
        "type": "click",
        "automation_id": "btnScan",
        "wait": {
            "condition": "tree_change",
            "timeout": 5.0
        }
    }

Multiple conditions (all must pass):

    "wait": [
        {"condition": "tree_change", "timeout": 5.0},
        {"condition": "control_appear", "automation_id": "gridResults", "timeout": 10.0}
    ]

Shorthand (just the condition name):

    "wait": "tree_change"

Conditions:
    tree_change       — UI tree differs from before-snapshot
    control_appear    — a control matching selector now exists
    control_disappear — a control matching selector no longer exists
    control_state     — a control's state matches expected values
    screenshot_diff   — pixels changed in a region (bbox optional)
    visual_appear     — a template image is found on screen
    visual_disappear  — a template image is no longer found on screen
    visual_stable     — pixels stay unchanged for a continuous duration

All deadline/elapsed/stability math uses time.monotonic(); evidence payloads
never carry wall-clock timestamps.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple


class WaitResult:
    """Result of a wait condition check."""
    def __init__(self, passed: bool, elapsed_ms: float, **evidence):
        self.passed = passed
        self.elapsed_ms = elapsed_ms
        self.evidence = evidence

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "elapsed_ms": round(self.elapsed_ms, 1),
            **self.evidence,
        }


def parse_wait(raw: Any) -> List[Dict[str, Any]]:
    """Normalize the wait property into a list of condition dicts."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return [{"condition": raw}]
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return raw
    raise ValueError(f"Invalid wait config: {type(raw).__name__}")


def run_waits(
    conditions: List[Dict[str, Any]],
    backend: Any,
    before_snapshot: Optional[List[Dict]] = None,
    before_screenshot: Any = None,
) -> List[WaitResult]:
    """Run all wait conditions. Returns one WaitResult per condition."""
    results = []
    for cond in conditions:
        name = cond.get("condition", "tree_change")
        timeout = cond.get("timeout", 5.0)
        poll_interval = cond.get("poll_interval", 0.3)

        t0 = time.monotonic()

        if name == "tree_change":
            order_sensitive = bool(cond.get("order_sensitive", False))
            result = _wait_tree_change(
                backend, before_snapshot, timeout, poll_interval,
                order_sensitive=order_sensitive,
            )
        elif name == "control_appear":
            result = _wait_control_appear(backend, cond, timeout, poll_interval)
        elif name == "control_disappear":
            result = _wait_control_disappear(backend, cond, timeout, poll_interval)
        elif name == "control_state":
            result = _wait_control_state(backend, cond, timeout, poll_interval)
        elif name == "screenshot_diff":
            result = _wait_screenshot_diff(backend, cond, before_screenshot, timeout, poll_interval)
        elif name == "visual_appear":
            result = _wait_visual_appear(backend, cond, timeout, poll_interval)
        elif name == "visual_disappear":
            result = _wait_visual_disappear(backend, cond, timeout, poll_interval)
        elif name == "visual_stable":
            result = _wait_visual_stable(backend, cond, timeout, poll_interval)
        else:
            raise ValueError(f"Unknown wait condition: '{name}'")

        result.elapsed_ms = (time.monotonic() - t0) * 1000
        result.evidence["condition"] = name
        results.append(result)

    return results


# ── Conditions ────────────────────────────────────────────────────────

def _wait_tree_change(
    backend: Any,
    before: Optional[List[Dict]],
    timeout: float,
    poll: float,
    order_sensitive: bool = False,
) -> WaitResult:
    """Wait until the current tree differs from the before snapshot.

    `order_sensitive=True` makes the comparison honor the order of
    controls — useful for tab bars, list items, etc.
    """
    if before is None:
        # No before snapshot — auto-pass (can't compare)
        return WaitResult(True, 0, reason="no_before_snapshot")

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            after = backend.snapshot_tree()
        except Exception as exc:
            return WaitResult(False, 0, error=f"snapshot failed: {exc}")

        if _trees_differ(before, after, order_sensitive=order_sensitive):
            added, removed = _tree_diff(before, after)
            evidence = dict(added=added, removed=removed)
            if order_sensitive:
                evidence["order_sensitive"] = True
            return WaitResult(True, 0, **evidence)

        time.sleep(poll)

    return WaitResult(False, 0, reason="timeout", timeout_s=timeout)


def _wait_control_appear(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until a control matching the selector exists."""
    sel = _extract_selector(cond)
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            state = backend.get_control_state(**sel)
        except Exception:
            state = None

        if state is not None:
            return WaitResult(True, 0, selector=sel, state=state)

        time.sleep(poll)

    return WaitResult(False, 0, reason="timeout", selector=sel, timeout_s=timeout)


def _wait_control_disappear(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until a control matching the selector no longer exists."""
    sel = _extract_selector(cond)
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            state = backend.get_control_state(**sel)
        except Exception:
            state = None

        if state is None:
            return WaitResult(True, 0, selector=sel)

        time.sleep(poll)

    return WaitResult(False, 0, reason="timeout", selector=sel, timeout_s=timeout)


def _wait_control_state(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until a control's state matches expected values.

    Expected state is provided via "expected" key:
        {"condition": "control_state", "automation_id": "btn", "expected": {"enabled": true}}
    """
    sel = _extract_selector(cond)
    expected = cond.get("expected", {})
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            state = backend.get_control_state(**sel)
        except Exception:
            state = None

        if state is None:
            return WaitResult(False, 0, error="control not found", selector=sel)

        # Check if all expected keys match
        matched = all(state.get(k) == v for k, v in expected.items())
        if matched:
            return WaitResult(True, 0, selector=sel, state=state, expected=expected)

        time.sleep(poll)

    return WaitResult(
        False, 0, reason="timeout", selector=sel,
        expected=expected, last_state=state, timeout_s=timeout,
    )


def _wait_screenshot_diff(
    backend: Any,
    cond: Dict[str, Any],
    before: Any,
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until pixels differ from before screenshot.

    Threshold is the fraction of pixels that must differ (0.0 to 1.0).
    Default 0.01 = 1% of the region.
    """
    if before is None:
        return WaitResult(True, 0, reason="no_before_screenshot")

    threshold = cond.get("threshold", 0.01)
    bbox = cond.get("bbox")
    deadline = time.monotonic() + timeout
    diff_frac = None

    while time.monotonic() < deadline:
        try:
            after = backend.screenshot_region(bbox=bbox)
        except Exception as exc:
            return WaitResult(False, 0, error=f"capture failed: {exc}")

        diff_frac = _image_diff(before, after)
        if diff_frac >= threshold:
            return WaitResult(True, 0, diff_fraction=diff_frac, threshold=threshold)

        time.sleep(poll)

    return WaitResult(
        False, 0, reason="timeout",
        diff_fraction=diff_frac,
        threshold=threshold, timeout_s=timeout,
    )


# ── Helpers ───────────────────────────────────────────────────────────

def _extract_selector(cond: Dict[str, Any]) -> Dict[str, Any]:
    """Pull selector fields from a wait condition dict."""
    sel_keys = {
        "automation_id", "name", "text", "title_re",
        "role", "control_type", "class_name", "best_match", "index",
    }
    return {k: v for k, v in cond.items() if k in sel_keys and v is not None}


def _trees_differ(
    before: List[Dict],
    after: List[Dict],
    order_sensitive: bool = False,
) -> bool:
    """Quick check: do the two trees differ?

    By default, compares as sets (population change). Set semantics avoids
    spurious fires from transient render-order noise. Pass
    `order_sensitive=True` to also detect reordering — useful for tabs,
    list items, and other UIs where position carries meaning.
    """
    if len(before) != len(after):
        return True
    # Compare by (automation_id, name, role, enabled) signature
    sig_before = [(c.get("automation_id", ""), c.get("name", ""), c.get("role", ""), c.get("enabled")) for c in before]
    sig_after = [(c.get("automation_id", ""), c.get("name", ""), c.get("role", ""), c.get("enabled")) for c in after]
    if order_sensitive:
        return sig_before != sig_after
    return set(sig_before) != set(sig_after)


def _tree_diff(before: List[Dict], after: List[Dict]) -> Tuple[List[str], List[str]]:
    """Return (added_names, removed_names) between two tree snapshots."""
    names_before = {(c.get("automation_id", ""), c.get("name", ""), c.get("role", "")) for c in before}
    names_after = {(c.get("automation_id", ""), c.get("name", ""), c.get("role", "")) for c in after}

    added = [f"{n[1] or n[0] or n[2]}" for n in names_after - names_before]
    removed = [f"{n[1] or n[0] or n[2]}" for n in names_before - names_after]
    return sorted(added), sorted(removed)


def _image_diff(a: Any, b: Any) -> float:
    """Compute fraction of differing pixels between two frames.

    Uses numpy if available, falls back to a rough comparison.
    Returns 0.0 to 1.0.
    """
    try:
        import numpy as np
        if a is None or b is None:
            return 0.0
        # Ensure same shape — crop to min
        h = min(a.shape[0], b.shape[0])
        w = min(a.shape[1], b.shape[1])
        a_crop = a[:h, :w].astype(np.int16)
        b_crop = b[:h, :w].astype(np.int16)
        diff = np.abs(a_crop - b_crop).sum(axis=2) if a_crop.ndim == 3 else np.abs(a_crop - b_crop)
        # Pixel differs if any channel differs by > 10
        different_pixels = (diff > 10).sum()
        total_pixels = h * w
        return float(different_pixels) / total_pixels if total_pixels > 0 else 0.0
    except Exception:
        return 0.0


# ── Visual wait conditions (pixel-based, works when AT-SPI is dead) ────

def _wait_visual_appear(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until a template image appears on screen."""
    template_path = cond.get("visual") or cond.get("template")
    if not template_path:
        return WaitResult(False, 0, error="visual_appear requires 'visual' or 'template'")

    confidence = cond.get("confidence", 0.8)
    region = cond.get("region")
    multiscale = cond.get("multiscale", False)

    from ..vision import find_visual

    deadline = time.monotonic() + timeout
    last_match = None
    while time.monotonic() < deadline:
        try:
            screenshot = backend.screenshot_region(bbox=region)
            match = find_visual(
                template_path,
                confidence=confidence,
                region=region,
                screenshot=screenshot,
                multiscale=multiscale,
            )
        except Exception as exc:
            return WaitResult(False, 0, error=f"visual search failed: {exc}")

        if match:
            return WaitResult(
                True, 0,
                template=template_path,
                confidence=match.get("confidence"),
                center_x=match.get("center_x"),
                center_y=match.get("center_y"),
            )
        last_match = None
        time.sleep(poll)

    return WaitResult(
        False, 0,
        reason="timeout",
        template=template_path,
        timeout_s=timeout,
    )


def _wait_visual_disappear(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until a template image is no longer found on screen."""
    template_path = cond.get("visual") or cond.get("template")
    if not template_path:
        return WaitResult(False, 0, error="visual_disappear requires 'visual' or 'template'")

    confidence = cond.get("confidence", 0.8)
    region = cond.get("region")
    multiscale = cond.get("multiscale", False)

    from ..vision import find_visual

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            screenshot = backend.screenshot_region(bbox=region)
            match = find_visual(
                template_path,
                confidence=confidence,
                region=region,
                screenshot=screenshot,
                multiscale=multiscale,
            )
        except Exception as exc:
            return WaitResult(False, 0, error=f"visual search failed: {exc}")

        if match is None:
            return WaitResult(True, 0, template=template_path)
        time.sleep(poll)

    return WaitResult(
        False, 0,
        reason="timeout",
        template=template_path,
        timeout_s=timeout,
    )


def _wait_visual_stable(
    backend: Any,
    cond: Dict[str, Any],
    timeout: float,
    poll: float,
) -> WaitResult:
    """Wait until the screen stops changing for a continuous duration."""
    threshold = cond.get("threshold", 0.005)
    stable_duration = cond.get("duration", 1.0)
    bbox = cond.get("bbox")

    deadline = time.monotonic() + timeout
    last_screenshot = None
    stable_since = None
    last_diff = None

    while time.monotonic() < deadline:
        try:
            screenshot = backend.screenshot_region(bbox=bbox)
        except Exception as exc:
            return WaitResult(False, 0, error=f"capture failed: {exc}")

        if last_screenshot is not None:
            diff_frac = _image_diff(last_screenshot, screenshot)
            last_diff = diff_frac
            if diff_frac < threshold:
                if stable_since is None:
                    stable_since = time.monotonic()
                elif time.monotonic() - stable_since >= stable_duration:
                    return WaitResult(
                        True, 0,
                        diff_fraction=diff_frac,
                        threshold=threshold,
                        stable_duration_s=stable_duration,
                    )
            else:
                stable_since = None
        else:
            stable_since = None

        last_screenshot = screenshot
        time.sleep(poll)

    return WaitResult(
        False, 0,
        reason="timeout",
        diff_fraction=last_diff,
        threshold=threshold,
        timeout_s=timeout,
    )
