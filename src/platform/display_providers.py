"""Display topology providers — enumerate physical outputs and build DisplayModel.

Native Windows uses CCD/HMONITOR/DPI truth. X11 uses XRandR reconciled with
MSS. Other environments fall back to an explicitly virtual MSS model; that
fallback is capture geometry, not physical-output or DPI qualification truth.
"""
from __future__ import annotations

import importlib
import os
import re
import subprocess
import threading
from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from .display_contracts import DisplayMode, DisplayModel, DisplayOutput


_topology_lock = threading.Lock()
_last_topology_signature: Optional[tuple[Any, ...]] = None
_topology_generation = 0

def _is_windows() -> bool:
    return os.name == "nt"



# ── XRandR parser ───────────────────────────────────────────────────────

# Matches: "rdp-0 connected primary 2560x1440+0+0 (normal left ...) 677mm x 381mm"
_CONNECTED_RE = re.compile(
    r"^(\S+)\s+"                         # output name (DP-1, HDMI-0, rdp-0, ...)
    r"connected\s+"                      # "connected"
    r"(primary\s+)?"                     # optional "primary"
    r"(\d+)x(\d+)"                       # resolution: width x height
    r"([+\-])(\d+)([+\-])(\d+)"          # position: +x+y or -x-y (signs captured)
    r"(?:\s+\(.*?\))?"                   # optional "(normal left inverted ...)"
    r"(?:\s+(\d+)mm\s+x\s+(\d+)mm)?"    # optional physical size
)

# Matches the mode line: "   2560x1440     59.95*+   60.00 ..."
_MODE_RE = re.compile(
    r"^\s+(\d+)x(\d+)\s+"    # resolution
    r"([\d.]+)(\*?)"         # refresh rate + current (*) flag
)


def parse_xrandr(output: str) -> List[DisplayOutput]:
    """Parse ``xrandr --query`` text output into DisplayOutput objects.

    Only *connected* outputs with a geometry are included. Disconnected
    outputs and outputs without a mode are skipped.
    """
    outputs: List[DisplayOutput] = []
    lines = output.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        match = _CONNECTED_RE.match(line)
        if match:
            name = match.group(1)
            primary = bool(match.group(2))
            phys_w = int(match.group(3))
            phys_h = int(match.group(4))
            pos_x = int(match.group(5) + match.group(6))
            pos_y = int(match.group(7) + match.group(8))
            # Check for rotation in the parenthetical
            rotation = 0
            if "(left" in line:
                rotation = 90
            elif "(right" in line:
                rotation = 270
            # Parse current mode (look ahead for the * line)
            mode_w, mode_h, refresh = phys_w, phys_h, 0.0
            for j in range(i + 1, min(i + 20, len(lines))):
                mode_match = _MODE_RE.match(lines[j])
                if mode_match and "*" in lines[j]:
                    mode_w = int(mode_match.group(1))
                    mode_h = int(mode_match.group(2))
                    refresh = float(mode_match.group(3))
                    break
                # Stop if we hit another connected/disconnected line
                if re.match(r"^\S+\s+(connected|disconnected)", lines[j]):
                    break

            outputs.append(DisplayOutput(
                provider_id=name,
                name=name,
                logical_x=pos_x,
                logical_y=pos_y,
                logical_width=phys_w,  # XRandR reports physical; logical = physical at scale 1.0
                logical_height=phys_h,
                physical_x=pos_x,
                physical_y=pos_y,
                physical_width=phys_w,
                physical_height=phys_h,
                scale=1.0,  # XRandR doesn't report scale directly; mss reconciliation infers it
                rotation=rotation,
                primary=primary,
                enabled=True,
                mode=DisplayMode(
                    width=mode_w, height=mode_h,
                    refresh_hz=refresh, bit_depth=0,
                ),
                source="xrandr",
            ))
        i += 1
    return outputs


# ── XRandR provider ─────────────────────────────────────────────────────


def _run_xrandr() -> Optional[str]:
    """Run ``xrandr --query`` and return its stdout, or None on failure."""
    try:
        result = subprocess.run(
            ["xrandr", "--query"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass
    return None


def probe_xrandr() -> Optional[DisplayModel]:
    """Probe XRandR and return a DisplayModel, or None if unavailable."""
    text = _run_xrandr()
    if text is None:
        return None
    outputs = parse_xrandr(text)
    if not outputs:
        return None
    global_bounds = _compute_global_bounds(outputs)
    return DisplayModel(
        outputs=tuple(outputs),
        global_bounds=global_bounds,
        topology_generation=0,
        source="xrandr",
    )


# ── MSS reconciliation ──────────────────────────────────────────────────


def reconcile_with_mss(
    model: DisplayModel,
    mss_monitors: List[Dict[str, int]],
) -> Tuple[DisplayModel, List[str]]:
    """Reconcile a DisplayModel against mss monitor metadata.

    ``mss_monitors`` is the list from ``sct.monitors`` — entry [0] is the
    virtual screen (all monitors combined), entries [1:] are individual
    monitors.

    Returns the (possibly corrected) model and a list of mismatch strings.
    """
    mismatches: List[str] = []
    if not mss_monitors:
        return model, mismatches

    virtual = mss_monitors[0]
    vx = int(virtual.get("left", 0))
    vy = int(virtual.get("top", 0))
    vw = int(virtual.get("width", 0))
    vh = int(virtual.get("height", 0))

    # Check virtual screen bounds against model global bounds.
    gb = model.global_bounds
    if vw and vh:
        if gb.get("width", 0) != vw or gb.get("height", 0) != vh:
            mismatches.append(
                f"virtual screen width: model={gb.get('width')}, mss={vw}"
            )
        if gb.get("left", 0) != vx or gb.get("top", 0) != vy:
            mismatches.append(
                f"virtual screen origin: model=({gb.get('left')},{gb.get('top')}), "
                f"mss=({vx},{vy})"
            )

    # Check individual monitors (mss [1:]) against outputs.
    mss_individual = mss_monitors[1:]
    if len(mss_individual) != len(model.outputs):
        mismatches.append(
            f"output count: model={len(model.outputs)}, mss={len(mss_individual)}"
        )

    return model, mismatches


# ── MSS-only fallback ───────────────────────────────────────────────────


def probe_mss_only() -> Optional[DisplayModel]:
    """Build a minimal DisplayModel from mss when XRandR is unavailable.

    Returns a single-output model with scale 1.0 and generation 0.
    """
    try:
        import mss
    except ImportError:
        return None
    constructor = getattr(mss, "MSS", None) or mss.mss
    try:
        with constructor() as sct:
            monitor = dict(sct.monitors[0])
    except Exception:
        return None
    vw = int(monitor.get("width", 0))
    vh = int(monitor.get("height", 0))
    vx = int(monitor.get("left", 0))
    vy = int(monitor.get("top", 0))
    if not vw or not vh:
        return None
    output = DisplayOutput(
        provider_id="mss-virtual",
        name="mss-virtual",
        logical_x=vx, logical_y=vy,
        logical_width=vw, logical_height=vh,
        physical_x=vx, physical_y=vy,
        physical_width=vw, physical_height=vh,
        scale=1.0, primary=True, enabled=True,
        source="mss",
    )
    return DisplayModel(
        outputs=(output,),
        global_bounds={"left": vx, "top": vy, "width": vw, "height": vh},
        topology_generation=0,
        source="mss",
    )


# ── Top-level probe ─────────────────────────────────────────────────────


def probe_display_model() -> DisplayModel:
    """Probe the current platform topology without mutating display state.

    Windows fails closed to an empty ``windows_unresolved`` model when native
    output identity is ambiguous. X11 retains its XRandR-first behavior and
    other platforms retain the virtual MSS fallback.
    """
    if _is_windows():
        # Dynamic loading keeps the cross-platform provider facade independent
        # from Windows-only ctypes declarations at import time.
        windows_provider = importlib.import_module(
            ".windows_display_provider", package=__package__
        )
        probe = windows_provider.probe_windows_topology()
        model = _stamp_topology_generation(probe.model)
        _ = windows_provider.publish_windows_topology_probe(probe, model)
        return model

    model = probe_xrandr()
    if model is not None:
        # Reconcile with mss if available.
        try:
            import mss
            constructor = getattr(mss, "MSS", None) or mss.mss
            with constructor() as sct:
                monitors = [dict(m) for m in sct.monitors]
            model, _ = reconcile_with_mss(model, monitors)
        except Exception:
            pass
        return _stamp_topology_generation(model)

    model = probe_mss_only()
    if model is not None:
        return _stamp_topology_generation(model)

    return _stamp_topology_generation(DisplayModel(
        outputs=(),
        global_bounds={"left": 0, "top": 0, "width": 0, "height": 0},
        topology_generation=0,
        source="fallback",
    ))


def _topology_signature(model: DisplayModel) -> tuple[Any, ...]:
    """Stable geometry signature; excludes provider and generation noise."""
    outputs = tuple(
        (
            out.provider_id,
            out.logical_x, out.logical_y,
            out.logical_width, out.logical_height,
            out.physical_x, out.physical_y,
            out.physical_width, out.physical_height,
            round(float(out.scale), 6),
            out.rotation,
            bool(out.primary), bool(out.enabled),
            out.mode.width, out.mode.height,
            round(float(out.mode.refresh_hz), 3),
            out.effective_dpi_x, out.effective_dpi_y,
            tuple(sorted(out.work_area.items())),
        )
        for out in model.outputs
    )
    bounds = model.global_bounds
    return (
        outputs,
        int(bounds.get("left", 0)), int(bounds.get("top", 0)),
        int(bounds.get("width", 0)), int(bounds.get("height", 0)),
        model.topology_fingerprint,
        model.provider_status,
        model.layout,
    )


def _stamp_topology_generation(model: DisplayModel) -> DisplayModel:
    """Assign a process-monotonic generation to a probed topology."""
    global _last_topology_signature, _topology_generation
    signature = _topology_signature(model)
    with _topology_lock:
        if _last_topology_signature is None:
            _topology_generation = 1 if model.outputs else 0
        elif signature != _last_topology_signature:
            _topology_generation += 1
        _last_topology_signature = signature
        generation = _topology_generation
    return replace(
        model,
        outputs=tuple(replace(out, generation=generation) for out in model.outputs),
        topology_generation=generation,
    )


# ── Helpers ─────────────────────────────────────────────────────────────


def _compute_global_bounds(outputs: List[DisplayOutput]) -> Dict[str, int]:
    """Compute the bounding box of all outputs."""
    if not outputs:
        return {"left": 0, "top": 0, "width": 0, "height": 0}
    min_x = min(o.physical_x for o in outputs)
    min_y = min(o.physical_y for o in outputs)
    max_x = max(o.physical_x + o.physical_width for o in outputs)
    max_y = max(o.physical_y + o.physical_height for o in outputs)
    return {
        "left": min_x, "top": min_y,
        "width": max_x - min_x, "height": max_y - min_y,
    }
