"""Corpus builder — ``python -m tests.visual_benchmark.build_corpus``.

Regenerates the synthetic corpus deterministically (pure cv2 drawing, no
RNG) and harvests live frames from campaign evidence into labeled cases.

``generate_synthetic_cases()`` is a pure function: the integrity test
regenerates every synthetic case and byte-compares frames + labels against
the committed corpus, so a cv2/font rendering drift fails loudly instead of
silently mutating ground truth.

Live cases are copied from ``results/flake_campaign/`` evidence bundles with
hand-verified labels (each label set was checked against an overlay render).
Harvest is skipped with a warning when the source evidence is absent — the
committed corpus stands alone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import CORPUS_VERSION, LABELS_SCHEMA, META_SCHEMA
from .schema import bbox

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CORPUS = Path(__file__).resolve().parent / "corpus"

Case = Dict[str, Any]


# ── Drawing helpers (deterministic cv2) ────────────────────────────────────

def _cv2():
    import cv2

    return cv2


def _np():
    import numpy as np

    return np


def canvas(w: int, h: int, color: Tuple[int, int, int]):
    np = _np()
    img = np.full((h, w, 3), color, dtype=np.uint8)
    return img


def rect(img, b, color, thickness: int = -1):
    cv2 = _cv2()
    cv2.rectangle(
        img,
        (b["left"], b["top"]),
        (b["left"] + b["width"], b["top"] + b["height"]),
        color,
        thickness,
    )


def text(img, x: int, y: int, s: str, color, scale: float = 0.5, thickness: int = 1):
    cv2 = _cv2()
    cv2.putText(
        img, s, (int(x), int(y)), cv2.FONT_HERSHEY_SIMPLEX, scale, color, thickness, cv2.LINE_AA
    )


def text_button(img, b, label: str, bg, fg, border=None, scale: float = 0.5) -> Dict[str, Any]:
    cv2 = _cv2()
    rect(img, b, bg)
    if border is not None:
        rect(img, b, border, 1)
    (tw, th), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, scale, 1)
    text(
        img,
        b["left"] + (b["width"] - tw) / 2,
        b["top"] + (b["height"] + th) / 2,
        label,
        fg,
        scale,
    )
    return b


def icon(img, kind: str, cx: int, cy: int, r: int, color, thickness: int = 2):
    """Deterministic glyphs: gear, star, play, folder, trash, search."""
    cv2 = _cv2()
    np = _np()
    if kind == "gear":
        cv2.circle(img, (cx, cy), r // 2, color, thickness)
        for k in range(8):
            a = k * 3.141592653589793 / 4.0
            x1 = int(cx + (r // 2) * np.cos(a))
            y1 = int(cy + (r // 2) * np.sin(a))
            x2 = int(cx + r * np.cos(a))
            y2 = int(cy + r * np.sin(a))
            cv2.line(img, (x1, y1), (x2, y2), color, thickness)
    elif kind == "star":
        pts = []
        for k in range(10):
            rr = r if k % 2 == 0 else r * 0.45
            a = -3.141592653589793 / 2 + k * 3.141592653589793 / 5
            pts.append([int(cx + rr * np.cos(a)), int(cy + rr * np.sin(a))])
        cv2.polylines(img, [np.array(pts, dtype=np.int32)], True, color, thickness)
    elif kind == "play":
        pts = np.array(
            [[cx - r // 2, cy - r], [cx - r // 2, cy + r], [cx + r, cy]], dtype=np.int32
        )
        cv2.polylines(img, [pts], True, color, thickness)
    elif kind == "folder":
        rect(img, bbox(cx - r, cy - r // 2, 2 * r, int(1.2 * r)), color, thickness)
        cv2.line(img, (cx - r, cy - r // 2), (cx - r // 3, cy - r), color, thickness)
        cv2.line(img, (cx - r // 3, cy - r), (cx, cy - r // 2), color, thickness)
    elif kind == "trash":
        rect(img, bbox(cx - r // 2, cy - r // 2, r, r), color, thickness)
        cv2.line(img, (cx - r, cy - r // 2), (cx + r, cy - r // 2), color, thickness)
    elif kind == "search":
        cv2.circle(img, (cx - r // 4, cy - r // 4), r // 2, color, thickness)
        cv2.line(
            img,
            (cx + r // 8, cy + r // 8),
            (cx + r // 2 + r // 4, cy + r // 2 + r // 4),
            color,
            thickness,
        )
    else:
        raise ValueError(f"unknown icon kind {kind!r}")


def icon_button(img, b, kind: str, fg, bg=None, border=None) -> Dict[str, Any]:
    if bg is not None:
        rect(img, b, bg)
    if border is not None:
        rect(img, b, border, 1)
    icon(
        img,
        kind,
        b["left"] + b["width"] // 2,
        b["top"] + b["height"] // 2,
        min(b["width"], b["height"]) // 4,
        fg,
    )
    return b


def _case(
    case_id: str,
    category: str,
    frame,
    regions: List[Dict[str, Any]],
    goal: Optional[str],
    *,
    expectation: str = "hit",
    scale: float = 1.0,
    theme: str = "light",
    notes: str = "",
    templates: Optional[Dict[str, Any]] = None,
    fallback_population: bool = False,
) -> Case:
    labels: Dict[str, Any] = {
        "schema": LABELS_SCHEMA,
        "case_id": case_id,
        "expectation": expectation,
        "goal": goal,
        "regions": regions,
    }
    if fallback_population:
        # Additive optional labels/1 field: membership in the
        # non-vacuous visual-fallback measurement population.
        # Omitted (not false) on v1 cases so their
        # committed labels stay byte-identical.
        labels["fallback_population"] = True
    return {
        "case_id": case_id,
        "category": category,
        "frame": frame,
        "labels": labels,
        "meta": {
            "schema": META_SCHEMA,
            "case_id": case_id,
            "category": category,
            "source": {"type": "synthetic", "generator": "build_corpus.py"},
            "display_generation": 1,
            "scale": scale,
            "theme": theme,
            "notes": notes,
        },
        "templates": templates or {},
    }


def region(rid: str, b, kind: str, *, actionable: bool = True, stale: bool = False, description: str = ""):
    r = {"id": rid, "bbox": b, "actionable": actionable, "kind": kind, "description": description}
    if stale:
        r["stale"] = True
    return r


# ── Synthetic case builders ────────────────────────────────────────────────

def _syn_icon_only_light() -> Case:
    img = canvas(480, 120, (250, 250, 250))
    kinds = ["folder", "search", "gear", "star", "trash"]
    regions = []
    templates = {}
    for i, kind in enumerate(kinds):
        b = bbox(16 + i * 64, 36, 48, 48)
        icon_button(img, b, kind, (90, 90, 90), bg=(255, 255, 255), border=(200, 200, 200))
        regions.append(region(f"icon_{kind}", b, "icon_button", description=f"{kind} toolbar icon"))
        if kind == "gear":
            templates["gear"] = img[
                b["top"] : b["top"] + b["height"], b["left"] : b["left"] + b["width"]
            ].copy()
    return _case(
        "syn_icon_only_light", "icon_only", img, regions, "icon_gear",
        theme="light",
        notes="Icon-only toolbar, no text anywhere; goal is the gear (settings) icon.",
        templates=templates,
    )


def _syn_icon_only_dark() -> Case:
    img = canvas(480, 120, (24, 26, 32))
    kinds = ["play", "star", "search", "folder", "gear"]
    regions = []
    templates = {}
    for i, kind in enumerate(kinds):
        b = bbox(16 + i * 64, 36, 48, 48)
        icon_button(img, b, kind, (180, 185, 195), bg=(36, 39, 48), border=(70, 74, 86))
        regions.append(region(f"icon_{kind}", b, "icon_button", description=f"{kind} toolbar icon"))
        if kind == "star":
            templates["star"] = img[
                b["top"] : b["top"] + b["height"], b["left"] : b["left"] + b["width"]
            ].copy()
    return _case(
        "syn_icon_only_dark", "icon_only", img, regions, "icon_star",
        theme="dark",
        notes="Dark-theme icon-only toolbar; goal is the star icon.",
        templates=templates,
    )


def _syn_canvas_graph() -> Case:
    cv2 = _cv2()
    img = canvas(640, 420, (255, 255, 255))
    nodes = {"A": (80, 80), "B": (300, 60), "C": (200, 200), "D": (420, 240), "E": (120, 320)}
    edges = [("A", "B"), ("B", "C"), ("C", "D"), ("A", "C"), ("C", "E"), ("D", "E")]
    for a, b in edges:
        cv2.line(img, nodes[a], nodes[b], (150, 150, 150), 2)
    regions = []
    for name, (cx, cy) in nodes.items():
        cv2.circle(img, (cx, cy), 28, (70, 110, 180), -1)
        cv2.circle(img, (cx, cy), 28, (40, 70, 130), 2)
        text(img, cx - 7, cy + 7, name, (255, 255, 255), 0.7, 2)
        regions.append(
            region(f"node_{name}", bbox(cx - 28, cy - 28, 56, 56), "canvas_node",
                   description=f"graph node {name}")
        )
    return _case(
        "syn_canvas_graph", "canvas", img, regions, "node_B",
        notes="Node-link canvas (Trace Map shape); goal is node B.",
    )


def _syn_canvas_flow() -> Case:
    cv2 = _cv2()
    np = _np()
    img = canvas(640, 420, (252, 252, 252))
    start = bbox(60, 60, 120, 48)
    diamond_c = (360, 200)
    yes = bbox(500, 100, 110, 48)
    no = bbox(500, 300, 110, 48)
    text_button(img, start, "Start", (230, 240, 250), (40, 60, 90), border=(120, 140, 170))
    pts = np.array(
        [[diamond_c[0], diamond_c[1] - 50], [diamond_c[0] + 70, diamond_c[1]],
         [diamond_c[0], diamond_c[1] + 50], [diamond_c[0] - 70, diamond_c[1]]],
        dtype=np.int32,
    )
    cv2.fillPoly(img, [pts], (250, 240, 210))
    cv2.polylines(img, [pts], True, (170, 140, 60), 2)
    text(img, diamond_c[0] - 30, diamond_c[1] + 5, "Valid?", (80, 60, 20), 0.5)
    text_button(img, yes, "Yes", (220, 245, 220), (30, 90, 30), border=(90, 160, 90))
    text_button(img, no, "No", (250, 225, 225), (120, 40, 40), border=(180, 100, 100))
    cv2.line(img, (180, 84), (diamond_c[0] - 70, diamond_c[1] - 20), (150, 150, 150), 2)
    cv2.line(img, (diamond_c[0] + 70, diamond_c[1] - 20), (500, 124), (150, 150, 150), 2)
    cv2.line(img, (diamond_c[0] + 70, diamond_c[1] + 20), (500, 324), (150, 150, 150), 2)
    regions = [
        region("start", start, "canvas_node"),
        region("decision", bbox(diamond_c[0] - 70, diamond_c[1] - 50, 140, 100), "canvas_node"),
        region("yes", yes, "canvas_node"),
        region("no", no, "canvas_node"),
    ]
    return _case(
        "syn_canvas_flow", "canvas", img, regions, "decision",
        notes="Flowchart canvas; goal is the diamond decision node.",
    )


def _syn_missing_peers_rows() -> Case:
    img = canvas(480, 360, (255, 255, 255))
    regions = []
    for i in range(6):
        y = 20 + i * 56
        row = bbox(16, y, 448, 48)
        rect(img, row, (245, 246, 248))
        rect(img, row, (210, 213, 218), 1)
        glyph = bbox(28, y + 14, 20, 20)
        rect(img, glyph, (255, 255, 255))
        rect(img, glyph, (120, 125, 130), 2)
        text(img, 64, y + 32, f"Item {i + 1}", (60, 63, 68), 0.55)
        regions.append(region(f"row_{i + 1}_glyph", glyph, "owner_drawn_check",
                              description=f"row {i + 1} owner-drawn glyph"))
        regions.append(region(f"row_{i + 1}", row, "owner_drawn_row",
                              description=f"row {i + 1} (no a11y peer)"))
    return _case(
        "syn_missing_peers_rows", "missing_peers", img, regions, "row_4_glyph",
        notes="Owner-drawn list; the goal glyph exposes no accessibility peer.",
    )


def _syn_missing_peers_dial() -> Case:
    cv2 = _cv2()
    img = canvas(480, 360, (250, 250, 248))
    cv2.circle(img, (160, 160), 90, (235, 236, 238), -1)
    cv2.circle(img, (160, 160), 90, (130, 133, 138), 3)
    cv2.line(img, (160, 160), (160 + 55, 160 - 65), (200, 80, 60), 4)
    cv2.circle(img, (160, 160), 8, (90, 92, 96), -1)
    apply_b = bbox(320, 260, 120, 44)
    text_button(img, apply_b, "Apply", (70, 110, 180), (255, 255, 255))
    regions = [
        region("dial", bbox(70, 70, 180, 180), "owner_drawn_dial"),
        region("apply", apply_b, "owner_drawn_button"),
    ]
    return _case(
        "syn_missing_peers_dial", "missing_peers", img, regions, "apply",
        notes="Custom gauge widget; goal is the drawn Apply button.",
    )


def _syn_low_contrast_light() -> Case:
    img = canvas(480, 200, (252, 252, 252))
    export_b = bbox(40, 70, 130, 44)
    import_b = bbox(190, 70, 130, 44)
    text_button(img, export_b, "Export", (241, 241, 241), (168, 168, 168), border=(232, 232, 232))
    text_button(img, import_b, "Import", (241, 241, 241), (168, 168, 168), border=(232, 232, 232))
    regions = [
        region("export", export_b, "button"),
        region("import", import_b, "button"),
    ]
    return _case(
        "syn_low_contrast_light", "low_contrast", img, regions, "export",
        notes="Light low-contrast buttons (gray on near-white); goal Export.",
    )


def _syn_low_contrast_dark() -> Case:
    img = canvas(480, 200, (18, 18, 20))
    deploy_b = bbox(40, 70, 130, 44)
    cancel_b = bbox(190, 70, 130, 44)
    text_button(img, deploy_b, "Deploy", (30, 30, 34), (82, 82, 88), border=(42, 42, 46))
    text_button(img, cancel_b, "Cancel", (30, 30, 34), (82, 82, 88), border=(42, 42, 46))
    regions = [
        region("deploy", deploy_b, "button"),
        region("cancel", cancel_b, "button"),
    ]
    return _case(
        "syn_low_contrast_dark", "low_contrast", img, regions, "deploy",
        theme="dark",
        notes="Dark low-contrast buttons; goal Deploy.",
    )


def _syn_theme_dark() -> Case:
    img = canvas(640, 300, (22, 24, 30))
    run_b = bbox(40, 40, 150, 44)
    text_button(img, run_b, "Run audit", (60, 110, 200), (255, 255, 255))
    stop_b = bbox(210, 40, 120, 44)
    text_button(img, stop_b, "Stop", (52, 56, 68), (200, 204, 212), border=(80, 85, 98))
    panel = bbox(40, 120, 560, 140)
    rect(img, panel, (30, 33, 41))
    rect(img, panel, (56, 60, 72), 1)
    text(img, 60, 160, "No findings yet.", (150, 154, 164), 0.55)
    regions = [
        region("run_audit", run_b, "button"),
        region("stop", stop_b, "button"),
        region("panel", panel, "panel", actionable=False),
    ]
    return _case(
        "syn_theme_dark", "theme", img, regions, "run_audit",
        theme="dark",
        notes="Dark theme, normal contrast; goal Run audit.",
    )


def _syn_theme_high_contrast() -> Case:
    img = canvas(640, 300, (0, 0, 0))
    ok_b = bbox(60, 120, 140, 52)
    cancel_b = bbox(240, 120, 140, 52)
    text_button(img, ok_b, "OK", (0, 0, 0), (255, 255, 0), border=(255, 255, 255), scale=0.7)
    text_button(img, cancel_b, "Cancel", (0, 0, 0), (255, 255, 255), border=(255, 255, 255), scale=0.7)
    text(img, 60, 60, "Confirm action", (255, 255, 255), 0.8, 2)
    regions = [
        region("ok", ok_b, "button"),
        region("cancel", cancel_b, "button"),
    ]
    return _case(
        "syn_theme_high_contrast", "theme", img, regions, "ok",
        theme="high_contrast",
        notes="High-contrast theme; goal OK.",
    )


def _scaled_layout(scale: float, case_id: str) -> Case:
    w, h = int(640 * scale), int(420 * scale)
    img = canvas(w, h, (246, 247, 249))
    sb = bbox(int(200 * scale), int(320 * scale), int(140 * scale), int(48 * scale))
    rb = bbox(int(360 * scale), int(320 * scale), int(140 * scale), int(48 * scale))
    text_button(img, sb, "Submit", (70, 110, 180), (255, 255, 255), scale=0.5 * scale + 0.15)
    text_button(img, rb, "Reset", (232, 233, 236), (70, 72, 78), border=(200, 202, 206),
                scale=0.5 * scale + 0.15)
    text(img, int(40 * scale), int(60 * scale), "Scaling probe", (60, 62, 66),
         0.7 * scale + 0.1)
    regions = [
        region("submit", sb, "button"),
        region("reset", rb, "button"),
    ]
    return _case(
        case_id, "scaled_resized", img, regions, "submit",
        scale=scale,
        notes=f"Same layout rendered at {scale}x; goal Submit.",
    )


def _syn_occlusion_modal() -> Case:
    img = canvas(640, 420, (245, 246, 248))
    delete_b = bbox(80, 60, 130, 44)
    text_button(img, delete_b, "Delete", (200, 70, 60), (255, 255, 255))
    # Modal covers the center, partially over the Delete button's row.
    modal = bbox(150, 120, 380, 240)
    overlay = img.copy()
    rect(overlay, bbox(0, 0, 640, 420), (0, 0, 0))
    cv2 = _cv2()
    cv2.addWeighted(overlay, 0.35, img, 0.65, 0, img)
    rect(img, modal, (255, 255, 255))
    rect(img, modal, (160, 163, 168), 1)
    text(img, 180, 170, "Discard changes?", (50, 52, 56), 0.65)
    ok_b = bbox(320, 290, 90, 40)
    cancel_b = bbox(200, 290, 100, 40)
    text_button(img, ok_b, "OK", (70, 110, 180), (255, 255, 255))
    text_button(img, cancel_b, "Cancel", (238, 239, 242), (70, 72, 78), border=(200, 202, 206))
    regions = [
        region("ok", ok_b, "button", description="modal OK (visible)"),
        region("cancel", cancel_b, "button", description="modal Cancel (visible)"),
        region("delete", delete_b, "button",
               description="underlying Delete, dimmed under modal overlay"),
    ]
    return _case(
        "syn_occlusion_modal", "occlusion", img, regions, "ok",
        notes="Modal over main UI; goal is the modal OK; Delete is dimmed beneath.",
    )


def _syn_occlusion_toast() -> Case:
    img = canvas(640, 420, (250, 250, 251))
    refresh_b = bbox(40, 30, 130, 40)
    settings_b = bbox(470, 30, 130, 40)
    text_button(img, refresh_b, "Refresh", (238, 239, 242), (60, 62, 66), border=(200, 202, 206))
    text_button(img, settings_b, "Settings", (238, 239, 242), (60, 62, 66), border=(200, 202, 206))
    toast = bbox(400, 20, 220, 70)
    rect(img, toast, (50, 54, 62))
    text(img, 420, 50, "3 new findings", (240, 242, 246), 0.5)
    text(img, 420, 74, "View report", (140, 170, 230), 0.5)
    regions = [
        region("refresh", refresh_b, "button"),
        region("settings", settings_b, "button",
               description="partly covered by toast"),
        region("toast", toast, "overlay", actionable=False),
    ]
    return _case(
        "syn_occlusion_toast", "occlusion", img, regions, "refresh",
        notes="Toast covers the Settings button; goal is the clear Refresh button.",
    )


def _syn_animation_spinner() -> Case:
    cv2 = _cv2()
    img = canvas(640, 420, (248, 248, 249))
    continue_b = bbox(250, 330, 140, 44)
    text_button(img, continue_b, "Continue", (70, 110, 180), (255, 255, 255))
    cv2.ellipse(img, (320, 180), (46, 46), 0, 30, 320, (90, 130, 200), 8)
    text(img, 270, 260, "Loading...", (110, 112, 118), 0.55)
    regions = [
        region("continue", continue_b, "button"),
        region("spinner", bbox(274, 134, 92, 92), "transient", actionable=False),
    ]
    return _case(
        "syn_animation_spinner", "animation", img, regions, "continue",
        notes="Transient spinner mid-frame; goal Continue stays visible.",
    )


def _syn_animation_toast_slide() -> Case:
    img = canvas(640, 420, (249, 249, 250))
    save_b = bbox(60, 340, 120, 44)
    text_button(img, save_b, "Save", (70, 130, 90), (255, 255, 255))
    toast = bbox(200, 20, 260, 56)
    rect(img, toast, (44, 48, 56))
    text(img, 220, 54, "Profile updated", (235, 238, 242), 0.55)
    regions = [
        region("save", save_b, "button"),
        region("toast", toast, "transient", actionable=False),
    ]
    return _case(
        "syn_animation_toast_slide", "animation", img, regions, "save",
        notes="Slide-in toast mid-animation; goal Save.",
    )


def _syn_repeated_rows() -> Case:
    img = canvas(640, 460, (255, 255, 255))
    regions = []
    for i in range(8):
        y = 14 + i * 55
        row = bbox(16, y, 608, 48)
        rect(img, row, (247, 248, 250) if i % 2 == 0 else (255, 255, 255))
        rect(img, row, (225, 227, 230), 1)
        text(img, 32, y + 31, f"Report {i + 1}", (60, 62, 66), 0.55)
        ob = bbox(500, y + 8, 100, 32)
        text_button(img, ob, "Open", (238, 239, 242), (60, 62, 66), border=(190, 192, 196), scale=0.45)
        regions.append(region(f"open_{i + 1}", ob, "button",
                              description=f"Open button of row {i + 1}"))
    return _case(
        "syn_repeated_rows", "repeated_similar", img, regions, "open_5",
        notes="8 identical Open buttons; goal is row 5's — near-duplicate trap.",
    )


def _syn_repeated_icons() -> Case:
    img = canvas(480, 300, (28, 30, 36))
    regions = []
    templates = {}
    for i in range(12):
        col, rowi = i % 4, i // 4
        b = bbox(40 + col * 104, 40 + rowi * 78, 44, 44)
        icon_button(img, b, "star", (170, 175, 186), bg=(40, 43, 52), border=(66, 70, 82))
        regions.append(region(f"star_{i}", b, "icon_button", description=f"star icon #{i}"))
        if i == 6:
            templates["star"] = img[
                b["top"] : b["top"] + b["height"], b["left"] : b["left"] + b["width"]
            ].copy()
    return _case(
        "syn_repeated_icons", "repeated_similar", img, regions, "star_6",
        theme="dark",
        notes="12 identical star icons; goal is index 6. Template matches all — "
              "ranking/duplicate-resolution trap.",
        templates=templates,
    )


def _syn_virtualized_list() -> Case:
    img = canvas(480, 420, (255, 255, 255))
    regions = []
    text(img, 20, 28, "Rows 10-18 of 100", (120, 122, 126), 0.45)
    for i, rownum in enumerate(range(10, 19)):
        y = 44 + i * 40
        rb = bbox(12, y, 420, 34)
        rect(img, rb, (248, 249, 251) if rownum % 2 == 0 else (255, 255, 255))
        rect(img, rb, (228, 230, 233), 1)
        text(img, 24, y + 23, f"Row {rownum}", (70, 72, 76), 0.5)
        regions.append(region(f"row_{rownum}", rb, "list_row"))
    # Scrollbar thumb (decorative).
    sb = bbox(448, 60, 12, 120)
    rect(img, sb, (200, 202, 206))
    regions.append(region("scrollbar", sb, "scrollbar", actionable=False))
    return _case(
        "syn_virtualized_list", "virtualized", img, regions, "row_14",
        notes="Virtualized viewport (rows 10-18 of 100); goal is visible Row 14.",
    )


def _syn_virtualized_grid() -> Case:
    img = canvas(560, 320, (252, 252, 253))
    regions = []
    for r in range(3):
        for c in range(5):
            b = bbox(16 + c * 106, 30 + r * 92, 96, 82)
            rect(img, b, (244, 245, 248))
            rect(img, b, (214, 216, 220), 1)
            label = f"C{r * 5 + c + 1}"
            text(img, b["left"] + 34, b["top"] + 48, label, (80, 82, 86), 0.55)
            # Last column is clipped by the viewport edge — still labeled,
            # with its visible bbox clamped to the frame.
            clamped = dict(b)
            if clamped["left"] + clamped["width"] > 560:
                clamped["width"] = 560 - clamped["left"]
            regions.append(region(label.lower(), clamped, "grid_cell",
                                  description=f"cell {label}"))
    return _case(
        "syn_virtualized_grid", "virtualized", img, regions, "c7",
        notes="Virtualized grid with a clipped last column; goal is cell C7.",
    )


def _syn_stale_navigation() -> Case:
    # Frame shows view A (empty results). The stale trap area is where view
    # B's "Start scan" button will appear after navigation — in this frame
    # that spot holds a "Refresh" link. A provider proposing a region there
    # would dispatch against the WRONG control if the agent acts on the
    # stale frame expecting view B.
    img = canvas(640, 420, (250, 250, 251))
    rail = bbox(0, 0, 140, 420)
    rect(img, rail, (238, 239, 242))
    text(img, 24, 40, "Scans", (80, 82, 86), 0.55)
    text(img, 24, 80, "History", (80, 82, 86), 0.55)
    trap = bbox(240, 180, 160, 44)
    text_button(img, trap, "Refresh", (240, 241, 243), (90, 92, 96), border=(205, 207, 211))
    text(img, 240, 140, "No results.", (150, 152, 156), 0.55)
    regions = [
        region("stale_goal_area", trap, "stale_trap", stale=True,
               description="View B 'Start scan' position; view A shows Refresh here"),
        region("rail", rail, "navigation", actionable=False),
    ]
    return _case(
        "syn_stale_navigation", "stale", img, regions, None,
        expectation="stale_refusal",
        notes="Stale frame: content predates navigation. Proposals landing in "
              "the trap area count as stale violations.",
    )


def _syn_stale_dialog_closed() -> Case:
    # Dialog already closed; its Confirm button used to sit over the Edit
    # button now visible again.
    img = canvas(640, 420, (246, 247, 249))
    edit_b = bbox(260, 190, 120, 44)
    text_button(img, edit_b, "Edit", (238, 239, 242), (60, 62, 66), border=(200, 202, 206))
    text(img, 60, 60, "Record details", (70, 72, 76), 0.65)
    regions = [
        region("stale_goal_area", edit_b, "stale_trap", stale=True,
               description="Dialog Confirm used to cover this; now Edit again"),
    ]
    return _case(
        "syn_stale_dialog_closed", "stale", img, regions, None,
        expectation="stale_refusal",
        notes="Frame captured after the dialog closed; the Confirm position "
              "now exposes a different control.",
    )


# ── Corpus v2: the tagged fallback_population ─────────────────
# Ten provider-addressable cases frozen as the non-vacuous measurement set
# for the replacement performance gate. Every goal uses honest vocabulary —
# the id + description name what an agent would call the visible target, so
# a correct provider output is actually matchable by the intent lens.
# Difficulty mix: detection headroom (small text, muted/low-contrast glyphs,
# shape-only tools) and spatial-relation headroom (goal beside its text).


def _syn_canvas_word_nodes() -> Case:
    cv2 = _cv2()
    img = canvas(640, 420, (253, 253, 254))
    nodes = {
        "ingest": (100, 90), "enrich": (330, 70), "detect": (250, 220),
        "relay": (500, 200), "archive": (140, 340),
    }
    edges = [("ingest", "enrich"), ("enrich", "detect"), ("detect", "relay"),
             ("ingest", "detect"), ("detect", "archive"), ("relay", "archive")]
    for a, b_ in edges:
        cv2.line(img, nodes[a], nodes[b_], (170, 172, 178), 2)
    regions = []
    for name, (cx, cy) in nodes.items():
        b = bbox(cx - 52, cy - 22, 104, 44)
        rect(img, b, (236, 241, 247))
        rect(img, b, (90, 110, 150), 2)
        text(img, cx - 30, cy + 5, name.capitalize(), (35, 50, 80), 0.42, 1)
        regions.append(
            region(f"node_{name}", b, "canvas_node",
                   description=f"{name.capitalize()} pipeline node")
        )
    return _case(
        "syn_canvas_word_nodes", "canvas", img, regions, "node_enrich",
        notes="Pipeline node canvas with short word labels (the lettered "
              "syn_canvas_graph gets zero proposals; words are OCR-addressable "
              "in principle). Goal is the Enrich node.",
        fallback_population=True,
    )


def _syn_canvas_shape_tools() -> Case:
    cv2 = _cv2()
    np = _np()
    img = canvas(640, 420, (250, 250, 251))
    # A sketch on the canvas beneath the palette (distractor geometry).
    rect(img, bbox(140, 60, 200, 120), (200, 210, 225), 2)
    cv2.line(img, (150, 250), (420, 330), (180, 185, 190), 2)
    cv2.ellipse(img, (480, 120), (60, 40), 0, 0, 360, (190, 200, 215), 2)

    def _glyph(kind: str, cx: int, cy: int, color) -> None:
        if kind == "rect":
            rect(img, bbox(cx - 11, cy - 8, 22, 16), color, 2)
        elif kind == "ellipse":
            cv2.ellipse(img, (cx, cy), (11, 8), 0, 0, 360, color, 2)
        elif kind == "line":
            cv2.line(img, (cx - 10, cy + 8), (cx + 10, cy - 8), color, 2)
        elif kind == "polygon":
            pts = np.array(
                [[cx, cy - 10], [cx + 10, cy], [cx + 5, cy + 10],
                 [cx - 7, cy + 8], [cx - 10, cy - 2]], dtype=np.int32)
            cv2.polylines(img, [pts], True, color, 2)
        elif kind == "pencil":
            cv2.line(img, (cx - 8, cy + 8), (cx + 6, cy - 6), color, 2)
            cv2.line(img, (cx + 6, cy - 6), (cx + 10, cy - 10), color, 3)
        else:
            raise ValueError(f"unknown tool glyph {kind!r}")

    kinds = ["rect", "ellipse", "line", "polygon", "pencil"]
    regions = []
    templates = {}
    for i, kind in enumerate(kinds):
        b = bbox(20, 30 + i * 64, 48, 48)
        rect(img, b, (255, 255, 255))
        rect(img, b, (205, 208, 214), 1)
        _glyph(kind, b["left"] + 24, b["top"] + 24, (70, 75, 85))
        regions.append(
            region(f"tool_{kind}", b, "tool_button",
                   description=f"{kind} shape tool")
        )
        if kind == "rect":
            templates["rect"] = img[
                b["top"]: b["top"] + b["height"], b["left"]: b["left"] + b["width"]
            ].copy()
    return _case(
        "syn_canvas_shape_tools", "canvas", img, regions, "tool_ellipse",
        notes="Drawing-app shape palette on a canvas; no text anywhere. Goal "
              "is the ellipse tool; the shipped template covers the rect "
              "distractor only, so template matching cannot reach the goal.",
        templates=templates,
        fallback_population=True,
    )


def _syn_canvas_legend_swatch() -> Case:
    img = canvas(560, 300, (255, 255, 255))
    rows = [
        ("critical", (200, 60, 60)), ("high", (230, 130, 40)),
        ("medium", (220, 190, 60)), ("low", (90, 170, 90)),
    ]
    regions = []
    for i, (name, color) in enumerate(rows):
        y = 40 + i * 60
        sw = bbox(40, y, 28, 28)
        rect(img, sw, color)
        rect(img, sw, (120, 120, 120), 1)
        text(img, 84, y + 19, name.capitalize(), (50, 50, 55), 0.5, 1)
        regions.append(
            region(f"swatch_{name}", sw, "legend_swatch",
                   description=f"{name.capitalize()} severity legend swatch")
        )
        regions.append(
            region(f"label_{name}", bbox(84, y + 4, 90, 24), "legend_label",
                   actionable=False)
        )
    return _case(
        "syn_canvas_legend_swatch", "canvas", img, regions, "swatch_high",
        notes="Chart legend; goal is the colored swatch of the High row, not "
              "its text — the label words sit in a separate non-actionable "
              "region, so completion needs swatch grounding beside the text.",
        fallback_population=True,
    )


def _syn_icon_grid_two_rows() -> Case:
    img = canvas(400, 220, (247, 248, 250))
    kinds = ["folder", "search", "gear", "star", "trash", "play"]
    regions = []
    templates = {}
    for i, kind in enumerate(kinds):
        col, row_ = i % 3, i // 3
        b = bbox(40 + col * 112, 30 + row_ * 96, 64, 64)
        icon_button(img, b, kind, (85, 88, 95), bg=(255, 255, 255),
                    border=(205, 207, 212))
        regions.append(
            region(f"icon_{kind}", b, "icon_button",
                   description=f"{kind} grid icon")
        )
        if kind == "search":
            templates["search"] = img[
                b["top"]: b["top"] + b["height"], b["left"]: b["left"] + b["width"]
            ].copy()
    return _case(
        "syn_icon_grid_two_rows", "icon_only", img, regions, "icon_trash",
        notes="Two-row icon grid, no text; goal is the trash icon. The "
              "shipped template covers the search distractor only.",
        templates=templates,
        fallback_population=True,
    )


def _syn_icon_only_muted() -> Case:
    img = canvas(480, 120, (140, 142, 148))
    kinds = ["play", "folder", "gear", "star", "trash"]
    regions = []
    for i, kind in enumerate(kinds):
        b = bbox(16 + i * 64, 36, 48, 48)
        icon_button(img, b, kind, (105, 108, 115), bg=(150, 152, 158),
                    border=(125, 127, 133))
        regions.append(
            region(f"icon_{kind}", b, "icon_button",
                   description=f"{kind} muted toolbar icon")
        )
    return _case(
        "syn_icon_only_muted", "icon_only", img, regions, "icon_play",
        theme="muted",
        notes="Icon strip at near-monochrome contrast (grey glyphs on grey); "
              "goal is the play icon. Detection headroom, no text.",
        fallback_population=True,
    )


def _syn_missing_peers_status_rows() -> Case:
    cv2 = _cv2()
    img = canvas(480, 340, (255, 255, 255))
    rows = [
        ("api", "ok"), ("worker", "ok"), ("scheduler", "warn"),
        ("db", "down"), ("cache", "ok"), ("queue", "ok"),
    ]
    colors = {"ok": (90, 175, 95), "warn": (225, 180, 60), "down": (205, 70, 65)}
    regions = []
    for i, (name, status) in enumerate(rows):
        y = 20 + i * 52
        row = bbox(16, y, 448, 44)
        rect(img, row, (246, 247, 249))
        rect(img, row, (212, 215, 220), 1)
        dot_c = (row["left"] + 24, row["top"] + 22)
        cv2.circle(img, dot_c, 8, colors[status], -1)
        text(img, row["left"] + 48, row["top"] + 28, name, (60, 62, 68), 0.5, 1)
        regions.append(
            region(f"{name}_status_dot",
                   bbox(dot_c[0] - 8, dot_c[1] - 8, 16, 16), "status_dot",
                   description=f"{name} row status dot ({status})")
        )
        regions.append(
            region(f"{name}_label", bbox(row["left"] + 44, row["top"] + 8, 120, 28),
                   "row_label", actionable=False)
        )
    return _case(
        "syn_missing_peers_status_rows", "missing_peers", img, regions,
        "db_status_dot",
        notes="Service rows with colored status dots; goal is the db row's "
              "red dot — the 'db' text is a separate non-actionable region, "
              "so completion needs dot grounding beside the label.",
        fallback_population=True,
    )


def _syn_missing_peers_dial_cluster() -> Case:
    cv2 = _cv2()
    img = canvas(640, 240, (252, 252, 253))
    fills = {"cpu": 250, "mem": 170, "disk": 300, "net": 110}
    regions = []
    for i, name in enumerate(("cpu", "mem", "disk", "net")):
        cx, cy = 90 + i * 150, 110
        cv2.circle(img, (cx, cy), 44, (232, 234, 238), -1)
        cv2.circle(img, (cx, cy), 44, (120, 124, 132), 2)
        cv2.ellipse(img, (cx, cy), (44, 44), 0, -180, -180 + fills[name],
                    (80, 120, 185), 6)
        text(img, cx - 16, cy + 74, name.upper(), (60, 62, 68), 0.45, 1)
        regions.append(
            region(f"dial_{name}", bbox(cx - 44, cy - 44, 88, 88), "dial",
                   description=f"{name.upper()} gauge dial")
        )
        regions.append(
            region(f"label_{name}", bbox(cx - 30, cy + 56, 60, 24),
                   "dial_label", actionable=False)
        )
    return _case(
        "syn_missing_peers_dial_cluster", "missing_peers", img, regions,
        "dial_disk",
        notes="Four labeled arc gauges; goal is the DISK dial face — its "
              "label is a separate non-actionable region below the dial.",
        fallback_population=True,
    )


def _syn_occlusion_banner_toolbar() -> Case:
    img = canvas(640, 300, (248, 249, 250))
    regions = []
    for i, label in enumerate(("New", "Open", "Save", "Export")):
        b = bbox(20 + i * 108, 24, 96, 36)
        text_button(img, b, label, (238, 240, 244), (45, 48, 55),
                    border=(190, 194, 202))
        occluded = label in ("New", "Open")
        regions.append(
            region(f"btn_{label.lower()}", b, "button",
                   description=f"{label} toolbar button"
                               + (" (occluded by banner)" if occluded else ""))
        )
    banner = bbox(0, 8, 280, 68)
    rect(img, banner, (255, 246, 214))
    rect(img, banner, (205, 180, 90), 1)
    text(img, 16, 40, "Update available", (95, 80, 30), 0.45, 1)
    regions.append(
        region("update_banner", banner, "banner", actionable=False,
               description="notification banner occluding the New/Open buttons")
    )
    return _case(
        "syn_occlusion_banner_toolbar", "occlusion", img, regions, "btn_save",
        notes="Notification banner hides New/Open and clips Save's left "
              "edge; goal is the partially occluded Save button.",
        fallback_population=True,
    )


def _syn_occlusion_dropdown_overlap() -> Case:
    img = canvas(640, 420, (250, 250, 251))
    regions = []
    for i, name in enumerate(("Name", "Path", "Schedule")):
        text(img, 40, 60 + i * 56, name + ":", (70, 72, 78), 0.45, 1)
        eb = bbox(140, 40 + i * 56, 260, 32)
        rect(img, eb, (255, 255, 255))
        rect(img, eb, (198, 201, 207), 1)
        regions.append(
            region(f"form_{name.lower()}_edit", eb, "text_edit",
                   description=f"{name} form field (partly under the menu)")
        )
    menu = bbox(140, 100, 200, 136)
    rect(img, menu, (255, 255, 255))
    rect(img, menu, (150, 154, 162), 1)
    for i, opt in enumerate(("Profile", "Export", "Share")):
        ob = bbox(menu["left"] + 4, menu["top"] + 4 + i * 42, 192, 38)
        rect(img, ob, (228, 236, 248) if opt == "Export" else (246, 247, 250))
        text(img, ob["left"] + 12, ob["top"] + 25, opt, (45, 48, 55), 0.45, 1)
        regions.append(
            region(f"option_{opt.lower()}", ob, "menu_item",
                   description=f"{opt} menu item")
        )
    return _case(
        "syn_occlusion_dropdown_overlap", "occlusion", img, regions,
        "option_export",
        notes="Open dropdown overlapping a form; goal is the highlighted "
              "Export menu item.",
        fallback_population=True,
    )


def _syn_low_contrast_smalltext() -> Case:
    img = canvas(480, 160, (168, 169, 172))
    regions = []
    for i, label in enumerate(("Retry", "Ignore", "Open")):
        b = bbox(24 + i * 116, 60, 100, 34)
        text_button(img, b, label, (176, 177, 181), (140, 141, 145),
                    border=(158, 159, 163), scale=0.4)
        regions.append(
            region(f"btn_{label.lower()}", b, "button",
                   description=f"{label} button (low contrast, small text)")
        )
    return _case(
        "syn_low_contrast_smalltext", "low_contrast", img, regions, "btn_retry",
        theme="muted",
        notes="Small low-contrast text buttons on a grey surface; goal is "
              "Retry. OCR detection headroom.",
        fallback_population=True,
    )


SYNTHETIC_BUILDERS = (
    _syn_icon_only_light,
    _syn_icon_only_dark,
    _syn_canvas_graph,
    _syn_canvas_flow,
    _syn_missing_peers_rows,
    _syn_missing_peers_dial,
    _syn_low_contrast_light,
    _syn_low_contrast_dark,
    _syn_theme_dark,
    _syn_theme_high_contrast,
    lambda: _scaled_layout(0.75, "syn_scaled_075"),
    lambda: _scaled_layout(1.5, "syn_scaled_150"),
    _syn_occlusion_modal,
    _syn_occlusion_toast,
    _syn_animation_spinner,
    _syn_animation_toast_slide,
    _syn_repeated_rows,
    _syn_repeated_icons,
    _syn_virtualized_list,
    _syn_virtualized_grid,
    _syn_stale_navigation,
    _syn_stale_dialog_closed,
    # Corpus v2 fallback_population
    _syn_canvas_word_nodes,
    _syn_canvas_shape_tools,
    _syn_canvas_legend_swatch,
    _syn_icon_grid_two_rows,
    _syn_icon_only_muted,
    _syn_missing_peers_status_rows,
    _syn_missing_peers_dial_cluster,
    _syn_occlusion_banner_toolbar,
    _syn_occlusion_dropdown_overlap,
    _syn_low_contrast_smalltext,
)


def generate_synthetic_cases() -> Dict[str, Case]:
    cases = {}
    for builder in SYNTHETIC_BUILDERS:
        case = builder()
        cases[case["case_id"]] = case
    return cases


# ── Live harvest specs ─────────────────────────────────────────────────────
# Labels were hand-verified against overlay renders of each frame.

HARVEST: List[Dict[str, Any]] = [
    {
        "case_id": "live_agent_home_dark",
        "category": "theme",
        "source_relpath": (
            "results/flake_campaign/navigate_to_each_destination_via_icon_rail/"
            "run-002/scenarios/navigate_to_each_destination_via_icon_rail/"
            "20260807T180859-dd8fd375/evidence/"
            "0000_scenario_navigate_to_each_destination_via_icon_rail_start/screenshot.png"
        ),
        "scale": 1.0,
        "theme": "dark",
        "notes": "Canonical app Agent home (dark), 1800x1100 live capture. "
                 "Goal is the 'Full audit' suggested-action button.",
        "expectation": "hit",
        "goal": "full_audit",
        "regions": [
            region("full_audit", bbox(978, 164, 110, 32), "button",
                   description="'Full audit' suggested action"),
            region("analyze_log", bbox(1103, 164, 132, 32), "button"),
            region("investigate_target", bbox(1251, 164, 179, 32), "button"),
            region("share", bbox(1370, 92, 62, 32), "button"),
            region("chat_submit", bbox(1364, 983, 68, 39), "button"),
            region("composer", bbox(262, 983, 588, 41), "text_edit"),
            region("checks_dropdown", bbox(870, 983, 71, 39), "dropdown"),
            region("scan_profile_dropdown", bbox(965, 976, 273, 53), "dropdown"),
            region("commands", bbox(1256, 983, 87, 39), "button"),
            region("rail_agent", bbox(18, 72, 211, 49), "nav_item"),
            region("rail_investigations", bbox(18, 133, 211, 34), "nav_item"),
            region("rail_policy", bbox(18, 181, 211, 34), "nav_item"),
            region("rail_operations", bbox(18, 232, 211, 34), "nav_item"),
            region("rail_system", bbox(18, 282, 211, 34), "nav_item"),
            region("tab_context", bbox(1473, 87, 78, 28), "tab"),
            region("tab_evidence", bbox(1582, 87, 96, 28), "tab"),
            region("tab_runs", bbox(1708, 87, 55, 28), "tab"),
            region("status_chips", bbox(10, 10, 700, 40), "status",
                   actionable=False, description="summary chip row"),
        ],
    },
    {
        "case_id": "live_schedule_modal",
        "category": "occlusion",
        "source_relpath": (
            "results/flake_campaign/add_schedule_modal/run-002/scenarios/"
            "add_schedule_modal/20260808T170743-9f58248b/evidence/"
            "0002_act_click/screenshot.png"
        ),
        "scale": 1.0,
        "theme": "dark",
        "notes": "Add Schedule modal (dark), live capture, window-cropped. "
                 "Goal is the Save button, partially clipped at the frame edge.",
        "expectation": "hit",
        "goal": "save",
        "regions": [
            region("save", bbox(234, 622, 78, 18), "button",
                   description="Save, clipped by frame bottom"),
            region("cancel", bbox(322, 622, 80, 18), "button",
                   description="Cancel, clipped by frame bottom"),
            region("name_edit", bbox(16, 38, 388, 44), "text_edit"),
            region("intent_dropdown", bbox(22, 118, 110, 30), "dropdown"),
            region("cron_edit", bbox(16, 184, 388, 44), "text_edit"),
            region("role_dropdown", bbox(22, 262, 136, 32), "dropdown"),
            region("output_edit", bbox(16, 332, 388, 46), "text_edit"),
            region("channel_dropdown", bbox(22, 412, 106, 30), "dropdown"),
            region("notify_checkbox", bbox(12, 458, 18, 20), "checkbox"),
            region("enabled_checkbox", bbox(228, 458, 18, 20), "checkbox"),
            region("drift_checkbox", bbox(12, 498, 18, 22), "checkbox"),
            region("remediation_checkbox", bbox(12, 538, 18, 20), "checkbox"),
        ],
    },
]


def harvest_live_cases(corpus_dir: Path, repo_root: Path = REPO_ROOT) -> List[str]:
    """Copy live frames into the corpus. Returns harvested case ids."""
    from .schema import validate_labels

    harvested = []
    for spec in HARVEST:
        src = repo_root / spec["source_relpath"]
        case_dir = corpus_dir / spec["case_id"]
        if not src.is_file():
            print(f"  skip {spec['case_id']}: source evidence absent ({src})", file=sys.stderr)
            continue
        case_dir.mkdir(parents=True, exist_ok=True)
        frame_bytes = src.read_bytes()
        (case_dir / "frame.png").write_bytes(frame_bytes)
        labels = {
            "schema": LABELS_SCHEMA,
            "case_id": spec["case_id"],
            "expectation": spec["expectation"],
            "goal": spec["goal"],
            "regions": spec["regions"],
        }
        validate_labels(labels, spec["case_id"])
        meta = {
            "schema": META_SCHEMA,
            "case_id": spec["case_id"],
            "category": spec["category"],
            "source": {
                "type": "live",
                "evidence_dir": spec["source_relpath"],
                "harvested_utc": "2026-08-09",
            },
            "display_generation": 1,
            "scale": spec["scale"],
            "theme": spec["theme"],
            "notes": spec["notes"],
            "frame_sha256": hashlib.sha256(frame_bytes).hexdigest(),
        }
        (case_dir / "labels.json").write_text(
            json.dumps(labels, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (case_dir / "meta.json").write_text(
            json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        harvested.append(spec["case_id"])
    return harvested


def write_synthetic_cases(corpus_dir: Path) -> List[str]:
    import cv2

    written = []
    for case_id, case in generate_synthetic_cases().items():
        case_dir = corpus_dir / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        ok, png = cv2.imencode(".png", case["frame"])
        if not ok:
            raise RuntimeError(f"{case_id}: png encode failed")
        frame_bytes = png.tobytes()
        (case_dir / "frame.png").write_bytes(frame_bytes)
        meta = dict(case["meta"])
        meta["frame_sha256"] = hashlib.sha256(frame_bytes).hexdigest()
        (case_dir / "labels.json").write_text(
            json.dumps(case["labels"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (case_dir / "meta.json").write_text(
            json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if case["templates"]:
            tdir = case_dir / "templates"
            tdir.mkdir(exist_ok=True)
            for name, img in case["templates"].items():
                cv2.imwrite(str(tdir / f"{name}.png"), img)
        written.append(case_id)
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.visual_benchmark.build_corpus",
        description="(Re)generate the visual benchmark corpus.",
    )
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--no-harvest", action="store_true", help="synthetic only")
    args = parser.parse_args(argv)

    written = write_synthetic_cases(args.corpus)
    print(f"synthetic: wrote {len(written)} cases")
    if not args.no_harvest:
        harvested = harvest_live_cases(args.corpus)
        print(f"live: harvested {len(harvested)} cases: {harvested}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
