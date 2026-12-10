"""Fused semantic scene graph for AI-facing desktop observations.

Accessibility controls and OCR lines describe the same screen differently.
This module normalizes both sources, merges spatial/text duplicates, preserves
node identities across frames, and reports semantic state changes.
"""

from __future__ import annotations

import re
from collections import defaultdict
from difflib import SequenceMatcher
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .backends.visual_policy import ATTACHED_VISUAL_INPUT_CODE
from .platform.display_transform import desktop_to_frame, frame_to_desktop

SCENE_VERSION = 1

# Bbox deltas at or below this many pixels per edge are treated as OCR/layout
# jitter and do not count as changes in diff_scenes.
_BBOX_DIFF_TOLERANCE = 2

# Maximum center distance (px) over which a node may inherit a previous
# identity in the fallback candidate search. Prevents same-label controls
# across the screen from stealing each other's identity.
_MAX_IDENTITY_DISTANCE = 200

_ACTIONABLE_ROLES = {
    "button",
    "check box",
    "checkbox",
    "combo box",
    "combobox",
    "edit",
    "editcontrol",
    "list item",
    "menu item",
    "radio button",
    "spin button",
    "tab item",
    "table",
    "data grid",
    "datagrid",
    "text box",
    "textbox",
    "toggle button",
    "tree item",
    "expander",
}

_STATE_FLAGS = {
    "active",
    "busy",
    "checked",
    "collapsed",
    "editable",
    "enabled",
    "expanded",
    "focusable",
    "focused",
    "invalid",
    "modal",
    "multiselectable",
    "pressed",
    "read_only",
    "selected",
    "sensitive",
    "showing",
    "virtualized",
    "visible",
}


def build_scene_graph(
    tree: Any,
    ocr_lines: Sequence[Dict[str, Any]],
    *,
    image_regions: Optional[Sequence[Dict[str, Any]]] = None,
    screenshot_size: Optional[Dict[str, int]] = None,
    frame_origin: Optional[Dict[str, int]] = None,
    window: Optional[Dict[str, Any]] = None,
    previous: Optional[Dict[str, Any]] = None,
    windows: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build a fused scene graph and retain identities from ``previous``.

    ``windows`` is the session's top-level window inventory (native identity,
    screen geometry, ownership, modality, type, and optional z-order). Native
    identity is bound before retained-id resolution, so a replaced surface at
    the same geometry cannot inherit its predecessor's scene id. Nodes covered
    by a higher owned window are flagged occluded. Tree-less popup inventory
    surfaces are adopted as synthetic popup nodes; untyped X11
    override-redirect surfaces retain the ``x11:popup-<wid>`` form.
    """
    previous_nodes = _scene_nodes(previous)
    identity = _IdentityResolver(previous_nodes, other_window=_read_from_another_window(previous, window))
    controls = _flatten_controls(tree)
    coordinate_window = _coordinate_window(controls, screenshot_size, window)
    nodes: Dict[str, Dict[str, Any]] = {}
    index_to_id: Dict[int, str] = {}
    automation_to_ids: Dict[str, List[str]] = defaultdict(list)

    for index, raw in enumerate(controls):
        bbox, screen_bbox = _control_bbox(
            raw.get("bbox"),
            screenshot_size=screenshot_size,
            frame_origin=frame_origin,
            window=coordinate_window,
        )
        node = _control_node(raw, bbox=bbox, screen_bbox=screen_bbox)
        _prebind_surface_window(node, windows)
        node_id = identity.assign(node, preferred=_preferred_control_id(raw))
        node["id"] = node_id
        nodes[node_id] = node
        index_to_id[index] = node_id
        automation_id = _automation_id(raw.get("automation_id"))
        if automation_id:
            automation_to_ids[automation_id].append(node_id)

    _connect_hierarchy(controls, nodes, index_to_id, automation_to_ids)

    for line in ocr_lines:
        ocr = _ocr_node(line, frame_origin=frame_origin)
        if not ocr.get("text"):
            continue
        match_id = _best_control_match(ocr, nodes)
        if match_id:
            _merge_ocr(nodes[match_id], line)
            continue
        node_id = identity.assign(ocr, preferred=f"ocr:{_slug(ocr['text'])}")
        ocr["id"] = node_id
        nodes[node_id] = ocr

    for region in image_regions or []:
        vision = _vision_node(region, frame_origin=frame_origin)
        if vision is None:
            continue
        match_id = _best_vision_match(vision, nodes)
        if match_id and _vision_can_merge_with_tree(vision, nodes[match_id]):
            node = nodes[match_id]
            if "vision" not in node["sources"]:
                node["sources"].append("vision")
                node["sources"].sort()
            node.setdefault("vision", []).append(dict(region))
            # Duplicate resolution: where a proposal overlaps an
            # AT-SPI control the semantic node wins; the proposal survives as
            # provenance only (never a second candidate).
            proposal = vision.get("proposal")
            if isinstance(proposal, dict):
                node.setdefault("proposals", []).append(dict(proposal))
            node["confidence"] = max(
                _safe_float(node.get("confidence"), 0.0),
                _safe_float(vision.get("confidence"), 0.0),
            )
            if not node.get("visual"):
                node["visual"] = vision.get("visual")
            continue
        preferred = f"vision:{_slug(vision.get('name') or vision.get('visual'))}"
        node_id = identity.assign(vision, preferred=preferred)
        vision["id"] = node_id
        nodes[node_id] = vision

    _adopt_popup_frames(nodes)
    _adopt_geometric_parents(nodes)
    _adopt_orphan_popups(nodes, windows)

    roots = []
    for node in nodes.values():
        parent_id = node.get("parent_id")
        if parent_id and parent_id in nodes:
            if node["id"] not in nodes[parent_id]["children"]:
                nodes[parent_id]["children"].append(node["id"])
        else:
            node["parent_id"] = None
            roots.append(node["id"])

    _associate_headers(nodes)
    _associate_scrollers(nodes)
    _associate_validation(nodes)
    _associate_labels(nodes)
    _associate_tab_labels(nodes)
    _associate_window_metadata(nodes, windows)
    _associate_dialogs(nodes)
    _associate_popups(nodes, windows)
    _associate_occlusion(nodes, windows)

    return {
        "version": SCENE_VERSION,
        "roots": roots,
        "nodes": nodes,
        "summary": _scene_summary(nodes),
        "coordinate_window": coordinate_window,
    }


def build_scene_targets(
    scene: Dict[str, Any],
    screenshot_size: Optional[Dict[str, int]] = None,
    *,
    attached_visual: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Create backward-compatible click targets from fused scene nodes.

    ``attached_visual`` marks an observation of an attached surface. Pixel-only
    targets stay visible (id, label, bbox, kind, sources, proposal) but publish
    no dispatchable selector/suggestion and carry a ``refusal`` row for the
    unavailable route. Semantic tree targets are unchanged: an accessibility
    action is still a supported route on an attachment.
    """
    targets: Dict[str, Dict[str, Any]] = {}
    nodes = _scene_nodes(scene)
    for node_id, node in nodes.items():
        if not _is_target(node):
            continue
        if _label_absorbed_by_ancestor(nodes, node_id):
            continue
        if _framework_internal_target(nodes, node_id):
            continue
        interactive = _is_interactive(node)
        if not interactive and _bbox(node.get("bbox")) is None:
            # A non-interactive node with no location (e.g. a window/frame
            # root) is neither clickable nor orientable — drop it. Interactive
            # bbox-less nodes (virtualized controls) are kept.
            continue
        sources = list(node.get("sources") or [])
        selector: Dict[str, Any] = {}
        _is_tab_with_label = (
            _norm(node.get("role")) == "tab item"
            and node.get("label_text")
            and _looks_like_class_name(str(node.get("name") or ""))
        )
        if "tree" in sources:
            if _is_tab_with_label:
                if node.get("provider_name"):
                    selector["name"] = node["provider_name"]
                selector["role"] = node.get("role") or "tab item"
                parent_id = node.get("parent_id")
                if parent_id and parent_id in nodes:
                    siblings = [
                        cid for cid in nodes[parent_id].get("children", [])
                        if _norm(nodes.get(cid, {}).get("role")) == "tab item"
                    ]
                    if node_id in siblings:
                        selector["index"] = siblings.index(node_id)
            elif node.get("automation_id"):
                selector["automation_id"] = node["automation_id"]
            elif node.get("provider_name"):
                selector["name"] = node["provider_name"]
            if node.get("role") and not _is_tab_with_label:
                selector["role"] = node["role"]
            if "uia_identity" in node:
                selector["uia_identity"] = node["uia_identity"]
            # A semantic id must keep naming the same physical control when
            # several tree nodes expose identical automation/name/role data.
            # Backends use this observed screen-space box as a nearest-geometry
            # tie-breaker; it is not a blind coordinate click.
            target_bbox = node.get("screen_bbox") or node.get("bbox")
            if target_bbox:
                selector["bbox"] = target_bbox
            root_index = node.get("atspi_root_index")
            index_path = node.get("atspi_index_path")
            if isinstance(root_index, int) and isinstance(index_path, list):
                selector["atspi_root_index"] = root_index
                selector["atspi_index_path"] = list(index_path)

        if not selector and "vision" in sources and node.get("visual"):
            selector["visual"] = node["visual"]
            selector["confidence"] = max(
                0.4, min(_safe_float(node.get("confidence"), 0.8) - 0.05, 0.95)
            )

        proposal = node.get("proposal")
        proposal_coords = None
        if (
            not selector
            and "vision" in sources
            and isinstance(proposal, dict)
            and not node.get("visual")
        ):
            # A proposal without a template to re-match (the
            # contours/learned tier) dispatches through its region center.
            # This is the shrunk coordinate fallback: the click is gated on
            # the proposal's generation + frame stamps at dispatch.
            screen = _bbox(node.get("screen_bbox"))
            if screen:
                cx = int(screen["left"] + screen["width"] // 2)
                cy = int(screen["top"] + screen["height"] // 2)
                proposal_coords = [cx, cy]
                selector["coords"] = proposal_coords

        if selector:
            if _is_tab_with_label:
                action = {
                    "type": "click_tab",
                    "value": node["label_text"],
                    "role": node.get("role") or "tab item",
                }
                if "index" in selector:
                    action["index"] = selector["index"]
            else:
                action = {"type": "click", **selector}
                if proposal_coords is not None:
                    # screen_bbox center is screen-absolute; the executor's
                    # coords default to window-relative, so pin the space.
                    action["relative"] = False
                    gen = proposal.get("display_generation")
                    if isinstance(gen, int) and not isinstance(gen, bool):
                        action["display_generation"] = gen
            if "tree" in sources:
                kind = "tree"
            elif proposal_coords is not None:
                kind = "vision_proposal"
            else:
                kind = "vision_template"
        else:
            if isinstance(node.get("proposal"), dict):
                # Proposal-backed nodes without screen coordinates or a
                # template are not candidates at all — a click_text fallback
                # against a synthetic label ("contours region") can never
                # match and would only feed tier-3 noise.
                continue
            text = str(node.get("text") or node.get("name") or "").strip()
            if not text:
                continue
            confidence = _safe_float(node.get("confidence"), 0.5)
            action = {
                "type": "click_text",
                "text": text,
                "ocr_confidence": max(0.4, min(confidence - 0.05, 0.95)),
                "region": _padded_region(
                    node.get("screen_bbox") or node.get("bbox"), None, 36,
                ),
            }
            kind = "ocr_text"

        refusal_row = None
        if attached_visual and "tree" not in sources and kind in {
            "vision_proposal", "vision_template", "ocr_text",
        }:
            # The observation stays truthful and complete, but an attached
            # surface has no enforceable recipient for the point this target
            # would convert its pixels into. Publish no dispatchable address
            # and say why, instead of offering a raw click the act admission
            # must refuse anyway.
            selector = {}
            action = {}
            refusal_row = {
                "code": ATTACHED_VISUAL_INPUT_CODE,
                "path": "request.action.target",
                "route": {
                    "vision_proposal": "scene_vision_proposal",
                    "vision_template": "scene_vision_template",
                    "ocr_text": "scene_ocr_target",
                }[kind],
                "message": (
                    "pixel-only target on an attached window: visual/OCR "
                    "dispatch cannot bind the matched point to the window as "
                    "the event recipient; use an accessibility action or "
                    "observe read-only"
                ),
            }

        targets[node_id] = {
            "id": node_id,
            "kind": kind,
            "label": (
                node.get("label_text")
                if _is_tab_with_label
                else node.get("name")
            )
            or node.get("text")
            or node.get("label_text")
            or node_id,
            "role": node.get("role") or "",
            "text": node.get("text") or "",
            "bbox": node.get("bbox"),
            "screen_bbox": node.get("screen_bbox"),
            "confidence": node.get("confidence"),
            "sources": sources,
            "state": node.get("state") or {},
            "parent_id": node.get("parent_id"),
            "path": [entry["label"] for entry in ancestor_path(scene, node_id)],
            "children": list(node.get("children") or []),
            "capabilities": node_capabilities(node),
            "interactive": interactive,
            "selector": selector,
            "suggested_action": action,
            **({"refusal": refusal_row} if refusal_row is not None else {}),
        }
        if isinstance(proposal, dict):
            # Full proposal provenance (provider, confidence, frame hash,
            # generation) so dispatch can gate on the stamps and receipts can
            # name them.
            targets[node_id]["proposal"] = dict(proposal)
    return targets


def diff_scenes(
    previous: Optional[Dict[str, Any]],
    current: Dict[str, Any],
) -> Dict[str, Any]:
    """Return added/removed/changed nodes and focus transitions."""
    before = _scene_nodes(previous)
    after = _scene_nodes(current)
    added = [node_id for node_id in after if node_id not in before]
    removed = [node_id for node_id in before if node_id not in after]
    changed: Dict[str, Dict[str, Any]] = {}
    fields = (
        "name",
        "role",
        "text",
        "value",
        "bbox",
        "state",
        "parent_id",
        "children",
        "sources",
        "screen_bbox",
        "scroll_parent",
        "labeled_by",
        "label_text",
        "validation",
        "validation_of",
        "validates",
        "heads",
        "occluded_by",
        "window_id",
        "transient_for",
        "z_order",
        "dialog",
        "popup",
    )
    for node_id in sorted(after.keys() & before.keys()):
        node_changes = {}
        for field in fields:
            old = before[node_id].get(field)
            new = after[node_id].get(field)
            if field in {"bbox", "screen_bbox"}:
                if _bbox_meaningfully_changed(old, new):
                    node_changes[field] = {"before": old, "after": new}
            elif old != new:
                node_changes[field] = {"before": old, "after": new}
        if node_changes:
            changed[node_id] = node_changes

    focused_before = _focused_ids(before)
    focused_after = _focused_ids(after)
    return {
        "initial": previous is None,
        "added": added,
        "removed": removed,
        "changed": changed,
        "focus": {
            "before": focused_before,
            "after": focused_after,
            "changed": focused_before != focused_after,
        },
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "total": len(after),
        },
    }


def _is_opaque_token(value: str) -> bool:
    """True for an identifier that carries no readable meaning.

    GTK publishes bare ordinals as accessible ids, and a portal file chooser
    gives the same one to several controls at once: three distinct ``edit``
    nodes in a live Save dialog all reported ``56``. Presented as a label, that reads like
    text an agent could look for on screen, and three different controls
    read identically. Windows automation ids are meaningful strings and
    stay usable.
    """
    return value.isdigit()


def _has_readable_text(node: Dict[str, Any]) -> bool:
    """True when the node carries text a person could read on screen."""
    return any(
        str(node.get(key) or "").strip()
        for key in ("name", "text", "label_text")
    )


def node_label(node: Dict[str, Any]) -> str:
    """Best human-facing label for a scene node.

    Only text a person could read off the screen counts. The truthful
    identity of an unlabelled control stays in its own fields
    (``automation_id`` in ``observed``), where it is not mistaken for a
    caption, and queries still match it there.
    """
    for key in ("name", "text", "label_text"):
        value = str(node.get(key) or "").strip()
        if value:
            return value
    automation_id = str(node.get("automation_id") or "").strip()
    if automation_id and not _is_opaque_token(automation_id):
        return automation_id
    return str(node.get("role") or "").strip()


_TEXT_EFFECT_FIELDS = ("name", "text", "value")
_STATE_EFFECT_CAP = 15
_REGION_EFFECT_CAP = 6
_EFFECT_TEXT_LIMIT = 80
#: The text changes an unmet text clause names.
_TEXT_ACCOUNT_CAP = 4


def _clip_effect_text(value: Any, limit: int = _EFFECT_TEXT_LIMIT) -> Any:
    """Truncate long strings so effect entries stay compact."""
    if isinstance(value, str) and len(value) > limit:
        return value[: limit - 3] + "..."
    return value


def _clipped(text: str) -> bool:
    """Whether an effect entry's text was cut at its limit, hiding the rest."""
    return len(text) == _EFFECT_TEXT_LIMIT and text.endswith("...")


def _merge_regions(boxes: List[Dict[str, int]]) -> List[Dict[str, int]]:
    """Union overlapping bboxes; result sorted by area, largest first."""
    merged = [dict(box) for box in boxes]
    changed = True
    while changed:
        changed = False
        for i in range(len(merged)):
            for j in range(i + 1, len(merged)):
                a, b = merged[i], merged[j]
                left = max(a["left"], b["left"])
                top = max(a["top"], b["top"])
                right = min(a["right"], b["right"])
                bottom = min(a["bottom"], b["bottom"])
                if right > left and bottom > top:
                    merged[i] = _make_bbox(
                        min(a["left"], b["left"]),
                        min(a["top"], b["top"]),
                        max(a["right"], b["right"]) - min(a["left"], b["left"]),
                        max(a["bottom"], b["bottom"]) - min(a["top"], b["top"]),
                    )
                    del merged[j]
                    changed = True
                    break
            if changed:
                break
    merged.sort(key=lambda r: r["width"] * r["height"], reverse=True)
    return merged


def _window_effect_entry(node: Dict[str, Any], node_id: str) -> Dict[str, Any]:
    """``windows_opened``/``windows_closed`` bucket entry.

    Dialog facts ride along sparsely: a window whose scene node carries a
    ``dialog`` descriptor adds purpose, button labels, and message.
    """
    entry: Dict[str, Any] = {"id": node_id, "title": node_label(node)}
    if node.get("window_id") is not None:
        entry["window_id"] = node.get("window_id")
    if node.get("transient_for") is not None:
        entry["transient_for"] = node.get("transient_for")
    if (node.get("state") or {}).get("modal"):
        entry["modal"] = True
    descriptor = node.get("dialog")
    if isinstance(descriptor, dict):
        entry["purpose"] = descriptor.get("purpose")
        entry["buttons"] = [
            str(button.get("label") or "")
            for button in descriptor.get("buttons") or []
        ]
        entry["message"] = descriptor.get("message")
    return entry


def _popup_effect_entry(node: Dict[str, Any], node_id: str) -> Dict[str, Any]:
    """``popups_opened``/``popups_closed`` bucket entry.

    ``items`` rides along sparsely: menus and dropdowns carry their entry
    labels, tooltips and flyouts do not.
    """
    descriptor = node.get("popup") or {}
    entry: Dict[str, Any] = {
        "id": node_id,
        "type": descriptor.get("type"),
        "label": node_label(node),
        "anchor_node": descriptor.get("anchor_node"),
    }
    if node.get("window_id") is not None:
        entry["window_id"] = node.get("window_id")
    if descriptor.get("owner_window") is not None:
        entry["owner_window"] = descriptor.get("owner_window")
    if descriptor.get("items"):
        entry["items"] = list(descriptor.get("items") or [])
    return entry


def scene_content(scene: Optional[Dict[str, Any]]) -> Dict[Tuple[str, str, str, str], int]:
    """What a scene shows a reader, counted: each shown control's role,
    name, text and value. Where a control sits, what has the focus and how
    the scene numbers its nodes are not content; two reads of a window at
    rest are equal here though their node ids differ."""
    content: Dict[Tuple[str, str, str, str], int] = defaultdict(int)
    for node in _scene_nodes(scene).values():
        if (node.get("state") or {}).get("hidden") is True:
            continue
        shown = tuple(str(node.get(key) or "").strip() for key in ("name", "text", "value"))
        if any(shown):
            content[(_norm(node.get("role")), *shown)] += 1
    return dict(content)


def appeared_nodes(
    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The named controls ``after`` shows that ``before`` did not, the items
    of its lists and grids first, then in reading order.

    Compared by role and name, not by node id: ids are numbered within a
    scene, and a row that was there before must not read as new because the
    rows above it changed. What only lays the window out is left out, and a
    control read along two paths is counted once.
    """
    held: Dict[Tuple[str, str], int] = defaultdict(int)
    for node in _scene_nodes(before).values():
        name = str(node.get("name") or "").strip()
        if name:
            held[(_norm(node.get("role")), name)] += 1
    rows: List[Tuple[int, int, int, str, Dict[str, Any]]] = []
    seen_objects: set = set()
    for node_id, node in _scene_nodes(after).items():
        name = str(node.get("name") or "").strip()
        rank = _held_rank(node) if name else 0
        if not rank or (node.get("state") or {}).get("hidden") is True:
            continue
        identity = _native_object(node)
        if identity is not None:
            if identity in seen_objects:
                continue
            seen_objects.add(identity)
        key = (_norm(node.get("role")), name)
        if held[key] > 0:
            held[key] -= 1
            continue
        box = node.get("bbox") if isinstance(node.get("bbox"), dict) else {}
        rows.append((-rank, _safe_int(box.get("top"), 0), _safe_int(box.get("left"), 0), node_id, node))
    rows.sort(key=lambda row: row[:4])
    return [row[4] for row in rows]


def summarize_effects(
    previous: Optional[Dict[str, Any]],
    current: Dict[str, Any],
    *,
    cap: int = 10,
) -> Dict[str, Any]:
    """Distill a scene transition into the observable effects of one action.

    Projects ``diff_scenes(previous, current)`` into semantic buckets an
    agent can check against its expectations: focus moves, windows opened
    or closed, popups opened or closed, controls added or removed, text
    and per-flag state transitions, and the screen regions that changed. Buckets are capped
    (``cap`` entries, 15 state flags, 6 regions) with deterministic
    ordering; ``counts`` always reports uncapped totals so truncation is
    visible. With ``previous=None`` the result is ``{"initial": True}``
    with empty buckets — a first observation would otherwise flood them.
    """
    effects: Dict[str, Any] = {
        "initial": previous is None,
        "focus": {"before": [], "after": [], "changed": False},
        "windows_opened": [],
        "windows_closed": [],
        "popups_opened": [],
        "popups_closed": [],
        "controls_added": [],
        "controls_removed": [],
        "text_added": [],
        "text_removed": [],
        "text_changed": [],
        "states_changed": {},
        "changed_regions": [],
        "counts": {
            "windows_opened": 0,
            "windows_closed": 0,
            "popups_opened": 0,
            "popups_closed": 0,
            "controls_added": 0,
            "controls_removed": 0,
            "text_added": 0,
            "text_removed": 0,
            "text_changed": 0,
            "states_changed": 0,
        },
    }
    if previous is None:
        return effects

    diff = diff_scenes(previous, current)
    after = _scene_nodes(current)
    counts = effects["counts"]

    def _is_window(node_id: str) -> bool:
        node = after.get(node_id) or _scene_nodes(previous).get(node_id) or {}
        return _norm(node.get("role")) in _WINDOW_NODE_ROLES

    opened = [nid for nid in sorted(diff["added"]) if _is_window(nid)]
    closed = [nid for nid in sorted(diff["removed"]) if _is_window(nid)]
    counts["windows_opened"] = len(opened)
    counts["windows_closed"] = len(closed)
    effects["windows_opened"] = [
        _window_effect_entry(after.get(nid) or {}, nid) for nid in opened[:cap]
    ]
    effects["windows_closed"] = [
        _window_effect_entry(_scene_nodes(previous).get(nid) or {}, nid)
        for nid in closed[:cap]
    ]

    before = _scene_nodes(previous)

    def _popup_of(nodes: Dict[str, Any], node_id: str) -> bool:
        return isinstance((nodes.get(node_id) or {}).get("popup"), dict)

    # A popup is opened when a popup node exists now and did not before,
    # by identity rather than id: label-derived ids are reused across node
    # kinds when a scene re-layouts (the Main
    # Menu popover took ``tree:main-menu:3`` from a sidebar header button
    # that left the scene in the same re-layout, so an id-only diff said
    # nothing opened while the observation listed the flyout).
    popups_opened = sorted(
        nid for nid in after if _popup_of(after, nid) and not _popup_of(before, nid)
    )
    popups_closed = sorted(
        nid for nid in before if _popup_of(before, nid) and not _popup_of(after, nid)
    )
    counts["popups_opened"] = len(popups_opened)
    counts["popups_closed"] = len(popups_closed)
    effects["popups_opened"] = [
        _popup_effect_entry(after.get(nid) or {}, nid)
        for nid in popups_opened[:cap]
    ]
    effects["popups_closed"] = [
        _popup_effect_entry(before.get(nid) or {}, nid)
        for nid in popups_closed[:cap]
    ]

    added_controls = [
        nid
        for nid in sorted(diff["added"])
        if not _is_window(nid) and not (_popup_of(after, nid) or _popup_of(before, nid))
    ]
    removed_controls = [
        nid
        for nid in sorted(diff["removed"])
        if not _is_window(nid) and not (_popup_of(after, nid) or _popup_of(before, nid))
    ]
    counts["controls_added"] = len(added_controls)
    counts["controls_removed"] = len(removed_controls)
    ranked = sorted(
        added_controls,
        key=lambda nid: (
            0
            if (after.get(nid) or {}).get("automation_id")
            or (after.get(nid) or {}).get("name")
            else 1,
            nid,
        ),
    )
    effects["controls_added"] = [
        {
            "id": nid,
            "role": (after.get(nid) or {}).get("role"),
            "label": node_label(after.get(nid) or {}),
        }
        for nid in ranked[:cap]
    ]
    effects["controls_removed"] = removed_controls[:cap]

    def _effect_text(node: Dict[str, Any]) -> str:
        for field in ("text", "name", "value", "label_text", "automation_id"):
            value = str(node.get(field) or "").strip()
            if value:
                return value
        return ""

    def _text_entry(node_id: str, node: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": node_id,
            "text": _clip_effect_text(_effect_text(node)),
            "role": node.get("role"),
        }

    text_added = [
        _text_entry(node_id, after[node_id])
        for node_id in added_controls
        if _effect_text(after.get(node_id) or {})
    ]
    before_nodes = _scene_nodes(previous)
    text_removed = [
        _text_entry(node_id, before_nodes[node_id])
        for node_id in removed_controls
        if _effect_text(before_nodes.get(node_id) or {})
    ]
    counts["text_added"] = len(text_added)
    counts["text_removed"] = len(text_removed)
    effects["text_added"] = text_added[:cap]
    effects["text_removed"] = text_removed[:cap]

    text_entries: List[Dict[str, Any]] = []
    state_entries: Dict[str, List[Any]] = {}
    for nid in sorted(diff["changed"]):
        changes = diff["changed"][nid]
        for field in _TEXT_EFFECT_FIELDS:
            if field in changes:
                text_entries.append(
                    {
                        "id": nid,
                        "field": field,
                        "before": _clip_effect_text(changes[field]["before"]),
                        "after": _clip_effect_text(changes[field]["after"]),
                    }
                )
        state_change = changes.get("state")
        if state_change:
            old_state = state_change.get("before") or {}
            new_state = state_change.get("after") or {}
            for flag in sorted(set(old_state) | set(new_state)):
                old, new = old_state.get(flag), new_state.get(flag)
                if old != new:
                    state_entries[f"{nid}.{flag}"] = [old, new]
    counts["text_changed"] = len(text_entries)
    counts["states_changed"] = len(state_entries)
    effects["text_changed"] = text_entries[:cap]
    # Keep the ordinary display compact while allowing the session's
    # scene-sized expectation projection to inspect every relevant transition.
    effects["states_changed"] = dict(
        list(state_entries.items())[: max(_STATE_EFFECT_CAP, cap)]
    )

    boxes = []
    for node_id in sorted(set(diff["added"]) | set(diff["changed"])):
        after_box = _bbox((after.get(node_id) or {}).get("bbox"))
        if after_box:
            boxes.append(after_box)
    # A removal or move changes both the old and new screen rectangles.
    for node_id in sorted(set(diff["removed"]) | set(diff["changed"])):
        before_box = _bbox((before_nodes.get(node_id) or {}).get("bbox"))
        if before_box:
            boxes.append(before_box)
    effects["focus"] = diff["focus"]
    effects["changed_regions"] = [
        {
            "left": r["left"],
            "top": r["top"],
            "right": r["right"],
            "bottom": r["bottom"],
        }
        for r in _merge_regions(boxes)[:_REGION_EFFECT_CAP]
    ]
    return effects


def with_window_closed(
    effects: Dict[str, Any],
    scene: Optional[Dict[str, Any]],
    window_id: Any,
) -> Dict[str, Any]:
    """``effects`` with native window ``window_id``, proven closed, in
    ``windows_closed``.

    The observation after an action that closed the window the session is
    bound to is refused, the window being gone, so the scenes compared are
    the same and their difference lists nothing closed: FeatherPad runs
    bound to the Save dialog pressed Save with ``expect: {window_closed:
    "Save as..."}``, the dialog closed and the file was saved, and the reply
    said error. The entry is the window node of ``scene`` (the scene before
    the action) that carries ``window_id``, or else the window the scene was
    read from, when that is the one.
    """
    nodes = _scene_nodes(scene)
    entries = [
        _window_effect_entry(node, node_id)
        for node_id, node in sorted(nodes.items())
        if _norm(node.get("role")) in _WINDOW_NODE_ROLES
        and node.get("window_id") is not None
        and str(node.get("window_id")) == str(window_id)
    ]
    observed = (scene or {}).get("coordinate_window")
    if not entries and isinstance(observed, dict) and str(observed.get("window_id")) == str(window_id):
        entries = [{
            "id": f"window:{window_id}",
            "title": str(observed.get("title") or ""),
            "window_id": observed.get("window_id"),
        }]
    known = {entry.get("id") for entry in effects.get("windows_closed") or ()}
    entries = [entry for entry in entries if entry["id"] not in known]
    if not entries:
        return effects
    counts = dict(effects.get("counts") or {})
    counts["windows_closed"] = int(counts.get("windows_closed") or 0) + len(entries)
    return {
        **effects,
        "windows_closed": list(effects.get("windows_closed") or ()) + entries,
        "counts": counts,
    }


def _expect_match(needle: Any, *candidates: Any) -> bool:
    """Case-insensitive substring match of ``needle`` against candidates."""
    text = str(needle or "").strip().lower()
    if not text:
        return False
    return any(text in str(candidate or "").lower() for candidate in candidates)


def _shown(node: Optional[Dict[str, Any]]) -> bool:
    """A control shown nowhere (``hidden``) neither shows text nor hides it."""
    return not ((node or {}).get("state") or {}).get("hidden")


def _holds_text(node: Dict[str, Any], wanted: Any) -> bool:
    return _shown(node) and _expect_match(
        wanted, *(node.get(field) for field in _TEXT_EFFECT_FIELDS)
    )


def _text_changes(
    effects: Dict[str, Any],
    before_nodes: Dict[str, Dict[str, Any]],
    after_nodes: Dict[str, Dict[str, Any]],
) -> List[Tuple[str, str, str, bool]]:
    """Each change of a control's own text as ``(id, before, after, whole)``.

    Read whole from the two scenes when both are at hand. Otherwise read
    from the effect entries, whose text is clipped: ``whole`` is False
    there, and a clipped side proves no text absent.
    """
    if before_nodes and after_nodes:
        return [
            (node_id, str(old.get(field) or ""), str(new.get(field) or ""), True)
            for node_id, new in after_nodes.items()
            if (old := before_nodes.get(node_id)) is not None
            for field in _TEXT_EFFECT_FIELDS
            if str(old.get(field) or "") != str(new.get(field) or "")
        ]
    return [
        (
            str(entry.get("id")),
            str(entry.get("before") or ""),
            str(entry.get("after") or ""),
            False,
        )
        for entry in effects.get("text_changed") or []
    ]


def _text_gained(wanted: Any, then: str, now: str, whole: bool) -> bool:
    """Whether ``wanted`` is in ``now`` and provably was not in ``then``."""
    return (
        _expect_match(wanted, now)
        and not _expect_match(wanted, then)
        and (whole or not _clipped(then))
    )


def _text_moved(then: str, now: str, whole: bool) -> bool:
    """Whether ``now`` holds text ``then`` did not, or a clip hides whether."""
    return bool(now.strip()) and (now not in then or (not whole and _clipped(then)))


def _text_account(
    changes: Sequence[Tuple[str, str, str, bool]],
) -> List[Dict[str, Any]]:
    """The text changes an unmet text clause names, as ``{id, from, to}``."""
    account: List[Dict[str, Any]] = []
    for node_id, old, new, _whole in changes:
        row = {"id": node_id, "from": _clip_effect_text(old), "to": _clip_effect_text(new)}
        if row not in account:
            account.append(row)
        if len(account) == _TEXT_ACCOUNT_CAP:
            break
    return account


def _state_flag_by_identity(
    before_scene: Optional[Dict[str, Any]],
    after_scene: Optional[Dict[str, Any]],
    flag_key: str,
) -> Any:
    """Read ``flag`` from the after-scene node matching a before-scene id.

    ``flag_key`` is ``"node_id.flag"``. When the id disappeared in a tree
    rebuild, identity (name+role, nearest bbox to the original) locates the
    logical successor. Returns the flag value, or None when unresolved.
    """
    if not before_scene or not after_scene or "." not in flag_key:
        return None
    node_id, _, flag = flag_key.rpartition(".")
    if not node_id or not flag:
        return None
    before_nodes = before_scene.get("nodes") or {}
    after_nodes = after_scene.get("nodes") or {}
    origin = before_nodes.get(node_id) or {}
    name = str(origin.get("name") or "").strip()
    role = str(origin.get("role") or "").strip()
    if not name:
        return None
    candidates = [
        node
        for node in after_nodes.values()
        if str(node.get("name") or "").strip() == name
        and (not role or str(node.get("role") or "").strip() == role)
    ]
    if not candidates:
        return None
    if len(candidates) > 1:
        origin_box = _bbox(origin.get("bbox"))
        if origin_box:
            ox = (origin_box["left"] + origin_box["right"]) / 2
            oy = (origin_box["top"] + origin_box["bottom"]) / 2

            def _distance(node: Dict[str, Any]) -> float:
                box = _bbox(node.get("bbox"))
                if not box:
                    return float("inf")
                cx = (box["left"] + box["right"]) / 2
                cy = (box["top"] + box["bottom"]) / 2
                return (cx - ox) ** 2 + (cy - oy) ** 2

            candidates.sort(key=_distance)
    return (candidates[0].get("state") or {}).get(flag)


def check_expectations(
    effects: Optional[Dict[str, Any]], expect: Dict[str, Any],
    *,
    before_scene: Optional[Dict[str, Any]] = None,
    after_scene: Optional[Dict[str, Any]] = None,
    external_dialogs_opened: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Check an ``expect`` block against an action's effects summary.

    ``expect`` mirrors the :func:`summarize_effects` buckets: ``focus`` (a
    node id expected in ``focus.after``), ``window_opened`` /
    ``window_closed`` (a window id or title substring, or a mapping whose
    ``title`` clause, when given, must hold for one window), ``dialog_opened``
    (a substring matched against opened windows' id, title, and purpose —
    or a mapping of ``purpose`` / ``title`` / ``button`` clauses that must
    all hold for one opened window), ``popup_opened`` / ``popup_closed``
    (a substring matched against the popup's id, label, and type — or a
    mapping of ``type`` / ``label`` / ``anchor`` clauses that must all
    hold for one popup), ``control_added`` /
    ``control_removed`` (a control id or label substring), ``text_added`` /
    ``text_removed`` (a text or id substring that a shown control holds
    after the action and did not hold before, or the reverse: a control
    added or removed, a control whose own text changed, or, with both
    scenes, text no shown control held on the other side - KCalc names its
    controls by their text, so their ids move with it; a ``hidden`` control
    neither shows text nor hides it, and an unmet row names under
    ``changed`` the text changes it saw), and ``state`` (a mapping of
    ``"node_id.flag"`` to the expected after-value). Matching is
    case-insensitive substring matching everywhere. A clause whose value is
    ``null`` names nothing, so it expects nothing of its kind: it holds when
    its bucket is empty (``dialog_opened: null`` - no dialog opened). A
    window, dialog or popup clause whose mapping is empty (``{}``) expects
    one of its kind, whichever it is - what models meant by
    ``window_closed: null`` after Ctrl+W - and an empty text clause expects
    some text on its side, whatever it reads, as models meant by
    ``text_added: null`` after a KCalc key press. An unmet ``window_opened``
    row names, under ``dialogs_opened``, the dialogs other windows opened,
    which ``dialog_opened`` reads and it does not. Unknown keys, ``state``
    keys that are not ``node_id.flag``, and a text clause's mapping that is
    not empty are vocabulary the tool cannot evaluate: they are reported as
    ``met: None`` rows carrying ``unsupported: True`` and a ``reason``
    naming the supported form, and they make the verdict inconclusive
    rather than unmet (an invented ``state: chooser_view`` clause would
    otherwise score an applied action as a failure).

    Returns ``{"expectations_met": bool | None, "results": [...]}`` where
    each result is ``{"expectation", "met", "actual"}``;
    ``expectations_met`` is the AND of the evaluable results, or None
    when any clause could not be evaluated (a typo never passes as
    verified). When ``effects`` is None (observation disabled or no prior
    scene) the verdict is inconclusive with an explanatory ``note``.
    """
    if effects is None:
        return {
            "expectations_met": None,
            "results": [],
            "note": (
                "no effects computed "
                "(observe disabled or no prior scene)"
            ),
        }

    results: List[Dict[str, Any]] = []

    def _record(expectation: str, met: Optional[bool], actual: Any, **extra: Any) -> None:
        results.append(
            {"expectation": expectation, "met": met, "actual": actual, **extra}
        )

    def _unsupported(expectation: str, reason: str) -> None:
        _record(expectation, None, None, unsupported=True, reason=reason)

    def _none_expected(key: str, entries: Any) -> None:
        # Matched as a substring, null names nothing and could never hold: a
        # Mousepad save whose model added `dialog_opened: null` to say "no
        # further dialog" answered error with the copy written.
        _record(f"{key}: null", not entries, entries)

    focus_after = (effects.get("focus") or {}).get("after") or []
    if "focus" in expect:
        wanted = expect.get("focus")
        _record(
            f"focus: {wanted}",
            any(_expect_match(wanted, nid) for nid in focus_after),
            focus_after,
        )

    for key, bucket in (
        ("window_opened", "windows_opened"),
        ("window_closed", "windows_closed"),
    ):
        if key not in expect:
            continue
        wanted = expect.get(key)
        entries = effects.get(bucket) or []
        if wanted is None:
            _none_expected(key, entries)
            continue
        if isinstance(wanted, dict):
            title = wanted.get("title")
            met = any(
                title is None or _expect_match(title, entry.get("id"), entry.get("title"))
                for entry in entries
            )
        else:
            met = any(
                _expect_match(wanted, entry.get("id"), entry.get("title"))
                for entry in entries
            )
        # Judged inside the attached window's observation: a picker
        # closing is seen here, a new toplevel it opened is not. Say where to look instead of reading
        # as a failed action.
        scope = (
            {"scope": "attached_window",
             "reason": f"{bucket} is judged inside the attached window's observation; "
                       "a new or closed toplevel is reported by `windows`"}
            if not met and not entries else {}
        )
        # Mousepad's Save As is a window of its own, listed with the dialogs
        # other windows opened: `window_opened: "Save"` answered error while
        # the reply named only the chooser inside it.
        elsewhere = [
            str(dialog.get("title") or dialog.get("id"))
            for dialog in external_dialogs_opened or []
            if isinstance(dialog, dict) and (dialog.get("title") or dialog.get("id"))
        ] if key == "window_opened" and not met else []
        _record(f"{key}: {wanted}", met, entries, **scope,
                **({"dialogs_opened": elsewhere} if elsewhere else {}))

    if "dialog_opened" in expect and expect.get("dialog_opened") is None:
        _none_expected(
            "dialog_opened",
            (effects.get("windows_opened") or []) + list(external_dialogs_opened or []),
        )
    elif "dialog_opened" in expect:
        wanted = expect.get("dialog_opened")
        # A dialog another process opened (a portal file chooser) is not in
        # the attached window's effects; the caller lists it separately.
        entries = (effects.get("windows_opened") or []) + list(external_dialogs_opened or [])
        if isinstance(wanted, dict):
            purpose = wanted.get("purpose")
            title = wanted.get("title")
            button = wanted.get("button")

            def _dialog_entry_matches(entry: Dict[str, Any]) -> bool:
                if purpose is not None and not _expect_match(
                    purpose, entry.get("purpose")
                ):
                    return False
                if title is not None and not _expect_match(
                    title, entry.get("title")
                ):
                    return False
                if button is not None and not any(
                    _expect_match(button, label)
                    for label in entry.get("buttons") or []
                ):
                    return False
                return True

            met = any(_dialog_entry_matches(entry) for entry in entries)
        else:
            met = any(
                _expect_match(
                    wanted,
                    entry.get("id"),
                    entry.get("title"),
                    entry.get("purpose"),
                )
                for entry in entries
            )
        _record(f"dialog_opened: {wanted}", met, entries)

    for key, bucket in (
        ("popup_opened", "popups_opened"),
        ("popup_closed", "popups_closed"),
    ):
        if key not in expect:
            continue
        wanted = expect.get(key)
        entries = effects.get(bucket) or []
        if key == "popup_closed":
            # A dialog is a window, not a popup, but naming the dialog an
            # action dismissed means that close: models bound to "Save a
            # File" pressed Save with `popup_closed: "Save a File"`, the
            # dialog closed (the registry proved it gone), and the reply
            # said error while `window_closed` for the same close said met.
            # A typed clause ({"type": "menu"}) still never matches a window.
            entries = list(entries) + [
                {"id": window.get("id"), "label": window.get("title"), "type": "window"}
                for window in effects.get("windows_closed") or []
            ]
        if wanted is None:
            _none_expected(key, entries)
            continue
        if isinstance(wanted, dict):
            popup_type = wanted.get("type")
            label = wanted.get("label")
            anchor = wanted.get("anchor")

            def _popup_entry_matches(entry: Dict[str, Any]) -> bool:
                if popup_type is not None and not _expect_match(
                    popup_type, entry.get("type")
                ):
                    return False
                if label is not None and not _expect_match(
                    label, entry.get("label"), entry.get("id")
                ):
                    return False
                if anchor is not None and not _expect_match(
                    anchor, entry.get("anchor_node")
                ):
                    return False
                return True

            met = any(_popup_entry_matches(entry) for entry in entries)
        else:
            met = any(
                _expect_match(
                    wanted,
                    entry.get("id"),
                    entry.get("label"),
                    entry.get("type"),
                )
                for entry in entries
            )
        _record(f"{key}: {wanted}", met, entries)

    if "control_added" in expect and expect.get("control_added") is None:
        _none_expected(
            "control_added", [entry.get("id") for entry in effects.get("controls_added") or []]
        )
    elif "control_added" in expect:
        wanted = expect.get("control_added")
        entries = effects.get("controls_added") or []
        _record(
            f"control_added: {wanted}",
            any(
                _expect_match(wanted, entry.get("id"), entry.get("label"))
                for entry in entries
            ),
            [entry.get("id") for entry in entries],
        )

    if "control_removed" in expect and expect.get("control_removed") is None:
        _none_expected("control_removed", effects.get("controls_removed") or [])
    elif "control_removed" in expect:
        wanted = expect.get("control_removed")
        removed = effects.get("controls_removed") or []
        before_nodes = (
            before_scene.get("nodes")
            if isinstance(before_scene, dict)
            and isinstance(before_scene.get("nodes"), dict)
            else {}
        )
        after_nodes = (
            after_scene.get("nodes")
            if isinstance(after_scene, dict)
            and isinstance(after_scene.get("nodes"), dict)
            else {}
        )

        def _removed_control_matches(node_id: Any) -> bool:
            node = before_nodes.get(str(node_id)) or {}
            return _expect_match(
                wanted,
                node_id,
                node.get("name"),
                node.get("label"),
                node.get("text"),
            )

        matching_before_ids = [
            str(node_id)
            for node_id, node in before_nodes.items()
            if _expect_match(
                wanted,
                node_id,
                node.get("name"),
                node.get("label"),
                node.get("text"),
            )
        ]
        matching_after_exists = any(
            _expect_match(
                wanted,
                node_id,
                node.get("name"),
                node.get("label"),
                node.get("text"),
            )
            for node_id, node in after_nodes.items()
        )
        semantic_removal_proved = (
            bool(matching_before_ids)
            and isinstance(after_scene, dict)
            and not matching_after_exists
        )

        _record(
            f"control_removed: {wanted}",
            semantic_removal_proved
            or any(_removed_control_matches(node_id) for node_id in removed),
            removed,
        )

    text_clauses = [key for key in ("text_added", "text_removed") if key in expect]
    if text_clauses:
        text_before = _scene_nodes(before_scene)
        text_after = _scene_nodes(after_scene)
        changes = _text_changes(effects, text_before, text_after)
    for key in text_clauses:
        # Text a shown control holds on the clause's side of the action and
        # not on the other: after and not before for text_added, the reverse
        # for text_removed. Its control appeared or vanished, or its own
        # text changed (Mousepad's title dropping the `*` of unsaved
        # changes), or no shown control held it on the other side: KCalc
        # names its controls by their text, so after Return its hidden
        # history edit took the input line's id.
        adding = key == "text_added"
        side, other = (text_after, text_before) if adding else (text_before, text_after)
        entries = [
            entry
            for entry in effects.get(key) or []
            if _shown(side.get(str(entry.get("id"))))
        ]
        shown_changes = [change for change in changes if _shown(side.get(change[0]))]
        wanted = expect.get(key)
        if isinstance(wanted, dict) and wanted:
            _unsupported(
                f"{key}: {wanted}",
                f"{key} takes the text to find, {{}} for some text, or null for none",
            )
            continue
        if wanted is None or wanted == {}:
            # null expects no text on the clause's side and {} expects some,
            # whatever it reads.
            moved = [
                (node_id, old, new, whole)
                for node_id, old, new, whole in shown_changes
                if _text_moved(*((old, new) if adding else (new, old)), whole)
            ]
            some = bool(entries) or bool(moved)
            _record(
                f"{key}: {'null' if wanted is None else '{}'}",
                not some if wanted is None else some,
                entries,
                **({"changed": _text_account(moved)} if moved else {}),
            )
            continue
        met = (
            any(
                _expect_match(wanted, entry.get("id"), entry.get("text"))
                for entry in entries
            )
            or any(
                _text_gained(wanted, *((old, new) if adding else (new, old)), whole)
                for _node_id, old, new, whole in shown_changes
            )
            or (
                bool(side)
                and bool(other)
                and any(_holds_text(node, wanted) for node in side.values())
                and not any(_holds_text(node, wanted) for node in other.values())
            )
        )
        _record(
            f"{key}: {wanted}",
            met,
            entries,
            **({"changed": _text_account(shown_changes)} if not met and shown_changes else {}),
        )

    state_expect = expect.get("state")
    if isinstance(state_expect, dict):
        states = effects.get("states_changed") or {}
        for flag_key in sorted(state_expect):
            wanted = state_expect[flag_key]
            if "." not in str(flag_key) or str(flag_key).rpartition(".")[2] == "":
                _unsupported(
                    f"state: {flag_key} -> {wanted}",
                    "state keys are `node_id.flag` (for example "
                    "`tree:pick-files.selected`) read from the retained scene; "
                    f"{flag_key!r} names no scene node flag",
                )
                continue
            entry = states.get(flag_key)
            if entry is not None and entry[1] is not None:
                actual = entry[1]
                _record(
                    f"state: {flag_key} -> {wanted}",
                    actual == wanted,
                    actual,
                )
                continue
            # Node ids are not stable across tree rebuilds (Avalonia
            # re-creates peers on navigation), so a state flag change can
            # surface as remove+add rather than a keyed states_changed
            # entry. Fall back to the post-scene state of the node with
            # the same identity (name+role, nearest bbox).
            actual = _state_flag_by_identity(before_scene, after_scene, flag_key)
            _record(
                f"state: {flag_key} -> {wanted}",
                actual is not None and actual == wanted,
                actual,
            )

    # Models expected a window or a dialog of a button that changes the
    # window's own view: 19 of 21 work-order clicks on Open answered unmet
    # with nothing of the kind to name. Such a row says that text appeared
    # in the window, which `text_added: {}` reads.
    bare = [
        row for row in results
        if row["met"] is False and not row["actual"] and "dialogs_opened" not in row
        and row["expectation"].partition(": ")[0] in ("window_opened", "dialog_opened", "popup_opened")
    ]
    if bare and check_expectations(
        effects, {"text_added": {}}, before_scene=before_scene, after_scene=after_scene,
    )["expectations_met"]:
        for row in bare:
            row["window_text_added"] = True

    supported = {
        "focus",
        "window_opened",
        "window_closed",
        "dialog_opened",
        "popup_opened",
        "popup_closed",
        "control_added",
        "control_removed",
        "text_added",
        "text_removed",
        "state",
    }
    for key in sorted(set(expect) - supported):
        _unsupported(
            f"{key} (unsupported)",
            f"unknown expectation key; supported: {', '.join(sorted(supported))}",
        )

    evaluable = [result["met"] for result in results if result["met"] is not None]
    if len(evaluable) != len(results):
        return {
            "expectations_met": None,
            "results": results,
            "note": "expectation vocabulary the tool cannot evaluate; see the unsupported rows",
        }
    return {
        "expectations_met": all(evaluable),
        "results": results,
    }


def ancestor_path(
    scene: Dict[str, Any], node_id: str, max_depth: int = 4
) -> List[Dict[str, str]]:
    """Ancestors of ``node_id`` root→parent as ``{"id", "label"}`` entries.

    Cycle-safe; chains longer than ``max_depth`` keep the nearest ancestors,
    which carry the most disambiguating context.
    """
    nodes = _scene_nodes(scene)
    path: List[Dict[str, str]] = []
    seen = {node_id}
    parent = (nodes.get(node_id) or {}).get("parent_id")
    while parent and parent not in seen:
        seen.add(parent)
        node = nodes.get(parent)
        if node is None:
            break
        path.append({"id": parent, "label": node_label(node)})
        parent = node.get("parent_id")
    path.reverse()
    if max_depth > 0 and len(path) > max_depth:
        path = path[-max_depth:]
    return path


def _without_nested_twins(
    nodes: Dict[str, Dict[str, Any]],
    matches: List[Tuple[Any, Any, str, Dict[str, Any]]],
) -> List[Tuple[Any, Any, str, Dict[str, Any]]]:
    """Drop a match that is an ancestor of another match with the same role
    and the same non-empty name: the two are one control."""
    if len(matches) < 2:
        return matches
    by_identity: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for _, _, node_id, node in matches:
        name = _norm(node.get("name"))
        if name:
            by_identity[(_norm(node.get("role")), name)].append(node_id)
    wrappers: set = set()
    for ids in by_identity.values():
        if len(ids) < 2:
            continue
        for node_id in ids:
            wrappers.update(_ancestors_among(nodes, node_id, set(ids) - {node_id}))
    return [match for match in matches if match[2] not in wrappers]


def _native_object(node: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """The accessible object a node was read from, where its provider
    names one: its D-Bus name and object path."""
    address = node.get("atspi_object")
    if isinstance(address, dict) and address.get("bus_name") and address.get("object_path"):
        return (str(address["bus_name"]), str(address["object_path"]))
    return None


def _in_a_popup(nodes: Dict[str, Dict[str, Any]], node_id: str) -> bool:
    """True when ``node_id`` or an ancestor is a popup of the window."""
    seen: set = set()
    current: Optional[str] = node_id
    while current and current in nodes and current not in seen:
        seen.add(current)
        if isinstance(nodes[current].get("popup"), dict):
            return True
        current = nodes[current].get("parent_id")
    return False


def _without_same_object_twins(
    nodes: Dict[str, Dict[str, Any]],
    matches: List[Tuple[Any, Any, str, Dict[str, Any]]],
) -> List[Tuple[Any, Any, str, Dict[str, Any]]]:
    """Keep one match of each accessible object.

    While an Avalonia dropdown is open its options are read along two
    paths, under the combo box and in the popup the toolkit publishes as a
    top level of its own, and a click on one by name was ambiguous between
    the option and itself. The node in the popup is kept: it is the one on
    screen, and the one a search answers ``visible`` for. Controls whose
    object is not known are never taken for one.
    """
    if len(matches) < 2:
        return matches
    by_object: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for _, _, node_id, node in matches:
        identity = _native_object(node)
        if identity is not None:
            by_object[identity].append(node_id)
    dropped: set = set()
    for ids in by_object.values():
        if len(ids) < 2:
            continue
        kept = next((node_id for node_id in ids if _in_a_popup(nodes, node_id)), min(ids))
        dropped.update(node_id for node_id in ids if node_id != kept)
    return [match for match in matches if match[2] not in dropped]


def _owning_combo(nodes: Dict[str, Dict[str, Any]], node_id: str) -> Optional[str]:
    """The combo box ``node_id`` is an option of: its ancestor, or the
    ancestor of the same object read under the combo box."""
    def above(start: str) -> Optional[str]:
        seen = {start}
        current = (nodes.get(start) or {}).get("parent_id")
        while current and current in nodes and current not in seen:
            if _norm(nodes[current].get("role")) == "combo box":
                return current
            seen.add(current)
            current = nodes[current].get("parent_id")
        return None

    found = above(node_id)
    if found is not None:
        return found
    identity = _native_object(nodes.get(node_id) or {})
    if identity is None:
        return None
    for other_id, other in nodes.items():
        if other_id != node_id and _native_object(other) == identity:
            found = above(other_id)
            if found is not None:
                return found
    return None


def list_left_open(
    before: Optional[Dict[str, Any]],
    after: Optional[Dict[str, Any]],
    target_id: Optional[str],
    action_type: Any,
) -> Optional[Dict[str, Any]]:
    """The combo box whose list an action chose from and left showing.

    An option that publishes only ``select`` is chosen without its list
    closing, as a pointer click would close it; the open list then stands in
    front of the window for every later search and click. ``None`` for an
    action on anything but an option of a combo box or a ``select_option``
    on one: a click on the combo box itself is how its list is opened.
    """
    before_nodes, after_nodes = _scene_nodes(before), _scene_nodes(after)
    if not target_id or target_id not in before_nodes:
        return None
    if _norm(before_nodes[target_id].get("role")) == "combo box":
        if action_type not in ("select_option", "select_combo"):
            return None
        combo_id: Optional[str] = str(target_id)
    else:
        combo_id = _owning_combo(before_nodes, str(target_id))
    if combo_id is None:
        return None
    combo = after_nodes.get(combo_id)
    if combo is None:
        identity = _native_object(before_nodes[combo_id])
        combo_id, combo = next(
            ((node_id, node) for node_id, node in after_nodes.items()
             if identity is not None and _native_object(node) == identity
             and _norm(node.get("role")) == "combo box"),
            (None, None),
        )
    if combo is None or (combo.get("state") or {}).get("expanded") is not True:
        return None
    return {"node_id": combo_id, "name": str(combo.get("name") or "").strip()}


def open_list_owner(scene: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The combo box whose list is open, where exactly one is.

    A combo box read twice from one accessible object, under its window and
    in the popup its toolkit publishes, is one. ``None`` where no list is
    open or several are.
    """
    found: Dict[Any, Tuple[str, Dict[str, Any]]] = {}
    for node_id, node in _scene_nodes(scene).items():
        if _norm(node.get("role")) == "combo box" and (node.get("state") or {}).get("expanded") is True:
            found.setdefault(_native_object(node) or node_id, (str(node_id), node))
    if len(found) != 1:
        return None
    ((node_id, node),) = found.values()
    return {"node_id": node_id, "name": str(node.get("name") or "").strip()}


def option_of_open_list(
    scene: Optional[Dict[str, Any]], node_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    """The combo box whose open list ``node_id`` is an option of, and the
    value that chooses it.

    That is an option of a combo box whose list is open, named once among
    that list's options: options read twice from one accessible object,
    under the combo box and in its popup, are one, and the text an option
    holds its name in is not another. ``None`` for anything else, the combo
    box itself included.
    """
    nodes = _scene_nodes(scene)
    node = nodes.get(str(node_id)) if node_id else None
    if not isinstance(node, dict) or _norm(node.get("role")) == "combo box":
        return None
    combo_id = _owning_combo(nodes, str(node_id))
    if combo_id is None or (nodes[combo_id].get("state") or {}).get("expanded") is not True:
        return None
    combo_name = str(nodes[combo_id].get("name") or "").strip()
    value = str(node.get("name") or "").strip()
    if not combo_name or not value:
        return None
    role = _norm(node.get("role"))
    named = {
        _native_object(other) or other_id
        for other_id, other in nodes.items()
        if str(other.get("name") or "").strip() == value
        and _norm(other.get("role")) == role
        and _owning_combo(nodes, other_id) == combo_id
    }
    if len(named) != 1:
        return None
    return {"combo_id": combo_id, "combo_name": combo_name, "value": value}


def option_chosen_by_select_only(
    scene: Optional[Dict[str, Any]], node_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    """The combo box and the value that choose ``node_id``, where a click on
    it would choose it and leave its list showing: an option of an open list
    (:func:`option_of_open_list`) that publishes nothing but ``select``.
    ``None`` for anything else, which a click addresses as it is.
    """
    node = _scene_nodes(scene).get(str(node_id)) if node_id else None
    if not isinstance(node, dict):
        return None
    if {_norm(action) for action in node.get("actions") or []} != {"select"}:
        return None
    return option_of_open_list(scene, node_id)


#: A table, as the scene reads one.
_TABLE_ROLES = frozenset({"data grid", "table", "tree table", "tree"})
#: The raw roles a table's column header is published with, and those of a
#: row header, which reads as a ``header item`` too.
_COLUMN_HEADER_RAW_ROLES = frozenset({"column header", "table column header"})
_ROW_HEADER_RAW_ROLES = frozenset({"row header", "table row header"})
#: What a row's name joins its values with, where it carries them.
_ROW_VALUE_SEPARATOR = "; "
#: The name a toolkit gives a header it was given no text for: one word of
#: two or more capitalised parts, as Avalonia's ``DataGridColumnHeader``.
_TOOLKIT_HEADER_NAME_RE = re.compile(r"(?:[A-Z][a-z0-9]+){2,}")


def row_columns(scene: Optional[Dict[str, Any]], node_id: Any) -> Optional[Dict[str, str]]:
    """A row's values by the column headers of its table, where the row's
    name carries them.

    VulcansTrace Linux Edition publishes each finding of its Findings table
    as one ``table cell`` named by the row's values joined with "; "
    ("ENG-PRIVESC-001; High; 1; Low; Admin port access spike; ..."), and the
    table's column headers as ``header item`` nodes in the columns' order.
    Its selection runs had the rule ID and the evidence in a reply and could
    not tell which value was which. The values are paired with the headers
    by position, only where there are exactly as many of each (a header its
    toolkit gave no text left out, where that makes them so) and each header
    is named once. ``None`` otherwise.
    """
    nodes = _scene_nodes(scene)
    node = nodes.get(str(node_id)) if node_id is not None else None
    if not isinstance(node, dict) or _norm(node.get("role")) not in ITEM_ROLES:
        return None
    values = str(node.get("name") or "").split(_ROW_VALUE_SEPARATOR)
    if len(values) < 2:
        return None
    table = _ancestor_with_role(nodes, str(node_id), _TABLE_ROLES)
    if table is None:
        return None
    headers = [name for name in _column_headers(nodes, table) if name]
    for named in (headers, [name for name in headers if not _TOOLKIT_HEADER_NAME_RE.fullmatch(name)]):
        if len(named) == len(values) and len(set(named)) == len(named):
            return dict(zip(named, (value.strip() for value in values)))
    return None


def _ancestor_with_role(
    nodes: Dict[str, Dict[str, Any]], node_id: str, roles: frozenset
) -> Optional[str]:
    """The nearest ancestor of ``node_id`` whose role is one of ``roles``."""
    seen = {node_id}
    current = (nodes.get(node_id) or {}).get("parent_id")
    while current and current in nodes and current not in seen:
        if _norm(nodes[current].get("role")) in roles:
            return current
        seen.add(current)
        current = nodes[current].get("parent_id")
    return None


def _column_headers(nodes: Dict[str, Dict[str, Any]], table_id: str) -> List[str]:
    """The names of ``table_id``'s column headers in the columns' order, its
    tree's, depth first. No row is searched: nothing in one heads a column."""
    names: List[str] = []
    seen: set = set()
    stack = [table_id]
    while stack:
        current = stack.pop()
        if current in seen or current not in nodes:
            continue
        seen.add(current)
        node = nodes[current]
        if current != table_id:
            role, raw = _norm(node.get("role")), _norm(node.get("raw_role"))
            if raw in _COLUMN_HEADER_RAW_ROLES or (role == "header item" and raw not in _ROW_HEADER_RAW_ROLES):
                names.append(str(node.get("name") or "").strip())
                continue
            if role in ITEM_ROLES:
                continue
        stack.extend(reversed([child for child in node.get("children") or [] if isinstance(child, str)]))
    return names


def _ancestors_among(nodes: Dict[str, Dict[str, Any]], node_id: str, candidates: set) -> set:
    """Which of ``candidates`` are proper ancestors of ``node_id``."""
    found = set()
    current = (nodes.get(node_id) or {}).get("parent_id")
    seen = set()
    while current and current not in seen:
        seen.add(current)
        if current in candidates:
            found.add(current)
        current = (nodes.get(current) or {}).get("parent_id")
    return found


# What an agent may call a role that a window publishes under another name,
# each with the roles to read it as, the first of them the window has. Read
# only when no control in the window has the role asked for: thirty recorded
# runs on an Avalonia grid, which publishes each row as one `table cell` and
# no `table row`, asked for its rows as `row`, `table row`, `data item` and
# `cell` in 35 searches and were each told `absent`.
_ROW_READ_AS = ("table row", "tree item", "table cell")
_ROLE_READ_AS: Dict[str, Tuple[str, ...]] = {
    "row": _ROW_READ_AS,
    "table row": _ROW_READ_AS[1:],
    "data item": _ROW_READ_AS,
    "data row": _ROW_READ_AS,
    "grid row": _ROW_READ_AS,
    "cell": ("table cell",),
    "grid cell": ("table cell",),
    "table": ("data grid", "tree table", "tree"),
    "grid": ("data grid", "table", "tree table"),
    "data grid": ("table", "tree table"),
    "label": ("text",),
}

# What a container holds as its data, and what only lays it out.
ITEM_ROLES = frozenset({"table cell", "table row", "list item", "tree item"})
_LAYOUT_ROLES = frozenset({
    "panel", "pane", "group", "unknown", "header", "scroll bar", "separator",
    "window", "dialog", "frame", "list", "table", "data grid", "tree",
    "tree table", "tab", "menubar", "toolbar", "status bar", "menu",
    "popup menu",
})


def _role_read_as(nodes: Dict[str, Dict[str, Any]], role: str) -> str:
    """The role to read ``role`` as, or "" where the window has it or has
    nothing it could mean."""
    candidates = _ROLE_READ_AS.get(role)
    if not candidates:
        return ""
    present = {_norm(node.get("role")) for node in nodes.values()}
    if role in present:
        return ""
    return next((candidate for candidate in candidates if candidate in present), "")


def _held_rank(node: Dict[str, Any]) -> int:
    """How a container holds ``node``: 2 an item of its data, 1 another
    control or text with a name, 0 what lays it out or has no name. A text
    read off the pixels has none, and says again what a named control does."""
    role = _norm(node.get("role"))
    if role in ITEM_ROLES:
        return 2
    if role in _LAYOUT_ROLES or not str(node.get("name") or "").strip():
        return 0
    return 1


def _tree_order(scene: Dict[str, Any], nodes: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    """Each node's place in the window's own order: depth first from the
    scene's roots, each node's children in the order its tree gives them."""
    roots = scene.get("roots") if isinstance(scene, dict) else None
    if not isinstance(roots, list):
        roots = [node_id for node_id, node in nodes.items() if node.get("parent_id") not in nodes]
    order: Dict[str, int] = {}
    stack = [root for root in reversed(roots) if isinstance(root, str) and root in nodes]
    while stack:
        node_id = stack.pop()
        if node_id in order:
            continue
        order[node_id] = len(order)
        stack.extend(
            child for child in reversed(nodes[node_id].get("children") or [])
            if isinstance(child, str) and child in nodes and child not in order
        )
    return order


def resolve_query(
    scene: Dict[str, Any],
    query: Dict[str, Any],
    targets: Optional[Dict[str, Dict[str, Any]]] = None,
    *,
    match_limit: int = 10,
) -> Dict[str, Any]:
    """Resolve a semantic query against the scene graph.

    ``query`` carries ``name`` (matched against node name/text/automation_id),
    optional ``label_text`` (matched only against a control's associated form
    label), optional ``role``, optional ``within`` landmark (node id or label),
    optional spatial relations (``above``/``below``/``left_of``/``right_of``,
    each a landmark), and optional ``index``. ``name`` may be omitted when
    ``label_text`` or at least one relation is present; relations are hard
    filters ranked by nearest-anchor distance. ``within`` alone matches what
    the container holds: its items first, then its other named controls and
    texts. A ``role`` no control in the scene has is read as the role the
    scene gives such a control (``role_read_as`` in the result). Within equal
    rank and
    distance, a control shown somewhere outranks one shown nowhere
    (``hidden``, which no input reaches), then actionable nodes outrank
    non-actionable ones — a clickable control wins a name tie against its
    text echo, while ties between equally actionable nodes remain
    ambiguous. Returns a structured
    resolution, never raises:

    - ``resolved`` — one node id (plus ``alternatives`` count).
    - ``ambiguous`` — the top-ranked ties, each with its ancestor path and
      a ready-to-reissue ``suggested_query`` that resolves it.
    - ``no_match`` — with target-label suggestions under the scope.
    - ``scope_not_found`` — with landmark suggestions.
    - ``anchor_not_found`` — a relation landmark missed; suggestions included.
    """
    result: Dict[str, Any] = {
        "query": dict(query) if isinstance(query, dict) else query,
        "matches": [],
    }
    if not isinstance(query, dict):
        return {**result, "status": "no_match", "error": "query must be an object"}
    nodes = _scene_nodes(scene)
    targets = targets if isinstance(targets, dict) else {}
    anchors, failed_relations = _anchor_landmarks(nodes, query)
    if failed_relations:
        return {
            **result,
            "status": "anchor_not_found",
            "relations": failed_relations,
            "suggestions": _landmark_suggestions(nodes),
        }
    automation_id = _norm(query.get("automation_id"))
    name = _norm(query.get("name"))
    label_text = _norm(query.get("label_text"))
    role = _norm(query.get("role"))
    within = str(query.get("within") or "").strip()
    # ``within`` alone asks what the container holds.
    contents = bool(within) and not (automation_id or name or label_text or role or anchors)
    if not automation_id and not name and not label_text and not role and not anchors and not contents:
        return {
            **result,
            "status": "no_match",
            "error": "query requires 'automation_id', 'name', 'label_text', 'role', or a spatial relation",
        }
    read_as = _role_read_as(nodes, role) if role else ""
    if read_as:
        result["role_read_as"] = read_as
        role = read_as
    try:
        index = max(0, int(query.get("index", 0) or 0))
    except (TypeError, ValueError):
        index = 0

    scope_ids = None
    if within:
        scope_ids = _match_landmarks(nodes, within)
        if not scope_ids:
            return {
                **result,
                "status": "scope_not_found",
                "suggestions": _landmark_suggestions(nodes),
            }
        scope_ids = _expand_headed_regions(nodes, scope_ids)

    matches = []
    for node_id, node in nodes.items():
        if role and _norm(node.get("role")) != role:
            continue
        held_rank = _held_rank(node) if contents else 1
        if not held_rank:
            continue
        auto_rank = _query_auto_rank(node, automation_id) if automation_id else 0
        name_rank = _query_rank(node, name) if name else 0
        label_rank = _query_label_rank(node, label_text) if label_text else 0
        if (
            (automation_id and auto_rank <= 0)
            or (name and name_rank <= 0)
            or (label_text and label_rank <= 0)
        ):
            continue
        rank = (
            auto_rank
            if automation_id
            else (name_rank if name else (label_rank if label_text else held_rank))
        )
        if scope_ids is not None and not _descends_from(nodes, node_id, scope_ids):
            continue
        distance = None
        if anchors:
            distance = _spatial_filter(nodes, node_id, anchors)
            if distance is None:
                continue
        matches.append((rank, distance, node_id, node))

    if not matches:
        return {
            **result,
            "status": "no_match",
            "suggestions": _target_suggestions(nodes, targets, scope_ids),
        }

    # One control drawn as two nested nodes is one match: GTK4's file
    # chooser lists each file as a named table cell holding a same-named
    # cell, so every find for a file name was ambiguous and the model
    # re-asked with an index. Selecting either one opened the file (live);
    # the inner one is kept, which is what index 0 already chose. Rows
    # that merely share a name are siblings, never nested, and stay ambiguous.
    matches = _without_nested_twins(nodes, matches)
    # And one control read along two paths is one match.
    matches = _without_same_object_twins(nodes, matches)
    # Matches that rank alike keep the window's own order, so a list reads
    # as the window lays it out: by id they read alphabetically, and a role
    # alone listed a table's column headers out of their columns' order.
    order = _tree_order(scene, nodes) if len(matches) > 1 else {}
    matches.sort(
        key=lambda item: (
            -item[0],
            item[1] if item[1] is not None else 0.0,
            # A control shown nowhere takes no input: KCalc (Qt 6.10.2)
            # lists its history edit, shown nowhere, beside the edit on
            # screen, and a `type` to role edit was refused ambiguous
            # between the two before the model named the one on screen.
            not _shown(item[3]),
            # Actionable controls outrank text echoes sharing a name
            # (nav targets exist twice in Avalonia trees: the clickable
            # list item and a label-style text echo).
            0 if item[3].get("actionable") else 1,
            item[2] not in targets,
            order.get(item[2], len(order)),
            item[2],
        )
    )
    # ``matches`` lists the first ``match_limit``; ``match_count`` is how many
    # matched, which was not said before and read as ten at most.
    result["match_count"] = len(matches)
    result["matches"] = [
        _match_entry(scene, node_id, node, rank, node_id in targets, distance)
        for rank, distance, node_id, node in matches[:max(1, match_limit)]
    ]

    if index >= len(matches):
        return {
            **result,
            "status": "no_match",
            "error": f"index {index} out of range ({len(matches)} matches)",
        }

    top = matches[0]
    # What a container holds is a list, however its rows rank: one item
    # beside other controls is not the answer with the rest outranked.
    tied = matches if contents else [
        match
        for match in matches
        if (match[0], match[1], _shown(match[3]), bool(match[3].get("actionable")), match[2] in targets)
        == (top[0], top[1], _shown(top[3]), bool(top[3].get("actionable")), top[2] in targets)
    ]
    if "index" not in query and len(tied) > 1:
        result["status"] = "ambiguous"
        tied_ids = {match[2] for match in tied}
        tied_nodes = {match[2]: match[3] for match in tied}
        for position, entry in enumerate(result["matches"]):
            node_id = entry["id"]
            if node_id not in tied_ids:
                break  # ties share the top sort key and form a prefix
            entry["suggested_query"] = _disambiguation_query(
                query,
                tied_nodes[node_id],
                _distinguishing_ancestor(nodes, node_id, tied_ids),
                position,
            )
        return result

    rank, distance, node_id, node = matches[index]
    result["status"] = "resolved"
    result["node_id"] = node_id
    result["matches"] = [
        _match_entry(scene, node_id, node, rank, node_id in targets, distance)
    ]
    result["alternatives"] = len(matches) - 1
    # A search is not an action: a caller listing matches must see the
    # weaker hits an exact winner outranked (`find
    # name=WO-731` answered only the search entry whose value was exactly
    # WO-731 and dropped the result row containing it, `match_count: 1`).
    # Ids only; index i in the same query selects the i-th row.
    result["lower_ranked"] = [
        match_id for position, (_, _, match_id, _) in enumerate(matches[:10])
        if position != index
    ]
    return result


def named_node_at(
    scene: Optional[Dict[str, Any]], x: int, y: int, *, screen: bool = True
) -> Optional[str]:
    """The id of the smallest named, on-screen node whose box holds the point.

    ``screen`` picks the coordinate space of the point: the screen, or the
    attached window. ``None`` when nothing named is there: an unnamed
    control, a canvas, or a point outside every node.
    """
    field = "screen_bbox" if screen else "bbox"
    best: Optional[Tuple[int, str]] = None
    for node_id, node in _scene_nodes(scene).items():
        if not (node.get("name") or node.get("label_text")):
            continue
        if (node.get("state") or {}).get("offscreen"):
            continue
        box = _bbox(node.get(field))
        if box is None or not (
            box["left"] <= x < box["right"] and box["top"] <= y < box["bottom"]
        ):
            continue
        candidate = (box["width"] * box["height"], node_id)
        if best is None or candidate < best:
            best = candidate
    return best[1] if best is not None else None


class _IdentityResolver:
    """Assign previous IDs to the most similar current nodes once each."""

    def __init__(
        self, previous_nodes: Dict[str, Dict[str, Any]], *, other_window: bool = False
    ) -> None:
        self.previous_nodes = previous_nodes
        self.claimed: set[str] = set()
        self.created: set[str] = set()
        self.preferred_counts: Dict[str, int] = defaultdict(int)
        # Boxes are relative to the window a scene was read from, so beside
        # a scene read from another window they are no evidence of identity:
        # FeatherPad's editor took its Open dialog's button ids on position,
        # and the next Open dialog took them back in another order, so one
        # id named Open in one dialog and Cancel in the next.
        self.other_window = other_window

    def assign(self, node: Dict[str, Any], *, preferred: str) -> str:
        self.preferred_counts[preferred] += 1
        occurrence = self.preferred_counts[preferred]
        exact_id = preferred if occurrence == 1 else f"{preferred}:{occurrence}"
        if exact_id in self.previous_nodes and exact_id not in self.claimed:
            old_exact = self.previous_nodes[exact_id]
            distance = _center_distance(node.get("bbox"), old_exact.get("bbox"))
            prefer_traversal_identity = (
                _same_native_surface(node, old_exact)
                or (
                    node.get("kind") == "control"
                    and (distance is None or distance <= 50)
                )
            )
            if prefer_traversal_identity and (
                _identity_score(node, old_exact) >= 45
                # An anonymous structural node (bare panel/group: no
                # automation_id, no name/text/value) can never reach the
                # similarity threshold - there is nothing to score. So it
                # re-minted every walk, and because the mint loop refuses
                # any previously seen id the whole scaffold oscillated
                # between number ranges: 71 added + 71 removed on an
                # untouched screen, plus a spurious `changed` on every
                # named node whose parent_id/children pointed at one.
                #
                # Traversal position, the same role, the same surface and
                # an unmoved box is the entirety of the evidence such a
                # node can offer, and nothing contradicts the identity.
                # A scaffold node that moved or was re-roled still fails
                # this and correctly reports remove+add.
                or _same_anonymous_scaffold(node, old_exact)
            ):
                self.claimed.add(exact_id)
                self.created.add(exact_id)
                return exact_id

        candidates = []
        for node_id, old in self.previous_nodes.items():
            if node_id in self.claimed or node_id in self.created:
                continue
            if self.other_window and not _shares_identity_evidence(node, old):
                continue
            distance = _center_distance(node.get("bbox"), old.get("bbox"))
            if (
                distance is not None
                and distance > _MAX_IDENTITY_DISTANCE
                and not _same_native_surface(node, old)
            ):
                continue
            score = _identity_score(node, old)
            if score >= 45 and not _label_id_disagrees(node_id, preferred, node, old):
                candidates.append((score, node_id))
        if candidates:
            _, node_id = max(candidates, key=lambda item: (item[0], item[1]))
            self.claimed.add(node_id)
            self.created.add(node_id)
            return node_id

        # The preferred identity exists from before but could not be claimed
        # (too far away, or too dissimilar). Mint a distinct id so the delta
        # reports remove+add instead of a spurious move of the old node.
        node_id = exact_id
        suffix = occurrence + 1
        while node_id in self.created or node_id in self.previous_nodes:
            node_id = f"{preferred}:{suffix}"
            suffix += 1
        self.created.add(node_id)
        return node_id


def _read_from_another_window(
    previous: Optional[Dict[str, Any]], window: Optional[Dict[str, Any]]
) -> bool:
    """Whether ``previous`` was read from a native window other than
    ``window``."""
    before = ((previous or {}).get("coordinate_window") or {}).get("window_id")
    now = (window or {}).get("window_id")
    return before is not None and now is not None and str(before) != str(now)


def _shares_identity_evidence(node: Dict[str, Any], old: Dict[str, Any]) -> bool:
    """Whether two nodes share evidence of identity other than their place:
    a native window, an automation id or a label."""
    if _same_native_surface(node, old):
        return True
    automation_id = _norm(node.get("automation_id"))
    if automation_id and automation_id == _norm(old.get("automation_id")):
        return True
    texts = {_norm(node.get(key)) for key in ("name", "text", "value")} - {""}
    return bool(texts & ({_norm(old.get(key)) for key in ("name", "text", "value")} - {""}))


def _label_id_disagrees(
    node_id: str, preferred: str, node: Dict[str, Any], old: Dict[str, Any]
) -> bool:
    """True when adopting ``node_id`` would put a label-derived id on a node
    with a different label.

    The fallback adoption scores role, source and geometry; a chooser cell
    "test" next to a cell "vtcu-papers-navigation-files" reaches 55 on those
    alone, so after a re-layout it adopted
    ``tree:vtcu-papers-navigation-files`` and the real cell was minted ``:2``.
    A name query then resolved to the label-correct id and the executor
    refused it as conflicting with the stale record under that id (reproduced
    model-free).

    When either side has no label, the id is the label's last trace: an id
    minted from a label names it, and one minted from a role names none.
    FeatherPad's editor lent its Open dialog's ``tree:cancel`` and
    ``tree:open:3`` to two nameless buttons, and the next Open dialog took
    them back crosswise: ``tree:cancel`` labeled "Open", and a model that
    trusted the id pressed Cancel.
    """
    base = node_id.rsplit(":", 1)[0] if node_id.rsplit(":", 1)[-1].isdigit() else node_id
    if base == preferred:
        return False
    # A native window handle or a shared automation id is authority over the
    # label: a retitled window keeps its identity.
    if _same_native_surface(node, old):
        return False
    if _norm(node.get("automation_id")) and _norm(node.get("automation_id")) == _norm(old.get("automation_id")):
        return False
    current_texts = {_norm(node.get(key)) for key in ("name", "text", "value")} - {""}
    old_texts = {_norm(old.get(key)) for key in ("name", "text", "value")} - {""}
    if not current_texts or not old_texts:
        roles = {node.get("role"), node.get("raw_role"), old.get("role"), old.get("raw_role"), "control"}
        return base not in {f"tree:{_slug(role)}" for role in roles if role}
    if current_texts & old_texts:
        return False
    return max(
        SequenceMatcher(None, a, b).ratio() for a in current_texts for b in old_texts
    ) < 0.65


def _same_native_surface(current: Dict[str, Any], old: Dict[str, Any]) -> bool:
    current_window_id = current.get("window_id")
    old_window_id = old.get("window_id")
    return (
        current_window_id is not None
        and old_window_id is not None
        and str(current_window_id) == str(old_window_id)
    )


def _same_anonymous_scaffold(current: Dict[str, Any], old: Dict[str, Any]) -> bool:
    """True when two nodes are the same unlabelled structural container.

    Both must be genuinely anonymous - no automation_id and no
    name/text/value on either side - share a role, and occupy the same box
    within jitter tolerance. Anything that could distinguish them (a label
    appearing, a different role, a moved or resized box) fails this, so a
    replaced container cannot inherit its predecessor's id.
    """
    if _norm(current.get("role")) != _norm(old.get("role")):
        return False
    for node in (current, old):
        if _norm(node.get("automation_id")):
            return False
        if any(_norm(node.get(key)) for key in ("name", "text", "value")):
            return False
    current_bbox = current.get("bbox")
    old_bbox = old.get("bbox")
    if current_bbox is None and old_bbox is None:
        # GTK's anonymous containers publish no geometry at all, which is
        # why this predicate exists: there is no box to compare, and no
        # box to contradict the traversal identity either. The caller has
        # already accepted an unknown distance for the same reason.
        return True
    if current_bbox is None or old_bbox is None:
        # Geometry appearing or disappearing is a real change.
        return False
    return not _bbox_meaningfully_changed(old_bbox, current_bbox)


def _identity_score(current: Dict[str, Any], old: Dict[str, Any]) -> float:
    score = 0.0
    current_window_id = current.get("window_id")
    old_window_id = old.get("window_id")
    same_native_surface = _same_native_surface(current, old)
    if current_window_id is not None and old_window_id is not None:
        if not same_native_surface:
            # Native handles are authoritative for top-level surfaces. A new
            # handle at the same geometry is a close+open transition even if
            # its title is only a small edit of the previous title.
            return -1
        score += 200
    current_auto = _norm(current.get("automation_id"))
    old_auto = _norm(old.get("automation_id"))
    if current_auto and old_auto:
        if current_auto != old_auto and not same_native_surface:
            return -1
        if current_auto == old_auto:
            score += 120

    current_texts = {_norm(current.get(key)) for key in ("name", "text", "value")}
    old_texts = {_norm(old.get(key)) for key in ("name", "text", "value")}
    current_texts.discard("")
    old_texts.discard("")
    text_similarity = 0.0
    if current_texts & old_texts:
        text_similarity = 1.0
        score += 55
    elif current_texts and old_texts:
        text_similarity = max(
            SequenceMatcher(None, a, b).ratio()
            for a in current_texts
            for b in old_texts
        )
        if text_similarity >= 0.8:
            score += 45
        elif text_similarity >= 0.65:
            score += 30
    if (
        _is_text_like(current)
        and _is_text_like(old)
        and current_texts
        and old_texts
        and text_similarity < 0.65
    ):
        # Text-like nodes retain an identity only while their texts still
        # agree; otherwise the id would move with unrelated new content.
        return -1
    if (
        _is_text_like(current)
        and _is_text_like(old)
        and not current_texts
        and old_texts
        and not _near_identical_bbox(current.get("bbox"), old.get("bbox"))
    ):
        # OCR text is fused after id assignment, so a currently unlabeled
        # text element can only be the same element as a previously labeled
        # one if it sits exactly where the old one did.
        return -1

    current_role = _norm(current.get("role"))
    old_role = _norm(old.get("role"))
    if (
        not current_auto
        and current_texts
        and old_texts
        and text_similarity < 0.65
        and not same_native_surface
        and (
            current_role in _ACTIONABLE_ROLES
            or old_role in _ACTIONABLE_ROLES
            # A same-sized dialog/popup with a wholly different title is a
            # replacement — retaining the old identity would silently drop
            # the close+open events expectations assert on.
            or current_role in _SURFACE_NODE_ROLES
            or old_role in _SURFACE_NODE_ROLES
        )
    ):
        return -1
    if current_role and old_role and current_role == old_role:
        score += 20
    if set(current.get("sources") or []) & set(old.get("sources") or []):
        score += 5

    distance = _center_distance(current.get("bbox"), old.get("bbox"))
    if distance is not None:
        score += max(0.0, 30.0 - distance / 12.0)
    return score


def _flatten_controls(tree: Any) -> List[Dict[str, Any]]:
    if isinstance(tree, dict) and isinstance(tree.get("controls"), list):
        roots = tree["controls"]
    elif isinstance(tree, list):
        roots = tree
    elif isinstance(tree, dict):
        roots = [tree]
    else:
        return []

    flattened: List[Dict[str, Any]] = []

    def visit(value: Any, parent_index: Optional[int] = None) -> None:
        if not isinstance(value, dict):
            return
        item = {key: val for key, val in value.items() if key != "children"}
        # A flat list (e.g. the level-order BFS walk) may carry its own
        # parent links; only nested-tree visits compute fresh indices.
        item["__parent_index"] = (
            parent_index if parent_index is not None else value.get("__parent_index")
        )
        index = len(flattened)
        flattened.append(item)
        for child in value.get("children") or []:
            visit(child, index)

    for root in roots:
        visit(root)
    return flattened


def _connect_hierarchy(
    controls: List[Dict[str, Any]],
    nodes: Dict[str, Dict[str, Any]],
    index_to_id: Dict[int, str],
    automation_to_ids: Dict[str, List[str]],
) -> None:
    depth_stack: Dict[int, str] = {}
    for index, raw in enumerate(controls):
        node_id = index_to_id[index]
        node = nodes[node_id]
        parent_node_id = None
        nested_parent = raw.get("__parent_index")
        if isinstance(nested_parent, int):
            parent_node_id = index_to_id.get(nested_parent)

        explicit = _automation_id(
            raw.get("parent_automation_id") or raw.get("parent_id")
        )
        # Trust the explicit id link only when it resolves uniquely. Some
        # toolkits repeat one id across every node (the in-process GTK file
        # chooser's registration reports get_id()=18 for all of them), and
        # picking the first match would collapse the subtree into a flat
        # sibling list under that node — the depth stack rebuilds it instead.
        if not parent_node_id and explicit:
            candidates = [
                candidate
                for candidate in automation_to_ids.get(explicit) or []
                if candidate != node_id
            ]
            if len(candidates) == 1:
                parent_node_id = candidates[0]

        depth = _safe_int(raw.get("depth"), 0)
        if not parent_node_id and depth > 0:
            parent_node_id = depth_stack.get(depth - 1)
        node["parent_id"] = parent_node_id if parent_node_id != node_id else None
        depth_stack[depth] = node_id
        for old_depth in [value for value in depth_stack if value > depth]:
            depth_stack.pop(old_depth, None)


def _control_node(
    raw: Dict[str, Any],
    *,
    bbox: Optional[Dict[str, int]],
    screen_bbox: Optional[Dict[str, int]],
) -> Dict[str, Any]:
    # Deferred nodes arrive from the worker serialized without live handles;
    # the walk hydrates actionable nodes before they cross that boundary.
    states = {_norm_state(value) for value in raw.get("states") or []}
    states.discard("")
    state = {flag: flag in states for flag in sorted(_STATE_FLAGS)}
    for flag in _STATE_FLAGS:
        if flag in raw and isinstance(raw[flag], bool):
            state[flag] = raw[flag]
    if "enabled" in raw:
        state["enabled"] = bool(raw.get("enabled"))
    elif state.get("sensitive"):
        state["enabled"] = True
    if "visible" in raw:
        state["visible"] = bool(raw.get("visible"))
    elif "showing" in raw and not raw.get("showing"):
        state["visible"] = False
    elif "showing" in states:
        state["visible"] = True
    elif "visible" in states and not state.get("showing", False):
        state["visible"] = bool(bbox and bbox.get("width") and bbox.get("height"))
    elif "visible" in states:
        state["visible"] = True
    else:
        state["visible"] = bool(bbox and bbox.get("width") and bbox.get("height"))
    if any(
        "virtualized" in str(value).casefold()
        for value in (raw.get("patterns") or [])
    ):
        state["virtualized"] = True
    state["offscreen"] = not state.get("visible", False)
    # Shown nowhere, as opposed to outside a viewport: the provider's own
    # state set says neither showing nor visible, and its box has no area. A
    # provider that publishes no state set (UIA gives a visibility verdict
    # instead), or no box, is not judged, and a visible verdict stands.
    # KCalc's (Qt 6.10.2) hidden history edit is one: enabled, focusable,
    # read-only, with a 0x0 box. No scroll can reveal it.
    extent = _box_extent(raw.get("bbox"))
    if (
        raw.get("visible") is not True and raw.get("showing") is not True
        and states and not states & {"showing", "visible"}
        and extent is not None and (extent[2] <= 0 or extent[3] <= 0)
    ):
        state["hidden"] = True

    actions = [str(value) for value in (raw.get("actions") or raw.get("patterns") or [])]
    role = _infer_role(
        str(raw.get("role") or raw.get("control_type") or "").strip(),
        str(raw.get("name") or "").strip(),
        state,
    )
    actionable = bool(actions) or _norm(role) in _ACTIONABLE_ROLES
    raw_name = raw.get("provider_name") if "provider_name" in raw else raw.get("name")
    provider_name = "" if raw_name is None else str(raw_name)
    return {
        "id": "",
        "kind": "control",
        "sources": ["tree"],
        "automation_id": _automation_id(raw.get("automation_id")),
        "name": str(raw.get("name") or "").strip(),
        "provider_name": provider_name,
        "role": role,
        "raw_role": str(raw.get("raw_role") or "").strip(),
        "bbox": bbox,
        "screen_bbox": screen_bbox,
        "state": state,
        "states": sorted(states),
        "value": raw.get("value"),
        "text": str(raw.get("text") or ""),
        # The provider read only a bounded prefix of this node's text, so a
        # query that misses it has not been compared against the whole of
        # what the control holds. Absence over such a node is not verified.
        **({"text_truncated": True} if raw.get("text_truncated") else {}),
        "actions": actions,
        # The keystroke a menu item publishes for itself (its accelerator).
        **({"shortcut": str(raw["shortcut"])} if raw.get("shortcut") else {}),
        "actionable": actionable,
        # Provider-native AT-SPI path captured by the same authoritative
        # walk. This is not an identity claim and never authorizes input by
        # itself; Linux dispatch follows it on the live tree and validates
        # the semantic name/role before invoking the node.
        "atspi_root_index": raw.get("__atspi_root_index"),
        "atspi_index_path": raw.get("__atspi_index_path"),
        # The object instance the walk read at that position.
        # Issuer-only binding material for a reference's admission; never a
        # selector and never presented on the wire.
        **({"atspi_object": dict(raw["__atspi_object"])} if isinstance(raw.get("__atspi_object"), dict) else {}),
        **({"window_id": raw["window_id"]} if "window_id" in raw else {}),
        **({"atspi_pid": raw["__atspi_pid"]} if "__atspi_pid" in raw else {}),
        **({"uia_identity": raw["uia_identity"]} if "uia_identity" in raw else {}),
        "parent_id": None,
        "children": [],
        "confidence": 1.0,
        "ocr": [],
    }


def _ocr_node(
    line: Dict[str, Any],
    *,
    frame_origin: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    bbox = _bbox(line)
    return {
        "id": "",
        "kind": "text",
        "sources": ["ocr"],
        "automation_id": "",
        "name": "",
        "role": "text",
        "bbox": bbox,
        "screen_bbox": _screen_bbox_from_frame(bbox, frame_origin),
        "state": {"visible": True, "offscreen": False},
        "states": ["visible"],
        "value": None,
        "text": str(line.get("text") or "").strip(),
        "actions": [],
        "actionable": False,
        "parent_id": None,
        "children": [],
        "confidence": _safe_float(line.get("confidence"), 0.5),
        "ocr": [dict(line)],
    }


def _vision_node(
    region: Dict[str, Any],
    *,
    frame_origin: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Any]]:
    proposal = region.get("proposal") if isinstance(region, dict) else None
    if isinstance(proposal, dict) and "match" not in region:
        # A contract proposal (contours/learned tier) fuses as a
        # first-class vision node carrying its full provenance.  Template
        # proposals still arrive via the legacy {"template", "match"} shape
        # below (enriched with the same proposal dict), so their candidates
        # keep the live re-match dispatch path.
        p_region = proposal.get("region") or {}
        bbox = _bbox(p_region)
        if bbox is None:
            return None
        source = str(proposal.get("source") or "contours")
        kind = str(proposal.get("kind") or "region")
        label = str(proposal.get("label") or "").strip() or f"{source} {kind}"
        return {
            "id": "",
            "kind": "image_region",
            "sources": ["vision"],
            "automation_id": "",
            "name": label,
            "role": "image region",
            "raw_role": "",
            "bbox": bbox,
            "screen_bbox": _screen_bbox_from_frame(bbox, frame_origin),
            "state": {"visible": True, "offscreen": False},
            "states": ["visible"],
            "value": None,
            "text": "",
            "actions": ["click"],
            "actionable": True,
            "parent_id": None,
            "children": [],
            "confidence": _safe_float(proposal.get("confidence"), 0.5),
            "ocr": [],
            "vision": [dict(region)],
            "visual": "",
            "proposal": dict(proposal),
        }
    match = region.get("match") if isinstance(region, dict) else None
    if not isinstance(match, dict):
        return None
    bbox = _bbox(match)
    visual = str(region.get("template") or "").strip()
    if bbox is None or not visual:
        return None
    filename = re.split(r"[/\\]", visual)[-1]
    label = filename.rsplit(".", 1)[0].replace("_", " ").replace("-", " ")
    node = {
        "id": "",
        "kind": "image_region",
        "sources": ["vision"],
        "automation_id": "",
        "name": label,
        "role": "image region",
        "raw_role": "",
        "bbox": bbox,
        "screen_bbox": _screen_bbox_from_frame(bbox, frame_origin),
        "state": {"visible": True, "offscreen": False},
        "states": ["visible"],
        "value": None,
        "text": "",
        "actions": ["click"],
        "actionable": True,
        "parent_id": None,
        "children": [],
        "confidence": _safe_float(match.get("confidence"), 0.8),
        "ocr": [],
        "vision": [dict(region)],
        "visual": visual,
    }
    if isinstance(proposal, dict):
        # Provenance for the template tier: the contract proposal this
        # legacy match was converted from.
        node["proposal"] = dict(proposal)
    return node


def _best_vision_match(
    vision: Dict[str, Any], nodes: Dict[str, Dict[str, Any]]
) -> Optional[str]:
    """Tightest accessibility control containing a template match."""
    candidates = []
    for node_id, node in nodes.items():
        if "tree" not in (node.get("sources") or []):
            continue
        coverage = _coverage(vision.get("bbox"), node.get("bbox"))
        if coverage < 0.6:
            continue
        bbox = _bbox(node.get("bbox")) or {}
        area = int(bbox.get("width", 0)) * int(bbox.get("height", 0))
        candidates.append((coverage, -area, node_id))
    return max(candidates)[2] if candidates else None


def _vision_can_merge_with_tree(
    vision: Dict[str, Any], tree_node: Dict[str, Any]
) -> bool:
    """Whether a tree peer is specific enough to absorb a vision proposal.

    Ordinary provider regions keep the long-standing semantic-wins behavior.
    Composite proposals are different: they represent an anchored graphic
    whose accessibility peer is often missing. A large anonymous container
    merely *contains* that graphic and must not erase its actionable proposal.
    An actionable control, or a tight non-actionable peer such as an image
    with near-identical geometry, remains authoritative and absorbs it.
    """
    proposal = vision.get("proposal")
    if not isinstance(proposal, dict) or proposal.get("source") != "composite":
        return True
    if tree_node.get("actionable") or tree_node.get("actions"):
        return True
    vision_bbox = _bbox(vision.get("bbox"))
    tree_bbox = _bbox(tree_node.get("bbox"))
    if vision_bbox is None or tree_bbox is None:
        return False
    # Tight peers overlap substantially in both directions. Generic panels
    # cover the proposal but have negligible reverse coverage.
    return (
        _coverage(vision_bbox, tree_bbox) >= 0.6
        and _coverage(tree_bbox, vision_bbox) >= 0.6
    )


def _best_control_match(
    ocr: Dict[str, Any], nodes: Dict[str, Dict[str, Any]]
) -> Optional[str]:
    """Pick the tree node an OCR line belongs to.

    Text agreement dominates, then the tightest node wins so labels are not
    absorbed by large containers; coverage is only an eligibility threshold
    (a window covers every line at 1.0, so it must not outrank tight nodes).
    Substring matching is length-bounded: a short control label must never
    match against a paragraph-length text blob (e.g. "Firewall" against the
    window's absorbed intro text).
    """
    candidates = []
    text = _norm(ocr.get("text"))
    for node_id, node in nodes.items():
        if "tree" not in node.get("sources", []):
            continue
        coverage = _coverage(ocr.get("bbox"), node.get("bbox"))
        if coverage < 0.45:
            continue
        labels = {_norm(node.get(key)) for key in ("name", "text", "value")}
        labels.discard("")
        text_match = any(_text_related(text, label) for label in labels)
        if not text_match and labels:
            continue
        bbox = _bbox(node.get("bbox")) or {}
        area = int(bbox.get("width", 0) or 0) * int(bbox.get("height", 0) or 0)
        key = (text_match, -area, coverage, bool(node.get("actionable")))
        candidates.append((key, node_id))
    return max(candidates)[1] if candidates else None


def _text_related(text: str, label: str) -> bool:
    """Length-bounded text agreement between an OCR line and a node label.

    Exact matches always count; substring matches count only when the longer
    string is at most 4× the shorter, so paragraph-length blobs (absorbed
    intro text, chat messages) cannot swallow short control labels.
    """
    if not text or not label:
        return False
    if text == label:
        return True
    short, long = (text, label) if len(text) <= len(label) else (label, text)
    return len(long) <= 4 * len(short) and short in long


def _merge_ocr(node: Dict[str, Any], line: Dict[str, Any]) -> None:
    if "ocr" not in node["sources"]:
        node["sources"].append("ocr")
    node["sources"].sort()
    node["ocr"].append(dict(line))
    confidence = _safe_float(line.get("confidence"), 0.5)
    node["confidence"] = max(_safe_float(node.get("confidence"), 0.0), confidence)
    text = str(line.get("text") or "").strip()
    if not node.get("text"):
        node["text"] = text
    if not node.get("name") and text:
        node["name"] = text


def _preferred_control_id(raw: Dict[str, Any]) -> str:
    automation_id = _automation_id(raw.get("automation_id"))
    if automation_id:
        return f"tree:{_slug(automation_id)}"
    name = str(raw.get("name") or raw.get("text") or "").strip()
    role = str(raw.get("role") or "control").strip()
    return f"tree:{_slug(name or role)}"


def _control_bbox(
    value: Any,
    *,
    screenshot_size: Optional[Dict[str, int]],
    frame_origin: Optional[Dict[str, int]],
    window: Optional[Dict[str, Any]],
) -> Tuple[Optional[Dict[str, int]], Optional[Dict[str, int]]]:
    raw = _bbox(value)
    if raw is None:
        return None, None
    screen_bbox = dict(raw)
    if frame_origin is not None:
        # Accessibility bounds are screen-absolute while OCR/template bounds
        # are relative to the captured frame. Route through the centralized
        # display transform layer (L3) instead of ad hoc offset arithmetic.
        tf = desktop_to_frame(frame_origin)
        transformed = tf.transform_bbox(raw)
        raw = _make_bbox(
            int(round(transformed["left"])),
            int(round(transformed["top"])),
            int(round(transformed["width"])),
            int(round(transformed["height"])),
        )
        if screenshot_size:
            raw = _clip_bbox(raw, screenshot_size)
        return raw, screen_bbox
    geometry = (window or {}).get("geometry") or {}
    wx = _safe_int(geometry.get("x"), 0)
    wy = _safe_int(geometry.get("y"), 0)
    ww = _safe_int(geometry.get("width"), 0)
    wh = _safe_int(geometry.get("height"), 0)
    if ww > 0 and wh > 0:
        center_x = raw["left"] + raw["width"] / 2
        center_y = raw["top"] + raw["height"] / 2
        if wx <= center_x <= wx + ww and wy <= center_y <= wy + wh:
            raw = _make_bbox(
                raw["left"] - wx,
                raw["top"] - wy,
                raw["width"],
                raw["height"],
            )
        elif not (0 <= center_x <= ww and 0 <= center_y <= wh):
            return None, screen_bbox
    if screenshot_size:
        raw = _clip_bbox(raw, screenshot_size)
    return raw, screen_bbox


def _screen_bbox_from_frame(
    bbox: Optional[Dict[str, int]],
    frame_origin: Optional[Dict[str, int]],
) -> Optional[Dict[str, int]]:
    """Translate one frame-relative visual bbox into screen coordinates."""
    if bbox is None or frame_origin is None:
        return None
    tf = frame_to_desktop(frame_origin)
    transformed = tf.transform_bbox(bbox)
    return _make_bbox(
        int(round(transformed["left"])),
        int(round(transformed["top"])),
        int(round(transformed["width"])),
        int(round(transformed["height"])),
    )


def _coordinate_window(
    controls: List[Dict[str, Any]],
    screenshot_size: Optional[Dict[str, int]],
    window: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Prefer the accessibility window origin over decorated WM geometry."""
    if not screenshot_size:
        return window
    screenshot_width = _safe_int(screenshot_size.get("width"), 0)
    screenshot_height = _safe_int(screenshot_size.get("height"), 0)
    for control in controls:
        role = _norm(control.get("role"))
        if role not in {"window", "dialog", "frame"}:
            continue
        bbox = _bbox(control.get("bbox"))
        if not bbox:
            continue
        width_close = abs(bbox["width"] - screenshot_width) <= max(20, screenshot_width * 0.15)
        height_close = abs(bbox["height"] - screenshot_height) <= max(20, screenshot_height * 0.15)
        if width_close and height_close:
            calibrated = dict(window or {})
            calibrated["geometry"] = {
                "x": bbox["left"],
                "y": bbox["top"],
                "width": bbox["width"],
                "height": bbox["height"],
            }
            return calibrated
    return window


def _box_extent(value: Any) -> Optional[Tuple[int, int, int, int]]:
    """A published box as ``(left, top, width, height)``, its area unchecked;
    ``None`` when ``value`` is no box at all."""
    if isinstance(value, (list, tuple)) and len(value) == 4:
        left, top, right, bottom = (int(part) for part in value)
        return left, top, right - left, bottom - top
    if not isinstance(value, dict):
        return None
    left = _safe_int(value.get("left", value.get("x")), 0)
    top = _safe_int(value.get("top", value.get("y")), 0)
    if "width" in value and "height" in value:
        return left, top, _safe_int(value.get("width"), 0), _safe_int(value.get("height"), 0)
    if "right" in value or "bottom" in value:
        return (left, top, _safe_int(value.get("right"), left) - left,
                _safe_int(value.get("bottom"), top) - top)
    return None


def _bbox(value: Any) -> Optional[Dict[str, int]]:
    extent = _box_extent(value)
    if extent is None or extent[2] <= 0 or extent[3] <= 0:
        return None
    return _make_bbox(*extent)


def _make_bbox(left: int, top: int, width: int, height: int) -> Dict[str, int]:
    return {
        "left": int(left),
        "top": int(top),
        "width": int(width),
        "height": int(height),
        "right": int(left + width),
        "bottom": int(top + height),
    }


def _clip_bbox(bbox: Dict[str, int], size: Dict[str, int]) -> Dict[str, int]:
    width = max(1, _safe_int(size.get("width"), bbox["right"]))
    height = max(1, _safe_int(size.get("height"), bbox["bottom"]))
    left = max(0, min(bbox["left"], width - 1))
    top = max(0, min(bbox["top"], height - 1))
    right = max(left + 1, min(bbox["right"], width))
    bottom = max(top + 1, min(bbox["bottom"], height))
    return _make_bbox(left, top, right - left, bottom - top)


def _coverage(inner: Any, outer: Any) -> float:
    a = _bbox(inner)
    b = _bbox(outer)
    if not a or not b:
        return 0.0
    left = max(a["left"], b["left"])
    top = max(a["top"], b["top"])
    right = min(a["right"], b["right"])
    bottom = min(a["bottom"], b["bottom"])
    intersection = max(0, right - left) * max(0, bottom - top)
    area = max(1, a["width"] * a["height"])
    return intersection / area


def _center_distance(first: Any, second: Any) -> Optional[float]:
    a = _bbox(first)
    b = _bbox(second)
    if not a or not b:
        return None
    ax = a["left"] + a["width"] / 2
    ay = a["top"] + a["height"] / 2
    bx = b["left"] + b["width"] / 2
    by = b["top"] + b["height"] / 2
    return ((ax - bx) ** 2 + (ay - by) ** 2) ** 0.5


def _near_identical_bbox(first: Any, second: Any) -> bool:
    """True when two bboxes coincide within a few pixels of jitter."""
    a = _bbox(first)
    b = _bbox(second)
    if not a or not b:
        return False
    if abs(a["width"] - b["width"]) > 4 or abs(a["height"] - b["height"]) > 4:
        return False
    distance = _center_distance(a, b)
    return distance is not None and distance <= 8


def _is_text_like(node: Dict[str, Any]) -> bool:
    """OCR text nodes and text/label roles carry their content as identity."""
    return node.get("kind") == "text" or _norm(node.get("role")) in {"text", "label"}


def _bbox_meaningfully_changed(old: Any, new: Any) -> bool:
    """True when two bboxes differ by more than the jitter tolerance."""
    a = _bbox(old)
    b = _bbox(new)
    if a is None or b is None:
        return a != b
    for edge in ("left", "top", "right", "bottom"):
        if abs(a[edge] - b[edge]) > _BBOX_DIFF_TOLERANCE:
            return True
    return False


def _padded_region(
    value: Any, screenshot_size: Optional[Dict[str, int]], padding: int
) -> Dict[str, int]:
    bbox = _bbox(value) or _make_bbox(0, 0, 1, 1)
    region = _make_bbox(
        bbox["left"] - padding,
        bbox["top"] - padding,
        bbox["width"] + padding * 2,
        bbox["height"] + padding * 2,
    )
    return _clip_bbox(region, screenshot_size) if screenshot_size else region


def _scene_summary(nodes: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    fused = sum(1 for node in nodes.values() if len(node.get("sources") or []) > 1)
    return {
        "nodes": len(nodes),
        "controls": sum(1 for node in nodes.values() if node.get("kind") == "control"),
        "text": sum(1 for node in nodes.values() if node.get("kind") == "text"),
        "actionable": sum(1 for node in nodes.values() if node.get("actionable")),
        "fused": fused,
        "occluded": sum(
            1
            for node in nodes.values()
            if (node.get("state") or {}).get("occluded")
        ),
        "dialogs": sum(1 for node in nodes.values() if node.get("dialog")),
        "popups": sum(1 for node in nodes.values() if node.get("popup")),
    }


def _scene_nodes(scene: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    if isinstance(scene, dict) and isinstance(scene.get("nodes"), dict):
        return scene["nodes"]
    return {}


def _focused_ids(nodes: Dict[str, Dict[str, Any]]) -> List[str]:
    return sorted(
        node_id
        for node_id, node in nodes.items()
        if (node.get("state") or {}).get("focused")
    )


def _is_target(node: Dict[str, Any]) -> bool:
    if node.get("actionable"):
        return True
    state = node.get("state") or {}
    if state.get("focusable") or state.get("editable"):
        return True
    if "tree" in (node.get("sources") or []) and node.get("automation_id"):
        return True
    return "ocr" in (node.get("sources") or []) and bool(node.get("text") or node.get("name"))


def node_capabilities(node: Mapping[str, Any]) -> List[str]:
    """Return the scene-supported actions shared by targets and navigation."""
    role = _norm(node.get("role"))
    actions = " ".join(str(value).casefold() for value in node.get("actions") or [])
    state = node.get("state") or {}
    capabilities = []
    if state.get("focusable") or node.get("actionable"):
        capabilities.append("focus")
    if (state.get("editable") or "enter_text" in (node.get("actions") or [])
            or role in {"edit", "editcontrol", "text box", "textbox", "password edit"}):
        capabilities.append("enter_text")
    if role in {"check box", "checkbox", "toggle button", "radio button"} or "toggle" in actions:
        capabilities.append("toggle")
    if role in {"tree item", "expander"} or any(
        word in actions for word in ("expand", "collapse")
    ):
        capabilities.extend(("expand", "collapse"))
    if role in {"combo box", "combobox"}:
        capabilities.append("select_option")
    if role in {"table", "data grid", "datagrid", "grid"}:
        capabilities.append("select_row")
    return capabilities


def _is_interactive(node: Dict[str, Any]) -> bool:
    """True for genuine interactive controls, not static text or landmarks."""
    if _is_text_like(node):
        return False
    if node.get("actionable"):
        return True
    return bool((node.get("state") or {}).get("editable"))


def _framework_internal_target(
    nodes: Dict[str, Dict[str, Any]], node_id: str
) -> bool:
    """Hide toolkit template peers while retaining the semantic composite.

    Avalonia exposes some template implementation controls as ordinary AT-SPI
    buttons/list items. They are useful in the raw scene for diagnostics but
    are not stable product actions: scroll-bar line/page buttons, splitter
    chrome, CLR item containers, and the inner TextBox/icon of NumericUpDown.
    """
    node = nodes.get(node_id) or {}
    name = _norm(node.get("name"))
    role = _norm(node.get("role"))
    automation_id = _norm(node.get("automation_id"))

    if not automation_id and name in {
        "grid splitter",
        "gridsplitter",
        "line down",
        "line up",
        "page down",
        "page up",
        "position",
        "scroll viewer",
        "scrollviewer",
    }:
        return True
    if (
        not automation_id
        and role == "list item"
        and _looks_like_class_name(str(node.get("name") or ""))
    ):
        return True

    ancestor_id = node.get("parent_id")
    for _ in range(16):
        if not ancestor_id or ancestor_id not in nodes:
            break
        ancestor = nodes[ancestor_id]
        ancestor_role = _norm(ancestor.get("role"))
        ancestor_name = _norm(ancestor.get("name"))
        if ancestor_role == "spin button" and name in {
            "avalonia.controls.pathicon",
            "text box",
            "textbox",
        }:
            return True
        if role == "list item" and ancestor_name == "agent conversation":
            return True
        ancestor_id = ancestor.get("parent_id")
    return False


def _label_absorbed_by_ancestor(
    nodes: Dict[str, Dict[str, Any]], node_id: str
) -> bool:
    """True when a text node merely labels a clickable control.

    Cards and buttons render their caption as a text node sharing the same
    name; surfacing both as separate targets is redundant and ambiguous. The
    text is the container's label, so the container alone is the target. The
    container is found up the parent chain, or — because Avalonia renders card
    captions as siblings rather than descendants — by geometric containment in
    a same-label clickable control.
    """
    node = nodes.get(node_id)
    if node is None or not _is_text_like(node):
        return False
    label = _norm(node.get("name") or node.get("text"))
    if not label:
        return False
    parent_id = node.get("parent_id")
    while parent_id:
        parent = nodes.get(parent_id)
        if parent is None:
            break
        if parent.get("actionable") and _norm(parent.get("name") or parent.get("text")) == label:
            return True
        parent_id = parent.get("parent_id")
    bbox = _bbox(node.get("bbox"))
    if bbox is None:
        return False
    for other_id, other in nodes.items():
        if other_id == node_id or not other.get("actionable"):
            continue
        if _norm(other.get("name") or other.get("text")) != label:
            continue
        if _bbox_contains(_bbox(other.get("bbox")), bbox):
            return True
    return False


def _bbox_contains(
    outer: Optional[Dict[str, int]], inner: Dict[str, int]
) -> bool:
    """True when ``outer`` visually contains ``inner`` (and is larger)."""
    if outer is None:
        return False
    center_x = inner["left"] + inner["width"] / 2
    center_y = inner["top"] + inner["height"] / 2
    return (
        outer["left"] <= center_x <= outer["right"]
        and outer["top"] <= center_y <= outer["bottom"]
        and inner["width"] * inner["height"] < outer["width"] * outer["height"]
    )


def _query_auto_rank(node: Dict[str, Any], automation_id: str) -> int:
    """Match strength of an explicit query automation_id against a node (0 = none)."""
    auto = _norm(node.get("automation_id"))
    query_auto = _norm(automation_id)
    if not auto or not query_auto:
        return 0
    if query_auto == auto:
        return 5
    if _squash(query_auto) == _squash(auto):
        return 4
    if query_auto in auto or auto in query_auto:
        return 2
    return 0


#: The words calculators name their digit and operator buttons with, as a
#: screen reader reads them: KCalc's "One" and "Multiply", Windows
#: Calculator's "Plus" and "Multiply by". A query naming the symbol on the
#: button finds the button named for it.
_SPOKEN_SYMBOLS: Dict[str, Tuple[str, ...]] = {
    "0": ("zero",), "1": ("one",), "2": ("two",), "3": ("three",), "4": ("four",),
    "5": ("five",), "6": ("six",), "7": ("seven",), "8": ("eight",), "9": ("nine",),
    "+": ("add", "plus"), "-": ("subtract", "minus"), "−": ("subtract", "minus"),
    "*": ("multiply", "multiply by", "times"), "×": ("multiply", "multiply by", "times"),
    "/": ("divide", "divide by"), "÷": ("divide", "divide by"),
    "=": ("equals", "equal"), ".": ("decimal point", "decimal separator", "point"),
    "%": ("percent", "percentage"),
}


def _query_rank(node: Dict[str, Any], name: str) -> int:
    """Match strength of a normalized query name against a node (0 = none)."""
    query_name = _norm(name)
    labels = {_norm(node.get("name")), _norm(node.get("text"))}
    labels.discard("")
    if query_name in labels:
        return 3
    if labels.intersection(_SPOKEN_SYMBOLS.get(query_name, ())):
        # KCalc's "1" button is named "One": a click on "1" tied the hidden
        # 1/x, C1 and x·10^y buttons as names containing it, and offered
        # them as picks. The word outranks a substring, never the symbol's
        # own label.
        return 2
    auto = _norm(node.get("automation_id"))
    if auto and (query_name == auto or _norm_state(query_name) == _norm_state(auto)):
        return 2
    core = _without_ellipsis(query_name)
    if core and core in {_without_ellipsis(label) for label in labels}:
        # A control that opens a dialog says so with an ellipsis ("Open...",
        # "Save As…"); a query naming it without one names it, though never
        # as strongly as its whole label. Mousepad's "Open..." tied with
        # OpenCL and OpenGL Shading Language as substrings, ordered by node
        # id, and fell past the two matches the reply showed.
        return 2
    haystacks = labels | ({auto} if auto else set())
    if any(query_name in value for value in haystacks):
        return 1
    if auto:
        # Separator-free comparison binds "Agent Tools" to hyphenated and
        # camelCase automation ids (toggle-agent-tools-panel, AgentToolsPanel).
        squashed_name = _squash(query_name)
        if squashed_name and squashed_name in _squash(auto):
            return 1
    label_text = _norm(node.get("label_text"))
    if label_text:
        # An associated form label matches like an automation id, but never
        # outranks the node's own name (rank 3).
        if query_name == label_text:
            return 2
        if query_name in label_text or label_text in query_name:
            return 1
    return 0


def _without_ellipsis(label: str) -> str:
    """A normalized label without its trailing ``...`` or ``…``."""
    return re.sub(r"\s*(?:\.\.\.|…)$", "", label)


def _query_label_rank(node: Dict[str, Any], label_text: str) -> int:
    """Match a query label only against a control's associated form label."""
    associated = _norm(node.get("label_text"))
    if not associated:
        return 0
    if label_text == associated:
        return 3
    if label_text in associated or associated in label_text:
        return 1
    return 0


def _squash(value: Any) -> str:
    """Normalized text without separators: 'Agent Tools' → 'agenttools'."""
    return _norm_state(value).replace("_", "")


def _match_landmarks(nodes: Dict[str, Dict[str, Any]], within: str) -> set:
    """Node ids addressed by a ``within`` scope (id, label, or automation)."""
    needle = _norm(within)
    ids = set()
    for node_id, node in nodes.items():
        if node_id == within or _norm(node_id) == needle:
            ids.add(node_id)
            continue
        if _query_rank(node, needle) >= 1:
            ids.add(node_id)
    return ids


def _descends_from(
    nodes: Dict[str, Dict[str, Any]], node_id: str, scope_ids: set
) -> bool:
    """True when any strict ancestor of ``node_id`` is in ``scope_ids``."""
    seen = {node_id}
    parent = (nodes.get(node_id) or {}).get("parent_id")
    while parent and parent not in seen:
        if parent in scope_ids:
            return True
        seen.add(parent)
        parent = (nodes.get(parent) or {}).get("parent_id")
    return False


def _distinguishing_ancestor(
    nodes: Dict[str, Dict[str, Any]], node_id: str, tied_ids: set
) -> Optional[str]:
    """Nearest ancestor isolating ``node_id`` from the other tied matches.

    Walks the parent chain nearest-first and returns the first ancestor
    whose subtree contains this candidate but no other tied candidate — a
    ``within`` scope that resolves the ambiguity. ``None`` when no ancestor
    separates the ties (the root window never qualifies, since it contains
    all of them).
    """
    seen = {node_id}
    parent = (nodes.get(node_id) or {}).get("parent_id")
    while parent and parent not in seen:
        seen.add(parent)
        if not any(
            other != node_id and _descends_from(nodes, other, {parent})
            for other in tied_ids
        ):
            return parent
        parent = (nodes.get(parent) or {}).get("parent_id")
    return None


def _disambiguation_query(
    query: Dict[str, Any],
    node: Dict[str, Any],
    ancestor_id: Optional[str],
    index: int,
) -> Dict[str, Any]:
    """A ready-to-reissue query resolving one ambiguous match.

    Prefers the tightest isolating ancestor as a ``within`` scope; falls
    back to the original query plus a positional ``index`` when no ancestor
    separates the ties (the stable match ordering makes the pick
    deterministic).
    """
    name = str(query.get("name") or "").strip()
    if not name and _has_readable_text(node):
        # Only readable text can be searched for by name. A label that is
        # really a role or an accessible id produces a suggestion that finds
        # nothing, so an unlabelled row falls through to the positional form
        # below, which always re-resolves.
        name = node_label(node)
    if ancestor_id and name:
        suggestion: Dict[str, Any] = {"name": name, "within": ancestor_id}
        if query.get("role"):
            suggestion["role"] = query["role"]
        return suggestion
    return {**query, "index": index}


# Query keys for landmark-relative geometry.
_RELATIONS = ("above", "below", "left_of", "right_of")


def _horizontal_overlap(a: Dict[str, int], b: Dict[str, int]) -> int:
    return min(a["right"], b["right"]) - max(a["left"], b["left"])


def _vertical_overlap(a: Dict[str, int], b: Dict[str, int]) -> int:
    return min(a["bottom"], b["bottom"]) - max(a["top"], b["top"])


def _relation_gap(
    candidate: Dict[str, int], anchor: Dict[str, int], relation: str
) -> Optional[float]:
    """Primary-axis gap when candidate bears ``relation`` to anchor, else None.

    Relations require overlap on the cross axis, so diagonally-placed
    elements honestly match neither direction; the 4px tolerance absorbs
    border pixels. Distance is the gap between the facing edges.
    """
    if relation == "below":
        if (
            candidate["top"] >= anchor["bottom"] - 4
            and _horizontal_overlap(candidate, anchor) > 0
        ):
            return float(max(0, candidate["top"] - anchor["bottom"]))
    elif relation == "above":
        if (
            candidate["bottom"] <= anchor["top"] + 4
            and _horizontal_overlap(candidate, anchor) > 0
        ):
            return float(max(0, anchor["top"] - candidate["bottom"]))
    elif relation == "right_of":
        if (
            candidate["left"] >= anchor["right"] - 4
            and _vertical_overlap(candidate, anchor) > 0
        ):
            return float(max(0, candidate["left"] - anchor["right"]))
    elif relation == "left_of":
        if (
            candidate["right"] <= anchor["left"] + 4
            and _vertical_overlap(candidate, anchor) > 0
        ):
            return float(max(0, anchor["left"] - candidate["right"]))
    return None


def _anchor_landmarks(
    nodes: Dict[str, Dict[str, Any]], query: Dict[str, Any]
) -> Tuple[Dict[str, set], List[str]]:
    """Resolve relation anchors: (anchors_by_relation, failed_relations).

    Anchors are landmarks resolved like ``within`` (id, label, or
    automation id) and keep union semantics — a candidate may satisfy the
    relation against any matched anchor.
    """
    anchors: Dict[str, set] = {}
    failed = []
    for relation in _RELATIONS:
        value = str(query.get(relation) or "").strip()
        if not value:
            continue
        ids = _match_landmarks(nodes, value)
        if ids:
            anchors[relation] = ids
        else:
            failed.append(relation)
    return anchors, failed


def _spatial_filter(
    nodes: Dict[str, Dict[str, Any]], node_id: str, anchors: Dict[str, set]
) -> Optional[float]:
    """Distance when the node satisfies every requested relation, else None.

    With several anchors for one relation the nearest counts; with several
    relations (crosshair queries) the per-relation distances add up.
    """
    bbox = _bbox((nodes.get(node_id) or {}).get("bbox"))
    if bbox is None:
        return None
    total = 0.0
    for relation, anchor_ids in anchors.items():
        best = None
        for anchor_id in anchor_ids:
            anchor_bbox = _bbox((nodes.get(anchor_id) or {}).get("bbox"))
            if anchor_bbox is None:
                continue
            gap = _relation_gap(bbox, anchor_bbox, relation)
            if gap is not None and (best is None or gap < best):
                best = gap
        if best is None:
            return None
        total += best
    return total


# Roles that stay hierarchy roots even when geometrically contained.
_ADOPT_ROOT_ROLES = {"window", "dialog", "frame"}


def _adopt_geometric_parents(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Parent parentless nodes under the deepest bbox-containing control.

    Flat accessibility trees (Avalonia/WSLg) leave panel contents and
    OCR-only text nodes as roots, which makes landmark scoping useless.
    Adoption respects explicit parentage, never reparents top-level windows,
    prefers the smallest containing control (≈ deepest), and stays cycle-free
    by rejecting candidates that already descend from the adoptee.
    """
    for node_id, node in nodes.items():
        if node.get("parent_id"):
            continue
        if _norm(node.get("role")) in _ADOPT_ROOT_ROLES:
            continue
        if _is_popup_frame(node):
            # A popup's frame nobody owns is no part of the panel it covers.
            continue
        bbox = _bbox(node.get("bbox"))
        if bbox is None:
            continue
        center_x = bbox["left"] + bbox["width"] / 2
        center_y = bbox["top"] + bbox["height"] / 2
        area = bbox["width"] * bbox["height"]
        best: Optional[Tuple[float, str]] = None
        for candidate_id, candidate in nodes.items():
            if candidate_id == node_id or candidate.get("kind") != "control":
                continue
            candidate_bbox = _bbox(candidate.get("bbox"))
            if candidate_bbox is None:
                continue
            candidate_area = candidate_bbox["width"] * candidate_bbox["height"]
            if candidate_area <= area:
                continue
            if not _contains_point(candidate_bbox, center_x, center_y):
                continue
            if _is_ancestor(nodes, node_id, candidate_id):
                continue
            key = (candidate_area, candidate_id)
            if best is None or key < best:
                best = key
        if best is not None:
            node["parent_id"] = best[1]


def _contains_point(bbox: Dict[str, int], x: float, y: float) -> bool:
    return (
        bbox["left"] <= x <= bbox["right"]
        and bbox["top"] <= y <= bbox["bottom"]
    )


def _is_ancestor(
    nodes: Dict[str, Dict[str, Any]], ancestor_id: str, node_id: str
) -> bool:
    """True when ``ancestor_id`` is a strict ancestor of ``node_id``."""
    seen = {node_id}
    parent = (nodes.get(node_id) or {}).get("parent_id")
    while parent and parent not in seen:
        if parent == ancestor_id:
            return True
        seen.add(parent)
        parent = (nodes.get(parent) or {}).get("parent_id")
    return False


# A header is at most this tall; anything bigger is content, not a label.
_HEADER_MAX_HEIGHT = 64
# Allowed gap between a header's bottom edge and the top of the region it
# heads: a fixed base or a multiple of the header height, whichever is larger.
_HEADER_GAP_BASE = 120
_HEADER_GAP_PER_HEIGHT = 4
# Slight vertical overlap (borders, padding) is tolerated.
_HEADER_OVERLAP_TOLERANCE = 8


def _associate_headers(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Link header-sized labels to the nearest container directly below them.

    Header/content layouts (an "Agent Tools" bar above a sibling tool panel)
    are adjacency, not containment, so scoped queries cannot walk the
    hierarchy to reach them. The ``heads`` edge records the association —
    ``node["heads"] == [region_id]`` — without touching parentage. Only
    nodes with a real label (name or text) head regions; footers with no
    container below within the gap cap get none.
    """
    containers = [
        node_id
        for node_id, node in nodes.items()
        if node.get("children") and _bbox(node.get("bbox")) is not None
    ]
    for node_id, node in nodes.items():
        if _norm(node.get("role")) in _ADOPT_ROOT_ROLES:
            continue
        bbox = _bbox(node.get("bbox"))
        if bbox is None or bbox["height"] > _HEADER_MAX_HEIGHT:
            continue
        if not (str(node.get("name") or "").strip() or str(node.get("text") or "").strip()):
            continue
        area = bbox["width"] * bbox["height"]
        gap_cap = max(_HEADER_GAP_BASE, _HEADER_GAP_PER_HEIGHT * bbox["height"])
        best: Optional[Tuple[float, float, str]] = None
        for candidate_id in containers:
            if candidate_id == node_id:
                continue
            candidate_bbox = _bbox(nodes[candidate_id].get("bbox"))
            if candidate_bbox is None:
                continue
            candidate_area = candidate_bbox["width"] * candidate_bbox["height"]
            if candidate_area <= area:
                continue
            gap = candidate_bbox["top"] - bbox["bottom"]
            if gap < -_HEADER_OVERLAP_TOLERANCE or gap > gap_cap:
                continue
            overlap = min(bbox["right"], candidate_bbox["right"]) - max(
                bbox["left"], candidate_bbox["left"]
            )
            if overlap <= 0:
                continue
            key = (float(gap), float(candidate_area), candidate_id)
            if best is None or key < best:
                best = key
        if best is not None:
            node["heads"] = [best[2]]


def _expand_headed_regions(
    nodes: Dict[str, Dict[str, Any]], scope_ids: set
) -> set:
    """Union landmark ids with the regions those landmarks head."""
    expanded = set(scope_ids)
    for node_id in scope_ids:
        expanded.update((nodes.get(node_id) or {}).get("heads") or [])
    # Include popup subtrees anchored to a scope node (e.g. combo dropdown
    # items rendered in a separate AT-SPI popup root).
    for node_id, node in nodes.items():
        popup = node.get("popup")
        if popup and popup.get("anchor_node") in expanded:
            expanded.add(node_id)
    return expanded


def _is_scroller(node: Dict[str, Any]) -> bool:
    """True for scroll containers (AT-SPI scroll pane, UIA Scroll pattern)."""
    if _norm(node.get("raw_role")) == "scroll pane":
        return True
    if "scroll" in {_norm(action) for action in node.get("actions") or []}:
        return True
    return _norm(node.get("role")) == "pane" and "scrollviewer" in _norm(
        node.get("name")
    )

def _shared_scroll_geometry(
    node: Dict[str, Any], scroller: Dict[str, Any]
) -> tuple[Optional[Dict[str, int]], Optional[Dict[str, int]], bool]:
    """Target bounds and scroller viewport in one shared coordinate space.

    Provider reads may omit an out-of-window frame bbox, and captures clip
    the frame projection, so containment math must use the original bounds:
    screen-absolute ``screen_bbox`` when both sides carry it, else the
    window-relative ``bbox``. Returns ``(bounds, viewport, absolute)``;
    bounds or viewport is None when that side has no geometry in the shared
    space, and ``absolute`` says whether the pair is screen-global.
    """
    absolute = bool(node.get("screen_bbox") and scroller.get("screen_bbox"))
    key = "screen_bbox" if absolute else "bbox"
    return _bbox(node.get(key)), _bbox(scroller.get(key)), absolute


def _scroll_overflow(
    bounds: Dict[str, int], viewport: Dict[str, int]
) -> Optional[tuple[str, float]]:
    """Direction and pixel delta pulling ``bounds`` fully into ``viewport``.

    Vertical edges win over horizontal ones (wheel-first), and the delta is
    measured from the offending edge rather than the center, so a partially
    clipped row scrolls by its actual overhang instead of being declared
    done. Returns None when the bounds already sit fully inside the
    viewport (inclusive edges).
    """
    if (
        bounds["left"] >= viewport["left"]
        and bounds["top"] >= viewport["top"]
        and bounds["right"] <= viewport["right"]
        and bounds["bottom"] <= viewport["bottom"]
    ):
        return None
    if bounds["bottom"] > viewport["bottom"]:
        return "down", float(bounds["bottom"] - viewport["bottom"])
    if bounds["top"] < viewport["top"]:
        return "up", float(viewport["top"] - bounds["top"])
    if bounds["right"] > viewport["right"]:
        return "right", float(bounds["right"] - viewport["right"])
    return "left", float(viewport["left"] - bounds["left"])

def _associate_scrollers(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Record scroll-container ownership and viewport-clipped offscreen state.

    Scrolled-off content often keeps its full extents in the accessibility
    tree, so ``visible`` stays true for nodes the user cannot see. Each node
    gains ``scroll_parent`` — the nearest scroller ancestor — and nodes whose
    bbox overlaps that scroller's viewport by less than half their area are
    marked ``offscreen`` so agents (and act-time scroll-into-view) can tell
    they need scrolling.
    """
    scrollers = {node_id for node_id, node in nodes.items() if _is_scroller(node)}
    if not scrollers:
        return
    for node_id, node in nodes.items():
        if node_id in scrollers:
            continue
        scroller_id = None
        seen = {node_id}
        ancestor = node.get("parent_id")
        while ancestor and ancestor in nodes and ancestor not in seen:
            seen.add(ancestor)
            if ancestor in scrollers:
                scroller_id = ancestor
                break
            ancestor = nodes[ancestor].get("parent_id")
        if scroller_id is None:
            continue
        node["scroll_parent"] = scroller_id
        scroller = nodes[scroller_id]
        bounds, viewport, _ = _shared_scroll_geometry(node, scroller)
        if not bounds or not viewport:
            continue
        left = max(bounds["left"], viewport["left"])
        top = max(bounds["top"], viewport["top"])
        right = min(bounds["right"], viewport["right"])
        bottom = min(bounds["bottom"], viewport["bottom"])
        overlap = max(0, right - left) * max(0, bottom - top)
        area = max(1, bounds["width"] * bounds["height"])
        if overlap < 0.5 * area:
            node["state"]["offscreen"] = True


_WINDOW_NODE_ROLES = {"window", "dialog", "frame"}

# Top-level surfaces whose title is their identity: when the title changes
# outright, the surface was replaced (close+open), not retitled in place.
_SURFACE_NODE_ROLES = _WINDOW_NODE_ROLES | {"menu", "popup menu", "tooltip"}

# Per-edge slack when matching an inventory window's (decorated) X geometry
# to a window node's (client) AT-SPI screen bbox; absorbs the titlebar offset.
_WINDOW_RECT_TOLERANCE = 64


def _prebind_surface_window(
    node: Dict[str, Any],
    windows: Optional[Sequence[Dict[str, Any]]],
) -> None:
    """Bind a surface's native id before retained identity is resolved.

    Window metadata used to be associated only after ``identity.assign``.
    That made a newly opened native window at the same location look like a
    retitle of the old scene node. Geometry is the primary join; window roles
    also get the same exact-and-unique title fallback used by the later full
    metadata pass. Popup roles only bind popup-typed inventory, so the main
    window that geometrically contains an inline flyout cannot steal it.
    """
    role = _norm(node.get("role"))
    is_window = role in _WINDOW_NODE_ROLES
    is_popup = role in {"menu", "popup menu", "tooltip"}
    if not is_window and not is_popup:
        return

    candidates = [window for window in windows or [] if isinstance(window, dict)]
    if is_popup:
        candidates = [
            window
            for window in candidates
            if window.get("window_type") in _X11_POPUP_TYPES
        ]
    else:
        candidates = [
            window
            for window in candidates
            if window.get("window_type") not in _X11_POPUP_TYPES
        ]

    node_box = _bbox(node.get("screen_bbox")) or _bbox(node.get("bbox"))
    matches: List[Tuple[int, float, Dict[str, Any]]] = []
    if node_box is not None:
        for window in candidates:
            rect = _window_screen_rect(window)
            if rect is None:
                continue
            if is_popup:
                coverage = _coverage(node_box, rect)
                if coverage >= 0.5:
                    matches.append(
                        (
                            int(
                                bool(_norm(node.get("name")))
                                and _norm(node.get("name"))
                                == _norm(window.get("title"))
                            ),
                            coverage,
                            window,
                        )
                    )
            elif all(
                abs(node_box[edge] - rect[edge]) <= _WINDOW_RECT_TOLERANCE
                for edge in ("left", "top", "right", "bottom")
            ):
                error = sum(
                    abs(node_box[edge] - rect[edge])
                    for edge in ("left", "top", "right", "bottom")
                )
                matches.append(
                    (
                        int(
                            bool(_norm(node.get("name")))
                            and _norm(node.get("name"))
                            == _norm(window.get("title"))
                        ),
                        -float(error),
                        window,
                    )
                )
    if matches:
        _, _, matched = max(
            matches,
            key=lambda item: (
                item[0],
                item[1],
                -_safe_int(item[2].get("window_id"), 0),
            ),
        )
        if matched.get("window_id") is not None:
            node["window_id"] = matched.get("window_id")
        return

    if not is_window:
        return
    title = _norm(node.get("name"))
    if not title:
        return
    titled = [window for window in candidates if _norm(window.get("title")) == title]
    if len(titled) == 1 and titled[0].get("window_id") is not None:
        node["window_id"] = titled[0].get("window_id")


def _associate_occlusion(
    nodes: Dict[str, Dict[str, Any]],
    windows: Optional[Sequence[Dict[str, Any]]],
) -> None:
    """Flag nodes covered by a higher owned window.

    Popups and dialogs are separate X11 windows whose subtrees already
    appear in the pid-wide scene walk. EWMH z-order determines which owned
    windows are above each node's window; transient/modal ownership is the
    fallback when z-order is absent. Any node outside the occluder's own
    subtree whose screen bbox is at least half covered is marked
    ``state.occluded`` and gains an ``occluded_by`` edge naming that
    window. ``occluded`` stays sparse — only flagged nodes carry the key,
    so unflagged state dicts (and their fixtures) are untouched.
    """
    inventory = []
    for window in windows or []:
        if not isinstance(window, dict):
            continue
        rect = _window_screen_rect(window)
        if rect is not None:
            root = _window_node_root_by_native_id(
                nodes, window.get("window_id")
            ) or _window_node_root(nodes, rect)
            inventory.append((window, rect, root))
    if not inventory:
        return
    # Highest windows win when several overlap the same control.
    inventory.sort(
        key=lambda item: int(item[0].get("z_order", -1)), reverse=True
    )
    for node_id, node in nodes.items():
        node_root = _node_window_root(nodes, node_id)
        # Owner matching joins two different strategies: the node's window
        # root comes from tree traversal, each window's root from a 64px
        # geometry match against inventory rects. On coordinate-divergent
        # compositors (WSLg/Wayland) the geometry match can fail while the
        # tree ancestor is known — owner stays None and the z-order
        # comparison is skipped, degrading those nodes to the conservative
        # legacy rule below. That only ever *misses* occlusion flags, and
        # the coverage gate depends on the same coordinate agreement, so
        # the exposure is a narrow drift band; accepted for now.
        owner = next(
            (window for window, _, root in inventory if root == node_root),
            None,
        )
        owner_z = owner.get("z_order") if owner else None
        for window, rect, occluder_root in inventory:
            if node_id == occluder_root:
                continue
            if occluder_root and _descends_from(
                nodes, node_id, {occluder_root}
            ):
                continue
            candidate_z = window.get("z_order")
            if owner_z is not None and candidate_z is not None:
                if int(candidate_z) <= int(owner_z):
                    continue
            elif not window.get("modal") and window.get("transient_for") is None:
                # Without stacking data retain the conservative legacy rule.
                continue
            screen_bbox = _bbox(node.get("screen_bbox"))
            if not screen_bbox or _coverage(screen_bbox, rect) < 0.5:
                continue
            node["state"]["occluded"] = True
            node["occluded_by"] = {
                "window_id": window.get("window_id"),
                "title": str(window.get("title") or ""),
            }
            break


def _associate_window_metadata(
    nodes: Dict[str, Dict[str, Any]],
    windows: Optional[Sequence[Dict[str, Any]]],
) -> None:
    """Bind inventory identity, ownership, and z-order to scene window roots.

    One root is one window. A window is placed by its native id, else by its
    rectangle, else by its title, and the weaker evidence never takes a root
    that stronger evidence gave to another window: a title places a window
    only on a root nothing else was placed on, and only when no other listed
    window carries that title. An Avalonia message window has the title of
    the window that opened it; placed by that title, it turned the main
    window's root into the dialog, and the dialog was described with the
    main window's text and buttons.
    """
    listed = [
        window for window in windows or []
        if isinstance(window, dict) and _window_screen_rect(window) is not None
    ]
    placed: Dict[int, str] = {}
    for index, window in enumerate(listed):
        root_id = _window_node_root_by_native_id(nodes, window.get("window_id"))
        if root_id is not None:
            placed[index] = root_id
    by_id = set(placed.values())
    for index, window in enumerate(listed):
        if index in placed:
            continue
        root_id = _window_node_root(nodes, _window_screen_rect(window))
        if root_id is not None and root_id not in by_id:
            placed[index] = root_id
    taken = set(placed.values())
    titles = [_norm(window.get("title")) for window in listed]
    for index, window in enumerate(listed):
        if index in placed or titles.count(titles[index]) != 1:
            continue
        root_id = _window_node_root_by_title(nodes, window.get("title"))
        if root_id is not None and root_id not in taken:
            placed[index] = root_id
    for index, window in enumerate(listed):
        root_id = placed.get(index)
        if root_id is None:
            continue
        root = nodes[root_id]
        root["window_id"] = window.get("window_id")
        root["transient_for"] = window.get("transient_for")
        if window.get("z_order") is not None:
            root["z_order"] = int(window["z_order"])
        if window.get("modal"):
            root["state"]["modal"] = True


# Roles whose press answers a dialog; radio/checkbox descendants are choices
# the dialog presents, not actions that close it.
_DIALOG_BUTTON_ROLES = {"button", "toggle button"}
# Normalized roles that carry a dialog's static text (AT-SPI labels and
# headings normalize to ``text``; OCR-only text nodes are excluded below).
_DIALOG_TEXT_ROLES = {"text"}
# Editable descendants that make a dialog a prompt.
_DIALOG_EDIT_ROLES = {"edit", "password edit", "spin button"}
# A view of a folder's entries, and the entries it holds. A combo box's
# drop-down list is a choice of values, not such a view.
_DIALOG_ITEM_VIEW_ROLES = {"tree", "table", "tree table", "list"}
_DIALOG_ITEM_ROLES = {"table cell", "list item", "tree item"}
_DIALOG_MESSAGE_LIMIT = 240
# Word-boundary matched: substring hints like "no" would fire on "Snooze".
_CANCEL_LABEL_RE = re.compile(r"\b(?:cancel|no|close|stop|discard)\b")
_INFO_LABEL_RE = re.compile(r"\b(?:ok|close|dismiss|got it)\b")


def _is_off_screen(node: Dict[str, Any]) -> bool:
    """Report whether a node is in the tree but not on the screen.

    A toolkit keeps unrealized widgets accessible: GTK reports ``showing``
    clear and sentinel extents for a stack page the user never opened, and
    Avalonia does the same for collapsed content. ``_control_node`` already
    reconciles the raw flags with the geometry into ``visible``/``offscreen``
    — that reconciliation is the authority here, because a raw ``showing``
    flag is simply absent from most providers' state vocabulary.
    """
    state = node.get("state") or {}
    if state.get("offscreen") is True:
        return True
    return state.get("visible") is False


def _associate_dialogs(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Attach a purpose/buttons/message descriptor to dialog window roots.

    A window-role root qualifies when it is dialog-typed, modal, or owned
    (``transient_for``); plain top-level windows — the main app frame — stay
    undecorated so ``dialog`` remains sparse. The descriptor only distils
    facts the subtree already carries (buttons are action roles, message is
    the static text); ``purpose`` is a heuristic with an honest ``unknown``
    fallback rather than a guess. Runs after ``_associate_window_metadata``
    so the modal/transient facts it keys on are already bound.
    """
    for node_id, node in nodes.items():
        if _norm(node.get("role")) not in _WINDOW_NODE_ROLES:
            continue
        if not _is_dialog_root(node):
            continue
        node["dialog"] = _dialog_descriptor(nodes, node_id)


def _is_dialog_root(node: Dict[str, Any]) -> bool:
    if _norm(node.get("role")) == "dialog":
        return True
    if (node.get("state") or {}).get("modal"):
        return True
    return node.get("transient_for") is not None


def _dialog_descriptor(
    nodes: Dict[str, Dict[str, Any]], root_id: str
) -> Dict[str, Any]:
    buttons: List[Dict[str, Any]] = []
    texts: List[str] = []
    has_progress = False
    has_editor = False
    editors: List[str] = []
    has_item_view = False
    in_combo_box: set = set()
    for desc_id in _subtree_ids(nodes, root_id):
        if desc_id == root_id:
            continue
        desc = nodes.get(desc_id) or {}
        if "tree" not in (desc.get("sources") or []):
            continue  # OCR/vision-only nodes are not dialog structure.
        if _is_off_screen(desc):
            # GTK keeps unmapped stack pages and popover content in the
            # accessible tree (sentinel extents, ``showing`` clear), so a
            # chooser's message read "New bookmark / Remote location /
            # Server addresses are made up of a protocol prefix" — text no
            # agent could see.
            continue
        role = _norm(desc.get("role"))
        if role == "combo box":
            in_combo_box.update(_subtree_ids(nodes, desc_id))
        elif role in _DIALOG_ITEM_VIEW_ROLES and desc_id not in in_combo_box:
            has_item_view = has_item_view or any(
                _norm((nodes.get(child) or {}).get("role")) in _DIALOG_ITEM_ROLES
                and not _is_off_screen(nodes.get(child) or {})
                for child in desc.get("children") or ()
            )
        if role in _DIALOG_BUTTON_ROLES:
            label = _clip_effect_text(node_label(desc))
            if not _has_readable_text(desc):
                # An unnamed chooser button cannot be named by an agent and
                # only costs a bounded slot. This used to compare the label
                # against the dialog's accessible id, because node_label
                # echoed that id as the label; labels are readable text
                # now, so the condition is asked directly.
                continue
            state = desc.get("state") or {}
            entry = {
                "id": desc_id,
                "label": label,
                "enabled": bool(state.get("enabled")),
            }
            if role == "toggle button":
                # A chooser's path bar is toggle buttons (one per folder
                # segment); marking the role lets the agent surface drop
                # the bar without losing the action buttons.
                entry["toggle"] = True
            if state.get("checked") is True:
                # The path bar's segments are all on screen; only the
                # checked one is the folder the chooser is showing.
                entry["checked"] = True
            buttons.append(entry)
        elif role in _DIALOG_TEXT_ROLES:
            text = str(desc.get("text") or desc.get("name") or "").strip()
            if text:
                texts.append(text)
        elif role == "progress bar":
            has_progress = True
        elif role in _DIALOG_EDIT_ROLES and not (desc.get("state") or {}).get(
            "read_only"
        ):
            has_editor = True
            editors.append(desc_id)
    message = _clip_effect_text(" / ".join(texts), _DIALOG_MESSAGE_LIMIT)
    purpose, evidence = _classify_purpose(
        nodes[root_id],
        buttons,
        has_progress=has_progress,
        has_editor=has_editor,
        has_item_view=has_item_view,
    )
    descriptor: Dict[str, Any] = {
        "purpose": purpose,
        "purpose_evidence": evidence,
        "message": message,
        "buttons": buttons,
    }
    if (
        purpose == "file_chooser"
        and len(editors) == 1
        and any(_norm(button.get("label")) == "save" for button in buttons)
    ):
        # A save chooser's one field on screen takes the new name. The hint
        # said "the name field" without naming it, and 18 of 30 DeepSeek
        # save-copy runs spent 29 calls finding it: a find for role edit in
        # the dialog also met the hidden new-folder entry.
        descriptor["name_field"] = editors[0]
    return descriptor


def _subtree_ids(
    nodes: Dict[str, Dict[str, Any]], root_id: str
) -> List[str]:
    """Pre-order subtree walk (root first), cycle-safe."""
    order: List[str] = []
    stack = [root_id]
    seen = set()
    while stack:
        node_id = stack.pop()
        if node_id in seen or node_id not in nodes:
            continue
        seen.add(node_id)
        order.append(node_id)
        children = nodes[node_id].get("children") or []
        stack.extend(reversed(children))
    return order


def _classify_purpose(
    root: Dict[str, Any],
    buttons: List[Dict[str, Any]],
    *,
    has_progress: bool,
    has_editor: bool,
    has_item_view: bool = False,
) -> Tuple[str, str]:
    """Best-effort dialog purpose, first matching rule wins.

    Keywords match the title only — message text like "no errors found"
    would otherwise masquerade as an error dialog. A save dialog that is not
    a toolkit's file chooser (Qt's is a plain dialog) is read from its
    shape: a field for the name, a view of the folder's entries and a Save
    button.
    """
    raw_role = _norm(root.get("raw_role"))
    title = _norm(root.get("name"))
    labels = [_norm(button.get("label")) for button in buttons]
    cancel = any(_CANCEL_LABEL_RE.search(label) for label in labels)
    if raw_role in {"file chooser", "color chooser", "font chooser"}:
        return "file_chooser", f"raw_role={raw_role}"
    if has_progress:
        return "progress", "progress bar descendant"
    if raw_role == "alert":
        if re.search(r"\bwarn", title):
            return "warning", "raw_role=alert, title keyword:warn"
        return "error", "raw_role=alert"
    if re.search(r"\berror\b", title):
        return "error", "title keyword:error"
    if re.search(r"\bwarning\b", title):
        return "warning", "title keyword:warning"
    if has_editor and has_item_view and "save" in labels:
        return "file_chooser", "editable field, item view and a Save button"
    if has_editor and len(buttons) >= 2 and cancel:
        return "prompt", "editable field with cancel + affirmative buttons"
    if len(buttons) == 1 and _INFO_LABEL_RE.search(labels[0]):
        return "info", f"single button:{labels[0]}"
    if len(buttons) >= 2 and cancel:
        return "confirmation", "cancel + affirmative buttons"
    return "unknown", "no rule matched"


# How a file chooser is worked through its controls. Its location field
# appears only on Ctrl+L, and a chooser bound as a frame takes no key
# chords, so a model that reaches for the shortcut stalls; the rows and
# buttons are always there.
_FILE_CHOOSER_HOW = (
    "Pick a file or folder by its row: find {name: <file name>, role: "
    "'table cell'}, click_target that row, then the dialog's Open or Save "
    "button. To save under a new name, type it into the name field (its "
    "target is name_field, when listed). Key chords do not reach a chooser "
    "bound as a frame."
)


# How a save chooser saves under a new name. In 90 DeepSeek save-copy runs
# every one typed the name and clicked Save as two calls, and a fifth also
# searched the rows the hint above leads with: one ``type`` with ``submit``
# does both, and a row there only replaces a file or opens a folder.
_SAVE_CHOOSER_HOW = (
    "Save under a new name in one call: type it into name_field with "
    "submit {button: {name: 'Save', role: 'button'}} - it enters the name and "
    "presses Save, which closes the dialog. A row picks an existing file to "
    "replace or a folder to open. Key chords do not reach a chooser bound "
    "as a frame."
)


def collect_dialogs(scene: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Distill every dialog descriptor in ``scene`` into a flat list.

    Each entry carries the window identity (``window_id`` when the
    inventory matched, else None), title, modal flag, and the descriptor's
    purpose/evidence/message/buttons, so session surfaces and the
    observation bundle all speak from the same scene facts.
    """
    dialogs: List[Dict[str, Any]] = []
    nodes = _scene_nodes(scene)
    parents = {
        child: node_id
        for node_id, node in nodes.items()
        for child in node.get("children") or ()
    }
    savers = {
        node_id
        for node_id, node in nodes.items()
        if isinstance(node.get("dialog"), dict) and node["dialog"].get("name_field")
    }

    def inside_a_saver(node_id: str) -> bool:
        # A save chooser's file list is a chooser of its own; the row route
        # its hint leads with is not how the dialog around it saves.
        seen = {node_id}
        parent = parents.get(node_id)
        while parent is not None and parent not in seen:
            if parent in savers:
                return True
            seen.add(parent)
            parent = parents.get(parent)
        return False

    for node_id, node in nodes.items():
        descriptor = node.get("dialog")
        if not isinstance(descriptor, dict):
            continue
        how = None
        if descriptor.get("purpose") == "file_chooser":
            if descriptor.get("name_field"):
                how = _SAVE_CHOOSER_HOW
            elif not inside_a_saver(node_id):
                how = _FILE_CHOOSER_HOW
        dialogs.append(
            {
                "node_id": node_id,
                "window_id": node.get("window_id"),
                "title": node_label(node),
                "modal": bool((node.get("state") or {}).get("modal")),
                "owner_window": node.get("transient_for"),
                "purpose": descriptor.get("purpose"),
                **({"how": how} if how else {}),
                **({"name_field": descriptor["name_field"]} if descriptor.get("name_field") else {}),
                "purpose_evidence": descriptor.get("purpose_evidence"),
                "message": descriptor.get("message"),
                "buttons": list(descriptor.get("buttons") or []),
                **(
                    {
                        "pid": node["atspi_pid"],
                        "atspi_root_index": node.get("atspi_root_index"),
                        "atspi_index_path": node.get("atspi_index_path"),
                    }
                    if node.get("atspi_pid") is not None
                    else {}
                ),
            }
        )
    dialogs.sort(key=lambda entry: str(entry.get("node_id") or ""))
    return dialogs


# How a chooser is worked from a binding that refuses every target.
# Observation follows a dialog that is a window of its own (GTK 3, Qt) and
# holds its native window without its frame: the dialog's controls are
# refused as targets until an attach pairs the frame, and that binding reads
# them under ids of its own. Told to type into name_field, 3 of 5 DeepSeek
# runs on Mousepad sent that type from the binding that refused it, one
# call each before the attach.
_CHOOSER_ATTACH_FIRST_HOW = (
    "Attach this dialog before working it: this binding refuses its controls "
    "as targets (see limitations), and an id read here may not name the same "
    "control on the dialog's own binding. That attach's reply lists them, and "
    "a Save dialog's proposes the save in one call."
)


def route_choosers_through_their_attach(dialogs: List[Dict[str, Any]]) -> None:
    """Rewrite ``dialogs`` (from :func:`collect_dialogs`) in place for a
    binding that refuses every target.

    A chooser's ``how`` names a route through its controls and its
    ``name_field`` an id, and on such a binding both lead to a refusal. The
    ``how`` says to attach the dialog first, and the id is dropped: it is
    refused here and read again on the dialog's own binding.
    """
    for entry in dialogs:
        entry.pop("name_field", None)
        if entry.get("how"):
            entry["how"] = _CHOOSER_ATTACH_FIRST_HOW


# Anchor candidates: roles whose press/hover opens a popup.
_POPUP_ANCHOR_ROLES = {"combo box", "button", "menu item", "edit"}
# Descendant roles that are a popup's selectable entries.
_POPUP_ITEM_ROLES = {"menu item", "list item"}
# A popover's entries are whatever it labels: GNOME Text Editor's Open
# popover holds a search entry, an "Open New Document" button and a
# "No Recent Documents" label, and no menu or list items at all.
_POPOVER_ITEM_ROLES = _POPUP_ITEM_ROLES | {
    "button", "toggle button", "check box", "radio button", "link", "label",
}
# Roles of a control that owns a GTK4 popover as its own child.
_POPOVER_OWNER_ROLES = {"button", "toggle button"}
_POPUP_ITEMS_LIMIT = 12
# Max pixel gap between a popup and a plausible anchor control.
_POPUP_ANCHOR_GAP = 48
# X11 override-redirect surface types → popup type. Authoritative when an
# inventory window geometry-matches the popup node.
_X11_POPUP_TYPES = {
    "popup_menu": "menu",
    "dropdown_menu": "dropdown",
    "combo": "dropdown",
    "tooltip": "tooltip",
    "notification": "notification",
}


def _adopt_orphan_popups(
    nodes: Dict[str, Dict[str, Any]],
    windows: Optional[Sequence[Dict[str, Any]]],
) -> None:
    """Synthesize scene nodes for popup inventory with no tree exposure.

    Typed native popup surfaces (Linux or Windows) are authoritative even
    when AT-SPI/UIA exposes no corresponding node. Real Avalonia dropdowns
    add a second case: visible, untyped X11 override-redirect surfaces. Typed
    surfaces use ``native:popup-<wid>`` and their mapped type; the X11-only
    fallback retains ``x11:popup-<wid>`` and an honest ``unknown`` type. A
    deterministic native-window id makes appearance/disappearance produce
    real ``popups_opened``/``popups_closed`` effects.

    Runs after ``_adopt_geometric_parents`` and before the roots loop so
    adopted nodes get normal bookkeeping. Geometry identifies a nearby
    trigger; a native owner/transient handle is mapped back to its scene
    window when the platform supplies one.
    """
    anchors: Optional[List[Tuple[str, int, Dict[str, int]]]] = None
    for window in windows or []:
        if not isinstance(window, dict):
            continue
        window_type = window.get("window_type")
        mapped_type = _X11_POPUP_TYPES.get(window_type)
        typed = mapped_type is not None
        if typed:
            if window.get("viewable") is False:
                # An explicitly unmapped native surface is a closed popup.
                continue
        else:
            if window_type is not None and window_type != "normal":
                continue
            if window_type is None:
                # Untyped fallback: needs override-redirect evidence.
                if window.get("override_redirect") is not True:
                    continue
            else:
                # window_type == "normal": Avalonia PopupRoot reports this.
                # Accept only if override-redirect or untitled — titled
                # normal windows are real app windows, not popups.
                if (
                    window.get("override_redirect") is not True
                    and (window.get("title") or "").strip()
                ):
                    continue
            if window.get("viewable") is not True:
                # Fallback paths need positive visibility evidence.
                continue
        rect = _window_screen_rect(window)
        if rect is None:
            continue
        wid = window.get("window_id")
        if wid is None or str(wid).strip() in {"", "0"}:
            continue
        if any(
            node.get("window_id") is not None
            and str(node.get("window_id")) == str(wid)
            for node in nodes.values()
        ):
            # A tree popup was pre-bound before identity assignment.
            continue
        if anchors is None:
            # Computed lazily: builds without orphan surfaces (the common
            # case) skip the anchor-candidate pass entirely.
            anchors = _popup_anchor_candidates(nodes)
        node_id = (
            f"native:popup-{_slug(str(wid))}"
            if typed
            else f"x11:popup-{_slug(str(wid))}"
        )
        source = "native" if typed else "x11"
        node: Dict[str, Any] = {
            "id": node_id,
            "kind": "popup",
            "sources": [source],
            # "popup menu" is not in _WINDOW_NODE_ROLES, so the occlusion and
            # owner passes never treat this as a window root; _classify_popup
            # requires the tree source, so _associate_popups leaves the
            # descriptor below untouched; _is_target requires tree/ocr, so
            # the node never becomes a click target.
            "role": "popup menu",
            "raw_role": "",
            "automation_id": "",
            "name": str(window.get("title") or ""),
            "text": "",
            "value": None,
            "bbox": None,
            "screen_bbox": rect,
            "state": {"visible": True, "offscreen": False},
            "states": ["visible"],
            "actions": [],
            "actionable": False,
            "parent_id": None,
            "children": [],
            "confidence": 1.0,
            "ocr": [],
            "window_id": wid,
        }
        nodes[node_id] = node
        node["popup"] = {
            "type": mapped_type or "unknown",
            "type_evidence": (
                f"native window_type={window_type}, no accessibility node"
                if typed
                else "override-redirect x11 window, untyped, no AT-SPI"
            ),
            "anchor_node": _popup_anchor(nodes, node_id, anchors),
            "owner_window": _popup_owner(nodes, node_id, window, windows or []),
        }


def _associate_popups(
    nodes: Dict[str, Dict[str, Any]],
    windows: Optional[Sequence[Dict[str, Any]]],
) -> None:
    """Attach a type/anchor/owner descriptor to popup and flyout nodes.

    Detection is tree-first: ``popup menu`` nodes qualify, ``tooltip``
    nodes always do (the role itself is a transient hint surface), and
    ``menu`` nodes only with no menubar/menu ancestor (a bare menu is a
    flyout, not part of a menu bar). ``anchor_node`` is best-effort
    geometry proximity with an honest None; an X11 inventory window with a
    popup-ish ``_NET_WM_WINDOW_TYPE`` covering the popup refines the type
    and binds ``window_id``. Runs after ``_associate_dialogs`` so window
    metadata is already bound for the owner lookup.
    """
    anchors = _popup_anchor_candidates(nodes)
    for node_id, node in nodes.items():
        classified = _classify_popup(nodes, node_id, node)
        if classified is None:
            continue
        popup_type, evidence = classified
        inventory = windows or []
        x11 = _popup_x11_match(node, inventory)
        if _is_popup_frame(node):
            evidence = (
                "override-redirect x11 window holding a top-level accessible "
                f"frame of the application ({evidence})"
            )
        if x11 is not None:
            mapped = _X11_POPUP_TYPES.get(x11.get("window_type"))
            if mapped:
                evidence = f"x11 window_type={x11['window_type']} (tree: {evidence})"
                popup_type = mapped
            if node.get("window_id") is None:
                node["window_id"] = x11.get("window_id")
        descriptor: Dict[str, Any] = {
            "type": popup_type,
            "type_evidence": evidence,
            # A popover hangs inside the button that opened it, so its owner
            # is known exactly; GTK4 reports these boxes relative to their
            # parent, which makes proximity a guess.
            "anchor_node": (
                node.get("parent_id")
                if popup_type == "popover"
                else _popup_anchor(nodes, node_id, anchors)
            ),
            "owner_window": _popup_owner(nodes, node_id, x11, inventory),
        }
        if popup_type in {"menu", "dropdown", "popover"}:
            items = _popup_items(
                nodes, node_id,
                roles=_POPOVER_ITEM_ROLES if popup_type == "popover" else _POPUP_ITEM_ROLES,
            )
            if items:
                descriptor["items"] = items
        node["popup"] = descriptor


def _classify_popup(
    nodes: Dict[str, Dict[str, Any]],
    node_id: str,
    node: Dict[str, Any],
) -> Optional[Tuple[str, str]]:
    """Best-effort popup type for one node, or None when it is no popup."""
    if "tree" not in (node.get("sources") or []):
        return None
    role = _norm(node.get("role"))
    state = node.get("state") or {}
    # Missing geometry alone defaults these flags to false. Require native
    # state evidence before treating a retained menu definition as hidden.
    if (
        node.get("states")
        and state.get("visible") is False
        and state.get("showing") is False
    ):
        return None
    if role == "popup menu":
        list_items = 0
        menu_items = 0
        tooltips = 0
        for desc_id in _subtree_ids(nodes, node_id):
            if desc_id == node_id:
                continue
            desc = nodes.get(desc_id) or {}
            if "tree" not in (desc.get("sources") or []):
                continue
            desc_role = _norm(desc.get("role"))
            if desc_role == "list item":
                list_items += 1
            elif desc_role == "menu item":
                menu_items += 1
            elif desc_role == "tooltip":
                tooltips += 1
        if list_items > menu_items:
            return "dropdown", f"role=popup menu, body={list_items} list items"
        if menu_items:
            return "menu", f"role=popup menu, body={menu_items} menu items"
        if tooltips:
            return "tooltip", "role=popup menu, body=a tooltip"
        return "unknown", "role=popup menu, no item descendants"
    if role == "tooltip":
        ancestor_id = node.get("parent_id")
        seen = set()
        while ancestor_id and ancestor_id in nodes and ancestor_id not in seen:
            seen.add(ancestor_id)
            if _is_popup_frame(nodes[ancestor_id]):
                # The frame it is drawn in is the popup, and a tooltip.
                return None
            ancestor_id = nodes[ancestor_id].get("parent_id")
        # AT-SPI's tool tip role is by definition a transient hint
        # surface, wherever it hangs in the tree.
        return "tooltip", "role=tooltip"
    if role == "menu":
        ancestor_id = node.get("parent_id")
        seen = set()
        while ancestor_id and ancestor_id in nodes and ancestor_id not in seen:
            seen.add(ancestor_id)
            if _norm(nodes[ancestor_id].get("role")) in {
                "menubar",
                "menu",
                "menu item",
            }:
                return None
            ancestor_id = nodes[ancestor_id].get("parent_id")
        return "flyout", "role=menu, no menubar ancestor"
    if role == "panel":
        # GTK4 gives a popover (GNOME Text Editor's Open menu button) no
        # popup role: it is a panel added as a child of the menu button,
        # which turns expanded while it shows. Counted as no popup, a
        # reply said popups_opened 0 beside the popover's own controls.
        parent = nodes.get(node.get("parent_id") or "") or {}
        if (
            _norm(parent.get("role")) in _POPOVER_OWNER_ROLES
            and (parent.get("state") or {}).get("expanded") is True
        ):
            return "popover", f"role=panel inside an expanded {_norm(parent.get('role'))}"
    return None

def _popup_x11_match(
    popup: Dict[str, Any],
    windows: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Popup-typed inventory window covering the popup, or None.

    Only ``_X11_POPUP_TYPES`` windows qualify — the main window covers
    every popup geometrically but says nothing about its surface.
    """
    popup_box = _bbox(popup.get("screen_bbox")) or _bbox(popup.get("bbox"))
    if not popup_box:
        return None
    best: Optional[Tuple[float, int]] = None
    chosen: Optional[Dict[str, Any]] = None
    for window in windows:
        if not isinstance(window, dict):
            continue
        if window.get("window_type") not in _X11_POPUP_TYPES:
            continue
        rect = _window_screen_rect(window)
        if rect is None:
            continue
        coverage = _coverage(popup_box, rect)
        if coverage < 0.5:
            continue
        rank = (coverage, -_safe_int(window.get("window_id"), 0))
        if best is None or rank > best:
            best = rank
            chosen = window
    return chosen


def _popup_anchor_candidates(
    nodes: Dict[str, Dict[str, Any]]
) -> List[Tuple[str, int, Dict[str, int]]]:
    """Anchor-eligible controls as ``(node_id, flagged, box)`` tuples.

    Computed once per scene build — role/source filtering and bbox
    normalization do not depend on the popup being anchored.
    """
    candidates: List[Tuple[str, int, Dict[str, int]]] = []
    for node_id, node in nodes.items():
        if _norm(node.get("role")) not in _POPUP_ANCHOR_ROLES:
            continue
        if "tree" not in (node.get("sources") or []):
            continue
        box = _bbox(node.get("screen_bbox")) or _bbox(node.get("bbox"))
        if not box:
            continue
        state = node.get("state") or {}
        flagged = (
            0
            if state.get("focused") or state.get("expanded") or state.get("pressed")
            else 1
        )
        candidates.append((node_id, flagged, box))
    return candidates


def _popup_anchor(
    nodes: Dict[str, Dict[str, Any]],
    popup_id: str,
    candidates: List[Tuple[str, int, Dict[str, int]]],
) -> Optional[str]:
    """Nearest plausible trigger control adjacent to the popup, or None.

    A candidate qualifies when its screen box sits within
    ``_POPUP_ANCHOR_GAP`` px of the popup in one of the three common
    layouts — dropdown below the control, submenu right of it, or menu
    opening upward. Focused/expanded/pressed candidates win ties; no
    candidate within the gap means an honest None, not a guess.
    """
    popup = nodes.get(popup_id) or {}
    popup_box = _bbox(popup.get("screen_bbox")) or _bbox(popup.get("bbox"))
    if not popup_box:
        return None
    subtree = set(_subtree_ids(nodes, popup_id))
    best: Optional[Tuple[int, float, str]] = None
    for node_id, flagged, box in candidates:
        if node_id in subtree:
            continue
        distance = min(
            abs(popup_box["top"] - box["bottom"])
            + abs(popup_box["left"] - box["left"]),
            abs(popup_box["left"] - box["right"])
            + abs(popup_box["top"] - box["top"]),
            abs(box["top"] - popup_box["bottom"])
            + abs(popup_box["left"] - box["left"]),
        )
        if distance > _POPUP_ANCHOR_GAP:
            continue
        rank = (flagged, distance, node_id)
        if best is None or rank < best:
            best = rank
    return best[2] if best is not None else None


def _popup_owner(
    nodes: Dict[str, Dict[str, Any]],
    popup_id: str,
    x11: Optional[Dict[str, Any]],
    windows: Sequence[Dict[str, Any]],
) -> Optional[str]:
    """Scene id of the window root that owns the popup, or None.

    Tree parentage first; when the popup is a scene root, the matched X11
    surface's ``transient_for`` points at the owning inventory window,
    whose screen rect identifies the scene window root.
    """
    root = _node_window_root(nodes, popup_id)
    if root is not None:
        return root
    if not x11 or x11.get("transient_for") is None:
        return None
    owner_id = str(x11.get("transient_for"))
    for window in windows:
        if not isinstance(window, dict):
            continue
        if str(window.get("window_id")) != owner_id:
            continue
        rect = _window_screen_rect(window)
        if rect is not None:
            return (
                _window_node_root_by_native_id(nodes, owner_id)
                or _window_node_root(nodes, rect)
                or _window_node_root_by_title(nodes, window.get("title"))
            )
        return _window_node_root_by_native_id(
            nodes, owner_id
        ) or _window_node_root_by_title(nodes, window.get("title"))


def _is_popup_frame(node: Dict[str, Any]) -> bool:
    """A popup the toolkit publishes as a top level of its own, which the
    backend admitted and bound to the override-redirect X11 window it is
    drawn on. Avalonia's menus, flyouts and dropdowns are such a frame,
    ``PopupRoot``, beside the window that opened them."""
    address = node.get("atspi_index_path")
    return (
        _norm(node.get("role")) == "popup menu"
        and node.get("window_id") is not None
        and isinstance(node.get("atspi_root_index"), int)
        and isinstance(address, list)
        and len(address) == 1
    )


def _adopt_popup_frames(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Hang each popup frame under the window it belongs to: the one
    window-role root that is a top level of the same accessibility
    registration. With two such windows the popup could be either's, and it
    stays a root with no owner."""
    for node_id, node in nodes.items():
        if node.get("parent_id") or not _is_popup_frame(node):
            continue
        frames = [
            other_id
            for other_id, other in nodes.items()
            if other_id != node_id
            and not other.get("parent_id")
            and "tree" in (other.get("sources") or [])
            and _norm(other.get("role")) in _WINDOW_NODE_ROLES
            and other.get("atspi_root_index") == node.get("atspi_root_index")
            and isinstance(other.get("atspi_index_path"), list)
            and len(other["atspi_index_path"]) == 1
        ]
        if len(frames) == 1:
            node["parent_id"] = frames[0]


def _popup_items(
    nodes: Dict[str, Dict[str, Any]], popup_id: str,
    *, roles: Any = _POPUP_ITEM_ROLES,
) -> List[str]:
    """Labels of the popup's entries in ``roles``, capped and in tree order."""
    items: List[str] = []
    for desc_id in _subtree_ids(nodes, popup_id):
        if desc_id == popup_id:
            continue
        desc = nodes.get(desc_id) or {}
        if "tree" not in (desc.get("sources") or []):
            continue
        if _norm(desc.get("role")) not in roles:
            continue
        label = str(node_label(desc) or "").strip()
        if label:
            items.append(_clip_effect_text(label))
        if len(items) >= _POPUP_ITEMS_LIMIT:
            break
    return items


def collect_popups(scene: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Distill every popup descriptor in ``scene`` into a flat list.

    Each entry carries the popup identity (``window_id`` when an X11
    surface matched), label, type/evidence, anchor, and owner window, so
    session surfaces and the observation bundle speak from the same scene
    facts. ``items`` rides along sparsely for menus and dropdowns.
    """
    popups: List[Dict[str, Any]] = []
    nodes = _scene_nodes(scene)
    for node_id, node in nodes.items():
        descriptor = node.get("popup")
        if not isinstance(descriptor, dict):
            continue
        entry: Dict[str, Any] = {
            "node_id": node_id,
            "window_id": node.get("window_id"),
            "type": descriptor.get("type"),
            "type_evidence": descriptor.get("type_evidence"),
            "label": node_label(node),
            "anchor_node": descriptor.get("anchor_node"),
            "owner_window": descriptor.get("owner_window"),
        }
        owner_window = descriptor.get("owner_window")
        if owner_window and owner_window in nodes:
            owner_node = nodes[owner_window]
            owner_wid = owner_node.get("window_id")
            if owner_wid is not None:
                entry["owner_identity"] = str(owner_wid)
        if descriptor.get("items"):
            entry["items"] = list(descriptor.get("items") or [])
        popups.append(entry)
    popups.sort(key=lambda entry: str(entry.get("node_id") or ""))
    return popups


def _node_window_root(
    nodes: Dict[str, Dict[str, Any]], node_id: str
) -> Optional[str]:
    """Nearest window-role ancestor, including the node itself."""
    current = node_id
    seen = set()
    while current and current in nodes and current not in seen:
        seen.add(current)
        if _norm(nodes[current].get("role")) in _WINDOW_NODE_ROLES:
            return current
        current = nodes[current].get("parent_id")
    return None


def _window_screen_rect(window: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """Screen rect for an inventory window, or None without valid geometry."""
    geometry = window.get("geometry") or {}
    width = _safe_int(geometry.get("width"), 0)
    height = _safe_int(geometry.get("height"), 0)
    if width <= 0 or height <= 0:
        return None
    return _make_bbox(
        _safe_int(geometry.get("x"), 0),
        _safe_int(geometry.get("y"), 0),
        width,
        height,
    )


def _window_node_root(
    nodes: Dict[str, Dict[str, Any]], rect: Dict[str, int]
) -> Optional[str]:
    """Window-role node whose screen bbox matches ``rect`` (the occluder's
    own subtree root, exempt from occlusion), or None when unmatched."""
    for node_id, node in nodes.items():
        if _norm(node.get("role")) not in _WINDOW_NODE_ROLES:
            continue
        screen_bbox = _bbox(node.get("screen_bbox"))
        if not screen_bbox:
            continue
        if all(
            abs(screen_bbox[edge] - rect[edge]) <= _WINDOW_RECT_TOLERANCE
            for edge in ("left", "top", "right", "bottom")
        ):
            return node_id
    return None


def _window_node_root_by_title(
    nodes: Dict[str, Dict[str, Any]], title: Any
) -> Optional[str]:
    """Unique window-role node whose name exactly matches the X11 title.

    Fallback for windows whose AT-SPI bbox misses the X11 rect (the GTK
    in-process dialog's accessible extents include shadows/decoration, so
    the geometry matcher never fires); exact + unique keeps it honest.
    """
    wanted = _norm(title)
    if not wanted:
        return None
    matches = [
        node_id
        for node_id, node in nodes.items()
        if _norm(node.get("role")) in _WINDOW_NODE_ROLES
        and _norm(node.get("name")) == wanted
    ]
    return matches[0] if len(matches) == 1 else None


def _window_node_root_by_native_id(
    nodes: Dict[str, Dict[str, Any]], window_id: Any
) -> Optional[str]:
    """Unique window-role node already pre-bound to ``window_id``."""
    if window_id is None:
        return None
    matches = [
        node_id
        for node_id, node in nodes.items()
        if _norm(node.get("role")) in _WINDOW_NODE_ROLES
        and node.get("window_id") is not None
        and str(node.get("window_id")) == str(window_id)
    ]
    return matches[0] if len(matches) == 1 else None


_INPUT_ROLES = {
    "combo box",
    "combobox",
    "edit",
    "password edit",
    "spin button",
    "text box",
    "textbox",
}


def _is_input(node: Dict[str, Any]) -> bool:
    """Text-entry-like controls, including role-less Avalonia editables."""
    if _norm(node.get("role")) in _INPUT_ROLES:
        return True
    return bool((node.get("state") or {}).get("editable"))


def _associate_labels(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Link inputs to nearby text labels via ``labeled_by`` edges.

    Form layouts put the label left of or above its input, as siblings —
    containment cannot express the relationship. The nearest qualifying
    label (left-of first, then above, by gap then area) is recorded as
    ``labeled_by`` and its text copied to ``label_text`` so queries can
    match it without a graph lookup. Text inside the input's own bbox is
    excluded: that is placeholder content, not a label. So are nodes
    already consumed as validation error text (``validation_of``).
    """
    inputs = {node_id: node for node_id, node in nodes.items() if _is_input(node)}
    if not inputs:
        return
    labels = []
    for node_id, node in nodes.items():
        if not _is_text_like(node) or node.get("actionable"):
            continue
        if node.get("validation_of"):
            continue  # Validation error text is template content, not a label.
        if _norm(node.get("role")) in _ADOPT_ROOT_ROLES:
            continue
        text = str(node.get("name") or node.get("text") or "").strip()
        bbox = _bbox(node.get("bbox"))
        if not text or not bbox or bbox["height"] > 40:
            continue
        labels.append((node_id, text, bbox))
    if not labels:
        return
    for input_id, node in inputs.items():
        input_bbox = _bbox(node.get("bbox"))
        if input_bbox is None:
            continue
        best: Optional[Tuple[float, float, str, str]] = None
        for label_id, text, bbox in labels:
            if label_id == input_id or _descends_from(nodes, label_id, {input_id}):
                continue
            if _coverage(bbox, input_bbox) >= 1.0:
                continue  # Inside the input: placeholder, not a label.
            key = _label_gap_key(bbox, input_bbox)
            if key is None:
                continue
            candidate = (key[0], key[1], label_id, text)
            if best is None or candidate[:3] < best[:3]:
                best = candidate
        if best is not None:
            node["labeled_by"] = best[2]
            node["label_text"] = best[3]


_CLEAN_TAB_LABEL_RE = re.compile(r"^[^\w]+", re.UNICODE)


def _clean_tab_label(text: str) -> str:
    """Strip leading icon glyphs from tab header text."""
    return _CLEAN_TAB_LABEL_RE.sub("", text).strip()


def _looks_like_class_name(name: str) -> bool:
    """True if name looks like a .NET/Java class name, not a human label."""
    return "." in name and len(name) > 15


def _associate_tab_labels(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Derive human-readable labels for tab items with class-name-like names.

    Avalonia TabItems expose their ViewModel class name as the AT-SPI name.
    The visible tab text lives in a separate visual tree branch. This step
    finds text nodes whose screen_bbox center falls within the tab item's
    screen_bbox and copies the cleaned text to ``label_text`` so queries
    and candidate generation can use the human-visible label.
    """
    tab_items = {
        nid: node
        for nid, node in nodes.items()
        if _norm(node.get("role")) == "tab item"
        and _looks_like_class_name(str(node.get("name") or ""))
        and not node.get("label_text")
    }
    if not tab_items:
        return

    text_nodes: List[Tuple[str, str, Dict[str, int]]] = []
    for nid, node in nodes.items():
        if not _is_text_like(node):
            continue
        text = str(node.get("name") or node.get("text") or "").strip()
        if not text:
            continue
        sbbox = _bbox(node.get("screen_bbox") or node.get("bbox"))
        if not sbbox:
            continue
        text_nodes.append((nid, text, sbbox))
    if not text_nodes:
        return

    pad = 4
    for tab_id, tab_node in tab_items.items():
        tab_bbox = _bbox(tab_node.get("screen_bbox") or tab_node.get("bbox"))
        if not tab_bbox:
            continue
        tab_left = tab_bbox["left"] - pad
        tab_top = tab_bbox["top"] - pad
        tab_right = tab_bbox["left"] + tab_bbox["width"] + pad
        tab_bottom = tab_bbox["top"] + tab_bbox["height"] + pad

        best_text: Optional[str] = None
        best_overlap = 0.0
        for _tid, text, tbbox in text_nodes:
            cx = tbbox["left"] + tbbox["width"] / 2
            cy = tbbox["top"] + tbbox["height"] / 2
            if tab_left <= cx <= tab_right and tab_top <= cy <= tab_bottom:
                overlap_w = min(tbbox["left"] + tbbox["width"], tab_right) - max(tbbox["left"], tab_left)
                overlap_h = min(tbbox["top"] + tbbox["height"], tab_bottom) - max(tbbox["top"], tab_top)
                overlap = max(0.0, overlap_w) * max(0.0, overlap_h)
                if overlap > best_overlap:
                    best_overlap = overlap
                    best_text = text
        if best_text:
            cleaned = _clean_tab_label(best_text)
            if cleaned:
                tab_node["label_text"] = cleaned


def _label_gap_key(
    label: Dict[str, int], input_bbox: Dict[str, int]
) -> Optional[Tuple[float, float]]:
    """Rank a label's adjacency to an input: (gap, area), or None."""
    area = float(label["width"] * label["height"])
    horizontal_gap = input_bbox["left"] - label["right"]
    # Real form labels sit within a few pixels of their input; the 48px
    # reach leaves margin without catching unrelated status-bar text.
    if -8 <= horizontal_gap <= 48:
        center_delta = abs(
            (label["top"] + label["height"] / 2)
            - (input_bbox["top"] + input_bbox["height"] / 2)
        )
        if (
            center_delta <= max(12, 0.5 * input_bbox["height"])
            and label["height"] <= 1.5 * input_bbox["height"]
        ):
            return (float(horizontal_gap), area)
    vertical_gap = input_bbox["top"] - label["bottom"]
    if -4 <= vertical_gap <= 32:
        overlap = min(label["right"], input_bbox["right"]) - max(
            label["left"], input_bbox["left"]
        )
        if overlap > 0:
            return (1000.0 + float(vertical_gap), area)
    return None


def _is_validation_panel(node: Dict[str, Any]) -> bool:
    """Avalonia's DataValidationErrors template adorner."""
    return _norm(node.get("name")) == "datavalidationerrors"


def _associate_validation(nodes: Dict[str, Dict[str, Any]]) -> None:
    """Link DataValidationErrors panels to their inputs.

    Avalonia wraps every input in a DataValidationErrors adorner whose bbox
    matches (or contains) the input's; AT-SPI may flatten it parentless, so
    the match is geometric: each panel binds the input most covered by it
    (>=80%), each input keeps its tightest panel. A populated panel renders
    its error text as tree-sourced text descendants (verified against
    Avalonia 12.0.5); those join into the input's ``validation`` string and
    the message nodes are marked ``validation_of`` so label association
    never mistakes them for form labels. Empty panels only earn the
    ``validates`` edge — no ``validation`` key.

    Runs before ``_associate_labels``: geometric adoption can park a genuine
    label inside a big wrapping panel, so only nodes actually consumed as
    error text (from the input's tightest panel) may be marked.
    """
    panels = {
        node_id: node
        for node_id, node in nodes.items()
        if _is_validation_panel(node) and _bbox(node.get("bbox"))
    }
    if not panels:
        return
    inputs = {
        node_id: (node, _bbox(node.get("bbox")))
        for node_id, node in nodes.items()
        if _is_input(node)
    }
    inputs = {node_id: pair for node_id, pair in inputs.items() if pair[1]}
    if not inputs:
        return
    by_input: Dict[str, List[str]] = {}
    for panel_id, panel in panels.items():
        panel_bbox = _bbox(panel["bbox"])
        best: Optional[Tuple[float, float, str]] = None
        for input_id, (_, input_bbox) in inputs.items():
            coverage = _coverage(input_bbox, panel_bbox)
            if coverage < 0.8:
                continue
            overlap = _overlap_area(input_bbox, panel_bbox)
            candidate = (coverage, overlap, input_id)
            if best is None or candidate[:2] > best[:2]:
                best = candidate
        if best is not None:
            panel["validates"] = best[2]
            by_input.setdefault(best[2], []).append(panel_id)
    for input_id, panel_ids in by_input.items():
        tightest = min(
            panel_ids,
            key=lambda pid: _bbox(panels[pid]["bbox"])["width"]
            * _bbox(panels[pid]["bbox"])["height"],
        )
        messages = _validation_messages(nodes, tightest)
        if messages:
            nodes[input_id]["validation"] = "; ".join(text for _, text in messages)
            for message_id, _ in messages:
                nodes[message_id]["validation_of"] = input_id


def _validation_messages(
    nodes: Dict[str, Dict[str, Any]], panel_id: str
) -> List[Tuple[str, str]]:
    """(node id, error text) pairs rendered inside a DataValidationErrors panel.

    Two guards keep field content out of error text. Only a11y-tree content
    counts (OCR-only text could be the field's typed value), and the text
    must descend from the panel through a role-list ancestor: Avalonia
    renders errors in an ItemsControl inside the panel template, while a
    combo's selected-value text descends through plain presenters
    (verified on Avalonia 12.0.5 against both shapes).
    """
    messages = []
    seen = set()
    for node_id, node in nodes.items():
        if not _is_text_like(node):
            continue
        if "tree" not in (node.get("sources") or []):
            continue
        if not _descends_via_list(nodes, node_id, panel_id):
            continue
        text = str(node.get("name") or node.get("text") or "").strip()
        if text and text not in seen:
            seen.add(text)
            messages.append((node_id, text))
    return messages


def _descends_via_list(
    nodes: Dict[str, Dict[str, Any]], node_id: str, panel_id: str
) -> bool:
    """True when ``node_id`` descends from ``panel_id`` via a role-list hop."""
    seen = {node_id}
    via_list = False
    parent = (nodes.get(node_id) or {}).get("parent_id")
    while parent and parent not in seen:
        if parent == panel_id:
            return via_list
        seen.add(parent)
        if _norm((nodes.get(parent) or {}).get("role")) == "list":
            via_list = True
        parent = (nodes.get(parent) or {}).get("parent_id")
    return False


def _overlap_area(a: Dict[str, int], b: Dict[str, int]) -> float:
    """Intersection area of two bboxes (0 when disjoint)."""
    width = min(a["right"], b["right"]) - max(a["left"], b["left"])
    height = min(a["bottom"], b["bottom"]) - max(a["top"], b["top"])
    if width <= 0 or height <= 0:
        return 0.0
    return float(width * height)


def _match_entry(
    scene: Dict[str, Any],
    node_id: str,
    node: Dict[str, Any],
    rank: int,
    is_target: bool,
    distance: Optional[float] = None,
) -> Dict[str, Any]:
    entry = {
        "id": node_id,
        "label": node_label(node),
        "role": node.get("role") or "",
        "path": [entry["label"] for entry in ancestor_path(scene, node_id)],
        "bbox": node.get("bbox"),
        "state": node.get("state") or {},
        "target": is_target,
        "rank": rank,
        "validation": node.get("validation"),
    }
    if distance is not None:
        entry["distance"] = distance
    return entry


def _landmark_suggestions(nodes: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Named container nodes, offered when a ``within`` landmark misses."""
    suggestions = []
    for node_id, node in nodes.items():
        if not node.get("children"):
            continue
        label = node_label(node)
        if label:
            suggestions.append(
                {"id": node_id, "label": label, "role": node.get("role") or ""}
            )
    suggestions.sort(key=lambda item: (item["label"], item["id"]))
    return suggestions[:10]


def _target_suggestions(
    nodes: Dict[str, Dict[str, Any]],
    targets: Dict[str, Dict[str, Any]],
    scope_ids: Optional[set],
) -> List[Dict[str, Any]]:
    """Actionable labels under the scope, offered when nothing matches."""
    pool = targets.keys() if targets else [
        node_id for node_id, node in nodes.items() if node.get("actionable")
    ]
    suggestions = []
    for node_id in pool:
        if scope_ids is not None and not _descends_from(nodes, node_id, scope_ids):
            continue
        node = nodes.get(node_id)
        if not node:
            continue
        label = node_label(node)
        if label:
            suggestions.append(
                {"id": node_id, "label": label, "role": node.get("role") or ""}
            )
    suggestions.sort(key=lambda item: (item["label"], item["id"]))
    return suggestions[:10]


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().casefold())


_INPUT_NAME_SUFFIXES = ("input", "query", "search", "field", "textbox", "editor")


def _infer_role(role: str, name: str, state: Dict[str, Any]) -> str:
    """Infer a concrete role for role-less Avalonia controls.

    Avalonia exposes TextBox-likes over Linux AT-SPI with role ``unknown`` but a
    set editable state (or an input-like automation name). Promote those to
    ``text box`` so they read as actionable text entries instead of ``unknown``.
    """
    if _norm(role) not in {"", "unknown"}:
        return role
    if state.get("editable"):
        return "text box"
    if state.get("focusable") and _norm(name).endswith(_INPUT_NAME_SUFFIXES):
        return "text box"
    return role


def _norm_state(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _norm(value)).strip("_")


def _automation_id(value: Any) -> str:
    text = str(value or "").strip()
    return "" if text.casefold() in {"-1", "0", "none", "null"} else text


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", _norm(value)).strip("-")
    return text[:64] or "target"


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
