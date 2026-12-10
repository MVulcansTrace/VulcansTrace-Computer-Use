"""Action types and script validation.

The action schema is the contract between the AI (which writes scripts)
and the executor (which runs them). Every action is a JSON object with
at minimum a "type" field. Selector fields are embedded directly in the
action dict — same pattern as the WPF recorder.
"""

from __future__ import annotations

import difflib
import json
from typing import Any, Dict, List, Optional, Set

# ── Action types ──────────────────────────────────────────────

ACTION_TYPES: Set[str] = {
    "launch",
    "find_window",
    "click",
    "click_target",
    "click_text",
    "double_click",
    "right_click",
    "open_context_menu",
    "activate",
    "hover",
    "hover_text",
    "set_text",
    "set_value",
    "type_text",
    "focus",
    "enter_text",
    "toggle",
    "expand",
    "collapse",
    "select_option",
    "select_row",
    "select_cell",
    "invoke_menu_item",
    "scroll_into_view",
    "drag",
    "resize",
    "press_key",
    "relaunch_app",
    "select_combo",
    "click_tab",
    "wait",
    "screenshot",
    "scroll",
    "close_window",
    "list_windows",
    "switch_window",
    "wait_window",
    "dismiss_dialog",
    "dismiss",
    "close_app",
    "maximize",
    "discover",
    "diagnostics",
    "visual_probe",
    "assert_text",
    "assert_not_text",
    "assert_visual",
    "assert_screenshot_changed",
}

# ── Selector fields ───────────────────────────────────────────────────
# Any of these in an action dict form the selector for that action.
# The executor tries semantic fields first and uses ``bbox`` to preserve the
# exact observed control when otherwise-identical controls share a name/role.

SELECTOR_FIELDS: Set[str] = {
    "automation_id",
    "name",
    "text",        # backward compat with WPF recorder (maps to Name)
    "title",
    "title_re",
    "role",        # normalized: "button", "edit", "list" etc.
    "control_type",
    "class_name",
    "best_match",
    "index",       # 0-based, disambiguates duplicates
    "depth",
    "bbox",        # observed screen bbox; disambiguates duplicate tree controls
    "atspi_root_index",  # fresh provider root hint; semantic validation required
    "atspi_index_path",  # fresh provider child path; never authorizes alone
    "text_discriminator",  # retained content discriminator for unnamed controls
    "uia_identity",  # observed PID/HWND/runtime ID; exact live peer required
    # Visual fallback
    "visual",      # path to template PNG
    "confidence",  # match confidence threshold (0.0–1.0, default 0.8)
    "region",      # optional search region {left, top, width, height}
    "multiscale",  # search at multiple scales [0.8–1.2] (default False)
    # Coordinate + OCR fallback
    "coords",      # explicit [x, y] or {"x": x, "y": y} screen coordinates
    "ocr_text",    # text to find via OCR (click_text action)
    "target",      # agent-friendly target id from observe/candidates.json
}

#: Fields that address a control through the live accessibility/provider
#: tree. A request carrying one of these has a supported semantic route, so a
#: ``visual``/``ocr_text`` beside it is only a fallback.
SEMANTIC_ADDRESS_FIELDS: Set[str] = {
    "automation_id",
    "name",
    "text",
    "title",
    "title_re",
    "role",
    "control_type",
    "class_name",
    "best_match",
    "index",
    "depth",
    "atspi_root_index",
    "atspi_index_path",
    "text_discriminator",
    "uia_identity",
}

#: Action types that request a desktop mutation and can carry a pixel-derived
#: selector. Read-only actions (assert_visual, visual_probe, screenshot,
#: assertions) deliberately never appear here: a template they read is an
#: observation, not an input address.
PIXEL_MUTATING_ACTION_TYPES: Set[str] = {
    "click",
    "click_target",
    "click_text",
    "double_click",
    "right_click",
    "open_context_menu",
    "hover",
    "hover_text",
    "drag",
    "scroll",
    "select_row",
    "select_cell",
}

_OCR_ACTION_TYPES: Set[str] = {"click_text", "hover_text"}
_POINTER_ACTION_TYPES: Set[str] = {
    "click",
    "double_click",
    "right_click",
    "open_context_menu",
    "hover",
    "drag",
    "scroll",
}


def has_semantic_address(action: Dict[str, Any]) -> bool:
    """True when the action carries a live accessibility/provider address."""
    return any(
        action.get(field) is not None for field in SEMANTIC_ADDRESS_FIELDS
    )


def pixel_route_for_action(action: Dict[str, Any]) -> Optional[str]:
    """Name the pixel-derived input route the action would actually take.

    This is the *effective* route, not merely the presence of a field:

    * read-only assertions/probes and every non-mutating action are ``None``;
    * explicit ``coords`` wins over ``region``/``visual`` (raw best effort);
    * a bare ``region`` without ``visual``/``ocr_text`` is a raw bbox point;
    * a valid semantic selector beside ``visual`` keeps the semantic route -
      the pixel match is only a fallback, refused where it is actually used;
    * otherwise ``visual``/``ocr_text``/``click_text``/``hover_text`` name
      their pixel route.
    """
    action_type = str(action.get("type") or "")
    if action_type not in PIXEL_MUTATING_ACTION_TYPES:
        return None
    if action_type in _OCR_ACTION_TYPES:
        if action.get("text") is None and action.get("ocr_text") is None:
            return None
        if action.get("screenshot"):
            return "cached_screenshot_ocr"
        return "hover_text" if action_type == "hover_text" else "ocr_text"
    if action.get("coords") is not None:
        return None
    if action_type in _POINTER_ACTION_TYPES:
        if (
            has_semantic_address(action)
            or action.get("query") is not None
            or action.get("handle") is not None
        ):
            # A scene query/handle resolves to a live accessibility node
            # before dispatch; the session refuses that node only if it turns
            # out to be pixel-only.
            return None
        if action.get("visual"):
            if action_type == "drag":
                return "visual_drag"
            if action_type == "hover":
                return "hover"
            return "template"
        if action.get("ocr_text") is not None:
            return "ocr_text"
    return None


def retained_target_pixel_route(target: Dict[str, Any]) -> Optional[str]:
    """Classify a candidates.json/retained target record by its own kind.

    A ``tree`` target keeps its semantic route and returns ``None`` even when
    vision/OCR contributed text. Only records whose published suggestion is
    itself a template, proposal-coordinate or OCR click are pixel-derived.
    """
    if not isinstance(target, dict):
        return None
    kind = str(target.get("kind") or "")
    if kind in {"tree", "click_tab"}:
        return None
    if kind == "vision_proposal":
        return "scene_vision_proposal"
    if kind == "vision_template":
        return "scene_vision_template"
    if kind == "ocr_text":
        return "scene_ocr_target"
    suggested = target.get("suggested_action")
    selector = target.get("selector")
    if isinstance(selector, dict):
        if isinstance(target.get("proposal"), dict):
            return "scene_vision_proposal"
        if selector.get("visual"):
            return "scene_vision_template"
        if selector.get("ocr_text") is not None:
            return "scene_ocr_target"
    if isinstance(suggested, dict):
        if suggested.get("visual"):
            return "scene_vision_template"
        if suggested.get("ocr_text") is not None or (
            str(suggested.get("type") or "") == "click_text"
            and suggested.get("text") is not None
        ):
            return "scene_ocr_target"
    return None

# ── Fields that are NOT selectors or action metadata ──────────────────
# Used to extract the selector subset from an action dict.

META_FIELDS: Set[str] = {
    "type",
    "text_value",   # the text to type/set (not a selector)
    "value",        # combo value, tab name etc.
    "key",          # key name for press_key
    "seconds",      # wait duration
    "output",       # screenshot/diagnostics output path
    "wait",         # embedded smart-wait config
    "exe",          # launch path
    "args",         # launch argument list (structured launch)
    "arguments",    # alias for launch argument list
    "required",     # whether failure aborts the script (default True)
    "annotate",     # whether to draw overlays on screenshots
    "visuals",          # list of template paths for visual_probe
    "duration",         # stability duration for visual_stable wait
    "threshold",        # diff threshold for visual_stable wait
    "ocr_confidence",   # minimum OCR confidence for click_text
    "offset",           # optional {x, y} adjustment for click_text point
    "targets",          # inline target map for click_target
    "targets_file",     # path to candidates.json / observe output
    "query",            # semantic target address (sessions resolve it against the scene)
    "timeout",          # assertion timeout
    "poll_interval",    # assertion polling interval
    "baseline",         # assert_screenshot_changed image path
    "case_sensitive",   # OCR assertion matching
    "verify_text",      # optional OCR verification substring for type_text
    "relative",         # whether coords are window-relative (default True)
    "screenshot",       # pre-captured image for click_text OCR (avoids re-capture)
    "replace",          # enter_text replaces existing content (default True)
    "verify",           # semantic action verification mode / boolean
    "semantic_focus_only",  # refuse coordinate fallback during semantic text input
    "text_route",       # enter_text route chosen before preparation (DIRECT_SEMANTIC_TEXT_ROUTE)
    "checked",          # desired toggle state
    "expanded",         # desired expansion state
    "where",            # DataGrid row value constraints
    "row_text",         # DataGrid row text match
    "row_index",        # DataGrid row index
    "scene_file",       # current semantic scene for target-aware actions
    "window_id",        # native window identifier
    "present",          # desired wait_window presence
    "popup_capture_id",  # single-use receipt token; coords become popup-local
    "selection_replacement",  # click only: {container, initial_selection} - replace S0 in C with exactly {target}
    "close",            # dismiss_dialog closes instead of pressing Escape
    "button",           # mouse button for click variants: "left"/"right"/"middle" (default "left")
    "click_count",      # number of clicks for click variants (default 1; 2 = double-click)
    "grid",             # DataGrid selector alias (maps to automation_id)
    "column",           # select_cell: column header name
    "column_index",     # select_cell: 0-based column index
    "path",             # invoke_menu_item: menu label path ["File", "Export…"]
    "to",               # drag destination coords
    "width",            # resize: window width
    "height",           # resize: window height
}

#: ``enter_text`` ``text_route`` value: the whole-value replacement is one
#: object-addressed EditableText write verified from the same object, with
#: no window activation, reveal or focus preparation before it. Chosen by
#: ``type`` before any effect; a raw ``enter_text`` without it keeps its
#: preparation (a following keystroke step may rely on the focus it sets).
DIRECT_SEMANTIC_TEXT_ROUTE = "direct_semantic"


class ScriptError(Exception):
    """Raised when a script fails validation."""


def extract_selector(action: Dict[str, Any]) -> Dict[str, Any]:
    """Pull the selector fields out of an action dict.

    Returns a dict with only selector keys that have non-None values.
    """
    sel = {
        k: v
        for k, v in action.items()
        if k in SELECTOR_FIELDS and v is not None
    }
    bbox = sel.get("bbox")
    if isinstance(bbox, dict):
        if "width" not in bbox and "right" in bbox and "left" in bbox:
            bbox["width"] = bbox["right"] - bbox["left"]
        if "height" not in bbox and "bottom" in bbox and "top" in bbox:
            bbox["height"] = bbox["bottom"] - bbox["top"]
    return sel


# ── Selector-tier classification ──────────────────────────────────────
# The tier is produced at dispatch time, so journals and receipts carry tier
# provenance.
#
#   tier1  automation_id addressed (exact, robust)
#   tier2  semantic a11y-tree addressing (accessible name/role, tree: id)
#   tier3  visual addressing (template / OCR / contours / learned proposal)
#   tier4  raw coordinate addressing (explicit coords, fragile)
#   other  no selector (launch, wait, key presses, window management, …)
#
# The classifier follows the locator that actually authorized dispatch. A
# semantically resolved control that later invokes through its accessible
# action remains tier2; explicit coords or a bare region are tier4 even when
# the action also carries descriptive semantic fields.

TIER1 = "tier1"
TIER2 = "tier2"
TIER3 = "tier3"
TIER4 = "tier4"
TIER_OTHER = "other"

ACTION_TIERS = (TIER1, TIER2, TIER3, TIER4, TIER_OTHER)

# Semantic selector fields — any present without a stronger tier signal
# means tier2 (or tier1 when automation_id is among them).
_SEMANTIC_SELECTOR_FIELDS = SELECTOR_FIELDS - {
    "automation_id", "coords", "ocr_text", "target", "visual", "confidence",
    "region", "multiscale",
}


def classify_action_tier(
    action: Dict[str, Any],
    detail: Optional[Dict[str, Any]] = None,
    node: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Classify one dispatched action into the selector-tier vocabulary.

    Args:
        action: the action dict as dispatched (post-validation).
        detail: optional handler detail (``method`` is a last-resort signal).
        node: optional resolved scene/candidate node — enriches the tier-3
            sub-source (``source``/``provider_id``) when the caller has it.

    Returns:
        ``{"tier": one of ACTION_TIERS, "tier3_source": str | None}``.
    """
    result = {"tier": TIER_OTHER, "tier3_source": None}

    def _tier3(source: Optional[str]) -> Dict[str, Any]:
        return {"tier": TIER3, "tier3_source": source}

    # 1. Explicit visual selectors.
    if action.get("ocr_text") is not None:
        return _tier3("ocr")
    if action.get("visual") is not None:
        return _tier3("template")

    # 2. Explicit points and bare regions authorize a coordinate dispatch in
    #    the executor before it considers semantic selector fields.
    if action.get("coords") is not None or action.get("region") is not None:
        result["tier"] = TIER4
        return result

    # 3. Target ids carry their provenance in the namespace prefix
    #    (tree:/ocr:/vision:/x11: — see src/history/locator.py).
    target = action.get("target")
    if isinstance(target, str) and target:
        if target.startswith("vision:"):
            source = None
            proposal = (detail or {}).get("proposal")
            if node:
                proposal = node.get("proposal") or proposal
                source = node.get("source") or node.get("provider_id")
            if not source and isinstance(proposal, dict):
                source = proposal.get("source") or proposal.get("provider_id")
            if isinstance(source, str):
                source = source.removesuffix("_cv2").removesuffix("_lines")
                source = source.removesuffix("_registry")
            return _tier3(source or None)
        if target.startswith("ocr:"):
            return _tier3("ocr")
        if target.startswith("tree:"):
            result["tier"] = TIER2
            return result
        if target.startswith("x11:"):
            return result  # window management, not a selector resolution

    # Post-hoc truth handles actions without a provenance-bearing target id.
    # A vision: target may intentionally dispatch through its stamped region
    # center; that remains tier3 because the proposal authorized the point.
    dispatch_source = (detail or {}).get("source")
    if dispatch_source in {"coords", "region"}:
        result["tier"] = TIER4
        return result
    if dispatch_source == "visual":
        return _tier3("template")
    method = (detail or {}).get("method")
    if isinstance(method, str):
        if method == "coords_click":
            result["tier"] = TIER4
            return result
        if method.startswith("ocr:"):
            return _tier3("ocr")

    # 4. automation_id — in the action or inside a semantic query.
    query = action.get("query")
    if action.get("automation_id") is not None:
        result["tier"] = TIER1
        return result
    if isinstance(query, dict) and query.get("automation_id") is not None:
        result["tier"] = TIER1
        return result

    # 5. Any remaining semantic selector field (name/role/title/…) or a
    #    semantic query means tier2.
    if isinstance(query, dict) and any(
        query.get(key) is not None for key in ("name", "role", "title", "title_re")
    ):
        result["tier"] = TIER2
        return result
    if any(action.get(key) is not None for key in _SEMANTIC_SELECTOR_FIELDS):
        result["tier"] = TIER2
        return result

    return result


def validate_script(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Validate a parsed script dict. Returns the actions list.

    Raises ScriptError if the script is malformed.
    """
    if not isinstance(data, dict):
        raise ScriptError("Script must be a JSON/YAML object")

    actions = data.get("actions")
    if not isinstance(actions, list):
        raise ScriptError("Script must include an 'actions' list")

    if not actions:
        raise ScriptError("Script 'actions' list is empty")

    for i, action in enumerate(actions):
        _validate_action(action, i, root=data, total=len(actions))

    return actions


# What each action needs beyond a selector, as alternative groups: a tuple
# per group, satisfied by any one of its fields. This is what the
# unsupported-type error quotes, so the type-specific checks below stay the
# behaviour and ``test_every_required_field_group_is_enforced`` keeps the two
# from drifting apart.
_ACTION_REQUIRED_FIELDS: Dict[str, tuple[tuple[str, ...], ...]] = {
    "drag": (("to", "offset"),),
    "enter_text": (("value", "text_value", "text"),),
    "invoke_menu_item": (("path", "value"),),
    "press_key": (("key",),),
    "resize": (("width",), ("height",)),
    "scroll": (("direction",),),
    "select_cell": (
        ("where", "row_text", "row_index"),
        ("column", "column_index"),
    ),
    "select_option": (("value",),),
    "set_text": (("text_value", "text"),),
    "set_value": (("value",),),
    "switch_window": (("window_id", "title", "title_re"),),
    "wait_window": (("window_id", "title", "title_re"),),
}

#: The most presses one ``press_key`` asks for with ``repeat``: enough to walk
#: a menu or a list with the arrow keys, few enough that one call stays one
#: deliberate step. An identical press is never sent twice in a row on the
#: agent surface, so a key pressed again on purpose says so with ``repeat``.
PRESS_KEY_MAX_REPEAT = 20

# Names agents reached for that name a real capability we spell differently.
# Spelling distance cannot find these - 'hotkey' and 'press_key' share almost
# no characters - so the mapping is kept by hand from observed guesses
# (a guessed 'hotkey' ended a budgeted run).
_ACTION_TYPE_ALIASES: Dict[str, str] = {
    "hotkey": "press_key",
    "key": "press_key",
    "keypress": "press_key",
    "key_press": "press_key",
    "send_keys": "press_key",
    "keyboard": "press_key",
    "input_text": "type_text",
    "write": "type_text",
    "set_field": "set_text",
    "check": "toggle",
    "uncheck": "toggle",
    "menu": "invoke_menu_item",
    "open_menu": "invoke_menu_item",
    "select": "select_option",
    "move_window": "switch_window",
    "tap": "click",
    "press": "click",
    "left_click": "click",
}


#: What ``invoke_menu_item`` reads: its item's labels from the menu bar down,
#: as ``path``, or one label as ``value``. Its refusal and the advice for a
#: type that resolves to it both say so.
_MENU_ITEM_NEEDS = (
    "'invoke_menu_item' requires 'path', the menu labels from the menu bar "
    "down, or 'value' with one label"
)

#: Fields that address a control. ``invoke_menu_item`` reads none of them:
#: it finds its item by the labels in ``path``.
_CONTROL_ADDRESS_KEYS: Set[str] = {"query", "handle", "target"} | SEMANTIC_ADDRESS_FIELDS


def describe_action_fields(action_type: str) -> str:
    """Name what an action type needs, for an error a caller can act on."""

    groups = _ACTION_REQUIRED_FIELDS.get(action_type)
    if action_type == "select_row":
        return (
            "'select_row' takes a selector that names the row, or a container "
            "selector with 'where', 'row_text', or 'row_index'"
        )
    if action_type == "invoke_menu_item":
        return _MENU_ITEM_NEEDS
    if not groups:
        return f"'{action_type}' takes a target selector only"
    needs = " and ".join(
        " or ".join(f"'{field}'" for field in group) for group in groups
    )
    return f"'{action_type}' requires {needs}"


def resolve_action_type(action_type: str) -> str | None:
    """Resolve a caller's action type to a real one, or None.

    Shared so a misplaced type is recognised the same way wherever it sits:
    inside a nested field, or flattened beside the `action` envelope. An
    alias wins over a fuzzy match, which is why `key` resolves to
    `press_key` rather than to whatever sorts closest.
    """
    if not isinstance(action_type, str):
        return None
    if action_type in ACTION_TYPES:
        return action_type
    alias = _ACTION_TYPE_ALIASES.get(action_type.strip().casefold())
    if alias is not None:
        return alias
    close = difflib.get_close_matches(
        action_type.casefold(), sorted(ACTION_TYPES), n=1, cutoff=0.8
    )
    return close[0] if close else None


#: Action types whose requested mutation removes the selected window (or the
#: attached process). Deliberately matched by exact name, never by
#: ``resolve_action_type``'s fuzzy match: a mistyped type is refused, not
#: silently read as a close.
CLOSE_ACTION_TYPES: Set[str] = {"close_window", "close_app"}
_CLOSE_DISMISS_TYPES: Set[str] = {"dismiss_dialog", "dismiss"}


def is_close_action(action: Any) -> bool:
    """Whether ``action`` requests the removal of its own recipient.

    ``dismiss_dialog``/``dismiss`` is a close only with ``close: true``; its
    Escape form is a keystroke to a surface that still exists. A close has
    exactly one recipient, so nothing may act on its behalf after it.
    """
    if not isinstance(action, dict):
        return False
    kind = str(action.get("type") or "")
    if kind in CLOSE_ACTION_TYPES:
        return True
    return kind in _CLOSE_DISMISS_TYPES and bool(action.get("close"))


def close_left_unresolved(action: Any, outcome: Any) -> Optional[str]:
    """Why an unresolved close makes every later scripted action unsafe.

    ``outcome`` is the action's own published certainty (the trace entry's
    ``outcome``), never a status label. Only ``unknown`` stops the script: the
    request may have reached its recipient, so a later step would act on a
    desktop whose window set the close may have changed. A proven pre-send
    refusal (``not_applied``) leaves the desktop untouched and keeps the
    script's ordinary ``required`` handling.
    """
    if not is_close_action(action) or outcome != "unknown":
        return None
    return (
        "the close request may have reached its window and its outcome "
        "cannot be established; no later scripted action runs over it"
    )


def _misplaced_action_type(action: Dict[str, Any]) -> tuple[str, str] | None:
    """Find a valid action type sitting inside a nested field.

    An MCP caller sends one action, so ``{"query": {..., "type": "click"}}``
    is a placement mistake, not an unknown intent. The bare refusal named
    neither the key nor the value it was already holding, and a fresh agent
    read that as a dead end: it retried the same shape with a different
    value.
    """
    for key, value in action.items():
        if not isinstance(value, dict):
            continue
        nested = value.get("type")
        if isinstance(nested, str) and nested in ACTION_TYPES:
            return str(key), nested
    return None


def _menu_item_refusal(action: Dict[str, Any], index: int) -> str:
    """Say what an ``invoke_menu_item`` without ``path`` or ``value`` needs.

    A model addressed the item as it would a control, ``query: {name:
    "Save As...", role: "menu item"}``, and was told only "requires 'path'
    or 'value'": it dropped the menu and took another route. The refusal
    names the fields it sent that this action does not read and shows the
    call it meant, the label it gave (trimmed of a toolkit's padding) as the
    ``path``, or an example when it gave none.
    """
    unread = [key for key in action if key in _CONTROL_ADDRESS_KEYS]
    query = action.get("query")
    labels = [query.get("name"), query.get("text")] if isinstance(query, dict) else [query]
    labels += [action.get("name"), action.get("text")]
    label = next(
        (value.strip() for value in labels if isinstance(value, str) and value.strip()),
        None,
    )
    message = f"Action at index {index}: {_MENU_ITEM_NEEDS}"
    if unread:
        message += "; it does not read " + " or ".join(f"'{key}'" for key in unread)
    call = {"type": "invoke_menu_item", "path": [label] if label else ["File", "Save As..."]}
    lead = "The call you meant" if label else "For example"
    return f"{message}. {lead}: {json.dumps(call, ensure_ascii=False)}"


def _validate_action(
    action: Any,
    index: int,
    root: Dict[str, Any] | None = None,
    *,
    total: int | None = None,
) -> None:
    """Validate a single action dict."""
    where = "Action" if total == 1 else f"Action at index {index}"
    if not isinstance(action, dict):
        raise ScriptError(f"{where} must be an object")

    action_type = action.get("type")
    if not isinstance(action_type, str):
        misplaced = _misplaced_action_type(action)
        if misplaced is not None:
            key, value = misplaced
            raise ScriptError(
                f"{where} is missing a string 'type': {value!r} is inside "
                f"'{key}'. Move 'type' onto the action itself, beside "
                f"'{key}'."
            )
        raise ScriptError(f"{where} is missing a string 'type'")

    if action_type not in ACTION_TYPES:
        nearest = resolve_action_type(action_type)
        if nearest is not None:
            raise ScriptError(
                f"{where}: '{action_type}' is not supported. Use "
                f"'{nearest}' - {describe_action_fields(nearest)}. "
                f"Every type: {', '.join(sorted(ACTION_TYPES))}"
            )
        raise ScriptError(
            f"{where}: '{action_type}' is not supported. "
            f"Supported: {', '.join(sorted(ACTION_TYPES))}"
        )

    # Type-specific checks
    if action_type == "set_text" and "text_value" not in action and "text" not in action:
        raise ScriptError(
            f"Action at index {index}: 'set_text' requires 'text_value' or 'text'"
        )
    if action_type == "enter_text" and not any(
        key in action for key in ("value", "text_value", "text")
    ):
        raise ScriptError(
            f"Action at index {index}: 'enter_text' requires 'value', "
            "'text_value', or 'text'"
        )
    if action_type == "toggle" and "checked" in action and not isinstance(action["checked"], bool):
        raise ScriptError(
            f"Action at index {index}: 'toggle' field 'checked' must be boolean"
        )
    if action_type == "select_option" and "value" not in action:
        raise ScriptError(
            f"Action at index {index}: 'select_option' requires 'value'"
        )
    if action_type == "select_row" and not any(
        key in action
        for key in ("where", "row_text", "row_index", "query", "target", "name", "automation_id")
    ):
        # Either a container plus a row key, or a selector that resolves to
        # the row itself (the shape a native-Wayland click refusal advises).
        raise ScriptError(
            f"Action at index {index}: 'select_row' requires 'where', "
            "'row_text', or 'row_index', or a selector that names the row"
        )
    if action_type == "select_cell":
        if not any(key in action for key in ("where", "row_text", "row_index")):
            raise ScriptError(
                f"Action at index {index}: 'select_cell' requires 'where', "
                "'row_text', or 'row_index' to identify the row"
            )
        if "column" not in action and "column_index" not in action:
            raise ScriptError(
                f"Action at index {index}: 'select_cell' requires 'column' "
                "or 'column_index'"
            )
    if action_type == "set_value" and "value" not in action:
        raise ScriptError(
            f"Action at index {index}: 'set_value' requires 'value'"
        )
    if action_type == "invoke_menu_item":
        path = action.get("path")
        if path is None and "value" not in action:
            raise ScriptError(_menu_item_refusal(action, index))
        if path is not None and (
            not isinstance(path, list)
            or not path
            or not all(isinstance(segment, str) and segment for segment in path)
        ):
            raise ScriptError(
                f"Action at index {index}: 'invoke_menu_item' field 'path' "
                "must be a non-empty list of strings"
            )
    if action_type == "drag":
        if "to" not in action and "offset" not in action:
            raise ScriptError(
                f"Action at index {index}: 'drag' requires 'to' or 'offset'"
            )
        if not extract_selector(action):
            raise ScriptError(
                f"Action at index {index}: 'drag' requires a source: coords, "
                "region, visual, or a control selector"
            )
    if action_type == "resize":
        for dimension in ("width", "height"):
            value = action.get(dimension)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ScriptError(
                    f"Action at index {index}: 'resize' requires a positive "
                    f"integer '{dimension}'"
                )
    if "where" in action and not isinstance(action.get("where"), dict):
        raise ScriptError(
            f"Action at index {index}: 'where' must be an object"
        )
    if action_type in {"switch_window", "wait_window"} and not any(
        action.get(key) is not None for key in ("window_id", "title", "title_re")
    ):
        raise ScriptError(
            f"Action at index {index}: '{action_type}' requires 'window_id', "
            "'title', or 'title_re'"
        )
    if action_type == "scroll":
        if "direction" not in action:
            raise ScriptError(
                f"Action at index {index}: 'scroll' requires 'direction'"
            )
        if action.get("direction") not in {"up", "down", "left", "right"}:
            raise ScriptError(
                f"Action at index {index}: 'scroll' direction must be one of "
                f"up, down, left, right"
            )
    if action_type == "press_key" and "key" not in action:
        raise ScriptError(
            f"Action at index {index}: 'press_key' requires 'key'"
        )
    if "repeat" in action:
        repeat = action.get("repeat")
        if action_type != "press_key":
            raise ScriptError(
                f"{where}: 'repeat' is only valid on 'press_key' actions, not '{action_type}'"
            )
        if not isinstance(repeat, int) or isinstance(repeat, bool) or not 1 <= repeat <= PRESS_KEY_MAX_REPEAT:
            raise ScriptError(
                f"{where}: 'press_key' field 'repeat' must be an integer from 1 to "
                f"{PRESS_KEY_MAX_REPEAT}, the number of presses"
            )
    if action_type == "select_combo" and "value" not in action:
        raise ScriptError(
            f"Action at index {index}: 'select_combo' requires 'value'"
        )
    if action_type == "click_tab" and "value" not in action:
        raise ScriptError(
            f"Action at index {index}: 'click_tab' requires 'value'"
        )
    if action_type == "visual_probe" and "output" not in action:
        raise ScriptError(
            f"Action at index {index}: 'visual_probe' requires 'output'"
        )
    if action_type == "click_text" and "text" not in action and "ocr_text" not in action:
        raise ScriptError(
            f"Action at index {index}: 'click_text' requires 'text' or 'ocr_text'"
        )
    if "popup_capture_id" in action:
        token = action.get("popup_capture_id")
        if not isinstance(token, str) or not token:
            raise ScriptError(
                f"Action at index {index}: 'popup_capture_id' must be a "
                "non-empty opaque string"
            )
        if action_type != "click":
            raise ScriptError(
                f"Action at index {index}: 'popup_capture_id' is only valid "
                f"on 'click' actions, not '{action_type}'"
            )
    if "selection_replacement" in action:
        # The authority is interpreted and bound at admission (the session
        # issuer); a script carries only the request, whose shape this checks.
        if action_type != "click":
            raise ScriptError(
                f"Action at index {index}: 'selection_replacement' is only valid "
                f"on 'click' actions, not '{action_type}'"
            )
        if not isinstance(action.get("selection_replacement"), dict):
            raise ScriptError(
                f"Action at index {index}: 'selection_replacement' must be an "
                "object {container, initial_selection}"
            )
    if (
        action_type == "click_target"
        and "target" not in action
        and "query" not in action
    ):
        # A model wrote {"type": "click_target", "name": "Open", "role":
        # "button"} twice in two runs; the bare requirement cost it a call
        # each time. Query fields written beside the type are shown back
        # inside query.
        from ..sdk.navigation_contract import SEMANTIC_QUERY_FIELDS

        stray = {key: action[key] for key in SEMANTIC_QUERY_FIELDS if key in action}
        correction = (
            f"; {', '.join(stray)} belong inside 'query': "
            + json.dumps({"type": "click_target", "query": stray})
            if stray else ""
        )
        raise ScriptError(
            f"Action at index {index}: 'click_target' requires 'target' or 'query'{correction}"
        )
    if (
        action_type == "click_target"
        and "target" in action
        and not isinstance(action.get("target"), str)
    ):
        raise ScriptError(
            f"Action at index {index}: 'click_target' requires string 'target'"
        )
    if action_type == "hover_text" and "text" not in action and "ocr_text" not in action:
        raise ScriptError(
            f"Action at index {index}: 'hover_text' requires 'text' or 'ocr_text'"
        )
    if action_type == "assert_text" and "text" not in action and "ocr_text" not in action:
        raise ScriptError(
            f"Action at index {index}: 'assert_text' requires 'text' or 'ocr_text'"
        )
    if action_type == "assert_not_text" and "text" not in action and "ocr_text" not in action:
        raise ScriptError(
            f"Action at index {index}: 'assert_not_text' requires 'text' or 'ocr_text'"
        )
    if action_type == "assert_visual" and "visual" not in action:
        raise ScriptError(
            f"Action at index {index}: 'assert_visual' requires 'visual'"
        )
    if action_type == "wait" and "seconds" not in action:
        raise ScriptError(
            f"Action at index {index}: 'wait' requires 'seconds'"
        )
    if action_type == "launch" and "exe" not in action and not (root or {}).get("exe"):
        raise ScriptError(
            f"Action at index {index}: 'launch' requires 'exe' in action or script root"
        )
    if action_type == "launch" and "args" in action:
        args_val = action["args"]
        if not isinstance(args_val, list) or not all(isinstance(a, str) for a in args_val):
            raise ScriptError(
                f"Action at index {index}: 'launch' args must be a list of strings"
            )
