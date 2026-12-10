"""Pure MCP tool-surface selection and bounded agent projection."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Dict, List

from .script.schema import ACTION_TYPES, PRESS_KEY_MAX_REPEAT
from .sdk.navigation_contract import LOCAL_NAVIGATION_SCOPES

_EXPECT_PROP = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "focus": {"type": "string"},
        "window_opened": {"type": ["string", "object", "null"]},
        "window_closed": {"type": ["string", "object", "null"]},
        "dialog_opened": {"type": ["string", "object", "null"]},
        "popup_opened": {"type": ["string", "object", "null"]},
        "popup_closed": {"type": ["string", "object", "null"]},
        "control_added": {"type": ["string", "null"]},
        "control_removed": {"type": ["string", "null"]},
        "text_added": {"type": ["string", "object", "null"]},
        "text_removed": {"type": ["string", "object", "null"]},
        "state": {"type": "object"},
    },
    "description": (
        "Exact postcondition; values are strings, never booleans or counts; "
        "null expects none of that kind; for windows, dialogs and popups "
        "{} expects one, and for text some; "
        "omit unknown keys."
    ),
}

#: The handle field of a tool other than find, which documents it whole.
_HANDLE_POINTER = "matches[i].handle, passed unchanged; revalidated before dispatch."

#: Agent-surface descriptions of tools the full surface describes at length.
#: Each keeps the facts a model acts on: what the call does, what it refuses
#: and how its result reads.
_AGENT_DESCRIPTIONS = {
    "recover": (
        "Re-sync the active window, dismiss unexpected dialogs, re-observe, "
        "and report {recovered, dialogs, dismissed, remaining, observation}. "
        "Inventory dialogs get Escape (close_window with close=true); an "
        "alert in the attached window gets Escape there; a native dialog "
        "with no window id gets its own Cancel (else Close) button, never "
        "Discard/No/Save. Survivors are listed in remaining with their "
        "attach selectors, and recovered is false."
    ),
    "scroll_into_view": (
        "Scroll a node fully into its scroller's viewport without acting on "
        "it (bounded wheel, re-observe, re-resolve). ok and noop require "
        "fully_visible true: geometric containment, not the absence of "
        "covering windows. Failure codes: target_larger_than_viewport, "
        "scroll_geometry_unavailable, scroll_exhausted, not_scrollable "
        "(clipped, no scroller), or the resolution error when the node "
        "vanishes mid-scroll. A duplicate mutation reports its prior verdict "
        "without dispatching."
    ),
    "goal": (
        "Optional. Declare this session's goal in your own words: a ledger "
        "then rides on every later response, recording what receipts proved "
        "and what remains unverified, never repeating your claims. With no "
        "arguments it returns the goal and the whole ledger; "
        "{\"clear\": true} drops it."
    ),
}

#: The single-platform attach description; a federated surface has its own.
_LOCAL_ATTACH_DESCRIPTION = (
    "Launch or switch to one exact top-level window, keeping the backend and "
    "window history. Pass the selected windows[].attach value unchanged, plus "
    "your own explicit mode, as the whole tool input - never nested under an "
    "attach key - keeping exact JSON scalar types (string IDs stay strings). "
    "observe=false skips the post-attach observation. window_id with "
    "atspi_root+atspi_path is a paired binding: key chords and native reads "
    "go to the native window, accessibility targets to that frame - your "
    "chosen pairing, not a proven identity."
)


AGENT_TOOL_NAMES = (
    "goal",
    "windows",
    "attach",
    "brief",
    "find",
    "navigation_route",
    "observe",
    "act",
    "type",
    "recover",
    "scroll_into_view",
    "wait_delta",
    "ancestor_path",
    "close",
)


# Optional-group tools that also ride the bounded agent surface once their
# group is admitted; every other optional-group tool stays full-surface.
AGENT_OPTIONAL_TOOL_NAMES = (
    "compositor_windows",
    "compositor_capture",
    "compositor_click",
    "compositor_actions",
    "compositor_invoke",
    "compositor_focus",
    "compositor_key",
)

VISUAL_RESULT_TOOLS = {
    "observe",
    "attach",
    "act",
    "type",
    "recover",
    "scroll_into_view",
    "wait_delta",
}

#: Tools whose ``scope`` the serving session gates (``find`` and
#: ``navigation_route`` refuse an unserved one ``unsupported_scope``).
SCOPED_TOOL_NAMES = ("find", "navigation_route")


def serve_scopes(
    tools: List[Dict[str, Any]],
    *,
    federated: bool,
) -> List[Dict[str, Any]]:
    """Publish in each scoped tool's ``scope`` enum only the scopes served.

    A single-platform session refuses ``workspace`` - it has no second lane
    to merge - so a non-federated surface lists
    :data:`LOCAL_NAVIGATION_SCOPES`; a federated one keeps every scope. The
    served enum is what a caller, and the continuation predicate, reads to
    know whether a request's scope is one this surface can serve. Scoped
    tools are copied, never edited in place."""
    if federated:
        return tools
    served: List[Dict[str, Any]] = []
    for tool in tools:
        schema = tool.get("inputSchema")
        properties = schema.get("properties") if isinstance(schema, dict) else None
        scope = properties.get("scope") if isinstance(properties, dict) else None
        if (
            tool.get("name") in SCOPED_TOOL_NAMES
            and isinstance(scope, dict)
            and isinstance(scope.get("enum"), list)
        ):
            tool = copy.deepcopy(tool)
            served_scope = tool["inputSchema"]["properties"]["scope"]
            served_scope["enum"] = [
                value for value in served_scope["enum"]
                if value in LOCAL_NAVIGATION_SCOPES
            ]
        served.append(tool)
    return served


def agent_tool_definitions(
    tool_defs: List[Dict[str, Any]],
    *,
    federated: bool = False,
    bounded_names: Sequence[str] = AGENT_TOOL_NAMES,
) -> List[Dict[str, Any]]:
    """Project the bounded default agent surface without removing full diagnostics."""

    by_name = {str(tool["name"]): copy.deepcopy(tool) for tool in tool_defs}
    selected = serve_scopes(
        [by_name[name] for name in bounded_names if name in by_name],
        federated=federated,
    )
    selected_by_name = {str(tool["name"]): tool for tool in selected}
    semantic_handle_prop = copy.deepcopy(selected_by_name["type"]["inputSchema"]["properties"]["handle"])
    for tool in selected:
        verbosity = tool.get("inputSchema", {}).get("properties", {}).get("verbosity")
        if isinstance(verbosity, dict):
            verbosity["enum"] = ["compact"]
            verbosity["default"] = "compact"
            # The one value the enum allows says it.
            verbosity.pop("description", None)

    brief = selected_by_name["brief"]
    brief["description"] = (
        "Return one bounded, source-qualified workspace orientation with "
        "freshness and context-budget receipts; navigation is required "
        "here. An enter_text landmark may carry submit {name, role: "
        "'button'}: the one sibling button that submits it; pass it "
        "unchanged as type's submit.button."
    )
    brief_schema = brief["inputSchema"]
    brief_schema["properties"] = {"navigation": brief_schema["properties"]["navigation"]}
    brief_schema["required"] = ["navigation"]
    brief_schema["additionalProperties"] = False

    find = selected_by_name["find"]
    find["description"] = (
        "Locate one target or prove where it is. Put target fields only "
        "inside query, e.g. {query:{name:'Run',role:'button'}}; a goal "
        "belongs to navigation_route. Read-only unless realization.enabled "
        "(bounded provider/scroll/expansion). A non-null top-level next is "
        "the next call when it fits the task: pass its arguments unchanged "
        "with exact scalar types, adding only your own mode if "
        "postcondition.next_requires lists mode; it is a complete replay "
        "only when postcondition.requires_exact_next_replay is true. "
        "Absent, ambiguous, blocked and inconclusive results give no "
        "mutation authority. near_misses are not matches: replay "
        "postcondition.near_miss_exact_query, or one miss's exact "
        "observed.name as query.name, before attaching or acting. Ambiguous "
        "carries matches_total and postcondition.enumeration "
        "{shown,total,remaining_indexes}: narrow the query, read one row by "
        "query.index (0-based, in each row), or pass budget.max_results for "
        "the rest in more_matches. postcondition.population_filter_query: "
        "type the task's exact text into that control instead of "
        "enumerating. Pass matches[i].handle unchanged. "
        "postcondition.screen_text_unsearched true means the tree lacks the "
        "text, not the screen: act on exposed controls; do not repeat or "
        "relax that query. "
        # Only a federated surface serves the workspace scope.
        + (
            "matches[i].window names the lane and native window; in an "
            "ambiguous workspace result choose by window and attach only a "
            "window the task names. "
            if federated else ""
        )
        + "read_text: true adds each match's full text (16 KB cap) and "
        "full_name where observed.name was cut."
    )

    wait_delta = selected_by_name["wait_delta"]
    wait_delta["description"] = (
        "Wait for native desktop events to settle, then patch or resync the "
        "scene; optional expect takes act's effect vocabulary. Where the "
        "application sends no events (Avalonia) it reads the window until it "
        "has changed since the last action and is still, or the time is up: "
        "polled says which, appeared what."
    )
    find_schema = find["inputSchema"]
    find_schema["additionalProperties"] = False
    find_schema["properties"]["fresh"]["description"] = (
        "true only after a stale or provider refusal; false (default) reuses "
        "retained authority, which an unavailable probe never upgrades."
    )
    find_query_schema = find_schema["properties"]["query"]
    # Claude Code 2.1.243 drops MCP tools whose root input object uses oneOf.
    # Keep the same runtime exactly-one contract, but expose all address fields
    # in a provider-compatible root schema and return typed refusals at runtime.
    find_schema.pop("oneOf", None)
    for address_tool_name in ("type", "scroll_into_view"):
        address_tool = selected_by_name[address_tool_name]
        address_tool["inputSchema"].pop("oneOf", None)
    type_tool = selected_by_name["type"]
    type_tool["description"] = (
        "Enter or replace complete text (multiline included), verified by "
        "native readback, optionally submitting in the same call. "
        "Verification does not prove saving or submission; never replay an "
        "applied or unknown write. To verify a saved file, close the document "
        "and open it again: opening a file that is already open shows its "
        "buffer, not the saved file. Address the input with exactly one of "
        "handle, query or target; pass a returned reference unchanged as the "
        "only locator."
    )
    type_properties = type_tool["inputSchema"]["properties"]
    type_properties["query"]["description"] = "Semantic input address."
    type_properties["target"]["description"] = "Resolved input node id."
    type_properties["replace"]["description"] = (
        "true (default) replaces the whole input; false appends; "
        "{\"match\": \"<exact existing text>\"} edits that one occurrence "
        "byte-exactly, refusing if it is absent or repeated - prefer it for "
        "partial edits. With replace=true the editor decides the final "
        "newline: GNOME Text Editor adds one on save, so text ending in a "
        "newline saves two; others save the text as typed."
    )
    for address_tool_name in ("type", "scroll_into_view"):
        selected_by_name[address_tool_name]["inputSchema"]["properties"]["handle"]["description"] = (
            _HANDLE_POINTER
        )
    find_query_schema["additionalProperties"] = False
    find_query_schema["minProperties"] = 1

    act = selected_by_name["act"]
    act["description"] = (
        "Execute one script action. Replay a find's non-null top-level next "
        "unchanged first, adding only your own mode when "
        "postcondition.next_requires lists it; a handle does not replace its "
        "labeled query. With next null and one actionable match use "
        "{action:{type:'click',handle:<matches[i].handle>}}: the handle is "
        "the only locator - no authority object, handle_id, second locator "
        "or coords beside it. For visible text with no accessibility "
        "semantics use {action:{type:'click_text',text:'<exact complete OCR "
        "label>'}} before coordinates; never shorten the label. An exact "
        "coordinate is {action:{type:'click',coords:{x:X,y:Y}}}, never x/y "
        "beside action. For an action you built (next was null), put the "
        "expected transition in tool-level expect. A successful act returns "
        "fresh post-action state: use it instead of calling wait_delta or "
        "observe. settle, observe, verbosity, expect and retry go at the "
        "tool-input level, outside action. Never retry an unknown or "
        "ambiguous mutation."
    )
    act_schema = act["inputSchema"]
    act_schema["additionalProperties"] = False
    action_schema = act_schema["properties"]["action"]
    action_schema.update(
        {
            "description": (
                "One script action; type is required. Exactly one locator: "
                "handle, target id, query, OCR text, region or coords."
            ),
            "properties": {
                "type": {
                    "type": "string",
                    "enum": [
                        action_type
                        for action_type in (
                            "click",
                            "click_target",
                            "click_text",
                            "double_click",
                            "right_click",
                            "press_key",
                            "focus",
                            "toggle",
                            "expand",
                            "collapse",
                            "select_option",
                            "select_row",
                            "invoke_menu_item",
                            "dismiss_dialog",
                            "scroll",
                            "hover",
                        )
                        if action_type in ACTION_TYPES
                    ],
                    "description": (
                        "click: handle or coords; click_target: query or "
                        "target; click_text: an exact OCR label; press_key: "
                        "key, repeat N presses. Text input uses the type tool."
                    ),
                },
                "handle": {**copy.deepcopy(semantic_handle_prop), "description": _HANDLE_POINTER},
                # find documents each field of a query.
                "query": {
                    **copy.deepcopy(find_query_schema),
                    "properties": {
                        key: {k: v for k, v in field.items() if k != "description"}
                        for key, field in find_query_schema["properties"].items()
                    },
                },
                "target": {
                    "type": "string",
                    "description": "Retained target id; never a handle wrapper.",
                },
                "coords": {
                    "type": "object",
                    "properties": {
                        "x": {"type": "integer"},
                        "y": {"type": "integer"},
                    },
                    "required": ["x", "y"],
                    "additionalProperties": False,
                    "description": (
                        "Exact coordinate as {x:X,y:Y}; popup-local pixels "
                        "when popup_capture_id is set."
                    ),
                },
                "popup_capture_id": {
                    "type": "string",
                    "description": (
                        "One-use capture_id from observe's popup receipt: "
                        "coords become popup-local for one left click in that "
                        "popup; no other locator, relative or retry."
                    ),
                },
                "name": {"type": "string"},
                "role": {"type": "string"},
                "automation_id": {"type": "string"},
                "text": {"type": "string"},
                "ocr_text": {"type": "string"},
                "key": {"type": "string"},
                "repeat": {"type": "integer", "minimum": 1, "maximum": PRESS_KEY_MAX_REPEAT},
                "direction": {
                    "type": "string",
                    "enum": ["up", "down", "left", "right"],
                },
                "value": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "number"},
                        {"type": "boolean"},
                    ]
                },
                "checked": {"type": "boolean"},
                "region": {"type": "object"},
            },
            "required": ["type"],
        }
    )
    for tool_name in ("act", "type"):
        expect_owner = selected_by_name.get(tool_name)
        if expect_owner is None:
            continue
        expect_properties = expect_owner["inputSchema"].get(
            "properties",
            {},
        )
        if "expect" in expect_properties:
            expect_properties["expect"] = copy.deepcopy(_EXPECT_PROP)

    if federated:
        attach = selected_by_name["attach"]
        attach["description"] = (
            "Attach one exact federated windows[].attach selector: pass the "
            "selected value unchanged, including platform, plus your own "
            "explicit mode, as the complete tool input (Windows uses hwnd, "
            "WSLg window_id); keep exact JSON scalar types. Never replace "
            "it with active-window, PID, or translated selectors. After "
            "windows, attach is a guess unless a find returned that row as "
            "next; attach directly only when the task itself names this "
            "exact platform and native window title, and pass that title "
            "unchanged as title. Attachment proves native identity only; "
            "call brief after attach when orienting."
        )
    observe = selected_by_name["observe"]
    observe["description"] = (
        "Capture compact structured state only when brief or find cannot "
        "answer or a mutation needs fresh state. A uniquely associated X11 "
        "popup receipt advertising popup_capture_id authorizes exactly one "
        "{action:{type:'click',coords:{x:X,y:Y},popup_capture_id:<id>}} in "
        "popup-local pixels from that image; without that token an image "
        "authorizes no clicks and is never a parent-window screenshot. For "
        "other visual work, request a post-action image from an action or "
        "lifecycle tool."
    )
    observe_schema = observe["inputSchema"]
    observe_schema["properties"].pop("include_screenshot", None)
    observe_schema["additionalProperties"] = False
    route = selected_by_name["navigation_route"]
    route["description"] = (
        "Plan one bounded, non-executing multi-step route after a "
        "navigation brief. Use find for one target. A route never dispatches "
        "or reports success. When source.execution.direct_steps is true, "
        "replay steps[i].request in order, adding only your own explicit "
        "mode to each effectful step; when false, nothing here executes the "
        "route (source.execution.reason says why). Never turn a "
        "consumes_handles handle_id into act input; refresh brief after "
        "invalidation."
    )
    windows = selected_by_name["windows"]
    windows["description"] = (
        "List exact native windows: unattached, the desktop inventory with "
        "exact attach selectors; attached, that application's windows unless "
        "desktop=true. Attach only an entry whose platform and exact title "
        "the task names: pass its windows[].attach value unchanged, keeping "
        "exact JSON scalar types, plus your own explicit mode, as the whole "
        "tool input."
    )
    if not federated and "attach" in selected_by_name:
        selected_by_name["attach"]["description"] = _LOCAL_ATTACH_DESCRIPTION
    for name, description in _AGENT_DESCRIPTIONS.items():
        if name in selected_by_name:
            selected_by_name[name]["description"] = description

    for name in VISUAL_RESULT_TOOLS:
        tool = selected_by_name.get(name)
        if tool is None:
            continue
        include = tool["inputSchema"].get("properties", {}).get("include_screenshot")
        if isinstance(include, dict):
            include["description"] = "A PNG of the window; default false."
    return selected


def build_surface_manifest(
    base_tool_defs: Sequence[Dict[str, Any]],
    *,
    optional_tool_groups: Mapping[
        str,
        Sequence[Dict[str, Any]],
    ],
    negotiated_commands: Iterable[str],
    tool_surface: str,
    federated: bool,
    instructions: str,
    server_info: Mapping[str, Any],
) -> Dict[str, Any]:
    """Select one effective MCP catalog and retain its derivation authority.

    Base definitions are always present. Each optional group is admitted as a
    whole only when every command in that group was negotiated. The bounded
    agent projection runs after membership is fixed, so runtime and
    qualification cannot disagree about which definitions were projected.
    """

    if tool_surface not in {"agent", "full"}:
        raise ValueError("tool_surface must be 'agent' or 'full'")

    negotiated = frozenset(str(name) for name in negotiated_commands)
    tools = list(base_tool_defs)
    base_names = {str(tool["name"]) for tool in base_tool_defs}
    admitted_extra: List[str] = []
    group_receipts: Dict[str, Dict[str, Any]] = {}
    for group_name, group_definitions in optional_tool_groups.items():
        group_tools = list(group_definitions)
        group_names = [str(tool["name"]) for tool in group_tools]
        included = all(name in negotiated for name in group_names)
        group_receipts[str(group_name)] = {
            "tool_names": group_names,
            "included": included,
        }
        if included:
            tools.extend(group_tools)
            admitted_extra.extend(
                name for name in group_names if name not in base_names
            )
    if tool_surface == "agent":
        bounded_names = tuple(AGENT_TOOL_NAMES) + tuple(
            name for name in AGENT_OPTIONAL_TOOL_NAMES if name in admitted_extra
        )
        tools = agent_tool_definitions(
            tools, federated=federated, bounded_names=bounded_names,
        )
    else:
        tools = serve_scopes(tools, federated=federated)

    tool_names = [str(tool["name"]) for tool in tools]
    return {
        "tools": tools,
        "tool_names": tool_names,
        "tool_surface": tool_surface,
        "federated": bool(federated),
        "instructions": instructions,
        "server_info": copy.deepcopy(dict(server_info)),
        "negotiated_commands": sorted(negotiated),
        "optional_tool_groups": group_receipts,
    }


__all__ = [
    "AGENT_OPTIONAL_TOOL_NAMES",
    "AGENT_TOOL_NAMES",
    "SCOPED_TOOL_NAMES",
    "VISUAL_RESULT_TOOLS",
    "agent_tool_definitions",
    "build_surface_manifest",
    "serve_scopes",
]
