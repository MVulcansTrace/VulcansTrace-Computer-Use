"""Zero-dependency MCP (Model Context Protocol) stdio server.

Wraps a ``DesktopSession`` and speaks newline-delimited JSON-RPC 2.0 on
stdin/stdout, so MCP clients can drive the desktop through tools instead of
the raw JSONL session protocol. Only the tool surface is implemented —
``initialize``, ``ping``, ``tools/list``, and ``tools/call`` — which is
everything an agent client needs to observe and act.

stdout carries protocol messages only; diagnostics belong on stderr.
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO, Union

from . import mcp_agent_results as _mcp_agent_results
from .platform import dispatch_scope as _dispatch_scope
from . import mcp_surface as _mcp_surface
from .mcp_target_refs import (
    McpTargetReferences,
    TargetReferenceError,
    read_misplaced_handle,
    read_query_beside_type,
)
from .script.schema import PRESS_KEY_MAX_REPEAT
from .sdk import (
    MISSION_MANIFEST_JSON_SCHEMA,
    DesktopClient,
    InProcessClient,
    Request,
)
from .sdk.navigation_contract import (
    FIND_BUDGET_LIMITS,
    NAVIGATION_SCOPES,
    REALIZATION_MECHANISMS,
    ROUTE_BUDGET_LIMITS,
)
from .session import DesktopSession

MCP_PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {"name": "vulcanstrace-computer-use", "version": "0.1.0"}
_DEFAULT_IMAGE_GUIDANCE = (
    "request direct image content from an applicable action or lifecycle tool "
    "only when the task explicitly requires visual evidence. "
)
# Cold target selection. The scope a session can actually serve is not a
# style choice: `find` gates scope to {current_window, active_platform}
# unless a second lane is federated (session_observe.py, `unsupported_scope`).
# The default text therefore names the scope a single-platform session
# serves, and federation swaps in the workspace form. Naming `workspace`
# unconditionally made the instructed cold call a guaranteed refusal:
# 15 of 20 recorded lanes hit it, 10 of them on call 1.
_LOCAL_COLD_SELECTION = (
    "Cold target selection: if the task names only a workspace or control, "
    "first call `find` with the semantic target nested under `query` and "
    "`scope='active_platform'`, which covers every window this "
    "single-platform session can reach; do not call `windows` or attach an "
    "inventory guess. "
)
_FEDERATED_COLD_SELECTION = (
    "Cold target selection: if the task names only a workspace or control, "
    "first call `find` with the semantic target nested under `query` and "
    "`scope='workspace'`, which merges both federated lanes; do not call "
    "`windows` or attach an inventory guess. "
)
_COMPOSITOR_IMAGE_GUIDANCE = (
    "when compositor tools are exposed, their images may ground task-authorized "
    "actions even if no screenshot is requested. After a known not_applied "
    "native-route refusal, compositor_windows discovers capture targets. "
    "For a unique task-relevant actionable match with handle:null, pass "
    "handle_unavailable.query unchanged as act.action.query; resolve ambiguous "
    "results with find first. Unbound compositor popup pixels are read-only, "
    "not coordinates for a parent selection or act. An index identifies a "
    "node, not an unnamed menu item's purpose. find searches the accessibility "
    "tree, never a window's native command catalog: when a named find reports "
    "absent or inconclusive with native_actions_unsearched, read the window's "
    "a11y_address in compositor_windows - with a bus_name and object_path, "
    "compositor_actions reads its catalog (for example win.open); when either "
    "is null the toolkit publishes no root and the same commands are reached "
    "through its menus, so find role 'menu item' by name then act click. "
    "compositor_actions "
    "discovers exact native action names on a compositor-bound window root; "
    "compositor_invoke consumes that catalog's token and exact name, never "
    "a menu index or inferred alias. Verify the resulting state separately. "
    "In a cell explicitly started with --keyboard-input, compositor_focus "
    "activates one exact window and returns its image plus a keyboard_token. "
    "compositor_key consumes that token for one advertised navigation chord; "
    "focus is checked again at native dispatch. This is window-level keyboard "
    "authority, not pixel authority or an AT-SPI root binding. Use type for "
    "verified text entry and observe the resulting state after keys. "
    "A document viewer exposes its page text only through its own Search "
    "control, not the accessibility tree: when a find for document content "
    "is absent with screen_text_unsearched, open the viewer's Search, type "
    "the term there, and read the result rows. "
    "A viewer's page indicator names the page filling most of a continuous "
    "view; a search result row's own page label locates the hit, so report "
    "the page from the row and the highlighted text, not the indicator. "
    "Unknown input remains terminal. "
)
#: Names the full surface's `latest_state` tool, which the 14-tool agent
#: surface does not serve: kept out of the agent surface's instructions so
#: they never direct a call the server answers with "unknown tool".
_LATEST_STATE_GUIDANCE = (
    "For the cheapest re-orientation after reconnecting, call `latest_state` "
    "(returns this session's last full-observation summary without "
    "re-capturing; check `snapshot_current`). "
)
INSTRUCTIONS = (
    "Continuation gate: when a result contains a top-level `next` object "
    "with a string `command` and an object `arguments`, and that continuation "
    "matches the task, make it the immediate next tool call by passing exactly "
    "the returned `arguments` object, retaining exact JSON scalar types (string "
    "IDs stay strings, never coerced to numbers). It is complete as returned "
    "when `postcondition.requires_exact_next_replay` is true; when "
    "`postcondition.next_requires` lists only `mode`, it proposes an effectful "
    "call whose mode only you can choose: add your own explicit `mode` and "
    "change nothing else. Any other `next_requires` entry names what the "
    "returned request still lacks on this surface (`scope=a|b` lists the "
    "scopes it serves), so that `next` is guidance, never a request to replay "
    "unchanged. Do not add, remove, or edit "
    "expect, observe, verbosity, locator, or budget fields. If that call returns "
    "another top-level `next`, apply the same rule. Do not call a nested "
    "`then` early; a successful parent continuation promotes it to the next "
    "top-level request. A typed continuation remains authoritative for "
    "inconclusive, filter_required, and error-after-applied results. When "
    "`next` is null or is selection guidance without an arguments object, "
    "never infer mutation authority. "
    + _LOCAL_COLD_SELECTION
    +
    "Call `windows` first only when the task explicitly names both a platform "
    "and an exact native window title, then choose that entry and pass its "
    "`attach` value unchanged, plus your own explicit `mode`, as the complete "
    "tool input (attach is effectful: the selector alone is refused "
    "mode_required), retaining exact JSON scalar types (string IDs stay "
    "strings); do not wrap it in another `attach` key. A windows inventory "
    "has no automatic top-level "
    "continuation: select a returned `windows[].attach` only when the task "
    "names an exact platform and exact native window title. Otherwise report "
    "that task-bound window authority is missing rather than repeating the "
    "same cold find. "
    "Federated selectors include `platform` plus `window_id` (WSLg) or `hwnd` "
    "(Windows). Leave `observe=true` (native Wayland may instead "
    "return a live AT-SPI `title` + scoped `pid` selector because the compositor "
    "has no public window handle). Inspect the compact observation and targets, "
    "then use `type` for text entry or `act` for other script actions. Generic "
    "agent-surface observe calls return structured data only; "
    + _DEFAULT_IMAGE_GUIDANCE
    + "Do not discover or translate "
    "PIDs: native window identity is authoritative when present and VTCU "
    "reconciles X11/AT-SPI sandbox PIDs internally. Never invent or translate "
    "a PID; only replay the exact selector returned by `windows`. "
    "After navigation, use the new observation before targeting the next "
    "control. When a task supplies an exact provider automation id, put it "
    "unchanged in query.automation_id; put a human-visible accessible label "
    "in query.name. Never search an automation id as a name or a label as an "
    "automation id. Do not probe neighboring controls after an exact mutation "
    "succeeds. "
    "Text entry: a brief landmark with `capabilities` containing `enter_text` "
    "supports transactional `type`, even with a null label or a native pane "
    "role. Its `role` belongs in query.role, never query.name; an actionable "
    "document tab alone is not text authority and is not its editor. Choose the "
    "`enter_text` capability rather than guessing roles or labels. Briefs provide "
    "orientation, not fresh target authority: resolve the returned role plus "
    "task-relevant context with `find` and `return_handle=true`, then pass the "
    "returned `matches[i].handle` string unchanged to `type`. It is an opaque "
    "reference owned by this MCP session, not a JSON authority object or a "
    "diagnostic handle_id. Never reconstruct it or add another locator. "
    "References expire on MCP close/restart or bounded-store eviction; "
    "fresh native authority is still revalidated at every use. An unavailable "
    "reference refuses without searching or dispatching. Exact payload fidelity includes "
    "tabs, leading/trailing spaces, and any requested final newline. Compare "
    "the payload against the user task before sending: entry verification "
    "checks the submitted payload, not whether you copied the task correctly. Do "
    "not substitute coordinate clicks or batches of `press_key` calls for text "
    "entry. `replace=true` replaces the whole input; use `replace=false` only "
    "to append. Keep `verify='auto'`; omit `submit` for document editing, or "
    "include the submit button/key and `expect` in the same `type` call when "
    "needed. Entry verification is not proof of saving or submission. Never "
    "replay an applied or unknown write; follow any returned top-level `next`. "
    "Use `recover` only after the visible state diverges from the expected result. "
    "Bound searching using existing authority: for bounded orientation and "
    "target/location questions, use `brief` and `find`; `find` returns exact "
    "location, blocker, ambiguity, and generation-bound handle evidence. Use the "
    "current observation's text input or resolved handle directly, or derive "
    "one exact lookup from a brief's `enter_text` landmark. Do not keep "
    "searching for already located controls. Do not vary guessed roles or "
    "labels or repeat the same no-progress `find` without new authority. "
    "Use the returned exact `next` when compatible, visible grounded navigation "
    "when actually authorized, or stop with a bounded blocker if there is no "
    "supported way forward. Use `ancestor_path` only when a selected retained "
    "node needs extra ancestry evidence. Do not loop over low-level "
    "retained-scene queries or broaden to diagnostic tools when the "
    "bounded tools answer the question. "
    + _LATEST_STATE_GUIDANCE
    + "A `stale_scene` result means the retained snapshot is known to be behind; "
    "observe before using its node ids. For a non-executing, evidence-bound "
    "single-target plan, call `navigation_route` and submit only what its "
    "`source.execution` offers: when `compatible` is true, its embedded "
    "runner request with your own explicit `mode` added at each path "
    "`caller_mode` lists (a mission takes it inside each listed manifest "
    "request, never at its top); otherwise, when `direct_steps` is true, "
    "replay steps[i].request in order, changing nothing but adding your own "
    "explicit `mode` to each effectful step (class not `read`); when it "
    "offers neither, this surface cannot execute that route. A route cannot "
    "choose a mode; replan on any listed invalidation."
)
_AGENT_COMPLETION_INSTRUCTION = (
    " Completion gate: when the latest result has "
    "`postcondition.query_complete=true`, the user's requested evidence is "
    "proved, `next` is null, and no cleanup liability remains, stop calling "
    "tools and report the result. Do not repeat a definitive read merely to "
    "increase confidence. A non-null `next` or "
    "`postcondition.query_complete=false` is not completion."
)



_VERBOSITY_PROP = {
    "type": "string",
    "enum": ["compact", "full"],
    "description": "Response detail override for this call.",
}
_SEMANTIC_HANDLE_PROP = {
    "type": "string",
    "pattern": "^target:[0-9a-f]{32}:[1-9a-f][0-9a-f]{0,15}$",
    "maxLength": 56,
    "description": (
        "Opaque session handle (matches[i].handle); revalidated before "
        "dispatch; expires on close/restart or eviction."
    ),
}


TOOL_DEFS: List[Dict[str, Any]] = [
    {
        "name": "observe",
        "description": (
            "Capture a numbered state bundle (screenshot, UI tree, OCR, "
            "scene graph) and return its machine summary with state_delta. "
            "On Linux, nodes covered by a higher owned X11 window are flagged "
            "state.occluded with an occluded_by edge. Optional vision "
            "templates persist across observations until replaced or cleared."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "label": {"type": "string", "description": "Bundle label."},
                "verbosity": _VERBOSITY_PROP,
                "include_screenshot": {
                    "type": "boolean",
                    "description": ("Return the captured PNG as MCP image content (default true)."),
                },
                "since_revision": {
                    "type": "integer",
                    "minimum": 0,
                    "description": (
                        "Changes after this event revision instead of a full capture."
                    ),
                },
                "resync": {
                    "type": "boolean",
                    "description": ("Allow a full observation when events cannot be patched safely (default true)."),
                },
                "visuals": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Template paths fused into the scene as vision-backed region nodes."
                    ),
                },
            },
        },
    },
    {
        "name": "events",
        "description": (
            "Read normalized semantic desktop events after a revision without "
            "capturing the screen or walking the accessibility tree. Reports "
            "journal gaps and whether a full resync is required."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_revision": {"type": "integer", "minimum": 0},
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2048,
                },
            },
        },
    },
    {
        "name": "wait_delta",
        "description": (
            "Block on native desktop events until a quiescent burst, then "
            "incrementally patch or safely resync the semantic scene. "
            "Optional expect uses the same effect vocabulary as act/wait_for."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_revision": {"type": "integer", "minimum": 0},
                "timeout": {"type": "number", "minimum": 0},
                "quiescence": {"type": "number", "minimum": 0},
                "event_types": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "expect": {"type": "object"},
                "resync": {"type": "boolean"},
                "verbosity": _VERBOSITY_PROP,
            },
        },
    },
    {
        "name": "watch_status",
        "description": (
            "Report native event-source health, current/snapshot revisions, "
            "journal overflow, resync reasons, and scene staleness."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "act",
        "description": (
            "Validate and execute one script action (click_target, "
            "click_text, enter_text, press_key, ...), then patch or safely "
            "resync the retained scene. Target "
            "acts resolve against the latest observation automatically; a "
            "click_target may carry either a semantic 'query' object "
            "({name, label_text, role, within, above/below/left_of/right_of, "
            "index}) or an opaque session-bound target reference in "
            "action.handle. Reference use performs fresh authority revalidation "
            "and refuses drift before dispatch; it cannot be combined with "
            "another locator or replay policy. Ambiguous or unmatched queries "
            "fail with candidates without executing. Acting on a target "
            "occluded by a dialog/popup window still executes but returns a "
            "warning. Results carry an 'effects' summary (focus, windows, "
            "controls, text added/removed/changed, state flags, changed "
            "regions) so the action's transition can be verified without "
            "parsing the full observation. Supply an 'expect' object to have "
            "those effects checked. Add a 'retry' policy only for non-handle "
            "actions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "object",
                    "description": "Script action; 'type' is required.",
                    "properties": {"handle": _SEMANTIC_HANDLE_PROP},
                },
                "settle": {
                    "type": "number",
                    "description": "Post-action delay in seconds.",
                },
                "observe": {
                    "type": "boolean",
                    "description": "Re-observe after acting (default true).",
                },
                "include_screenshot": {
                    "type": "boolean",
                    "description": ("Return the post-action PNG as MCP image content (default true)."),
                },
                "verbosity": _VERBOSITY_PROP,
                "expect": {
                    "type": "object",
                    "description": (
                        "Optional expectations checked against the action's "
                        "effects: {focus, window_opened, window_closed, "
                        "dialog_opened, popup_opened, popup_closed, "
                        "control_added, control_removed, text_added, "
                        "text_removed, state}."
                    ),
                },
                "retry": {
                    "type": "object",
                    "description": (
                        "{max: 0-5 (default 2), recover: true, close: "
                        "false}: on error or unmet expect, resync, dismiss "
                        "dialogs, re-observe, re-execute; result carries "
                        "attempts[] and retries."
                    ),
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "wait_for",
        "description": (
            "Wait for an expect-style condition ({focus, "
            "window_opened, window_closed, dialog_opened, popup_opened, "
            "popup_closed, control_added, control_removed, "
            "text_added, text_removed, state}) holds relative to the scene "
            "at call time, or timeout. "
            "Uses native event batches when available and polling otherwise; "
            "one final full observation guards against a missed event. "
            "Extra key export_completed ({path|glob, stable_polls, min_age, "
            "max_age}) "
            "waits until a file exists, its (size, mtime) signature is stable "
            "across consecutive polls, and its mtime is old enough; by default "
            "the file must be written after the latest session action began "
            "(or after the wait began with no action), while optional max_age "
            "supports externally triggered exports — it ANDs with "
            "any scene keys and forces polling (filesystem writes emit no "
            "scene events); the last probe is reported under 'export'. "
            "Returns {status, satisfied, expectations, polls, elapsed, "
            "observation}. Use after actions with long-running effects "
            "instead of guessing a settle time; trigger the action with "
            "observe:false so the baseline pre-dates the result — a "
            "condition that already holds at call time never fires."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expect": {
                    "type": "object",
                    "description": (
                        "Expectations checked against each poll's effects: "
                        "{focus, window_opened, window_closed, "
                        "dialog_opened, popup_opened, popup_closed, "
                        "control_added, control_removed, text_added, "
                        "text_removed, state, export_completed}."
                    ),
                },
                "timeout": {
                    "type": "number",
                    "description": "Seconds to poll before giving up (default 10).",
                },
                "poll": {
                    "type": "number",
                    "description": ("Native-event quiescence or fallback floor between observations (default 0.5)."),
                },
                "verbosity": _VERBOSITY_PROP,
            },
            "required": ["expect"],
        },
    },
    {
        "name": "brief",
        "description": (
            "Re-orient from session state, without a screenshot or tree walk: "
            "the active window, open dialogs and popups, recent action "
            "outcomes. `navigation` adds every known window with landmarks "
            "and safe next reads, a reply larger than most. `attach` and each "
            "action already return an observation of the window, so brief is "
            "for re-orienting later, not right after them."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "acts": {
                    "type": "integer",
                    "description": ("Legacy recent-history count (default 5, max 20); ignored by a navigation brief."),
                },
                "navigation": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "fresh": {
                            "type": "boolean",
                            "description": (
                                "Receipted read-only fresh probes; never captures, "
                                "walks, focuses, scrolls, or sends input."
                            ),
                        },
                        "since_revision": {
                            "type": ["integer", "null"],
                            "minimum": 0,
                            "description": "Prior brief revision for exact known-window deltas.",
                        },
                        "max_bytes": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 16384,
                        },
                        "max_items": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 64,
                        },
                        "max_fresh_probes": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 4,
                        },
                        "deadline_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 2000,
                        },
                    },
                },
            },
        },
    },
    {
        "name": "goal",
        "description": (
            "Optional. Declares this session's goal in your own words and "
            "arms a ledger that then rides on every later response, recording "
            "what tool receipts proved and what remains unverified; it never "
            "repeats your claims. With no arguments, returns the goal and the "
            "whole ledger (every established and unverified entry); "
            "{\"clear\": true} drops it."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "goal": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Observable end state, not a plan of clicks; at most 240 characters.",
                },
                "clear": {
                    "type": "boolean",
                    "description": "Drop the goal and its derived ledger facts.",
                },
            },
        },
    },
    {
        "name": "latest_state",
        "description": (
            "Cheap historical re-orientation: read this process's last "
            "full-observation summary from <output>/latest.json without "
            "capturing. Returns {status, data, revision, scene_revision, "
            "current_revision, scene_stale, snapshot_current}. Files left "
            "by an earlier process are ignored. Observe when "
            "snapshot_current is false."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_node",
        "description": (
            "Return one scene-graph node by its stable id (no capture, no "
            "OCR). Returns {status:'ok', node: <compact record>} or "
            "{status:'no_scene'|'stale_scene'|'not_found'}."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "string",
                    "description": "Stable scene id (e.g. 'tree:findings').",
                },
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "by_role",
        "description": (
            "List every node whose role matches (case-insensitive exact). "
            "Pure retained-scene lookup; capped at 50 results and returns "
            "stale_scene when known events have invalidated the snapshot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "description": "Role, e.g. 'button', 'list item', 'combo box'.",
                },
            },
            "required": ["role"],
        },
    },
    {
        "name": "by_label",
        "description": (
            "List nodes whose name/text/label_text/automation_id contains "
            "the substring (case-insensitive). Capped at 50 results; returns "
            "stale_scene when the retained snapshot is known stale."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {
                    "type": "string",
                    "description": "Substring to search across label fields.",
                },
            },
            "required": ["prefix"],
        },
    },
    {
        "name": "children_of",
        "description": (
            "Return the direct children of one node (each as a compact "
            "record). Practical for toolbars, menus, dialogs; capped at 50 "
            "with total_count/truncated metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "string",
                    "description": "Parent node id.",
                },
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "ancestor_path",
        "description": (
            "Return the ancestor chain of a node (root → ... → direct "
            "parent), useful for disambiguating controls by ancestor label."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string"},
                "max_depth": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 12,
                    "description": "Max ancestors returned; default 4; 0 means the full chain.",
                },
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "changed_since",
        "description": (
            "Return scene targets (per-event target dicts carrying "
            "{name, role, bbox}) the in-memory event journal records as "
            "added/removed/changed since a revision number, including text, "
            "selection, property/state/bounds, and window events. Cheap (no "
            "capture); each bucket is capped at 50 with truncation metadata, "
            "and a lost interval returns status:'resync_required'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_revision": {
                    "type": "integer",
                    "minimum": 0,
                },
            },
            "required": ["since_revision"],
        },
    },
    {
        "name": "history",
        "description": (
            "Query the durable cross-run event and request history. Supports "
            "events_since, events_for, actions_for, action_slice, "
            "changes_between, explain_state, fingerprint, and exact "
            "request_status reconciliation. Every result includes source-integrity "
            "evidence for revision gaps, corrupt lines, and missing rotated archives."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "enum": [
                        "events_since",
                        "events_for",
                        "actions_for",
                        "action_slice",
                        "changes_between",
                        "explain_state",
                        "fingerprint",
                        "request_status",
                    ],
                },
                "since_revision": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 5000},
                "locator": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string"},
                        "ancestry": {"type": "array", "items": {"type": "string"}},
                        "source": {"type": "string"},
                    },
                    "required": ["name"],
                },
                "revision_range": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 0},
                    "minItems": 2,
                    "maxItems": 2,
                },
                "action_id": {"type": "string"},
                "revision_a": {"type": "integer", "minimum": 0},
                "revision_b": {"type": "integer", "minimum": 0},
                "revision": {"type": "integer", "minimum": 0},
                "run_id": {"type": "string"},
                "request_id": {"type": "string", "minLength": 1},
            },
            "required": ["query"],
        },
    },
    {
        "name": "type",
        "description": (
            "Enter or replace complete text (multiline included) with native "
            "readback verification, optionally submitting in the same "
            "transaction. Verification is not proof of saving or submission; "
            "never replay an applied or unknown write. To verify a saved "
            "file, close the document first and then open it again: opening "
            "a file that is already open shows the open buffer, not the "
            "saved file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "object",
                    "description": (
                        "Semantic address of the input (same shape as "
                        "find/act query: {name?, label_text?, role?, within?, ...}). "
                        "Put native roles in role, not name. Required unless "
                        "'target' or 'handle' is given."
                    ),
                },
                "target": {
                    "type": "string",
                    "description": "Resolved input node id (skips query resolution).",
                },
                "handle": _SEMANTIC_HANDLE_PROP,
                "text": {
                    "type": "string",
                    "description": "Complete text to enter; preserve exact fidelity (tabs, spaces, final newline).",
                },
                "submit": {
                    "type": "object",
                    "description": (
                        "Optional submission: {button: <query-or-target>} "
                        "(preferred) or {key: 'Return'}; omit to only enter text."
                    ),
                },
                "expect": {
                    "type": "object",
                    "description": (
                        "Expectations checked against the submit transition (same vocabulary as act/wait_for expect)."
                    ),
                },
                "real_focus": {
                    "type": "boolean",
                    "description": (
                        "true: focus the input first (native focus, then an X11 "
                        "coordinate click) before typing."
                    ),
                },
                "replace": {
                    "oneOf": [
                        {"type": "boolean"},
                        {
                            "type": "object",
                            "properties": {"match": {"type": "string", "minLength": 1}},
                            "required": ["match"],
                            "additionalProperties": False,
                        },
                    ],
                    "description": (
                        "true (default) replaces the whole input; false appends; "
                        '{"match": "<exact existing text>"} edits one unique '
                        "occurrence, refusing if absent or not unique - prefer "
                        "it for partial edits: it is byte-exact. With "
                        "replace=true the editor decides the file's final "
                        "newline: GNOME Text Editor adds one on save, so text "
                        "ending in a newline saves two; others save the text "
                        "as typed."
                    ),
                },
                "verify": {
                    "oneOf": [
                        {"type": "string", "enum": ["auto", "off"]},
                        {"type": "boolean", "enum": [False]},
                    ],
                    "description": "Verification mode: 'auto' (default), 'off', or false.",
                },
                "timeout": {
                    "type": "number",
                    "description": "Seconds to verify the entered text (default 3).",
                },
                "approval_token": {
                    "type": "string",
                    "description": (
                        "Out-of-band, expiring, one-use grant for high-risk entered text."
                    ),
                },
                "settle": {
                    "type": "number",
                    "description": "Seconds to wait after each substep (default session settle).",
                },
                "observe": {
                    "type": "boolean",
                    "description": "Observe after submitting to compute effects (default true).",
                },
                "include_screenshot": {
                    "type": "boolean",
                    "description": ("Return the post-type PNG as MCP image content (default true)."),
                },
                "verbosity": _VERBOSITY_PROP,
            },
            "oneOf": [
                {"required": ["query"]},
                {"required": ["target"]},
                {"required": ["handle"]},
            ],
            "required": ["text"],
        },
    },
    {
        "name": "fill_form",
        "description": (
            "Fill multiple form fields in one declarative transaction. Each "
            "field key is a label/name query; string values go through the "
            "verified type ritual (real X11 focus, EditableText, readback), "
            "boolean values set and verify the requested toggle state. "
            "Optionally submit after all "
            "fields are filled. Prefer this over repeated type calls for "
            "any multi-field form."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fields": {
                    "type": "object",
                    "description": (
                        "Mapping of field label/name to value. String values "
                        "are typed; booleans set a verified checked state."
                    ),
                },
                "submit": {
                    "type": "object",
                    "description": ("Optional submission: {button: <query-or-target>} or {key: 'Return'}."),
                },
                "expect": {
                    "type": "object",
                    "description": ("Expectations checked against the submit transition."),
                },
                "settle": {
                    "type": "number",
                    "description": "Seconds to wait after each substep.",
                },
                "verbosity": _VERBOSITY_PROP,
            },
            "required": ["fields"],
        },
    },
    {
        "name": "perform",
        "description": (
            "Execute a short declarative transaction plan locally, collapsing "
            "N observe->decide->act round trips into one command. Each step is "
            "resolved fresh against the current scene (no stale ids), "
            "dispatched, delta-synchronized, and verified; the plan stops "
            "honestly on ambiguity, an unproven (unknown) mutation, failure, "
            "or budget exhaustion. Prefer this over a sequence of separate "
            "act calls for any multi-step flow. Step 'action' has the same "
            "shape as act; step 'expect' uses the same vocabulary as "
            "act/wait_for."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan": {
                    "type": "object",
                    "description": (
                        "{steps: [{step_id?, action: {type, query?|target?|handle?, "
                        "...}, expect?, settle?}, ...], final_expect?}. The "
                        "action dict uses the same vocabulary as act (click, "
                        "enter_text, select_option, press_key, ...). Handle "
                        "fields take only returned MCP reference strings."
                    ),
                    "properties": {
                        "steps": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "action": {
                                        "type": "object",
                                        "properties": {"handle": _SEMANTIC_HANDLE_PROP},
                                    },
                                },
                            },
                        },
                    },
                },
                "budget": {
                    "type": "object",
                    "description": (
                        "Optional {deadline_seconds?, max_steps?}. An exhausted "
                        "budget stops the plan with status budget_exhausted; "
                        "it never converts an incomplete plan to verified."
                    ),
                },
                "verbosity": _VERBOSITY_PROP,
            },
            "required": ["plan"],
        },
    },
    {
        "name": "find",
        "description": (
            "Run bounded semantic search across the current window, all exact "
            "known windows on the active platform, or both federated lanes "
            "without changing attachment. Results use vtcu.deep_find/1 and "
            "distinguish visible, off_viewport, hidden (shown nowhere, so not a "
            "place to act or type), virtualized, filter_required, collapsed, "
            "blocked, other_window, ambiguous, absent, and inconclusive. Bound "
            "searching using existing authority: use current "
            "brief/observation actionable input or enter_text landmark, or one "
            "needed exact lookup, then act or type; do not keep searching for "
            "already located controls. Do not vary guessed roles/labels or repeat "
            "the same no-progress find without new authority; use returned exact "
            "next when compatible, visible grounded navigation when actually "
            "authorized, or stop with a bounded blocker if no supported way "
            "forward. Replay a non-null exact next operation before planning "
            "another search, retaining exact JSON scalar types. Search is "
            "read-only unless realization.enabled is explicitly true with "
            "bounded provider/scroll/expansion authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "object",
                    "properties": {
                        "automation_id": {
                            "type": "string",
                            "description": "Exact provider automation id, never a name.",
                        },
                        "name": {
                            "type": "string",
                            "description": "Human-visible label or text, never an automation id.",
                        },
                        "label_text": {
                            "type": "string",
                            "description": "Form-label text; matches the labeled control.",
                        },
                        "role": {
                            "type": "string",
                            "description": "Role filter, e.g. 'list item'.",
                        },
                        "within": {
                            "type": "string",
                            "description": "Landmark node id or label.",
                        },
                        "above": {
                            "type": "string",
                            "description": "Landmark above the match.",
                        },
                        "below": {
                            "type": "string",
                            "description": "Landmark below the match.",
                        },
                        "left_of": {
                            "type": "string",
                            "description": "Landmark left of the match.",
                        },
                        "right_of": {
                            "type": "string",
                            "description": "Landmark right of the match.",
                        },
                        "index": {
                            "type": "integer",
                            "description": "Pick the Nth ranked match.",
                        },
                    },
                },
                "handle": _SEMANTIC_HANDLE_PROP,
                "fresh": {
                    "type": "boolean",
                    "description": "Request fresh authority probes before minting the returned handle.",
                },
                "return_handle": {
                    "type": "boolean",
                    "description": (
                        "true (default) returns a revalidatable handle; else "
                        "null plus an exact query-based next - never "
                        "reconstruct a null handle."
                    ),
                },
                # The find description says what it reads: the catalog is
                # sent with every request, so it is said once.
                "read_text": {"type": "boolean"},
                "scope": {
                    "type": "string",
                    "enum": list(NAVIGATION_SCOPES),
                    "description": (
                        "Search scope (default current_window); workspace only "
                        "in a federated session."
                    ),
                },
                "realization": {
                    "type": "object",
                    "properties": {
                        "enabled": {"type": "boolean"},
                        "mechanisms": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": list(REALIZATION_MECHANISMS),
                            },
                            "uniqueItems": True,
                        },
                        "max_view_transitions": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": FIND_BUDGET_LIMITS["max_view_transitions"],
                        },
                    },
                    "additionalProperties": False,
                },
                "budget": {
                    "type": "object",
                    "properties": {
                        name: {
                            "type": "integer",
                            "minimum": (0 if name == "max_view_transitions" else 1),
                            "maximum": limit,
                        }
                        for name, limit in FIND_BUDGET_LIMITS.items()
                    },
                    "additionalProperties": False,
                },
            },
            "oneOf": [
                {"required": ["query"]},
                {"required": ["handle"]},
            ],
        },
    },
    {
        "name": "navigation_route",
        "description": (
            "Return one deterministic, non-executing vtcu.navigation_route/1 "
            "proposal for a semantic goal. The route contains only existing "
            "public requests, exact starting authority, handle use, mutation "
            "and deadline budgets, required postconditions, invalidation "
            "rules, and a compatible perform or W7 mission projection when "
            "available. Proposal does not dispatch or report task success."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {
                    "type": "object",
                    "properties": {
                        "automation_id": {"type": "string"},
                        "name": {"type": "string"},
                        "label_text": {"type": "string"},
                        "role": {"type": "string"},
                        "within": {"type": "string"},
                        "above": {"type": "string"},
                        "below": {"type": "string"},
                        "left_of": {"type": "string"},
                        "right_of": {"type": "string"},
                        "index": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                    "minProperties": 1,
                },
                "scope": {
                    "type": "string",
                    "enum": list(NAVIGATION_SCOPES),
                },
                "source_brief_revision": {
                    "anyOf": [
                        {"type": "integer", "minimum": 0},
                        {"type": "null"},
                    ]
                },
                "budget": {
                    "type": "object",
                    "properties": {
                        name: {
                            "type": ("number" if name == "deadline_seconds" else "integer"),
                            "minimum": (0 if name == "max_mutations" else 0.001 if name == "deadline_seconds" else 1),
                            "maximum": limit,
                        }
                        for name, limit in ROUTE_BUDGET_LIMITS.items()
                    },
                    "additionalProperties": False,
                },
            },
            "required": [
                "goal",
                "scope",
                "source_brief_revision",
                "budget",
            ],
            "additionalProperties": False,
        },
    },
    {
        "name": "launch",
        "description": (
            "Start one Windows application process tree without activation. "
            "The process is created suspended, assigned to a private Job "
            "Object, then resumed; call windows to discover its exact HWND."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "exe": {
                    "type": "string",
                    "description": "Exact executable path.",
                },
                "arguments": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Shell-free executable arguments.",
                },
                "wait": {
                    "type": "number",
                    "description": "Optional post-resume wait in seconds.",
                },
                "approval_token": {
                    "type": "string",
                    "description": (
                        "Out-of-band exact-action grant required when the "
                        "executable or arguments cross a high-risk rule."
                    ),
                },
            },
            "required": ["exe"],
        },
    },
    {
        "name": "close_launch",
        "description": (
            "Close top-level windows in the exact VTCU-owned Job Object, "
            "once close newly appearing owned HWNDs within a positive timeout, "
            "and prove its process set is empty. Forced termination is opt-in."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout": {
                    "type": "number",
                    "description": "Graceful WM_CLOSE wait in seconds.",
                },
                "force": {
                    "type": "boolean",
                    "description": ("Terminate the private Job Object if descendants remain."),
                },
            },
        },
    },
    {
        "name": "applications",
        "description": (
            "Enumerate bounded current-user AUMID and shell-association replay "
            "objects on Windows without launching an application. An optional "
            "query filters the response after a complete authority inventory."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 400,
                    "description": "Maximum candidate applications to return.",
                },
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "Case-insensitive application display-name, AUMID, "
                        "application-id, or executable substring. Authority is "
                        "still collected completely before filtering."
                    ),
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "activate",
        "description": (
            "Activate a packaged application by AUMID or open a document through "
            "its registered Windows shell association (verb 'open')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "oneOf": [
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "aumid"},
                                "app_user_model_id": {"type": "string", "minLength": 3},
                                "package_identity_fingerprint": {
                                    "type": "string",
                                    "pattern": "^[0-9a-f]{64}$",
                                },
                                "inventory_generation": {
                                    "type": "integer",
                                    "minimum": 1,
                                },
                            },
                            "required": [
                                "kind",
                                "app_user_model_id",
                                "package_identity_fingerprint",
                                "inventory_generation",
                            ],
                            "additionalProperties": False,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "kind": {"const": "shell_file"},
                                "path": {"type": "string", "minLength": 1},
                                "verb": {"const": "open"},
                                "association_fingerprint": {
                                    "type": "string",
                                    "pattern": "^[0-9a-f]{64}$",
                                },
                            },
                            "required": [
                                "kind",
                                "path",
                                "verb",
                                "association_fingerprint",
                            ],
                            "additionalProperties": False,
                        },
                    ],
                    "description": "Replay one exact object returned by applications.",
                },
                "wait": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 15,
                },
                "approval_token": {
                    "type": "string",
                    "description": "One-use exact normalized-action grant when policy requires it.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "close_activation",
        "description": (
            "Gracefully close activation-created windows according to lifecycle authority. "
            "Only brokered_new_process top-level windows may be closed; reused instances return not_owned."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "activation_id": {
                    "type": "string",
                    "description": "Exact activation receipt id to close.",
                },
                "timeout": {
                    "type": "number",
                    "description": "Graceful WM_CLOSE timeout in seconds (default 5.0).",
                },
            },
            "required": ["activation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "attach",
        "description": (
            "Launch or switch to one exact top-level window without replacing "
            "the backend or known-window history. Pass the selected "
            "`windows[].attach` value unchanged, plus your own explicit "
            "`mode`, as the complete tool input; never nest it under an "
            "`attach` key, and keep exact JSON scalar types (string IDs stay "
            "strings). observe=false skips the post-attach observation for "
            "an identity-only switch. Attaching `window_id` together with "
            "`atspi_root`+`atspi_path` is a paired binding: key chords and "
            "native reads go to the native window, accessibility targets to "
            "that listed frame - your chosen pairing, not a proven identity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "platform": {
                    "type": "string",
                    "enum": ["wslg", "windows"],
                    "description": (
                        "Required federated selector namespace from `windows[].attach`."
                    ),
                },
                "exe": {"type": "string", "description": "Executable to launch."},
                "arguments": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Shell-free launch arguments.",
                },
                "pid": {"type": "integer", "description": "Process ID."},
                "title": {"type": "string", "description": "Exact window title."},
                "title_re": {"type": "string", "description": "Title regex."},
                "automation_id": {"type": "string"},
                "hwnd": {
                    "oneOf": [{"type": "string"}, {"type": "integer"}],
                    "description": "Native HWND copied unchanged from `windows[].attach`.",
                },
                "window_id": {
                    "oneOf": [{"type": "string"}, {"type": "integer"}],
                    "description": "Native window handle from `windows`; preferred over PID.",
                },
                "atspi_root": {
                    "type": "integer",
                    "description": "AT-SPI registration index for native Wayland top levels.",
                },
                "atspi_path": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "AT-SPI child path for native Wayland top levels.",
                },
                "active": {
                    "type": "boolean",
                    "description": "Attach to the active native window.",
                },
                "launch_wait": {
                    "type": "number",
                    "description": "Seconds to wait for a launched window (default 3).",
                },
                "pair": {
                    "type": "boolean",
                    "description": (
                        "With exe: also pair the launched window with the one frame "
                        "the tool lists for it, the attach its reply would offer."
                    ),
                },
                "approval_token": {
                    "type": "string",
                    "description": "Out-of-band one-use grant for high-risk executables.",
                },
                "observe": {
                    "type": "boolean",
                    "description": "Observe after attaching (default true).",
                },
                "include_screenshot": {
                    "type": "boolean",
                    "description": ("Return the attached window PNG as MCP image content (default true)."),
                },
                "verbosity": _VERBOSITY_PROP,
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "windows",
        "description": (
            "Bootstrap attachment. While unattached, return the desktop-wide "
            "native window inventory with title, focus, source-qualified PID "
            "metadata, and exact attach selectors. Retain returned attach "
            "objects and JSON scalar types without modification, and attach one "
            "beside your own explicit mode. Once attached, "
            "return that application's windows unless desktop=true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "desktop": {
                    "type": "boolean",
                    "description": "Force a desktop-wide inventory.",
                }
            },
        },
    },
    {
        "name": "status",
        "description": (
            "Report session identity, known windows, modal stack, and selector count without a screenshot."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "recall",
        "description": (
            "Re-verify the per-app selector memory against the latest scene "
            "and return the current target id for confirmed/repaired entries."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "recover",
        "description": (
            "Re-sync the active window, dismiss unexpected dialogs, "
            "re-observe, and report {recovered, dialogs, dismissed, "
            "remaining, observation}. Inventory dialogs get Escape (or "
            "close_window with close=true); an alert inside the attached "
            "window gets Escape on that window; a native dialog with no "
            "window id gets its own Cancel (else Close) button, never "
            "Discard/No/Save. Survivors appear in remaining with their "
            "attach selectors; recovered is false."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dismiss": {
                    "type": "boolean",
                    "description": "Dismiss detected dialogs (default true).",
                },
                "close": {
                    "type": "boolean",
                    "description": "close_window instead of Escape.",
                },
                "max_dismiss": {
                    "type": "integer",
                    "description": "Cap dismissals per call (default 3).",
                },
                "window_id": {"description": "Dismiss this specific window explicitly."},
                "verbosity": _VERBOSITY_PROP,
            },
        },
    },
    {
        "name": "scroll_into_view",
        "description": (
            "Scroll a node fully into its scroller's viewport without acting "
            "on it; bounded wheel-re-observe-re-resolve loop when clipped. "
            "ok/noop receipts require fully_visible true. Failure codes: "
            "target_larger_than_viewport (node larger than its viewport), "
            "scroll_geometry_unavailable (bounds missing or unusable), "
            "scroll_exhausted (budget out), not_scrollable (clipped but no "
            "scroller), or the resolution error when the node vanishes "
            "mid-scroll. fully_visible is geometric containment, not "
            "absence of occluding windows. A duplicate-mutation "
            "acknowledgement reports its prior verdict without dispatching."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "object",
                    "description": "Semantic address: {name?, label_text?, role?, within?, ...}.",
                },
                "target": {
                    "type": "string",
                    "description": "Resolve by node id instead of a query.",
                },
                "handle": _SEMANTIC_HANDLE_PROP,
                "verbosity": _VERBOSITY_PROP,
            },
            "oneOf": [
                {"required": ["query"]},
                {"required": ["target"]},
                {"required": ["handle"]},
            ],
        },
    },
    {
        "name": "close",
        "description": "Flush the trace, end the session, and stop the server.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

_MISSION_TOOL_DEFS: List[Dict[str, Any]] = [
    {
        "name": "mission_validate",
        "description": (
            "Diagnostic (full surface only): validate one bounded "
            "Windows+WSLg mission without dispatching desktop work. Reports "
            "exact routing, budgets, typed exports, and schema refusals."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"manifest": MISSION_MANIFEST_JSON_SCHEMA},
            "required": ["manifest"],
        },
    },
    {
        "name": "mission_run",
        "description": (
            "Diagnostic (full surface only): run one new ordered mission "
            "through the federated router. When the public CLI configured its "
            "mission root, every dispatch is write-ahead checkpointed under "
            "exact platform and shared budgets."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"manifest": MISSION_MANIFEST_JSON_SCHEMA},
            "required": ["manifest"],
        },
    },
    {
        "name": "mission_status",
        "description": (
            "Diagnostic (full surface only): read a retained or durably "
            "reopened mission receipt, checkpoint identity, and outstanding "
            "cleanup liabilities."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "run_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Specific retained run; omit for the latest.",
                }
            },
        },
    },
    {
        "name": "mission_resume",
        "description": (
            "Diagnostic (full surface only): resume one durable mission by "
            "run_id and the unchanged original manifest. Reopens every "
            "checkpoint and detached receipt, performs fresh "
            "child/window/resource preflight, and never retries unknown or "
            "ambiguous dispatch."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "run_id": {"type": "string", "minLength": 1},
                "manifest": MISSION_MANIFEST_JSON_SCHEMA,
            },
            "required": ["run_id", "manifest"],
        },
    },
]


_COMPOSITOR_TARGET_PROP = {
    "type": "object",
    "properties": {
        "compositor_instance": {"type": "string"},
        "window_id": {"type": "string"},
    },
    "required": ["compositor_instance", "window_id"],
    "additionalProperties": False,
    "description": (
        "Exact native target JSON copied unchanged from compositor_windows, "
        "including compositor_instance. Never a title, PID, or semantic handle."
    ),
}
_COMPOSITOR_TIMEOUT_PROP = {
    "type": "number",
    "exclusiveMinimum": 0,
    "maximum": 30,
    "default": 8,
    "description": "Bounded compositor round-trip budget in seconds.",
}

# Atomic opt-in native chooser group backed by the private GNOME cell
# capture broker. Admitted as a whole only when the server was started
# with --compositor-tools; these tools bind exact compositor targets
# directly and never route through the desktop session's semantic lane.
_COMPOSITOR_TOOL_DEFS: List[Dict[str, Any]] = [
    {
        "name": "compositor_windows",
        "description": (
            "Opt-in native chooser inventory: list the exact Wayland windows "
            "retained by the private GNOME cell capture broker, each with "
            "its exact {compositor_instance, window_id} target. These "
            "targets are compositor-native identity: never merge them with "
            "accessibility or semantic window identity by title or PID, and "
            "pass a selected target unchanged to a compositor tool. Portal "
            "windows with no exact target remain with ordinary semantic tools. "
            "A null a11y_address grants no pixel-to-accessible Click authority. "
            "Keyboard input, when explicitly enabled, uses separate exact-window "
            "focus authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_capture",
        "description": (
            "Opt-in native chooser pixels: capture one exact native window "
            "by target and return the PNG as image content plus the raw "
            "read-only broker receipt (input_authority false, atspi_binding "
            "unproven). prepare_click=false (default) never issues an "
            "action token and never prepares input. Explicit "
            "prepare_click=true additionally walks the window's exact "
            "published AT-SPI root and returns selection.capture_id: one "
            "single-use authority for exactly one compositor_click. It "
            "refuses fail-closed when the window publishes no exact AT-SPI "
            "root, with no pointer, keyboard, or coordinate fallback. The "
            "image itself authorizes nothing; coordinates are "
            "window_buffer pixels of the captured PNG."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": _COMPOSITOR_TARGET_PROP,
                "prepare_click": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Default false: read-only pixels only. Explicit "
                        "true binds the exact AT-SPI root and issues one "
                        "single-use selection.capture_id."
                    ),
                },
                "timeout": _COMPOSITOR_TIMEOUT_PROP,
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_click",
        "description": (
            "Opt-in native chooser input: consume the single-use "
            "selection.capture_id from a prepare_click=true "
            "compositor_capture and click exactly one native control at "
            "window_buffer pixel coordinates, selected through the retained "
            "AT-SPI root (exactly one enabled native Click action must own "
            "the point). Any attempt consumes the token. Fresh compositor, "
            "pixel, and tree truth are revalidated before dispatch, and "
            "every refusal is a pre-dispatch not_applied receipt. A lost "
            "dispatch reply returns a terminal unknown receipt: never "
            "replay it and start no further native or semantic input until "
            "state is reconciled. Semantic tools remain available for "
            "unbound portal windows; never substitute these coordinates "
            "into the semantic lane."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_id": {
                    "type": "string",
                    "description": (
                        "Opaque single-use selection.capture_id returned by "
                        "the preceding prepare_click=true capture. Not a "
                        "target reference and never an authority object."
                    ),
                },
                "x": {
                    "type": "number",
                    "description": "Window_buffer pixel column inside the captured PNG.",
                },
                "y": {
                    "type": "number",
                    "description": "Window_buffer pixel row inside the captured PNG.",
                },
                "timeout": _COMPOSITOR_TIMEOUT_PROP,
            },
            "required": ["capture_id", "x", "y"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_actions",
        "description": (
            "Discover the exact named AT-SPI actions advertised on one retained "
            "native window root. Copy target from compositor_windows unchanged. "
            "Requires that row to publish an a11y_address: when its bus_name or "
            "object_path is null the toolkit announces no root to the compositor "
            "and this refuses a11y_binding_unavailable, naming the menu route "
            "instead. "
            "Returns a single-use action_token for compositor_invoke, not pixel "
            "authority. Names are native action identities, not inferred labels "
            "or shortcuts; choose only an action whose meaning is grounded in "
            "the task. Replaces any prior action catalog or prepared image. "
            "No screenshot or input is performed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": _COMPOSITOR_TARGET_PROP,
                "timeout": _COMPOSITOR_TIMEOUT_PROP,
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_invoke",
        "description": (
            "Consume action_token from compositor_actions and invoke exactly "
            "one advertised action by its unchanged name on that exact native "
            "window root. No indexes, inferred aliases, parameters, coordinates, "
            "or keyboard fallback. Every attempt consumes the token; changed "
            "roots or catalogs refuse. An accepted native action is not task "
            "completion: inspect fresh state to verify the intended transition. "
            "A missing action reply is unknown input: stop all input and never "
            "retry through this or any other route."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_token": {"type": "string"},
                "action": {"type": "string", "minLength": 1},
                "timeout": _COMPOSITOR_TIMEOUT_PROP,
            },
            "required": ["action_token", "action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_focus",
        "description": (
            "Opt-in native keyboard preparation: activate the exact target from "
            "compositor_windows, including leaving Overview inside the private "
            "cell. Requires nested-wayland-cell --capture-broker --keyboard-input. "
            "Returns a fresh window image and a single-use keyboard_token for "
            "compositor_key. No AT-SPI root is inferred. Focus is a mutation, "
            "not task completion. Replaces prior native authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"target": _COMPOSITOR_TARGET_PROP, "timeout": _COMPOSITOR_TIMEOUT_PROP},
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compositor_key",
        "description": (
            "Consume the latest compositor_focus keyboard_token for one exact "
            "advertised navigation chord (for example Ctrl+L), grounded in the "
            "task and fresh image. No text, pointer coordinates, or action-name "
            "aliases. Changed pixels, geometry, focus, expired or foreign tokens "
            "refuse. Every attempt consumes authority. Native dispatch rechecks "
            "the exact window for each event; a lost reply stops all input. "
            "Inspect fresh UI state to establish the key's actual effect."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "keyboard_token": {"type": "string"},
                "key": {"type": "string"},
                "timeout": _COMPOSITOR_TIMEOUT_PROP,
            },
            "required": ["keyboard_token", "key"],
            "additionalProperties": False,
        },
    },
]
COMPOSITOR_TOOL_NAMES = tuple(
    str(tool["name"]) for tool in _COMPOSITOR_TOOL_DEFS
)


_MODE_PROPERTY: Dict[str, Any] = {
    "type": "string",
    "enum": ["exact", "best_effort"],
    "description": (
        "Required. \"best_effort\" executes; \"exact\" refuses "
        "route_unqualified on this build; omission refuses mode_required."
    ),
}


def _declare_mode(tools: List[Dict[str, Any]]) -> None:
    """Add the mandatory ``mode`` field to every effectful tool schema.

    The session refuses omission (``mode_required``) whatever the schema
    says; declaring it here is what lets an agent know before it calls.
    """
    from .platform.authority import EFFECTFUL_OPERATIONS

    for tool in tools:
        name = str(tool.get("name"))
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        properties = schema.setdefault("properties", {})
        if name in EFFECTFUL_OPERATIONS:
            properties["mode"] = dict(_MODE_PROPERTY)
            required = list(schema.get("required") or [])
            if "mode" not in required:
                required.append("mode")
            schema["required"] = required
        elif name == "find":
            properties["mode"] = dict(
                _MODE_PROPERTY,
                description=(
                    "Required only when realization.enabled is true (a realizing "
                    "find scrolls). " + _MODE_PROPERTY["description"]
                ),
            )


_declare_mode(TOOL_DEFS)
_declare_mode(_COMPOSITOR_TOOL_DEFS)


PARSE_ERROR = -32700
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

#: Request-envelope fields a typed client lays over the tool's arguments
#: (``_to_dispatch_dict``): an argument spelled like one would replace the
#: called command or the negotiated protocol, so tool arguments may not carry
#: them.
_RESERVED_ARGUMENT_FIELDS = frozenset({"command", "client_protocol"})

_AGENT_READ_ONLY_TOOLS = frozenset(
    {
        "ancestor_path",
        "brief",
        "compositor_capture",
        "compositor_windows",
        "compositor_actions",
        "find",
        "navigation_route",
        "observe",
        "wait_delta",
        "windows",
    }
)
_AGENT_NO_PROGRESS_TOOLS = frozenset({"brief", "find", "navigation_route"})
#: What a ``press_key`` answered from the identical one before it says. The
#: arrow keys that walk a menu from F10 are one key several times, and each
#: press after the first was answered from the first and never sent.
_PRESS_AGAIN = (
    "not sent: it is the same press_key as the one before it. To press the "
    "key again on purpose, send it with repeat, the number of presses (1 to "
    f"{PRESS_KEY_MAX_REPEAT}), set to a value the press before it did not use"
)
_AGENT_PROGRESS_NOISE = frozenset(
    {
        "actual_bytes",
        "elapsed",
        "elapsed_ms",
        "elapsed_seconds",
        "observed_at",
        "output",
        "screenshot",
        "screenshot_annotated",
        "session_timing",
        "timestamp",
        "timing",
        "trace",
    }
)
_AGENT_MAX_EQUIVALENT_READS = 2


def _agent_request_is_mutation(
    name: str,
    arguments: Mapping[str, Any],
) -> bool:
    if name == "find":
        realization = arguments.get("realization")
        return bool(
            isinstance(realization, Mapping)
            and realization.get("enabled") is True
        )
    return name not in _AGENT_READ_ONLY_TOOLS


def _agent_digest(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _agent_progress_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _agent_progress_value(item)
            for key, item in value.items()
            if str(key) not in _AGENT_PROGRESS_NOISE
        }
    if isinstance(value, list):
        return [_agent_progress_value(item) for item in value]
    return value


def _agent_result_forbids_replay(
    name: str,
    value: Mapping[str, Any],
) -> bool:
    if name in {"mission_run", "mission_resume"}:
        postcondition = value.get("postcondition")
        return (
            isinstance(postcondition, Mapping)
            and postcondition.get("retry_allowed") is False
        )
    execution = value.get("execution")
    if isinstance(execution, Mapping) and execution.get("retry_safe") is False:
        # Measured scoped evidence, not an outcome label. A receipt that
        # never got a postcondition at all - a transport loss projected
        # from an exception - still carries what it executed, and the next
        # identical call must not replay it.
        return True
    postcondition = value.get("postcondition")
    if not isinstance(postcondition, Mapping):
        return False
    if postcondition.get("retry_allowed") is not False:
        return False
    if postcondition.get("mutation_outcome") != "not_applied":
        return True
    # `not_applied` is the requested mutation's EFFECT, not a statement that
    # the request left the desktop alone. A recovery Escape or a pointer
    # warp can have moved it, and the finalizer already wrote
    # `retry_allowed: False` for exactly that reason. Reading the effect
    # label back over that verdict let a blind duplicate through.
    execution = value.get("execution")
    if isinstance(execution, Mapping):
        auxiliary = execution.get("auxiliary")
        if execution.get("unresolved_effects") is True:
            return True
        if isinstance(auxiliary, Mapping) and auxiliary.get("dispatched") is not False:
            return True
    return False


def _agent_replay_result(value: Mapping[str, Any]) -> dict[str, Any]:
    """Retain only the prior decision contract, not its large observation."""

    return {
        key: copy.deepcopy(value[key])
        for key in (
            "status",
            "runner_status",
            "outcome",
            "postcondition",
            "next",
            # The replayed reply must carry what the original knew about the
            # execution; dropping it would let a duplicate read as untouched,
            # and dropping the scoped half would leave a consumer unable to
            # tell a requested mutation from a recovery Escape.
            "dispatched",
            "execution",
        )
        if key in value
    }


def _drop_settled_execution_receipt(result: Any) -> None:
    """Drop a settled scoped-evidence receipt from the agent surface.

    ``execution`` restates, in provider scope vocabulary, what the
    postcondition already publishes as ``mutation_outcome``/
    ``retry_allowed``/``terminal``. It is kept only while it carries a fact
    the decision fields cannot say - an unconfirmed invocation or an
    unresolved effect, the transport-loss UNKNOWN - and the full receipt
    stays on the session journal. Runs after the guard snapshot, which
    reads the receipt, and only on the agent projection.
    """
    if not isinstance(result, dict):
        return
    submit = result.get("submit")
    if isinstance(submit, dict):
        # A compound call's submit stage carries its own receipt, settled or
        # not by the same rule; the call's receipt above it covers both.
        _drop_settled_execution_receipt(submit.get("result"))
    execution = result.get("execution")
    if not isinstance(execution, Mapping):
        result.pop("execution", None)
        return
    if execution.get("unresolved_effects") is True:
        return
    for scope in ("primary", "auxiliary"):
        leg = execution.get(scope)
        if isinstance(leg, Mapping) and leg.get("dispatched") is None:
            return
    result.pop("execution", None)


def _publish_request_evidence(
    result: Any,
    exc: Optional[BaseException] = None,
    *,
    scope: Any = None,
    prior: Optional[Mapping[str, Any]] = None,
) -> Any:
    """Publish this MCP request's measured execution evidence on a receipt.

    Joins every source that can be the only witness for some transport: the
    scope installed for this tool call (in-process marks and caller-side
    transport merges), the immutable snapshot a raising command attached to
    its exception, and a payload that a failing projection is about to
    discard (where a federated or daemon reply's evidence lives, having
    crossed the wire without ever entering this process's scope).

    The join is monotone, so none can erase another, and an all-NO request
    still publishes nothing - absence is the established reading of a known
    NO and no artificial record is minted.
    """
    evidence = _dispatch_scope.EMPTY_EVIDENCE
    if scope is not None:
        evidence = evidence.merged(scope.evidence())
    if exc is not None:
        carried = _dispatch_scope.execution_evidence_of(exc)
        if carried is not None:
            evidence = evidence.merged(carried)
    if isinstance(prior, Mapping):
        recovered = _dispatch_scope.ExecutionEvidence.from_dict(
            prior.get("execution")
        )
        if recovered is not None:
            evidence = evidence.merged(recovered)
        elif prior.get("dispatched") is True or prior.get("dispatched") is None:
            evidence = evidence.merged(
                _dispatch_scope.ExecutionEvidence(
                    primary=prior.get("dispatched"),
                    unresolved_effects=prior.get("dispatched") is None,
                )
            )
    return _dispatch_scope.publish_execution(result, evidence)


def _target_reference_refusal(exc: TargetReferenceError) -> dict[str, Any]:
    """Refuse a missing or invalid MCP reference before native dispatch."""
    # Nothing dispatched, so the desktop is untouched and the session can
    # always do something else: this is not terminal. A malformed
    # reference is also correctable in place - a node id moved to
    # ``target`` is the same call, fixed - while a stale or foreign one
    # needs a fresh reference rather than a replay.
    correctable = exc.code == "target_reference_invalid"
    return {
        "status": "refused",
        "error": exc.code,
        "refusal": exc.to_dict(),
        "dispatched": False,
        "outcome": "not_applied",
        "next": None,
        "postcondition": {
            "verified": False,
            "terminal": False,
            "retry_allowed": correctable,
            "requires_fresh_target": not correctable,
            "mutation_outcome": "not_applied",
            "claim_blocker": exc.code,
        },
    }


def _target_reference_projection_failure(
    name: str,
    arguments: Mapping[str, Any],
    value: Mapping[str, Any],
    exc: Exception,
) -> dict[str, Any]:
    """Keep dispatch certainty if publishing a reference fails after execution."""
    code = (
        exc.code
        if isinstance(exc, TargetReferenceError)
        else "target_reference_projection_failed"
    )
    prior = value.get("postcondition")
    prior = prior if isinstance(prior, Mapping) else {}
    outcomes = _mcp_agent_results._result_outcomes(name, value)
    if isinstance(prior.get("mutation_outcome"), str):
        outcomes.append(prior["mutation_outcome"])
    outcome = _mcp_agent_results._strongest_mutation_outcome(outcomes)
    if outcome is None and _agent_request_is_mutation(name, arguments):
        outcome = "unknown"
    verified = (
        outcome not in {"unknown", "ambiguous"}
        and _mcp_agent_results._result_verified(name, value, prior)
    )
    # A serialization/projection failure cannot rewrite execution history.
    # This used to hardcode `dispatched: True`, which overwrote both a
    # measured NO (nothing ever crossed the boundary) and a measured UNKNOWN
    # (we could not establish whether it did) with a confident YES, purely
    # because the FORMATTER downstream of execution raised. The measured
    # facts are carried through unchanged; only the projection failure is
    # added.
    result = {
        "status": "error",
        "error": code,
        "error_type": type(exc).__name__,
        "next": None,
        "postcondition": {
            "verified": verified,
            "terminal": True,
            "retry_allowed": False,
            "claim_blocker": code,
        },
    }
    if "dispatched" in value:
        result["dispatched"] = value.get("dispatched")
    measured = value.get("execution")
    if isinstance(measured, Mapping):
        result["execution"] = dict(measured)
    if outcome is not None:
        result["outcome"] = outcome
        result["postcondition"]["mutation_outcome"] = outcome
    return result


class McpSessionServer:
    """Serve MCP tool calls on top of a ``DesktopSession`` or typed ``DesktopClient``."""

    def __init__(
        self,
        session_or_client: Union[DesktopSession, DesktopClient],
        *,
        tool_surface: str = "full",
        federated: bool = False,
        reference_journal_directory: Optional[Path] = None,
        compositor_tools: bool = False,
    ) -> None:
        if tool_surface not in {"agent", "full"}:
            raise ValueError("tool_surface must be 'agent' or 'full'")
        self._compositor_tools = bool(compositor_tools)
        if isinstance(session_or_client, DesktopSession):
            self.session = session_or_client
            self.client: DesktopClient = InProcessClient(session_or_client)
        else:
            self.client = session_or_client
            self.session = getattr(session_or_client, "session", session_or_client)  # type: ignore[assignment]
        negotiated_commands = tuple(self.client.commands)
        if self._compositor_tools:
            negotiated_commands = negotiated_commands + COMPOSITOR_TOOL_NAMES
        self._instructions = (
            # The agent surface does not serve `latest_state`; its
            # instructions never name it (observe is its re-orientation).
            INSTRUCTIONS.replace(_LATEST_STATE_GUIDANCE, "", 1) + _AGENT_COMPLETION_INSTRUCTION
            if tool_surface == "agent"
            else INSTRUCTIONS
        )
        if self._compositor_tools:
            self._instructions = self._instructions.replace(
                _DEFAULT_IMAGE_GUIDANCE, _COMPOSITOR_IMAGE_GUIDANCE, 1,
            )
        if federated:
            # Only a federated session serves scope='workspace'; a
            # single-platform one refuses it, so the instructed cold call
            # must name the scope this session can actually answer.
            self._instructions = self._instructions.replace(
                _LOCAL_COLD_SELECTION, _FEDERATED_COLD_SELECTION, 1,
            )
        surface_manifest = _mcp_surface.build_surface_manifest(
            TOOL_DEFS,
            optional_tool_groups={
                "mission": _MISSION_TOOL_DEFS,
                "compositor": _COMPOSITOR_TOOL_DEFS,
            },
            negotiated_commands=negotiated_commands,
            tool_surface=tool_surface,
            federated=federated,
            instructions=self._instructions,
            server_info=SERVER_INFO,
        )
        self._surface_manifest = surface_manifest
        self._tool_surface = tool_surface
        self._federated = federated
        self._tool_defs = surface_manifest["tools"]
        self._tool_names = set(surface_manifest["tool_names"])
        # The surface's own input schemas: what a caller of THIS server can
        # call. A projected `next` is advertised as an exact replay only when
        # it is a whole request on it (`continuation_contract`).
        self._tool_schemas: Dict[str, Dict[str, Any]] = {
            str(tool["name"]): dict(tool.get("inputSchema") or {})
            for tool in self._tool_defs
        }
        self._agent_pending_follow_up: Optional[Dict[str, Any]] = None
        self._agent_last_unsafe_mutation: Optional[Dict[str, Any]] = None
        self._agent_no_progress: Optional[Dict[str, Any]] = None
        # Per-session record of the constant facts the agent surface has
        # already sent (window identity, capture refusals, the retained
        # artifacts note, the ledger's goal). The projection drops a fact
        # only while it is byte-identical to the one already in the model's
        # context, and resends the moment it changes.
        self._agent_repeats: Dict[str, Any] = {}
        self._target_references = McpTargetReferences(
            journal_directory=(
                reference_journal_directory
                if reference_journal_directory is not None
                else self.session.output
                if isinstance(self.session, DesktopSession)
                else None
            ),
        )
        self._compositor: Optional[Any] = None
        self._reference_journal_directory = reference_journal_directory
        #: A cancellation caught mid-tool, held until its reply is written.
        self._pending_interrupt: Optional[BaseException] = None

    @property
    def closed(self) -> bool:
        return bool(getattr(self.client, "closed", getattr(self.session, "closed", False)))

    def serve(self, input_stream: TextIO, output_stream: TextIO) -> None:
        """Read JSON-RPC messages until ``close`` is called or stdin ends."""
        try:
            for raw_line in input_stream:
                if not raw_line.strip():
                    continue
                response, interrupt = self._handle_line(
                    raw_line, defer_interrupt=True
                )
                try:
                    if response is not None:
                        self._write(output_stream, response)
                finally:
                    if interrupt is not None:
                        # The reply had its chance at the transport; the
                        # interrupt continues either way, exactly once.
                        raise interrupt
                if self.closed:
                    break
        finally:
            self._dispose()

    def _dispose(self) -> None:
        """Close everything this server owns: desktop client, optional
        compositor session, and the target-reference store."""
        try:
            self.client.close()
        finally:
            try:
                self._close_compositor()
            finally:
                self._target_references.close()

    def _close_compositor(self) -> None:
        session, self._compositor = self._compositor, None
        if session is not None:
            session.close()

    def _compositor_session(self) -> Any:
        """The one per-server native chooser session, created on first use.

        Construction opens no connection; the private broker connection
        happens on the first tool call, so a default server never touches
        it. Every compositor tool shares this session, which is what makes
        a prepare_click token redeemable by compositor_click.
        """
        if self._compositor is None:
            from .backends.linux.mutter_visual import MutterVisualSession

            self._compositor = MutterVisualSession()
        return self._compositor

    def _compositor_output_root(self) -> Path:
        """Directory root for chooser capture artifacts, mirroring where
        reference journals live so full-surface operators find both."""
        if self._reference_journal_directory is not None:
            root = Path(self._reference_journal_directory)
        else:
            output = getattr(self.session, "output", None)
            root = Path(output) if output else Path("state/compositor-capture")
        return root / "compositor-capture"

    def _run_compositor_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
    ) -> tuple[Dict[str, Any], bool, List[Path]]:
        """Run one opt-in compositor tool on the per-server session.

        The native chooser lane never routes through the desktop client:
        it binds exact broker targets directly, so compositor-native and
        semantic authority can never be merged by title or PID. Image
        paths return before agent projection so pixels can be published
        even though host paths are stripped from the agent text receipt.
        """
        output_root = str(self._compositor_output_root())
        mutating = name in {"compositor_click", "compositor_invoke", "compositor_focus", "compositor_key"}
        if not mutating:
            return self._run_compositor_tool_admitted(name, dict(arguments), output_root)
        # A compositor mutation is an effectful operation: it is admitted
        # with its explicit mode before the broker session
        # is even touched, and its sinks validate the grant. The mode is
        # lifted off the tool arguments here because each tool checks its
        # own exact field set below.
        from .platform import authority as _authority
        from .session_authority import admit_standalone, sink_refusal_envelope
        from .platform.contracts import AuthorityRefusedError

        request = dict(arguments)
        tool_arguments = {key: value for key, value in request.items() if key != _authority.MODE_FIELD}
        ledger = self._compositor_authority_ledger()
        operation = admit_standalone(name, request, ledger, target_identity={
            key: request.get(key) for key in ("target", "capture_id", "keyboard_token", "action_token")
            if request.get(key) is not None
        })
        if operation.refusal is not None:
            result = operation.attach(operation.refusal)
            return result, True, []
        assert operation.context is not None
        try:
            with _authority.executing(operation.context):
                try:
                    result, is_error, images = self._run_compositor_tool_admitted(
                        name, tool_arguments, output_root,
                    )
                except AuthorityRefusedError as refused:
                    result, is_error, images = sink_refusal_envelope(
                        refused, dispatched=_dispatch_scope.current_evidence().dispatched,
                    ), True, []
        except BaseException as exc:
            operation.interrupted = f"{type(exc).__name__} interrupted the operation"
            raise
        finally:
            ledger.retire(operation.grant.grant_id)  # type: ignore[union-attr]
            # No worker holds a compositor grant: the retirement is local
            # only, and the receipt (attached below) says so.
            operation.context.remote_retirement = "not_bound"
        return operation.attach(result), is_error, images

    def _compositor_authority_ledger(self):
        from .platform import authority as _authority

        ledger = getattr(self, "_compositor_ledger", None)
        if ledger is None:
            ledger = _authority.GrantLedger()
            self._compositor_ledger = ledger
        return ledger

    def _run_compositor_tool_admitted(
        self,
        name: str,
        arguments: Dict[str, Any],
        output_root: str,
    ) -> tuple[Dict[str, Any], bool, List[Path]]:
        from .backends.linux.compositor_artifacts import (
            compositor_error_receipt,
            write_compositor_capture,
        )

        try:
            session = self._compositor_session()
            if name in {"compositor_actions", "compositor_invoke"}:
                from .backends.linux.mutter_visual import VisualSelectionError

                allowed = (
                    {"target", "timeout"} if name == "compositor_actions"
                    else {"action_token", "action", "timeout"}
                )
                if set(arguments) - allowed:
                    session._discard()
                    raise VisualSelectionError("invalid_request", "Conflicting or unsupported native-action fields")
                if name == "compositor_actions":
                    return session.actions(
                        arguments.get("target"), arguments.get("timeout", 8.0),
                    ), False, []
                return session.invoke(
                    arguments.get("action_token"), arguments.get("action"),
                    arguments.get("timeout", 8.0),
                ), False, []
            if name == "compositor_windows":
                return {
                    "status": "ok",
                    "inventory": session.list_windows(),
                }, False, []
            if name == "compositor_capture":
                timeout = arguments.get("timeout", 8.0)
                if arguments.get("prepare_click") is not True:
                    # Read-only lane: bind, capture, release. No lease is
                    # retained and no action token can exist.
                    png, receipt = session.capture(
                        arguments.get("target"), timeout,
                    )
                    published = write_compositor_capture(
                        png, receipt, output_root,
                    )
                else:
                    png, receipt, selection = session.observe(
                        arguments.get("target"), timeout,
                    )
                    try:
                        published = write_compositor_capture(
                            png, receipt, output_root, selection,
                        )
                    except Exception:
                        # The token never reached its agent with an image:
                        # retire the retained lease instead of leaving
                        # authority the caller cannot see.
                        session._discard()
                        raise
                return published, False, [Path(published["screenshot"])]
            if name in {"compositor_click", "compositor_focus", "compositor_key"}:
                if name == "compositor_click":
                    result, png, post_receipt = session.click(
                        arguments.get("capture_id"), arguments.get("x"), arguments.get("y"),
                        arguments.get("timeout", 8.0),
                    )
                else:
                    from .backends.linux.mutter_visual import VisualSelectionError

                    allowed = (
                        {"target", "timeout"} if name == "compositor_focus"
                        else {"keyboard_token", "key", "timeout"}
                    )
                    if set(arguments) - allowed:
                        session._discard()
                        raise VisualSelectionError("invalid_request", "Conflicting or unsupported keyboard fields")
                    if name == "compositor_focus":
                        result, png, post_receipt = session.focus(
                            arguments.get("target"), arguments.get("timeout", 8.0),
                        )
                    else:
                        result, png, post_receipt = session.key(
                            arguments.get("keyboard_token"), arguments.get("key"),
                            arguments.get("timeout", 8.0),
                        )
                images: List[Path] = []
                if png is not None:
                    try:
                        result["post_capture"] = write_compositor_capture(
                            png, post_receipt, output_root,
                        )
                        images.append(Path(result["post_capture"]["screenshot"]))
                    except Exception as exc:
                        # Known applied input must survive an artifact
                        # publication failure.
                        result["post_capture_error"] = str(exc)
                        if name == "compositor_focus":
                            result.pop("keyboard_token", None)
                            result["keyboard_ready"] = False
                            try:
                                session._discard()
                            except Exception as cleanup:
                                result["cleanup_error"] = str(cleanup)
                result.setdefault("postcondition", {
                    "verified": False,
                    "terminal": False,
                    "retry_allowed": False,
                    "mutation_outcome": "applied",
                    "claim_blocker": "native_click_unverified",
                })
                return result, False, images
            raise ValueError(f"unhandled compositor tool {name!r}")
        except Exception as exc:
            receipt = compositor_error_receipt(
                exc, mutation=(name in {"compositor_click", "compositor_invoke", "compositor_focus", "compositor_key"}),
            )
            return receipt, receipt.get("status") != "ok", []

    def _handle_line(self, raw_line: str, *, defer_interrupt: bool = False):
        """Handle one request; an interrupt it raised belongs to IT alone.

        A cancellation caught inside the tool call is held only long enough
        for this request's evidence-bearing reply to exist, and is cleared
        here in a ``finally`` - so a failed write, a direct caller, or any
        later request can never inherit or re-raise it.

        ``defer_interrupt`` is for ``serve()``, which owns the transport:
        it gets ``(response, interrupt)`` and raises AFTER writing. Every
        other caller gets the response back and the interrupt raised here,
        because there is no surface to write it to.
        """
        self._pending_interrupt = None
        try:
            response = self._dispatch_line(raw_line)
        finally:
            interrupt = self._pending_interrupt
            self._pending_interrupt = None
        if defer_interrupt:
            return response, interrupt
        if interrupt is not None:
            # A direct caller cannot be handed both a return value and an
            # exception, so the reply rides on the interrupt - the same
            # contract the direct `_call_tool` entrypoint keeps.
            try:
                setattr(interrupt, "mcp_response", response)
            except Exception:
                pass
            raise interrupt
        return response

    def _dispatch_line(self, raw_line: str) -> Optional[Dict[str, Any]]:
        try:
            message = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return self._error(None, PARSE_ERROR, str(exc))
        if not isinstance(message, dict):
            return self._error(None, PARSE_ERROR, "message must be a JSON object")

        request_id = message.get("id")
        method = message.get("method")
        if request_id is None:
            return None  # notification (e.g. notifications/initialized)

        if method == "initialize":
            return self._result(
                request_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                    "instructions": self._instructions,
                    "_meta": {
                        "vulcanstrace": {
                            "protocol": DesktopSession.PROTOCOL_VERSION,
                            "minClientProtocol": DesktopSession.MIN_CLIENT_PROTOCOL,
                            "toolSurface": self._tool_surface,
                            "federated": self._federated,
                            "targetReferences": {
                                "schema": "vtcu.mcp_target_reference/1",
                                "sessionBound": True,
                                "restoredOnRestart": False,
                                "nativeRevalidationRequired": True,
                            },
                        }
                    },
                },
            )
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": self._tool_defs})
        if method == "tools/call":
            params = message.get("params")
            return self._call_tool(
                request_id,
                params if params is not None else {},
                defer_interrupt=True,
            )
        return self._error(request_id, METHOD_NOT_FOUND, f"unknown method {method!r}")

    def _take_agent_follow_up(
        self,
        name: str,
        arguments: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        pending = self._agent_pending_follow_up
        self._agent_pending_follow_up = None
        if pending is None:
            return None
        expected = pending.get("expected")
        follow_up = pending.get("follow_up")
        # The recorded continuation arguments are a proposal and cannot know
        # the caller's mode, while the replayed tool call must carry the
        # schema-required mode. Match on everything but `mode` so
        # the promoted follow-up still fires; every other field must be
        # replayed exactly.
        from .platform.authority import MODE_FIELD

        def _modeless(value: Any) -> Any:
            if not isinstance(value, dict):
                return value
            stripped = dict(value)
            stripped.pop(MODE_FIELD, None)
            return stripped

        if (
            isinstance(expected, dict)
            and expected.get("command") == name
            and isinstance(follow_up, dict)
            and _modeless(expected.get("arguments"))
            == _modeless(arguments)
        ):
            return copy.deepcopy(follow_up)
        return None

    def _remember_agent_follow_up(self, result: Dict[str, Any]) -> None:
        self._agent_pending_follow_up = None
        if result.get("status") != "filter_required":
            return
        next_operation = result.get("next")
        if not isinstance(next_operation, dict):
            return
        follow_up = next_operation.get("then")
        if (
            not isinstance(next_operation.get("command"), str)
            or not isinstance(next_operation.get("arguments"), dict)
            or not isinstance(follow_up, dict)
            or not isinstance(follow_up.get("command"), str)
            or not isinstance(follow_up.get("arguments"), dict)
        ):
            return
        self._agent_pending_follow_up = {
            "expected": {
                "command": next_operation["command"],
                "arguments": copy.deepcopy(next_operation["arguments"]),
            },
            "follow_up": copy.deepcopy(follow_up),
        }

    def _agent_guard_result(
        self,
        name: str,
        arguments: Dict[str, Any],
    ) -> Optional[tuple[Dict[str, Any], bool]]:
        if name == "close":
            return None  # Transport teardown is not a replay of unresolved input.
        request_sha256 = _agent_digest({"name": name, "arguments": arguments})
        if _agent_request_is_mutation(name, arguments):
            self._agent_no_progress = None
            prior = self._agent_last_unsafe_mutation
            same_request = prior is not None and prior.get("request_sha256") == request_sha256
            unresolved = prior is not None and prior.get("mutation_outcome") in {"unknown", "ambiguous"}
            if prior is not None and (same_request or unresolved):
                replay = copy.deepcopy(prior["result"])
                replay["replay"] = {
                    "dispatched": False,
                    "reason": "duplicate_mutation" if same_request else "prior_input_unknown",
                    "request_sha256": request_sha256,
                    "prior_mutation_outcome": prior.get("mutation_outcome"),
                }
                action = arguments.get("action")
                if same_request and isinstance(action, Mapping) and action.get("type") == "press_key":
                    replay["replay"]["press_again"] = _PRESS_AGAIN
                postcondition = replay.get("postcondition")
                if isinstance(postcondition, dict):
                    postcondition["retry_allowed"] = False
                return replay, bool(prior.get("is_error"))
            self._agent_last_unsafe_mutation = None
            return None

        progress = self._agent_no_progress
        if name not in _AGENT_NO_PROGRESS_TOOLS:
            self._agent_no_progress = None
            return None
        if (
            progress is not None
            and progress.get("request_sha256") == request_sha256
            and progress.get("equivalent_results", 0)
            >= _AGENT_MAX_EQUIVALENT_READS
        ):
            return (
                {
                    "status": "blocked",
                    "error": "no_progress",
                    "dispatched": False,
                    "next": None,
                    "postcondition": {
                        "verified": False,
                        # Nothing dispatched: the desktop is untouched and
                        # the task is not over. Only *this* repeated read is
                        # going nowhere, which `retry_allowed: False` already
                        # says. Calling it terminal told an agent to stop
                        # when a different call was still available.
                        "terminal": False,
                        "retry_allowed": False,
                        "claim_blocker": "no_progress",
                        "equivalent_results": progress["equivalent_results"],
                        "request_sha256": request_sha256,
                    },
                },
                True,
            )
        if progress is not None and progress.get("request_sha256") != request_sha256:
            self._agent_no_progress = None
        return None

    def _record_agent_guard_result(
        self,
        name: str,
        arguments: Dict[str, Any],
        result: Dict[str, Any],
        *,
        is_error: bool,
    ) -> None:
        request_sha256 = _agent_digest({"name": name, "arguments": arguments})
        if _agent_request_is_mutation(name, arguments):
            self._agent_no_progress = None
            if _agent_result_forbids_replay(name, result):
                postcondition = result.get("postcondition")
                mutation_outcome = (
                    postcondition.get("mutation_outcome")
                    if isinstance(postcondition, Mapping)
                    else None
                )
                if mutation_outcome is None:
                    # No postcondition survived (a transport loss projected
                    # from an exception). Measured evidence still answers
                    # the question the guard asks, and an unresolved write
                    # must block the next mutation, not only its duplicate.
                    execution = result.get("execution")
                    if isinstance(execution, Mapping):
                        primary = execution.get("primary")
                        invoked = (
                            primary.get("dispatched")
                            if isinstance(primary, Mapping)
                            else None
                        )
                        if execution.get("unresolved_effects") is True or (
                            isinstance(primary, Mapping) and invoked is None
                        ):
                            mutation_outcome = "unknown"
                self._agent_last_unsafe_mutation = {
                    "request_sha256": request_sha256,
                    "mutation_outcome": mutation_outcome,
                    "result": _agent_replay_result(result),
                    "is_error": is_error,
                }
            else:
                self._agent_last_unsafe_mutation = None
            return

        if name not in _AGENT_NO_PROGRESS_TOOLS:
            self._agent_no_progress = None
            return
        result_sha256 = _agent_digest(_agent_progress_value(result))
        prior = self._agent_no_progress
        equivalent_results = 1
        if (
            prior is not None
            and prior.get("request_sha256") == request_sha256
            and prior.get("result_sha256") == result_sha256
        ):
            equivalent_results = int(prior.get("equivalent_results", 1)) + 1
        self._agent_no_progress = {
            "request_sha256": request_sha256,
            "result_sha256": result_sha256,
            "equivalent_results": equivalent_results,
        }


    def _call_tool(
        self, request_id: Any, params: Any, *, defer_interrupt: bool = False
    ) -> Dict[str, Any]:
        """One tool call. An interrupt it raised never outlives it.

        ``defer_interrupt`` is passed only by ``_dispatch_line``, whose own
        caller (``_handle_line``) owns the lifecycle. A direct caller -
        qualification and ops code call this entrypoint - gets the
        interrupt raised here, carrying its evidence-bearing response on
        ``mcp_response``, and the holder cleared before it propagates.
        """
        if not isinstance(params, dict):
            return self._error(request_id, INVALID_PARAMS, "params must be an object")
        name = params.get("name")
        if name not in self._tool_names:
            return self._error(request_id, INVALID_PARAMS, f"unknown tool {name!r}")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return self._error(request_id, INVALID_PARAMS, "arguments must be an object")
        envelope = sorted(_RESERVED_ARGUMENT_FIELDS.intersection(arguments))
        if envelope:
            # The tool name IS the command. A typed client flattens
            # ``{"command": name, **arguments}``, so an argument spelled
            # ``command`` replaced the called tool: ``windows`` with
            # ``{"command": "act", ...}`` dispatched an act, off this
            # surface's tool list and past its tool-keyed guards.
            return self._error(
                request_id,
                INVALID_PARAMS,
                "arguments must not carry the request envelope field(s) "
                f"{', '.join(envelope)}; the tool name is the command",
            )
        name = str(name)
        guarded_result = (
            self._agent_guard_result(name, arguments)
            if self._tool_surface == "agent" or (
                _agent_request_is_mutation(name, arguments)
                and (self._agent_last_unsafe_mutation or {}).get("mutation_outcome") in {"unknown", "ambiguous"}
            )
            else None
        )
        # One MCP tool call is one request scope IN THIS PROCESS. Without it
        # every caller-side merge - the stdio child's transport-loss UNKNOWN,
        # the companion's refused-dispatch NO, the compositor route's own
        # marks - was a silent no-op here, so a companion that died after a
        # click published a receipt with no invocation fact at all.
        tool_scope, tool_token = _dispatch_scope.begin_request_scope()
        try:
            response = self._call_tool_in_scope(
                request_id,
                name,
                arguments,
                guarded_result,
                tool_scope,
            )
        finally:
            _dispatch_scope.end_request_scope(tool_token)
        if not defer_interrupt:
            interrupt = self._pending_interrupt
            self._pending_interrupt = None
            if interrupt is not None:
                try:
                    setattr(interrupt, "mcp_response", response)
                except Exception:
                    pass
                raise interrupt
        return response

    def _call_tool_in_scope(
        self,
        request_id: Any,
        name: str,
        arguments: Dict[str, Any],
        guarded_result: Any,
        tool_scope: Any,
    ) -> Dict[str, Any]:
        pending_follow_up: Optional[Dict[str, Any]] = None
        is_error = False
        raw_screenshot: Optional[Path] = None
        raw_popup_capture: Optional[Dict[str, Any]] = None
        compositor_images: List[Path] = []
        try:
            if guarded_result is not None:
                result, is_error = guarded_result
            elif name in COMPOSITOR_TOOL_NAMES:
                result, is_error, compositor_images = self._run_compositor_tool(
                    name, arguments,
                )
                if self._tool_surface == "agent":
                    result = _mcp_agent_results._project_agent_result(
                        name, result, tools=self._tool_schemas,
                        repeats=self._agent_repeats,
                    )
                try:
                    result = self._target_references.project_result(result)
                except Exception as exc:
                    result = _target_reference_projection_failure(
                        name, arguments, result, exc,
                    )
                    is_error = True
                if self._tool_surface == "agent":
                    if _mcp_agent_results._agent_failed_result(name, result):
                        is_error = True
            else:
                pending_follow_up = (
                    self._take_agent_follow_up(name, arguments)
                    if self._tool_surface == "agent"
                    else None
                )
                arguments_read, read_as = read_misplaced_handle(name, arguments)
                if read_as is None:
                    arguments_read, read_as = read_query_beside_type(name, arguments)
                expanded_arguments = self._target_references.expand_request(
                    name, arguments_read,
                )
                response = self.client.process(
                    Request(command=name, args=expanded_arguments, id=request_id)
                )
                if response.ok:
                    result = response.result or {}
                else:
                    is_error = True
                    if response.error and response.error.details:
                        result = dict(response.error.details)
                        result.setdefault("error", response.error.message)
                        result.setdefault("error_type", response.error.type)
                        # An error result must SAY it is one. A federated child
                        # returns bare details (platform/transport keys plus
                        # error/error_type) with no `status`, and the agent
                        # projection gates its whole outcome classifier on
                        # `status in {"error", "failed"}` - so on the federated
                        # path it never ran, and the body shipped with no
                        # `outcome` and no `terminal` at all. The budget oracle
                        # reads an outcome-less mutation as `unknown_mutation`
                        # and latches the terminal stop: a mistyped argument
                        # (`invoke_menu_item` without `path`) ended an agent's run,
                        # desktop untouched. Reproduced model-free in two JSONL
                        # calls. Restoring the invariant re-enables the existing,
                        # tested typing - `ScriptError` becomes `not_applied`,
                        # retryable, non-terminal, and every other federated
                        # failure now STATES the conservative `unknown` it was
                        # only getting by accident.
                        result.setdefault("status", "error")
                    else:
                        # A typed error with no details is still a request
                        # that may have executed. Rebuilding the receipt
                        # from the message alone published a receipt with no
                        # dispatch keys, which the contract reads as a known
                        # NO - while the durable journal for the very same
                        # request said YES. The evidence the typed error
                        # carries is lifted here.
                        result = {
                            "status": "error",
                            "error": (
                                response.error.message
                                if response.error
                                else "tool execution failed"
                            ),
                            "error_type": (
                                response.error.type if response.error else "Error"
                            ),
                        }
                if read_as is not None:
                    # Say how a handle that could mean one thing was read.
                    result["request_read_as"] = read_as
                raw_screenshot = (
                    self._find_screenshot(result)
                    if name in _mcp_surface.VISUAL_RESULT_TOOLS
                    else None
                )
                if name in _mcp_surface.VISUAL_RESULT_TOOLS:
                    raw_popup_capture = self._find_popup_capture(result)
                if name == "navigation_route":
                    # Every surface: a route's runner is compatible only as
                    # requests this catalog serves (the agent surface
                    # exposes neither perform nor the mission tools).
                    result = _mcp_agent_results._serve_route_execution(
                        result, tools=self._tool_schemas,
                    )
                if self._tool_surface == "agent":
                    result = _mcp_agent_results._project_agent_result(
                        name,
                        result,
                        tools=self._tool_schemas,
                        repeats=self._agent_repeats,
                    )
                    if self._compositor_tools and name == "find":
                        _mcp_agent_results._mark_native_actions_unsearched(
                            result, tools=self._tool_schemas,
                        )
                    if (
                        pending_follow_up is not None
                        and response.ok
                        and result.get("status") == "ok"
                    ):
                        result = _mcp_agent_results._project_agent_follow_up(
                            result,
                            pending_follow_up,
                            tools=self._tool_schemas,
                        )
                try:
                    result = self._target_references.project_result(result)
                except Exception as exc:
                    result = _target_reference_projection_failure(
                        name, arguments, result, exc,
                    )
                    is_error = True
                if self._tool_surface == "agent":
                    self._remember_agent_follow_up(result)
                    if _mcp_agent_results._agent_failed_result(name, result):
                        is_error = True
            # Whatever this MCP request measured in THIS process - a
            # companion transport-loss UNKNOWN, a compositor route's own
            # mark - is published beside the command's own facts. Monotone,
            # so a result that already carries its evidence keeps it.
            #
            # Published BEFORE the guard snapshot is taken: the replay copy
            # is authored from `result`, so recording it first froze a
            # payload with no `execution` at all, and a later replay read
            # that absence as a known NO over a request that had dispatched.
            _publish_request_evidence(result, scope=tool_scope)
            if guarded_result is None:
                self._record_agent_guard_result(
                    name, arguments, result, is_error=is_error,
                )
            if self._tool_surface == "agent":
                _drop_settled_execution_receipt(result)
            text = json.dumps(
                result, ensure_ascii=False, default=str, separators=(",", ":")
            )
        except TargetReferenceError as exc:
            result = _target_reference_refusal(exc)
            text = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
            is_error = True
        except BaseException as exc:
            # `BaseException`: the typed client re-raises a cancellation
            # rather than swallowing it into a receipt, so without this the
            # MCP surface produced no error envelope at all for a request
            # that may have written to the desktop. The receipt is built
            # and published exactly as for any other failure; an interrupt
            # is re-raised at the end of this branch, after the caller has
            # been told what executed.
            # Last-resort projection failure. It cannot rewrite execution
            # history either. Three witnesses are joined, because for
            # different transports a different one is the ONLY witness: the
            # scope (in-process), the exception snapshot (a raising
            # command), and `result` as it stood BEFORE this projection
            # discarded it - which is where a federated or daemon reply's
            # evidence lives, having arrived over the wire and never
            # touched this process's scope.
            # `result` is unbound when the failure happened BEFORE any
            # result existed - a transport loss on an out-of-process lane
            # is exactly that case, and the crash it caused took the
            # request's UNKNOWN down with it.
            prior = locals().get("result")
            prior = prior if isinstance(prior, dict) else None
            result = {"error": str(exc), "type": type(exc).__name__}
            # A raising `attach` may already have retired the popup-selection
            # authority; the retirement rides the exception like its evidence.
            retired = getattr(exc, "popup_authority_retired", None)
            if isinstance(retired, dict):
                result["popup_authority_retired"] = dict(retired)
            # Nor can it drop the request's authorization receipt: the one
            # frozen on the exception at unwind, else the one the discarded
            # payload carried (a projection that refused to ship a
            # contradiction still had it).
            receipt = getattr(exc, "authorization", None)
            if not isinstance(receipt, dict) and prior is not None:
                receipt = prior.get("authorization")
            if isinstance(receipt, dict):
                result["authorization"] = copy.deepcopy(receipt)
                if self._tool_surface == "agent":
                    _mcp_agent_results._compact_authorization(result)
            _publish_request_evidence(result, exc, scope=tool_scope, prior=prior)
            text = json.dumps(
                result, ensure_ascii=False, default=str, separators=(",", ":")
            )
            is_error = True
            # The guard snapshot is taken from the receipt only AFTER the
            # evidence has been published onto it - the same ordering the
            # non-exceptional path keeps. An exceptional request is exactly
            # the one whose next duplicate must be refused: a transport
            # loss over a mutating call leaves an unresolved write, and
            # recording nothing here let the very next identical call
            # replay it.
            if self._tool_surface == "agent" and locals().get("guarded_result") is None:
                self._record_agent_guard_result(
                    name, arguments, result, is_error=True,
                )
                _drop_settled_execution_receipt(result)
            if not isinstance(exc, Exception):
                # Cancellation is never swallowed: it is held until this
                # reply has actually been written to the transport, and
                # `serve` re-raises it there.
                self._pending_interrupt = exc
        if name == "close":
            self._dispose()
        content: List[Dict[str, Any]] = [{"type": "text", "text": text}]
        screenshot_path = None
        include_direct_image = arguments.get("include_screenshot")
        if self._tool_surface == "agent" and name == "observe":
            include_direct_image = False
        elif include_direct_image is None:
            include_direct_image = self._tool_surface == "full"
        if name in _mcp_surface.VISUAL_RESULT_TOOLS and include_direct_image is True:
            screenshot_path = raw_screenshot
            if screenshot_path is not None:
                try:
                    content.append(
                        {
                            "type": "image",
                            "data": base64.b64encode(screenshot_path.read_bytes()).decode("ascii"),
                            "mimeType": "image/png",
                        }
                    )
                except OSError:
                    screenshot_path = None

        # Compositor pixels are the receipt's own evidence: they ride both
        # surfaces by default so the image never depends on an unreachable
        # host path. An explicit include_screenshot=false still opts out.
        if (
            name in COMPOSITOR_TOOL_NAMES
            and compositor_images
            and arguments.get("include_screenshot") is not False
        ):
            for image_path in compositor_images:
                try:
                    content.append(
                        {
                            "type": "image",
                            "data": base64.b64encode(
                                image_path.read_bytes()
                            ).decode("ascii"),
                            "mimeType": "image/png",
                        }
                    )
                except OSError:
                    break
        if name == "compositor_focus" and result.get("keyboard_token") and not any(
            item["type"] == "image" for item in content
        ):
            # Publication and encoding are separate failure boundaries. Do not
            # expose usable keyboard authority without its delivered evidence.
            result.pop("keyboard_token", None)
            result["keyboard_ready"] = False
            result["post_capture_error"] = "The native focus image was not delivered"
            try:
                self._compositor_session()._discard()
            except Exception as exc:
                result["cleanup_error"] = str(exc)
            content[0]["text"] = json.dumps(
                result, ensure_ascii=False, default=str, separators=(",", ":")
            )

        payload: Dict[str, Any] = {
            "content": content,
            "_meta": {"protocol": DesktopSession.PROTOCOL_VERSION},
        }
        if screenshot_path is not None:
            payload["_meta"]["screenshot"] = str(screenshot_path)
        popup_capture = raw_popup_capture
        if isinstance(popup_capture, dict):
            popup_image_path = (popup_capture.get("files") or {}).get(
                "popup_image"
            )
            payload["_meta"]["popup_capture"] = self._popup_capture_meta(
                popup_capture,
                include_image_path=self._tool_surface == "full",
            )
            # Popup pixels are receipt-gated evidence, not the parent
            # screenshot: they ride both surfaces by default so the agent
            # surface receives real image content rather than unreachable
            # metadata. An explicit include_screenshot=false still opts out.
            if (
                popup_image_path
                and arguments.get("include_screenshot") is not False
            ):
                try:
                    content.append(
                        {
                            "type": "image",
                            "data": base64.b64encode(
                                Path(popup_image_path).read_bytes()
                            ).decode("ascii"),
                            "mimeType": "image/png",
                        }
                    )
                except OSError:
                    pass
        if is_error:
            payload["isError"] = True
        return self._result(request_id, payload)

    @staticmethod
    def _find_popup_capture(value: Any) -> Optional[Dict[str, Any]]:
        """Find result-linked popup evidence before host-path projection."""
        if not isinstance(value, dict):
            return None
        popup = value.get("popup_capture")
        if isinstance(popup, dict):
            return popup
        for key in ("observation", "result", "reset", "recovery"):
            popup = McpSessionServer._find_popup_capture(value.get(key))
            if popup is not None:
                return popup
        return None

    @staticmethod
    def _popup_capture_meta(
        popup_capture: Dict[str, Any],
        *,
        include_image_path: bool,
    ) -> Dict[str, Any]:
        """Project ``popup_capture`` onto _meta without leaking host paths.

        ``include_image_path`` carries the popup PNG's path only on the
        full surface, which reads it to append the image content block;
        the agent surface receives pixels as content instead, so its
        metadata never contains a host path. Receipt truth is preserved:
        refused captures surface their limitations verbatim instead of
        pixels.
        """
        projected: Dict[str, Any] = {
            "status": popup_capture.get("status"),
            "receipt": popup_capture.get("receipt") or {},
        }
        if isinstance(popup_capture.get("capture_id"), str) and popup_capture[
            "capture_id"
        ]:
            # The server-issued single-use popup selection token: opaque,
            # no host path, and the only click authority derived from the
            # receipt-scoped pixels.
            projected["capture_id"] = popup_capture["capture_id"]
        capture = popup_capture.get("capture") or {}
        projected["capture"] = {
            key: capture[key]
            for key in (
                "provider",
                "frame_size",
                "coordinate_space",
                "frame_origin",
                "popup_native_id",
                "parent_native_id",
                "frame_sha256",
                "elapsed_ms",
                "window_generation",
                "display_generation",
            )
            if key in capture
        }
        limitations = popup_capture.get("limitations") or []
        if limitations:
            projected["limitations"] = limitations
        image_path = (popup_capture.get("files") or {}).get("popup_image")
        if include_image_path and image_path and projected["status"] == "ok":
            projected["image_path"] = image_path
        return projected

    @classmethod
    def _find_screenshot(cls, value: Any) -> Optional[Path]:
        """Find the newest result-linked PNG without assuming response shape."""
        if not isinstance(value, dict):
            return None
        for key in ("screenshot_annotated", "screenshot"):
            candidate = value.get(key)
            if isinstance(candidate, str):
                path = Path(candidate)
                if path.is_file():
                    return path
        for key in ("observation", "result", "reset", "recovery"):
            nested = value.get(key)
            found = cls._find_screenshot(nested)
            if found is not None:
                return found
        return None

    @staticmethod
    def _result(request_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _write(stream: TextIO, message: Dict[str, Any]) -> None:
        stream.write(
            json.dumps(
                message, ensure_ascii=False, default=str, separators=(",", ":")
            )
            + "\n"
        )
        stream.flush()
