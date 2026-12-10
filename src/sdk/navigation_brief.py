"""Deterministic W8.2 agent-navigation brief projections.

This module owns only bounded, privacy-safe response construction and revision
history.  Desktop reads stay with the local session or federated router so the
brief can receipt every fresh probe and prove that retained reads do no hidden
work.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..scene import collect_popups, node_capabilities, node_label

from .navigation_contract import (
    BLOCKER_TRUTH_SCHEMA,
    BRIEF_BUDGET_LIMITS,
    FIND_BUDGET_LIMITS,
    NAVIGATION_BRIEF_SCHEMA,
    NavigationContractError,
    canonical_json_bytes,
    validate_navigation_request,
)

_LABEL_CAP = 96
_HISTORY_CAP = 128
_AGENT_BRIEF_TARGET_BYTES = 6 * 1024
_SUBMIT_BUTTON_ROLES = {"button"}
# A button that clears, cancels, or closes the input never submits it; the
# live "Search Agent messages" box sits beside "Clear Agent message search".
_NOT_SUBMIT_RE = re.compile(r"\b(?:clear|cancel|reset|close|dismiss|delete|remove|stop)\b", re.IGNORECASE)
_PRIVATE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/][^\s]+|/(?:home|Users|mnt/c/Users)/[^\s]+|\\\\[^\s]+)",
    re.IGNORECASE,
)

_CAUSAL_COMMANDS = {
    "act",
    "activate",
    "attach",
    "close_activation",
    "close_launch",
    "fill_form",
    "launch",
    "perform",
    "recover",
    "scroll_into_view",
    "type",
    "wait_delta",
    "wait_for",
}

class NavigationBriefError(ValueError):
    """Typed pre-dispatch refusal while constructing a W8.2 brief."""

    def __init__(self, code: str, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.code: str = code
        self.path: str = path
        self.message: str = message

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclass(frozen=True)
class NavigationBriefOptions:
    """Normalized request options bounded by the frozen W8.1 limits."""

    fresh: bool = False
    since_revision: int | None = None
    max_bytes: int = BRIEF_BUDGET_LIMITS["max_bytes"]
    max_items: int = BRIEF_BUDGET_LIMITS["max_items"]
    max_fresh_probes: int = BRIEF_BUDGET_LIMITS["max_fresh_probes"]
    deadline_ms: int = BRIEF_BUDGET_LIMITS["deadline_ms"]
    #: Whether the caller named ``max_bytes``. A size that was asked for is
    #: the size the brief is cut to; with none, it aims at the smaller agent
    #: target. Not part of what two option sets are compared by.
    max_bytes_requested: bool = field(default=False, compare=False)

    @property
    def byte_target(self) -> int:
        """The size this brief is cut to."""
        if self.max_bytes_requested:
            return self.max_bytes
        return min(self.max_bytes, _AGENT_BRIEF_TARGET_BYTES)


def parse_navigation_brief_options(request: Mapping[str, Any]) -> NavigationBriefOptions:
    """Validate and normalize the additive ``brief.navigation`` request."""

    normalized = dict(request)
    raw_navigation = normalized.get("navigation")
    if isinstance(raw_navigation, Mapping):
        navigation_input = dict(raw_navigation)
        for name in (
            "since_revision",
            "max_bytes",
            "max_items",
            "max_fresh_probes",
            "deadline_ms",
        ):
            if navigation_input.get(name) == "":
                navigation_input.pop(name)
        normalized["navigation"] = navigation_input

    try:
        validated = validate_navigation_request("brief", normalized)
    except NavigationContractError as exc:
        raise NavigationBriefError(exc.code, exc.path, exc.message) from exc
    navigation = validated.get("navigation") or {}
    if not isinstance(navigation, Mapping):  # validation already guards this
        raise NavigationBriefError("invalid_request", "request.navigation", "must be an object")
    return NavigationBriefOptions(
        fresh=bool(navigation.get("fresh", False)),
        since_revision=navigation.get("since_revision"),
        max_bytes=int(navigation.get("max_bytes", BRIEF_BUDGET_LIMITS["max_bytes"])),
        max_items=int(navigation.get("max_items", BRIEF_BUDGET_LIMITS["max_items"])),
        max_fresh_probes=int(
            navigation.get("max_fresh_probes", BRIEF_BUDGET_LIMITS["max_fresh_probes"])
        ),
        deadline_ms=int(navigation.get("deadline_ms", BRIEF_BUDGET_LIMITS["deadline_ms"])),
        max_bytes_requested="max_bytes" in navigation,
    )


def safe_label(value: Any, *, cap: int = _LABEL_CAP) -> str | None:
    """Return one bounded label without retaining absolute private paths."""

    if not isinstance(value, str):
        return None
    label = " ".join(value.split()).strip()
    if not label:
        return None

    def _replace(match: re.Match[str]) -> str:
        digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:12]
        return f"<private-path:{digest}>"

    label = _PRIVATE_PATH_RE.sub(_replace, label)
    if len(label) > cap:
        label = label[: max(0, cap - 1)] + "…"
    return label


def project_runtime_source(value: Mapping[str, Any] | None, *, protocol: int) -> dict[str, Any]:
    """Project runtime provenance without checkout/install paths or accounts."""

    source = value if isinstance(value, Mapping) else {}
    module_sha = source.get("module_sha256")
    modules = {
        str(name): digest
        for name, digest in sorted((module_sha or {}).items())
        if isinstance(name, str)
        and (digest is None or _is_sha256(digest))
    } if isinstance(module_sha, Mapping) else {}
    projected: dict[str, Any] = {
        "protocol": int(protocol),
        "installed": bool(source.get("installed", False)),
        "verified": bool(source.get("verified", False)),
        "package": safe_label(source.get("package")),
        "version": safe_label(source.get("version")),
        "manifest_sha256": (
            source.get("manifest_sha256") if _is_sha256(source.get("manifest_sha256")) else None
        ),
        "module_sha256": {},
    }
    commit = (
        source.get("source_commit")
        or source.get("commit")
        or source.get("tool_commit")
    )
    if _is_hex_digest(commit, 40):
        projected["source_commit"] = commit
    if isinstance(source.get("tool_dirty"), bool):
        projected["source_dirty"] = source["tool_dirty"]
    pin_manifest = source.get("pin_manifest_hash")
    if _is_sha256(pin_manifest):
        projected["pin_manifest_sha256"] = pin_manifest
    display_server = source.get("display_server")
    if display_server in {"headless", "wayland", "win32", "x11"}:
        projected["display_server"] = display_server
    tree = source.get("runtime_file_tree_sha256") or source.get("source_tree_sha256")
    if not _is_sha256(tree) and modules:
        tree = hashlib.sha256(canonical_json_bytes(modules)).hexdigest()
    if _is_sha256(tree):
        projected["runtime_file_tree_sha256"] = tree
    return projected


def project_window(value: Mapping[str, Any], *, platform: str) -> dict[str, Any] | None:
    """Project one native window identity and bounded orientation facts."""
    if value.get("override_redirect") is True and value.get("viewable") is False:
        return None

    identity: dict[str, str] = {}
    if platform == "windows":
        raw = value.get("hwnd", value.get("handle", value.get("window_id")))
        if raw is not None:
            identity["hwnd"] = str(raw)
    else:
        raw = value.get("window_id", value.get("handle"))
        if raw is not None:
            identity["window_id"] = str(raw)
        elif value.get("source") == "atspi" or value.get("pid_source") == "atspi":
            pid = value.get("pid")
            title = value.get("title") or ""
            atspi_root = value.get("atspi_root", (value.get("attach") or {}).get("atspi_root", 0))
            atspi_path = value.get("atspi_path", (value.get("attach") or {}).get("atspi_path", [0]))
            path_str = ",".join(str(p) for p in atspi_path) if isinstance(atspi_path, list) else str(atspi_path)
            identity["atspi"] = f"atspi:{pid}:{atspi_root}:{path_str}:{title}" if pid else f"atspi:{title}"
    if not identity:
        return None
    owner = value.get("owner_hwnd", value.get("transient_for", value.get("owner")))
    result: dict[str, Any] = {
        "platform": platform,
        "identity": identity,
        "title": safe_label(value.get("title")),
        "focused": bool(value.get("focused", False)),
        "present": bool(value.get("present", True)),
        "modal": bool(value.get("modal", False)),
        "owner": str(owner) if owner is not None else None,
    }
    if isinstance(value.get("activation_id"), str):
        result["activation_id"] = safe_label(value.get("activation_id"), cap=64)
    if isinstance(value.get("owned"), bool):
        result["owned"] = value["owned"]
    if "source" in value:
        result["source"] = str(value["source"])
    if "pid" in value and value["pid"] is not None:
        result["pid"] = int(value["pid"])
    if isinstance(value.get("attach"), dict):
        result["attach"] = dict(value["attach"])
    if "owner_relationship" in value:
        result["owner_relationship"] = str(value["owner_relationship"])
    return result


def window_key(window: Mapping[str, Any]) -> str:
    identity_value = window.get("identity")
    identity = dict(identity_value) if isinstance(identity_value, Mapping) else {}
    native = identity.get("hwnd", identity.get("window_id", identity.get("atspi", "")))
    return f"{window.get('platform') or ''}:{native}"


def project_scene_landmarks(scene: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Return bounded structural/action landmarks without arbitrary text bodies."""

    nodes = scene.get("nodes") if isinstance(scene, Mapping) else None
    if not isinstance(nodes, Mapping):
        return []
    landmarks: list[dict[str, Any]] = []
    for node_id, raw in nodes.items():
        if not isinstance(node_id, str) or not isinstance(raw, Mapping):
            continue
        role = str(raw.get("role") or "").strip().casefold()
        state_value = raw.get("state")
        state = dict(state_value) if isinstance(state_value, Mapping) else {}
        if state.get("hidden") is True:
            continue  # Shown nowhere: not a place to act or type.
        selected = bool(raw.get("selected", state.get("selected", False)))
        actionable = bool(raw.get("actionable", False) or raw.get("actions"))
        capabilities = node_capabilities(raw)
        text_entry = "enter_text" in capabilities
        group = "action" if text_entry else _landmark_group(role, actionable=actionable, selected=selected)
        if group is None:
            continue
        label = safe_label(
            raw.get("name")
            or raw.get("label_text")
            or raw.get("automation_id")
        )
        # Nameless inputs remain discoverable by their real role and node id.
        # Do not invent an accessible name that would fail exact re-resolution.
        if (
            label is None and group not in {"workspace", "page"}
            and not text_entry and role not in {"edit", "entry", "text box", "editcontrol"}
        ):
            continue
        row = {
            "group": group,
            "id": node_id,
            "role": role or None,
            "label": label,
            "actionable": actionable,
            "capabilities": capabilities,
            "selected": selected,
        }
        if state.get("offscreen") is True:
            # Not in view: the options of a closed combo box, a row scrolled
            # out. Said on the row, and given up first when a brief shrinks.
            row["offscreen"] = True
        if text_entry:
            submit = _submit_button_for_edit(nodes, node_id)
            if submit is not None:
                row["submit"] = submit
        landmarks.append(row)
    landmarks.extend(_data_landmarks(nodes))
    landmarks.sort(
        key=lambda row: (
            str(row.get("group") or ""),
            str(row.get("label") or "").casefold(),
            str(row.get("role") or ""),
            str(row.get("id") or ""),
        )
    )
    return landmarks


#: What holds a table of data, and what one holds: its rows where it
#: publishes rows, else its cells.
_GRID_ROLES = frozenset({"data grid", "table", "tree table", "tree"})
_GRID_ITEM_ROLES = ("table row", "table cell")


def _node_role(raw: Mapping[str, Any]) -> str:
    return str(raw.get("role") or "").strip().casefold()


def _shown_nowhere(raw: Mapping[str, Any]) -> bool:
    state = raw.get("state")
    return isinstance(state, Mapping) and state.get("hidden") is True


def _data_landmarks(nodes: Mapping[Any, Any]) -> list[dict[str, Any]]:
    """One landmark for each grid in view: its name, how many rows or cells
    it holds and the ``find`` that reads them.

    A grid is not a place to go, to type or to press, so a brief of a window
    that had just filled one named nothing of it. A tree of tree items is a
    list of places, which the brief carries already; a tree is a grid here
    only when it holds cells, as a Qt file list does.
    """

    grids = {
        node_id: raw for node_id, raw in nodes.items()
        if isinstance(node_id, str) and isinstance(raw, Mapping)
        and _node_role(raw) in _GRID_ROLES and not _shown_nowhere(raw)
    }
    if not grids:
        return []
    held = {grid_id: dict.fromkeys(_GRID_ITEM_ROLES, 0) for grid_id in grids}
    for node_id, raw in nodes.items():
        if not isinstance(raw, Mapping) or _shown_nowhere(raw):
            continue
        role = _node_role(raw)
        if role not in _GRID_ITEM_ROLES:
            continue
        # Counted for the nearest grid above it, once: GTK draws one file as
        # a named cell holding a same-named cell.
        seen = {node_id}
        parent = raw.get("parent_id")
        while isinstance(parent, str) and parent not in seen:
            if parent in grids:
                held[parent][role] += 1
                break
            above = nodes.get(parent)
            if not isinstance(above, Mapping) or _node_role(above) == role:
                break
            seen.add(parent)
            parent = above.get("parent_id")
    rows: list[dict[str, Any]] = []
    for grid_id, raw in grids.items():
        item_role = next((role for role in _GRID_ITEM_ROLES if held[grid_id][role]), None)
        role = _node_role(raw)
        if item_role is None and role == "tree":
            continue
        state = raw.get("state")
        row: dict[str, Any] = {
            "group": "data",
            "id": grid_id,
            "role": role,
            "label": safe_label(
                raw.get("name") or raw.get("label_text") or raw.get("automation_id")),
            "actionable": bool(raw.get("actionable", False) or raw.get("actions")),
            "capabilities": node_capabilities(raw),
            "selected": False,
            "items": held[grid_id][item_role] if item_role else 0,
        }
        if item_role:
            count = row["items"]
            row["item_role"] = item_role
            row["read"] = {
                "command": "find",
                "query": {"role": item_role, "within": grid_id},
                "read_text": True,
            }
            if count > 2:
                # A find shows two matches in full and lists the rest of
                # the number it is asked for.
                row["read"]["budget"] = {
                    "max_results": min(count, FIND_BUDGET_LIMITS["max_results"])}
        if isinstance(state, Mapping) and state.get("offscreen") is True:
            row["offscreen"] = True
        rows.append(row)
    return rows


#: Roles of a page the window is showing, as a selected landmark carries them.
_SHOWN_PAGE_ROLES = frozenset({"tab item", "tabitemcontrol", "page", "document"})


def current_page(landmarks: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    """The page the window is on: its selected tab or page, else the first
    page landmark. A selected tab is grouped under ``selection``, so the
    first row of the ``page`` group alone is a tab the window is *not* on
    whenever one is selected."""

    shown = next(
        (
            row for row in landmarks
            if row.get("group") == "selection" and row.get("role") in _SHOWN_PAGE_ROLES
        ),
        None,
    )
    if shown is None:
        shown = next((row for row in landmarks if row.get("group") == "page"), None)
    return copy.deepcopy(dict(shown)) if shown is not None else None


def _submit_button_for_edit(
    nodes: Mapping[str, Any], edit_id: str
) -> dict[str, Any] | None:
    """Name the one actionable button that submits the ``edit_id`` input.

    ``submit`` is never a guess: the landmark row stays without it unless
    exactly one actionable ``button`` is a sibling or nearby descendant of
    the edit's parent container, or its accessible name or linked
    ``label_text`` names the edit. Anything ambiguous yields None.
    """
    edit = nodes.get(edit_id)
    if not isinstance(edit, Mapping):
        return None
    parent = edit.get("parent_id")
    parent_id = parent if isinstance(parent, str) and parent else None
    edit_link = _link_text(edit)
    candidates: list[dict[str, Any]] = []
    for node_id, raw in nodes.items():
        if (
            not isinstance(node_id, str)
            or node_id == edit_id
            or not isinstance(raw, Mapping)
        ):
            continue
        role = str(raw.get("role") or "").strip().casefold()
        if role not in _SUBMIT_BUTTON_ROLES:
            continue
        if not (raw.get("actionable", False) or raw.get("actions")):
            continue
        label = safe_label(
            raw.get("name") or raw.get("label_text") or raw.get("automation_id")
        )
        if label is None or _NOT_SUBMIT_RE.search(label):
            continue
        linked = edit_link is not None and (
            _text_links(str(raw.get("name") or ""), edit_link)
            or _text_links(str(raw.get("label_text") or ""), edit_link)
        )
        if not (linked or _descends_from_edit_parent(nodes, node_id, parent_id)):
            continue
        candidates.append({"name": label, "role": role, "_shared": _shared_words(str(raw.get("name") or ""), edit_link)})
    if len(candidates) > 1:
        # The live composer (fresh-use passes 5-6) holds two sibling buttons:
        # the submit and a suggestion chip. When exactly one candidate shares
        # a word with the edit's own name and the others share none, that
        # one submits; two buttons that both name the edit stay a tie.
        sharing = [row for row in candidates if row["_shared"]]
        if len(sharing) == 1:
            candidates = sharing
    if len(candidates) != 1:
        return None
    return {"name": candidates[0]["name"], "role": candidates[0]["role"]}


def _shared_words(name: str, edit_link: str | None) -> int:
    """Count of words (4+ letters) the button's name shares with the edit's."""
    if not edit_link:
        return 0
    words = lambda text: {w for w in re.findall(r"[a-z0-9]+", text.casefold()) if len(w) >= 4}
    return len(words(name) & words(edit_link))


def _descends_from_edit_parent(
    nodes: Mapping[str, Any], node_id: str, parent_id: str | None
) -> bool:
    """True when ``node_id`` sits under the edit's parent container."""
    if parent_id is None:
        return False
    seen = {node_id}
    node = nodes.get(node_id)
    parent = node.get("parent_id") if isinstance(node, Mapping) else None
    while isinstance(parent, str) and parent and parent not in seen:
        if parent == parent_id:
            return True
        seen.add(parent)
        node = nodes.get(parent)
        parent = node.get("parent_id") if isinstance(node, Mapping) else None
    return False


def _link_text(node: Mapping[str, Any]) -> str | None:
    """One normalized linking string for an edit: name, label, or id."""
    for value in (node.get("name"), node.get("label_text"), node.get("automation_id")):
        text = str(value or "").strip().casefold()
        if text:
            return text
    return None


def _text_links(first: str, second: str) -> bool:
    """Length-guarded case-insensitive text agreement, never a bare guess."""
    first = first.strip().casefold()
    second = second.strip().casefold()
    if not first or not second:
        return False
    short, long = sorted((first, second), key=len)
    return len(short) >= 4 and short in long


def project_accessibility_blockers(
    scene: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Project visible provider confirmation regions without claiming modality."""

    nodes = scene.get("nodes") if isinstance(scene, Mapping) else None
    if not isinstance(nodes, Mapping):
        return []
    blockers: list[dict[str, Any]] = []
    for node_id, raw in nodes.items():
        if not isinstance(node_id, str) or not isinstance(raw, Mapping):
            continue
        sources = raw.get("sources")
        state = raw.get("state")
        role = str(raw.get("role") or "").strip().casefold()
        if (
            not isinstance(sources, list)
            or "tree" not in sources
            or (isinstance(state, Mapping) and state.get("visible") is False)
            or role
            in {
                "button",
                "check box",
                "edit",
                "label",
                "link",
                "menu item",
                "radio button",
                "text",
            }
        ):
            continue
        marker = " ".join(
            str(raw.get(field) or "").strip().casefold()
            for field in ("automation_id", "name", "role")
        )
        if not any(
            token in marker
            for token in ("alert", "blocker", "confirm", "confirmation", "modal")
        ):
            continue

        buttons: list[dict[str, Any]] = []
        raw_children = raw.get("children")
        stack = list(raw_children) if isinstance(raw_children, list) else []
        seen: set[str] = set()
        while stack and len(seen) < 256:
            child_id = str(stack.pop())
            if child_id in seen:
                continue
            seen.add(child_id)
            child = nodes.get(child_id)
            if not isinstance(child, Mapping):
                continue
            child_role = str(child.get("role") or "").strip().casefold()
            child_state = child.get("state")
            enabled = not (
                isinstance(child_state, Mapping)
                and child_state.get("enabled") is False
            )
            if child_role in {"button", "push button", "toggle button"} and bool(
                child.get("actionable") or child.get("actions")
            ):
                buttons.append(
                    {
                        "id": child_id,
                        "label": safe_label(
                            child.get("name") or child.get("automation_id"),
                            cap=96,
                        ),
                        "enabled": enabled,
                    }
                )
            children = child.get("children")
            if isinstance(children, list):
                stack.extend(children)
        if not buttons:
            continue
        buttons.sort(key=canonical_json_bytes)
        blockers.append(
            {
                "source": "accessibility_confirmation_region",
                "node_id": node_id,
                "window_id": raw.get("window_id"),
                "owner_window": raw.get("transient_for"),
                "title": safe_label(raw.get("name"), cap=96),
                "buttons": buttons[:8],
            }
        )
    blockers.sort(key=canonical_json_bytes)
    return blockers[:8]


def project_transition(history: Sequence[Mapping[str, Any]], *, revision: int) -> dict[str, Any] | None:
    """Project the latest causal command without text, clipboard, or coordinates."""

    for entry in reversed(history):
        command = entry.get("command")
        if command not in _CAUSAL_COMMANDS:
            continue
        if not isinstance(command, str) or not command:
            continue
        transition: dict[str, Any] = {
            "command": command,
            "status": safe_label(entry.get("status"), cap=32),
            "outcome": safe_label(entry.get("outcome"), cap=32),
            "revision": int(revision),
        }
        action_type = entry.get("type")
        if isinstance(action_type, str):
            transition["action_type"] = safe_label(action_type, cap=32)
        target = entry.get("target")
        if isinstance(target, str) and target.startswith(("tree:", "ocr:")):
            transition["target"] = safe_label(target, cap=96)
        return transition
    return None


def _extract_window_identity(
    window: Mapping[str, Any] | None,
) -> str | None:
    if not isinstance(window, Mapping):
        return None
    explicit = window.get("window_identity")
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip()
    if isinstance(window.get("attachment"), Mapping):
        ident = _window_native_identity(window["attachment"])
        if ident:
            return str(ident).strip()
    ident = _window_native_identity(window)
    if ident:
        return str(ident).strip()
    for key in ("hwnd", "window_id", "handle", "atspi"):
        val = window.get(key)
        if val is not None and str(val).strip() and str(val).strip() != "0":
            return str(val).strip()
    attach = window.get("attach")
    if isinstance(attach, Mapping):
        pid = attach.get("pid")
        root = attach.get("atspi_root")
        path = attach.get("atspi_path")
        if pid is not None and root is not None and path is not None:
            title = window.get("title") or attach.get("title") or ""
            path_str = ",".join(str(p) for p in path) if isinstance(path, (list, tuple)) else str(path)
            return f"atspi:{pid}:{root}:{path_str}:{title}"
    return None


def _node_native_identity(node: Mapping[str, Any] | None) -> str | None:
    if not isinstance(node, Mapping):
        return None
    for key in ("window_id", "hwnd", "handle", "uia_identity"):
        val = node.get(key)
        if val is not None and str(val).strip() and str(val).strip() != "0":
            return str(val).strip()
    pid = node.get("atspi_pid")
    root = node.get("atspi_root_index")
    path = node.get("atspi_index_path")
    if pid is not None and root is not None and path is not None:
        title = node.get("name") or node.get("title") or ""
        path_str = ",".join(str(p) for p in path) if isinstance(path, (list, tuple)) else str(path)
        return f"atspi:{pid}:{root}:{path_str}:{title}"
    return None


def _native_identities_match(a: str | None, b: str | None) -> bool:
    if a is None or b is None:
        return False
    a_str = str(a).strip()
    b_str = str(b).strip()
    if not a_str or not b_str:
        return False
    if a_str.startswith("atspi:") or b_str.startswith("atspi:"):
        if not (a_str.startswith("atspi:") and b_str.startswith("atspi:")):
            return False
        a_parsed = _parse_atspi_identity(a_str)
        b_parsed = _parse_atspi_identity(b_str)
        if a_parsed and b_parsed:
            return (
                str(a_parsed[0]) == str(b_parsed[0])
                and a_parsed[1] == b_parsed[1]
                and a_parsed[2] == b_parsed[2]
            )
        # Malformed AT-SPI identity strings are never identity proof.
        return False
    if a_str == b_str:
        return True
    try:
        a_int = int(a_str, 0)
        b_int = int(b_str, 0)
        if a_int == b_int:
            return True
    except (ValueError, TypeError):
        pass
    return False


def _is_descendant_of(
    nodes: Mapping[str, Any],
    node_id: str,
    ancestor_id: str,
) -> bool:
    curr = (nodes.get(node_id) or {}).get("parent_id")
    seen = {node_id}
    while curr and curr in nodes and curr not in seen:
        if curr == ancestor_id:
            return True
        seen.add(curr)
        curr = (nodes.get(curr) or {}).get("parent_id")
    return False


def _names_a_node_outside(
    scene: Mapping[str, Any] | None, dialog_id: Any, title: str
) -> bool:
    """Whether ``title`` is found in a control outside the dialog
    ``dialog_id``, read the way an expectation reads it: a substring of the
    control's id, name, label or text, whatever the case."""
    nodes = scene.get("nodes") if isinstance(scene, Mapping) else None
    needle = title.strip().lower()
    if not isinstance(nodes, Mapping) or not isinstance(dialog_id, str) or dialog_id not in nodes or not needle:
        return False
    for node_id, node in nodes.items():
        if node_id == dialog_id or not isinstance(node, Mapping) or _is_descendant_of(nodes, node_id, dialog_id):
            continue
        if any(
            needle in str(value or "").lower()
            for value in (node_id, node.get("name"), node.get("label"), node.get("text"))
        ):
            return True
    return False


def owned_popup_read_scope(
    scene: Mapping[str, Any] | None,
    current_window: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Determine validated read-only scope for popups owned by current_window.

    Validates that every popup in ``scene`` has proven ancestry reaching a
    scene root whose authoritative native identity matches ``current_window``.
    If any visible popup is unowned, ambiguous, foreign, or lacks authority,
    ``node_ids`` is empty to preserve safety.
    """
    empty_result: dict[str, Any] = {
        "node_ids": set(),
        "popup_ids": [],
        "owner_identity": None,
        "limitations": [],
    }
    if not isinstance(scene, Mapping):
        return empty_result
    nodes = scene.get("nodes")
    if not isinstance(nodes, Mapping) or not nodes:
        return empty_result

    popups = collect_popups(scene)
    if not popups:
        return empty_result

    popup_ids = [str(p["node_id"]) for p in popups if "node_id" in p]
    limitations: list[dict[str, Any]] = []

    target_identity = _extract_window_identity(current_window)
    if target_identity is None:
        limitations.append({
            "code": "scope_window_missing_identity",
            "message": "current_window authority lacks native identity",
        })
        return {
            "node_ids": set(),
            "popup_ids": popup_ids,
            "owner_identity": None,
            "limitations": sorted(limitations, key=canonical_json_bytes),
        }

    coordinate_window = scene.get("coordinate_window")
    if isinstance(coordinate_window, Mapping):
        coord_identity = _extract_window_identity(coordinate_window)
        if coord_identity and not _native_identities_match(coord_identity, target_identity):
            limitations.append({
                "code": "scope_window_stale",
                "message": f"current_window identity {target_identity} conflicts with scene coordinate_window {coord_identity}",
                "target_identity": target_identity,
                "coordinate_identity": coord_identity,
            })
            return {
                "node_ids": set(),
                "popup_ids": popup_ids,
                "owner_identity": None,
                "limitations": sorted(limitations, key=canonical_json_bytes),
            }

    all_owned = True
    for popup in popups:
        popup_id = str(popup.get("node_id") or "")
        popup_node = nodes.get(popup_id)
        if not isinstance(popup_node, Mapping):
            all_owned = False
            limitations.append({
                "code": "popup_detached",
                "node_id": popup_id,
                "message": f"popup node {popup_id} not found in scene",
            })
            continue

        owner_window_id = popup.get("owner_window")
        if not owner_window_id and isinstance(popup_node.get("popup"), Mapping):
            owner_window_id = popup_node["popup"].get("owner_window")

        if not owner_window_id:
            curr = popup_node.get("parent_id")
            seen = {popup_id}
            while curr and curr in nodes and curr not in seen:
                seen.add(curr)
                role = str(nodes[curr].get("role") or "").strip().casefold()
                if role in {"window", "dialog", "frame"} or nodes[curr].get("parent_id") is None:
                    owner_window_id = curr
                    if role in {"window", "dialog", "frame"}:
                        break
                curr = nodes[curr].get("parent_id")

        if not owner_window_id:
            all_owned = False
            limitations.append({
                "code": "popup_unowned",
                "node_id": popup_id,
                "message": f"popup {popup_id} has no owner window",
            })
            continue

        if owner_window_id not in nodes:
            all_owned = False
            limitations.append({
                "code": "popup_detached",
                "node_id": popup_id,
                "owner_window": str(owner_window_id),
                "message": f"owner window {owner_window_id} not in scene",
            })
            continue

        owner_node = nodes[owner_window_id]
        owner_role = str(owner_node.get("role") or "").strip().casefold()
        if owner_role not in {"window", "dialog", "frame"}:
            all_owned = False
            limitations.append({
                "code": "owner_invalid_role",
                "node_id": popup_id,
                "owner_window": str(owner_window_id),
                "role": owner_role,
                "message": f"owner scene node {owner_window_id} role '{owner_role}' is not a window/dialog root",
            })
            continue
        connected = False
        curr = popup_node.get("parent_id")
        seen = {popup_id}
        while curr and curr in nodes and curr not in seen:
            if curr == owner_window_id:
                connected = True
                break
            seen.add(curr)
            curr = nodes[curr].get("parent_id")

        if not connected:
            transient_for = popup_node.get("transient_for") or popup.get("transient_for")
            if transient_for is not None and owner_node.get("window_id") is not None:
                if _native_identities_match(str(transient_for), str(owner_node.get("window_id"))):
                    connected = True

        if not connected:
            all_owned = False
            limitations.append({
                "code": "popup_detached",
                "node_id": popup_id,
                "owner_window": str(owner_window_id),
                "message": f"popup {popup_id} has no valid ancestry to owner {owner_window_id}",
            })
            continue

        owner_native_id = _node_native_identity(owner_node)
        if owner_native_id is None:
            all_owned = False
            limitations.append({
                "code": "owner_missing_identity",
                "node_id": popup_id,
                "owner_window": str(owner_window_id),
                "message": f"owner scene node {owner_window_id} lacks native identity metadata",
            })
            continue

        if not _native_identities_match(owner_native_id, target_identity):
            # A host window can carry an identity of its own and still be part
            # of the target's tree: WinUI puts a menu flyout in a `PopupHost`
            # with `hwnd == 0` and its own pid, whose parent in the SAME walked
            # scene is the attached window. Ownership by containment is the
            # stronger evidence here - a foreign application's popup is not a
            # descendant of our window node - and without it the tool found the
            # menu item, handed out its handle, then refused to use it because
            # the popup CONTAINING it was called a foreign blocker, with no
            # recovery route offered (the ancestor path it printed:
            # Notepad -> PopupHost -> pane -> Popup).
            contained = False
            curr = owner_node.get("parent_id")
            seen_up = {owner_window_id}
            while curr and curr in nodes and curr not in seen_up:
                ancestor_identity = _node_native_identity(nodes[curr])
                if ancestor_identity is not None and _native_identities_match(
                    ancestor_identity, target_identity
                ):
                    contained = True
                    break
                seen_up.add(curr)
                curr = nodes[curr].get("parent_id")
            if not contained:
                all_owned = False
                limitations.append({
                    "code": "popup_foreign_root",
                    "node_id": popup_id,
                    "owner_identity": owner_native_id,
                    "target_identity": target_identity,
                    "message": f"popup owned by foreign root {owner_native_id} != {target_identity}",
                })
            continue

    if not all_owned:
        return {
            "node_ids": set(),
            "popup_ids": popup_ids,
            "owner_identity": None,
            "limitations": sorted(limitations, key=canonical_json_bytes),
        }

    node_ids: set[str] = set()
    for popup in popups:
        pid = str(popup.get("node_id") or "")
        node_ids.add(pid)
        stack = list(nodes.get(pid, {}).get("children") or [])
        seen = {pid}
        popup_descendants: list[str] = []
        while stack:
            cid = stack.pop()
            if cid in seen or cid not in nodes:
                continue
            seen.add(cid)
            if not _is_descendant_of(nodes, cid, pid):
                continue
            node_ids.add(cid)
            popup_descendants.append(cid)
            stack.extend(nodes[cid].get("children") or [])

        if not popup_descendants:
            limitations.append({
                "code": "popup_capture_unavailable",
                "node_id": pid,
                "message": "popup has no accessibility tree capture or descendant controls",
            })
        else:
            unreadable_count = 0
            readable_count = 0
            for cid in popup_descendants:
                cnode = nodes[cid]
                crole = str(cnode.get("role") or "").strip().casefold()
                if crole in {
                    "panel", "group", "scroll pane", "scroll_pane", "filler",
                    "separator", "viewport", "frame", "window", "unknown", "text",
                } and not (cnode.get("actionable") or cnode.get("actions")):
                    continue
                is_semantic = (
                    crole in {
                        "menu item", "list item", "check menu item",
                        "radio menu item", "button", "toggle button",
                        "check box", "checkbox", "radio button", "menu",
                        "entry", "edit",
                    }
                    or bool(cnode.get("actionable") or cnode.get("actions"))
                )
                if not is_semantic:
                    continue
                clabel = str(cnode.get("name") or cnode.get("text") or "").strip()
                if not clabel and "provider_name" in cnode:
                    clabel = str(cnode.get("provider_name") or "").strip()
                if not clabel:
                    unreadable_count += 1
                else:
                    readable_count += 1
            if unreadable_count > 0:
                limitations.append({
                    "code": "popup_content_unreadable",
                    "node_id": pid,
                    "unreadable_count": unreadable_count,
                    "readable_count": readable_count,
                    "message": "popup contains controls or menu items with blank or missing labels",
                })

    limitations.sort(key=canonical_json_bytes)
    return {
        "node_ids": node_ids,
        "popup_ids": popup_ids,
        "owner_identity": target_identity,
        "limitations": limitations,
    }


def blocker_projection(
    *,
    platform: str,
    scope: Mapping[str, Any],
    scene_status: str,
    modal_windows: Sequence[Mapping[str, Any]],
    dialogs: Sequence[Mapping[str, Any]],
    popups: Sequence[Mapping[str, Any]],
    scene_revision: int | None = None,
    scene: Mapping[str, Any] | None = None,
    current_window: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize exact-scope blocker evidence without flattening platforms."""

    window_identity = _scope_window_identity(scope, platform)
    # The registration whose own subtree is the attached surface: a frame
    # binding's identity, or the frame a paired binding pins beside its
    # native window (``scope["paired_frame"]``).
    attached_registration = _parse_atspi_identity(window_identity) or _paired_frame_registration(
        scope.get("paired_frame")
    )
    limitations: list[dict[str, Any]] = []
    if scene_status in {"no_scene", "stale"}:
        return {
            "schema": BLOCKER_TRUTH_SCHEMA,
            "scope": {
                "platform": platform,
                "window_identity": window_identity,
            },
            "classification": "inconclusive",
            "evidence_quality": (
                "unavailable" if scene_status == "no_scene" else "stale"
            ),
            "evidence": [],
            "recovery": [],
            "limitations": [
                {
                    "code": scene_status,
                    "message": "blocker closure requires a current retained scene",
                }
            ],
        }

    freshness = "retained_current"
    evidence: list[dict[str, Any]] = []
    classifications: list[str] = []

    def add_evidence(
        *,
        source: str,
        native_identity: str | None,
        owner_identity: str | None,
        classification: str,
    ) -> None:
        classifications.append(classification)
        evidence.append(
            {
                "source": source,
                "classification": classification,
                "freshness": freshness,
                "window_identity": native_identity or window_identity,
                "owner_identity": owner_identity,
                "revision": scene_revision,
            }
        )

    for window in modal_windows:
        native_identity = _window_native_identity(window)
        owner = window.get("owner")
        owner_identity = str(owner) if owner is not None else None
        if native_identity == window_identity:
            relation = "non_blocking"
        elif owner_identity == window_identity:
            relation = "blocking" if platform == "windows" else "inconclusive"
        elif owner_identity is not None:
            relation = "non_blocking"
        else:
            relation = "ambiguous" if platform == "windows" else "inconclusive"
            limitations.append(
                {
                    "code": "owner_relation_incomplete",
                    "source": "native_window",
                    "window_identity": native_identity,
                }
            )
        if platform == "wslg":
            limitations.append(
                {
                    "code": "native_modal_not_proved",
                    "source": "x11_transient",
                    "window_identity": native_identity,
                }
            )
        add_evidence(
            source="native_window" if platform == "windows" else "x11_transient",
            native_identity=native_identity,
            owner_identity=owner_identity,
            classification=relation,
        )

    recovery: list[dict[str, Any]] = []
    for dialog in dialogs:
        if not isinstance(dialog, Mapping):
            continue
        evidence_source = str(
            dialog.get("source") or "accessibility_dialog"
        )
        owner = dialog.get(
            "owner_window",
            dialog.get("owner_hwnd", dialog.get("transient_for")),
        )
        owner_identity = str(owner) if owner is not None else None
        native_identity = _dialog_native_identity(dialog, platform)
        if native_identity is None:
            # Exact native self-dialog evidence: a scene dialog whose exact
            # provider path (atspi_root_index + atspi_index_path) lives under
            # the attached window's own registration proves it is the same
            # attached surface — non-blocking to its own controls. Never trust
            # matching titles alone; sibling containers in other registrations
            # or with different paths stay inconclusive.
            raw_pid = dialog.get("pid")
            raw_root = dialog.get("atspi_root_index")
            raw_path = dialog.get("atspi_index_path")
            # Require explicit matching captured PID: never default a missing
            # pid to the attached_pid, which would fabricate same-process
            # evidence from unproven association.
            if (
                raw_pid is not None
                and isinstance(raw_root, int)
                and isinstance(raw_path, list)
                and all(isinstance(v, int) for v in raw_path)
            ):
                parsed = attached_registration
                if parsed is not None:
                    attached_pid, attached_root, attached_path = parsed
                    same_registration = (
                        str(raw_pid) == str(attached_pid)
                        and int(raw_root) == attached_root
                        and (
                            tuple(raw_path) == tuple(attached_path)
                            or (
                                not dialog.get("modal")
                                and bool(attached_path)
                                and tuple(raw_path)[: len(attached_path)] == tuple(attached_path)
                            )
                        )
                    )
                    if same_registration:
                        native_identity = window_identity
        if native_identity == window_identity:
            relation = "non_blocking"
        elif owner_identity == window_identity:
            relation = "blocking" if platform == "windows" else "inconclusive"
        elif native_identity is None and platform == "wslg":
            # An accessible inline dialog/confirmation is meaningful blocker
            # evidence, but it is not a native X11 modal-owner claim.
            relation = "inconclusive"
        elif owner_identity is not None or native_identity is not None:
            relation = "non_blocking"
        else:
            relation = "ambiguous"
        if relation in {"ambiguous", "inconclusive"}:
            limitations.append(
                {
                    "code": "owner_relation_incomplete",
                    "source": evidence_source,
                    "node_id": safe_label(dialog.get("node_id"), cap=96),
                }
            )
        add_evidence(
            source=evidence_source,
            native_identity=native_identity,
            owner_identity=owner_identity,
            classification=relation,
        )
        for button in dialog.get("buttons") or []:
            if not isinstance(button, Mapping) or button.get("enabled") is not True:
                continue
            label = safe_label(button.get("label"), cap=96)
            if label is None:
                continue
            query: dict[str, Any] = {
                "name": label,
                "role": "button",
            }
            container = safe_label(dialog.get("title"), cap=96)
            if container:
                query["within"] = container
            node_label = safe_label(dialog.get("node_id"), cap=96)
            removed_control = container or node_label
            if container and node_label and _names_a_node_outside(
                scene, dialog.get("node_id"), container
            ):
                # The title is also what a control that stays is called: an
                # Avalonia message window carries the title of the window
                # that opened it. Its going is then read by its own id.
                removed_control = node_label
            if removed_control is None:
                continue
            recovery.append(
                {
                    "command": "act",
                    "label": label,
                    "request": {
                        "action": {
                            "type": "click",
                            "query": query,
                        },
                        "expect": {
                            "control_removed": removed_control,
                        },
                    },
                    "postcondition": {
                        "control_removed": removed_control,
                    },
                }
            )

    popup_scope: dict[str, Any] | None = None
    if scene is not None or current_window is not None:
        target_win = current_window if current_window is not None else scope
        popup_scope = owned_popup_read_scope(scene, target_win)

    for popup in popups:
        if not isinstance(popup, Mapping):
            continue
        popup_owner: str | None = None
        if popup_scope is not None:
            popup_owner = popup_scope.get("owner_identity")
            for limit in popup_scope.get("limitations") or []:
                if limit not in limitations:
                    limitations.append(limit)
        elif popup.get("owner_identity") is not None:
            popup_owner = str(popup["owner_identity"])

        add_evidence(
            source="retained_scene_popup",
            native_identity=window_identity,
            owner_identity=popup_owner,
            # A tooltip takes no input: it is in nobody's way. A menu, a
            # dropdown or a popup of unknown kind may swallow the next click.
            classification=(
                "non_blocking" if popup.get("type") == "tooltip" else "ambiguous"
            ),
        )

    if "blocking" in classifications:
        classification = "blocking"
    elif "ambiguous" in classifications:
        classification = "ambiguous"
    elif "inconclusive" in classifications:
        classification = "inconclusive"
    elif "non_blocking" in classifications:
        classification = "non_blocking"
    else:
        classification = "none"
    quality = (
        "proved"
        if classification in {"blocking", "non_blocking", "none"}
        else "partial"
    )
    evidence.sort(key=canonical_json_bytes)
    recovery.sort(key=canonical_json_bytes)
    limitations.sort(key=canonical_json_bytes)
    return {
        "schema": BLOCKER_TRUTH_SCHEMA,
        "scope": {
            "platform": platform,
            "window_identity": window_identity,
        },
        "classification": classification,
        "evidence_quality": quality,
        "evidence": evidence,
        "recovery": recovery,
        "limitations": limitations,
    }


def merge_blockers(
    blockers: Sequence[Mapping[str, Any]],
    *,
    active_platform: str,
    window_identity: str,
) -> dict[str, Any]:
    """Select exact active-child truth without borrowing sibling authority."""

    for row in blockers:
        scope = row.get("scope")
        if (
            isinstance(scope, Mapping)
            and scope.get("platform") == active_platform
        ):
            return copy.deepcopy(dict(row))
    return {
        "schema": BLOCKER_TRUTH_SCHEMA,
        "scope": {
            "platform": active_platform,
            "window_identity": window_identity,
        },
        "classification": "inconclusive",
        "evidence_quality": "unavailable",
        "evidence": [],
        "recovery": [],
        "limitations": [
            {
                "code": "child_unavailable",
                "platform": active_platform,
            }
        ],
    }


class NavigationBriefHistory:
    """Monotonic state revisions plus bounded window-delta history."""

    def __init__(self) -> None:
        self._revision: int = 0
        self._digest: str | None = None
        self._windows: dict[int, dict[str, dict[str, Any]]] = {0: {}}

    @property
    def revision(self) -> int:
        return self._revision

    def issue(
        self,
        payload: Mapping[str, Any],
        options: NavigationBriefOptions,
        *,
        limitations: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Attach revision/delta/budget receipts and return one exact response."""

        body = copy.deepcopy(dict(payload))
        _require_payload_fields(body)
        _stable_order(body)
        current_windows: dict[str, dict[str, Any]] = {}
        for row in body["windows"].get("known", []):
            if not isinstance(row, Mapping):
                continue
            projected = dict(row)
            identity = window_key(projected)
            if identity:
                current_windows[identity] = copy.deepcopy(projected)
        digest_material = copy.deepcopy(body)
        router = digest_material.get("router")
        if isinstance(router, MutableMapping):
            router.pop("freshness", None)
        digest = hashlib.sha256(canonical_json_bytes(digest_material)).hexdigest()
        if digest != self._digest:
            self._revision += 1
            self._digest = digest
            self._windows[self._revision] = current_windows
            while len(self._windows) > _HISTORY_CAP + 1:
                oldest = min(key for key in self._windows if key != 0)
                del self._windows[oldest]
        elif self._revision not in self._windows:
            self._windows[self._revision] = current_windows

        requested_revision = options.since_revision
        if requested_revision is not None and requested_revision > self._revision:
            raise NavigationBriefError(
                "invalid_request",
                "request.navigation.since_revision",
                f"revision {requested_revision} exceeds current brief revision {self._revision}",
            )
        result_limitations = [copy.deepcopy(dict(item)) for item in limitations]
        if requested_revision is None:
            changes: list[dict[str, Any]] = []
        elif requested_revision not in self._windows:
            changes = []
            result_limitations.append(
                {
                    "code": "since_revision_not_retained",
                    "section": "windows",
                    "revision": requested_revision,
                }
            )
        else:
            changes = _window_changes(self._windows[requested_revision], current_windows)
        body["windows"]["since_revision"] = requested_revision
        body["windows"]["changes"] = changes

        result: dict[str, Any] = {
            "schema": NAVIGATION_BRIEF_SCHEMA,
            "revision": self._revision,
            **body,
            "budget": {
                "max_bytes": options.max_bytes,
                "max_items": options.max_items,
                "max_fresh_probes": options.max_fresh_probes,
                "actual_bytes": 0,
                "truncated": False,
            },
            "limitations": result_limitations,
        }
        _stable_order(result)
        landmark_groups = _landmark_group_counts(result["landmarks"])
        omitted = _apply_item_budget(result, options.max_items)
        _record_omissions(result, omitted, landmark_groups=landmark_groups)
        _finalize_byte_budget(
            result,
            options.byte_target,
            omitted,
            max_items=options.max_items,
            landmark_groups=landmark_groups,
            largest_bytes=options.max_bytes,
        )
        return result


def _landmark_group(role: str, *, actionable: bool, selected: bool) -> str | None:
    if selected:
        return "selection"
    if role in {"application", "frame", "window", "workspace",
                "windowcontrol"}:
        return "workspace"
    if role in {"document", "page", "tab", "tab item", "heading",
                "tabitemcontrol"}:
        return "page"
    if actionable and role in {
        "button", "check box", "checkbox", "combo box", "edit", "entry", "link",
        "list item", "menu item", "push button", "radio button", "slider",
        "spin button", "switch", "text box", "toggle button", "tree item",
        "editcontrol",
    }:
        return "action"
    return None

def _parse_atspi_identity(
    identity: str,
) -> tuple[str, int, tuple[int, ...]] | None:
    """Parse ``atspi:<pid>:<root>:<path>:<title>`` identity strings.

    The title tail may itself contain colons, so only the first three
    colon-separated fields are consumed and the remainder is treated as
    the title. Returns ``None`` for non-AT-SPI identities.
    """
    if not isinstance(identity, str) or not identity.startswith("atspi:"):
        return None
    parts = identity.split(":", 4)
    if len(parts) < 4:
        return None
    try:
        pid = parts[1]
        root = int(parts[2])
        path = tuple(int(v) for v in parts[3].split(","))
    except (ValueError, AttributeError):
        return None
    return pid, root, path


def _paired_frame_registration(value: Any) -> tuple[str, int, tuple[int, ...]] | None:
    """``(pid, root, path)`` of the frame a paired binding pins, or ``None``.

    A paired binding's identity is its native window, so the frame-binding
    proof that a dialog lives under the attached registration had nothing
    to read: the chooser widget nested in Mousepad's Save dialog, bound by
    window and frame, stayed an unproven blocker, and every ``find`` in
    that dialog answered ``blocker_inconclusive``.
    """
    if not isinstance(value, Mapping):
        return None
    pid, root, path = value.get("pid"), value.get("atspi_root"), value.get("atspi_path")
    if (
        pid is None
        or not isinstance(root, int) or isinstance(root, bool)
        or not isinstance(path, list) or not path
        or not all(isinstance(index, int) and not isinstance(index, bool) for index in path)
    ):
        return None
    return str(pid), root, tuple(path)



def _window_native_identity(window: Mapping[str, Any]) -> str | None:
    identity = window.get("identity")
    if not isinstance(identity, Mapping):
        return None
    raw = identity.get("hwnd", identity.get("window_id", identity.get("atspi")))
    return str(raw) if raw is not None else None


def _dialog_native_identity(
    dialog: Mapping[str, Any],
    platform: str,
) -> str | None:
    raw = dialog.get("hwnd") if platform == "windows" else dialog.get("window_id")
    if raw is None:
        raw = dialog.get("window_id", dialog.get("handle", dialog.get("atspi")))
    if raw is None and platform != "windows":
        # Exact native self-dialog evidence: a dialog carrying the exact
        # attached AT-SPI registration (pid/root/path) resolves to the same
        # window identity namespace as project_window/_window_native_identity,
        # so the dialog itself is non-blocking to its own controls. No blanket
        # native-Wayland exemption: other dialogs/modal siblings without the
        # exact (pid, root, path) still carry None and stay inconclusive.
        attach = dialog.get("attach")
        if isinstance(attach, Mapping):
            pid = attach.get("pid")
            root = attach.get("atspi_root", 0)
            path = attach.get("atspi_path") or [0]
            title = dialog.get("title") or attach.get("title") or ""
            if pid is not None:
                path_str = ",".join(str(p) for p in path) if isinstance(path, list) else str(path)
                raw = f"atspi:{pid}:{root}:{path_str}:{title}"
    return str(raw) if raw is not None else None


def _scope_window_identity(scope: Mapping[str, Any], platform: str) -> str:
    explicit = scope.get("window_identity")
    if explicit is not None:
        return str(explicit)
    attachment = scope.get("attachment")
    if isinstance(attachment, Mapping):
        identity = _window_native_identity(attachment)
        if identity is not None:
            return identity
    return f"{platform}:unattached"

def _is_hex_digest(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(ch in "0123456789abcdef" for ch in value)


def _is_sha256(value: Any) -> bool:
    return _is_hex_digest(value, 64)


def _require_payload_fields(payload: Mapping[str, Any]) -> None:
    expected = {
        "router", "children", "windows", "workspace", "blocker", "transition", "scene",
        "landmarks", "cleanup_liabilities", "safe_next_reads",
    }
    missing = sorted(expected - set(payload))
    unknown = sorted(set(payload) - expected)
    if missing or unknown:
        raise NavigationBriefError(
            "invalid_request",
            "payload",
            f"brief source fields mismatch; missing={missing}, unknown={unknown}",
        )


def _stable_order(value: Any) -> None:
    if not isinstance(value, MutableMapping):
        return
    children = value.get("children")
    if isinstance(children, list):
        children.sort(key=lambda row: str(row.get("platform") or "") if isinstance(row, Mapping) else "")
    windows = value.get("windows")
    if isinstance(windows, MutableMapping):
        known = windows.get("known")
        if isinstance(known, list):
            known.sort(key=lambda row: window_key(row) if isinstance(row, Mapping) else "")
        changes = windows.get("changes")
        if isinstance(changes, list):
            changes.sort(key=lambda row: (str(row.get("identity") or ""), str(row.get("change") or "")) if isinstance(row, Mapping) else ("", ""))
    for key in ("landmarks", "cleanup_liabilities", "safe_next_reads", "limitations"):
        rows = value.get(key)
        if isinstance(rows, list):
            rows.sort(key=canonical_json_bytes)
    blocker = value.get("blocker")
    if isinstance(blocker, MutableMapping):
        for key in ("evidence", "recovery", "limitations"):
            rows = blocker.get(key)
            if isinstance(rows, list):
                rows.sort(key=canonical_json_bytes)


def _window_changes(
    previous: Mapping[str, Mapping[str, Any]],
    current: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for identity in sorted(set(previous) | set(current)):
        before = previous.get(identity)
        after = current.get(identity)
        if before is None and after is not None:
            changes.append({"change": "added", "identity": identity, "window": copy.deepcopy(after)})
        elif after is None and before is not None:
            changes.append(
                {
                    "change": "removed",
                    "identity": identity,
                    "window": {
                        "platform": before.get("platform"),
                        "identity": copy.deepcopy(before.get("identity")),
                    },
                }
            )
        elif before != after and after is not None:
            changes.append({"change": "changed", "identity": identity, "window": copy.deepcopy(after)})
    return changes


def _item_sections(result: MutableMapping[str, Any]) -> list[tuple[str, list[Any], bool]]:
    windows = result["windows"]
    blocker = result["blocker"]
    return [
        ("children", result["children"], True),
        ("cleanup_liabilities", result["cleanup_liabilities"], True),
        ("blocker.evidence", blocker["evidence"], True),
        ("blocker.limitations", blocker["limitations"], True),
        ("limitations", result["limitations"], True),
        ("windows.changes", windows["changes"], False),
        ("landmarks", result["landmarks"], False),
        ("windows.known", windows["known"], False),
        ("safe_next_reads", result["safe_next_reads"], False),
        ("blocker.recovery", blocker["recovery"], False),
    ]


def _apply_item_budget(result: MutableMapping[str, Any], max_items: int) -> dict[str, int]:
    sections = _item_sections(result)
    required = sum(len(rows) for _, rows, fixed in sections if fixed)
    total = sum(len(rows) for _, rows, _ in sections)
    reserve = 1 if total > max_items else 0
    target = max_items - reserve
    if required > target:
        raise NavigationBriefError(
            "context_budget_exceeded",
            "request.navigation.max_items",
            f"{max_items} cannot retain {required} mandatory items plus an omission receipt",
        )
    omitted: dict[str, int] = {}
    for name, rows, fixed in reversed(sections):
        if fixed:
            continue
        while total > target and rows:
            _pop_row(name, rows)
            total -= 1
            omitted[name] = omitted.get(name, 0) + 1
    if total > target:
        raise NavigationBriefError(
            "context_budget_exceeded",
            "request.navigation.max_items",
            f"{max_items} cannot retain mandatory brief items",
        )
    return omitted


def _landmark_group_counts(landmarks: Sequence[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in landmarks:
        if isinstance(row, Mapping):
            group = str(row.get("group") or "")
            counts[group] = counts.get(group, 0) + 1
    return counts


#: How long a landmark is kept when a brief must shrink, lowest first. What
#: is selected and the pages a window offers say where the agent is and
#: where it can go; a grid says what the window is showing; a field says
#: where it can type; an item of a list, a tree or a menu, or a link, is a
#: place to go as well. A plain command is
#: the one an agent can still look up with ``find``, and the window's own
#: row repeats the attachment. A command, place or field that is not in
#: view goes before all of them: a file dialog carries the hundred options
#: of its closed combo boxes, and they are places by role.
(
    _KEEP_NOT_IN_VIEW, _KEEP_COMMAND, _KEEP_WORKSPACE, _KEEP_PLACE, _KEEP_TEXT_ENTRY, _KEEP_DATA,
    _KEEP_PAGE, _KEEP_SELECTION,
) = range(8)
_LANDMARK_KEEP = {
    "selection": _KEEP_SELECTION, "page": _KEEP_PAGE, "data": _KEEP_DATA,
    "workspace": _KEEP_WORKSPACE,
}
_PLACE_ROLES = frozenset({"list item", "tree item", "menu item", "link"})


def _landmark_keep(row: Any) -> tuple[int, int]:
    if not isinstance(row, Mapping):
        return (-1, 0)
    keep = _LANDMARK_KEEP.get(str(row.get("group") or ""), _KEEP_COMMAND)
    if row.get("group") == "action":
        if row.get("offscreen") is True:
            keep = _KEEP_NOT_IN_VIEW
        elif "enter_text" in (row.get("capabilities") or ()):
            keep = _KEEP_TEXT_ENTRY
        elif row.get("role") in _PLACE_ROLES:
            keep = _KEEP_PLACE
    return (keep, int(bool(row.get("actionable"))))


def _pop_row(section: str, rows: list[Any]) -> None:
    """Give up one row of ``section``. Landmarks go by what they are worth
    to an agent finding its way, not by where byte order put them: the list
    is sorted for stable bytes, which leaves the selected rows and the tabs
    at its end."""
    if section != "landmarks":
        rows.pop()
        return
    index = min(range(len(rows)), key=lambda position: (_landmark_keep(rows[position]), -position))
    del rows[index]


def _record_omissions(
    result: MutableMapping[str, Any],
    omitted: Mapping[str, int],
    *,
    landmark_groups: Mapping[str, int] | None = None,
    fit_bytes: int | None = None,
    largest_bytes: int | None = None,
) -> None:
    if not omitted:
        return
    result["budget"]["truncated"] = True
    sections: list[dict[str, Any]] = []
    for name in sorted(omitted):
        section: dict[str, Any] = {"section": name, "count": omitted[name]}
        if name == "landmarks" and landmark_groups is not None:
            # Which kind was left out: an agent told only "8 landmarks"
            # cannot tell a missing tab from a missing scroll button.
            kept = _landmark_group_counts(result["landmarks"])
            section["groups"] = {
                group: count - kept.get(group, 0)
                for group, count in sorted(landmark_groups.items())
                if count > kept.get(group, 0)
            }
        sections.append(section)
    row: dict[str, Any] = {"code": "omitted_for_budget", "sections": sections}
    if fit_bytes is not None and largest_bytes is not None and largest_bytes > fit_bytes:
        row["message"] = (
            f"left out to fit {fit_bytes} bytes; navigation.max_bytes up to "
            f"{largest_bytes} returns more"
        )
    result["limitations"].append(row)
    result["limitations"].sort(key=canonical_json_bytes)


def _set_actual_bytes(result: MutableMapping[str, Any]) -> int:
    actual = -1
    for _ in range(8):
        encoded = canonical_json_bytes(result)
        measured = len(encoded)
        if measured == actual and result["budget"]["actual_bytes"] == measured:
            return measured
        actual = measured
        result["budget"]["actual_bytes"] = measured
    measured = len(canonical_json_bytes(result))
    result["budget"]["actual_bytes"] = measured
    return len(canonical_json_bytes(result))


def _finalize_byte_budget(
    result: MutableMapping[str, Any],
    max_bytes: int,
    omitted: MutableMapping[str, int],
    *,
    max_items: int,
    landmark_groups: Mapping[str, int] | None = None,
    largest_bytes: int | None = None,
) -> None:
    cut_for_bytes = False
    windows = result["windows"]
    blocker = result["blocker"]
    # Fresh-use pass 7: a busy desktop grew windows.known until the 6 KB agent
    # target dropped every landmark of the attached window. Landmarks are
    # the point of an attached brief; the inventory the agent already holds
    # (and can re-read with windows) goes first.
    prunable: list[tuple[str, list[Any]]] = [
        ("safe_next_reads", result["safe_next_reads"]),
        ("windows.known", windows["known"]),
        ("windows.changes", windows["changes"]),
        ("landmarks", result["landmarks"]),
        ("blocker.recovery", blocker["recovery"]),
    ]
    while True:
        result["limitations"] = [
            row
            for row in result["limitations"]
            if not (
                isinstance(row, Mapping)
                and row.get("code") == "omitted_for_budget"
            )
        ]
        if omitted:
            while _item_count(result) >= max_items:
                if not _pop_prunable(prunable, omitted):
                    raise NavigationBriefError(
                        "context_budget_exceeded",
                        "request.navigation.max_items",
                        f"{max_items} cannot retain the omission receipt",
                    )
            _record_omissions(
                result,
                omitted,
                landmark_groups=landmark_groups,
                fit_bytes=max_bytes if cut_for_bytes else None,
                largest_bytes=largest_bytes,
            )
        measured = _set_actual_bytes(result)
        if measured <= max_bytes:
            return
        if not _pop_prunable(prunable, omitted):
            raise NavigationBriefError(
                "context_budget_exceeded",
                "request.navigation.max_bytes",
                f"{max_bytes} bytes cannot retain mandatory brief authority ({measured} bytes required)",
            )
        cut_for_bytes = True


def _item_count(result: MutableMapping[str, Any]) -> int:
    return sum(len(rows) for _, rows, _ in _item_sections(result))


def _pop_prunable(
    prunable: Sequence[tuple[str, list[Any]]],
    omitted: MutableMapping[str, int],
) -> bool:
    for name, rows in prunable:
        if not rows:
            continue
        _pop_row(name, rows)
        omitted[name] = omitted.get(name, 0) + 1
        return True
    return False


__all__ = [
    "NavigationBriefError",
    "NavigationBriefHistory",
    "NavigationBriefOptions",
    "blocker_projection",
    "merge_blockers",
    "owned_popup_read_scope",
    "parse_navigation_brief_options",
    "project_runtime_source",
    "project_accessibility_blockers",
    "current_page",
    "project_scene_landmarks",
    "project_transition",
    "project_window",
    "safe_label",
    "window_key",
]
