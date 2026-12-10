"""Bounded semantic search and realization helpers.

The module is intentionally transport- and backend-neutral.  Local sessions
supply provider scenes and handle-minting callbacks; the federated router uses
the same deterministic result merger.  No helper in this module dispatches
desktop input.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, MutableMapping, Sequence

from ..scene import ITEM_ROLES, ancestor_path, resolve_query, row_columns
from .navigation_brief import safe_label
from .navigation_target import SemanticHandleRefusal
from .navigation_contract import (
    DEEP_FIND_SCHEMA,
    FIND_BUDGET_LIMITS,
    NAVIGATION_PARTIAL_CODES,
    NEAR_MISS_CAP,
    NavigationContractError,
    REALIZATION_MECHANISMS,
    canonical_json_bytes,
    reason_provenance_violations,
    validate_navigation_payload,
    validate_semantic_query,
)


_AGENT_VISIBLE_AMBIGUOUS_MATCH_CAP = 2
# Asks the resolver for every match of a query, not its first ten.
_EVERY_MATCH = 1_000_000
# Child statuses that carry registered, source-qualified evidence.
_REGISTERED_MERGE_STATES = frozenset({"filter_required", "collapsed", "virtualized", "off_viewport"})


@dataclass(frozen=True)
class DeepFindRefusal(ValueError):
    """Typed refusal raised before search or realization dispatch."""

    code: str
    path: str
    message: str

    def __post_init__(self) -> None:
        ValueError.__init__(self, self.message)

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


#: Characters of a control's name a match carries as ``observed.name``.
OBSERVED_NAME_CAP = 96
#: Characters of a column header a row's ``columns`` names its value by.
_COLUMN_HEADER_CAP = 48
#: Where a row the resolver gave no position sorts: after every row it did.
_UNORDERED = 1 << 30


def observed_identity(node: Mapping[str, Any]) -> dict[str, str]:
    """The matched control's own bounded name/role, independent of any handle.

    A partial-name query returned one match whose identity
    lived only inside the (withheld) handle, so two agents reported a
    'unique target' they could not see. A menu item that publishes its
    keyboard shortcut carries it too: FeatherPad closes a document with
    Ctrl+Shift+Q, where GNOME Text Editor's Ctrl+W does nothing.
    """

    observed = {
        "name": safe_label(node.get("name"), cap=OBSERVED_NAME_CAP) or "",
        "role": safe_label(node.get("role"), cap=48) or "",
        "automation_id": safe_label(node.get("automation_id"), cap=96) or "",
    }
    shortcut = safe_label(node.get("shortcut"), cap=32)
    if shortcut:
        observed["shortcut"] = shortcut
    return observed


@dataclass(frozen=True)
class FindBudget:
    max_bytes: int
    max_results: int
    max_windows: int
    max_provider_reads: int
    max_view_transitions: int
    deadline_ms: int
    # Whether the caller named ``max_results``. A search that matches several
    # controls shows two of them; one that asked for a number is also given
    # the rest of that many, listed beside the two.
    results_asked: bool = False

    @classmethod
    def parse(cls, value: Mapping[str, Any] | None) -> "FindBudget":
        raw = {} if value is None else value
        if not isinstance(raw, Mapping):
            raise DeepFindRefusal("invalid_budget", "request.budget", "find budget must be an object")
        unknown = sorted(set(raw) - set(FIND_BUDGET_LIMITS))
        if unknown:
            raise DeepFindRefusal(
                "invalid_budget",
                "request.budget",
                f"unknown find budget fields {unknown}",
            )
        normalized: dict[str, int] = {}
        for name, limit in FIND_BUDGET_LIMITS.items():
            item = raw.get(name, limit)
            minimum = 0 if name == "max_view_transitions" else 1
            if isinstance(item, bool) or not isinstance(item, int) or item < minimum or item > int(limit):
                raise DeepFindRefusal(
                    "invalid_budget",
                    f"request.budget.{name}",
                    f"must be an integer in {minimum}..{int(limit)}",
                )
            normalized[name] = item
        return cls(**normalized, results_asked="max_results" in raw)

    def receipt(self, *, truncated: bool = False) -> dict[str, Any]:
        return {
            "max_bytes": self.max_bytes,
            "max_results": self.max_results,
            "max_windows": self.max_windows,
            "max_provider_reads": self.max_provider_reads,
            "max_view_transitions": self.max_view_transitions,
            "actual_bytes": 0,
            "truncated": truncated,
        }


@dataclass(frozen=True)
class RealizationPolicy:
    enabled: bool
    mechanisms: tuple[str, ...]
    max_view_transitions: int

    @classmethod
    def parse(
        cls,
        value: Mapping[str, Any] | None,
        *,
        budget: FindBudget,
    ) -> "RealizationPolicy":
        raw = {} if value is None else value
        if not isinstance(raw, Mapping):
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization",
                "realization must be an object",
            )
        unknown = sorted(set(raw) - {"enabled", "mechanisms", "max_view_transitions"})
        if unknown:
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization",
                f"unknown realization fields {unknown}",
            )
        enabled = raw.get("enabled", False)
        if not isinstance(enabled, bool):
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization.enabled",
                "must be a boolean",
            )
        mechanisms_raw = raw.get("mechanisms", [])
        if not isinstance(mechanisms_raw, list) or not all(
            isinstance(item, str) and item in REALIZATION_MECHANISMS
            for item in mechanisms_raw
        ):
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization.mechanisms",
                f"must contain only {REALIZATION_MECHANISMS}",
            )
        if len(set(mechanisms_raw)) != len(mechanisms_raw):
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization.mechanisms",
                "mechanisms must be unique",
            )
        transitions = raw.get("max_view_transitions", 0)
        if (
            isinstance(transitions, bool)
            or not isinstance(transitions, int)
            or transitions < 0
            or transitions > budget.max_view_transitions
        ):
            raise DeepFindRefusal(
                "invalid_budget",
                "request.realization.max_view_transitions",
                "must not exceed the find view-transition budget",
            )
        if not enabled and (mechanisms_raw or transitions):
            raise DeepFindRefusal(
                "unsupported_realization",
                "request.realization",
                "disabled realization cannot request mechanisms or transitions",
            )
        if enabled and (not mechanisms_raw or transitions == 0):
            raise DeepFindRefusal(
                "invalid_budget",
                "request.realization",
                "enabled realization requires a mechanism and positive transition budget",
            )
        return cls(enabled, tuple(mechanisms_raw), transitions)


# Source-derived, registration-bound knowledge for the accepted Avalonia
# command-help subject.  The registration identifies a filtered collection;
# it does not authorize typing the filter or clicking any command.
_AVALONIA_SLASH_COMMANDS = frozenset(
    {
        "/firewall",
        "/ports",
        "/services",
        "/network",
        "/ssh",
        "/filesystem",
        "/kernel",
        "/users",
        "/logging",
        "/cron",
        "/packages",
        "/threatintel",
        "/fullaudit",
        "/full",
        "/containers",
        "/kubernetes",
        "/yara",
        "/processes",
        "/baseline",
        "/drift",
        "/baseline show",
        "/show baseline",
        "/logdiffdemo",
        "/threatinteldemo",
        "/sessions",
        "/risk",
        "/clear",
        "/help",
    }
)
# Roles a query may name for a member of that collection: unspecified, the
# population's member role, or the historical button alias.
_AGENT_COMMAND_QUERY_ROLES = frozenset({"", "list item", "button"})


def registered_unrealized_state(
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Return source-qualified hidden-state evidence, never a guessed match."""

    within = str(query.get("within") or "").strip()
    if within:
        container = resolve_query(dict(scene), {"name": within})
        if container.get("status") == "resolved":
            node = _scene_node(scene, str(container.get("node_id") or ""))
            state = node.get("state") if isinstance(node, Mapping) else None
            if isinstance(state, Mapping) and state.get("collapsed") is True:
                return {
                    "state": "collapsed",
                    "partial": "collapsed_unrealized",
                    "registration": "provider.collapsed_within/1",
                    "container_query": {"name": within},
                }

    name = str(query.get("name") or "").strip().casefold()
    role = str(query.get("role") or "").strip().casefold()
    # The population's members are list items; an agent that just
    # enumerated them asks with that role. "button" is the historical alias.
    if name not in _AVALONIA_SLASH_COMMANDS or role not in _AGENT_COMMAND_QUERY_ROLES:
        return None
    palette = resolve_query(dict(scene), {"name": "Agent command palette results"})
    filter_control = resolve_query(
        dict(scene),
        {"name": "Search Agent commands", "role": "edit"},
    )
    if palette.get("status") != "resolved" or filter_control.get("status") != "resolved":
        return None
    # Once the filter is realized the member exists in the
    # palette (as a button). Naming it under another role is a role miss,
    # not a filter miss; the plain search's role-drop relaxation says so.
    # Reissuing the type here looped four agents to their turn budget.
    realized = resolve_query(
        dict(scene),
        {"name": str(query.get("name") or ""), "within": "Agent command palette results"},
    )
    if realized.get("status") in {"resolved", "ambiguous"}:
        return None
    filter_query = {
        "name": "Search Agent commands",
        "role": "edit",
    }
    filter_text = str(query.get("name") or "").strip().lstrip("/").upper()
    return {
        "state": "filter_required",
        "partial": "filter_required",
        "registration": "vulcanstrace.agent_command_help/1",
        "population": {
            "state": "virtualized",
            "registration": "vulcanstrace.agent_command_help/1",
            "query": {"name": "Agent command palette results", "role": "list"},
        },
        "filter_query": copy.deepcopy(filter_query),
        "next": {
            "command": "type",
            "arguments": {
                "query": copy.deepcopy(filter_query),
                "text": filter_text,
                "verify": True,
                "observe": True,
            },
            "then": {
                "command": "find",
                "arguments": {
                    "query": copy.deepcopy(dict(query)),
                    "scope": "current_window",
                    "fresh": False,
                    "return_handle": True,
                },
            },
            "reason": (
                "registered filtered collection requires exact filter text "
                "before target discovery"
            ),
        },
    }


_REGISTERED_POPULATIONS: tuple[dict[str, Any], ...] = (
    {
        "registration": "vulcanstrace.agent_command_help/1",
        "population": {
            "state": "virtualized",
            "registration": "vulcanstrace.agent_command_help/1",
            "query": {"name": "Agent command palette results", "role": "list"},
        },
        "member_roles": frozenset({"list item"}),
        "filter_query": {"name": "Search Agent commands", "role": "edit"},
    },
)


def registered_population(
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Name the filter control of a registered population a role-only query
    enumerates. Evidence, not a match: the tool never knows the
    text the task names, so this is not a replayable ``next``."""

    if str(query.get("name") or "").strip():
        return None
    role = str(query.get("role") or "").strip().casefold()
    within = str(query.get("within") or "").strip().casefold()
    for population in _REGISTERED_POPULATIONS:
        if role not in population["member_roles"]:
            continue
        container = population["population"]["query"]
        if within and within != str(container["name"]).casefold():
            continue
        if resolve_query(dict(scene), dict(container)).get("status") != "resolved":
            continue
        if resolve_query(dict(scene), dict(population["filter_query"])).get("status") != "resolved":
            continue
        return {
            "registration": population["registration"],
            "population": copy.deepcopy(population["population"]),
            "filter_query": copy.deepcopy(population["filter_query"]),
        }
    return None

def registered_node_state(
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
    node: Mapping[str, Any],
) -> str | None:
    """Classify registered provider gaps from exact subject evidence."""

    if (
        str(query.get("name") or "").strip()
        != "Fixture advanced controls"
        or str(node.get("name") or "").strip()
        != "Fixture advanced controls"
        or str(node.get("role") or "").strip().casefold() != "button"
        or "activate"
        not in {
            str(action).strip().casefold()
            for action in node.get("actions") or []
        }
    ):
        return None
    subject = resolve_query(
        dict(scene),
        {"name": "VulcansTrace Fixture", "role": "window"},
    )
    if subject.get("status") != "resolved":
        return None
    content = resolve_query(
        dict(scene),
        {"name": "Advanced fixture content"},
    )
    return "collapsed" if content.get("status") != "resolved" else None




def classify_node_state(
    node: Mapping[str, Any],
    *,
    blocked: bool,
    other_window: bool,
) -> str:
    if other_window:
        return "other_window"
    if blocked:
        return "blocked"
    state = node.get("state")
    state = state if isinstance(state, Mapping) else {}
    if state.get("collapsed") is True:
        return "collapsed"
    if state.get("virtualized") is True:
        return "virtualized"
    if state.get("hidden") is True:
        return "hidden"
    if state.get("offscreen") is True or state.get("visible") is False:
        return "off_viewport"
    if node.get("actionable") is True or state.get("enabled") is not False:
        return "visible"
    return "inconclusive"


def _label_tokens(value: str) -> frozenset[str]:
    """Stemmed lowercase word tokens shared by phrase matching and near misses."""
    normalized = []
    for token in re.findall(r"[a-z0-9]+", value.casefold()):
        normalized.append(
            token[:-1] if len(token) > 3 and token.endswith("s") else token
        )
    return frozenset(normalized)


_NEAR_MISS_STOPWORDS = frozenset({"the", "and", "for", "with", "open", "close", "new"})
_NEAR_MISS_ROLES = frozenset(
    {"button", "menu item", "tab item", "edit", "toggle button", "link", "list item"}
)
# A control label is short; a chat line or document excerpt is not. A
# clipped chat message offered as a lead is one no agent can replay.
_NEAR_MISS_MAX_LABEL_TOKENS = 8
# A `find` name may DECORATE the label it addresses - role words and
# articles, `Full audit` -> `Full audit button` - which is the looser
# direction. Those words carry no identity of their own, so
# they are stripped before the phrase matcher's coverage floor.
_PHRASE_DECORATION = _NEAR_MISS_STOPWORDS | frozenset(
    token for role in _NEAR_MISS_ROLES for token in re.findall(r"[a-z0-9]+", role)
)
# The label must then carry MOST of what the query asked for. The floor is
# set by the two cases it has to separate, not by taste: the case this
# matcher exists for covers 2 of 3 content tokens (`Agent command help` ->
# `Commands - command help`, pinned by
# test_natural_target_phrase_returns_exact_observed_selector), and the false
# positive it has to refuse covers 2 of 7 (an 11-token document line -> a
# `Step 196:` find bar). A strict majority keeps the first and refuses the
# second.
_PHRASE_MIN_CONTENT_COVERAGE = 0.5


def near_misses(
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
    *,
    platform: str,
    identity: str,
    other_window: bool,
) -> list[dict[str, Any]]:
    """Provider-tree controls sharing a word with an absent query.

    Evidence, not authority: rows carry the control's own bounded identity
    and the tokens it shares, never a handle. The
    query ``Agent command`` was verified absent while ``Commands — command
    help`` sat one word away; both agents then guessed a window instead.

    Ranked by the rarity of the shared tokens within this scene's candidate
    labels (a word on every tab of the page says little; a word on one
    button says a lot), then shorter labels, then label text; capped at
    ``NEAR_MISS_CAP``. The live replay falsified plain shared-token
    count: the subject's Agent page names most controls ``Agent …``.
    """

    requested_name = query.get("name")
    if not isinstance(requested_name, str):
        return []
    requested = {
        token
        for token in _label_tokens(requested_name)
        if len(token) >= 3 and token not in _NEAR_MISS_STOPWORDS
    }
    if not requested:
        return []
    nodes = scene.get("nodes")
    if not isinstance(nodes, Mapping):
        return []
    candidates: list[tuple[str, frozenset[str], list[str], Mapping[str, Any]]] = []
    for node in nodes.values():
        if not isinstance(node, Mapping) or "tree" not in (node.get("sources") or []):
            continue
        name = str(node.get("name") or "").strip()
        role = str(node.get("role") or "").strip().casefold()
        if not name or (role not in _NEAR_MISS_ROLES and not node.get("actionable")):
            continue
        label_tokens = _label_tokens(name)
        if len(re.findall(r"[a-z0-9]+", name.casefold())) > _NEAR_MISS_MAX_LABEL_TOKENS:
            continue
        shared = sorted(requested & label_tokens)
        if shared:
            candidates.append((name, label_tokens, shared, node))
    frequency: dict[str, int] = {}
    for _, label_tokens, _, _ in candidates:
        for token in label_tokens:
            frequency[token] = frequency.get(token, 0) + 1
    ranked: list[tuple[tuple[float, int, str], dict[str, Any]]] = []
    for name, label_tokens, shared, node in candidates:
        rarity = sum(1.0 / frequency[token] for token in shared)
        ranked.append(
            (
                (-rarity, len(label_tokens), name.casefold()),
                {
                    "observed": observed_identity(node),
                    "platform": platform,
                    "identity": identity,
                    "shared_tokens": shared,
                    "state": classify_node_state(
                        node, blocked=False, other_window=other_window
                    ),
                },
            )
        )
    ranked.sort(key=lambda item: item[0])
    return [row for _, row in ranked[:NEAR_MISS_CAP]]


def merge_near_misses(
    groups: Sequence[tuple[bool, Sequence[Mapping[str, Any]]]],
) -> list[dict[str, Any]]:
    """Interleave per-scene near-miss rankings, subject scenes first.

    Scores are only comparable within one scene, so lanes are not re-scored:
    rank 1 of each scene comes before rank 2 of any, and among equal ranks
    the subject (current/active) scene leads. Capped at ``NEAR_MISS_CAP``.
    """

    ordered = sorted(groups, key=lambda group: 0 if group[0] else 1)
    merged: list[dict[str, Any]] = []
    for position in range(NEAR_MISS_CAP):
        for _, rows in ordered:
            if position < len(rows) and isinstance(rows[position], Mapping):
                merged.append(copy.deepcopy(dict(rows[position])))
    return merged[:NEAR_MISS_CAP]


def _natural_phrase_matches(
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    if set(query) - {"name", "role"}:
        return []
    requested_name = query.get("name")
    if not isinstance(requested_name, str):
        return []

    requested_tokens = _label_tokens(requested_name)
    if len(requested_tokens) < 2:
        return []
    # Subset is the deliberate direction, but unbounded it inverts: a short
    # label is a token subset of any long line that happens to quote it. A
    # 2-token find bar (`Step 196:`) therefore satisfied an 11-token document
    # line, and the payload published `query_outcome: visible` with
    # `verified: true` - a positive assertion about the QUERY - over a line
    # nothing had read.
    #
    # So a query may decorate the label, but the label must still carry most
    # of the content the query named. Below the floor the absent path answers
    # instead, which is the better answer anyway: its near misses carry the
    # label's own `near_miss_exact_query`, the corrective query this case
    # needs.
    requested_content = {
        token
        for token in requested_tokens
        if len(token) >= 3 and token not in _PHRASE_DECORATION
    }
    minimum_covered = len(requested_content) * _PHRASE_MIN_CONTENT_COVERAGE
    requested_role = str(query.get("role") or "").strip().casefold()
    nodes = scene.get("nodes")
    if not isinstance(nodes, Mapping):
        return []

    matches: list[tuple[str, dict[str, Any]]] = []
    for raw_node_id, raw_node in sorted(nodes.items(), key=lambda item: str(item[0])):
        if not isinstance(raw_node, Mapping):
            continue
        name = str(raw_node.get("name") or "").strip()
        role = str(raw_node.get("role") or "").strip()
        label_tokens = _label_tokens(name)
        if (
            len(label_tokens) < 2
            or not label_tokens.issubset(requested_tokens)
            or (
                requested_role
                and role.casefold() != requested_role
            )
            or (
                requested_content
                and len(requested_content & label_tokens) <= minimum_covered
            )
        ):
            continue
        exact_query: dict[str, Any] = {"name": name}
        if role:
            exact_query["role"] = role
        matches.append((str(raw_node_id), exact_query))
    return matches


def search_scene(
    *,
    scene: Mapping[str, Any],
    query: Mapping[str, Any],
    mint_handle: Callable[[dict[str, Any], str], dict[str, Any] | None],
    return_handle: bool,
    blocked: bool | Callable[[str], bool],
    other_window: bool,
    match_limit: int | None = None,
) -> dict[str, Any]:
    """Search one provider scene and retain only bounded semantic authority.

    ``match_limit`` is how many of an ambiguous query's matches to carry;
    without it the resolver's own first ten. With it the named matches come
    before the unnamed ones, so that a list of ten is not ten controls with
    nothing to read; each row keeps the ``query.index`` the resolver's order
    gives it. ``match_count`` in the result is how many matched, carried or
    not.
    """

    validated_query = validate_semantic_query(query)
    resolution = (
        resolve_query(dict(scene), validated_query)
        if match_limit is None
        else resolve_query(dict(scene), validated_query, match_limit=_EVERY_MATCH)
    )
    status = str(resolution.get("status") or "unknown")
    node_ids: list[tuple[str, dict[str, Any]]] = []
    # The resolver's position of each carried row, where rows were chosen
    # out of its order.
    positions: dict[str, int] = {}
    if status == "resolved":
        node_ids.append((str(resolution.get("node_id") or ""), validated_query))
        # The resolver's exact winner is rank 1; weaker hits that the same
        # query still matches follow, each selectable by index.
        if "index" not in validated_query:
            for position, weaker in enumerate(resolution.get("lower_ranked") or [], 1):
                node_ids.append((str(weaker), {**validated_query, "index": position}))
    elif status == "ambiguous":
        rows = [
            (position, row)
            for position, row in enumerate(resolution.get("matches") or [])
            if isinstance(row, Mapping) and row.get("id")
        ]
        if match_limit is not None:
            named = [
                item for item in rows
                if str((_scene_node(scene, str(item[1]["id"])) or {}).get("name") or "").strip()
            ]
            chosen = {id(item) for item in named}
            rows = (named + [item for item in rows if id(item) not in chosen])[:max(1, match_limit)]
            positions = {str(row["id"]): position for position, row in rows}
        for position, row in rows:
            suggested = row.get("suggested_query")
            if not isinstance(suggested, Mapping):
                suggested = {**validated_query, "index": position}
            try:
                disambiguated = validate_semantic_query(suggested)
            except Exception:
                disambiguated = {**validated_query, "index": position}
            node_ids.append((str(row["id"]), disambiguated))
    else:
        node_ids = _natural_phrase_matches(scene, validated_query)
        if node_ids:
            status = "resolved" if len(node_ids) == 1 else "ambiguous"
            resolution = {"status": status}

    matches: list[dict[str, Any]] = []
    internal: list[dict[str, Any]] = []
    scene_read = scene if isinstance(scene, dict) else dict(scene)
    for node_id, handle_query in node_ids:
        node = _scene_node(scene, node_id)
        if not isinstance(node, Mapping):
            continue
        # A match that cannot be minted is still evidence.
        # Role-only palette queries matched OCR-only rows (no tree identity)
        # and list items whose text is not retainable (privacy boundary);
        # either refusal used to fail the whole search as
        # `provider_unavailable`. The row keeps its safe observed identity
        # and withholds the handle, the shape agents know from other_window.
        handle = None
        handle_refusal: str | None = None
        if return_handle:
            try:
                handle = mint_handle(handle_query, node_id)
            except SemanticHandleRefusal as refusal:
                handle = None
                handle_refusal = str(getattr(refusal, "code", "") or "") or None
        state = classify_node_state(
            node,
            blocked=blocked(node_id) if callable(blocked) else blocked,
            other_window=other_window,
        )
        if state == "visible":
            state = registered_node_state(
                scene,
                handle_query,
                node,
            ) or state
        ancestors = [
            str(row.get("label") or "")
            for row in ancestor_path(dict(scene), node_id, max_depth=12)
            if isinstance(row, Mapping) and row.get("label")
        ]
        query_index = handle_query.get("index")
        observed = observed_identity(node)
        row = {
            "handle": handle,
            # The scene id ancestor_path, children_of and a `target` take:
            # five DeepSeek runs passed the handle to ancestor_path, reasoning
            # that find gives no node id, and spent a brief call finding it.
            "node_id": node_id,
            "state": state,
            "ancestor_path": ancestors,
            "rank": len(matches) + 1,
            # The 0-based query.index that selects this row alone;
            # rank is 1-based display order and changes on sort/merge.
            "index": (
                query_index if isinstance(query_index, int)
                else positions.get(node_id, len(matches))
            ),
            "observed": observed,
        }
        columns = row_columns(scene_read, node_id)
        if columns is not None:
            # A row of a table read by its column headers: the values its
            # name joins, each under the header of its column.
            row["columns"] = {
                safe_label(header, cap=_COLUMN_HEADER_CAP) or header:
                    safe_label(value, cap=OBSERVED_NAME_CAP) or ""
                for header, value in columns.items()
            }
        if status == "resolved" and matches:
            # A weaker hit listed after the exact winner: it does not make
            # the query ambiguous, it is what an index can also select.
            row["outranked"] = True
        if handle is None and return_handle:
            # A null handle used to be the whole message. A portal Save
            # dialog mints none (no compositor identity to bind), and an
            # agent that only knew `handle` spent its budget re-attaching
            # instead of addressing the row it had already found.
            #
            # The advice must select *this* row. Echoing the observed
            # name/role reproduced the caller's own ambiguous query when the
            # control is unlabelled: a live chooser answered `{"role":
            # "edit"}` with three identical rows and then advised
            # `{"role": "edit"}` again.
            # ``handle_query`` is the query that already carries this row's
            # isolating index, so it is what gets published.
            usable = {
                key: value
                for key, value in (handle_query or {}).items()
                if value is not None and value != ""
            }
            row["handle_unavailable"] = {
                "reason": handle_refusal or "handle_not_mintable",
                "address_with": "query",
                **({"query": usable} if usable else {}),
            }
        matches.append(row)
        internal.append(
            {
                "node_id": node_id,
                "query": handle_query,
                "state": state,
                "handle": handle,
                **({"outranked": True} if row.get("outranked") else {}),
            }
        )
    return {
        "resolution_status": status,
        "matches": matches,
        "internal": internal,
        "resolution": _resolution_projection(resolution),
        "match_count": max(int(resolution.get("match_count") or 0), len(matches)),
    }


def relaxed_queries(query: Mapping[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """Bounded near-miss variants of an absent query, most specific first.

    Each row is ``(relaxed_query, what_changed)``. Only two relaxations exist:
    a registered slash command asked for without its slash, and the same
    query with its ``role`` dropped. Nothing else is inferred.
    """

    name = str(query.get("name") or "").strip()
    role = str(query.get("role") or "").strip().casefold()
    candidates: list[tuple[dict[str, Any], str]] = []
    slash_name = "/" + name.casefold().lstrip("/")
    if (
        name
        and not name.startswith("/")
        and slash_name in _AVALONIA_SLASH_COMMANDS
        and role in {"", "button"}
    ):
        candidates.append(
            ({**dict(query), "name": slash_name}, f"name {slash_name!r} (registered slash command)")
        )
    if role and name:
        candidates.append(
            ({k: v for k, v in query.items() if k != "role"}, f"role {role!r} dropped")
        )
    return candidates


def relaxation_match_count(scene: Mapping[str, Any], query: Mapping[str, Any]) -> int:
    """Count exact-or-registered targets *query* would return in one read scene."""

    searched = search_scene(
        scene=scene,
        query=query,
        mint_handle=lambda *_: None,
        return_handle=False,
        blocked=False,
        other_window=False,
    )
    count = len(searched["internal"])
    if count == 0 and registered_unrealized_state(scene, query) is not None:
        return 1
    return count


def absent_relaxation_next(
    query: Mapping[str, Any],
    scenes: Sequence[Mapping[str, Any]],
    *,
    scope: str,
    fresh: bool,
) -> dict[str, Any] | None:
    """Name one relaxation that matches exactly once across already-read scenes.

    The absent verdict stays exact; this only tells the agent which single
    replay would have matched, without spending a provider read.
    """

    for relaxed, changed in relaxed_queries(query):
        if sum(relaxation_match_count(scene, relaxed) for scene in scenes) != 1:
            continue
        return {
            "command": "find",
            "arguments": {
                "query": copy.deepcopy(relaxed),
                "scope": scope,
                "fresh": fresh,
                "return_handle": True,
                "realization": {"enabled": False},
            },
            "reason": (
                "The exact query is absent in every searched window; with "
                f"{changed} it matches exactly one target. Replay this "
                "relaxation rather than guessing another name or window."
            ),
        }
    return None


def make_payload(
    *,
    status: str,
    scope: str,
    query: Mapping[str, Any],
    searched_windows: Sequence[Mapping[str, Any]],
    matches: Sequence[Mapping[str, Any]],
    budget: FindBudget,
    freshness: str,
    partial: str | None = None,
    refusal: Mapping[str, Any] | None = None,
    next_operation: Mapping[str, Any] | None = None,
    near_misses: Sequence[Mapping[str, Any]] | None = None,
    limitations: Sequence[Mapping[str, Any]] | None = None,
    matches_total: int | None = None,
    found_total: int | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": DEEP_FIND_SCHEMA,
        "status": status,
        "scope": scope,
        "query": copy.deepcopy(validate_semantic_query(query)),
        "searched_windows": [copy.deepcopy(dict(row)) for row in searched_windows],
        "matches": [copy.deepcopy(dict(row)) for row in matches],
        "budget": budget.receipt(),
        "freshness": freshness,
        "partial": partial,
        "refusal": None if refusal is None else {
            "code": str(refusal.get("code") or "target_inconclusive"),
            "path": str(refusal.get("path") or "request.query"),
        },
        "next": (
            None
            if next_operation is None
            else copy.deepcopy(dict(next_operation))
        ),
    }
    if status == "absent":
        payload["near_misses"] = [copy.deepcopy(dict(row)) for row in near_misses or ()]
    if limitations is not None:
        payload["limitations"] = [copy.deepcopy(dict(row)) for row in limitations]
    if matches_total is not None:
        # A merged payload inherits a lane's cap verdict; the count has to
        # travel with it, or the contract rejects our own response.
        payload["matches_total"] = matches_total
    return finalize_payload(payload, budget=budget, found_total=found_total)


def merge_payloads(
    *,
    payloads: Sequence[Mapping[str, Any]],
    scope: str,
    query: Mapping[str, Any],
    budget: FindBudget,
    active_platform: str | None,
) -> dict[str, Any]:
    """Merge independent child searches without changing router attachment."""

    searched: list[dict[str, Any]] = []
    matches: list[dict[str, Any]] = []
    partials: list[str] = []
    refusals: list[str | None] = []
    freshness_values: list[str] = []
    limitations: list[dict[str, Any]] = []
    found_total = 0
    for payload in payloads:
        for item in payload.get("limitations") or []:
            if isinstance(item, Mapping):
                limitations.append(copy.deepcopy(dict(item)))
    for payload in payloads:
        payload_windows = [
            row
            for row in payload.get("searched_windows") or []
            if isinstance(row, Mapping)
        ]
        searched.extend(
            copy.deepcopy(dict(row))
            for row in payload_windows
        )
        source_platforms = {
            str(row.get("platform"))
            for row in payload_windows
            if isinstance(row.get("platform"), str)
        }
        source_platform = (
            next(iter(source_platforms))
            if len(source_platforms) == 1
            else None
        )
        freshness_values.append(str(payload.get("freshness") or "unknown"))
        child_partial = payload.get("partial")
        if isinstance(child_partial, str):
            partials.append(child_partial)
        child_refusal = payload.get("refusal")
        refusals.append(
            str(child_refusal.get("code"))
            if isinstance(child_refusal, Mapping)
            and isinstance(child_refusal.get("code"), str)
            else None
        )
        # What the lane found before its own cap, so a merged cap verdict can
        # still say how many.
        lane_total = payload.get("matches_total")
        found_total += (
            lane_total
            if isinstance(lane_total, int)
            else len([row for row in payload.get("matches") or [] if isinstance(row, Mapping)])
        )
        lane_identity = (
            payload_windows[0].get("identity") if len(payload_windows) == 1 else None
        )
        for row in payload.get("matches") or []:
            if isinstance(row, Mapping):
                copied = copy.deepcopy(dict(row))
                handle = copied.get("handle")
                authority = handle.get("authority") if isinstance(handle, Mapping) else None
                platform = (
                    authority.get("platform")
                    if isinstance(authority, Mapping)
                    else source_platform
                )
                copied["_source_platform"] = platform
                if platform != active_platform and copied.get("state") not in {"ambiguous", "inconclusive"}:
                    copied["state"] = "other_window"
                # A companion built earlier omits ``window``; the lane it
                # came from is still known here.
                if not isinstance(copied.get("window"), Mapping) and isinstance(platform, str):
                    window_identity = (
                        (authority.get("window") or {}).get("identity")
                        if isinstance(authority, Mapping) and isinstance(authority.get("window"), Mapping)
                        else None
                    )
                    copied["window"] = {
                        "platform": platform,
                        "identity": str(window_identity) if window_identity is not None else lane_identity,
                    }
                matches.append(copied)

    searched.sort(key=_searched_window_key)
    if len(searched) > budget.max_windows:
        del searched[budget.max_windows :]
        partials.append("window_scope_truncated")
    matches.sort(key=_match_sort_key(query))
    if len(matches) > budget.max_results:
        del matches[budget.max_results :]
        partials.append("result_limit_reached")
    for rank, row in enumerate(matches, start=1):
        row["rank"] = rank

    primary = [row for row in matches if not row.get("outranked")]
    if len(primary) > 1:
        status = "ambiguous"
        partial = "multiple_windows_ambiguous" if _match_platform_count(matches) > 1 else None
    elif len(primary) == 1:
        status = str(primary[0].get("state") or "inconclusive")
        partial = None
    else:
        child_statuses = {str(payload.get("status") or "inconclusive") for payload in payloads}
        registered = child_statuses & _REGISTERED_MERGE_STATES
        # A complete absent lane contradicts nothing a registered
        # lane reports; only two different registered states are a disagreement.
        complete_absent_lanes = all(
            payload.get("status") in _REGISTERED_MERGE_STATES
            or (payload.get("status") == "absent" and payload.get("partial") is None)
            for payload in payloads
        )
        if child_statuses == {"absent"} and not partials:
            status, partial = "absent", None
        elif len(registered) == 1 and complete_absent_lanes:
            status = next(iter(registered))
            partial = next((item for item in partials if item in NAVIGATION_PARTIAL_CODES), None)
        else:
            status = "inconclusive"
            # The `child_unavailable` fallback assumes a lane that could not
            # answer. When lanes declined instead, that default would invent
            # an outage over their decisions - the mislabel this module now
            # refuses at publish. Their own rows and refusals carry the
            # reason; an inconclusive search with no partial is honest.
            partial = next(
                (item for item in partials if item in NAVIGATION_PARTIAL_CODES),
                None if any(refusals) else "child_unavailable",
            )
    if partial is None and partials and status != "absent":
        partial = next((item for item in partials if item in NAVIGATION_PARTIAL_CODES), None)
    if len(matches) == 1 and any(
        item
        in {
            "window_scope_truncated",
            "result_limit_reached",
            "provider_read_limit_reached",
            "deadline_reached",
            "stale_provider",
            "provider_unavailable",
            "child_unavailable",
            "window_changed_during_search",
            "scene_changed_during_search",
        }
        for item in partials
    ):
        status = "inconclusive"
    freshness = (
        "fresh"
        if freshness_values and set(freshness_values) == {"fresh"}
        else "retained_current"
        if freshness_values and set(freshness_values) <= {"fresh", "retained_current"}
        else "unknown"
    )
    active_next = [
        payload.get("next")
        for payload in payloads
        if isinstance(payload.get("next"), Mapping)
        and any(
            isinstance(row, Mapping)
            and row.get("platform") == active_platform
            and row.get("current") is True
            for row in payload.get("searched_windows") or []
        )
    ]
    next_operation = (
        active_next[0]
        if len(active_next) == 1
        and status
        in {
            "visible",
            "off_viewport",
            "virtualized",
            "filter_required",
        }
        else None
    )
    if status == "other_window" and len(matches) == 1:
        matched_window = matches[0].get("window")
        attach_next = [
            payload["next"]
            for payload in payloads
            if isinstance(payload.get("next"), Mapping)
            and payload["next"].get("command") == "attach"
            and len(payload.get("matches") or []) == 1
            and isinstance(matched_window, Mapping)
            and payload["matches"][0].get("window") == matched_window
        ]
        if len(attach_next) == 1:
            next_operation = attach_next[0]
    if status == "absent":
        absent_next = [
            payload["next"]
            for payload in payloads
            if isinstance(payload.get("next"), Mapping)
            and payload["next"].get("command") == "find"
        ]
        if len(absent_next) == 1:
            next_operation = copy.deepcopy(dict(absent_next[0]))
            arguments = next_operation.get("arguments")
            if isinstance(arguments, dict):
                arguments["scope"] = scope
    near: list[dict[str, Any]] = []
    if status == "absent":
        near = merge_near_misses(
            [
                (
                    any(
                        isinstance(row, Mapping)
                        and row.get("platform") == active_platform
                        for row in payload.get("searched_windows") or []
                    ),
                    [row for row in payload.get("near_misses") or [] if isinstance(row, Mapping)],
                )
                for payload in payloads
            ]
        )
    for row in matches:
        row.pop("_source_platform", None)
    # A lane's ambiguity cap only survives the merge when the merged result
    # really shows fewer matches than the search found; otherwise nothing was
    # capped here and claiming it would contradict the rows returned.
    if partial == "ambiguity_cap_reached" and found_total <= len(matches):
        partial = None
        found_total = 0
    # A child refusal is not a partial. `privacy_boundary` is a refusal code
    # in the contract's own vocabulary, but this merge only ever read
    # `partial`, so a honoured privacy decision arrived at the agent as
    # `child_unavailable` - an outage - and the caller was then advised that
    # "provider loss is transient" and told to replay a query that can never
    # succeed.
    #
    # A refusal may speak for the whole search only when it speaks for every
    # lane: same code everywhere, and nothing found. One lane refusing while
    # another merely read nothing is not a workspace-wide refusal, and
    # claiming so would overstate it in the other direction.
    merged_refusal = None
    if not matches and refusals and all(code is not None for code in refusals):
        distinct = set(refusals)
        if len(distinct) == 1:
            merged_refusal = {"code": refusals[0], "path": "request.query"}
    if merged_refusal is not None:
        # `partial` means "the search was cut short"; a refusal means "the
        # answer is no". Publishing both would be the same self-contradiction
        # the terminality invariant refuses elsewhere.
        partial = None
    return make_payload(
        status=status,
        scope=scope,
        query=query,
        searched_windows=searched,
        matches=matches,
        budget=budget,
        freshness=freshness,
        partial=partial,
        refusal=merged_refusal,
        next_operation=next_operation,
        near_misses=near,
        limitations=limitations if limitations else None,
        matches_total=(
            found_total if partial == "ambiguity_cap_reached" else None
        ),
    )


def _listed_match(row: Mapping[str, Any]) -> dict[str, Any]:
    """A match as the list beside the two shows it: what names it and the
    ``query.index`` that selects it alone. No handle, path or window: a row
    here is read, and addressed by its index when it is the one wanted."""

    observed = row.get("observed")
    observed = observed if isinstance(observed, Mapping) else {}
    listed: dict[str, Any] = {
        "index": row.get("index") if isinstance(row.get("index"), int) else 0,
        "name": str(observed.get("name") or ""),
        "role": str(observed.get("role") or ""),
        "state": row.get("state"),
    }
    if isinstance(row.get("full_name"), str):
        listed["full_name"] = row["full_name"]
    return listed


def finalize_payload(
    payload: MutableMapping[str, Any],
    *,
    budget: FindBudget,
    found_total: int | None = None,
) -> dict[str, Any]:
    matches = payload.get("matches")
    if not isinstance(matches, list):
        raise DeepFindRefusal("schema_mismatch", "payload.matches", "matches must be an array")
    # Rank before either truncation. The cap used to cut the collection order
    # and only then sort the survivors, so ordering could never decide which
    # rows an agent was shown: on Qt a role-only `{"role": "edit"}` spent both
    # cap slots on the hidden entries of a closed Search & Replace bar and
    # withheld the visible document (the
    # document is index 3, state visible).
    matches.sort(key=_match_sort_key(payload.get("query") or {}))
    if len(matches) > budget.max_results:
        del matches[budget.max_results :]
        payload["status"] = "inconclusive"
        payload["partial"] = "result_limit_reached"
        payload["budget"]["truncated"] = True
    if (
        payload.get("status") == "ambiguous"
        and payload.get("partial") != "multiple_windows_ambiguous"
        and len(matches) > _AGENT_VISIBLE_AMBIGUOUS_MATCH_CAP
    ):
        # The cap is not a budget limit; say so, and say how many. The
        # number is what the search found where the caller gave it, which
        # can be more than the rows it carried here.
        payload["matches_total"] = max(
            len(matches), int(found_total or 0), int(payload.get("matches_total") or 0))
        if budget.results_asked:
            # Asked for a number of results: the rest of that many, each as
            # its index, name, role and state. Sixty-nine recorded searches
            # by role alone asked for ten to fifty and were shown two.
            payload["more_matches"] = sorted(
                (
                    _listed_match(row)
                    for row in matches[_AGENT_VISIBLE_AMBIGUOUS_MATCH_CAP:]
                    if isinstance(row, Mapping)
                ),
                key=lambda row: row["index"],
            )
        del matches[_AGENT_VISIBLE_AMBIGUOUS_MATCH_CAP:]
        payload["partial"] = "ambiguity_cap_reached"
        payload["budget"]["truncated"] = True
    searched = payload.get("searched_windows")
    if isinstance(searched, list):
        searched.sort(key=_searched_window_key)
    for rank, row in enumerate(matches, start=1):
        if isinstance(row, MutableMapping):
            row["rank"] = rank

    _set_actual_bytes(payload)
    near = payload.get("near_misses")
    while int(payload["budget"]["actual_bytes"]) > budget.max_bytes and near:
        # Advisory evidence goes before authority; the absent verdict is unchanged.
        near.pop()
        payload["budget"]["truncated"] = True
        _set_actual_bytes(payload)
    more = payload.get("more_matches")
    while int(payload["budget"]["actual_bytes"]) > budget.max_bytes and more:
        # What is listed beside the matches goes before a match does: the
        # verdict and the two rows an agent can act on stand.
        more.pop()
        payload["budget"]["truncated"] = True
        _set_actual_bytes(payload)
    if more is not None and not more:
        del payload["more_matches"]
        _set_actual_bytes(payload)
    while int(payload["budget"]["actual_bytes"]) > budget.max_bytes and matches:
        matches.pop()
        payload["status"] = "inconclusive"
        payload["partial"] = "result_limit_reached"
        payload["budget"]["truncated"] = True
        # No longer the two-row answer of a capped search: its count went
        # with it, where it used to stay and fail the reply's own contract.
        payload.pop("matches_total", None)
        _set_actual_bytes(payload)
    if int(payload["budget"]["actual_bytes"]) > budget.max_bytes:
        raise DeepFindRefusal(
            "context_budget_exceeded",
            "request.budget.max_bytes",
            "byte budget cannot retain mandatory deep-find authority",
        )
    result = copy.deepcopy(dict(payload))
    validate_navigation_payload(DEEP_FIND_SCHEMA, result)
    violations = reason_provenance_violations(result)
    if violations:
        # Unreachable by construction: every field read here is written by
        # this module. A violation means a new path decided a reason behind
        # the merge's back - which is exactly how a honoured
        # `privacy_boundary` shipped as `child_unavailable` with replay
        # advice attached. Fail loudly rather than publish a reason the
        # payload's own evidence contradicts.
        raise NavigationContractError(
            "payload.partial",
            "; ".join(violations),
            code="contract_self_violation",
        )
    return result


def _set_actual_bytes(payload: MutableMapping[str, Any]) -> None:
    actual = -1
    for _ in range(8):
        measured = len(canonical_json_bytes(payload))
        if measured == actual and payload["budget"]["actual_bytes"] == measured:
            return
        actual = measured
        payload["budget"]["actual_bytes"] = measured
    payload["budget"]["actual_bytes"] = len(canonical_json_bytes(payload))


def _scene_node(scene: Mapping[str, Any], node_id: str) -> Mapping[str, Any] | None:
    nodes = scene.get("nodes")
    node = nodes.get(node_id) if isinstance(nodes, Mapping) else None
    return node if isinstance(node, Mapping) else None


def _resolution_projection(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: copy.deepcopy(value[key])
        for key in ("status", "error", "relations", "suggestions", "role_read_as")
        if key in value
    }


def _searched_window_key(value: Any) -> tuple[str, str]:
    if not isinstance(value, Mapping):
        return ("", "")
    return (str(value.get("platform") or ""), str(value.get("identity") or ""))


def _match_sort_key(query: Mapping[str, Any]) -> Callable[[Any], tuple[int, int, int, int, bytes]]:
    """Exact observed name first (the subject window sat at rank 7
    under six VS Code substring matches), then a visible match before one the
    caller cannot act on, then a match with a name to read before one
    without, then the resolver's order, then the deterministic key.

    The visibility tier exists because ``_match_key`` leads with ``state``, and
    bytewise ``"off_viewport" < "visible"``: a role-only query therefore spent
    its ambiguity cap on hidden rows and pushed the on-screen control behind
    ``remaining_indexes``. Measured on Qt:
    ``{"role": "edit"}`` showed two unnamed hidden entries of a closed
    Search & Replace bar at ranks 1-2 and left the document itself uncounted.
    A screen-text line read inside a finding's row matches the row's rule ID
    exactly and outranks the row in the resolver, yet shows no name: the
    rows, with their columns, are what a caller reads. The resolver's order,
    each row's ``index``, is the window's own for matches that rank alike, so
    the two shown lead the list beside them: by ancestor path and handle a
    role alone showed two of a table's column headers out of their columns'
    order, and listed the rest apart from them. Ordering only; the rows, their
    states and the cap are unchanged.
    """
    wanted = str(query.get("name") or "").strip().casefold()
    # ``within`` alone lists what a container holds: its items lead.
    contents = bool(query.get("within")) and not any(
        query.get(key) for key in (
            "name", "role", "automation_id", "label_text",
            "above", "below", "left_of", "right_of"))

    def key(value: Any) -> tuple[int, int, int, int, bytes]:
        if not isinstance(value, Mapping):
            return (1, 1, 1, _UNORDERED, _match_key(value))
        # A control shown nowhere ranks after one a scroll or expansion can
        # reach: there is nothing on screen to act on.
        reachable = 0 if value.get("state") == "visible" else 2 if value.get("state") == "hidden" else 1
        index = value.get("index")
        position = index if isinstance(index, int) and not isinstance(index, bool) else _UNORDERED
        observed = value.get("observed")
        name = str(observed.get("name") or "").strip().casefold() if isinstance(observed, Mapping) else ""
        unnamed = 0 if name else 1
        if not wanted:
            item = (
                contents and isinstance(observed, Mapping)
                and str(observed.get("role") or "").strip().casefold() in ITEM_ROLES
            )
            return (0 if item else 1, reachable, unnamed, position, _match_key(value))
        return (0 if name == wanted else 1, reachable, unnamed, position, _match_key(value))

    return key


def _match_key(value: Any) -> bytes:
    if not isinstance(value, Mapping):
        return b""
    handle = value.get("handle")
    handle_id = handle.get("handle_id") if isinstance(handle, Mapping) else ""
    return canonical_json_bytes(
        {
            "state": value.get("state"),
            "ancestor_path": value.get("ancestor_path"),
            "handle_id": handle_id,
        }
    )


def _match_platform_count(matches: Sequence[Mapping[str, Any]]) -> int:
    platforms = set()
    for row in matches:
        source_platform = row.get("_source_platform")
        if isinstance(source_platform, str) and source_platform:
            platforms.add(source_platform)
            continue
        handle = row.get("handle")
        authority = handle.get("authority") if isinstance(handle, Mapping) else None
        if isinstance(authority, Mapping) and authority.get("platform"):
            platforms.add(str(authority["platform"]))
    return len(platforms)


__all__ = [
    "DeepFindRefusal",
    "FindBudget",
    "RealizationPolicy",
    "registered_population",
    "classify_node_state",
    "finalize_payload",
    "make_payload",
    "merge_payloads",
    "merge_near_misses",
    "near_misses",
    "registered_unrealized_state",
    "registered_node_state",
    "search_scene",
]
