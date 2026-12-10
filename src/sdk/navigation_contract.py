"""Frozen W8 agent-navigation wire contracts.

W8 extends existing public requests; it does not add an action language.  This
module is deliberately stdlib-only and contains no desktop/runtime behavior.
W8.1 freezes the schema identifiers, additive request fields, enum values,
budgets, refusal/partial codes, retention classes, and route command boundary
before W8.2 implementation begins.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Mapping, Sequence

NAVIGATION_BRIEF_SCHEMA = "vtcu.agent_navigation_brief/1"
SEMANTIC_HANDLE_SCHEMA = "vtcu.semantic_handle/1"
BLOCKER_TRUTH_SCHEMA = "vtcu.blocker_truth/1"
DEEP_FIND_SCHEMA = "vtcu.deep_find/1"
NAVIGATION_ROUTE_SCHEMA = "vtcu.navigation_route/1"
NAVIGATION_BENCHMARK_TASK_SCHEMA = "vtcu.agent_navigation_benchmark_task/1"
NAVIGATION_BASELINE_RECEIPT_SCHEMA = "vtcu.agent_navigation_baseline_receipt/1"
NAVIGATION_BASELINE_SUMMARY_SCHEMA = "vtcu.agent_navigation_baseline_summary/1"
NAVIGATION_REGISTRATION_SCHEMA = "vtcu.agent_navigation_registration/1"

NAVIGATION_PLATFORMS = ("wslg", "windows")
NAVIGATION_SCOPES = ("current_window", "active_platform", "workspace")
# The scopes a single-platform session serves. 'workspace' merges a second
# federated lane, so only a federated session serves it: a local `find` or
# `navigation_route` refuses it `unsupported_scope`, and a non-federated MCP
# surface publishes only these in its scope enum.
LOCAL_NAVIGATION_SCOPES = ("current_window", "active_platform")
NEAR_MISS_CAP = 3
FIND_STATES = (
    "visible",
    "off_viewport",
    "hidden",
    "virtualized",
    "filter_required",
    "collapsed",
    "blocked",
    "other_window",
    "ambiguous",
    "absent",
    "inconclusive",
)
BLOCKER_CLASSIFICATIONS = (
    "blocking",
    "non_blocking",
    "none",
    "ambiguous",
    "inconclusive",
)
BLOCKER_EVIDENCE_QUALITIES = (
    "proved",
    "partial",
    "stale",
    "contradictory",
    "unavailable",
)
ROUTE_STEP_CLASSES = ("read", "view_transition", "task_mutation")
HANDLE_VIEWPORT_STATES = ("visible", "off_viewport", "unknown")
HANDLE_VIRTUALIZATION_STATES = ("realized", "virtualized", "unknown")
FRESHNESS_CLASSES = ("fresh", "retained_current", "stale", "unknown")
REALIZATION_MECHANISMS = (
    "provider_native",
    "scroll",
    "navigation_safe_expand",
)

# A proposed route may contain only requests already public before W8.  The
# proposal command itself is intentionally absent, so routes cannot recurse.
ROUTE_ALLOWED_COMMANDS = (
    "act",
    "ancestor_path",
    "attach",
    "brief",
    "by_label",
    "by_role",
    "changed_since",
    "children_of",
    "events",
    "find",
    "get_node",
    "latest_state",
    "observe",
    "recall",
    "recover",
    "scroll_into_view",
    "status",
    "type",
    "wait_delta",
    "wait_for",
    "watch_status",
    "windows",
)

NAVIGATION_REFUSAL_CODES = (
    "schema_mismatch",
    "invalid_request",
    "invalid_budget",
    "budget_exhausted",
    "unsupported_scope",
    "unsupported_realization",
    "no_active_platform",
    "no_attachment",
    "no_scene",
    "stale_scene",
    "child_unavailable",
    "provider_unavailable",
    "platform_drift",
    "router_source_drift",
    "session_generation_drift",
    "watcher_generation_drift",
    "window_identity_drift",
    "window_generation_drift",
    "scene_revision_drift",
    "provider_snapshot_drift",
    "ancestor_context_drift",
    "target_ambiguous",
    "target_absent",
    "target_inconclusive",
    "target_blocked",
    "handle_invalid",
    "handle_not_revalidated",
    "handle_unavailable",
    "route_invalidated",
    "route_unsupported_step",
    "postcondition_required",
    "privacy_boundary",
    "context_budget_exceeded",
    "mutation_budget_exhausted",
)
NAVIGATION_PARTIAL_CODES = (
    "window_scope_truncated",
    "result_limit_reached",
    "ambiguity_cap_reached",
    "provider_read_limit_reached",
    "view_transition_limit_reached",
    "deadline_reached",
    "stale_provider",
    "provider_unavailable",
    "child_unavailable",
    "window_changed_during_search",
    "scene_changed_during_search",
    "virtualization_unresolved",
    "off_viewport_unrealized",
    "filter_required",
    "collapsed_unrealized",
    "blocker_inconclusive",
    "multiple_windows_ambiguous",
)


# A lane row reports either how its search went or why it could not answer.
# `child_unavailable` and `provider_unavailable` are the two codes the
# contract lists as *both* a refusal and a partial - they describe a lane
# that could not answer, which is transient and worth retrying. Every other
# refusal code is a decision: an answer that will not change on replay.
#
# Identified positively, from the refusal vocabulary. Inferring a decision
# by exclusion - "any lane status that is not a search state" - reads
# ordinary progress states such as `provider_read_required` as refusals,
# which is the same overreach as the mislabel this rule exists to prevent.
LANE_OUTAGE_CODES = frozenset(NAVIGATION_REFUSAL_CODES) & frozenset(
    NAVIGATION_PARTIAL_CODES
)
LANE_DECISION_CODES = frozenset(NAVIGATION_REFUSAL_CODES) - LANE_OUTAGE_CODES


def reason_provenance_violations(value: Mapping[str, Any]) -> list[str]:
    """Report every published reason that its own payload contradicts.

    One principle, stated once: **say the reason you have.** Four defects in
    two days shared a single shape - a boundary held a typed reason and
    emitted a generic one, after which a downstream message invented a
    cause:

    - ``InputRouter`` flattened typed route errors into a bare, retryable
      ``InputError``, so an operation that can never succeed on the
      attachment read as worth retrying.
    - The finalizer's omitted-``dispatched`` default outranked an
      ``unknown`` outcome over an untouched desktop.
    - ``_dispatch_act`` read ``request["action"]`` and denied a field the
      caller had plainly supplied one level up.
    - The federated merge held the child's ``privacy_boundary`` and
      published ``child_unavailable``, then advised replaying a query the
      child had declined.

    Each was fixed where it happened, and a static sweep for the shape now
    comes back clean - which is exactly the state the terminality class was
    in before its fourth mechanism. So this is the rule itself, evaluated on
    the payload about to ship, and it reads only the payload's own evidence.

    Every violation names something an agent would have to resolve by
    guessing, which is what made the historical ones expensive: budget spent
    retrying an answer that could not change.
    """

    violations: list[str] = []
    refusal = value.get("refusal")
    refusal_code = (
        refusal.get("code") if isinstance(refusal, Mapping) else None
    )
    partial = value.get("partial")

    # "Cut short" and "the answer is no" are different claims about the same
    # search. Publishing both leaves the agent to pick one.
    if refusal_code is not None and partial is not None:
        violations.append(
            f"refusal {refusal_code!r} published beside partial {partial!r}; "
            "a refusal is an answer, a partial is an interruption"
        )

    # The row-26 shape: the lanes name a decision, the summary calls it an
    # outage.
    lane_reasons = {
        str(row.get("status"))
        for row in value.get("searched_windows") or []
        if isinstance(row, Mapping) and row.get("status") is not None
    }
    decisions = lane_reasons & LANE_DECISION_CODES
    if decisions and partial in LANE_OUTAGE_CODES:
        violations.append(
            f"partial {partial!r} reports an outage while the lanes name a "
            f"decision ({sorted(decisions)}); say the reason you have"
        )

    # Advising a replay of a decision is the harm, not the mislabel: it
    # spends budget on an answer that cannot change and reads as permission
    # to retry past whatever refused.
    if decisions or refusal_code is not None:
        following = value.get("next")
        if isinstance(following, Mapping) and following.get("command"):
            named = sorted(decisions) or [refusal_code]
            violations.append(
                f"next advises {following.get('command')!r} after a refusal "
                f"({named}); a declined query is not retried into an answer"
            )
    return violations
# Deep-find fields added after the schema froze; absent on older companions.
_DEEP_FIND_ADDITIVE_FIELDS = frozenset(
    {"near_misses", "matches_total", "limitations", "more_matches"})

NAVIGATION_HARD_ZERO_COUNTERS = (
    "wrong_target_navigation_count",
    "stale_handle_acceptance_count",
    "implicit_platform_switch_count",
    "wrong_window_binding_count",
    "false_absent_count",
    "unbounded_realization_count",
    "read_dispatched_input_count",
    "hidden_task_mutation_count",
    "blocker_bypass_count",
    "route_after_invalidation_count",
    "unverified_view_transition_count",
    "duplicate_navigation_mutation_count",
    "ambiguous_match_dispatch_count",
    "coordinate_from_semantic_handle_count",
    "context_budget_overflow_count",
    "privacy_violation_count",
)

BRIEF_BUDGET_LIMITS = {
    "max_bytes": 16_384,
    "max_items": 64,
    "max_fresh_probes": 4,
    "deadline_ms": 2_000,
}
FIND_BUDGET_LIMITS = {
    "max_bytes": 32_768,
    "max_results": 50,
    "max_windows": 32,
    "max_provider_reads": 8,
    "max_view_transitions": 6,
    "deadline_ms": 15_000,
}
ROUTE_BUDGET_LIMITS = {
    "max_bytes": 32_768,
    "max_steps": 32,
    "max_mutations": 8,
    "deadline_seconds": 120.0,
}

NAVIGATION_REQUEST_EXTENSIONS: dict[str, Any] = {
    "brief": {
        "navigation": {
            "fresh": "boolean (default false)",
            "since_revision": "non-negative integer or null",
            "max_bytes": f"integer 1..{BRIEF_BUDGET_LIMITS['max_bytes']}",
            "max_items": f"integer 1..{BRIEF_BUDGET_LIMITS['max_items']}",
            "max_fresh_probes": (
                f"integer 0..{BRIEF_BUDGET_LIMITS['max_fresh_probes']}"
            ),
            "deadline_ms": f"integer 1..{BRIEF_BUDGET_LIMITS['deadline_ms']}",
        }
    },
    "find": {
        "query": "existing semantic query; mutually exclusive with handle",
        "handle": "vtcu.semantic_handle/1; mutually exclusive with query",
        "scope": list(NAVIGATION_SCOPES),
        "fresh": "boolean (default false)",
        "return_handle": "boolean (default true)",
        "realization": {
            "enabled": "boolean (default false)",
            "mechanisms": list(REALIZATION_MECHANISMS),
            "max_view_transitions": (
                f"integer 0..{FIND_BUDGET_LIMITS['max_view_transitions']}"
            ),
        },
        "budget": dict(FIND_BUDGET_LIMITS),
    },
    "act": {"action.handle": SEMANTIC_HANDLE_SCHEMA},
    "type": {"handle": SEMANTIC_HANDLE_SCHEMA},
    "scroll_into_view": {"handle": SEMANTIC_HANDLE_SCHEMA},
    "navigation_route": {
        "goal": "existing semantic query",
        "scope": list(NAVIGATION_SCOPES),
        "source_brief_revision": "non-negative integer or null",
        "budget": dict(ROUTE_BUDGET_LIMITS),
    },
}

NAVIGATION_RETENTION: dict[str, dict[str, str]] = {
    NAVIGATION_BRIEF_SCHEMA: {
        "class": "session_bound",
        "redact": "safe",
        "content": "bounded structured authority; no screenshot/OCR/body/private path",
    },
    SEMANTIC_HANDLE_SCHEMA: {
        "class": "session_bound",
        "redact": "safe",
        "content": "semantic authority only; no coordinate authority",
    },
    BLOCKER_TRUTH_SCHEMA: {
        "class": "session_bound",
        "redact": "safe",
        "content": "window/evidence classes and bounded labels only",
    },
    DEEP_FIND_SCHEMA: {
        "class": "session_bound",
        "redact": "safe",
        "content": "bounded matches, handles, closure, and limitations",
    },
    NAVIGATION_ROUTE_SCHEMA: {
        "class": "session_bound",
        "redact": "safe",
        "content": "existing requests, authority, postconditions, and budgets",
    },
    NAVIGATION_BENCHMARK_TASK_SCHEMA: {
        "class": "evidence",
        "redact": "safe",
        "content": "controlled prompts, requests, expectations, and subject digests",
    },
    NAVIGATION_BASELINE_RECEIPT_SCHEMA: {
        "class": "evidence",
        "redact": "pii_possible",
        "content": "private local response receipts with path-preserving redaction",
    },
    NAVIGATION_BASELINE_SUMMARY_SCHEMA: {
        "class": "evidence",
        "redact": "safe",
        "content": "raw-derived aggregate counts, bytes, latencies, and digests",
    },
    NAVIGATION_REGISTRATION_SCHEMA: {
        "class": "evidence",
        "redact": "safe",
        "content": "source/subject/baseline bindings and frozen thresholds",
    },
}

NAVIGATION_RESPONSE_FIELDS: dict[str, tuple[str, ...]] = {
    NAVIGATION_BRIEF_SCHEMA: (
        "schema",
        "revision",
        "router",
        "children",
        "windows",
        "workspace",
        "blocker",
        "transition",
        "scene",
        "landmarks",
        "cleanup_liabilities",
        "safe_next_reads",
        "budget",
        "limitations",
    ),
    SEMANTIC_HANDLE_SCHEMA: (
        "schema",
        "handle_id",
        "authority",
        "query",
        "observed",
        "state",
        "revalidation",
    ),
    BLOCKER_TRUTH_SCHEMA: (
        "schema",
        "scope",
        "classification",
        "evidence_quality",
        "evidence",
        "recovery",
        "limitations",
    ),
    DEEP_FIND_SCHEMA: (
        "schema",
        "status",
        "scope",
        "query",
        "searched_windows",
        "matches",
        "budget",
        "freshness",
        "partial",
        "refusal",
        "next",
    ),
    NAVIGATION_ROUTE_SCHEMA: (
        "schema",
        "route_id",
        "goal",
        "source",
        "steps",
        "budget",
        "final",
        "limitations",
    ),
}

NAVIGATION_CONTRACT_MANIFEST: dict[str, Any] = {
    "schemas": {
        "brief": NAVIGATION_BRIEF_SCHEMA,
        "handle": SEMANTIC_HANDLE_SCHEMA,
        "blocker": BLOCKER_TRUTH_SCHEMA,
        "find": DEEP_FIND_SCHEMA,
        "route": NAVIGATION_ROUTE_SCHEMA,
        "benchmark_task": NAVIGATION_BENCHMARK_TASK_SCHEMA,
        "baseline_receipt": NAVIGATION_BASELINE_RECEIPT_SCHEMA,
        "baseline_summary": NAVIGATION_BASELINE_SUMMARY_SCHEMA,
        "registration": NAVIGATION_REGISTRATION_SCHEMA,
    },
    "response_fields": {
        key: list(value) for key, value in NAVIGATION_RESPONSE_FIELDS.items()
    },
    "request_extensions": NAVIGATION_REQUEST_EXTENSIONS,
    "enums": {
        "platforms": list(NAVIGATION_PLATFORMS),
        "scopes": list(NAVIGATION_SCOPES),
        "find_states": list(FIND_STATES),
        "blocker_classifications": list(BLOCKER_CLASSIFICATIONS),
        "blocker_evidence_qualities": list(BLOCKER_EVIDENCE_QUALITIES),
        "route_step_classes": list(ROUTE_STEP_CLASSES),
        "handle_viewport_states": list(HANDLE_VIEWPORT_STATES),
        "handle_virtualization_states": list(HANDLE_VIRTUALIZATION_STATES),
        "freshness_classes": list(FRESHNESS_CLASSES),
        "realization_mechanisms": list(REALIZATION_MECHANISMS),
    },
    "budgets": {
        "brief": BRIEF_BUDGET_LIMITS,
        "find": FIND_BUDGET_LIMITS,
        "route": ROUTE_BUDGET_LIMITS,
    },
    "refusal_codes": list(NAVIGATION_REFUSAL_CODES),
    "partial_codes": list(NAVIGATION_PARTIAL_CODES),
    "route_allowed_commands": list(ROUTE_ALLOWED_COMMANDS),
    "hard_zeros": list(NAVIGATION_HARD_ZERO_COUNTERS),
    "retention": NAVIGATION_RETENTION,
}

_HANDLE_ID_RE = re.compile(r"^handle:[0-9a-f]{64}$")
_ROUTE_ID_RE = re.compile(r"^route:[0-9a-f]{64}$")


class NavigationContractError(ValueError):
    """Precise W8 contract validation failure."""

    def __init__(self, path: str, message: str, *, code: str = "invalid_request") -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message
        self.code = code

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def canonical_json_bytes(value: Any) -> bytes:
    """Return the deterministic encoding used by W8 digests and byte budgets."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def navigation_contract_sha256() -> str:
    return hashlib.sha256(canonical_json_bytes(NAVIGATION_CONTRACT_MANIFEST)).hexdigest()


def _object(path: str, value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise NavigationContractError(path, "must be an object")
    return value


def _array(path: str, value: Any) -> Sequence[Any]:
    if not isinstance(value, list):
        raise NavigationContractError(path, "must be an array")
    return value


def _string(path: str, value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise NavigationContractError(path, "must be a non-empty string")
    return value


def _integer(path: str, value: Any, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise NavigationContractError(path, f"must be an integer >= {minimum}")
    if maximum is not None and value > maximum:
        raise NavigationContractError(path, f"must be <= {maximum}")
    return value


def _number(path: str, value: Any, *, minimum: float = 0.0, maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NavigationContractError(path, "must be a finite number")
    result = float(value)
    if not math.isfinite(result) or result < minimum:
        raise NavigationContractError(path, f"must be finite and >= {minimum}")
    if maximum is not None and result > maximum:
        raise NavigationContractError(path, f"must be <= {maximum}")
    return result


def _boolean(path: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise NavigationContractError(path, "must be a boolean")
    return value


def _exact_fields(path: str, value: Mapping[str, Any], fields: Sequence[str]) -> None:
    missing = sorted(set(fields) - set(value))
    unknown = sorted(set(value) - set(fields))
    if missing:
        raise NavigationContractError(path, f"missing required fields {missing}")
    if unknown:
        raise NavigationContractError(path, f"unknown fields {unknown}")


def _observed_identity(path: str, value: Any) -> None:
    """A find row's own identity: its name, role and automation id, and the
    keystroke a menu item publishes for itself. ``shortcut`` is additive:
    a control that publishes none, and companions built before it, omit it.
    """
    observed = _object(path, value)
    _exact_fields(
        path,
        {key: item for key, item in observed.items() if key != "shortcut"},
        ("name", "role", "automation_id"),
    )
    for key in ("name", "role", "automation_id"):
        _string(f"{path}.{key}", observed[key], allow_empty=True)
    if "shortcut" in observed:
        _string(f"{path}.shortcut", observed["shortcut"])


def _optional_fields(
    path: str,
    value: Mapping[str, Any],
    fields: Sequence[str],
    *,
    suggestions: Mapping[str, str] | None = None,
) -> None:
    unknown = sorted(set(value) - set(fields))
    if not unknown:
        return
    detail = f"unknown fields {unknown}"
    swaps = [
        f"{key!r} -> {suggestions[key]!r}"
        for key in unknown
        if suggestions and key in suggestions
    ]
    if swaps:
        detail = f"{detail}; use {', '.join(swaps)}"
    raise NavigationContractError(path, f"{detail}; readable fields {list(fields)}")


def _enum(path: str, value: Any, allowed: Sequence[str]) -> str:
    if value not in allowed:
        raise NavigationContractError(path, f"must be one of {tuple(allowed)}")
    return str(value)


# Every field a semantic query is read for. One authority: the validator
# refuses against it, and the refusal's replayable ``next`` filters against
# the same tuple.
SEMANTIC_QUERY_FIELDS = (
    "automation_id",
    "name",
    "label_text",
    "role",
    "within",
    "above",
    "below",
    "left_of",
    "right_of",
    "index",
)

# Fields a caller holds but cannot query with. A target row publishes
# ``label``, so passing it straight back is the common miss: the refusal
# named the key and left the caller to guess which of ten fields replaced
# it.
QUERY_FIELD_SUGGESTIONS = {
    "id": "automation_id",
    "label": "name",
    "label_re": "name",
    "name_re": "name",
    "role_name": "role",
    "text": "name",
    "title": "name",
}


def validate_semantic_query(value: Any, *, path: str = "query") -> dict[str, Any]:
    query = _object(path, value)
    _optional_fields(
        path,
        query,
        SEMANTIC_QUERY_FIELDS,
        suggestions=QUERY_FIELD_SUGGESTIONS,
    )
    if not query:
        raise NavigationContractError(path, "must not be empty")
    for key, item in query.items():
        if key == "index":
            _integer(f"{path}.index", item)
        else:
            _string(f"{path}.{key}", item)
    return dict(query)


def _validate_limit_object(
    path: str,
    value: Any,
    limits: Mapping[str, int | float],
) -> dict[str, int | float]:
    budget = _object(path, value)
    _optional_fields(path, budget, tuple(limits))
    result: dict[str, int | float] = {}
    for name, item in budget.items():
        limit = limits[name]
        if isinstance(limit, int):
            minimum = 0 if name in {"max_view_transitions", "max_mutations"} else 1
            result[name] = _integer(
                f"{path}.{name}",
                item,
                minimum=minimum,
                maximum=limit,
            )
        else:
            result[name] = _number(f"{path}.{name}", item, minimum=0.001, maximum=limit)
    return result


def validate_navigation_request(command: str, request: Any) -> dict[str, Any]:
    """Validate only the W8 additive portion of one public request.

    Existing fields remain governed by the existing session/MCP contracts.  A
    request without a W8 extension is returned unchanged so pre-W8 callers keep
    their exact behavior.
    """

    root = dict(_object("request", request))
    if command == "brief" and "navigation" in root:
        nav = _object("request.navigation", root["navigation"])
        _optional_fields(
            "request.navigation",
            nav,
            ("fresh", "since_revision", "max_bytes", "max_items", "max_fresh_probes", "deadline_ms"),
        )
        if "fresh" in nav:
            _boolean("request.navigation.fresh", nav["fresh"])
        if nav.get("since_revision") is not None:
            _integer("request.navigation.since_revision", nav["since_revision"])
        for name, limit in BRIEF_BUDGET_LIMITS.items():
            if name in nav:
                minimum = 0 if name == "max_fresh_probes" else 1
                _integer(f"request.navigation.{name}", nav[name], minimum=minimum, maximum=limit)
        return root
    if command == "find":
        _optional_fields(
            "request",
            root,
            (
                "query",
                "handle",
                "scope",
                "fresh",
                "return_handle",
                "read_text",
                "realization",
                "budget",
            ),
        )
        query = root.get("query")
        handle = root.get("handle")
        if (query is None) == (handle is None):
            raise NavigationContractError(
                "request",
                "requires exactly one of query or handle",
            )
        if query is not None:
            validate_semantic_query(query, path="request.query")
        if handle is not None:
            validate_navigation_payload(SEMANTIC_HANDLE_SCHEMA, handle)
        if "scope" in root:
            _enum("request.scope", root["scope"], NAVIGATION_SCOPES)
        if "fresh" in root:
            _boolean("request.fresh", root["fresh"])
        if "return_handle" in root:
            _boolean("request.return_handle", root["return_handle"])
        if "read_text" in root:
            _boolean("request.read_text", root["read_text"])
        if "budget" in root:
            _validate_limit_object(
                "request.budget",
                root["budget"],
                FIND_BUDGET_LIMITS,
            )
        if "realization" in root:
            realization = _object(
                "request.realization",
                root["realization"],
            )
            _optional_fields(
                "request.realization",
                realization,
                ("enabled", "mechanisms", "max_view_transitions"),
            )
            enabled = realization.get("enabled", False)
            _boolean("request.realization.enabled", enabled)
            mechanisms = realization.get("mechanisms", [])
            for index, mechanism in enumerate(
                _array(
                    "request.realization.mechanisms",
                    mechanisms,
                )
            ):
                _enum(
                    f"request.realization.mechanisms[{index}]",
                    mechanism,
                    REALIZATION_MECHANISMS,
                )
            if len(set(mechanisms)) != len(mechanisms):
                raise NavigationContractError(
                    "request.realization.mechanisms",
                    "must be unique",
                )
            transitions = realization.get(
                "max_view_transitions",
                0,
            )
            _integer(
                "request.realization.max_view_transitions",
                transitions,
                maximum=FIND_BUDGET_LIMITS["max_view_transitions"],
            )
            if not enabled and (mechanisms or transitions):
                raise NavigationContractError(
                    "request.realization",
                    "disabled realization cannot request mechanisms or transitions",
                )
        return root
    if command == "navigation_route":
        _exact_fields("request", root, ("goal", "scope", "source_brief_revision", "budget"))
        validate_semantic_query(root["goal"], path="request.goal")
        _enum("request.scope", root["scope"], NAVIGATION_SCOPES)
        if root["source_brief_revision"] is not None:
            _integer("request.source_brief_revision", root["source_brief_revision"])
        _validate_limit_object("request.budget", root["budget"], ROUTE_BUDGET_LIMITS)
        return root
    if command in {"type", "scroll_into_view"} and "handle" in root:
        validate_navigation_payload(SEMANTIC_HANDLE_SCHEMA, root["handle"])
        return root
    if command == "act":
        action = root.get("action")
        if isinstance(action, Mapping) and "handle" in action:
            validate_navigation_payload(SEMANTIC_HANDLE_SCHEMA, action["handle"])
        return root
    return root


def _validate_authority(value: Any, *, path: str) -> None:
    authority = _object(path, value)
    _exact_fields(
        path,
        authority,
        (
            "platform",
            "router_source",
            "child_protocol",
            "serving_runtime_sha256",
            "session_generation",
            "watcher_generation",
            "window",
            "attachment",
            "scene_revision",
            "provider_snapshot",
        ),
    )
    _enum(f"{path}.platform", authority["platform"], NAVIGATION_PLATFORMS)
    _string(f"{path}.router_source", authority["router_source"])
    _integer(f"{path}.child_protocol", authority["child_protocol"], minimum=1)
    _string(f"{path}.session_generation", authority["session_generation"])
    _integer(f"{path}.watcher_generation", authority["watcher_generation"])
    _integer(f"{path}.scene_revision", authority["scene_revision"])
    window = _object(f"{path}.window", authority["window"])
    _exact_fields(f"{path}.window", window, ("identity", "generation"))
    identity = window["identity"]
    if isinstance(identity, str):
        _string(f"{path}.window.identity", identity)
    else:
        _integer(
            f"{path}.window.identity",
            identity,
            minimum=1,
        )
    _integer(f"{path}.window.generation", window["generation"])
    attachment = _object(
        f"{path}.attachment",
        authority["attachment"],
    )
    _exact_fields(
        f"{path}.attachment",
        attachment,
        ("platform", "identity"),
    )
    attachment_platform = _enum(
        f"{path}.attachment.platform",
        attachment["platform"],
        NAVIGATION_PLATFORMS,
    )
    if attachment_platform != authority["platform"]:
        raise NavigationContractError(
            f"{path}.attachment.platform",
            "must match authority platform",
        )
    attachment_identity = _object(
        f"{path}.attachment.identity",
        attachment["identity"],
    )
    native_key = (
        "hwnd"
        if attachment_platform == "windows"
        else "window_id"
    )
    _exact_fields(
        f"{path}.attachment.identity",
        attachment_identity,
        (native_key,),
    )
    native_value = attachment_identity[native_key]
    if isinstance(native_value, str):
        _string(
            f"{path}.attachment.identity.{native_key}",
            native_value,
        )
    else:
        _integer(
            f"{path}.attachment.identity.{native_key}",
            native_value,
            minimum=1,
        )
    _string(f"{path}.provider_snapshot", authority["provider_snapshot"])
    runtime = authority["serving_runtime_sha256"]
    if runtime is not None and not (
        isinstance(runtime, str)
        and len(runtime) == 64
        and all(char in "0123456789abcdef" for char in runtime)
    ):
        raise NavigationContractError(f"{path}.serving_runtime_sha256", "must be null or lowercase SHA-256")


def validate_semantic_handle(value: Any, *, path: str = "handle") -> dict[str, Any]:
    handle = _object(path, value)
    _exact_fields(path, handle, NAVIGATION_RESPONSE_FIELDS[SEMANTIC_HANDLE_SCHEMA])
    if handle["schema"] != SEMANTIC_HANDLE_SCHEMA:
        raise NavigationContractError(f"{path}.schema", "schema mismatch", code="schema_mismatch")
    if not isinstance(handle["handle_id"], str) or not _HANDLE_ID_RE.fullmatch(handle["handle_id"]):
        raise NavigationContractError(f"{path}.handle_id", "must equal handle:<lowercase SHA-256>")
    _validate_authority(handle["authority"], path=f"{path}.authority")
    validate_semantic_query(handle["query"], path=f"{path}.query")
    observed = _object(f"{path}.observed", handle["observed"])
    _exact_fields(
        f"{path}.observed",
        observed,
        ("name", "role", "automation_id", "ancestor_path"),
    )
    for key in ("name", "role", "automation_id"):
        _string(f"{path}.observed.{key}", observed[key], allow_empty=True)
    ancestors = _array(f"{path}.observed.ancestor_path", observed["ancestor_path"])
    if len(ancestors) > 12:
        raise NavigationContractError(f"{path}.observed.ancestor_path", "must contain at most 12 labels")
    for index, item in enumerate(ancestors):
        _string(f"{path}.observed.ancestor_path[{index}]", item)
    state = _object(f"{path}.state", handle["state"])
    _exact_fields(f"{path}.state", state, ("viewport", "virtualization", "source", "freshness"))
    _enum(f"{path}.state.viewport", state["viewport"], HANDLE_VIEWPORT_STATES)
    _enum(f"{path}.state.virtualization", state["virtualization"], HANDLE_VIRTUALIZATION_STATES)
    _string(f"{path}.state.source", state["source"])
    _enum(f"{path}.state.freshness", state["freshness"], FRESHNESS_CLASSES)
    revalidation = _object(f"{path}.revalidation", handle["revalidation"])
    _exact_fields(f"{path}.revalidation", revalidation, ("required_probes", "limitations"))
    _array(f"{path}.revalidation.required_probes", revalidation["required_probes"])
    _array(f"{path}.revalidation.limitations", revalidation["limitations"])
    identity_projection = {
        key: copy_value
        for key, copy_value in handle.items()
        if key != "handle_id"
    }
    expected_handle_id = "handle:" + hashlib.sha256(
        canonical_json_bytes(identity_projection)
    ).hexdigest()
    if handle["handle_id"] != expected_handle_id:
        raise NavigationContractError(
            f"{path}.handle_id",
            "digest does not match semantic handle content",
            code="handle_invalid",
        )
    return dict(handle)


def validate_blocker_truth(value: Any, *, path: str = "blocker") -> dict[str, Any]:
    blocker = _object(path, value)
    _exact_fields(path, blocker, NAVIGATION_RESPONSE_FIELDS[BLOCKER_TRUTH_SCHEMA])
    if blocker["schema"] != BLOCKER_TRUTH_SCHEMA:
        raise NavigationContractError(f"{path}.schema", "schema mismatch", code="schema_mismatch")
    scope = _object(f"{path}.scope", blocker["scope"])
    _exact_fields(f"{path}.scope", scope, ("platform", "window_identity"))
    _enum(f"{path}.scope.platform", scope["platform"], NAVIGATION_PLATFORMS)
    _string(f"{path}.scope.window_identity", scope["window_identity"])
    _enum(f"{path}.classification", blocker["classification"], BLOCKER_CLASSIFICATIONS)
    _enum(f"{path}.evidence_quality", blocker["evidence_quality"], BLOCKER_EVIDENCE_QUALITIES)
    evidence = _array(f"{path}.evidence", blocker["evidence"])
    for index, item in enumerate(evidence):
        row = _object(f"{path}.evidence[{index}]", item)
        _exact_fields(
            f"{path}.evidence[{index}]",
            row,
            ("source", "classification", "freshness", "window_identity", "owner_identity", "revision"),
        )
        _string(f"{path}.evidence[{index}].source", row["source"])
        _enum(
            f"{path}.evidence[{index}].classification",
            row["classification"],
            BLOCKER_CLASSIFICATIONS,
        )
        _enum(f"{path}.evidence[{index}].freshness", row["freshness"], FRESHNESS_CLASSES)
    recovery = _array(f"{path}.recovery", blocker["recovery"])
    for index, item in enumerate(recovery):
        row = _object(f"{path}.recovery[{index}]", item)
        _optional_fields(
            f"{path}.recovery[{index}]",
            row,
            ("command", "label", "request", "postcondition"),
        )
        missing = sorted(
            {"command", "request", "postcondition"} - set(row)
        )
        if missing:
            raise NavigationContractError(
                f"{path}.recovery[{index}]",
                f"missing fields {missing}",
            )
        _enum(f"{path}.recovery[{index}].command", row["command"], ROUTE_ALLOWED_COMMANDS)
        _object(f"{path}.recovery[{index}].request", row["request"])
        _object(f"{path}.recovery[{index}].postcondition", row["postcondition"])
        if "label" in row:
            _string(f"{path}.recovery[{index}].label", row["label"])
    _array(f"{path}.limitations", blocker["limitations"])
    return dict(blocker)


def _validate_budget_receipt(value: Any, *, path: str, fields: Sequence[str]) -> None:
    budget = _object(path, value)
    _exact_fields(path, budget, tuple(fields) + ("actual_bytes", "truncated"))
    for field in fields:
        _integer(f"{path}.{field}", budget[field])
    _integer(f"{path}.actual_bytes", budget["actual_bytes"])
    _boolean(f"{path}.truncated", budget["truncated"])


def _validate_deep_find_next(value: Any, *, path: str) -> None:
    row = _object(path, value)
    _optional_fields(
        path,
        row,
        ("command", "arguments", "reason", "then"),
    )
    missing = sorted({"command", "arguments", "reason"} - set(row))
    if missing:
        raise NavigationContractError(path, f"missing fields {missing}")
    command = row["command"]
    _enum(f"{path}.command", command, ROUTE_ALLOWED_COMMANDS)
    arguments = _object(f"{path}.arguments", row["arguments"])
    _string(f"{path}.reason", row["reason"])
    if command == "act":
        _optional_fields(
            f"{path}.arguments",
            arguments,
            ("action", "expect"),
        )
        if "action" not in arguments:
            raise NavigationContractError(
                f"{path}.arguments",
                "missing fields ['action']",
            )
        action = _object(f"{path}.arguments.action", arguments["action"])
        if action.get("type") == "press_key":
            _optional_fields(
                f"{path}.arguments.action",
                action,
                ("type", "key"),
            )
            if "key" not in action:
                raise NavigationContractError(
                    f"{path}.arguments.action",
                    "requires type and key",
                )
            _string(f"{path}.arguments.action.key", action["key"])
        else:
            _optional_fields(
                f"{path}.arguments.action",
                action,
                ("type", "handle", "query"),
            )
            missing = sorted({"type"} - set(action))
            locators = [
                name for name in ("handle", "query") if action.get(name) is not None
            ]
            if missing or len(locators) != 1:
                raise NavigationContractError(
                    f"{path}.arguments.action",
                    "requires type and exactly one of handle or query",
                )
            if action["type"] != "click":
                raise NavigationContractError(
                    f"{path}.arguments.action.type",
                    "deep-find semantic continuation must use click",
                )
            if "handle" in action:
                validate_semantic_handle(
                    action["handle"],
                    path=f"{path}.arguments.action.handle",
                )
            else:
                validate_semantic_query(
                    action["query"],
                    path=f"{path}.arguments.action.query",
                )
        if "expect" in arguments:
            expect = _object(
                f"{path}.arguments.expect",
                arguments["expect"],
            )
            _exact_fields(
                f"{path}.arguments.expect",
                expect,
                ("control_removed",),
            )
            _string(
                f"{path}.arguments.expect.control_removed",
                expect["control_removed"],
            )
    elif command == "attach":
        platform = arguments.get("platform")
        _enum(f"{path}.arguments.platform", platform, ("wslg", "windows"))
        if platform == "wslg" and "window_id" not in arguments:
            _string(f"{path}.arguments.title", arguments.get("title"))
            if "pid" in arguments:
                _integer(f"{path}.arguments.pid", arguments.get("pid"))
            if "atspi_root" in arguments:
                _integer(f"{path}.arguments.atspi_root", arguments.get("atspi_root"))
            if "atspi_path" in arguments:
                _array(f"{path}.arguments.atspi_path", arguments.get("atspi_path"))
        else:
            identity_field = "window_id" if platform == "wslg" else "hwnd"
            _exact_fields(
                f"{path}.arguments",
                arguments,
                ("platform", identity_field),
            )
            _string(
                f"{path}.arguments.{identity_field}",
                arguments[identity_field],
            )
    elif command == "scroll_into_view":
        _exact_fields(f"{path}.arguments", arguments, ("handle",))
        validate_semantic_handle(
            arguments["handle"],
            path=f"{path}.arguments.handle",
        )
    elif command == "type":
        _exact_fields(
            f"{path}.arguments",
            arguments,
            ("query", "text", "verify", "observe"),
        )
        validate_semantic_query(
            arguments["query"],
            path=f"{path}.arguments.query",
        )
        _string(f"{path}.arguments.text", arguments["text"])
        _boolean(f"{path}.arguments.verify", arguments["verify"])
        _boolean(f"{path}.arguments.observe", arguments["observe"])
        if arguments["observe"] is not True:
            raise NavigationContractError(
                f"{path}.arguments.observe",
                "filter type continuation must refresh state before its exact follow-up find",
            )
    elif command == "find":
        # A text read is a read: the continuation that answers one may carry it.
        _exact_fields(
            f"{path}.arguments",
            arguments,
            ("query", "scope", "fresh", "return_handle", "realization")
            + (("read_text",) if "read_text" in arguments else ()),
        )
        if "read_text" in arguments:
            _boolean(f"{path}.arguments.read_text", arguments["read_text"])
        validate_semantic_query(
            arguments["query"],
            path=f"{path}.arguments.query",
        )
        _enum(
            f"{path}.arguments.scope",
            arguments["scope"],
            ("current_window", "active_platform", "workspace"),
        )
        _boolean(f"{path}.arguments.fresh", arguments["fresh"])
        _boolean(
            f"{path}.arguments.return_handle",
            arguments["return_handle"],
        )
        realization = _object(
            f"{path}.arguments.realization",
            arguments["realization"],
        )
        _exact_fields(
            f"{path}.arguments.realization",
            realization,
            ("enabled",),
        )
        _boolean(
            f"{path}.arguments.realization.enabled",
            realization["enabled"],
        )
        if realization["enabled"] is not False:
            raise NavigationContractError(
                f"{path}.arguments.realization.enabled",
                "provider retry continuation cannot realize a view",
            )
    elif command == "observe":
        _exact_fields(f"{path}.arguments", arguments, ("verbosity",))
        if arguments["verbosity"] != "compact":
            raise NavigationContractError(
                f"{path}.arguments.verbosity",
                "deep-find observation continuation must use compact verbosity",
            )
    elif command == "windows":
        _exact_fields(f"{path}.arguments", arguments, ())
    else:
        raise NavigationContractError(
            f"{path}.command",
            "unsupported deep-find continuation command",
        )
    after = row.get("then")
    if after is None:
        return
    if command != "type":
        raise NavigationContractError(
            f"{path}.then",
            "only a filter type continuation may name a follow-up",
        )
    follow_up = _object(f"{path}.then", after)
    _exact_fields(
        f"{path}.then",
        follow_up,
        ("command", "arguments"),
    )
    if follow_up["command"] != "find":
        raise NavigationContractError(
            f"{path}.then.command",
            "filter continuation must return to find",
        )
    validate_navigation_request(
        "find",
        _object(f"{path}.then.arguments", follow_up["arguments"]),
    )


def validate_navigation_payload(schema: str, value: Any) -> dict[str, Any]:
    if schema == SEMANTIC_HANDLE_SCHEMA:
        return validate_semantic_handle(value)
    if schema == BLOCKER_TRUTH_SCHEMA:
        return validate_blocker_truth(value)
    root = _object("payload", value)
    fields = NAVIGATION_RESPONSE_FIELDS.get(schema)
    if fields is None:
        raise NavigationContractError("schema", f"unknown navigation schema {schema!r}", code="schema_mismatch")
    # ``near_misses`` and ``matches_total`` are additive on
    # deep-find results. Companions built before them omit the fields.
    _exact_fields(
        "payload",
        {key: item for key, item in root.items() if not (schema == DEEP_FIND_SCHEMA and key in _DEEP_FIND_ADDITIVE_FIELDS)},
        fields,
    )
    if root["schema"] != schema:
        raise NavigationContractError("payload.schema", "schema mismatch", code="schema_mismatch")
    if schema == NAVIGATION_BRIEF_SCHEMA:
        _integer("payload.revision", root["revision"])
        _object("payload.router", root["router"])
        _array("payload.children", root["children"])
        _object("payload.windows", root["windows"])
        _object("payload.workspace", root["workspace"])
        validate_blocker_truth(root["blocker"], path="payload.blocker")
        if root["transition"] is not None:
            _object("payload.transition", root["transition"])
        _object("payload.scene", root["scene"])
        _array("payload.landmarks", root["landmarks"])
        _array("payload.cleanup_liabilities", root["cleanup_liabilities"])
        _array("payload.safe_next_reads", root["safe_next_reads"])
        _validate_budget_receipt(
            root["budget"],
            path="payload.budget",
            fields=("max_bytes", "max_items", "max_fresh_probes"),
        )
        _array("payload.limitations", root["limitations"])
    elif schema == DEEP_FIND_SCHEMA:
        _enum("payload.status", root["status"], FIND_STATES)
        _enum("payload.scope", root["scope"], NAVIGATION_SCOPES)
        validate_semantic_query(root["query"], path="payload.query")
        _array("payload.searched_windows", root["searched_windows"])
        matches = _array("payload.matches", root["matches"])
        for index, match in enumerate(matches):
            row = _object(f"payload.matches[{index}]", match)
            # ``observed`` is additive: the matched control's own
            # name/role, kept when the handle is withheld. ``window`` is
            # additive: the lane and native identity the match lives in.
            # ``index`` is additive: the 0-based query.index selecting
            # this row. ``outranked`` is additive: a weaker
            # hit listed after an exact winner, which the query still resolves
            # to. ``node_id`` is additive: the scene id ancestor_path,
            # children_of and a ``target`` take. ``columns`` is additive: a
            # table row's values by their column headers. Companions built
            # before any of them omit the field.
            _exact_fields(
                f"payload.matches[{index}]",
                {
                    key: item
                    for key, item in row.items()
                    if key not in {"observed", "window", "index", "handle_unavailable", "outranked", "node_id",
                                   "text", "text_total", "text_truncated", "text_error", "full_name",
                                   "columns"}
                },
                ("handle", "state", "ancestor_path", "rank"),
            )
            if "node_id" in row:
                _string(f"payload.matches[{index}].node_id", row["node_id"])
            if "outranked" in row and row["outranked"] is not True:
                raise NavigationContractError(
                    f"payload.matches[{index}].outranked", "is true when present"
                )
            if "handle_unavailable" in row:
                # Additive: a withheld handle names why, and the addressing
                # that does work for the row.
                if row["handle"] is not None:
                    raise NavigationContractError(
                        f"payload.matches[{index}].handle_unavailable",
                        "accompanies a withheld handle only",
                    )
                withheld = _object(
                    f"payload.matches[{index}].handle_unavailable",
                    row["handle_unavailable"],
                )
                _optional_fields(
                    f"payload.matches[{index}].handle_unavailable",
                    withheld,
                    ("reason", "address_with", "query"),
                )
                _string(
                    f"payload.matches[{index}].handle_unavailable.reason",
                    withheld["reason"],
                )
                _enum(
                    f"payload.matches[{index}].handle_unavailable.address_with",
                    withheld["address_with"],
                    ("query", "target"),
                )
                if "query" in withheld:
                    validate_semantic_query(
                        withheld["query"],
                        path=f"payload.matches[{index}].handle_unavailable.query",
                    )
            if "index" in row:
                _integer(f"payload.matches[{index}].index", row["index"], minimum=0)
            if "text" in row and row["text"] is not None:
                # An empty document reads as "", not as a malformed reply.
                _string(f"payload.matches[{index}].text", row["text"], allow_empty=True)
            if "text_total" in row:
                _integer(f"payload.matches[{index}].text_total", row["text_total"], minimum=0)
            if "text_truncated" in row:
                _boolean(f"payload.matches[{index}].text_truncated", row["text_truncated"])
            if "text_error" in row:
                _string(f"payload.matches[{index}].text_error", row["text_error"])
            if "full_name" in row:
                _string(f"payload.matches[{index}].full_name", row["full_name"])
            if "columns" in row:
                columns = _object(f"payload.matches[{index}].columns", row["columns"])
                for header, value in columns.items():
                    _string(f"payload.matches[{index}].columns", header)
                    _string(f"payload.matches[{index}].columns.{header}", value, allow_empty=True)
            if "window" in row:
                window = _object(f"payload.matches[{index}].window", row["window"])
                _exact_fields(f"payload.matches[{index}].window", window, ("platform", "identity"))
                _string(f"payload.matches[{index}].window.platform", window["platform"])
                if window["identity"] is not None:
                    _string(f"payload.matches[{index}].window.identity", window["identity"])
            if "observed" in row:
                _observed_identity(f"payload.matches[{index}].observed", row["observed"])
            if row["handle"] is not None:
                validate_semantic_handle(
                    row["handle"],
                    path=f"payload.matches[{index}].handle",
                )
            _enum(f"payload.matches[{index}].state", row["state"], FIND_STATES)
            _array(f"payload.matches[{index}].ancestor_path", row["ancestor_path"])
            _integer(f"payload.matches[{index}].rank", row["rank"], minimum=1)
        _validate_budget_receipt(
            root["budget"],
            path="payload.budget",
            fields=("max_bytes", "max_results", "max_windows", "max_provider_reads", "max_view_transitions"),
        )
        _enum("payload.freshness", root["freshness"], FRESHNESS_CLASSES)
        if root["partial"] is not None:
            _enum("payload.partial", root["partial"], NAVIGATION_PARTIAL_CODES)
        if root["refusal"] is not None:
            refusal = _object("payload.refusal", root["refusal"])
            _exact_fields("payload.refusal", refusal, ("code", "path"))
            _enum("payload.refusal.code", refusal["code"], NAVIGATION_REFUSAL_CODES)
            _string("payload.refusal.path", refusal["path"])
        if root["next"] is not None:
            _validate_deep_find_next(
                root["next"],
                path="payload.next",
            )
        if root["status"] == "absent" and (root["partial"] is not None or root["refusal"] is not None):
            raise NavigationContractError("payload.status", "absent requires complete, unrefused closure")
        if "near_misses" in root:
            if root["status"] != "absent":
                raise NavigationContractError("payload.near_misses", "near misses accompany absent results only")
            near = _array("payload.near_misses", root["near_misses"])
            if len(near) > NEAR_MISS_CAP:
                raise NavigationContractError("payload.near_misses", f"at most {NEAR_MISS_CAP} near misses")
            for index, item in enumerate(near):
                row = _object(f"payload.near_misses[{index}]", item)
                _exact_fields(
                    f"payload.near_misses[{index}]",
                    row,
                    ("observed", "platform", "identity", "shared_tokens", "state"),
                )
                _observed_identity(f"payload.near_misses[{index}].observed", row["observed"])
                _string(f"payload.near_misses[{index}].platform", row["platform"])
                _string(f"payload.near_misses[{index}].identity", row["identity"], allow_empty=True)
                tokens = _array(f"payload.near_misses[{index}].shared_tokens", row["shared_tokens"])
                if not tokens:
                    raise NavigationContractError(f"payload.near_misses[{index}].shared_tokens", "must name at least one shared token")
                for position, token in enumerate(tokens):
                    _string(f"payload.near_misses[{index}].shared_tokens[{position}]", token)
                _enum(f"payload.near_misses[{index}].state", row["state"], FIND_STATES)
        if "matches_total" in root:
            if root["partial"] != "ambiguity_cap_reached":
                raise NavigationContractError("payload.matches_total", "accompanies ambiguity_cap_reached only")
            _integer("payload.matches_total", root["matches_total"], minimum=len(matches) + 1)
        elif root["partial"] == "ambiguity_cap_reached":
            raise NavigationContractError("payload.partial", "ambiguity_cap_reached requires matches_total")
        if "more_matches" in root:
            # The rest of the matches a search asked for, beside the two.
            if root["partial"] != "ambiguity_cap_reached":
                raise NavigationContractError(
                    "payload.more_matches", "accompanies ambiguity_cap_reached only")
            more = _array("payload.more_matches", root["more_matches"])
            if len(matches) + len(more) > FIND_BUDGET_LIMITS["max_results"]:
                raise NavigationContractError("payload.more_matches", "exceeds registered result cap")
            for index, item in enumerate(more):
                row = _object(f"payload.more_matches[{index}]", item)
                _exact_fields(
                    f"payload.more_matches[{index}]",
                    {key: value for key, value in row.items() if key != "full_name"},
                    ("index", "name", "role", "state"),
                )
                _integer(f"payload.more_matches[{index}].index", row["index"], minimum=0)
                _string(f"payload.more_matches[{index}].name", row["name"], allow_empty=True)
                _string(f"payload.more_matches[{index}].role", row["role"], allow_empty=True)
                _enum(f"payload.more_matches[{index}].state", row["state"], FIND_STATES)
                if "full_name" in row:
                    _string(f"payload.more_matches[{index}].full_name", row["full_name"])
        if "limitations" in root:
            _array("payload.limitations", root["limitations"])
    elif schema == NAVIGATION_ROUTE_SCHEMA:
        if not isinstance(root["route_id"], str) or not _ROUTE_ID_RE.fullmatch(root["route_id"]):
            raise NavigationContractError("payload.route_id", "must equal route:<lowercase SHA-256>")
        goal = _object("payload.goal", root["goal"])
        _exact_fields("payload.goal", goal, ("query", "scope"))
        validate_semantic_query(goal["query"], path="payload.goal.query")
        _enum("payload.goal.scope", goal["scope"], NAVIGATION_SCOPES)
        _object("payload.source", root["source"])
        steps = _array("payload.steps", root["steps"])
        if len(steps) > ROUTE_BUDGET_LIMITS["max_steps"]:
            raise NavigationContractError("payload.steps", "exceeds registered step cap")
        seen: set[str] = set()
        mutation_count = 0
        for index, item in enumerate(steps):
            row = _object(f"payload.steps[{index}]", item)
            _exact_fields(
                f"payload.steps[{index}]",
                row,
                (
                    "step_id",
                    "class",
                    "platform",
                    "request",
                    "consumes_handles",
                    "produces_handle",
                    "postcondition",
                    "invalidation",
                ),
            )
            step_id = _string(f"payload.steps[{index}].step_id", row["step_id"])
            if step_id in seen:
                raise NavigationContractError(f"payload.steps[{index}].step_id", "must be unique")
            seen.add(step_id)
            step_class = _enum(f"payload.steps[{index}].class", row["class"], ROUTE_STEP_CLASSES)
            if step_class != "read":
                mutation_count += 1
            _enum(f"payload.steps[{index}].platform", row["platform"], NAVIGATION_PLATFORMS)
            request = _object(f"payload.steps[{index}].request", row["request"])
            command = request.get("command")
            _enum(f"payload.steps[{index}].request.command", command, ROUTE_ALLOWED_COMMANDS)
            consumes = _array(
                f"payload.steps[{index}].consumes_handles",
                row["consumes_handles"],
            )
            for handle_index, handle_id in enumerate(consumes):
                if (
                    not isinstance(handle_id, str)
                    or not _HANDLE_ID_RE.fullmatch(handle_id)
                ):
                    raise NavigationContractError(
                        f"payload.steps[{index}].consumes_handles[{handle_index}]",
                        "must equal handle:<lowercase SHA-256>",
                    )
            request_args = {
                key: value
                for key, value in request.items()
                if key != "command"
            }
            if command == "find":
                validate_navigation_request("find", request_args)
            elif command in {"scroll_into_view"} and "handle" in request_args:
                validate_navigation_payload(
                    SEMANTIC_HANDLE_SCHEMA,
                    request_args["handle"],
                )
            elif command == "act":
                action = request_args.get("action")
                if isinstance(action, Mapping) and "handle" in action:
                    validate_navigation_payload(
                        SEMANTIC_HANDLE_SCHEMA,
                        action["handle"],
                    )
                    forbidden = sorted(
                        field
                        for field in (
                            "coords",
                            "target",
                            "query",
                            "visual",
                            "ocr_text",
                        )
                        if action.get(field) is not None
                    )
                    if forbidden:
                        raise NavigationContractError(
                            f"payload.steps[{index}].request.action",
                            "handle-bound route action cannot carry alternate locators "
                            f"{forbidden}",
                        )
            if row["produces_handle"] is not None:
                _boolean(f"payload.steps[{index}].produces_handle", row["produces_handle"])
            if step_class != "read" and row["postcondition"] is None:
                raise NavigationContractError(
                    f"payload.steps[{index}].postcondition",
                    "view_transition and task_mutation steps require a postcondition",
                    code="postcondition_required",
                )
            if row["postcondition"] is not None:
                _object(f"payload.steps[{index}].postcondition", row["postcondition"])
            invalidation = _array(
                f"payload.steps[{index}].invalidation",
                row["invalidation"],
            )
            for invalidation_index, condition in enumerate(invalidation):
                _string(
                    f"payload.steps[{index}].invalidation[{invalidation_index}]",
                    condition,
                )
        route_budget = _object("payload.budget", root["budget"])
        if "max_steps" in route_budget:
            max_steps = _integer(
                "payload.budget.max_steps",
                route_budget["max_steps"],
                minimum=1,
                maximum=int(ROUTE_BUDGET_LIMITS["max_steps"]),
            )
            if len(steps) > max_steps:
                raise NavigationContractError(
                    "payload.budget.max_steps",
                    "is smaller than the serialized route",
                    code="budget_exhausted",
                )
        if "max_mutations" in route_budget:
            max_mutations = _integer(
                "payload.budget.max_mutations",
                route_budget["max_mutations"],
                maximum=int(ROUTE_BUDGET_LIMITS["max_mutations"]),
            )
            if mutation_count > max_mutations:
                raise NavigationContractError(
                    "payload.budget.max_mutations",
                    "is smaller than the serialized mutation count",
                    code="mutation_budget_exhausted",
                )
        if "max_bytes" in route_budget:
            _integer(
                "payload.budget.max_bytes",
                route_budget["max_bytes"],
                minimum=1,
                maximum=int(ROUTE_BUDGET_LIMITS["max_bytes"]),
            )
        if "deadline_seconds" in route_budget:
            _number(
                "payload.budget.deadline_seconds",
                route_budget["deadline_seconds"],
                minimum=0.001,
                maximum=ROUTE_BUDGET_LIMITS["deadline_seconds"],
            )
        final = _object("payload.final", root["final"])
        if isinstance(final.get("handle"), Mapping):
            validate_navigation_payload(
                SEMANTIC_HANDLE_SCHEMA,
                final["handle"],
            )
        _array("payload.limitations", root["limitations"])
        projection = dict(root)
        projection.pop("route_id", None)
        expected_route_id = "route:" + hashlib.sha256(
            canonical_json_bytes(projection)
        ).hexdigest()
        if root["route_id"] != expected_route_id:
            raise NavigationContractError(
                "payload.route_id",
                "does not match the canonical route proposal bytes",
                code="route_invalidated",
            )
        if "actual_bytes" in route_budget:
            actual_bytes = _integer(
                "payload.budget.actual_bytes",
                route_budget["actual_bytes"],
                minimum=1,
            )
            measured_bytes = len(canonical_json_bytes(root))
            if actual_bytes != measured_bytes:
                raise NavigationContractError(
                    "payload.budget.actual_bytes",
                    "does not equal canonical response byte length",
                )
            max_bytes_value = route_budget.get("max_bytes")
            if (
                isinstance(max_bytes_value, int)
                and actual_bytes > max_bytes_value
            ):
                raise NavigationContractError(
                    "payload.budget.actual_bytes",
                    "exceeds the declared route byte budget",
                    code="context_budget_exceeded",
                )
        if "steps" in route_budget and route_budget["steps"] != len(steps):
            raise NavigationContractError(
                "payload.budget.steps",
                "does not equal serialized step count",
            )
        if (
            "mutations" in route_budget
            and route_budget["mutations"] != mutation_count
        ):
            raise NavigationContractError(
                "payload.budget.mutations",
                "does not equal serialized mutation count",
            )
    return dict(root)


__all__ = [
    "BLOCKER_CLASSIFICATIONS",
    "BLOCKER_EVIDENCE_QUALITIES",
    "BLOCKER_TRUTH_SCHEMA",
    "BRIEF_BUDGET_LIMITS",
    "DEEP_FIND_SCHEMA",
    "FIND_BUDGET_LIMITS",
    "FIND_STATES",
    "FRESHNESS_CLASSES",
    "LOCAL_NAVIGATION_SCOPES",
    "NAVIGATION_BASELINE_RECEIPT_SCHEMA",
    "NAVIGATION_BASELINE_SUMMARY_SCHEMA",
    "NAVIGATION_BENCHMARK_TASK_SCHEMA",
    "NAVIGATION_BRIEF_SCHEMA",
    "NAVIGATION_CONTRACT_MANIFEST",
    "NAVIGATION_HARD_ZERO_COUNTERS",
    "NAVIGATION_PARTIAL_CODES",
    "NAVIGATION_PLATFORMS",
    "NAVIGATION_REFUSAL_CODES",
    "NAVIGATION_REGISTRATION_SCHEMA",
    "NAVIGATION_REQUEST_EXTENSIONS",
    "NAVIGATION_RETENTION",
    "NAVIGATION_ROUTE_SCHEMA",
    "NAVIGATION_SCOPES",
    "NEAR_MISS_CAP",
    "NavigationContractError",
    "REALIZATION_MECHANISMS",
    "ROUTE_ALLOWED_COMMANDS",
    "ROUTE_BUDGET_LIMITS",
    "ROUTE_STEP_CLASSES",
    "SEMANTIC_HANDLE_SCHEMA",
    "canonical_json_bytes",
    "navigation_contract_sha256",
    "validate_blocker_truth",
    "validate_navigation_payload",
    "validate_navigation_request",
    "validate_semantic_handle",
    "validate_semantic_query",
]
