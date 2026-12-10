"""Deterministic, non-executing navigation route proposals.

Routes contain only existing public requests.  This module never dispatches a
request: callers supply already-collected brief, deep-find, and window-inventory
receipts, and receive a bounded proposal plus an optional projection for the
existing ``perform`` or W7 mission runner.
"""

from __future__ import annotations

import copy
import hashlib
import math
from dataclasses import dataclass
from typing import Any, Mapping, MutableMapping, Sequence

from ..platform import authority
from .mission import MISSION_MANIFEST_SCHEMA
from .navigation_contract import (
    FIND_BUDGET_LIMITS,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_ROUTE_SCHEMA,
    ROUTE_BUDGET_LIMITS,
    NavigationContractError,
    canonical_json_bytes,
    validate_navigation_payload,
    validate_semantic_query,
)


@dataclass(frozen=True)
class NavigationRouteRefusal(ValueError):
    """Typed route refusal raised before any proposed request can dispatch."""

    code: str
    path: str
    message: str

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def mission_manifest_guidance() -> dict[str, Any]:
    """Describe the complete input required before mission validation."""
    return {
        "command": "mission_validate",
        "manifest_contract": {
            "schema": MISSION_MANIFEST_SCHEMA,
            "source": "the task's exact ordered cross-platform workflow",
            "requires": [
                "one shared bounded budget",
                "ordered Windows and WSLg steps",
                "response postconditions for every submitted type step",
                "typed exports before downstream consumers",
                "owned cleanup and return to the starting lane",
            ],
        },
        "disallowed_detours": [
            "find",
            "navigation_route",
            "manual_mutation",
        ],
    }


@dataclass(frozen=True)
class RouteBudget:
    max_bytes: int
    max_steps: int
    max_mutations: int
    deadline_seconds: float

    @classmethod
    def parse(cls, value: Mapping[str, Any] | None) -> "RouteBudget":
        raw = dict(value or {})
        unknown = sorted(set(raw) - set(ROUTE_BUDGET_LIMITS))
        if unknown:
            raise NavigationRouteRefusal(
                "invalid_budget",
                "request.budget",
                f"unknown route budget fields: {unknown}",
            )
        resolved: dict[str, int | float] = {}
        for name, maximum in ROUTE_BUDGET_LIMITS.items():
            item = raw.get(name, maximum)
            if isinstance(maximum, int):
                minimum = 0 if name == "max_mutations" else 1
                if (
                    isinstance(item, bool)
                    or not isinstance(item, int)
                    or item < minimum
                    or item > maximum
                ):
                    raise NavigationRouteRefusal(
                        "invalid_budget",
                        f"request.budget.{name}",
                        f"must be an integer in {minimum}..{maximum}",
                    )
                resolved[name] = item
            else:
                if isinstance(item, bool) or not isinstance(item, (int, float)):
                    raise NavigationRouteRefusal(
                        "invalid_budget",
                        f"request.budget.{name}",
                        f"must be a finite number in 0..{maximum}",
                    )
                number = float(item)
                if not math.isfinite(number) or number <= 0 or number > maximum:
                    raise NavigationRouteRefusal(
                        "invalid_budget",
                        f"request.budget.{name}",
                        f"must be a finite number in (0, {maximum}]",
                    )
                resolved[name] = number
        return cls(
            max_bytes=int(resolved["max_bytes"]),
            max_steps=int(resolved["max_steps"]),
            max_mutations=int(resolved["max_mutations"]),
            deadline_seconds=float(resolved["deadline_seconds"]),
        )


_ROUTE_INVALIDATION = (
    "router_source",
    "session_generation",
    "watcher_generation",
    "window_identity",
    "window_generation",
    "scene_revision",
    "provider_snapshot",
    "ancestor_context",
    "blocker",
    "budget",
    "required_postcondition",
)


def route_digest(payload: Mapping[str, Any]) -> str:
    projection = copy.deepcopy(dict(payload))
    projection.pop("route_id", None)
    return "route:" + hashlib.sha256(canonical_json_bytes(projection)).hexdigest()


def verify_route_digest(payload: Mapping[str, Any]) -> None:
    expected = route_digest(payload)
    if payload.get("route_id") != expected:
        raise NavigationRouteRefusal(
            "route_invalidated",
            "payload.route_id",
            "route_id does not match the canonical route proposal bytes",
        )


def propose_navigation_route(
    *,
    goal: Mapping[str, Any],
    scope: str,
    source_brief_revision: int | None,
    budget: Mapping[str, Any] | None,
    brief: Mapping[str, Any],
    find_result: Mapping[str, Any],
    inventory: Mapping[str, Any] | None = None,
    federated: bool = False,
) -> dict[str, Any]:
    """Build one deterministic proposal from read-only authority receipts."""

    query = validate_semantic_query(goal, path="request.goal")
    route_budget = RouteBudget.parse(budget)
    if source_brief_revision is not None and (
        isinstance(source_brief_revision, bool)
        or not isinstance(source_brief_revision, int)
        or source_brief_revision < 0
    ):
        raise NavigationRouteRefusal(
            "invalid_request",
            "request.source_brief_revision",
            "must be a non-negative integer or null",
        )
    try:
        safe_brief = validate_navigation_payload(NAVIGATION_BRIEF_SCHEMA, brief)
        safe_find = validate_navigation_payload(
            str(find_result.get("schema") or ""),
            find_result,
        )
    except Exception as exc:
        raise NavigationRouteRefusal(
            "schema_mismatch",
            "source",
            f"route source receipt failed validation: {type(exc).__name__}",
        ) from exc
    current_revision = int(safe_brief["revision"])
    if (
        source_brief_revision is not None
        and int(source_brief_revision) != current_revision
    ):
        raise NavigationRouteRefusal(
            "route_invalidated",
            "request.source_brief_revision",
            "source brief revision changed before route proposal",
        )
    if safe_find.get("query") != query or safe_find.get("scope") != scope:
        raise NavigationRouteRefusal(
            "route_invalidated",
            "source.find",
            "deep-find evidence does not match the requested goal and scope",
        )

    starting = _starting_attachment(safe_brief)
    match = _unique_match(safe_find)
    handle = match.get("handle") if match is not None else None
    target = _target_binding(handle, safe_find, inventory)
    status = str(safe_find.get("status") or "inconclusive")
    steps: list[dict[str, Any]] = []
    explanations: list[dict[str, Any]] = []
    limitations: list[dict[str, Any]] = []
    cleanup_step_ids: set[str] = set()

    if status == "visible" and isinstance(handle, Mapping):
        step = _find_step(
            "revalidate-target",
            query=query,
            platform=_handle_platform(handle) or _active_platform(safe_brief),
            handle=handle,
            expected_state="visible",
        )
        steps.append(step)
        explanations.append(
            _explanation(
                step["step_id"],
                why="renew final target authority before use",
                evidence="one visible semantic handle",
                may_change="no desktop state",
                completion="fresh unique visible handle",
                unknown="none after successful revalidation",
            )
        )
    elif status == "visible" and match is not None and isinstance(match.get("handle_unavailable"), Mapping):
        # The target is visible but this attachment issues no opaque handles
        # (native Wayland: no compositor window handle). find already named
        # the working route - address by query - so the route says the
        # same instead of filing a visible target under target_inconclusive
        # with zero steps (nautilus-arrival probe 2, call 9).
        unavailable = match["handle_unavailable"]
        step = _find_step(
            "revalidate-target-by-query",
            query=query,
            platform=_active_platform(safe_brief),
            expected_state="visible",
        )
        step["produces_handle"] = False
        steps.append(step)
        explanations.append(
            _explanation(
                step["step_id"],
                why="renew target visibility by query before use",
                evidence="one visible match addressed by query; no handle authority on this attachment",
                may_change="no desktop state",
                completion="fresh unique visible match by the same query",
                unknown="none after successful revalidation",
            )
        )
        limitations.append(
            {
                "code": "handle_unavailable",
                "reason": str(unavailable.get("reason") or "handle_authority_unavailable")
                + ": address the target by query, never by a handle_id",
            }
        )
    elif status in {"off_viewport", "virtualized"} and isinstance(handle, Mapping):
        platform = _handle_platform(handle) or _active_platform(safe_brief)
        mechanisms = (
            ["provider_native", "scroll"]
            if status == "virtualized"
            else ["scroll", "provider_native"]
        )
        step = _realize_find_step(
            "realize-target",
            platform=platform,
            handle=handle,
            mechanisms=mechanisms,
        )
        steps.append(step)
        explanations.append(
            _explanation(
                step["step_id"],
                why=f"target is {status} under exact provider evidence",
                evidence="generation-bound semantic handle",
                may_change="viewport only",
                completion="fresh same-identity visible handle",
                unknown="provider realization support until dispatch",
            )
        )
    elif status == "collapsed" and isinstance(handle, Mapping):
        platform = _handle_platform(handle) or _active_platform(safe_brief)
        step = _expand_step("expand-navigation", platform=platform, handle=handle)
        steps.append(step)
        explanations.append(
            _explanation(
                step["step_id"],
                why="target is a registered collapsed navigation container",
                evidence="provider action plus generation-bound handle",
                may_change="navigation expansion state only",
                completion="same target freshly reports expanded=true",
                unknown="a fresh handle is required after the transition",
            )
        )
        limitations.append(
            {
                "code": "handle_not_revalidated",
                "reason": "the verified expansion invalidates the proposal handle; re-find before a later action",
            }
        )
    elif status == "other_window" and target is not None:
        target_platform = str(target["platform"])
        inventory_step = _inventory_step(
            "verify-target-window",
            platform=target_platform,
            target=target,
            inventory=inventory,
            federated=federated,
        )
        if inventory_step is None:
            limitations.append(
                {
                    "code": "route_invalidated",
                    "reason": "exact target window is absent from the proposal inventory",
                }
            )
        else:
            steps.append(inventory_step)
            explanations.append(
                _explanation(
                    inventory_step["step_id"],
                    why="reopen exact native window authority before attachment",
                    evidence="proposal-time native inventory index and identity",
                    may_change="no desktop state",
                    completion="same platform-qualified native identity is present",
                    unknown="window may disappear or inventory order may drift",
                )
            )
            attach = _attach_step("attach-target-window", target=target, federated=federated)
            steps.append(attach)
            explanations.append(
                _explanation(
                    attach["step_id"],
                    why="target is in another exact window",
                    evidence="verified native attachment request",
                    may_change="active window attachment",
                    completion="exact target platform and native identity are attached",
                    unknown="provider target continuity until fresh find",
                )
            )
            find_step = _find_step(
                "find-target-after-attach",
                query=query,
                platform=target_platform,
                expected_state="visible",
            )
            steps.append(find_step)
            explanations.append(
                _explanation(
                    find_step["step_id"],
                    why="mint target authority in the newly attached window",
                    evidence="fresh provider read after exact attachment",
                    may_change="no desktop state",
                    completion="one fresh visible semantic handle",
                    unknown="target may have drifted since proposal",
                )
            )
            if (
                federated
                and starting is not None
                and str(starting.get("platform")) != target_platform
            ):
                restore = _attach_step(
                    "return-starting-attachment",
                    target=starting,
                    federated=True,
                )
                steps.append(restore)
                cleanup_step_ids.add(restore["step_id"])
                explanations.append(
                    _explanation(
                        restore["step_id"],
                        why="restore the exact starting platform after cross-platform navigation",
                        evidence="source brief starting attachment",
                        may_change="active window attachment",
                        completion="starting platform and native identity are attached",
                        unknown="starting window may disappear during the route",
                    )
                )
    elif (
        status == "inconclusive"
        and isinstance(safe_find.get("refusal"), Mapping)
        and safe_find["refusal"].get("code") in {"no_scene", "stale_scene"}
    ):
        platform = _active_platform(safe_brief)
        observe = _read_step(
            "establish-scene",
            platform=platform,
            request={"command": "observe", "verbosity": "compact"},
            produces_handle=None,
        )
        steps.append(observe)
        find_step = _find_step(
            "find-after-observe",
            query=query,
            platform=platform,
            expected_state=None,
        )
        steps.append(find_step)
        limitations.append(
            {
                "code": "target_inconclusive",
                "reason": "route must be replanned from the fresh find result",
            }
        )
        explanations.extend(
            [
                _explanation(
                    observe["step_id"],
                    why="no current semantic scene exists",
                    evidence="typed deep-find scene refusal",
                    may_change="no desktop input; retained scene only",
                    completion="compact provider scene is current",
                    unknown="target state until the next read",
                ),
                _explanation(
                    find_step["step_id"],
                    why="classify the goal from fresh provider evidence",
                    evidence="new compact semantic scene",
                    may_change="no desktop state",
                    completion="typed deep-find result",
                    unknown="route beyond this read requires replanning",
                ),
            ]
        )
    else:
        code = {
            "filter_required": "route_unsupported_step",
            "blocked": "target_blocked",
            "ambiguous": "target_ambiguous",
            "absent": "target_absent",
            "inconclusive": "target_inconclusive",
        }.get(status, "target_inconclusive")
        reason = {
            "filter_required": "filter typing is outside the frozen route command boundary",
            "blocked": "blocker authority prevents safe target navigation",
            "ambiguous": "multiple targets remain after registered disambiguation",
            "absent": "complete bounded search proved the target absent",
            "inconclusive": "search authority is incomplete or unavailable",
        }.get(status, "target state has no supported existing-request route")
        limitations.append({"code": code, "reason": reason})

    mutation_count = sum(1 for row in steps if row["class"] != "read")
    if len(steps) > route_budget.max_steps:
        raise NavigationRouteRefusal(
            "budget_exhausted",
            "request.budget.max_steps",
            f"route requires {len(steps)} steps but budget allows {route_budget.max_steps}",
        )
    if mutation_count > route_budget.max_mutations:
        raise NavigationRouteRefusal(
            "mutation_budget_exhausted",
            "request.budget.max_mutations",
            f"route requires {mutation_count} mutations but budget allows {route_budget.max_mutations}",
        )

    expected_state = (
        "visible"
        if status in {"visible", "off_viewport", "virtualized", "collapsed", "other_window"}
        and steps
        else status
    )
    final_handle = copy.deepcopy(dict(handle)) if status == "visible" and isinstance(handle, Mapping) else None
    source = _source_projection(
        brief=safe_brief,
        find_result=safe_find,
        starting=starting,
        explanations=explanations,
    )
    source["execution"] = _execution_projection(
        steps=steps,
        budget=route_budget,
        federated=federated,
        cleanup_step_ids=cleanup_step_ids,
        goal=query,
        source_revision=current_revision,
    )
    execution = source["execution"]
    source_router = source.get("router")
    workflow_gate = (
        source_router.get("workflow_gate")
        if isinstance(source_router, Mapping)
        else None
    )
    mission_next = (
        workflow_gate.get("next")
        if isinstance(workflow_gate, Mapping)
        else None
    )
    if (
        federated
        and isinstance(workflow_gate, Mapping)
        and workflow_gate.get("requires_cross_platform_combination") is True
        and isinstance(mission_next, Mapping)
        and mission_next.get("command") == "mission_validate"
    ):
        execution["conditional_next"] = {
            "when": (
                "the task actually combines both Windows and WSLg and "
                "requires typed artifact authority, return to the starting "
                "lane, or owned cleanup within that cross-platform workflow"
            ),
            **mission_manifest_guidance(),
            "manual_mutation_fallback": "forbidden_when_required",
            "reason": (
                "Construct the exact task workflow as one durable manifest "
                "and validate it before any UI search, route request, or "
                "manual mutation, even when this route has no steps."
            ),
        }
    payload: dict[str, Any] = {
        "schema": NAVIGATION_ROUTE_SCHEMA,
        "route_id": "route:" + ("0" * 64),
        "goal": {"query": query, "scope": scope},
        "source": source,
        "steps": steps,
        "budget": {
            "max_bytes": route_budget.max_bytes,
            "max_steps": route_budget.max_steps,
            "max_mutations": route_budget.max_mutations,
            "deadline_seconds": route_budget.deadline_seconds,
            "actual_bytes": 0,
            "steps": len(steps),
            "mutations": mutation_count,
            "truncated": False,
        },
        "final": {
            "expected_state": expected_state,
            "handle": final_handle,
            "target_platform": target.get("platform") if target is not None else _handle_platform(handle),
            "target_window": target.get("identity") if target is not None else _handle_window(handle),
            "ending_attachment": (
                copy.deepcopy(starting)
                if cleanup_step_ids
                else copy.deepcopy(target)
                if status == "other_window" and target is not None
                else copy.deepcopy(starting)
            ),
            "verified_by": (
                steps[-2]["step_id"]
                if cleanup_step_ids and len(steps) >= 2
                else steps[-1]["step_id"]
                if steps
                else "proposal_evidence"
            ),
        },
        "limitations": limitations,
    }
    _finalize_payload(payload, route_budget)
    validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, payload)
    verify_route_digest(payload)
    return payload


def _unique_match(find_result: Mapping[str, Any]) -> Mapping[str, Any] | None:
    matches = [row for row in find_result.get("matches") or [] if isinstance(row, Mapping)]
    return matches[0] if len(matches) == 1 else None


def _active_platform(brief: Mapping[str, Any]) -> str:
    router = brief.get("router")
    value = router.get("active_platform") if isinstance(router, Mapping) else None
    return str(value) if value in {"wslg", "windows"} else "wslg"


def _starting_attachment(brief: Mapping[str, Any]) -> dict[str, Any] | None:
    workspace = brief.get("workspace")
    attachment = workspace.get("attachment") if isinstance(workspace, Mapping) else None
    return _attachment_binding(attachment)


def _attachment_binding(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    platform = value.get("platform")
    identity = value.get("identity")
    identity = dict(identity) if isinstance(identity, Mapping) else {}
    if platform == "windows" and identity.get("hwnd") is not None:
        native = identity["hwnd"]
        return {
            "platform": "windows",
            "identity": str(native),
            "identity_field": "hwnd",
            "request": {"hwnd": copy.deepcopy(native), "observe": False},
        }
    if platform == "wslg" and identity.get("window_id") is not None:
        native = identity["window_id"]
        return {
            "platform": "wslg",
            "identity": str(native),
            "identity_field": "window_id",
            "request": {"window_id": copy.deepcopy(native), "observe": False},
        }
    return None


def _handle_platform(handle: Any) -> str | None:
    authority = handle.get("authority") if isinstance(handle, Mapping) else None
    value = authority.get("platform") if isinstance(authority, Mapping) else None
    return str(value) if value in {"wslg", "windows"} else None


def _handle_window(handle: Any) -> str | None:
    authority = handle.get("authority") if isinstance(handle, Mapping) else None
    window = authority.get("window") if isinstance(authority, Mapping) else None
    value = window.get("identity") if isinstance(window, Mapping) else None
    return str(value) if value is not None else None


def _target_binding(
    handle: Any,
    find_result: Mapping[str, Any],
    inventory: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    authority = handle.get("authority") if isinstance(handle, Mapping) else None
    attachment = authority.get("attachment") if isinstance(authority, Mapping) else None
    binding = _attachment_binding(attachment)
    if binding is not None:
        return binding
    matched_windows = []
    for row in find_result.get("searched_windows") or []:
        if not isinstance(row, Mapping):
            continue
        match_count = row.get("match_count")
        if (
            not isinstance(match_count, bool)
            and isinstance(match_count, int)
            and match_count == 1
        ):
            matched_windows.append(row)
    if len(matched_windows) != 1:
        return None
    platform = str(matched_windows[0].get("platform") or "")
    identity = str(matched_windows[0].get("identity") or "")
    if platform not in {"wslg", "windows"} or not identity:
        return None
    field = "hwnd" if platform == "windows" else "window_id"
    raw_identity: Any = identity
    for row in (inventory or {}).get("windows") or []:
        if not isinstance(row, Mapping):
            continue
        if row.get("platform", platform) != platform:
            continue
        candidate = row.get(field)
        if candidate is None:
            attach = row.get("attach")
            candidate = attach.get(field) if isinstance(attach, Mapping) else None
        if candidate is not None and str(candidate) == identity:
            raw_identity = copy.deepcopy(candidate)
            break
    return {
        "platform": platform,
        "identity": identity,
        "identity_field": field,
        "request": {field: raw_identity, "observe": False},
    }


def _read_step(
    step_id: str,
    *,
    platform: str,
    request: Mapping[str, Any],
    produces_handle: bool | None,
    postcondition: Mapping[str, Any] | None = None,
    invalidation: Sequence[str] = _ROUTE_INVALIDATION,
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "class": "read",
        "platform": platform,
        "request": copy.deepcopy(dict(request)),
        "consumes_handles": [],
        "produces_handle": produces_handle,
        "postcondition": copy.deepcopy(dict(postcondition)) if postcondition is not None else None,
        "invalidation": list(invalidation),
    }


def _find_step(
    step_id: str,
    *,
    query: Mapping[str, Any] | None = None,
    platform: str,
    handle: Mapping[str, Any] | None = None,
    expected_state: str | None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "command": "find",
        "scope": "current_window",
        "fresh": True,
        "return_handle": True,
        "realization": {"enabled": False},
        "budget": {
            "max_bytes": FIND_BUDGET_LIMITS["max_bytes"],
            "max_results": 1,
            "max_windows": 1,
            "max_provider_reads": 1,
            "max_view_transitions": 0,
            "deadline_ms": FIND_BUDGET_LIMITS["deadline_ms"],
        },
    }
    consumes: list[str] = []
    if handle is not None:
        request["handle"] = copy.deepcopy(dict(handle))
        handle_id = handle.get("handle_id")
        if isinstance(handle_id, str):
            consumes.append(handle_id)
    elif query is not None:
        request["query"] = copy.deepcopy(dict(query))
    postcondition = (
        {"all": [{"path": ["status"], "equals": expected_state}]}
        if expected_state is not None
        else None
    )
    step = _read_step(
        step_id,
        platform=platform,
        request=request,
        produces_handle=True,
        postcondition=postcondition,
    )
    step["consumes_handles"] = consumes
    return step


def _realize_find_step(
    step_id: str,
    *,
    platform: str,
    handle: Mapping[str, Any],
    mechanisms: Sequence[str],
) -> dict[str, Any]:
    handle_id = str(handle.get("handle_id") or "")
    request = {
        "command": "find",
        "handle": copy.deepcopy(dict(handle)),
        "scope": "current_window",
        "fresh": True,
        "return_handle": True,
        "realization": {
            "enabled": True,
            "mechanisms": list(mechanisms),
            "max_view_transitions": 1,
        },
        "budget": {
            "max_bytes": FIND_BUDGET_LIMITS["max_bytes"],
            "max_results": 1,
            "max_windows": 1,
            "max_provider_reads": 2,
            "max_view_transitions": 1,
            "deadline_ms": FIND_BUDGET_LIMITS["deadline_ms"],
        },
    }
    return {
        "step_id": step_id,
        "class": "view_transition",
        "platform": platform,
        "request": request,
        "consumes_handles": [handle_id],
        "produces_handle": True,
        "postcondition": {
            "all": [
                {"path": ["status"], "equals": "visible"},
                {
                    "path": ["searched_windows", 0, "realization", "post", "verified"],
                    "equals": True,
                },
            ]
        },
        "invalidation": list(_ROUTE_INVALIDATION),
    }


def _expand_step(
    step_id: str,
    *,
    platform: str,
    handle: Mapping[str, Any],
) -> dict[str, Any]:
    handle_id = str(handle.get("handle_id") or "")
    postcondition = {"state": {"$target.expanded": True}}
    return {
        "step_id": step_id,
        "class": "view_transition",
        "platform": platform,
        "request": {
            "command": "act",
            "action": {"type": "expand", "handle": copy.deepcopy(dict(handle))},
            "expect": copy.deepcopy(postcondition),
            "verbosity": "compact",
        },
        "consumes_handles": [handle_id],
        "produces_handle": False,
        "postcondition": postcondition,
        "invalidation": list(_ROUTE_INVALIDATION),
    }


def _inventory_step(
    step_id: str,
    *,
    platform: str,
    target: Mapping[str, Any],
    inventory: Mapping[str, Any] | None,
    federated: bool,
) -> dict[str, Any] | None:
    rows = (inventory or {}).get("windows")
    if not isinstance(rows, list):
        return None
    field = str(target["identity_field"])
    identity = str(target["identity"])
    selected_index: int | None = None
    selected_value: Any = None
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            continue
        if row.get("platform", platform) != platform:
            continue
        candidate = row.get(field)
        if candidate is None:
            attach = row.get("attach")
            candidate = attach.get(field) if isinstance(attach, Mapping) else None
        if candidate is not None and str(candidate) == identity:
            selected_index = index
            selected_value = copy.deepcopy(candidate)
            break
    if selected_index is None:
        return None
    checks = [{"path": ["windows", selected_index, field], "equals": selected_value}]
    if federated:
        checks.insert(
            0,
            {"path": ["windows", selected_index, "platform"], "equals": platform},
        )
    return _read_step(
        step_id,
        platform=platform,
        request={"command": "windows"},
        produces_handle=None,
        postcondition={"all": checks},
    )


def _attach_step(
    step_id: str,
    *,
    target: Mapping[str, Any],
    federated: bool,
) -> dict[str, Any]:
    platform = str(target["platform"])
    field = str(target["identity_field"])
    request: dict[str, Any] = {"command": "attach", **copy.deepcopy(dict(target["request"]))}
    if federated:
        # The federated router admits an attach only with its platform
        # namespace; the step row's `platform` is outside the request, so
        # a request submitted as the step carries it too (a mission accepts
        # a request platform equal to its step's and sets the same value).
        request = {"command": "attach", "platform": platform, **request}
    checks: list[dict[str, Any]] = [{"path": ["attached"], "equals": True}]
    checks.append(
        {
            "path": ["window", field],
            "equals": copy.deepcopy(target["request"][field]),
        }
    )
    if federated:
        checks.insert(1, {"path": ["active_platform"], "equals": platform})
    return {
        "step_id": step_id,
        "class": "view_transition",
        "platform": platform,
        "request": request,
        "consumes_handles": [],
        "produces_handle": False,
        "postcondition": {"all": checks},
        "invalidation": list(_ROUTE_INVALIDATION),
    }


def _explanation(
    step_id: str,
    *,
    why: str,
    evidence: str,
    may_change: str,
    completion: str,
    unknown: str,
) -> dict[str, str]:
    return {
        "step_id": step_id,
        "why": why,
        "evidence": evidence,
        "may_change": may_change,
        "completion": completion,
        "invalidates": "any listed authority or required-postcondition drift",
        "unknown": unknown,
    }


def _source_projection(
    *,
    brief: Mapping[str, Any],
    find_result: Mapping[str, Any],
    starting: Mapping[str, Any] | None,
    explanations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    router = brief.get("router")
    children = brief.get("children")
    scene = brief.get("scene")
    blocker = brief.get("blocker")
    searched = []
    for row in find_result.get("searched_windows") or []:
        if not isinstance(row, Mapping):
            continue
        searched.append(
            {
                key: copy.deepcopy(row.get(key))
                for key in (
                    "platform",
                    "identity",
                    "generation",
                    "provider_revision",
                    "freshness",
                    "complete",
                    "status",
                    "match_count",
                )
            }
        )
    return {
        "brief_revision": int(brief["revision"]),
        "router": copy.deepcopy(dict(router)) if isinstance(router, Mapping) else {},
        "children": [
            {
                key: copy.deepcopy(row.get(key))
                for key in (
                    "platform",
                    "status",
                    "protocol",
                    "session_generation",
                    "watcher",
                    "attachment",
                    "reason",
                )
                if key in row
            }
            for row in children or []
            if isinstance(row, Mapping)
        ],
        "starting_attachment": copy.deepcopy(dict(starting)) if starting is not None else None,
        "scene": copy.deepcopy(dict(scene)) if isinstance(scene, Mapping) else {},
        "blocker": {
            "classification": blocker.get("classification"),
            "evidence_quality": blocker.get("evidence_quality"),
        }
        if isinstance(blocker, Mapping)
        else None,
        "find": {
            "status": find_result.get("status"),
            "freshness": find_result.get("freshness"),
            "partial": find_result.get("partial"),
            "searched_windows": searched,
            "match_handle_ids": [
                row_handle.get("handle_id")
                for row in find_result.get("matches") or []
                if isinstance(row, Mapping)
                for row_handle in [row.get("handle")]
                if isinstance(row_handle, Mapping)
            ],
        },
        "explanations": [copy.deepcopy(dict(row)) for row in explanations],
    }


def _execution_projection(
    *,
    steps: Sequence[Mapping[str, Any]],
    budget: RouteBudget,
    federated: bool,
    cleanup_step_ids: set[str],
    goal: Mapping[str, Any],
    source_revision: int,
) -> dict[str, Any]:
    if not steps:
        return {
            "compatible": False,
            "runner": None,
            "direct_steps": False,
            "reason": "already satisfied or unsupported under proposal evidence",
            "certainty": "no request is dispatched by an empty route",
        }
    route_platforms = {
        str(row.get("platform") or "")
        for row in steps
    }
    if federated and len(route_platforms) > 1:
        mission_steps: list[dict[str, Any]] = []
        cleanup: list[dict[str, Any]] = []
        for row in steps:
            command = row["request"].get("command")
            item: dict[str, Any] = {
                "step_id": row["step_id"],
                "platform": "federation" if command == "windows" else row["platform"],
                "request": copy.deepcopy(dict(row["request"])),
            }
            if row.get("postcondition") is not None:
                item["expect"] = copy.deepcopy(dict(row["postcondition"]))
            if row["step_id"] in cleanup_step_ids:
                cleanup.append(item)
            else:
                mission_steps.append(item)
        material = {
            "goal": dict(goal),
            "revision": source_revision,
            "steps": [row["step_id"] for row in steps],
        }
        mission_id = "navigation-" + hashlib.sha256(canonical_json_bytes(material)).hexdigest()[:24]
        manifest = {
            "schema": MISSION_MANIFEST_SCHEMA,
            "mission_id": mission_id,
            "budget": {
                "deadline_seconds": budget.deadline_seconds,
                "max_steps": len(steps),
                "max_mutations": sum(1 for row in steps if row["class"] != "read"),
            },
            "evidence": {"mode": "structured"},
            "steps": mission_steps,
            "cleanup": cleanup,
        }
        # A mission takes no mode itself: the caller's own explicit mode goes
        # inside each effectful step and cleanup request, the same manifest
        # in both requests (mission_run runs the manifest mission_validate
        # accepted, unchanged).
        caller_mode = [
            [request_key, "manifest", phase, index, "request"]
            for request_key in ("validate_request", "run_request")
            for phase, items in (("steps", mission_steps), ("cleanup", cleanup))
            for index, item in enumerate(items)
            if authority.requires_mode(str(item["request"].get("command") or ""), item["request"])
        ]
        return {
            "compatible": True,
            "runner": "mission",
            # Its return to the starting lane is mission cleanup: outside a
            # mission that attach has no selection authority, and the
            # workflow gate forbids a manual substitute (conditional_next).
            "direct_steps": False,
            "validate_request": {"command": "mission_validate", "manifest": copy.deepcopy(manifest)},
            "run_request": {"command": "mission_run", "manifest": manifest},
            "caller_mode": caller_mode,
            "certainty": "unknown or ambiguous mutation is terminal; only exact not_applied may retry",
        }

    if steps and all(
        row.get("request", {}).get("command") == "act"
        and row.get("class") in {"view_transition", "task_mutation"}
        for row in steps
    ):
        plan_steps = []
        for row in steps:
            request = row["request"]
            item = {
                "step_id": row["step_id"],
                "action": copy.deepcopy(dict(request["action"])),
            }
            if row.get("postcondition") is not None:
                item["expect"] = copy.deepcopy(dict(row["postcondition"]))
            if request.get("settle") is not None:
                item["settle"] = request["settle"]
            plan_steps.append(item)
        return {
            "compatible": True,
            "runner": "perform",
            "direct_steps": True,
            "request": {
                "command": "perform",
                "plan": {"steps": plan_steps},
                "budget": {
                    "deadline_seconds": budget.deadline_seconds,
                    "max_steps": len(plan_steps),
                },
                "verbosity": "compact",
            },
            "caller_mode": [["request"]],
            "certainty": "each handle is freshly revalidated; unknown mutation is terminal",
        }
    return {
        "compatible": False,
        "runner": None,
        "direct_steps": True,
        "reason": (
            "already satisfied by proposal evidence"
            if not steps
            else "route contains existing reads or transitions outside local perform action steps"
        ),
        "certainty": "submit exact requests in order and replan after any invalidation",
    }


def _finalize_payload(payload: MutableMapping[str, Any], budget: RouteBudget) -> None:
    receipt = payload.get("budget")
    if not isinstance(receipt, MutableMapping):
        raise NavigationRouteRefusal(
            "schema_mismatch",
            "payload.budget",
            "route budget receipt is missing",
        )
    actual = -1
    for _ in range(8):
        receipt["actual_bytes"] = max(0, actual)
        payload["route_id"] = route_digest(payload)
        measured = len(canonical_json_bytes(payload))
        if measured == actual:
            break
        actual = measured
    receipt["actual_bytes"] = max(0, actual)
    payload["route_id"] = route_digest(payload)
    measured = len(canonical_json_bytes(payload))
    if measured != receipt["actual_bytes"]:
        receipt["actual_bytes"] = measured
        payload["route_id"] = route_digest(payload)
        measured = len(canonical_json_bytes(payload))
    if measured > budget.max_bytes:
        raise NavigationRouteRefusal(
            "context_budget_exceeded",
            "request.budget.max_bytes",
            f"route requires {measured} canonical bytes but budget allows {budget.max_bytes}",
        )


def seal_route_projection(
    source: Mapping[str, Any],
    projected: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Seal a serving projection of a sealed route over the bytes it serves.

    A surface may project a route it did not produce - the MCP catalog
    projection withdraws a runner the surface does not serve - and any
    projection changes the canonical bytes ``route_id`` digests and
    ``budget.actual_bytes`` measures. The served route stays an integrity
    commitment only if it is sealed again, by the producer's own rule, over
    exactly what is served:

    * ``source`` must carry a valid seal: it passes the route schema (which
      checks the digest and the byte receipt) and the digest check, as the
      producer requires of every route it returns. Only then is ``projected``
      sealed: it names the route it was projected from in
      ``source.execution.projected_from``, its byte receipt is re-measured,
      its ``route_id`` re-derived, and it must pass the same two validators.
      A route without a valid seal is never given one here - its projection
      is returned unsealed, so a strict consumer still refuses it.
    * The route's own declared ``max_bytes`` bounds the sealed bytes: a
      projection over it raises ``context_budget_exceeded``, as the producer
      refuses an oversized route.
    """
    try:
        validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, source)
        verify_route_digest(source)
    except (NavigationContractError, NavigationRouteRefusal):
        return projected
    projected["source"]["execution"]["projected_from"] = source["route_id"]
    receipt = projected["budget"]
    _finalize_payload(
        projected,
        RouteBudget.parse({name: receipt[name] for name in ROUTE_BUDGET_LIMITS if name in receipt}),
    )
    validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, projected)
    verify_route_digest(projected)
    return projected


__all__ = [
    "NavigationRouteRefusal",
    "RouteBudget",
    "propose_navigation_route",
    "route_digest",
    "seal_route_projection",
    "verify_route_digest",
]
