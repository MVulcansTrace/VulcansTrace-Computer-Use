from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest

from src.sdk.navigation_contract import (
    BLOCKER_TRUTH_SCHEMA,
    DEEP_FIND_SCHEMA,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_CONTRACT_MANIFEST,
    NAVIGATION_HARD_ZERO_COUNTERS,
    NAVIGATION_PARTIAL_CODES,
    NAVIGATION_REFUSAL_CODES,
    NAVIGATION_RETENTION,
    NAVIGATION_ROUTE_SCHEMA,
    SEMANTIC_HANDLE_SCHEMA,
    NavigationContractError,
    canonical_json_bytes,
    navigation_contract_sha256,
    validate_navigation_payload,
    validate_navigation_request,
)

EXPECTED_CONTRACT_SHA256 = "d3ce2d883ae85dd620c12a8f98a697efd38843c6afcf2929ba389528e8b2e695"


def _handle() -> dict[str, Any]:
    handle = {
        "schema": SEMANTIC_HANDLE_SCHEMA,
        "handle_id": f"handle:{'1' * 64}",
        "authority": {
            "platform": "windows",
            "router_source": "federated",
            "child_protocol": 11,
            "serving_runtime_sha256": "2" * 64,
            "session_generation": "session:one",
            "watcher_generation": 2,
            "window": {"identity": 100, "generation": 1},
            "attachment": {
                "platform": "windows",
                "identity": {"hwnd": 100},
            },
            "scene_revision": 3,
            "provider_snapshot": "uia:4",
        },
        "query": {"name": "num1Button"},
        "observed": {
            "name": "One",
            "role": "button",
            "automation_id": "num1Button",
            "ancestor_path": ["Calculator", "Number pad"],
        },
        "state": {
            "viewport": "visible",
            "virtualization": "realized",
            "source": "uia",
            "freshness": "fresh",
        },
        "revalidation": {
            "required_probes": ["watcher_generation", "window_identity"],
            "limitations": [],
        },
    }
    projection = {
        key: value
        for key, value in handle.items()
        if key != "handle_id"
    }
    handle["handle_id"] = "handle:" + hashlib.sha256(
        canonical_json_bytes(projection)
    ).hexdigest()
    return handle


def _blocker() -> dict[str, Any]:
    return {
        "schema": BLOCKER_TRUTH_SCHEMA,
        "scope": {"platform": "windows", "window_identity": "hwnd:100"},
        "classification": "none",
        "evidence_quality": "proved",
        "evidence": [
            {
                "source": "uia_owner",
                "classification": "none",
                "freshness": "fresh",
                "window_identity": "hwnd:100",
                "owner_identity": None,
                "revision": 3,
            }
        ],
        "recovery": [],
        "limitations": [],
    }


def _brief() -> dict[str, Any]:
    return {
        "schema": NAVIGATION_BRIEF_SCHEMA,
        "revision": 3,
        "router": {"source": "federated", "protocol": 11, "active_platform": "windows"},
        "children": [],
        "windows": {"revision": 3, "changed": [], "truncated": False},
        "workspace": {"page": "Calculator", "selection": None, "landmarks": []},
        "blocker": _blocker(),
        "transition": None,
        "scene": {"revision": 3, "freshness": "fresh", "truncated": False},
        "landmarks": [],
        "cleanup_liabilities": [],
        "safe_next_reads": [{"command": "find", "reason": "locate target"}],
        "budget": {
            "max_bytes": 16_384,
            "max_items": 64,
            "max_fresh_probes": 0,
            "actual_bytes": 900,
            "truncated": False,
        },
        "limitations": [],
    }


def _find() -> dict[str, Any]:
    return {
        "schema": DEEP_FIND_SCHEMA,
        "status": "visible",
        "scope": "current_window",
        "query": {"name": "num1Button"},
        "searched_windows": [{"platform": "windows", "identity": "hwnd:100"}],
        "matches": [
            {
                "handle": _handle(),
                "state": "visible",
                "ancestor_path": ["Calculator", "Number pad"],
                "rank": 1,
            }
        ],
        "budget": {
            "max_bytes": 32_768,
            "max_results": 50,
            "max_windows": 32,
            "max_provider_reads": 8,
            "max_view_transitions": 0,
            "actual_bytes": 1400,
            "truncated": False,
        },
        "freshness": "fresh",
        "partial": None,
        "refusal": None,
        "next": None,
    }


def _route() -> dict[str, Any]:
    route = {
        "schema": NAVIGATION_ROUTE_SCHEMA,
        "route_id": f"route:{'3' * 64}",
        "goal": {"query": {"name": "num1Button"}, "scope": "workspace"},
        "source": {
            "brief_revision": 3,
            "starting_attachment": {"platform": "wslg", "window_id": "10"},
        },
        "steps": [
            {
                "step_id": "read-inventory",
                "class": "read",
                "platform": "wslg",
                "request": {"command": "windows"},
                "consumes_handles": [],
                "produces_handle": None,
                "postcondition": None,
                "invalidation": ["window_generation"],
            },
            {
                "step_id": "attach-windows",
                "class": "view_transition",
                "platform": "windows",
                "request": {"command": "attach", "hwnd": "100", "observe": False},
                "consumes_handles": [],
                "produces_handle": False,
                "postcondition": {"active_platform": "windows", "hwnd": "100"},
                "invalidation": ["window_identity", "blocker"],
            },
        ],
        "budget": {"max_steps": 2, "max_mutations": 1, "deadline_seconds": 30},
        "final": {"expected_state": "visible", "handle": None},
        "limitations": [],
    }
    projection = {key: value for key, value in route.items() if key != "route_id"}
    route["route_id"] = "route:" + hashlib.sha256(
        canonical_json_bytes(projection)
    ).hexdigest()
    return route


def test_frozen_contract_digest_and_enums() -> None:
    assert navigation_contract_sha256() == EXPECTED_CONTRACT_SHA256
    assert len(NAVIGATION_HARD_ZERO_COUNTERS) == 16
    assert len(set(NAVIGATION_HARD_ZERO_COUNTERS)) == 16
    assert len(NAVIGATION_REFUSAL_CODES) == len(set(NAVIGATION_REFUSAL_CODES))
    assert len(NAVIGATION_PARTIAL_CODES) == len(set(NAVIGATION_PARTIAL_CODES))
    assert NAVIGATION_CONTRACT_MANIFEST["schemas"]["route"] == NAVIGATION_ROUTE_SCHEMA
    assert NAVIGATION_RETENTION[NAVIGATION_ROUTE_SCHEMA]["class"] == "session_bound"


@pytest.mark.parametrize(
    ("schema", "payload"),
    [
        (SEMANTIC_HANDLE_SCHEMA, _handle()),
        (BLOCKER_TRUTH_SCHEMA, _blocker()),
        (NAVIGATION_BRIEF_SCHEMA, _brief()),
        (DEEP_FIND_SCHEMA, _find()),
        (NAVIGATION_ROUTE_SCHEMA, _route()),
    ],
)
def test_valid_navigation_payloads(schema: str, payload: dict[str, Any]) -> None:
    assert validate_navigation_payload(schema, payload) == payload


def test_brief_request_extension_is_additive_and_bounded() -> None:
    legacy: dict[str, Any] = {"acts": 5}
    assert validate_navigation_request("brief", legacy) == legacy
    request: dict[str, Any] = {
        "acts": 5,
        "navigation": {
            "fresh": True,
            "since_revision": 4,
            "max_bytes": 4096,
            "max_items": 20,
            "max_fresh_probes": 2,
            "deadline_ms": 1000,
        },
    }
    assert validate_navigation_request("brief", request) == request
    request["navigation"]["max_bytes"] = 16_385
    with pytest.raises(NavigationContractError):
        validate_navigation_request("brief", request)


def test_deep_find_defaults_read_only_and_requires_one_address() -> None:
    request: dict[str, Any] = {
        "query": {"role": "button"},
        "scope": "workspace",
        "fresh": True,
        "return_handle": True,
        "realization": {
            "enabled": False,
            "mechanisms": [],
            "max_view_transitions": 0,
        },
        "budget": {"max_bytes": 4096, "max_view_transitions": 0},
    }
    assert validate_navigation_request("find", request) == request
    invalid = copy.deepcopy(request)
    invalid["handle"] = _handle()
    with pytest.raises(NavigationContractError, match="exactly one"):
        validate_navigation_request("find", invalid)
    with pytest.raises(NavigationContractError, match="unknown fields"):
        validate_navigation_request(
            "find",
            {
                "goal": {"name": "Run"},
                "scope": "current_window",
            },
        )


def test_deep_find_blocker_recovery_accepts_removed_control_expectation() -> None:
    payload = _find()
    payload["next"] = {
        "command": "act",
        "arguments": {
            "action": {
                "type": "click",
                "query": {"name": "Keep result set", "role": "button"},
            },
            "expect": {
                "control_removed": "Discard result set confirmation",
            },
        },
        "reason": "Resolve the active blocker.",
    }

    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload

    invalid = copy.deepcopy(payload)
    invalid["next"]["arguments"]["expect"]["text_added"] = "unexpected"
    with pytest.raises(NavigationContractError, match="unknown fields"):
        validate_navigation_payload(DEEP_FIND_SCHEMA, invalid)


def test_disabled_realization_cannot_hide_a_transition() -> None:
    request: dict[str, Any] = {
        "query": {"name": "/firewall"},
        "realization": {
            "enabled": False,
            "mechanisms": ["scroll"],
            "max_view_transitions": 1,
        },
    }
    with pytest.raises(NavigationContractError, match="disabled realization"):
        validate_navigation_request("find", request)


def test_absent_rejects_partial_search_closure() -> None:
    payload = _find()
    payload["status"] = "absent"
    payload["matches"] = []
    payload["partial"] = "provider_read_limit_reached"
    with pytest.raises(NavigationContractError, match="complete"):
        validate_navigation_payload(DEEP_FIND_SCHEMA, payload)


def test_read_only_route_request_allows_zero_mutations() -> None:
    request: dict[str, Any] = {
        "goal": {"name": "num1Button"},
        "scope": "workspace",
        "source_brief_revision": None,
        "budget": {
            "max_bytes": 4096,
            "max_steps": 4,
            "max_mutations": 0,
            "deadline_seconds": 30.0,
        },
    }
    assert validate_navigation_request("navigation_route", request) == request


def test_route_rejects_recursive_command_and_unverified_transition() -> None:
    recursive = _route()
    recursive["steps"][0]["request"] = {"command": "navigation_route"}
    with pytest.raises(NavigationContractError):
        validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, recursive)

    unverified = _route()
    unverified["steps"][1]["postcondition"] = None
    with pytest.raises(NavigationContractError) as exc_info:
        validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, unverified)
    assert exc_info.value.code == "postcondition_required"


def test_handle_remains_non_coordinate_authority() -> None:
    handle = _handle()
    handle["authority"]["window"]["x"] = 10
    with pytest.raises(NavigationContractError, match="unknown fields"):
        validate_navigation_payload(SEMANTIC_HANDLE_SCHEMA, handle)
