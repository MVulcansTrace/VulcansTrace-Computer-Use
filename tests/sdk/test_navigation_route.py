from __future__ import annotations

import copy

import pytest

from src.sdk.mission import MissionManifestValidator
from src.sdk.navigation_contract import (
    NAVIGATION_ROUTE_SCHEMA,
    NavigationContractError,
    validate_navigation_payload,
)
from src.platform import authority
from src.sdk.navigation_route import (
    NavigationRouteRefusal,
    route_digest,
    propose_navigation_route,
    verify_route_digest,
)
from tests.sdk.test_navigation_contract import _brief, _find


def _budget(**overrides):
    return {
        "max_bytes": 32_768,
        "max_steps": 8,
        "max_mutations": 4,
        "deadline_seconds": 30.0,
        **overrides,
    }


def test_visible_route_is_deterministic_self_measured_and_digest_bound() -> None:
    brief = _brief()
    found = _find()
    found["scope"] = "current_window"

    first = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(),
        brief=brief,
        find_result=found,
        inventory={"windows": []},
    )
    second = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(),
        brief=brief,
        find_result=found,
        inventory={"windows": []},
    )

    assert first == second
    assert first["schema"] == NAVIGATION_ROUTE_SCHEMA
    assert first["steps"][0]["request"]["command"] == "find"
    assert first["steps"][0]["consumes_handles"] == [
        found["matches"][0]["handle"]["handle_id"]
    ]
    assert first["final"]["handle"] == found["matches"][0]["handle"]
    assert first["budget"]["actual_bytes"] <= first["budget"]["max_bytes"]
    verify_route_digest(first)

    tampered = copy.deepcopy(first)
    tampered["source"]["explanations"][0]["why"] = "trust stale state"
    with pytest.raises(NavigationContractError) as exc_info:
        validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, tampered)
    assert exc_info.value.code == "route_invalidated"



def test_single_lane_route_in_federated_session_stays_direct() -> None:
    brief = _brief()
    brief["router"] = {
        "kind": "federated",
        "source": {"protocol": 11},
        "protocol": 11,
        "active_platform": "windows",
    }
    found = _find()
    found["scope"] = "current_window"

    route = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(),
        brief=brief,
        find_result=found,
        inventory={"windows": []},
        federated=True,
    )

    execution = route["source"]["execution"]
    assert execution["runner"] is None
    assert execution["compatible"] is False
    assert execution["direct_steps"] is True and "caller_mode" not in execution
    assert route["steps"][0]["request"]["command"] == "find"


def test_route_source_revision_and_budget_drift_refuse() -> None:
    brief = _brief()
    found = _find()
    found["scope"] = "current_window"

    with pytest.raises(NavigationRouteRefusal) as revision:
        propose_navigation_route(
            goal={"name": "num1Button"},
            scope="current_window",
            source_brief_revision=2,
            budget=_budget(),
            brief=brief,
            find_result=found,
        )
    assert revision.value.code == "route_invalidated"

    with pytest.raises(NavigationRouteRefusal) as context:
        propose_navigation_route(
            goal={"name": "num1Button"},
            scope="current_window",
            source_brief_revision=3,
            budget=_budget(max_bytes=128),
            brief=brief,
            find_result=found,
        )
    assert context.value.code == "context_budget_exceeded"


def test_filter_required_route_never_invents_type_or_action() -> None:
    brief = _brief()
    found = _find()
    found.update(
        {
            "status": "filter_required",
            "scope": "current_window",
            "query": {"name": "/firewall", "role": "button"},
            "matches": [],
            "partial": "filter_required",
        }
    )

    route = propose_navigation_route(
        goal={"name": "/firewall", "role": "button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(),
        brief=brief,
        find_result=found,
    )

    assert route["steps"] == []
    assert route["final"]["expected_state"] == "filter_required"
    assert route["limitations"] == [
        {
            "code": "route_unsupported_step",
            "reason": "filter typing is outside the frozen route command boundary",
        }
    ]


def test_route_conditional_mission_next_requires_task_manifest() -> None:
    brief = _brief()
    brief["router"] = {
        "kind": "federated",
        "source": {"protocol": 11},
        "protocol": 11,
        "active_platform": None,
        "workflow_gate": {
            "requires_cross_platform_combination": True,
            "next": {"command": "mission_validate"},
        },
    }
    found = _find()
    found.update(
        {
            "status": "absent",
            "scope": "workspace",
            "matches": [],
        }
    )
    found["query"] = {"name": "export bundle"}

    route = propose_navigation_route(
        goal={"name": "export bundle"},
        scope="workspace",
        source_brief_revision=3,
        budget=_budget(),
        brief=brief,
        find_result=found,
        inventory={"windows": []},
        federated=True,
    )

    assert route["steps"] == []
    conditional_next = route["source"]["execution"]["conditional_next"]
    assert conditional_next["command"] == "mission_validate"
    assert "request" not in conditional_next
    assert conditional_next["manifest_contract"] == {
        "schema": "vtcu.cross_os_mission_manifest/1",
        "source": "the task's exact ordered cross-platform workflow",
        "requires": [
            "one shared bounded budget",
            "ordered Windows and WSLg steps",
            "response postconditions for every submitted type step",
            "typed exports before downstream consumers",
            "owned cleanup and return to the starting lane",
        ],
    }
    assert conditional_next["disallowed_detours"] == [
        "find",
        "navigation_route",
        "manual_mutation",
    ]
    assert conditional_next["manual_mutation_fallback"] == (
        "forbidden_when_required"
    )
    assert "actually combines both Windows and WSLg" in (
        conditional_next["when"]
    )
    assert "construct" in conditional_next["reason"].casefold()
    assert "route has no steps" in conditional_next["reason"]


def test_cross_platform_route_serializes_existing_w7_mission_and_cleanup() -> None:
    brief = _brief()
    brief["router"] = {
        "kind": "federated",
        "source": {"protocol": 11},
        "protocol": 11,
        "active_platform": "wslg",
    }
    brief["workspace"]["active_platform"] = "wslg"
    brief["workspace"]["attachment"] = {
        "platform": "wslg",
        "identity": {"window_id": "10"},
        "title": "Fixture",
        "focused": True,
        "present": True,
        "modal": False,
        "owner": None,
    }
    found = _find()
    found["status"] = "other_window"
    found["scope"] = "workspace"
    found["matches"][0]["state"] = "other_window"
    handle = found["matches"][0]["handle"]
    handle["authority"]["platform"] = "windows"
    handle["authority"]["attachment"] = {
        "platform": "windows",
        "identity": {"hwnd": "100"},
    }
    handle["authority"]["window"] = {"identity": "100", "generation": 1}
    # Re-mint after changing bound authority.
    from src.sdk.navigation_contract import canonical_json_bytes
    import hashlib

    handle["handle_id"] = "handle:" + hashlib.sha256(
        canonical_json_bytes(
            {key: value for key, value in handle.items() if key != "handle_id"}
        )
    ).hexdigest()
    found["searched_windows"] = [
        {
            "platform": "windows",
            "identity": "100",
            "generation": 1,
            "current": False,
            "provider_revision": "provider:one",
            "provider_reads": 1,
            "freshness": "fresh",
            "complete": True,
            "status": "searched",
            "match_count": 1,
            "realization": None,
        }
    ]
    inventory = {
        "windows": [
            {
                "platform": "wslg",
                "window_id": "10",
                "attach": {"platform": "wslg", "window_id": "10"},
            },
            {
                "platform": "windows",
                "hwnd": "100",
                "attach": {"platform": "windows", "hwnd": "100"},
            },
        ]
    }

    route = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="workspace",
        source_brief_revision=3,
        budget=_budget(max_mutations=2),
        brief=brief,
        find_result=found,
        inventory=inventory,
        federated=True,
    )

    assert [step["step_id"] for step in route["steps"]] == [
        "verify-target-window",
        "attach-target-window",
        "find-target-after-attach",
        "return-starting-attachment",
    ]
    execution = route["source"]["execution"]
    assert execution["runner"] == "mission"
    # Its return to the starting lane is mission cleanup: the steps are no
    # substitute for the runner.
    assert execution["direct_steps"] is False
    for step in route["steps"]:
        if step["request"]["command"] == "attach":
            # The router admits an attach only with its platform namespace.
            assert step["request"]["platform"] == step["platform"]
    manifest = execution["run_request"]["manifest"]
    assert [step["step_id"] for step in manifest["cleanup"]] == [
        "return-starting-attachment"
    ]
    # mission_run takes no mode: the caller's goes inside each effectful
    # manifest request, in both the validated and the run manifest.
    effectful = [
        [key, "manifest", phase, index, "request"]
        for key in ("validate_request", "run_request")
        for phase in ("steps", "cleanup")
        for index, item in enumerate(execution[key]["manifest"][phase])
        if authority.requires_mode(item["request"]["command"], item["request"])
    ]
    assert effectful and execution["caller_mode"] == effectful
    validator = MissionManifestValidator(
        child_commands={"attach", "find", "observe", "act", "brief"},
        federation_commands=set(),
    )
    validation = validator.validate(manifest)
    assert validation.valid is True
    assert validation.report["mutations"] == 2


def test_collapsed_route_requires_mutation_budget_and_maps_to_perform() -> None:
    brief = _brief()
    found = _find()
    found["scope"] = "current_window"
    found["status"] = "collapsed"
    found["matches"][0]["state"] = "collapsed"

    with pytest.raises(NavigationRouteRefusal) as exhausted:
        propose_navigation_route(
            goal={"name": "num1Button"},
            scope="current_window",
            source_brief_revision=3,
            budget=_budget(max_mutations=0),
            brief=brief,
            find_result=found,
        )
    assert exhausted.value.code == "mutation_budget_exhausted"

    route = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(max_mutations=1),
        brief=brief,
        find_result=found,
    )
    execution = route["source"]["execution"]
    assert execution["runner"] == "perform"
    assert execution["request"]["plan"]["steps"][0]["action"]["handle"]
    assert execution["caller_mode"] == [["request"]] and execution["direct_steps"] is True


def test_a_projection_is_sealed_only_within_the_routes_own_byte_budget() -> None:
    """A serving projection is sealed by the producer's rule over its own
    bytes, bounded by the route's declared max_bytes: one that shrinks is
    sealed and names its source route; one that would outgrow the budget is
    refused, as the producer refuses an oversized route."""
    from src.sdk.navigation_route import seal_route_projection

    found = _find()
    found["scope"] = "current_window"

    def propose(max_bytes: int) -> dict:
        return propose_navigation_route(
            goal={"name": "num1Button"},
            scope="current_window",
            source_brief_revision=3,
            budget=_budget(max_bytes=max_bytes),
            brief=_brief(),
            find_result=found,
            inventory={"windows": []},
        )

    tight = propose(propose(32_768)["budget"]["actual_bytes"])
    shrunk = copy.deepcopy(tight)
    # Net smaller even with the `projected_from` the seal adds.
    shrunk["source"]["execution"].update(reason="r", certainty="c")
    sealed = seal_route_projection(tight, shrunk)
    validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, sealed)
    verify_route_digest(sealed)
    assert sealed["source"]["execution"]["projected_from"] == tight["route_id"]

    grown = copy.deepcopy(tight)
    grown["source"]["execution"]["certainty"] += " and then some more words"
    with pytest.raises(NavigationRouteRefusal) as refused:
        seal_route_projection(tight, grown)
    assert refused.value.code == "context_budget_exceeded"


def test_route_validator_rejects_coordinate_bearing_handle_action() -> None:
    brief = _brief()
    found = _find()
    found["scope"] = "current_window"
    found["status"] = "collapsed"
    found["matches"][0]["state"] = "collapsed"
    route = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(max_mutations=1),
        brief=brief,
        find_result=found,
    )
    route["steps"][0]["request"]["action"]["coords"] = [10, 20]
    route["route_id"] = route_digest(route)

    with pytest.raises(NavigationContractError, match="alternate locators"):
        validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, route)


def test_visible_target_without_handle_authority_routes_by_query() -> None:
    """Native Wayland attachments issue no opaque handles; find says so and
    names the query route. The route must say the same, not file a visible
    target under target_inconclusive with zero steps (nautilus-arrival
    probe 2, call 9)."""
    found = _find()
    found["scope"] = "current_window"
    found["matches"][0]["handle"] = None
    found["matches"][0]["handle_unavailable"] = {
        "reason": "handle_authority_unavailable",
        "address_with": "query",
        "query": {"name": "num1Button"},
    }

    route = propose_navigation_route(
        goal={"name": "num1Button"},
        scope="current_window",
        source_brief_revision=3,
        budget=_budget(),
        brief=_brief(),
        find_result=found,
        inventory={"windows": []},
    )

    step = route["steps"][0]
    assert step["request"]["command"] == "find"
    assert step["request"]["query"] == {"name": "num1Button"}
    assert "handle" not in step["request"]
    assert step["consumes_handles"] == []
    assert step["postcondition"] == {"all": [{"path": ["status"], "equals": "visible"}]}
    assert route["final"]["expected_state"] == "visible"
    assert [row["code"] for row in route["limitations"]] == ["handle_unavailable"]
    assert "target_inconclusive" not in {row["code"] for row in route["limitations"]}
    validate_navigation_payload(NAVIGATION_ROUTE_SCHEMA, route)
    verify_route_digest(route)
