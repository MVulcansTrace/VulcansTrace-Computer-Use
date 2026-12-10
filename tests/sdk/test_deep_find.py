"""Deep-find state, budget, and federation contracts."""
from __future__ import annotations

from typing import Any

import pytest

from src.scene import build_scene_graph

from src.sdk.deep_find import (
    DeepFindRefusal,
    FindBudget,
    RealizationPolicy,
    classify_node_state,
    finalize_payload,
    make_payload,
    merge_payloads,
    registered_node_state,
    registered_population,
    registered_unrealized_state,
    search_scene,
)
from src.sdk.navigation_contract import (
    DEEP_FIND_SCHEMA,
    NavigationContractError,
    canonical_json_bytes,
    validate_navigation_payload,
)
from src.sdk.navigation_target import (
    mint_semantic_handle,
    provider_snapshot_identity,
)


def _scene(*, state: dict[str, Any] | None = None, collision: bool = False) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {
        "tree:root": {
            "id": "tree:root",
            "name": "Agent",
            "role": "panel",
            "sources": ["tree"],
            "parent_id": None,
            "state": {"visible": True, "offscreen": False},
        },
        "tree:run": {
            "id": "tree:run",
            "name": "Run",
            "role": "button",
            "automation_id": "RunButton",
            "sources": ["tree"],
            "parent_id": "tree:root",
            "state": state or {"visible": True, "offscreen": False},
            "actionable": True,
        },
    }
    if collision:
        nodes["tree:run-two"] = {
            **nodes["tree:run"],
            "id": "tree:run-two",
            "automation_id": "RunButtonTwo",
        }
    return {"source": "provider", "nodes": nodes}


def _authority(scene: dict[str, Any], node_id: str) -> dict[str, Any]:
    return {
        "platform": "wslg",
        "router_source": "router:sha256:" + "1" * 64,
        "child_protocol": 11,
        "serving_runtime_sha256": "2" * 64,
        "session_generation": "run-1",
        "watcher_generation": 1,
        "window": {"identity": "101", "generation": 1},
        "attachment": {"platform": "wslg", "identity": {"window_id": "101"}},
        "scene_revision": 7,
        "provider_snapshot": provider_snapshot_identity(
            scene,
            node_id,
            scene["nodes"][node_id],
        ),
    }


def _mint(scene: dict[str, Any], query: dict[str, Any], node_id: str) -> dict[str, Any]:
    return mint_semantic_handle(
        authority=_authority(scene, node_id),
        query=query,
        scene=scene,
        node_id=node_id,
        node=scene["nodes"][node_id],
        ancestor_labels=["Agent"],
        freshness="fresh",
    )


def _window() -> dict[str, Any]:
    return {
        "platform": "wslg",
        "identity": "101",
        "generation": 1,
        "current": True,
        "provider_revision": "provider-scene:sha256:" + "3" * 64,
        "freshness": "fresh",
        "complete": True,
        "status": "searched",
        "match_count": 1,
        "realization": None,
    }


def test_budget_and_realization_are_bounded_before_dispatch() -> None:
    budget = FindBudget.parse({"max_results": 3, "max_view_transitions": 2})
    policy = RealizationPolicy.parse(
        {
            "enabled": True,
            "mechanisms": ["provider_native"],
            "max_view_transitions": 2,
        },
        budget=budget,
    )
    assert budget.max_results == 3
    assert policy.max_view_transitions == 2

    with pytest.raises(DeepFindRefusal) as raised:
        RealizationPolicy.parse(
            {
                "enabled": True,
                "mechanisms": ["scroll"],
                "max_view_transitions": 3,
            },
            budget=budget,
        )
    assert raised.value.code == "invalid_budget"


@pytest.mark.parametrize(
    ("state", "blocked", "other_window", "expected"),
    [
        ({"visible": True, "offscreen": False}, False, False, "visible"),
        ({"visible": True, "offscreen": True}, False, False, "off_viewport"),
        ({"visible": False, "offscreen": True, "hidden": True}, False, False, "hidden"),
        ({"virtualized": True, "offscreen": True}, False, False, "virtualized"),
        ({"collapsed": True, "offscreen": False}, False, False, "collapsed"),
        ({"visible": True, "offscreen": False}, True, False, "blocked"),
        ({"visible": True, "offscreen": False}, False, True, "other_window"),
    ],
)
def test_result_states_remain_distinct(
    state: dict[str, Any],
    blocked: bool,
    other_window: bool,
    expected: str,
) -> None:
    node = _scene(state=state)["nodes"]["tree:run"]
    assert classify_node_state(node, blocked=blocked, other_window=other_window) == expected


@pytest.mark.parametrize("captured", [False, True])
def test_search_retains_offscreen_truth_beyond_window_bounds(captured: bool) -> None:
    """Fresh provider reads and captured scenes agree before and after scrolling."""
    target = {
        "name": "Open order", "role": "button", "bbox": [126, 900, 500, 934],
        "states": ["visible", "showing", "enabled"],
    }
    tree = [{
        "name": "Queue", "role": "window", "bbox": [100, 200, 660, 620],
        "children": [{
            "name": "Orders", "role": "pane", "raw_role": "scroll pane",
            "bbox": [124, 252, 636, 472], "children": [target],
        }],
    }]
    window = {"geometry": {"x": 100, "y": 200, "width": 560, "height": 420}}
    capture = (
        {"frame_origin": {"x": 100, "y": 200}, "screenshot_size": {"width": 560, "height": 420}}
        if captured else {}
    )
    for bounds, expected in [([126, 900, 500, 934], "off_viewport"),
                             ([126, 300, 500, 334], "visible")]:
        target["bbox"] = bounds
        scene = build_scene_graph(tree, [], window=window, **capture)
        result = search_scene(
            scene=scene, query={"name": "Open order", "role": "button"},
            mint_handle=lambda *_: None, return_handle=False,
            blocked=False, other_window=False,
        )
        assert [row["state"] for row in result["matches"]] == [expected]


def test_a_control_shown_nowhere_is_found_hidden_and_shown_last() -> None:
    """KCalc's display (Qt 6.10.2) lists an edit shown nowhere - enabled,
    focusable and read-only, with a 0x0 box - before the edit on screen.
    ``find`` returns it ``hidden``, never ``off_viewport``, which offers a
    scroll that cannot reveal it, after the edit on screen; beside an edit a
    scroll can reach, it is the one the two-match cap withholds."""
    hidden = {"name": "", "role": "edit", "visible": False,
              "states": ["enabled", "focusable", "multi_line", "sensitive", "read_only"],
              "bbox": {"left": 0, "top": 0, "width": 0, "height": 0}}
    shown = {"name": "", "role": "edit", "bbox": [126, 300, 500, 334],
             "states": ["focusable", "editable", "visible", "showing"]}
    scrolled = {"name": "Log", "role": "pane", "raw_role": "scroll pane", "bbox": [124, 252, 636, 472],
                "children": [{"name": "", "role": "edit", "bbox": [126, 900, 500, 934],
                              "states": ["focusable", "editable", "visible", "showing"]}]}

    def found(children: list[dict[str, Any]]) -> dict[str, Any]:
        tree = [{"name": "KCalc", "role": "window", "bbox": [100, 200, 660, 620], "children": children}]
        scene = build_scene_graph(tree, [], window={"geometry": {"x": 100, "y": 200, "width": 560, "height": 420}})
        result = search_scene(
            scene=scene, query={"role": "edit"}, mint_handle=lambda *_: None, return_handle=False,
            blocked=False, other_window=False,
        )
        budget = FindBudget.parse({})
        payload = finalize_payload(make_payload(
            query={"role": "edit"}, scope="current_window", status="ambiguous", searched_windows=[],
            matches=result["matches"], budget=budget, freshness="fresh",
        ), budget=budget)
        validate_navigation_payload(DEEP_FIND_SCHEMA, payload)
        return payload

    assert [row["state"] for row in found([hidden, shown])["matches"]] == ["visible", "hidden"]
    payload = found([hidden, scrolled, shown])
    assert [row["state"] for row in payload["matches"]] == ["visible", "off_viewport"]
    assert payload["matches_total"] == 3


def test_ambiguous_scene_returns_disambiguated_generation_bound_handles() -> None:
    scene = _scene(collision=True)
    result = search_scene(
        scene=scene,
        query={"name": "Run", "role": "button"},
        mint_handle=lambda query, node_id: _mint(scene, query, node_id),
        return_handle=True,
        blocked=False,
        other_window=False,
    )
    assert result["resolution_status"] == "ambiguous"
    assert len(result["matches"]) == 2
    assert all(row["state"] == "visible" for row in result["matches"])
    assert len({row["handle"]["handle_id"] for row in result["matches"]}) == 2
    # The row's index is the query.index that selects it alone.
    assert [row["index"] for row in result["matches"]] == [0, 1]
    assert [row["handle"]["query"]["index"] for row in result["matches"]] == [0, 1]


def test_exact_winner_does_not_hide_weaker_matches_from_a_search() -> None:
    """`find name=WO-731` answered only the search entry whose
    value was exactly WO-731 and reported the search complete, while the
    result row containing WO-731 was in the same scene. A search lists
    the weaker hits after the exact winner, each selectable by index; an
    explicit index still narrows to one."""
    scene = _scene()
    scene["nodes"]["tree:entry"] = {
        "id": "tree:entry", "name": "Clear Entry", "role": "edit", "text": "WO-731",
        "sources": ["tree"], "bbox": {"left": 0, "top": 0, "width": 100, "height": 20},
        "state": {"visible": True}, "actionable": True, "parent_id": "tree:root",
    }
    scene["nodes"]["tree:row"] = {
        "id": "tree:row", "name": "order WO-731 Status: approved Verification: ad32f1c4c70b",
        "role": "text", "sources": ["tree"],
        "bbox": {"left": 0, "top": 40, "width": 300, "height": 20},
        "state": {"visible": True}, "actionable": False, "parent_id": "tree:root",
    }
    kwargs = dict(mint_handle=lambda query, node_id: _mint(scene, query, node_id),
                  return_handle=True, blocked=False, other_window=False)

    result = search_scene(scene=scene, query={"name": "WO-731"}, **kwargs)
    assert result["resolution_status"] == "resolved"
    assert [row["node_id"] for row in result["internal"]] == ["tree:entry", "tree:row"]
    assert [row["index"] for row in result["matches"]] == [0, 1]
    assert [row.get("outranked") for row in result["matches"]] == [None, True]
    assert result["internal"][1]["query"] == {"name": "WO-731", "index": 1}

    narrowed = search_scene(scene=scene, query={"name": "WO-731", "index": 1}, **kwargs)
    assert [row["node_id"] for row in narrowed["internal"]] == ["tree:row"]


def test_natural_target_phrase_returns_exact_observed_selector() -> None:
    scene = _scene()
    scene["nodes"]["tree:run"]["name"] = "Commands — command help"

    result = search_scene(
        scene=scene,
        query={"name": "Agent command help"},
        mint_handle=lambda query, node_id: _mint(scene, query, node_id),
        return_handle=True,
        blocked=False,
        other_window=False,
    )

    assert result["resolution_status"] == "resolved"
    assert result["internal"] == [
        {
            "node_id": "tree:run",
            "query": {
                "name": "Commands — command help",
                "role": "button",
            },
            "state": "visible",
            "handle": result["matches"][0]["handle"],
        }
    ]
    assert result["matches"][0]["handle"]["query"] == {
        "name": "Commands — command help",
        "role": "button",
    }


def test_match_carries_observed_identity_without_a_handle() -> None:
    """A partial-name query hit one control whose name lived
    only inside the withheld handle, so two agents reported a unique target
    they could not see. The match row names what it matched on its own."""
    scene = _scene()
    scene["nodes"]["tree:run"]["name"] = "Findings help"

    result = search_scene(
        scene=scene,
        query={"name": "help", "role": "button"},
        mint_handle=lambda query, node_id: _mint(scene, query, node_id),
        return_handle=False,
        blocked=False,
        other_window=True,
    )

    assert len(result["matches"]) == 1
    assert result["matches"][0]["handle"] is None
    assert result["matches"][0]["state"] == "other_window"
    assert result["matches"][0]["observed"] == {
        "name": "Findings help", "role": "button", "automation_id": "RunButton",
    }
    payload = make_payload(
        query={"name": "help", "role": "button"},
        scope="workspace",
        status="other_window",
        searched_windows=[],
        matches=result["matches"],
        budget=FindBudget.parse({}),
        freshness="fresh",
    )
    validate_navigation_payload(DEEP_FIND_SCHEMA, payload)


def test_natural_target_phrase_does_not_match_one_token_labels() -> None:
    scene = _scene()

    result = search_scene(
        scene=scene,
        query={"name": "Agent run command"},
        mint_handle=lambda query, node_id: _mint(scene, query, node_id),
        return_handle=True,
        blocked=False,
        other_window=False,
    )

    assert result["resolution_status"] == "no_match"
    assert result["matches"] == []


def test_natural_target_phrase_refuses_a_label_that_covers_little_of_the_query() -> None:
    """A short label is a token subset of any long line that quotes it, so the
    matcher promoted a 2-token `Step 196:` find bar to `resolved` for an
    11-token document line and the payload published `query_outcome: visible`
    with `verified: true` - a positive assertion about the QUERY - over a line
    nothing had read - the matcher floor is why deep-scroll-modal's own
    premise proof was withdrawn.

    `Agent command help` -> `Commands - command help` above is the looser
    direction this matcher exists for and still resolves. The floor separates
    the two by how much of the query's content the label carries: 2 of 3 there
    against 2 of 7 here.
    """
    scene = _scene()
    scene["nodes"]["tree:run"]["name"] = "Step 196:"
    scene["nodes"]["tree:run"]["role"] = "edit"

    result = search_scene(
        scene=scene,
        query={
            "name": "Step 196: escalate to the on-call engineer after 15 minutes.",
            "role": "edit",
        },
        mint_handle=lambda query, node_id: _mint(scene, query, node_id),
        return_handle=True,
        blocked=False,
        other_window=False,
    )

    assert result["resolution_status"] == "no_match"
    assert result["matches"] == []


def test_registered_filter_state_does_not_turn_unknown_target_into_false_absence() -> None:
    scene = {
        "nodes": {
            "tree:palette": {
                "id": "tree:palette",
                "name": "Agent command palette results",
                "role": "list",
                "sources": ["tree"],
                "state": {"visible": True, "offscreen": False},
                "actionable": False,
                "parent_id": None,
            },
            "tree:filter": {
                "id": "tree:filter",
                "name": "Search Agent commands",
                "role": "edit",
                "sources": ["tree"],
                "state": {"visible": True, "offscreen": False},
                "actionable": True,
                "parent_id": None,
            },
        }
    }
    known = registered_unrealized_state(
        scene,
        {"name": "/firewall", "role": "button"},
    )
    unknown = registered_unrealized_state(
        scene,
        {"name": "W8 DEFINITELY ABSENT", "role": "button"},
    )
    assert known == {
        "state": "filter_required",
        "partial": "filter_required",
        "registration": "vulcanstrace.agent_command_help/1",
        "population": {
            "state": "virtualized",
            "registration": "vulcanstrace.agent_command_help/1",
            "query": {
                "name": "Agent command palette results",
                "role": "list",
            },
        },
        "filter_query": {"name": "Search Agent commands", "role": "edit"},
        "next": {
            "command": "type",
            "arguments": {
                "query": {
                    "name": "Search Agent commands",
                    "role": "edit",
                },
                "text": "FIREWALL",
                "verify": True,
                "observe": True,
            },
            "then": {
                "command": "find",
                "arguments": {
                    "query": {
                        "name": "/firewall",
                        "role": "button",
                    },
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
    assert unknown is None


def test_payload_enforces_result_and_byte_budgets_with_typed_partial() -> None:
    scene = _scene()
    handle = _mint(scene, {"name": "Run", "role": "button"}, "tree:run")
    budget = FindBudget.parse({"max_results": 1, "max_bytes": 4_096})
    payload = make_payload(
        status="ambiguous",
        scope="current_window",
        query={"name": "Run", "role": "button"},
        searched_windows=[_window()],
        matches=[
            {"handle": handle, "state": "visible", "ancestor_path": ["Agent"], "rank": 1},
            {"handle": handle, "state": "visible", "ancestor_path": ["Agent"], "rank": 2},
        ],
        budget=budget,
        freshness="fresh",
    )
    assert payload["schema"] == DEEP_FIND_SCHEMA
    assert payload["status"] == "inconclusive"
    assert payload["partial"] == "result_limit_reached"
    assert payload["budget"]["truncated"] is True
    assert payload["budget"]["actual_bytes"] == len(canonical_json_bytes(payload))
    assert payload["budget"]["actual_bytes"] <= budget.max_bytes
    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload


def test_ambiguous_payload_projects_two_handles_with_typed_omission() -> None:
    scene = _scene()
    handle = _mint(scene, {"name": "Run", "role": "button"}, "tree:run")
    payload = make_payload(
        status="ambiguous",
        scope="current_window",
        query={"role": "button"},
        searched_windows=[_window()],
        matches=[
            {
                "handle": handle,
                "state": "visible",
                "ancestor_path": ["Agent", f"Panel {index}"],
                "rank": index + 1,
                "index": index,
            }
            for index in range(3)
        ],
        budget=FindBudget.parse(None),
        freshness="fresh",
    )

    assert payload["status"] == "ambiguous"
    assert len(payload["matches"]) == 2
    # The cap is not a budget limit and says how many it hid.
    assert payload["partial"] == "ambiguity_cap_reached"
    assert payload["matches_total"] == 3
    # Rank is 1-based, query.index is 0-based; the row says which
    # index it is so the two never get reconciled as "1, 2, then 3".
    assert [row["index"] for row in payload["matches"]] == [0, 1]
    assert [row["rank"] for row in payload["matches"]] == [1, 2]
    assert payload["budget"]["truncated"] is True
    assert payload["budget"]["actual_bytes"] == len(canonical_json_bytes(payload))
    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload


def test_ambiguity_cap_shows_visible_matches_over_unreachable_ones() -> None:
    """The cap keeps the highest-ranked rows, not the collection order.

    Measured on Qt: a role-only ``{"role": "edit"}``
    spent both cap slots on the hidden entries of a closed Search & Replace
    bar and withheld the visible document, because the payload was truncated
    before it was sorted.
    """
    scene = _scene()
    handle = _mint(scene, {"name": "Run", "role": "button"}, "tree:run")
    payload = make_payload(
        status="ambiguous",
        scope="current_window",
        query={"role": "edit"},
        searched_windows=[_window()],
        matches=[
            {
                "handle": handle,
                "state": "off_viewport" if index < 2 else "visible",
                "ancestor_path": ["Agent", f"Panel {index}"],
                "rank": index + 1,
                "index": index,
            }
            for index in range(4)
        ],
        budget=FindBudget.parse(None),
        freshness="fresh",
    )

    assert payload["partial"] == "ambiguity_cap_reached"
    assert payload["matches_total"] == 4
    # The two rows an agent can act on are the visible ones, and they keep
    # their own addressing indexes: the shown set is not a contiguous prefix.
    assert [row["state"] for row in payload["matches"]] == ["visible", "visible"]
    assert [row["index"] for row in payload["matches"]] == [2, 3]
    assert [row["rank"] for row in payload["matches"]] == [1, 2]
    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload


def test_unambiguous_payloads_carry_no_matches_total() -> None:
    scene = _scene()
    handle = _mint(scene, {"name": "Run", "role": "button"}, "tree:run")
    payload = make_payload(
        status="visible",
        scope="current_window",
        query={"name": "Run", "role": "button"},
        searched_windows=[_window()],
        matches=[{"handle": handle, "state": "visible", "ancestor_path": ["Agent"], "rank": 1}],
        budget=FindBudget.parse(None),
        freshness="fresh",
    )
    assert "matches_total" not in payload
    assert payload["partial"] is None
    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload


def test_return_handle_false_is_a_valid_deep_find_projection() -> None:
    budget = FindBudget.parse(None)
    payload = make_payload(
        status="visible",
        scope="current_window",
        query={"name": "Run", "role": "button"},
        searched_windows=[_window()],
        matches=[{"handle": None, "state": "visible", "ancestor_path": ["Agent"], "rank": 1}],
        budget=budget,
        freshness="retained_current",
    )
    assert validate_navigation_payload(DEEP_FIND_SCHEMA, payload) == payload


def test_outranked_rows_do_not_make_an_exact_winner_ambiguous() -> None:
    """The weaker rows a search lists after an exact winner are extra
    information; the query still resolved. The control lane's own premise
    check reads `visible` for a folder name that other rows contain."""
    budget = FindBudget.parse(None)
    query = {"name": "vtcu-papers-navigation-files"}
    payload = make_payload(
        status="visible", scope="current_window", query=query,
        searched_windows=[_window()],
        matches=[
            {"handle": None, "state": "visible", "ancestor_path": ["Agent"], "rank": 1, "index": 0},
            {"handle": None, "state": "visible", "ancestor_path": ["Agent"], "rank": 2, "index": 1, "outranked": True},
        ],
        budget=budget, freshness="fresh",
    )
    merged = merge_payloads(payloads=[payload], scope="current_window", query=query,
                            budget=budget, active_platform="wslg")
    assert merged["status"] == "visible"
    assert [row.get("outranked") for row in merged["matches"]] == [None, True]


def test_workspace_merge_uses_source_window_when_handle_is_unavailable() -> None:
    budget = FindBudget.parse(None)
    query = {"name": "Run", "role": "button"}

    def child(platform: str) -> dict[str, object]:
        return make_payload(
            status="visible",
            scope="active_platform",
            query=query,
            searched_windows=[
                {
                    **_window(),
                    "platform": platform,
                    "identity": "101" if platform == "wslg" else "202",
                }
            ],
            matches=[
                {
                    "handle": None,
                    "state": "visible",
                    "ancestor_path": ["Agent"],
                    "rank": 1,
                }
            ],
            budget=budget,
            freshness="fresh",
        )

    merged = merge_payloads(
        payloads=[child("wslg"), child("windows")],
        scope="workspace",
        query=query,
        budget=budget,
        active_platform="wslg",
    )

    assert merged["status"] == "ambiguous"
    assert merged["partial"] == "multiple_windows_ambiguous"
    assert {row["state"] for row in merged["matches"]} == {
        "visible",
        "other_window",
    }


def test_workspace_merge_carries_the_inherited_ambiguity_cap_count() -> None:
    """A lane that capped its own matches must not produce a merged payload
    the navigation contract rejects.

    Two fresh agents lost every workspace find to
    `payload.partial: ambiguity_cap_reached requires matches_total`
    in live lanes: the merge inherited the lane's cap verdict without its count.
    """
    budget = FindBudget.parse(None)
    query = {"role": "text"}
    capped = make_payload(
        status="ambiguous",
        scope="active_platform",
        query=query,
        searched_windows=[{**_window(), "platform": "wslg", "identity": "101"}],
        matches=[
            {"handle": None, "state": "ambiguous", "ancestor_path": ["Agent"],
             "rank": rank}
            for rank in range(1, 8)
        ],
        budget=budget,
        freshness="fresh",
    )
    assert capped["partial"] == "ambiguity_cap_reached"
    assert capped["matches_total"] == 7

    merged = merge_payloads(
        payloads=[capped], scope="workspace", query=query, budget=budget,
        active_platform="wslg",
    )

    assert merged["partial"] == "ambiguity_cap_reached"
    assert merged["matches_total"] == 7
    validate_navigation_payload(DEEP_FIND_SCHEMA, merged)


def test_workspace_merge_drops_a_cap_claim_nothing_capped() -> None:
    """An inherited cap verdict that the merged rows contradict is dropped,
    rather than reported as a truncation that did not happen."""
    budget = FindBudget.parse(None)
    query = {"role": "text"}
    lane = make_payload(
        status="ambiguous",
        scope="active_platform",
        query=query,
        searched_windows=[{**_window(), "platform": "wslg", "identity": "101"}],
        matches=[
            {"handle": None, "state": "ambiguous", "ancestor_path": ["Agent"],
             "rank": rank}
            for rank in range(1, 3)
        ],
        budget=budget,
        freshness="fresh",
    )
    lane["partial"] = "ambiguity_cap_reached"
    lane.pop("matches_total", None)

    merged = merge_payloads(
        payloads=[lane], scope="workspace", query=query, budget=budget,
        active_platform="wslg",
    )

    assert merged["partial"] != "ambiguity_cap_reached"
    assert "matches_total" not in merged
    validate_navigation_payload(DEEP_FIND_SCHEMA, merged)


def test_workspace_merge_preserves_other_lane_and_ambiguity() -> None:
    scene = _scene()
    wslg_handle = _mint(scene, {"name": "Run", "role": "button"}, "tree:run")
    windows_handle = {
        **wslg_handle,
        "authority": {
            **wslg_handle["authority"],
            "platform": "windows",
            "window": {"identity": "202", "generation": 1},
            "attachment": {"platform": "windows", "identity": {"hwnd": "202"}},
        },
    }
    draft = {key: value for key, value in windows_handle.items() if key != "handle_id"}
    import hashlib

    windows_handle["handle_id"] = "handle:" + hashlib.sha256(canonical_json_bytes(draft)).hexdigest()
    budget = FindBudget.parse(None)
    child = lambda platform, handle: make_payload(
        status="visible",
        scope="active_platform",
        query={"name": "Run", "role": "button"},
        searched_windows=[{**_window(), "platform": platform, "identity": "101" if platform == "wslg" else "202"}],
        matches=[{"handle": handle, "state": "visible", "ancestor_path": ["Agent"], "rank": 1}],
        budget=budget,
        freshness="fresh",
    )
    merged = merge_payloads(
        payloads=[child("wslg", wslg_handle), child("windows", windows_handle)],
        scope="workspace",
        query={"name": "Run", "role": "button"},
        budget=budget,
        active_platform="wslg",
    )
    assert merged["status"] == "ambiguous"
    assert merged["partial"] == "multiple_windows_ambiguous"
    assert {row["state"] for row in merged["matches"]} == {"visible", "other_window"}

def test_workspace_merge_names_each_match_window() -> None:
    """A two-lane ambiguous result listed
    ``Agent`` (subject) and ``Open in Agents Window`` (VS Code) with no way
    to tell which window each match lived in; both agents guessed VS Code.
    Every match now carries ``window: {platform, identity}`` - stamped from
    the child lane when the child (an older companion) did not emit it."""
    scene = _scene()
    wslg_handle = _mint(scene, {"name": "Agent"}, "tree:run")
    budget = FindBudget.parse(None)
    child = lambda platform, identity, handle: make_payload(
        status="visible",
        scope="active_platform",
        query={"name": "Agent"},
        searched_windows=[{**_window(), "platform": platform, "identity": identity}],
        matches=[{"handle": handle, "state": "visible", "ancestor_path": ["Agent"], "rank": 1}],
        budget=budget,
        freshness="fresh",
    )
    merged = merge_payloads(
        payloads=[child("wslg", "101", wslg_handle), child("windows", "132376", None)],
        scope="workspace",
        query={"name": "Agent"},
        budget=budget,
        active_platform="wslg",
    )
    assert merged["status"] == "ambiguous"
    windows = {row["state"]: row["window"] for row in merged["matches"]}
    assert windows["visible"] == {"platform": "wslg", "identity": "101"}
    assert windows["other_window"] == {"platform": "windows", "identity": "132376"}

def test_workspace_merge_ranks_exact_name_match_first() -> None:
    """``find "VulcansTrace"`` across both lanes put the
    subject window (exact name) at rank 7 of 9 under six VS Code
    ``VulcansTrace-Computer-Use ...`` substring matches. An exact observed
    name outranks substring matches whatever lane it lives in."""
    budget = FindBudget.parse(None)
    row = lambda name, rank: {
        "handle": None,
        "state": "other_window",
        "ancestor_path": ["Desktop"],
        "rank": rank,
        "observed": {"name": name, "role": "window", "automation_id": ""},
    }
    windows_lane = make_payload(
        status="ambiguous",
        scope="active_platform",
        query={"name": "VulcansTrace"},
        searched_windows=[{**_window(), "platform": "windows", "identity": "132376"}],
        matches=[row(f"VulcansTrace-Computer-Use - Visual Studio Code {i}", i + 1) for i in range(6)],
        budget=budget,
        freshness="fresh",
    )
    wslg_lane = make_payload(
        status="visible",
        scope="active_platform",
        query={"name": "VulcansTrace"},
        searched_windows=[_window()],
        matches=[{**row("VulcansTrace", 1), "state": "visible"}],
        budget=budget,
        freshness="fresh",
    )
    merged = merge_payloads(
        payloads=[windows_lane, wslg_lane],
        scope="workspace",
        query={"name": "VulcansTrace"},
        budget=budget,
        active_platform="wslg",
    )
    assert merged["matches"][0]["observed"]["name"] == "VulcansTrace"
    assert merged["matches"][0]["rank"] == 1




def test_registered_fixture_collapse_requires_exact_subject_and_hidden_content() -> None:
    expander = {
        "id": "tree:advanced",
        "name": "Fixture advanced controls",
        "role": "button",
        "actions": ["activate"],
        "sources": ["tree"],
        "state": {"visible": True, "offscreen": False},
        "parent_id": "tree:window",
    }
    scene = {
        "nodes": {
            "tree:window": {
                "id": "tree:window",
                "name": "VulcansTrace Fixture",
                "role": "window",
                "sources": ["tree"],
                "state": {"visible": True, "offscreen": False},
                "parent_id": None,
            },
            "tree:advanced": expander,
        }
    }
    query = {"name": "Fixture advanced controls"}
    assert registered_node_state(scene, query, expander) == "collapsed"

    scene["nodes"]["tree:window"]["name"] = "Unregistered Fixture"
    assert registered_node_state(scene, query, expander) is None

    scene["nodes"]["tree:window"]["name"] = "VulcansTrace Fixture"
    scene["nodes"]["tree:content"] = {
        "id": "tree:content",
        "name": "Advanced fixture content",
        "role": "text",
        "sources": ["tree"],
        "state": {"visible": True, "offscreen": False},
        "parent_id": "tree:advanced",
    }
    assert registered_node_state(scene, query, expander) is None


# --- absent is not silent -------------------------------------------


def _palette_scene() -> dict[str, Any]:
    """The round-12/14 RG3 scene: palette entry point, close button, filter box."""
    scene = _scene()
    button = scene["nodes"]["tree:run"]
    scene["nodes"] = {
        "tree:root": scene["nodes"]["tree:root"],
        "tree:palette": {**button, "id": "tree:palette", "name": "Commands \u2014 command help", "automation_id": ""},
        "tree:close": {**button, "id": "tree:close", "name": "Close Agent command palette", "automation_id": ""},
        "tree:search": {**button, "id": "tree:search", "name": "Search Agent commands", "role": "edit", "automation_id": ""},
        "ocr:decoy": {**button, "id": "ocr:decoy", "name": "command decoy", "sources": ["ocr"], "automation_id": ""},
    }
    return scene


def _open_palette_scene() -> dict[str, Any]:
    """The round-17 RG3 scene: palette open, the first unfiltered results,
    filter box. ``/firewall`` is virtualized until FIREWALL is typed - it is
    not in the tree, which is why the registration exists."""
    scene = _palette_scene()
    button = scene["nodes"]["tree:palette"]
    scene["nodes"]["tree:results"] = {**button, "id": "tree:results", "name": "Agent command palette results", "role": "list", "actionable": False}
    for index, name in enumerate(("/baseline", "/help", "/show", "/users")):
        scene["nodes"][f"tree:item{index}"] = {**button, "id": f"tree:item{index}", "name": name, "role": "list item", "parent_id": "tree:results"}
    return scene


def test_registered_state_yields_once_the_member_is_realized() -> None:
    """FIREWALL typed, ``/firewall`` realized as a button.
    A ``list item`` query is a role miss for the plain search to name, not
    a filter miss that reissues the type."""
    scene = _open_palette_scene()
    scene["nodes"]["tree:realized"] = {**scene["nodes"]["tree:palette"], "id": "tree:realized", "name": "/firewall", "role": "button", "parent_id": "tree:results"}
    assert registered_unrealized_state(scene, {"name": "/firewall", "role": "list item"}) is None
    assert registered_unrealized_state(scene, {"name": "/firewall"}) is None
    # A different, still-virtualized member keeps the registration.
    assert registered_unrealized_state(scene, {"name": "/kernel", "role": "list item"}) is not None


def _near(query: dict[str, Any], scene: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    from src.sdk.deep_find import near_misses

    return near_misses(
        scene or _palette_scene(),
        query,
        platform="wslg",
        identity="101",
        other_window=True,
    )


def test_near_misses_rank_rare_shared_tokens_then_shorter_labels() -> None:
    rows = _near({"name": "Agent command"})

    # agent: 2 labels, command: 3 labels -> two-token rows tie on rarity and
    # the shorter label leads; the palette button shares only the common token.
    assert [row["observed"]["name"] for row in rows] == [
        "Search Agent commands",
        "Close Agent command palette",
        "Commands \u2014 command help",
    ]
    assert rows[0]["shared_tokens"] == ["agent", "command"]
    assert rows[2] == {
        "observed": {"name": "Commands \u2014 command help", "role": "button", "automation_id": ""},
        "platform": "wslg",
        "identity": "101",
        "shared_tokens": ["command"],
        "state": "other_window",
    }


def test_near_misses_prefer_the_rare_word_over_the_page_name() -> None:
    """Live replay: the subject's Agent page names most controls
    ``Agent …``; plain shared-token count buried the palette button under
    them. Rarity weighting puts the one control sharing ``command`` first."""
    scene = _palette_scene()
    button = scene["nodes"]["tree:palette"]
    scene["nodes"] = {
        "tree:root": scene["nodes"]["tree:root"],
        "tree:palette": button,
        "tree:agent": {**button, "id": "tree:agent", "name": "Agent", "role": "list item"},
        "tree:agent-context": {**button, "id": "tree:agent-context", "name": "Agent context", "role": "tab item"},
        "tree:agent-evidence": {**button, "id": "tree:agent-evidence", "name": "Agent evidence", "role": "tab item"},
        "tree:agent-workspace": {**button, "id": "tree:agent-workspace", "name": "Agent workspace input", "role": "edit"},
    }

    rows = _near({"name": "Agent command"}, scene)

    assert [row["observed"]["name"] for row in rows] == [
        "Commands \u2014 command help",
        "Agent",
        "Agent context",
    ]
    assert rows[0]["shared_tokens"] == ["command"]


def test_near_misses_exclude_ocr_only_stopwords_content_text_and_unrelated() -> None:
    assert all(row["observed"]["name"] != "command decoy" for row in _near({"name": "command"}))
    assert _near({"name": "close"}) == []
    assert _near({"name": "W9 DEFINITELY ABSENT"}) == []

    # A chat line in a list item shared "help" and was listed.
    scene = _palette_scene()
    scene["nodes"]["tree:chat"] = {
        **scene["nodes"]["tree:palette"],
        "id": "tree:chat",
        "role": "list item",
        "name": "VulcansTrace at 19:20: Ready when you are. I can audit this system, analyze logs, help with",
    }
    rows = _near({"name": "Agent Help"}, scene)
    assert [row["observed"]["name"] for row in rows] == [
        "Commands \u2014 command help",
        "Search Agent commands",
        "Close Agent command palette",
    ]


def test_unmintable_matches_withhold_handle_instead_of_failing_search() -> None:
    """Role-only palette queries matched an OCR-only row and
    a list item whose text trips the privacy boundary; agents
    got `provider_unavailable` for the whole search."""
    scene = _scene()
    scene["nodes"]["ocr:row"] = {
        "id": "ocr:row",
        "name": "/baseline show",
        "role": "list item",
        "sources": ["ocr"],
        "parent_id": "tree:root",
        "state": {"visible": True, "offscreen": False},
        "actionable": True,
    }
    scene["nodes"]["tree:chat"] = {
        "id": "tree:chat",
        "name": "Ready when you are: see C:\\Users\\user\\secrets.txt for details",
        "role": "list item",
        "sources": ["tree"],
        "parent_id": "tree:root",
        "state": {"visible": True, "offscreen": False},
        "actionable": True,
    }
    scene["nodes"]["tree:item"] = {
        "id": "tree:item",
        "name": "/firewall",
        "role": "list item",
        "sources": ["tree"],
        "parent_id": "tree:root",
        "state": {"visible": True, "offscreen": False},
        "actionable": True,
    }

    result = search_scene(
        scene=scene,
        query={"role": "list item"},
        mint_handle=lambda query, node_id: _mint(
            scene, {"name": scene["nodes"][node_id]["name"], "role": "list item"}, node_id
        ),
        return_handle=True,
        blocked=False,
        other_window=False,
    )
    assert result["resolution_status"] == "ambiguous"
    by_name = {row["observed"]["name"]: row for row in result["matches"]}
    assert by_name["/baseline show"]["handle"] is None
    assert by_name["/firewall"]["handle"] is not None
    chat = next(row for name, row in by_name.items() if name.startswith("Ready when"))
    assert chat["handle"] is None
    assert "secrets" not in chat["observed"]["name"]
    assert all(row["state"] == "visible" for row in result["matches"])


def test_absent_payload_carries_near_misses_and_other_statuses_never_do() -> None:
    budget = FindBudget.parse(None)
    rows = _near({"name": "Agent command"})
    absent = make_payload(
        status="absent",
        scope="workspace",
        query={"name": "Agent command"},
        searched_windows=[{**_window(), "match_count": 0}],
        matches=[],
        budget=budget,
        freshness="fresh",
        near_misses=rows,
    )
    assert absent["near_misses"] == rows
    assert absent["next"] is None
    validate_navigation_payload(DEEP_FIND_SCHEMA, absent)

    silent = make_payload(
        status="absent",
        scope="workspace",
        query={"name": "W9 DEFINITELY ABSENT"},
        searched_windows=[{**_window(), "match_count": 0}],
        matches=[],
        budget=budget,
        freshness="fresh",
    )
    assert silent["near_misses"] == []

    scene = _scene()
    visible = make_payload(
        status="visible",
        scope="current_window",
        query={"name": "Run", "role": "button"},
        searched_windows=[_window()],
        matches=[{"handle": _mint(scene, {"name": "Run", "role": "button"}, "tree:run"), "state": "visible", "ancestor_path": ["Agent"], "rank": 1}],
        budget=budget,
        freshness="fresh",
        near_misses=rows,
    )
    assert "near_misses" not in visible


def test_contract_rejects_near_misses_on_non_absent_and_over_cap() -> None:
    budget = FindBudget.parse(None)
    rows = _near({"name": "Agent command"})
    payload = make_payload(
        status="absent",
        scope="workspace",
        query={"name": "Agent command"},
        searched_windows=[{**_window(), "match_count": 0}],
        matches=[],
        budget=budget,
        freshness="fresh",
        near_misses=rows,
    )
    with pytest.raises(NavigationContractError):
        validate_navigation_payload(DEEP_FIND_SCHEMA, {**payload, "status": "inconclusive", "partial": "deadline_reached"})
    with pytest.raises(NavigationContractError):
        validate_navigation_payload(DEEP_FIND_SCHEMA, {**payload, "near_misses": rows + [rows[0]]})
    legacy = {key: value for key, value in payload.items() if key != "near_misses"}
    validate_navigation_payload(DEEP_FIND_SCHEMA, legacy)


def test_byte_budget_trims_near_misses_before_matches() -> None:
    rows = _near({"name": "Agent command"})
    tight = make_payload(
        status="absent",
        scope="workspace",
        query={"name": "Agent command"},
        searched_windows=[{**_window(), "match_count": 0}],
        matches=[],
        budget=FindBudget.parse(None),
        freshness="fresh",
        near_misses=rows,
    )
    without = len(canonical_json_bytes({**tight, "near_misses": []}))
    budget = FindBudget.parse({"max_bytes": without + 64})
    trimmed = make_payload(
        status="absent",
        scope="workspace",
        query={"name": "Agent command"},
        searched_windows=[{**_window(), "match_count": 0}],
        matches=[],
        budget=budget,
        freshness="fresh",
        near_misses=rows,
    )
    assert trimmed["status"] == "absent"
    assert trimmed["partial"] is None
    assert len(trimmed["near_misses"]) < len(rows)
    assert trimmed["budget"]["truncated"] is True


def test_workspace_merge_interleaves_lane_near_misses_subject_first() -> None:
    budget = FindBudget.parse(None)
    query = {"name": "Agent command"}

    def child(platform: str, identity: str, names: list[str]) -> dict[str, Any]:
        scene = _palette_scene()
        scene["nodes"] = {
            key: node for key, node in scene["nodes"].items()
            if key == "tree:root" or node["name"] in names
        }
        return make_payload(
            status="absent",
            scope="active_platform",
            query=query,
            searched_windows=[{**_window(), "platform": platform, "identity": identity, "match_count": 0, "current": platform == "wslg"}],
            matches=[],
            budget=budget,
            freshness="fresh",
            near_misses=[{**row, "platform": platform, "identity": identity} for row in _near(query, scene)],
        )

    merged = merge_payloads(
        payloads=[
            child("windows", "202", ["Close Agent command palette", "Commands \u2014 command help"]),
            child("wslg", "101", ["Commands \u2014 command help", "Search Agent commands"]),
        ],
        scope="workspace",
        query=query,
        budget=budget,
        active_platform="wslg",
    )

    assert merged["status"] == "absent"
    assert [(row["platform"], row["observed"]["name"]) for row in merged["near_misses"]] == [
        ("wslg", "Search Agent commands"),
        ("windows", "Close Agent command palette"),
        ("wslg", "Commands \u2014 command help"),
    ]
    validate_navigation_payload(DEEP_FIND_SCHEMA, merged)


# --- registered state survives absent lanes ----------------------


def _lane(platform: str, identity: str, status: str, **extra: Any) -> dict[str, Any]:
    budget = FindBudget.parse(None)
    return make_payload(
        status=status,
        scope="active_platform",
        query={"name": "/firewall", "role": "button"},
        searched_windows=[{**_window(), "platform": platform, "identity": identity, "match_count": 0, "current": platform == "wslg"}],
        matches=[],
        budget=budget,
        freshness="fresh",
        **extra,
    )


def test_workspace_merge_keeps_registered_state_over_complete_absent_lanes() -> None:
    """One lane filter_required, the other a
    complete absent, merges to filter_required with the registered lane's next."""
    scene = _open_palette_scene()
    registered = registered_unrealized_state(scene, {"name": "/firewall", "role": "button"})
    assert registered is not None
    wslg = _lane("wslg", "101", "filter_required", partial="filter_required", next_operation=registered["next"])
    windows = _lane("windows", "202", "absent")

    merged = merge_payloads(
        payloads=[windows, wslg],
        scope="workspace",
        query={"name": "/firewall", "role": "button"},
        budget=FindBudget.parse(None),
        active_platform="wslg",
    )

    assert merged["status"] == "filter_required"
    assert merged["partial"] == "filter_required"
    assert merged["next"] == registered["next"]
    assert {row["platform"] for row in merged["searched_windows"]} == {"wslg", "windows"}
    validate_navigation_payload(DEEP_FIND_SCHEMA, merged)


def test_workspace_merge_stays_inconclusive_when_absent_lane_is_partial_or_states_differ() -> None:
    budget = FindBudget.parse(None)
    query = {"name": "/firewall", "role": "button"}
    registered = registered_unrealized_state(_open_palette_scene(), query)
    assert registered is not None
    wslg = _lane("wslg", "101", "filter_required", partial="filter_required", next_operation=registered["next"])

    truncated_absent = _lane("windows", "202", "inconclusive", partial="deadline_reached")
    merged = merge_payloads(payloads=[truncated_absent, wslg], scope="workspace", query=query, budget=budget, active_platform="wslg")
    assert merged["status"] == "inconclusive"

    collapsed = _lane("windows", "202", "collapsed", partial="collapsed_unrealized")
    merged = merge_payloads(payloads=[collapsed, wslg], scope="workspace", query=query, budget=budget, active_platform="wslg")
    assert merged["status"] == "inconclusive"


@pytest.mark.parametrize("competing_match", [False, True])
def test_workspace_native_window_route_survives_merge_only_when_unique(competing_match):
    budget = FindBudget.parse(None)
    query = {"name": "Portal Save"}
    identity = "atspi:77:0:0:Save a File"
    selector = {"platform": "wslg", "title": "Save a File", "pid": 77, "atspi_root": 0, "atspi_path": [0]}
    match = {
        "handle": None, "state": "other_window", "ancestor_path": [], "rank": 1,
        "observed": {"name": "Portal Save", "role": "button", "automation_id": ""},
        "window": {"platform": "wslg", "identity": identity},
    }
    native = make_payload(
        status="other_window", scope="active_platform", query=query,
        searched_windows=[{**_window(), "identity": identity, "current": False}],
        matches=[match], budget=budget, freshness="fresh",
        next_operation={"command": "attach", "arguments": selector, "reason": "Exact observed top level."},
    )
    other = make_payload(
        status="other_window" if competing_match else "absent",
        scope="active_platform", query=query,
        searched_windows=[{**_window(), "platform": "windows", "identity": "202", "current": False}],
        matches=[{**match, "window": {"platform": "windows", "identity": "202"}}] if competing_match else [],
        budget=budget, freshness="fresh",
    )
    merged = merge_payloads(
        payloads=[native, other], scope="workspace", query=query,
        budget=budget, active_platform="wslg",
    )
    validate_navigation_payload(DEEP_FIND_SCHEMA, merged)
    if competing_match:
        assert merged["status"] == "ambiguous"
        assert merged["next"] is None
    else:
        assert merged["status"] == "other_window"
        assert merged["next"]["arguments"] == selector


# --- role-only queries name the population's filter --------------


def test_registered_population_names_filter_for_role_only_queries() -> None:
    scene = _open_palette_scene()
    evidence = registered_population(scene, {"role": "list item"})
    assert evidence == {
        "registration": "vulcanstrace.agent_command_help/1",
        "population": {
            "state": "virtualized",
            "registration": "vulcanstrace.agent_command_help/1",
            "query": {"name": "Agent command palette results", "role": "list"},
        },
        "filter_query": {"name": "Search Agent commands", "role": "edit"},
    }
    assert registered_population(scene, {"role": "list item", "within": "Agent command palette results"}) == evidence
    # Named queries take the registered-state path, not this one.
    assert registered_population(scene, {"name": "/firewall", "role": "button"}) is None
    # A role the population does not contain, or another container, is no evidence.
    assert registered_population(scene, {"role": "button"}) is None
    assert registered_population(scene, {"role": "list item", "within": "Sidebar"}) is None
    # Palette closed: nothing to name.
    closed = _scene()
    assert registered_population(closed, {"role": "list item"}) is None


def test_registered_state_accepts_population_member_role() -> None:
    """The population's members are
    list items, so a pre-filter ``/firewall`` asked with that role is
    filter_required, never a plain absent. A foreign role is still no evidence."""
    scene = _open_palette_scene()
    plain = registered_unrealized_state(scene, {"name": "/firewall"})
    as_item = registered_unrealized_state(scene, {"name": "/firewall", "role": "list item"})
    assert plain is not None
    assert as_item == {**plain, "next": {**plain["next"], "then": {**plain["next"]["then"], "arguments": {**plain["next"]["then"]["arguments"], "query": {"name": "/firewall", "role": "list item"}}}}}
    assert registered_unrealized_state(scene, {"name": "/firewall", "role": "menu item"}) is None
