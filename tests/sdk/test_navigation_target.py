"""Semantic-handle and blocker-truth adversarial contracts."""
from __future__ import annotations

import copy
from typing import Any, Callable

import pytest

from src.scene import ancestor_path, resolve_query
from src.sdk.navigation_brief import (
    blocker_projection,
    project_accessibility_blockers,
    project_window,
)
from src.sdk.navigation_contract import (
    SEMANTIC_HANDLE_SCHEMA,
    validate_blocker_truth,
    validate_semantic_handle,
)
from src.sdk.navigation_target import (
    SemanticHandleRefusal,
    mint_semantic_handle,
    provider_snapshot_identity,
    revalidate_semantic_handle,
)


def _scene(*, parent_name: str = "Agent", collision: bool = False) -> dict[str, Any]:
    nodes = {
        "tree:root": {
            "id": "tree:root",
            "name": parent_name,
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
            "state": {"visible": True, "offscreen": False},
            "actionable": True,
        },
    }
    if collision:
        nodes["tree:run-2"] = {
            "id": "tree:run-2",
            "name": "Run",
            "role": "button",
            "automation_id": "RunButtonTwo",
            "sources": ["tree"],
            "parent_id": "tree:root",
            "state": {"visible": True, "offscreen": False},
            "actionable": True,
        }
    return {"source": "provider", "nodes": nodes}


def _authority(
    scene: dict[str, Any],
    *,
    watcher: int = 4,
    revision: int = 7,
) -> dict[str, Any]:
    node = scene["nodes"]["tree:run"]
    return {
        "platform": "wslg",
        "router_source": "router:sha256:" + "1" * 64,
        "child_protocol": 11,
        "serving_runtime_sha256": "2" * 64,
        "session_generation": "run-1",
        "watcher_generation": watcher,
        "window": {"identity": "101", "generation": 3},
        "attachment": {"platform": "wslg", "identity": {"window_id": "101"}},
        "scene_revision": revision,
        "provider_snapshot": provider_snapshot_identity(scene, "tree:run", node),
    }


def _handle(scene: dict[str, Any] | None = None) -> dict[str, Any]:
    current = scene or _scene()
    return mint_semantic_handle(
        authority=_authority(current),
        query={"name": "Run", "role": "button"},
        scene=current,
        node_id="tree:run",
        node=current["nodes"]["tree:run"],
        ancestor_labels=["Agent"],
        freshness="fresh",
    )


def _revalidate(
    handle: dict[str, Any],
    scene: dict[str, Any],
    authority: dict[str, Any] | None = None,
) -> dict[str, Any]:
    current_authority = authority or _authority(scene)
    return revalidate_semantic_handle(
        handle,
        authority=current_authority,
        scene=scene,
        resolve=lambda query: resolve_query(scene, query),
        ancestor_labels=lambda node_id: [
            str(row["label"])
            for row in ancestor_path(scene, node_id, max_depth=12)
        ],
        freshness="fresh",
    )


def test_handle_is_valid_deterministic_and_never_coordinate_authority() -> None:
    scene = _scene()
    first = _handle(scene)
    second = _handle(scene)

    assert first == second
    assert first["schema"] == SEMANTIC_HANDLE_SCHEMA
    assert validate_semantic_handle(first) == first
    rendered = repr(first).casefold()
    assert "bbox" not in rendered
    assert "coords" not in rendered
    assert "screen" not in rendered


def test_unchanged_handle_revalidates_and_emits_current_handle() -> None:
    scene = _scene()
    handle = _handle(scene)

    result = _revalidate(handle, scene)

    assert result["status"] == "resolved"
    assert result["node_id"] == "tree:run"
    assert result["previous_handle_id"] == handle["handle_id"]
    assert validate_semantic_handle(result["handle"])["state"]["freshness"] == "fresh"


@pytest.mark.parametrize(
    ("mutation", "code"),
    [
        (lambda authority: authority.update(watcher_generation=5), "watcher_generation_drift"),
        (lambda authority: authority["window"].update(identity="202"), "window_identity_drift"),
        (lambda authority: authority["window"].update(generation=4), "window_generation_drift"),
        (lambda authority: authority.update(scene_revision=8), "scene_revision_drift"),
        (lambda authority: authority.update(session_generation="run-2"), "session_generation_drift"),
    ],
)
def test_authority_drift_refuses_without_relocation(
    mutation: Callable[[dict[str, Any]], object],
    code: str,
) -> None:
    scene = _scene()
    handle = _handle(scene)
    authority = _authority(scene)
    mutation(authority)

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(handle, scene, authority)

    assert raised.value.code == code
    assert raised.value.details["query"] == handle["query"]


def test_provider_recreation_refuses_even_when_labels_match() -> None:
    scene = _scene()
    old_authority = _authority(scene)
    old_authority["provider_snapshot"] = "provider:sha256:" + "f" * 64
    changed = mint_semantic_handle(
        authority=old_authority,
        query={"name": "Run", "role": "button"},
        scene=scene,
        node_id="tree:run",
        node=scene["nodes"]["tree:run"],
        ancestor_labels=["Agent"],
        freshness="fresh",
    )

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(changed, scene)

    assert raised.value.code == "provider_snapshot_drift"


def test_handle_content_tampering_refuses_digest_mismatch() -> None:
    scene = _scene()
    tampered = copy.deepcopy(_handle(scene))
    tampered["authority"]["watcher_generation"] = 99

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(tampered, scene)

    assert raised.value.code == "handle_invalid"
    assert raised.value.path == "handle.handle_id"


def test_new_label_collision_returns_exact_ambiguity_context() -> None:
    original = _scene()
    handle = _handle(original)
    collided = _scene(collision=True)
    authority = _authority(collided)
    authority["provider_snapshot"] = handle["authority"]["provider_snapshot"]

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(handle, collided, authority)

    assert raised.value.code == "target_ambiguous"
    matches = raised.value.details["resolution"]["matches"]
    assert [row["id"] for row in matches] == ["tree:run", "tree:run-2"]
    assert all(row["path"] == ["Agent"] for row in matches)


def test_ancestor_landmark_drift_refuses() -> None:
    original = _scene()
    handle = _handle(original)
    changed = _scene(parent_name="Operations")
    authority = _authority(changed)
    authority["provider_snapshot"] = handle["authority"]["provider_snapshot"]

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(handle, changed, authority)

    assert raised.value.code == "ancestor_context_drift"
    assert raised.value.details["current_ancestor_path"] == ["Operations"]


def test_private_path_query_is_refused_instead_of_retained() -> None:
    scene = _scene()
    with pytest.raises(SemanticHandleRefusal) as raised:
        mint_semantic_handle(
            authority=_authority(scene),
            query={"name": "/home/ada/private.txt"},
            scene=scene,
            node_id="tree:run",
            node=scene["nodes"]["tree:run"],
            ancestor_labels=["Agent"],
            freshness="fresh",
        )
    assert raised.value.code == "privacy_boundary"


def test_windows_wrong_owner_modal_is_non_blocking_for_exact_scope() -> None:
    wrong_owner = project_window(
        {
            "hwnd": "303",
            "modal": True,
            "owner_hwnd": "302",
        },
        platform="windows",
    )
    assert wrong_owner is not None

    blocker = blocker_projection(
        platform="windows",
        scope={"window_identity": "301"},
        scene_status="current",
        modal_windows=[wrong_owner],
        dialogs=[],
        popups=[],
        scene_revision=9,
    )

    assert validate_blocker_truth(blocker) == blocker
    assert blocker["classification"] == "non_blocking"
    assert blocker["evidence"][0]["owner_identity"] == "302"


def test_windows_exact_owner_modal_is_blocking() -> None:
    owned = project_window(
        {
            "hwnd": "303",
            "modal": True,
            "owner_hwnd": "301",
        },
        platform="windows",
    )
    assert owned is not None

    blocker = blocker_projection(
        platform="windows",
        scope={"window_identity": "301"},
        scene_status="current",
        modal_windows=[owned],
        dialogs=[],
        popups=[],
        scene_revision=9,
    )

    assert blocker["classification"] == "blocking"
    assert blocker["evidence_quality"] == "proved"


def test_wslg_transient_stays_inconclusive_and_recovery_is_scene_bound() -> None:
    blocker = blocker_projection(
        platform="wslg",
        scope={"window_identity": "101"},
        scene_status="current",
        modal_windows=[],
        dialogs=[
            {
                "node_id": "tree:confirm",
                "window_id": "102",
                "owner_window": "101",
                "buttons": [
                    {"id": "tree:keep", "label": "Keep", "enabled": True},
                    {"id": "tree:disabled", "label": "Discard", "enabled": False},
                ],
            }
        ],
        popups=[],
        scene_revision=9,
    )

    assert validate_blocker_truth(blocker) == blocker
    assert blocker["classification"] == "inconclusive"
    assert blocker["evidence"][0]["source"] == "accessibility_dialog"
    assert blocker["recovery"] == [
        {
            "command": "act",
            "label": "Keep",
            "request": {
                "action": {
                    "type": "click",
                    "query": {
                        "name": "Keep",
                        "role": "button",
                    },
                },
                "expect": {
                    "control_removed": "tree:confirm",
                },
            },
            "postcondition": {
                "control_removed": "tree:confirm",
            },
        }
    ]


def test_inline_confirmation_region_projects_inconclusive_blocker_evidence() -> None:
    scene = {
        "nodes": {
            "tree:confirm": {
                "sources": ["tree"],
                "automation_id": "DiscardConfirmPage",
                "name": "Discard result set confirmation",
                "role": "panel",
                "state": {"visible": True},
                "children": ["tree:keep", "tree:confirm-button"],
            },
            "tree:keep": {
                "sources": ["tree"],
                "name": "Keep result set",
                "role": "button",
                "actionable": True,
                "state": {"enabled": True},
                "children": [],
            },
            "tree:confirm-button": {
                "sources": ["tree"],
                "name": "Confirm discard",
                "role": "button",
                "actionable": True,
                "state": {"enabled": True},
                "children": [],
            },
        }
    }

    projected = project_accessibility_blockers(scene)
    blocker = blocker_projection(
        platform="wslg",
        scope={"window_identity": "101"},
        scene_status="current",
        modal_windows=[],
        dialogs=projected,
        popups=[],
        scene_revision=10,
    )

    assert [row["source"] for row in projected] == [
        "accessibility_confirmation_region"
    ]
    assert blocker["classification"] == "inconclusive"
    assert blocker["evidence"][0]["source"] == "accessibility_confirmation_region"
    recovery_queries = [
        row["request"]["action"]["query"]
        for row in blocker["recovery"]
    ]
    assert {query["name"] for query in recovery_queries} == {
        "Keep result set",
        "Confirm discard",
    }
    assert all(
        query["role"] == "button"
        and query["within"] == "Discard result set confirmation"
        for query in recovery_queries
    )
