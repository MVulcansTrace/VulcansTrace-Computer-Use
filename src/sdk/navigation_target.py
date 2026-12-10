"""Generation-bound semantic target authority.

This module is deliberately stdlib-only.  It mints compact semantic handles
from an already-observed provider scene and revalidates them without ever
turning the handle into coordinate authority.
"""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from ..platform.authority import object_identity
from .navigation_brief import safe_label
from .navigation_contract import (
    SEMANTIC_HANDLE_SCHEMA,
    NavigationContractError,
    canonical_json_bytes,
    validate_semantic_handle,
    validate_semantic_query,
)


@dataclass(frozen=True)
class SemanticHandleRefusal(ValueError):
    """Typed fail-closed result for an invalid or stale semantic handle."""

    code: str
    path: str
    message: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }
        result.update(copy.deepcopy(dict(self.details)))
        return result


def router_source_identity(source: Mapping[str, Any]) -> str:
    """Bind a handle to the exact safe serving-source projection."""

    return "router:sha256:" + hashlib.sha256(canonical_json_bytes(source)).hexdigest()


def serving_runtime_sha256(source: Mapping[str, Any]) -> str | None:
    """Select the strongest exact serving-runtime digest available."""

    modules = source.get("module_sha256")
    if isinstance(modules, Mapping):
        for name in (
            "src/sdk/deep_find.py",
            "src/sdk/navigation_target.py",
            "src/sdk/navigation_brief.py",
            "src/session.py",
        ):
            digest = modules.get(name)
            if _is_sha256(digest):
                return str(digest)
    for name in (
        "runtime_file_tree_sha256",
        "manifest_sha256",
        "pin_manifest_sha256",
    ):
        digest = source.get(name)
        if _is_sha256(digest):
            return str(digest)
    return None


#: Evidence read from the screen and fused into a provider node at one
#: observation. It comes and goes with what is drawn - text typed into a box
#: becomes readable to OCR - so it says nothing about which object a node is.
_SCREEN_SOURCES = frozenset({"ocr", "vision"})


def provider_snapshot_identity(
    scene: Mapping[str, Any],
    node_id: str,
    node: Mapping[str, Any],
) -> str:
    """Hash provider-native identity evidence without coordinates or text.

    Screen evidence (OCR, vision) fused into the node is left out. The AT-SPI
    object instance is part of it when the provider names one, so a snapshot
    taken on a later scene matches only the very object the first one was
    taken on, never another object that took its place.
    """

    provider_path: dict[str, Any] = {}
    root_index = node.get("atspi_root_index")
    index_path = node.get("atspi_index_path")
    if isinstance(root_index, int):
        provider_path["atspi_root_index"] = root_index
    if isinstance(index_path, list) and all(isinstance(item, int) for item in index_path):
        provider_path["atspi_index_path"] = list(index_path)
    projection = {
        "scene_source": safe_label(scene.get("source"), cap=48),
        "node_id": str(node_id),
        "sources": sorted(
            str(item)
            for item in (node.get("sources") or [])
            if isinstance(item, str) and item not in _SCREEN_SOURCES
        ),
        "automation_id": safe_label(node.get("automation_id"), cap=96) or "",
        "provider_path": provider_path,
    }
    instance = object_identity(node.get("atspi_object"))
    if instance is not None:
        projection["object"] = instance
    return "provider:sha256:" + hashlib.sha256(canonical_json_bytes(projection)).hexdigest()

def provider_scene_identity(scene: Mapping[str, Any]) -> str:
    """Hash one provider scene without retaining labels, values, or bounds."""

    digest = hashlib.sha256()
    nodes = scene.get("nodes")
    if isinstance(nodes, Mapping):
        for node_id in sorted(str(key) for key in nodes):
            node = nodes.get(node_id)
            if not isinstance(node, Mapping):
                continue
            raw_sources = node.get("sources")
            sources = (
                raw_sources
                if isinstance(raw_sources, list)
                else []
            )
            private_identity = canonical_json_bytes(
                {
                    "name": str(node.get("name") or ""),
                    "provider_name": str(node.get("provider_name") or ""),
                    "text": str(node.get("text") or ""),
                    "value": str(node.get("value") or ""),
                }
            )
            row = {
                "id": node_id,
                "role": safe_label(node.get("role"), cap=48) or "",
                "automation_id": safe_label(
                    node.get("automation_id"),
                    cap=96,
                )
                or "",
                "sources": sorted(
                    str(item)
                    for item in sources
                    if isinstance(item, str)
                ),
                "provider_path": {
                    "root": node.get("atspi_root_index"),
                    "path": node.get("atspi_index_path"),
                },
                "private_identity_sha256": hashlib.sha256(
                    private_identity
                ).hexdigest(),
            }
            digest.update(canonical_json_bytes(row))
    return "provider-scene:sha256:" + digest.hexdigest()




def mint_semantic_handle(
    *,
    authority: Mapping[str, Any],
    query: Mapping[str, Any],
    scene: Mapping[str, Any],
    node_id: str,
    node: Mapping[str, Any],
    ancestor_labels: Sequence[str],
    freshness: str,
) -> dict[str, Any]:
    """Mint one deterministic, privacy-safe semantic handle."""

    portable_query = portable_semantic_query(query)
    observed = {
        "name": safe_label(node.get("name"), cap=96) or "",
        "role": safe_label(node.get("role"), cap=48) or "",
        "automation_id": safe_label(node.get("automation_id"), cap=96) or "",
        "ancestor_path": _safe_ancestor_labels(ancestor_labels),
    }
    sources = node.get("sources") or []
    if not isinstance(sources, list) or "tree" not in sources:
        raise SemanticHandleRefusal(
            "provider_unavailable",
            "target.sources",
            "semantic handles require provider-tree identity; visual/OCR evidence is insufficient",
        )
    draft: dict[str, Any] = {
        "schema": SEMANTIC_HANDLE_SCHEMA,
        "authority": copy.deepcopy(dict(authority)),
        "query": portable_query,
        "observed": observed,
        "state": {
            "viewport": _viewport_state(node),
            "virtualization": _virtualization_state(node),
            "source": "provider_tree",
            "freshness": freshness,
        },
        "revalidation": {
            "required_probes": [
                "router_source",
                "child_session",
                "watcher_generation",
                "window_identity",
                "scene_revision",
                "provider_snapshot",
                "semantic_query",
                "ancestor_context",
            ],
            "limitations": ["semantic_handle_never_authorizes_coordinates"],
        },
    }
    digest = _semantic_handle_digest(draft)
    handle = {
        "schema": SEMANTIC_HANDLE_SCHEMA,
        "handle_id": f"handle:{digest}",
        "authority": draft["authority"],
        "query": draft["query"],
        "observed": draft["observed"],
        "state": draft["state"],
        "revalidation": draft["revalidation"],
    }
    validate_semantic_handle(handle)
    return handle


def revalidate_semantic_handle(
    handle: Mapping[str, Any],
    *,
    authority: Mapping[str, Any],
    scene: Mapping[str, Any] | None,
    resolve: Callable[[dict[str, Any]], Mapping[str, Any]],
    ancestor_labels: Callable[[str], Sequence[str]],
    freshness: str,
) -> dict[str, Any]:
    """Revalidate one handle or raise a precise pre-dispatch refusal.

    Authority drift never silently relocates a target.  A newer scene
    revision alone is not drift of the target: the handle is re-proven on the
    current scene and honored only when its query lands on the very control
    it was minted for - the same provider snapshot, which names the AT-SPI
    object instance and its position, and the same ancestors - and the result
    says so under ``reproven``.  Every other case is refused with the original
    portable query, so the caller may issue a separate fresh
    ``find(query=...)`` request and consciously accept the new identity.
    """

    try:
        candidate = validate_semantic_handle(handle)
    except NavigationContractError as exc:
        raise SemanticHandleRefusal(
            "handle_invalid",
            exc.path,
            exc.message,
        ) from exc
    old = candidate["authority"]
    relocation = {"query": copy.deepcopy(candidate["query"])}
    checks = (
        ("platform", "platform_drift"),
        ("router_source", "router_source_drift"),
        ("child_protocol", "schema_mismatch"),
        ("serving_runtime_sha256", "router_source_drift"),
        ("session_generation", "session_generation_drift"),
        ("watcher_generation", "watcher_generation_drift"),
    )
    for field_name, code in checks:
        if old.get(field_name) != authority.get(field_name):
            raise _drift_refusal(code, f"handle.authority.{field_name}", old.get(field_name), authority.get(field_name), relocation)

    old_window = old.get("window")
    new_window = authority.get("window")
    if not isinstance(old_window, Mapping) or not isinstance(new_window, Mapping):
        raise SemanticHandleRefusal(
            "window_identity_drift",
            "handle.authority.window",
            "current native window authority is unavailable",
            relocation,
        )
    if old_window.get("identity") != new_window.get("identity"):
        raise _drift_refusal(
            "window_identity_drift",
            "handle.authority.window.identity",
            old_window.get("identity"),
            new_window.get("identity"),
            relocation,
        )
    if old_window.get("generation") != new_window.get("generation"):
        raise _drift_refusal(
            "window_generation_drift",
            "handle.authority.window.generation",
            old_window.get("generation"),
            new_window.get("generation"),
            relocation,
        )
    if canonical_json_bytes(old.get("attachment")) != canonical_json_bytes(authority.get("attachment")):
        raise SemanticHandleRefusal(
            "window_identity_drift",
            "handle.authority.attachment",
            "attachment provenance changed",
            relocation,
        )
    revision_drift = None
    if old.get("scene_revision") != authority.get("scene_revision"):
        # Every action reads a new scene, so this alone refused a handle
        # whose control nothing had touched, and the caller spent one call
        # on the refusal and one on a find that returned the same control.
        # The checks below now decide; any of them failing after a newer
        # revision raises this refusal, exactly as before.
        revision_drift = _drift_refusal(
            "scene_revision_drift",
            "handle.authority.scene_revision",
            old.get("scene_revision"),
            authority.get("scene_revision"),
            relocation,
        )
    if scene is None:
        raise revision_drift or SemanticHandleRefusal(
            "no_scene",
            "handle.authority.scene_revision",
            "semantic revalidation requires a current scene",
            relocation,
        )

    try:
        resolution = dict(resolve(copy.deepcopy(candidate["query"])))
    except SemanticHandleRefusal:
        # A caller's resolver may refuse on its own (an unproven window
        # ownership does); after a newer revision the refusal stays the one
        # the caller has always seen first.
        if revision_drift is not None:
            raise revision_drift from None
        raise
    status = resolution.get("status")
    if status != "resolved":
        code = (
            "target_ambiguous"
            if status == "ambiguous"
            else "target_absent"
            if status in {"no_match", "scope_not_found", "anchor_not_found"}
            else "target_inconclusive"
        )
        raise revision_drift or SemanticHandleRefusal(
            code,
            "handle.query",
            f"semantic revalidation returned {status or 'unknown'}",
            {**relocation, "resolution": _bounded_resolution(resolution)},
        )
    node_id = str(resolution.get("node_id") or "")
    nodes = scene.get("nodes")
    node = nodes.get(node_id) if isinstance(nodes, Mapping) else None
    if not isinstance(node, Mapping):
        raise revision_drift or SemanticHandleRefusal(
            "target_inconclusive",
            "handle.query",
            "resolved target is absent from the retained provider scene",
            relocation,
        )
    current_provider = provider_snapshot_identity(scene, node_id, node)
    if old.get("provider_snapshot") != current_provider:
        raise revision_drift or _drift_refusal(
            "provider_snapshot_drift",
            "handle.authority.provider_snapshot",
            old.get("provider_snapshot"),
            current_provider,
            relocation,
        )
    if revision_drift is not None and object_identity(node.get("atspi_object")) is None:
        # Without an object instance the snapshot names only a position,
        # which another control can take between two scenes.
        raise revision_drift
    current_ancestors = _safe_ancestor_labels(ancestor_labels(node_id))
    if candidate["observed"].get("ancestor_path") != current_ancestors:
        raise revision_drift or SemanticHandleRefusal(
            "ancestor_context_drift",
            "handle.observed.ancestor_path",
            "target ancestor/landmark context changed",
            {**relocation, "current_ancestor_path": current_ancestors},
        )

    renewed_authority = copy.deepcopy(dict(authority))
    renewed_authority["provider_snapshot"] = current_provider
    renewed = mint_semantic_handle(
        authority=renewed_authority,
        query=candidate["query"],
        scene=scene,
        node_id=node_id,
        node=node,
        ancestor_labels=current_ancestors,
        freshness=freshness,
    )
    result = {
        "status": "resolved",
        "node_id": node_id,
        "resolution": resolution,
        "handle": renewed,
        "previous_handle_id": candidate["handle_id"],
        "revalidated": True,
    }
    if revision_drift is not None:
        result["reproven"] = {
            "from_revision": old.get("scene_revision"),
            "to_revision": authority.get("scene_revision"),
        }
    return result


def portable_semantic_query(query: Mapping[str, Any]) -> dict[str, Any]:
    try:
        validated = validate_semantic_query(query)
    except NavigationContractError as exc:
        raise SemanticHandleRefusal("handle_invalid", exc.path, exc.message) from exc
    result: dict[str, Any] = {}
    for key, value in validated.items():
        if key == "index":
            result[key] = int(value)
            continue
        original = " ".join(str(value).split()).strip()
        projected = safe_label(original, cap=96)
        if projected != original:
            raise SemanticHandleRefusal(
                "privacy_boundary",
                f"query.{key}",
                "semantic query cannot be retained safely without changing its identity",
            )
        result[key] = original
    return result


def _safe_ancestor_labels(values: Sequence[str]) -> list[str]:
    labels: list[str] = []
    for value in list(values)[-12:]:
        label = safe_label(value, cap=96)
        if label:
            labels.append(label)
    return labels


def _viewport_state(node: Mapping[str, Any]) -> str:
    state = node.get("state")
    if not isinstance(state, Mapping) or not isinstance(state.get("offscreen"), bool):
        return "unknown"
    return "off_viewport" if state["offscreen"] else "visible"


def _virtualization_state(node: Mapping[str, Any]) -> str:
    state = node.get("state")
    if isinstance(state, Mapping) and state.get("virtualized") is True:
        return "virtualized"
    sources = node.get("sources")
    return "realized" if isinstance(sources, list) and "tree" in sources else "unknown"


def _bounded_resolution(value: Mapping[str, Any]) -> dict[str, Any]:
    result = {
        "status": value.get("status"),
        "error": safe_label(value.get("error"), cap=160),
    }
    matches = value.get("matches")
    if isinstance(matches, list):
        result["matches"] = [
            {
                "id": row.get("id"),
                "name": safe_label(row.get("name"), cap=96),
                "role": safe_label(row.get("role"), cap=48),
                "path": _safe_resolution_path(row.get("path")),
            }
            for row in matches[:10]
            if isinstance(row, Mapping)
        ]
    return result

def _safe_resolution_path(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    labels: list[str] = []
    for item in value[-12:]:
        label = safe_label(item, cap=96)
        if label:
            labels.append(label)
    return labels


def _drift_refusal(
    code: str,
    path: str,
    expected: Any,
    actual: Any,
    relocation: Mapping[str, Any],
) -> SemanticHandleRefusal:
    return SemanticHandleRefusal(
        code,
        path,
        f"semantic handle authority drifted at {path}",
        {
            **copy.deepcopy(dict(relocation)),
            "expected": copy.deepcopy(expected),
            "actual": copy.deepcopy(actual),
        },
    )


def _semantic_handle_digest(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


__all__ = [
    "SemanticHandleRefusal",
    "mint_semantic_handle",
    "portable_semantic_query",
    "provider_snapshot_identity",
    "provider_scene_identity",
    "revalidate_semantic_handle",
    "router_source_identity",
    "serving_runtime_sha256",
]
