"""Read-only retained-scene queries for the desktop session."""

from __future__ import annotations

from typing import Any, Dict, List, cast
from .events import SemanticEventJournal

from .scene import ancestor_path, node_label
from .script.schema import ScriptError

# Hard cap on match/child/event result collections so a single MCP call stays
# bounded in tokens (each compact record is roughly 250-400 bytes serialized),
# even on dense scenes with hundreds of controls.
_QUERY_RESULT_CAP = 50


class QueryMixin:
    """Pure read-only queries over the in-memory scene graph.

    Every method operates exclusively on ``self.scene`` (the fused scene
    stored on the session after a previous ``observe``) and on
    ``self.event_journal`` for ``changed_since``. No capture, no OCR, no
    scene rebuild, no disk write. Scene queries return ``stale_scene`` rather
    than silently serving a retained snapshot that known events or an
    unobserved mutation have invalidated.
    """

    def _scene_query_state(self) -> Dict[str, Any]:
        """Return freshness metadata shared by every retained-scene query."""
        journal = cast(
            SemanticEventJournal | None,
            getattr(self, "event_journal", None),
        )
        scene = cast(Dict[str, Any] | None, getattr(self, "scene"))
        health = journal.health() if journal is not None else {}
        scene_revision = int(getattr(self, "_scene_revision", 0))
        current_revision = int(health.get("revision", scene_revision))
        mutation_dirty = bool(getattr(self, "_mutation_scene_dirty", False))
        reasons = list(health.get("resync_reasons") or [])
        if scene_revision < current_revision:
            reasons.append(f"scene revision {scene_revision} trails event revision {current_revision}")
        if mutation_dirty:
            reasons.append("an applied input has not been reconciled")
        reasons = list(dict.fromkeys(reasons))
        base = {
            "scene_revision": scene_revision,
            "current_revision": current_revision,
            "scene_stale": bool(health.get("resync_required") or scene_revision < current_revision or mutation_dirty),
        }
        if scene is None:
            return {
                "status": "no_scene",
                **base,
                "error": "no observation yet; call observe first",
                "next": {"command": "observe", "verbosity": "compact"},
            }
        if base["scene_stale"]:
            return {
                "status": "stale_scene",
                **base,
                "reasons": reasons or ["retained scene is not synchronized"],
                "error": "retained scene is stale; observe before querying it",
                "next": {"command": "observe", "verbosity": "compact"},
            }
        return {"status": "ok", **base}

    @staticmethod
    def _compact_node(node: Dict[str, Any]) -> Dict[str, Any]:
        """Project a scene node down to action-relevant fields."""
        return {
            "id": node.get("id"),
            "kind": node.get("kind"),
            "role": node.get("role"),
            "name": node.get("name"),
            "label": node_label(node),
            "automation_id": node.get("automation_id"),
            "text": node.get("text"),
            "bbox": node.get("bbox"),
            "parent_id": node.get("parent_id"),
            "children_count": len(node.get("children") or []),
            "actionable": bool(node.get("actionable")),
            "confidence": node.get("confidence"),
        }

    def get_node(self, node_id: str) -> Dict[str, Any]:
        """Return one scene node by stable id."""
        if not isinstance(node_id, str) or not node_id:
            raise ScriptError("get_node requires a non-empty node_id string")
        state = self._scene_query_state()
        if state["status"] != "ok":
            return {**state, "node_id": node_id, "node": None}
        scene = cast(Dict[str, Any], getattr(self, "scene"))
        nodes = scene.get("nodes") or {}
        node = nodes.get(node_id)
        if node is None:
            return {
                **state,
                "status": "not_found",
                "node_id": node_id,
                "node": None,
            }
        return {
            **state,
            "node_id": node_id,
            "node": self._compact_node(node),
        }

    def by_role(self, role: str) -> Dict[str, Any]:
        """Return all nodes whose role equals ``role`` (case-insensitive)."""
        if not isinstance(role, str) or not role.strip():
            raise ScriptError("by_role requires a non-empty role string")
        state = self._scene_query_state()
        if state["status"] != "ok":
            return {**state, "role": role, "matches": []}
        target = role.strip().casefold()
        scene = cast(Dict[str, Any], getattr(self, "scene"))
        nodes = scene.get("nodes") or {}
        out: List[Dict[str, Any]] = []
        truncated = False
        for node in nodes.values():
            if str(node.get("role") or "").strip().casefold() != target:
                continue
            if len(out) < _QUERY_RESULT_CAP:
                out.append(self._compact_node(node))
            else:
                # A (CAP+1)th match exists → genuinely truncated.
                truncated = True
                break
        return {
            **state,
            "role": role,
            "count": len(out),
            "matches": out,
            "truncated": truncated,
        }

    def by_label(self, prefix: str) -> Dict[str, Any]:
        """Case-insensitive substring match on label fields."""
        if not isinstance(prefix, str) or not prefix.strip():
            raise ScriptError("by_label requires a non-empty prefix string")
        state = self._scene_query_state()
        if state["status"] != "ok":
            return {**state, "prefix": prefix, "matches": []}
        needle = prefix.strip().casefold()
        scene = cast(Dict[str, Any], getattr(self, "scene"))
        nodes = scene.get("nodes") or {}
        out: List[Dict[str, Any]] = []
        truncated = False
        for node in nodes.values():
            haystacks = (
                str(node.get("name") or ""),
                str(node.get("text") or ""),
                str(node.get("label_text") or ""),
                str(node.get("automation_id") or ""),
            )
            matched = False
            for value in haystacks:
                if needle in value.strip().casefold():
                    matched = True
                    break
            if not matched:
                continue
            if len(out) < _QUERY_RESULT_CAP:
                out.append(self._compact_node(node))
            else:
                # A (CAP+1)th match exists → genuinely truncated.
                truncated = True
                break
        return {
            **state,
            "prefix": prefix,
            "count": len(out),
            "matches": out,
            "truncated": truncated,
        }

    def children_of(self, node_id: str) -> Dict[str, Any]:
        """Return the direct children of a node."""
        if not isinstance(node_id, str) or not node_id:
            raise ScriptError("children_of requires a non-empty node_id string")
        state = self._scene_query_state()
        if state["status"] != "ok":
            return {**state, "node_id": node_id, "matches": []}
        scene = cast(Dict[str, Any], getattr(self, "scene"))
        nodes = scene.get("nodes") or {}
        parent = nodes.get(node_id)
        if parent is None:
            return {
                **state,
                "status": "not_found",
                "node_id": node_id,
                "matches": [],
            }
        children_ids = parent.get("children") or []
        out: List[Dict[str, Any]] = []
        total_count = 0
        for child_id in children_ids:
            if not isinstance(child_id, str) or child_id not in nodes:
                continue
            total_count += 1
            if len(out) < _QUERY_RESULT_CAP:
                out.append(self._compact_node(nodes[child_id]))
        return {
            **state,
            "node_id": node_id,
            "count": len(out),
            "total_count": total_count,
            "matches": out,
            "truncated": total_count > _QUERY_RESULT_CAP,
        }

    def ancestor_path(self, node_id: str, *, max_depth: int = 4) -> Dict[str, Any]:
        """Return the ancestor chain of a node (root → parent).

        ``max_depth=0`` means no limit (returns the full chain to root);
        ``max_depth=4`` (default) keeps the four nearest ancestors, which
        carry the most disambiguating context."""
        if not isinstance(node_id, str) or not node_id:
            raise ScriptError("ancestor_path requires a non-empty node_id string")
        state = self._scene_query_state()
        if state["status"] != "ok":
            return {**state, "node_id": node_id, "path": []}
        if isinstance(max_depth, bool) or not isinstance(max_depth, int):
            depth = 4
        else:
            depth = max(0, int(max_depth))
        scene = cast(Dict[str, Any], getattr(self, "scene"))
        if node_id not in (scene.get("nodes") or {}):
            # An empty chain under ok is what a root answers; one model run
            # passed a find handle here and was told exactly that.
            return {**state, "status": "not_found", "node_id": node_id, "path": []}
        path = ancestor_path(scene, node_id, max_depth=depth)
        return {
            **state,
            "node_id": node_id,
            "max_depth": depth,
            "count": len(path),
            "path": path,
        }

    def changed_since(self, since_revision: int) -> Dict[str, Any]:
        """Scene targets reported by the event journal since a revision.

        Each bucket contains the event's target dict ({name, role, bbox})
        — not a resolved node id — because the journal records AT-SPI
        events before scene-node assignment. The model can match these
        against the current scene via ``by_label`` or ``get_node`` if
        needed.
        """
        if not isinstance(since_revision, int) or isinstance(since_revision, bool) or since_revision < 0:
            raise ScriptError("changed_since requires a non-negative integer revision")
        journal = cast(
            SemanticEventJournal | None,
            getattr(self, "event_journal"),
        )
        if journal is None:
            return {
                "status": "no_journal",
                "since_revision": since_revision,
                "added": [],
                "removed": [],
                "changed": [],
            }
        current_revision = journal.revision
        if since_revision > current_revision:
            raise ScriptError(f"since_revision {since_revision} exceeds current revision {current_revision}")
        # The journal is itself bounded, so one capacity-sized read covers the
        # complete retained interval. The result buckets are capped below, but
        # every event must be scanned before their truncation flags are known.
        page = journal.read(since_revision, limit=journal.capacity)
        # ``status`` flips to resync_required only on a gap; the
        # ``resync_required`` boolean is the union of gap + manual flag.
        if page.get("status") == "resync_required" or page.get("resync_required"):
            return {
                "status": "resync_required",
                "since_revision": since_revision,
                "current_revision": page.get("revision"),
                "oldest_revision": page.get("oldest_revision"),
                "reasons": page.get("resync_reasons", []),
                "added": [],
                "removed": [],
                "changed": [],
            }
        added: List[Dict[str, Any]] = []
        removed: List[Dict[str, Any]] = []
        changed: List[Dict[str, Any]] = []
        for event in page.get("events", []):
            target = event.get("target")
            if not isinstance(target, dict) or not target:
                continue
            etype = event.get("type") or ""
            if "children-changed:add" in etype or etype == "window:create":
                added.append(target)
            elif "children-changed:remove" in etype or etype == "window:destroy":
                removed.append(target)
            else:
                # Text, selection, focus/state, bounds/property, activation,
                # and future normalized event families all mean the target
                # changed. Unknown non-empty families remain visible instead
                # of being silently discarded.
                changed.append(target)
        return {
            "status": "ok",
            "since_revision": since_revision,
            "current_revision": page.get("revision"),
            "event_count": page.get("count", 0),
            "has_more": bool(page.get("has_more")),
            "added": added[:_QUERY_RESULT_CAP],
            "added_truncated": len(added) > _QUERY_RESULT_CAP,
            "removed": removed[:_QUERY_RESULT_CAP],
            "removed_truncated": len(removed) > _QUERY_RESULT_CAP,
            "changed": changed[:_QUERY_RESULT_CAP],
            "changed_truncated": len(changed) > _QUERY_RESULT_CAP,
        }


__all__ = ["QueryMixin"]
