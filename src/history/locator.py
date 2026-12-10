"""Stable semantic locators — the cross-run query identity for scene nodes.

Raw scene node IDs (``tree:agent-workspace-input``, ``ocr:hello``) are
session-local: they change across scene rebuilds and are never durable.
A :class:`SemanticLocator` captures the stable identity: **name + role +
ancestor labels**. Two nodes with the same locator are the same semantic
target across runs, even if their transient IDs differ.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

# Sentinel delimiter unlikely to appear in names or roles.
_SEP = "\x1f"


@dataclass(frozen=True)
class SemanticLocator:
    """The stable cross-run identity for a scene node.

    Attributes
    ----------
    name:
        Accessible name (button label, edit placeholder, etc.).
    role:
        Accessible role (``button``, ``edit``, ``tab item``, etc.).
    ancestry:
        Root-to-parent ancestor labels as a tuple. Empty for root nodes.
    source:
        Provenance hint (``atspi``, ``ocr``, ``vision``, or empty).
    """

    name: str
    role: str
    ancestry: tuple[str, ...] = ()
    source: str = ""

    def key(self) -> str:
        """Canonical hashable key for matching.

        Excludes transient data (node IDs, coordinates, indices). Two
        semantically identical nodes produce the same key across runs.
        """
        payload = _SEP.join([
            self.name.strip().casefold(),
            self.role.strip().casefold(),
            _SEP.join(a.strip().casefold() for a in self.ancestry),
        ])
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "ancestry": list(self.ancestry),
            "source": self.source,
            "key": self.key(),
        }


# --- Construction --------------------------------------------------------


def event_to_locator(event: Dict[str, Any]) -> SemanticLocator:
    """Build a locator from an event's ``target`` field.

    Event targets carry ``name`` and ``role`` but no ancestry.
    """
    target = event.get("target") or {}
    name = str(target.get("name") or "")
    role = str(target.get("role") or "")
    source = _source_from_id(str(target.get("id") or target.get("node_id") or ""))
    return SemanticLocator(name=name, role=role, source=source)


# --- Resolution ----------------------------------------------------------


def resolve_events_by_locator(
    events: List[Dict[str, Any]],
    locator: SemanticLocator,
) -> List[Dict[str, Any]]:
    """Filter events whose target matches a locator (by name + role)."""
    name_cf = locator.name.strip().casefold()
    role_cf = locator.role.strip().casefold()
    matches: List[Dict[str, Any]] = []
    for event in events:
        target = event.get("target") or {}
        tname = str(target.get("name") or "").strip().casefold()
        trole = str(target.get("role") or "").strip().casefold()
        if tname != name_cf or (role_cf and trole != role_cf):
            continue
        if locator.ancestry:
            target_ancestry = tuple(
                str(item).strip().casefold()
                for item in (target.get("ancestry") or ())
            )
            expected_ancestry = tuple(
                item.strip().casefold() for item in locator.ancestry
            )
            if target_ancestry != expected_ancestry:
                continue
        if locator.source and event_to_locator(event).source != locator.source:
            continue
        matches.append(event)
    return matches


# --- Helpers -------------------------------------------------------------


def _source_from_id(node_id: str) -> str:
    """Infer provenance from a node ID prefix."""
    if node_id.startswith("tree:"):
        return "atspi"
    if node_id.startswith("ocr:"):
        return "ocr"
    if node_id.startswith("vision:"):
        return "vision"
    if node_id.startswith("x11:"):
        return "x11"
    return ""
