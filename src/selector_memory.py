"""Persistent per-app selector memory with verify-on-use.

Sessions record the scene nodes behind successful (and failed) target acts
into a small JSON store per application. A later session can ``recall`` the
store: every entry is re-verified against the live scene before it is handed
back — ``confirmed`` (same node id), ``repaired`` (node moved, id updated),
``rejected`` (no match; failure counted), or ``unchecked`` (no scene to
verify against). Stale memory therefore cannot produce confident wrong
clicks: a recalled entry only ever yields a *current* target id, which the
caller uses through the ordinary candidates machinery.

Verification reuses the scene graph's own identity metric
(:func:`src.scene._identity_score`) with its 45-point threshold and
``_MAX_IDENTITY_DISTANCE`` cap, so "same control" means the same thing here
as in delta computation.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .scene import (
    _MAX_IDENTITY_DISTANCE,
    _center_distance,
    _identity_score,
    _norm,
    _norm_state,
    _scene_nodes,
    _slug,
)

# Entries are forgotten once they fail verification this many times, or when
# they have not been used for this long (seconds).
_MAX_FAILURES = 3
_MAX_AGE_SECONDS = 30 * 24 * 3600

# Minimum _identity_score for a non-automation-id match (mirrors scene.py).
_MIN_MATCH_SCORE = 45


def default_store_dir() -> Path:
    """Where learned selectors live unless ``--selector-memory`` says otherwise.

    The user's state directory, never the working directory: a tool started
    from ``/`` or any folder it cannot write must still be able to keep them,
    and must not litter the folder it was started in. ``XDG_STATE_HOME`` is
    used only when it is absolute, as the XDG base-directory rules require.
    """
    state_home = os.environ.get("XDG_STATE_HOME", "")
    base = Path(state_home) if os.path.isabs(state_home) else Path.home() / ".local" / "state"
    return base / "vtcu" / "selectors"


def semantic_key(node: Dict[str, Any], scope: Optional[str] = None) -> Optional[str]:
    """Stable-ish key for a scene node, or None when it is not memorable.

    ``scope`` (an ancestor landmark label) disambiguates duplicate controls
    that would otherwise collide on the same ``role:name`` or ``text:`` key;
    ``auto:`` keys are already unique and stay unscoped.
    """
    auto = _norm(node.get("automation_id"))
    if auto:
        return f"auto:{_norm_state(auto)}"
    suffix = f"@{_norm_state(scope)}" if scope and _norm_state(scope) else ""
    role = _norm_state(node.get("role"))
    name = _norm_state(node.get("name"))
    if role and name:
        return f"{role}:{name}{suffix}"
    text = _norm_state(node.get("text"))
    if text:
        return f"text:{text}{suffix}"
    return None


def app_key(title: Any) -> str:
    """Store key for an application, derived from its window title."""
    return _slug(title)


def load_store(
    memory_dir: str | Path, key: str, now: Optional[float] = None
) -> Dict[str, Any]:
    """Load one app's selector store, applying decay. Missing file → empty."""
    path = Path(memory_dir) / f"{key}.json"
    store: Dict[str, Any] = {"app": key, "entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            store.update(data)
    except (OSError, ValueError):
        pass
    if not isinstance(store.get("entries"), dict):
        store["entries"] = {}
    _apply_decay(store, time.time() if now is None else now)
    return store


def save_store(memory_dir: str | Path, key: str, store: Dict[str, Any]) -> Path:
    """Atomically write one app's selector store."""
    directory = Path(memory_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{key}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(store, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )
    os.replace(tmp, path)
    return path


def record_outcome(
    store: Dict[str, Any],
    node: Dict[str, Any],
    target_id: str,
    ok: bool,
    window_title: str,
    now: Optional[float] = None,
    scope: Optional[str] = None,
) -> Optional[str]:
    """Upsert the entry for ``node`` after an act. Returns the semantic key."""
    key = semantic_key(node, scope)
    if key is None:
        return None
    timestamp = time.time() if now is None else now
    entries = store.setdefault("entries", {})
    entry = entries.get(key)
    if entry is None:
        entry = {"successes": 0, "failures": 0, "first_seen": timestamp}
        entries[key] = entry
    entry.update(
        {
            "automation_id": node.get("automation_id") or "",
            "name": node.get("name") or "",
            "role": node.get("role") or "",
            "text": node.get("text") or "",
            "value": node.get("value"),
            "kind": node.get("kind") or "",
            "sources": list(node.get("sources") or []),
            "bbox": node.get("bbox"),
            "scope": scope or "",
            "last_target": target_id,
            "window_title": window_title,
            "last_used": timestamp,
        }
    )
    entry.setdefault("last_verified", None)
    field = "successes" if ok else "failures"
    entry[field] = int(entry.get(field, 0)) + 1
    return key


def verify_entries(
    store: Dict[str, Any],
    scene: Optional[Dict[str, Any]],
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Check every stored entry against the live scene.

    Mutates the store (last_verified, repaired last_target/bbox, rejection
    failure counts) and returns one result per entry.
    """
    timestamp = time.time() if now is None else now
    nodes = _scene_nodes(scene)
    results: List[Dict[str, Any]] = []
    for key, entry in (store.get("entries") or {}).items():
        result: Dict[str, Any] = {
            "key": key,
            "name": entry.get("name") or entry.get("text") or "",
            "role": entry.get("role") or "",
            "successes": int(entry.get("successes", 0)),
            "failures": int(entry.get("failures", 0)),
        }
        if scene is None:
            result["status"] = "unchecked"
            results.append(result)
            continue
        match_id = _best_match(entry, nodes)
        if match_id is None:
            entry["failures"] = int(entry.get("failures", 0)) + 1
            entry["last_verified"] = timestamp
            result["status"] = "rejected"
            result["failures"] = int(entry["failures"])
            results.append(result)
            continue
        node = nodes[match_id]
        if match_id == entry.get("last_target"):
            result["status"] = "confirmed"
        else:
            result["status"] = "repaired"
            entry["last_target"] = match_id
        entry["bbox"] = node.get("bbox")
        entry["last_verified"] = timestamp
        result["target"] = match_id
        results.append(result)
    return results


def _best_match(
    entry: Dict[str, Any], nodes: Dict[str, Dict[str, Any]]
) -> Optional[str]:
    """Live node id best matching a stored entry, or None."""
    stored_auto = _norm(entry.get("automation_id"))
    best: Optional[tuple] = None
    for node_id, node in nodes.items():
        node_auto = _norm(node.get("automation_id"))
        if stored_auto and node_auto and stored_auto == node_auto:
            return node_id
        score = _identity_score(node, entry)
        if score < _MIN_MATCH_SCORE:
            continue
        distance = _center_distance(node.get("bbox"), entry.get("bbox"))
        if distance is not None and distance > _MAX_IDENTITY_DISTANCE:
            continue
        if best is None or score > best[0]:
            best = (score, node_id)
    return best[1] if best else None


def _apply_decay(store: Dict[str, Any], now: float) -> None:
    entries = store.get("entries") or {}
    stale = [
        key
        for key, entry in entries.items()
        if int(entry.get("failures", 0)) >= _MAX_FAILURES
        or now - float(entry.get("last_used", now)) > _MAX_AGE_SECONDS
    ]
    for key in stale:
        entries.pop(key)
