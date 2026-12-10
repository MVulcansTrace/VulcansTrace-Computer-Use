"""Revisioned semantic desktop events and safe incremental scene patches.

Backends publish small, platform-neutral event dictionaries into
``SemanticEventJournal``.  The journal is thread-safe because native desktop
event callbacks normally arrive on a toolkit thread.  Scene mutation stays on
the session thread: ``apply_events_to_scene`` can patch unambiguous state,
text, value, and geometry changes, while structural or ambiguous changes
request a full observation instead of guessing.
"""

from __future__ import annotations

import copy
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, TextIO, Tuple

from .scene import diff_scenes


_PATCHABLE_STATE_FLAGS = {
    "active",
    "busy",
    "checked",
    "collapsed",
    "editable",
    "enabled",
    "expanded",
    "focusable",
    "focused",
    "invalid",
    "modal",
    "multiselectable",
    "pressed",
    "read_only",
    "selected",
    "sensitive",
    "showing",
    "visible",
}

# Exact AT-SPI text-change types that can witness a native edit.
_TEXT_CHANGED_QUIET_TYPES = frozenset(
    {"object:text-changed:insert", "object:text-changed:delete"}
)

def _edit_key(value: Any) -> Optional[tuple]:
    """Validate the private (unique bus, object path, WINDOW x/y/w/h) key at ingress."""
    if (not isinstance(value, (list, tuple)) or len(value) != 6
            or not isinstance(value[0], str) or not value[0].startswith(":") or len(value[0]) < 2
            or not isinstance(value[1], str) or not value[1].startswith("/") or len(value[1]) < 2
            or not all(type(n) is int for n in value[2:]) or min(value[4], value[5]) <= 0):
        return None
    return tuple(value)



class SemanticEventJournal:
    """Thread-safe bounded journal with action causality and gap detection.

    The in-memory deque holds at most ``capacity`` events; persistence to
    ``path`` is best-effort and rotates the on-disk segment once it exceeds
    ``max_bytes``, keeping at most ``max_archives`` archived segments.
    """

    def __init__(
        self,
        capacity: int = 2048,
        path: Optional[str | Path] = None,
        max_bytes: int = 5 * 1024 * 1024,
        max_archives: int = 3,
    ) -> None:
        self.capacity = max(32, int(capacity))
        self._events: Deque[Dict[str, Any]] = deque()
        # Only the active action's retained revisions; never published or persisted.
        self._edit_keys: Dict[int, tuple] = {}
        self._condition = threading.Condition()
        self._revision = 0
        self._dropped = 0
        self._active_action: Optional[str] = None
        self._snapshot_revision = 0
        self._resync_required = False
        self._resync_reasons: List[str] = []
        self._last_event_at: Optional[float] = None
        self._started_at = time.time()
        self._mode = "unavailable"
        self._source = "none"
        self._error: Optional[str] = None
        self._closed = False
        self._incremental = {
            "patch": 0,
            "resync": 0,
            "unchanged": 0,
            "total_patches": 0,
            "total_events_processed": 0,
            "resync_reasons": {},
            "elapsed_ms": {"patch": 0.0, "resync": 0.0, "unchanged": 0.0},
        }
        self._path = Path(path).expanduser().resolve() if path else None
        self._max_bytes = max(1, int(max_bytes))
        self._max_archives = max(0, int(max_archives))
        self._stream: Optional[TextIO] = None
        self._segment_bytes = 0
        self._rotations = 0
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            try:
                # An already-oversized segment from a previous run rotates
                # promptly instead of growing further.
                self._segment_bytes = self._path.stat().st_size
            except OSError:
                self._segment_bytes = 0

    @property
    def revision(self) -> int:
        """Current monotonic event revision."""
        with self._condition:
            return self._revision

    def set_source(
        self, mode: str, source: str, error: Optional[str] = None
    ) -> None:
        """Record native watcher availability for health reporting."""
        with self._condition:
            self._mode = str(mode)
            self._source = str(source)
            self._error = str(error) if error else None
            self._condition.notify_all()

    def begin_action(self, action_id: str) -> int:
        """Associate subsequently received events with ``action_id``."""
        with self._condition:
            if self._active_action is not None:
                self._condition.notify_all()
            self._active_action = str(action_id)
            self._edit_keys.clear()
            return self._revision

    def end_action(self, action_id: str) -> int:
        """Clear action causality only when the same action still owns it."""
        with self._condition:
            if self._active_action == str(action_id):
                self._active_action = None
                self._edit_keys.clear()
                self._condition.notify_all()
            return self._revision

    def ingest(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize and append one backend event, returning the stored event."""
        if not isinstance(raw, dict):
            raise TypeError("semantic event must be an object")
        event_type = str(raw.get("type") or "unknown").strip().casefold()
        now = time.time()
        with self._condition:
            if self._closed:
                return {}
            self._revision += 1
            event = {
                "revision": self._revision,
                "timestamp": raw.get("timestamp") or _utc_timestamp(now),
                "type": event_type,
                "source": str(raw.get("source") or self._source),
                "target": _clean_target(raw.get("target")),
                "payload": dict(raw.get("payload") or {}),
                "structural": bool(raw.get("structural", False)),
                "wake_only": bool(raw.get("wake_only", False)),
                "dirty_region": _clean_bbox(raw.get("dirty_region")),
                "action_id": raw.get("action_id") or self._active_action,
            }
            if len(self._events) >= self.capacity:
                evicted = self._events.popleft()
                self._edit_keys.pop(evicted["revision"], None)
                self._dropped += 1
                self._require_resync_locked("event journal overflow")
            if (self._active_action is not None and event_type in _TEXT_CHANGED_QUIET_TYPES
                    and event["source"] == "atspi" and event["action_id"] == self._active_action):
                key = _edit_key(raw.get("_edit_window_target"))
                if key is not None:
                    self._edit_keys[self._revision] = key
            self._events.append(event)
            if self._path is not None:
                self._persist_locked(event)
            self._last_event_at = now
            if event["wake_only"]:
                self._require_resync_locked(
                    f"wake-only event: {event_type}"
                )
            elif event["structural"]:
                self._require_resync_locked(
                    f"structural event: {event_type}"
                )
            self._condition.notify_all()
            return copy.deepcopy(event)

    def require_resync(self, reason: str) -> None:
        """Mark the live scene stale until a full observation completes."""
        with self._condition:
            self._require_resync_locked(reason)
            self._condition.notify_all()

    def record_incremental(
        self,
        mode: str,
        *,
        reasons: Optional[List[str]] = None,
        patches: int = 0,
        events: int = 0,
        elapsed_ms: Optional[float] = None,
    ) -> None:
        """Record one incremental-observe outcome for economics reporting.

        ``mode`` is ``patch``, ``resync``, or ``unchanged``; the counters
        back the keep/fix/delete decision for the patch path and are exposed
        via :meth:`health` under ``incremental``.
        """
        mode = str(mode)
        if mode not in {"patch", "resync", "unchanged"}:
            return
        with self._condition:
            stats = self._incremental
            stats[mode] += 1
            stats["total_patches"] += max(0, int(patches))
            stats["total_events_processed"] += max(0, int(events))
            for reason in reasons or []:
                key = str(reason)
                stats["resync_reasons"][key] = (
                    stats["resync_reasons"].get(key, 0) + 1
                )
            if elapsed_ms is not None:
                stats["elapsed_ms"][mode] += max(0.0, float(elapsed_ms))

    def mark_snapshot(self, revision: Optional[int] = None) -> int:
        """Mark a full scene snapshot synchronized with the journal."""
        with self._condition:
            self._snapshot_revision = (
                self._revision if revision is None else int(revision)
            )
            if self._snapshot_revision >= self._revision:
                self._resync_required = False
                self._resync_reasons = []
            return self._snapshot_revision

    def read(self, since_revision: int = 0, limit: int = 500) -> Dict[str, Any]:
        """Return events after ``since_revision`` with honest gap metadata."""
        since = max(0, int(since_revision))
        cap = max(1, min(int(limit), self.capacity))
        with self._condition:
            oldest = self._events[0]["revision"] if self._events else self._revision + 1
            gap = bool(self._events and since < oldest - 1)
            matching = [
                copy.deepcopy(event)
                for event in self._events
                if event["revision"] > since
            ]
            page = matching[:cap]
            return {
                "status": "resync_required" if gap else "ok",
                "since_revision": since,
                "revision": self._revision,
                "oldest_revision": oldest,
                "snapshot_revision": self._snapshot_revision,
                "events": page,
                "count": len(page),
                "has_more": len(matching) > len(page),
                "gap": gap,
                "resync_required": self._resync_required or gap,
                "resync_reasons": list(self._resync_reasons),
                "dropped": self._dropped,
            }

    def wait(
        self,
        since_revision: int,
        *,
        timeout: float = 10.0,
        quiescence: float = 0.12,
        event_types: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Wait for matching events, then for a short quiet period."""
        since = max(0, int(since_revision))
        deadline = time.monotonic() + max(0.0, float(timeout))
        quiet = max(0.0, min(float(quiescence), 5.0))
        wanted = {
            str(value).strip().casefold() for value in (event_types or [])
        }
        with self._condition:
            while True:
                matches = self._matching_locked(since, wanted)
                if matches:
                    last_match = max(event["revision"] for event in matches)
                    if quiet <= 0:
                        break
                    remaining_quiet = quiet
                    while remaining_quiet > 0:
                        started = time.monotonic()
                        remaining_total = deadline - started
                        if remaining_total <= 0:
                            break
                        self._condition.wait(min(remaining_quiet, remaining_total))
                        elapsed = time.monotonic() - started
                        # Only matching events reset the quiet window; unrelated
                        # desktop chatter must not stall quiescence forever.
                        new_match = max(
                            (
                                event["revision"]
                                for event in self._matching_locked(since, wanted)
                            ),
                            default=last_match,
                        )
                        if new_match != last_match:
                            last_match = new_match
                            remaining_quiet = quiet
                        else:
                            remaining_quiet -= elapsed
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._condition.wait(remaining)
            revision = self._revision
        result = self.read(since, limit=self.capacity)
        if wanted:
            result["events"] = [
                event for event in result["events"] if event["type"] in wanted
            ]
            result["count"] = len(result["events"])
        # A journal gap must survive as resync_required, not be overwritten.
        if result["status"] != "resync_required":
            result["status"] = "ok" if result["events"] else "timeout"
        result["revision"] = revision
        return result

    def wait_for_edit_quiet(
        self,
        since_revision: int,
        *,
        action_id: str,
        role: str,
        window_target: Optional[List[Any]],
        deadline: float,
        quiescence: float,
    ) -> bool:
        """An action-scoped AT-SPI text event may start a quiet wait, not prove a write.

        Start at receipt of the hint (including already-buffered evidence). Every
        later revision resets the quiet period. Conditions wake on events or
        source/action retirement; absence of evidence spends only this deadline.
        """
        wanted = _edit_key(window_target)
        wanted_role = role.strip().casefold()
        if not action_id or not wanted_role:
            return False
        cursor = since_revision
        quiet_until: Optional[float] = None
        with self._condition:
            while True:
                now = time.monotonic()
                if (now >= deadline or self._closed or self._error or self._mode != "native"
                        or self._active_action != action_id or self._resync_required
                        or since_revision > self._revision
                        or (self._events and since_revision < self._events[0]["revision"] - 1)):
                    return False
                if self._revision != cursor:
                    matched = quiet_until is not None
                    for event in reversed(self._events):
                        if event["revision"] <= cursor:
                            break
                        kind = event["type"]
                        if event["structural"] or event["wake_only"] or _is_structural_type(kind):
                            return False
                        if not matched and wanted is not None and (kind in _TEXT_CHANGED_QUIET_TYPES
                                and event["action_id"] == action_id and event["source"] == "atspi"):
                            target = event["target"]
                            matched = (str(target.get("role") or "").strip().casefold() == wanted_role
                                       and self._edit_keys.get(event["revision"]) == wanted)
                    cursor = self._revision
                    if matched:
                        quiet_until = now + quiescence
                if quiet_until is not None and now >= quiet_until:
                    return True
                wake_at = deadline if quiet_until is None else min(quiet_until, deadline)
                self._condition.wait(wake_at - now)

    def health(self) -> Dict[str, Any]:
        """Return event-source and synchronization health without I/O."""
        with self._condition:
            oldest = self._events[0]["revision"] if self._events else None
            return {
                "mode": self._mode,
                "source": self._source,
                "active": self._mode == "native" and not self._closed,
                "revision": self._revision,
                "snapshot_revision": self._snapshot_revision,
                "oldest_revision": oldest,
                "queued": len(self._events),
                "capacity": self.capacity,
                "dropped": self._dropped,
                "resync_required": self._resync_required,
                "resync_reasons": list(self._resync_reasons),
                "last_event_at": (
                    _utc_timestamp(self._last_event_at)
                    if self._last_event_at is not None
                    else None
                ),
                "started_at": _utc_timestamp(self._started_at),
                "error": self._error,
                "incremental": copy.deepcopy(self._incremental),
                "journal": {
                    "path": str(self._path) if self._path is not None else None,
                    "segment_bytes": self._segment_bytes,
                    "rotations": self._rotations,
                    "max_bytes": self._max_bytes,
                    "max_archives": self._max_archives,
                },
            }

    def close(self) -> None:
        """Wake waiters and stop accepting native events."""
        with self._condition:
            self._closed = True
            self._active_action = None
            self._mode = "stopped"
            self._edit_keys.clear()
            self._close_stream_locked()
            self._condition.notify_all()

    def _matching_locked(
        self, since_revision: int, wanted: set[str]
    ) -> List[Dict[str, Any]]:
        return [
            event
            for event in self._events
            if event["revision"] > since_revision
            and (not wanted or event["type"] in wanted)
        ]

    def _require_resync_locked(self, reason: str) -> None:
        self._resync_required = True
        text = str(reason)
        if text and text not in self._resync_reasons:
            self._resync_reasons.append(text)
            del self._resync_reasons[:-10]

    def _persist_locked(self, event: Dict[str, Any]) -> None:
        """Append one event to the on-disk journal, rotating when oversized.

        File persistence is best-effort: failures are recorded in
        ``self._error`` and never escape into event ingestion.
        """
        try:
            if self._stream is None:
                self._stream = self._path.open("a", encoding="utf-8")
            line = json.dumps(event, ensure_ascii=False, default=str) + "\n"
            self._stream.write(line)
            self._stream.flush()
            self._segment_bytes += len(line.encode("utf-8"))
        except Exception as exc:
            self._error = f"event journal write failed: {exc}"
            self._close_stream_locked()
            return
        if self._segment_bytes >= self._max_bytes:
            self._rotate_locked()

    def _rotate_locked(self) -> None:
        """Archive the current segment and start a fresh one with a marker."""
        self._close_stream_locked()
        self._rotations += 1
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        archive = self._path.with_name(
            f"{self._path.stem}.{stamp}.{self._rotations:04d}{self._path.suffix}"
        )
        try:
            self._path.rename(archive)
        except Exception as exc:
            # Keep appending to the oversized segment; nothing is lost and
            # the next write retries the rotation.
            self._error = f"event journal rotation failed: {exc}"
            return
        try:
            archives = sorted(
                self._path.parent.glob(f"{self._path.stem}.*.jsonl")
            )
            excess = len(archives) - self._max_archives
            for stale in archives[: max(0, excess)]:
                try:
                    stale.unlink()
                except OSError:
                    pass
        except Exception:
            pass
        marker = {
            "type": "journal-rotation",
            "rotation": self._rotations,
            "rotated_to": archive.name,
            "timestamp": _utc_timestamp(time.time()),
        }
        try:
            self._stream = self._path.open("a", encoding="utf-8")
            line = json.dumps(marker, ensure_ascii=False) + "\n"
            self._stream.write(line)
            self._stream.flush()
            self._segment_bytes = len(line.encode("utf-8"))
        except Exception as exc:
            self._error = f"event journal rotation marker failed: {exc}"
            self._close_stream_locked()
            self._segment_bytes = 0

    def _close_stream_locked(self) -> None:
        if self._stream is not None:
            try:
                self._stream.close()
            except Exception:
                pass
            self._stream = None


def apply_events_to_scene(
    scene: Dict[str, Any],
    targets: Dict[str, Dict[str, Any]],
    events: Iterable[Dict[str, Any]],
) -> Dict[str, Any]:
    """Apply safe event patches and report why a full resync is needed.

    Structural changes and ambiguous targets are deliberately not inferred.
    The caller can request a full accessibility/OCR observation when
    ``resync_required`` is true.
    """
    before = copy.deepcopy(scene)
    current = copy.deepcopy(scene)
    target_copy = copy.deepcopy(targets)
    patches: List[Dict[str, Any]] = []
    reasons: List[str] = []
    nodes = current.get("nodes") or {}

    for event in events:
        event_type = str(event.get("type") or "").casefold()
        if event.get("wake_only"):
            reasons.append(f"wake-only event: {event_type}")
            continue
        if event.get("structural") or _is_structural_type(event_type):
            reasons.append(f"structural event: {event_type}")
            continue
        node_id = _resolve_target(nodes, event.get("target") or {})
        if node_id is None:
            reasons.append(f"unresolved event target: {event_type}")
            continue
        node = nodes[node_id]
        payload = event.get("payload") or {}
        changed: Dict[str, Any] = {}

        if event_type.startswith("object:state-changed:"):
            flag = event_type.rsplit(":", 1)[-1].replace("-", "_")
            if flag not in _PATCHABLE_STATE_FLAGS:
                reasons.append(f"unsupported state event: {flag}")
                continue
            value = bool(payload.get("value"))
            if flag == "focused" and value:
                for other in nodes.values():
                    if (other.get("state") or {}).get("focused"):
                        other.setdefault("state", {})["focused"] = False
            old = (node.get("state") or {}).get(flag)
            node.setdefault("state", {})[flag] = value
            changed[f"state.{flag}"] = {"before": old, "after": value}
            if node_id in target_copy:
                target_copy[node_id].setdefault("state", {})[flag] = value
        elif event_type in {
            "object:property-change:accessible-name",
            "object:property-change:name",
        }:
            value = str(payload.get("value") or "")
            old = node.get("name")
            node["name"] = value
            changed["name"] = {"before": old, "after": value}
            if node_id in target_copy:
                target = target_copy[node_id]
                if old is not None and target.get("label") == old:
                    target["label"] = value
                selector = target.get("selector") or {}
                if old is not None and selector.get("name") == old:
                    selector["name"] = value
                action = target.get("suggested_action") or {}
                if old is not None and action.get("name") == old:
                    action["name"] = value
        elif event_type in {
            "object:property-change:accessible-value",
            "object:property-change:value",
            "object:text-changed:insert",
            "object:text-changed:delete",
            "object:text-changed",
        }:
            field = "text" if "text-changed" in event_type else "value"
            value = payload.get("text", payload.get("value"))
            if value is None:
                reasons.append(f"event omitted {field}: {event_type}")
                continue
            old = node.get(field)
            node[field] = str(value)
            changed[field] = {"before": old, "after": str(value)}
            if field == "text" and node_id in target_copy:
                target = target_copy[node_id]
                target["text"] = str(value)
                if old is not None and target.get("label") == old:
                    target["label"] = str(value)
        elif event_type in {
            "object:bounds-changed",
            "object:property-change:accessible-component-layer",
        }:
            bbox = _clean_bbox(payload.get("bbox") or event.get("dirty_region"))
            if bbox is None:
                reasons.append(f"event omitted bbox: {event_type}")
                continue
            old = node.get("screen_bbox") or node.get("bbox")
            node["screen_bbox"] = bbox
            changed["screen_bbox"] = {"before": old, "after": bbox}
            if node_id in target_copy:
                target = target_copy[node_id]
                target["screen_bbox"] = bbox
                selector = target.get("selector") or {}
                if selector.get("bbox"):
                    selector["bbox"] = bbox
                action = target.get("suggested_action") or {}
                if action.get("bbox"):
                    action["bbox"] = bbox
        else:
            reasons.append(f"unsupported event: {event_type}")
            continue

        patches.append(
            {
                "revision": event.get("revision"),
                "type": event_type,
                "node_id": node_id,
                "changes": changed,
            }
        )

    current["summary"] = _refresh_summary(current)
    return {
        "scene": current,
        "targets": target_copy,
        "state_delta": diff_scenes(before, current),
        "patches": patches,
        "resync_required": bool(reasons),
        "reasons": list(dict.fromkeys(reasons)),
    }


def _resolve_target(
    nodes: Dict[str, Dict[str, Any]], target: Dict[str, Any]
) -> Optional[str]:
    node_id = target.get("id") or target.get("node_id")
    if node_id in nodes:
        return str(node_id)
    automation_id = str(target.get("automation_id") or "").casefold()
    name = str(target.get("name") or "").casefold()
    role = str(target.get("role") or "").casefold()
    candidates = []
    for candidate_id, node in nodes.items():
        if automation_id and str(node.get("automation_id") or "").casefold() != automation_id:
            continue
        if name and str(node.get("name") or node.get("text") or "").casefold() != name:
            continue
        if role and str(node.get("role") or "").casefold() != role:
            continue
        if automation_id or name:
            candidates.append((candidate_id, node))
    if len(candidates) == 1:
        return candidates[0][0]
    bbox = _clean_bbox(target.get("bbox"))
    if bbox is not None and candidates:
        ranked = sorted(
            (
                _bbox_distance(
                    bbox, node.get("screen_bbox") or node.get("bbox")
                ),
                candidate_id,
            )
            for candidate_id, node in candidates
        )
        if ranked and ranked[0][0] != float("inf"):
            if len(ranked) == 1 or ranked[0][0] < ranked[1][0]:
                return ranked[0][1]
    return None


def _is_structural_type(event_type: str) -> bool:
    return any(
        token in event_type
        for token in (
            "children-changed",
            "window:create",
            "window:destroy",
            "window:activate",
            "window:deactivate",
            "object:selection-changed",
        )
    )


def _refresh_summary(scene: Dict[str, Any]) -> Dict[str, Any]:
    summary = dict(scene.get("summary") or {})
    nodes = list((scene.get("nodes") or {}).values())
    summary["nodes"] = len(nodes)
    summary["actionable"] = sum(bool(node.get("actionable")) for node in nodes)
    summary["occluded"] = sum(
        bool((node.get("state") or {}).get("occluded")) for node in nodes
    )
    return summary


def _clean_target(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return {
        key: copy.deepcopy(value[key])
        for key in ("id", "node_id", "automation_id", "name", "role", "bbox")
        if value.get(key) not in (None, "", {})
    }


def _clean_bbox(value: Any) -> Optional[Dict[str, int]]:
    if not isinstance(value, dict):
        return None
    try:
        left = int(value.get("left", value.get("x")))
        top = int(value.get("top", value.get("y")))
        width = int(value.get("width"))
        height = int(value.get("height"))
    except (TypeError, ValueError):
        return None
    return {
        "left": left,
        "top": top,
        "width": width,
        "height": height,
        "right": int(value.get("right", left + width)),
        "bottom": int(value.get("bottom", top + height)),
    }


def _bbox_distance(first: Dict[str, int], second: Any) -> float:
    other = _clean_bbox(second)
    if other is None:
        return float("inf")
    x1 = first["left"] + first["width"] / 2
    y1 = first["top"] + first["height"] / 2
    x2 = other["left"] + other["width"] / 2
    y2 = other["top"] + other["height"] / 2
    return abs(x1 - x2) + abs(y1 - y2)


def _utc_timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )
