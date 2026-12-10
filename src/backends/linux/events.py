"""Native AT-SPI event adapter for the semantic event journal."""

from __future__ import annotations

import time
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..roles import normalize_atspi_role
from ._event_source import EventSource


_EVENT_FAMILIES = (
    "object:state-changed",
    "object:property-change",
    "object:children-changed",
    "object:text-changed",
    "object:selection-changed",
    "object:bounds-changed",
    "window",
)


class LinuxAtspiEventWatcher:
    """Forward target-process AT-SPI events from a background event loop."""

    def __init__(
        self,
        atspi: Any,
        pid: Optional[int],
        callback: Callable[[Dict[str, Any]], None],
        *,
        lightweight: bool = False,
    ) -> None:
        self.atspi = atspi
        self.pid = int(pid) if pid is not None else None
        self.callback = callback
        self.lightweight = bool(lightweight)
        self.listener = None
        self.thread: Optional[threading.Thread] = None
        self.registered = []
        self.error: Optional[str] = None
        self.active = False
        self._suspended = 0
        self._suspend_lock = threading.Lock()
        # Serialize the callback body: libdbus can dispatch pending signals to
        # this listener on ANY thread blocked in a D-Bus call, so _on_event may
        # run on the main thread while the event-loop thread is already inside
        # it. Concurrent PyGObject calls into the same listener segfault
        self._dispatch_lock = threading.RLock()
        self._tree_revision = 0
        # Monotonic count of every target event received (any type). Used as a
        # read-cache key: unchanged since the last read => the scene is stable.
        self._event_count = 0
        self._dirty_paths: List[Tuple[float, List[int]]] = []
        self._revision_lock = threading.Lock()
        self._transition_event = threading.Event()

    def start(self) -> "LinuxAtspiEventWatcher":
        """Register event families and start AT-SPI's event loop."""
        try:
            self.listener = self.atspi.EventListener.new(self._on_event, None)
            for event_type in _EVENT_FAMILIES:
                if self.listener.register(event_type):
                    self.registered.append(event_type)
            if not self.registered:
                raise RuntimeError("AT-SPI rejected every event registration")
            self.active = True
            self.thread = threading.Thread(
                target=self._run,
                name="vtcu-atspi-events",
                daemon=True,
            )
            self.thread.start()
        except Exception as exc:
            self.error = str(exc)
            self.active = False
            self.stop()
        return self

    def stop(self) -> None:
        """Deregister the listener and stop the native event loop."""
        self.active = False
        # Quit the native loop and join its thread BEFORE deregistering:
        # libatspi frees dispatch state on deregister, so deregistering while
        # atspi_event_main is still running races the listener thread and can
        # segfault inside libatspi.
        try:
            self.atspi.event_quit()
        except Exception:
            pass
        if (
            self.thread is not None
            and self.thread.is_alive()
            and self.thread is not threading.current_thread()
        ):
            self.thread.join(timeout=1.0)
        if self.listener is not None:
            for event_type in list(self.registered):
                try:
                    self.listener.deregister(event_type)
                except Exception:
                    pass
            self.registered = []

    def suspend(self) -> None:
        """Ignore provider events caused by an intentional accessibility read."""
        with self._suspend_lock:
            self._suspended += 1

    def resume(self) -> None:
        """Resume native event forwarding after a discovery/read section."""
        with self._suspend_lock:
            self._suspended = max(0, self._suspended - 1)
    def get_revision(self) -> int:
        """Return the current atomic tree revision counter."""
        with self._revision_lock:
            return self._tree_revision

    def get_event_count(self) -> int:
        """Monotonic count of target events received (structural or state).

        A read cache keyed on this value stays valid across repeated reads of
        a stable scene (no events => unchanged) and invalidates on any change.
        """
        with self._revision_lock:
            return self._event_count

    def get_revision_snapshot(self, last_revision: int = 0) -> Tuple[int, List[List[int]]]:
        """Return (current_revision, dirty_paths_since_last_revision)."""
        with self._revision_lock:
            current_rev = self._tree_revision
            if current_rev == last_revision:
                return (current_rev, [])
            paths = [list(path) for _ts, path in self._dirty_paths]
            return (current_rev, paths)

    def reset_revision(self) -> None:
        """Reset tree revision counter and dirty paths buffer (e.g. on worker restart)."""
        with self._revision_lock:
            self._tree_revision = 0
            self._dirty_paths.clear()
    def clear_transition_signal(self) -> None:
        """Clear the transition event signal before dispatching a UI action."""
        self._transition_event.clear()

    def wait_transition_signal(self, timeout: float = 1.0) -> bool:
        """Wait for a native AT-SPI structural transition signal or timeout."""
        return self._transition_event.wait(timeout=max(0.0, float(timeout)))

    def _run(self) -> None:
        try:
            self.atspi.event_main()
        except Exception as exc:
            self.error = str(exc)
        finally:
            self.active = False

    def _on_event(self, event: Any, *_args: Any) -> None:
        with self._dispatch_lock:
            with self._suspend_lock:
                suspended = self._suspended > 0
            if not self.active or suspended or event is None:
                return
            source = getattr(event, "source", None)
            if not self._belongs_to_target(source):
                return
            with self._revision_lock:
                self._event_count += 1
            try:
                normalized = self._normalize(event, source)
                if normalized["type"].casefold().endswith(":defunct"):
                    return
                if normalized.get("structural"):
                    self._transition_event.set()
                    with self._revision_lock:
                        self._tree_revision += 1
                        path = normalized.get("payload", {}).get("path")
                        if path:
                            self._dirty_paths.append((time.monotonic(), list(path)))
                            if len(self._dirty_paths) > 64:
                                self._dirty_paths.pop(0)
                self.callback(normalized)
            except Exception:
                # Native callbacks must never tear down AT-SPI's global event loop.
                return

    def _belongs_to_target(self, source: Any) -> bool:
        if self.pid is None:
            return True
        try:
            return int(source.get_process_id()) == self.pid
        except Exception:
            return False

    def _normalize(self, event: Any, source: Any) -> Dict[str, Any]:
        from ...discover.linux import (
            _edit_window_target,
            _get_automation_id,
            _get_bounds,
            _get_text_content,
            _get_value,
        )

        event_type = str(getattr(event, "type", "unknown") or "unknown")
        detail1 = getattr(event, "detail1", None)
        lowered = event_type.casefold()
        structural = any(
            token in lowered
            for token in (
                "children-changed",
                "selection-changed",
                "window:",
                "state-changed:showing",
                "state-changed:visible",
            )
        )
        if self.lightweight:
            payload: Dict[str, Any] = {
                "detail1": detail1,
                "detail2": getattr(event, "detail2", None),
            }
            if "state-changed" in lowered:
                payload["value"] = bool(detail1)
            return {
                "type": event_type,
                "source": "atspi",
                "target": {},
                "payload": payload,
                "dirty_region": None,
                "structural": structural,
            }

        # Helpers retain their normal per-field fallbacks. The view stops even
        # a nested fallback only after a positive diagnosis for this source.
        source = EventSource(source)
        name = _safe_call(source, "get_name") or ""
        raw_role = "" if source.gone else (_safe_call(source, "get_role_name") or "")
        bbox = None if source.gone else _get_bounds(source)
        target = {
            "automation_id": None if source.gone else _get_automation_id(source),
            "name": str(name),
            "role": normalize_atspi_role(str(raw_role)),
            "bbox": bbox,
        }
        target = {
            key: value
            for key, value in target.items()
            if value not in (None, "", {})
        }
        any_data = getattr(event, "any_data", None)
        payload: Dict[str, Any] = {
            "detail1": detail1,
            "detail2": getattr(event, "detail2", None),
        }
        if "state-changed" in lowered:
            payload["value"] = bool(detail1)
        elif "text-changed" in lowered:
            payload["text"] = None if source.gone else _get_text_content(source)
        elif "accessible-value" in lowered or lowered.endswith(":value"):
            payload["value"] = _plain_value(any_data)
            if payload["value"] is None and not source.gone:
                payload["value"] = _get_value(source)
        elif "accessible-name" in lowered or lowered.endswith(":name"):
            payload["value"] = _plain_value(any_data)
            if payload["value"] is None:
                payload["value"] = str(name)
        elif "bounds-changed" in lowered:
            payload["bbox"] = bbox

        if structural and not source.gone:
            # Captured at event time, while AT-SPI identifies the source
            # exactly — nameless containers cannot be re-resolved later.
            # Drives subtree-splice resyncs; omitting it just falls back.
            path = _index_path_of(source)
            if path is not None:
                payload["path"] = list(path)
        message = {
            "type": event_type,
            "source": "atspi",
            "target": target,
            "payload": payload,
            "dirty_region": bbox,
            "structural": structural,
        }
        if lowered in ("object:text-changed:insert", "object:text-changed:delete"):
            key = _edit_window_target(source)
            if key is not None:
                message["_edit_window_target"] = key
        return message


def _safe_call(value: Any, name: str) -> Any:
    try:
        return getattr(value, name)()
    except Exception:
        return None


def _index_path_of(source: Any) -> Optional[Tuple[int, ...]]:
    """Child-index path of an accessible, relative to its application root.

    Best-effort: any read failure returns ``None`` and the event simply
    lacks a path (splice resyncs then fall back to a full walk).
    """
    path: List[int] = []
    current = source
    try:
        while current is not None and len(path) < 32:
            index = current.get_index_in_parent()
            if index is None or int(index) < 0:
                return None
            path.append(int(index))
            parent = current.get_parent()
            if parent is None:
                return None
            try:
                if parent.get_role_name() == "application":
                    break
            except Exception:
                return None
            current = parent
    except Exception:
        return None
    return tuple(reversed(path)) if path else None


def _plain_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    try:
        unpack = getattr(value, "unpack", None)
        return unpack() if unpack else str(value)
    except Exception:
        return None
