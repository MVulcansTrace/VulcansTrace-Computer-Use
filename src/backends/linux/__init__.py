"""Linux action backend.

Same interface as backends/win/__init__.py. Uses:
  - AT-SPI for control finding + programmatic actions (Action interface)
  - xdotool for window management + input injection fallback
  - mss for screenshots

Selector cascade:
  1. automation_id (from AT-SPI attributes or id property)
  2. name (AT-SPI accessible name)
  3. role + index (normalized role name)
  4. coordinate fallback (bbox center click)

Three-tier action execution:
  1. AT-SPI Action interface (doActionClick/doActionPress)
  2. AT-SPI Text interface (setContents for edit controls)
  3. xdotool input injection (coordinate click + type)

Architecture: the monolithic backend is split into focused mixins —
``WindowMixin``, ``InputMixin``, ``AtspiMixin``, ``CaptureMixin``,
``TreeMixin`` — composed here.  Module-level helper functions live in
``_helpers.py`` and are re-exported for backward compatibility.
"""

from __future__ import annotations

import hashlib  # noqa: F401 — re-exported for test monkeypatch compat
import os  # noqa: F401
import re  # noqa: F401
import shutil  # noqa: F401
import subprocess  # noqa: F401
import time  # noqa: F401
import functools
import inspect
from pathlib import Path  # noqa: F401
from typing import Any, Dict, List, Optional, Tuple

# ── Re-export module-level helpers (backward compat + monkeypatch target) ──
from . import _helpers
from ._helpers import (  # noqa: F401 — re-exported for tests & external callers
    _HAS_ATSPI,
    _ATSPI_ERR,
    Atspi,
    _TREE_CACHE_TTL,
    _xdotool,
    _xprop,
    _xwininfo,
    _xwininfo_geometry,
    _clipboard_targets,
    _targets_offer_text,
    _read_clipboard_text,
    _restore_clipboard_text,
    _clipboard_restore_receipt,
    _proc_parent_pid,
    _proc_pid_aliases,
    _pid_relation,
    _window_stacking_order,
    _animated_move,
    _action_count,
    _action_names,
    _do_action,
    _primary_action_index,
    _native_select,
    _is_accessible_enabled,
    _text_character_count,
    _text_read,
    _match_options,
)
from ..roles import normalize_atspi_role, is_actionable, is_input  # noqa: F401
from ...platform.contracts import ApplicationIdentity, WindowRef  # noqa: F401

# ── Mixin imports ────────────────────────────────────────────────────
from .windows import WindowMixin
from .input import InputMixin
from .atspi import AtspiMixin
from .capture import CaptureMixin
from .tree import TreeMixin


# ── Backend class ────────────────────────────────────────────────────

class LinuxBackend(WindowMixin, InputMixin, AtspiMixin, CaptureMixin, TreeMixin):
    """Linux backend implementing the same interface as WinBackend.

    Composed from focused mixins:
    - ``WindowMixin``  — launch, find/resolve/activate window, list, metadata
    - ``InputMixin``   — click, type, scroll, hover, drag, OCR click
    - ``AtspiMixin``   — AT-SPI tree walking, control finding, text, actions
    - ``CaptureMixin`` — screenshot, region capture, xwd fallback
    - ``TreeMixin``    — tree snapshots, subtree splice, control state
    """

    _find_title_re: Optional[str] = None

    def __init__(self):
        # ``_pid`` remains as a compatibility hint for existing callers.  It
        # must not be treated as a cross-subsystem identity: sandboxes can
        # expose different numeric PIDs through launch(), X11, and AT-SPI.
        self._pid: Optional[int] = None
        self._launch_pid: Optional[int] = None
        self._agent_pid: Optional[int] = None
        self._native_window_pid: Optional[int] = None
        self._atspi_pid: Optional[int] = None
        self._atspi_app_name: str = ""
        self._pid_provenance: Dict[str, str] = {}
        self._pid_relations: Dict[str, str] = {}
        self._identity_warnings: List[str] = []
        self._atspi_identity_candidates: List[Dict[str, Any]] = []
        self._prelaunch_window_ids: set[int] = set()
        self._proc: Optional[subprocess.Popen[Any]] = None
        self._window_id: Optional[int] = None
        self._atspi_window_title: str = ""
        # D-Bus address of an exact AT-SPI frame binding (windows.py pins it).
        self._atspi_frame_address: Optional[Dict[str, str]] = None
        self._app_accessible = None  # AT-SPI application object
        self._app_accessibles: Optional[List[Any]] = None  # all pid registrations
        # Production AT-SPI is attached by src.platform.factory and lives in
        # a subprocess.  _HAS_ATSPI is true only inside that worker.
        self._atspi = _HAS_ATSPI
        self._find_title_re = None
        self._walk_cache: Optional[Tuple[float, List[Tuple[Any, str, str, str]]]] = None
        self._scene_tree_cache: Dict[Any, Any] = {}
        self._last_tree_status: Optional[Dict[str, Any]] = None
        self._foreign_title_matches: List[Dict[str, Any]] = []
        # Optional isolated AT-SPI command worker (set by the platform
        # factory). Production tree walks and semantic actions are delegated
        # to this subprocess so a native segfault cannot kill the parent.
        # Native event registration uses a second, event-only worker created
        # lazily by start_event_stream(). Keeping the two libatspi clients
        # separate prevents a listener/main-loop stall from blocking fresh
        # snapshots or action receipts.
        self._a11y_client = None  # Optional[A11yClient]
        self._a11y_event_client = None  # Optional[A11yClient]
        # An authority-only worker owns a native event listener
        # and brackets snapshots taken by the separate command worker. The
        # split prevents tree reads from generating listener-local cache-fill
        # events while retaining a gap-free application-event window. It is
        # separate from the optional journal worker. Mutation boundaries clear
        # targeting caches but keep this worker alive; PID/window changes,
        # forced invalidation, lease failure, and teardown retire it.
        self._scene_cache_authority = None  # Optional[RemoteAtspiEventWatcher]
        self._scene_cache_authority_client = None  # Optional[A11yClient]
        self._scene_cache_authority_pid: Optional[int] = None
        self._scene_cache_authority_window: Optional[int] = None
        self._scene_cache_authority_error: str = ""
        self._worker_spawn_timing_archive: Dict[str, Dict[str, Any]] = {}
        self._a11y_generation = 0
        self._platform_managed = False
        self._platform_owner = None
        # Platform services (lazily created).  CaptureBroker wraps the
        # mss/xshm_ctypes/xwd chain with CaptureResult receipts; InputRouter
        # wraps input dispatch
        # with InputResult receipts and modifier safety.
        self._capture_broker = None  # Optional[CaptureBroker]
        self._input_router = None  # Optional[InputRouter]
        self._last_capture_result = None
        self._last_input_result = None
        #: Ownership and scope coordinate of the receipt in the slot above.
        #: A receipt may only classify the operation slice that produced it.
        self._last_input_receipt_slice: Optional[tuple] = None

    def window_process_pid(self) -> Optional[int]:
        """PID supplied by the native window system, if known."""
        return (
            getattr(self, "_native_window_pid", None)
            or getattr(self, "_pid", None)
        )

    def accessibility_process_pid(self) -> Optional[int]:
        """PID selected inside the AT-SPI registry, if known."""
        if getattr(self, "_atspi_identity_candidates", None):
            # Multiple registrations fit the attached native window. Falling
            # back to another subsystem's PID would silently pick one.
            return None
        refresh = getattr(self, "_refresh_provisional_atspi_identity", None)
        if callable(refresh):
            refresh()
        return (
            getattr(self, "_atspi_pid", None)
            or getattr(self, "_native_window_pid", None)
            or getattr(self, "_pid", None)
        )

    def application_identity(self, *, title: str = "") -> Dict[str, Any]:
        """Return source-qualified process evidence for the attachment."""
        identity = ApplicationIdentity(
            window_id=(
                str(self._window_id)
                if getattr(self, "_window_id", None) is not None
                else None
            ),
            title=title,
            launch_pid=getattr(self, "_launch_pid", None),
            agent_pid=getattr(self, "_agent_pid", None),
            window_pid=getattr(self, "_native_window_pid", None),
            atspi_pid=getattr(self, "_atspi_pid", None),
            authoritative=(
                "window_id"
                if getattr(self, "_window_id", None) is not None
                else "atspi_registration"
                if getattr(self, "_atspi_window_title", "")
                else "window_id"
            ),
            provenance=dict(getattr(self, "_pid_provenance", {}) or {}),
            relations=dict(getattr(self, "_pid_relations", {}) or {}),
            warnings=list(getattr(self, "_identity_warnings", []) or []),
        )
        return identity.to_dict()

    def attach_a11y_client(self, client) -> None:
        """Attach the worker supervisor used by production AT-SPI paths."""
        self._a11y_client = client
        self._a11y_generation = client.generation
        self._atspi = bool(client.alive)
        self._input_router = None
        client.add_restart_callback(self._on_a11y_restart)

    def _archive_worker_spawn_timing(self, role: str, client: Any) -> None:
        """Retain a worker's timing before its client reference is dropped."""

        consume = getattr(client, "consume_spawn_timing", None)
        if not callable(consume):
            return
        value = consume()
        if isinstance(value, dict) and int(value.get("count") or 0) > 0:
            archive = getattr(self, "_worker_spawn_timing_archive", None)
            if not isinstance(archive, dict):
                archive = {}
                self._worker_spawn_timing_archive = archive
            role_key = str(role)
            current = archive.get(role_key)
            if current is None:
                archive[role_key] = dict(value)
                return
            maxima = [
                float(item)
                for item in (current.get("max_ms"), value.get("max_ms"))
                if item is not None
            ]
            current.update(
                {
                    "count": int(current.get("count") or 0)
                    + int(value.get("count") or 0),
                    "failures": int(current.get("failures") or 0)
                    + int(value.get("failures") or 0),
                    "total_ms": round(
                        float(current.get("total_ms") or 0.0)
                        + float(value.get("total_ms") or 0.0),
                        1,
                    ),
                    "max_ms": round(max(maxima), 1) if maxima else None,
                    "last_spawn_ms": value.get("last_spawn_ms"),
                }
            )

    def consume_archived_worker_spawn_timing(self) -> List[Tuple[str, Dict[str, Any]]]:
        """Return and clear timings for workers retired before observation."""

        archive = getattr(self, "_worker_spawn_timing_archive", {}) or {}
        archived = list(archive.items()) if isinstance(archive, dict) else list(archive)
        self._worker_spawn_timing_archive = {}
        return archived

    def _on_a11y_restart(self, generation: int) -> None:
        """Invalidate every identity/cache derived from the old worker."""
        self._a11y_generation = int(generation)
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None
        self._scene_tree_cache = {}
        self._cache_revision = -1
        self._retire_scene_cache_authority()
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None and hasattr(watcher, "reset_revision"):
            watcher.reset_revision()
        self._last_tree_status = {
            "reason": "worker_restart",
            "truncated": True,
            "generation": generation,
        }

    @property
    def window_generation(self) -> int:
        """Generation stamped into window, input, and capture receipts."""
        client = getattr(self, "_a11y_client", None)
        return int(client.generation if client is not None else self._a11y_generation)

    def start_event_stream(self, callback, *, lightweight: bool = False):
        """Start events in a worker isolated from snapshots and actions."""
        command_client = getattr(self, "_a11y_client", None)
        if command_client is None:
            return super().start_event_stream(
                callback,
                lightweight=lightweight,
            )
        app_name = str(getattr(self, "_atspi_app_name", "") or "")
        if (
            "avalonia" in app_name.casefold()
            and os.environ.get("VTCU_ATSPI_EVENTS", "0") != "1"
        ):
            reason = (
                "Avalonia native AT-SPI events are disabled by default because "
                "listener registration makes authoritative tree walks unbounded; "
                "fresh-scene polling remains active (set VTCU_ATSPI_EVENTS=1 "
                "only for explicit event-stream qualification)"
            )
            self._event_stream_poll_only_reason = reason
            raise RuntimeError(reason)
        self._event_stream_poll_only_reason = ""
        pid = self.accessibility_process_pid()
        if pid is None:
            raise RuntimeError(
                "AT-SPI identity is unresolved; native window capture and "
                "OCR remain available"
            )
        from ...platform.a11y_client import RemoteAtspiEventWatcher

        old_watcher = getattr(self, "_semantic_event_watcher", None)
        if old_watcher is not None:
            try:
                old_watcher.stop()
            except Exception:
                pass
        old_client = getattr(self, "_a11y_event_client", None)
        if old_client is not None:
            self._archive_worker_spawn_timing("event", old_client)
            old_client.stop()

        event_client = self._new_a11y_event_client()
        try:
            event_client.start()
            watcher = RemoteAtspiEventWatcher(
                event_client, pid, callback
            ).start()
        except Exception:
            self._archive_worker_spawn_timing("event", event_client)
            event_client.stop()
            raise
        if not watcher.active:
            self._archive_worker_spawn_timing("event", event_client)
            event_client.stop()
            raise RuntimeError(watcher.error or "remote AT-SPI event stream failed")
        self._a11y_event_client = event_client
        self._semantic_event_watcher = watcher
        return watcher

    @staticmethod
    def _new_a11y_event_client():
        """Create the dedicated event worker supervisor.

        Kept as a seam so tests can prove worker separation without spawning
        a real accessibility process.
        """
        from ...platform.a11y_client import A11yClient

        return A11yClient()

    @staticmethod
    def _new_scene_cache_authority_client():
        """Create the isolated event worker that issues certificates."""
        from ...platform.a11y_client import A11yClient

        return A11yClient()

    def _ensure_scene_cache_authority(self, pid: int):
        """Return one bounded event-only snapshot authority.

        This authority is intentionally not the semantic event journal. It
        may stay alive across mutation boundaries, but targeting caches are
        still cleared and the next observation takes a fresh bracketed read.
        Unknown startup or listener state returns ``None`` and the caller
        performs the ordinary fail-closed command-worker walk.
        """
        if (
            os.environ.get("VTCU_WALK_CACHE", "").lower() == "off"
            or not getattr(self, "_platform_managed", False)
        ):
            return None
        window_id = getattr(self, "_window_id", None)
        authority = getattr(self, "_scene_cache_authority", None)
        if (
            authority is not None
            and getattr(authority, "alive", False)
            and getattr(self, "_scene_cache_authority_pid", None) == int(pid)
            and getattr(self, "_scene_cache_authority_window", None) == window_id
        ):
            touch_lease = getattr(authority, "_touch_lease", None)
            if callable(touch_lease):
                touch_lease()
            # A3 diagnostic: a live authority means no spawn cost this walk.
            if os.environ.get("VTCU_AUTHORITY_TIMING", "").strip().lower() in (
                "1",
                "true",
                "on",
                "yes",
            ):
                self._scene_cache_authority_spawn_ms = 0.0
            return authority

        self._retire_scene_cache_authority()
        client = self._new_scene_cache_authority_client()
        # A3 diagnostic (L5R task-latency plan): flag-gated spawn wall.
        _timing_on = os.environ.get("VTCU_AUTHORITY_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        _spawn_t0 = time.monotonic() if _timing_on else 0.0
        try:
            client.start()
            from ...platform.a11y_client import RemoteAtspiEventWatcher

            lease_seconds = float(
                os.environ.get("VTCU_SCENE_AUTHORITY_LEASE_S", "30.0")
            )
            authority = RemoteAtspiEventWatcher(
                client,
                int(pid),
                lambda _event: None,
                lease_seconds=max(1.0, lease_seconds),
                stop_client_on_stop=True,
                transition_on_any_event=True,
                lightweight_events=True,
            ).start()
            if not authority.alive:
                raise RuntimeError(
                    authority.error or "scene-cache authority did not start"
                )
        except Exception as exc:
            self._scene_cache_authority_error = (
                f"{type(exc).__name__}: {exc}"
            )
            self._archive_worker_spawn_timing("authority", client)
            client.stop()
            self._scene_cache_authority = None
            self._scene_cache_authority_client = None
            self._scene_cache_authority_pid = None
            self._scene_cache_authority_window = None
            return None
        self._scene_cache_authority = authority
        self._scene_cache_authority_client = client
        self._scene_cache_authority_pid = int(pid)
        self._scene_cache_authority_window = window_id
        self._scene_cache_authority_error = ""
        if _timing_on:
            self._scene_cache_authority_spawn_ms = round(
                (time.monotonic() - _spawn_t0) * 1000.0, 1
            )
        return authority

    def get_transition_waker(self):
        """Expose an already-bound certificate authority as a settle hint.

        This method never creates an authority. The caller may use a native
        structural event to end a bounded settle early, but the event is not
        cache-freshness or action-success proof; the normal post-action fresh
        observation remains mandatory. Any identity or lifecycle uncertainty
        returns ``None`` and the session keeps its ordinary timeout path.
        """
        if os.environ.get("VTCU_WALK_CACHE", "").lower() == "off":
            return None
        authority = getattr(self, "_scene_cache_authority", None)
        if authority is None or not getattr(authority, "alive", False):
            return None
        pid = self.accessibility_process_pid()
        if (
            pid is None
            or getattr(self, "_scene_cache_authority_pid", None) != int(pid)
            or getattr(self, "_scene_cache_authority_window", None)
            != getattr(self, "_window_id", None)
        ):
            return None
        touch_lease = getattr(authority, "_touch_lease", None)
        if callable(touch_lease):
            touch_lease()
        return authority

    def _retire_scene_cache_authority(self) -> None:
        """Stop the bounded certificate authority and release its worker."""
        authority = getattr(self, "_scene_cache_authority", None)
        client = getattr(self, "_scene_cache_authority_client", None)
        self._scene_cache_authority = None
        self._scene_cache_authority_client = None
        self._scene_cache_authority_pid = None
        self._scene_cache_authority_window = None
        if authority is not None:
            try:
                authority.stop()
            except Exception:
                pass
        if client is not None:
            self._archive_worker_spawn_timing("authority", client)
            try:
                client.stop()
            except Exception:
                pass

    def close_platform_services(self) -> None:
        """Release worker/process resources owned by the platform factory.

        One resource at a time: stopped, then forgotten. A teardown that an
        interruption stops part-way therefore still names everything it has
        not finished, and running it again finishes exactly that - each
        stop is safe to repeat. Forgetting them all at
        the end left an interrupted teardown holding stopped services as
        if they were live."""
        self._retire_scene_cache_authority()
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None:
            try:
                watcher.stop()
            except Exception:
                pass
            self._semantic_event_watcher = None
        event_client = getattr(self, "_a11y_event_client", None)
        if event_client is not None:
            self._archive_worker_spawn_timing("event", event_client)
            event_client.stop()
            self._a11y_event_client = None
        router = getattr(self, "_input_router", None)
        if router is not None:
            router.close()
            self._input_router = None
        broker = getattr(self, "_capture_broker", None)
        if broker is not None:
            broker.close()
            self._capture_broker = None
        client = getattr(self, "_a11y_client", None)
        if client is not None:
            self._archive_worker_spawn_timing("command", client)
            client.stop()
            self._a11y_client = None
        self._atspi = False
        anchor_watch = getattr(self, "_anchor_watch", None)
        if anchor_watch is not None:
            anchor_watch.close()
            self._anchor_watch = None
        pending_close = getattr(self, "_pending_close_store", None)
        if pending_close is not None:
            # The close fence is backend-local: ending the backend ends its
            # records and the destruction watches that stand behind them.
            pending_close.close()
            self._pending_close_store = None
            self._pending_native_closes = None

    @property
    def capture_broker(self):
        """Lazily-created :class:`CaptureBroker` for receipt-bearing capture."""
        broker = getattr(self, "_capture_broker", None)
        if broker is None:
            from ...platform.capture_broker import CaptureBroker
            broker = CaptureBroker(
                window_id=str(self._window_id) if self._window_id else None,
                xwd_capture=self._capture_window_xwd,
                window_geometry=self._window_geometry,
            )
            self._capture_broker = broker
        return broker

    @property
    def input_router(self):
        """Lazily-created :class:`InputRouter` for receipt-bearing input."""
        router = getattr(self, "_input_router", None)
        if router is None:
            from ...platform.input_router import InputRouter
            router = InputRouter(
                backend=self,
                a11y_client=getattr(self, "_a11y_client", None),
            )
            self._input_router = router
        return router

    def consume_input_result(self, *, ownership=None, since=None):
        """Return and clear the latest receipt-bearing input result.

        The slot is always drained, so a stale receipt can never survive
        into a later operation. ``ownership``/``since`` narrow what the
        caller is willing to ACCEPT: a classifier asking about a PRIMARY
        mutation must not be answered by an AUXILIARY preparation's
        receipt, nor by one minted before its own slice began.
        """
        result = self._last_input_result
        owner, coordinate = self._last_input_receipt_slice or (None, None)
        self._last_input_result = None
        self._last_input_receipt_slice = None
        if result is None:
            return None
        if ownership is not None and owner is not None and owner != ownership:
            return None
        if since is not None and coordinate is not None and coordinate < since:
            return None
        return result

    def consume_capture_result(self):
        """Return and clear the latest receipt-bearing capture result."""
        result = self._last_capture_result
        self._last_capture_result = None
        return result


_WORKER_READ_METHODS = {
    "snapshot_tree",
    "snapshot_scene_tree",
    "snapshot_subtree",
    "snapshot_subtree_refresh",
    "get_control_state",
    "probe_control_selected",
    "control_coords",
}

_WORKER_MUTATING_METHODS = {
    "click",
    "hover",
    "drag",
    "click_tab",
    "set_text",
    "focus",
    "toggle",
    "set_expanded",
    "scroll_into_view",
    "select_combo",
    "select_option",
    "select_row",
    "select_cell",
    "activate",
    "set_value",
    "invoke_menu_item",
}

def _map_action_family(method_name: str) -> str:
    name = method_name.lower()
    if name in {"click", "click_tab"}:
        return "click"
    if name in {"set_text", "type_text"}:
        return "text_entry"
    if name in {
        "toggle",
        "select_combo",
        "select_option",
        "select_row",
        "select_cell",
        "set_value",
    }:
        return "selection"
    if name in {"scroll", "scroll_into_view"}:
        return "scroll"
    if name == "set_expanded":
        return "expand_collapse"
    if name == "focus":
        return "focus"
    if name in {
        "click_at",
        "hover",
        "hover_at",
        "hover_text",
        "drag",
        "ocr_click",
        "press_key",
    }:
        return "coordinate_input"
    # activate/invoke_menu_item can navigate, open a dialog, or mutate
    # provider-specific state. Do not misclassify an ambiguous mutation as a
    # click; unknown families remain ineligible for any future proof matrix.
    return "unknown"



def _worker_dispatch(method_name, original, *, mutating):
    """Wrap inherited legacy methods with worker dispatch in production."""

    @functools.wraps(original)
    def wrapped(self, *args, **kwargs):
        client = getattr(self, "_a11y_client", None)
        if method_name == "snapshot_scene_tree" and client is not None:
            # TreeMixin owns the event/generation/window-scoped parent cache
            # and delegates the actual isolated walk through client.snapshot.
            return original(self, *args, **kwargs)
        if client is None or os.environ.get("VTCU_ATSPI_WORKER") == "1":
            return original(self, *args, **kwargs)
        pid = self.accessibility_process_pid()
        if pid is None:
            if method_name in {"snapshot_tree", "snapshot_scene_tree"}:
                self._last_tree_status = {
                    "reason": "identity_ambiguous",
                    "truncated": True,
                }
                return []
            raise RuntimeError(
                "AT-SPI identity is unresolved; use the attached window's "
                "OCR/visual targets or choose an unambiguous native window"
            )
        is_settle_probe = method_name == "probe_control_selected"
        if is_settle_probe:
            deadline_ms = 200
        elif method_name in {
            "snapshot_tree",
            "snapshot_scene_tree",
            "snapshot_subtree",
            "snapshot_subtree_refresh",
        }:
            deadline_ms = 90_000
        else:
            deadline_ms = 30_000
        if mutating:
            self._last_action_family = _map_action_family(method_name)
        try:
            return client.backend_call(
                method_name,
                pid=pid,
                window_id=self.window_id,
                atspi_root=getattr(self, "_atspi_root", None),
                atspi_path=getattr(self, "_atspi_path", None),
                atspi_title=getattr(self, "_atspi_window_title", ""),
                atspi_address=getattr(self, "_atspi_frame_address", None),
                # A mutating call carries the ambient operation grant and a
                # fresh dispatch id (the client attaches them); the worker
                # refuses any input-capable request without one, and nothing
                # is rebuilt from this backend's attachment state.
                args=list(args),
                kwargs=kwargs,
                mutating=mutating,
                deadline_ms=deadline_ms,
                retry_read=not is_settle_probe,
            )
        finally:
            if mutating:
                # A failed worker mutation may still have reached the target.
                # Invalidate on success, deterministic refusal, and unknown
                # outcome alike so no parent-side scene entry crosses the
                # mutation boundary.
                self.invalidate_caches()

    return wrapped


for _method_name in sorted(_WORKER_READ_METHODS | _WORKER_MUTATING_METHODS):
    _original = getattr(LinuxBackend, _method_name)
    setattr(
        LinuxBackend,
        _method_name,
        _worker_dispatch(
            _method_name,
            _original,
            mutating=_method_name in _WORKER_MUTATING_METHODS,
        ),
    )


_RECEIPT_INPUT_METHODS = _WORKER_MUTATING_METHODS | {
    "click_at",
    "hover_at",
    "hover_text",
    "ocr_click",
    "scroll",
    "press_key",
    "type_text",
    "switch_window",
    "resize_window",
    "close_window",
    "close_app",
    "maximize",
}


def _input_receipt_dispatch(method_name, original):
    """Preserve the legacy return value while recording an InputResult."""

    signature = inspect.signature(original)

    @functools.wraps(original)
    def wrapped(self, *args, **kwargs):
        if (
            not getattr(self, "_platform_managed", False)
            or os.environ.get("VTCU_ATSPI_WORKER") == "1"
        ):
            return original(self, *args, **kwargs)
        router = self.input_router
        if getattr(router, "_dispatching", False):
            return original(self, *args, **kwargs)
        try:
            bound = signature.bind(self, *args, **kwargs)
            bound.apply_defaults()
            requested = {
                key: value
                for key, value in bound.arguments.items()
                if key not in {"self", "text"}
            }
            if "text" in bound.arguments:
                requested["text_length"] = len(str(bound.arguments["text"]))
        except Exception:
            requested = {"args": len(args), "kwargs": sorted(kwargs)}

        resolved = None
        if method_name in {"click_at", "hover_at"}:
            x = requested.get("x", args[0] if args else None)
            y = requested.get("y", args[1] if len(args) > 1 else None)
            if x is not None and y is not None:
                resolved = {"x": int(x), "y": int(y)}
        key = str(requested.get("key") or "")
        clear_before = not (
            method_name == "press_key" and router._is_combo(key)
        )
        self._last_action_family = _map_action_family(method_name)
        # Reset the intra-leg counters so marks made by a previous leg can
        # never be attributed here; nested dispatch is guarded above by
        # router._dispatching, so these counters belong to this leg alone.
        from ...platform.dispatch_scope import (
            AUXILIARY,
            PRIMARY,
            UNKNOWN,
            YES,
            DispatchLeg,
            current_ownership,
            current_scope,
            merge_verdict,
        )
        scope = current_scope()
        if scope is not None:
            # Marks made BEFORE this leg do not belong to it - but they are
            # not nothing either. Draining and DISCARDING them threw away
            # real evidence: `act`'s auto-scroll runs wheel-less of any
            # wrapper (`scroll` is not a receipt method), so its auxiliary
            # xdotool marks sat in the counters, and the next wrapped leg
            # zeroed them. A prep scroll that really moved the viewport then
            # published `auxiliary: false`, and with a pre-primitive target
            # miss the request read as retry-safe over a desktop it had
            # itself moved. Each ownership's pre-leg marks become legs of
            # their own, AT THEIR OWN sequence coordinate. Re-filing them
            # with a fresh coordinate was the same bug one level up: a
            # later field's slice, whose baseline was taken before this
            # wrapper ran, then saw an earlier field's primitive as its own.
            for _ownership in (PRIMARY, AUXILIARY):
                scope.fold_marks_into_legs(
                    _ownership,
                    method=f"pre:{method_name}",
                    detail="recorded before the enclosing leg began",
                )
        leg_baseline = len(scope) if scope is not None else 0

        leg_ownership = current_ownership()

        def _leg_dispatched() -> Optional[bool]:
            # sure>0 -> YES; unsure>0 -> UNKNOWN; else NO (the contract's
            # aggregation rule for one leg) - but the counters are only the
            # in-process half of the evidence. A cross-boundary mark from the
            # AT-SPI worker arrives as a merged LEG and bumps no counter, so
            # reading counters alone published `input.dispatched: false` beside
            # a top-level `true` in one payload. The receipt reads both.
            #
            # Only THIS leg's ownership is consumed for its own verdict.
            # Auxiliary primitives invoked inside the leg (a focus grab
            # before a write) are recorded separately, so a leg that
            # prepared and then refused does not report the preparation as
            # the requested mutation.
            if scope is None:
                return False
            other = AUXILIARY if leg_ownership == PRIMARY else PRIMARY
            other_sure, other_unsure = scope.take_marks(other)
            if other_sure or other_unsure:
                scope.record(
                    DispatchLeg(
                        method=f"{method_name}:{other}",
                        dispatched=YES if other_sure else UNKNOWN,
                        ownership=other,
                        detail="invoked inside the enclosing leg",
                    )
                )
            sure, unsure = scope.take_marks(leg_ownership)
            counted = True if sure > 0 else (None if unsure > 0 else False)
            return merge_verdict(
                counted, scope.verdict(since=leg_baseline, ownership=leg_ownership)
            )

        try:
            raw, receipt = router.dispatch_operation(
                action=method_name,
                operation=lambda: original(self, *args, **kwargs),
                requested=requested,
                resolved_screen=resolved,
                generation=self.window_generation,
                clear_before=clear_before,
            )
            receipt.dispatched = _leg_dispatched()
            if scope is not None:
                scope.record(
                    DispatchLeg(
                        method=method_name,
                        dispatched=receipt.dispatched,
                        # Inherited, never pinned: this same wrapper runs for
                        # a click the caller asked for and for a recovery
                        # Escape issued on that click's behalf.
                        ownership=current_ownership(),
                    )
                )
            # Identity first, slot second: a receipt must never be reachable
            # through the slot for even one statement wearing the ownership
            # and coordinate of the operation it replaced.
            self._last_input_receipt_slice = (
                current_ownership(),
                len(scope) if scope is not None else 0,
            )
            self._last_input_result = receipt
            return raw
        except Exception as exc:
            from ...platform.contracts import InputResult

            dispatched = _leg_dispatched()
            if scope is not None:
                scope.record(
                    DispatchLeg(
                        method=method_name,
                        dispatched=dispatched,
                        ownership=current_ownership(),
                    )
                )
            failed = InputResult(
                driver="unknown",
                action=method_name,
                outcome=getattr(exc, "outcome", "not_applied"),
                requested=requested,
                resolved_screen=resolved,
                window_generation=self.window_generation,
                detail=str(exc),
                timing=dict(getattr(exc, "timing", {}) or {}),
                dispatched=dispatched,
            )
            # Same order on the failing path: the exception receipt is the
            # one most easily mistaken for the preparation's.
            self._last_input_receipt_slice = (
                current_ownership(),
                len(scope) if scope is not None else 0,
            )
            self._last_input_result = failed
            raise

    return wrapped


for _method_name in sorted(_RECEIPT_INPUT_METHODS):
    _original = getattr(LinuxBackend, _method_name)
    setattr(
        LinuxBackend,
        _method_name,
        _input_receipt_dispatch(_method_name, _original),
    )
