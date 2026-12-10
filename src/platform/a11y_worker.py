"""Isolated AT-SPI worker process.

This is the only production process allowed to import GI/libatspi.  It owns
AT-SPI discovery, semantic actions, control-state reads, and native event
registration.  The parent communicates using one-request/one-response JSONL.
"""

from __future__ import annotations

from collections import deque
import contextlib
import json
import os
import select
import sys
import threading
import time
import traceback
import uuid
from typing import TYPE_CHECKING, Any, Deque, Dict, List, Mapping, Optional, Tuple

from ..backends.visual_policy import AttachedVisualInputRefused
from .contracts import AuthorityRefusedError, CoordinateAuthorityError, InputError, RouteUnavailableError
from . import authority as _authority
from . import helper_domain as _helper_domain

if TYPE_CHECKING:
    from .dispatch_scope import ExecutionEvidence

_GENERATION = 1
#: This process's instance identity. Minted once per worker process and
#: published in the init reply: a grant binds it, so a grant admitted
#: against an earlier worker never executes in its replacement.
_WORKER_INSTANCE_ID = uuid.uuid4().hex
_LEDGER = _authority.GrantLedger(_WORKER_INSTANCE_ID)
_BACKEND: Any = None
_EVENT_WATCHER: Any = None
_EVENT_LIGHTWEIGHT: bool = False
# In-worker watcher arm counter; increments on every (re)arm so a revision
# certificate can detect a listener that was stopped and restarted.
_WATCHER_EPOCH: int = 0
_EVENTS: Deque[Dict[str, Any]] = deque(maxlen=2_000)
_EVENT_LOCK = threading.Lock()

_READ_METHODS = {
    "snapshot_tree",
    "snapshot_scene_tree",
    "snapshot_subtree",
    "snapshot_subtree_refresh",
    "get_control_state",
    "probe_control_selected",
    "control_coords",
    "associate_popup_receipt",
    "popup_selection_hit_test",
}

_MUTATING_METHODS = {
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
    "popup_selection_arm",
    "popup_selection_dispatch",
    "popup_selection_close",
}

_BACKEND_METHODS = _READ_METHODS | _MUTATING_METHODS | {"invalidate_caches"}

_NOT_APPLIED_ERROR_PREFIXES = (
    "No control found matching",
    "DataGrid row not found",
    "DataGrid column not found",
    "DataGrid column index ",
    "DataGrid row is ambiguous",
    "DataGrid column is ambiguous",
)

# Dispatch facts cannot ride a ContextVar across this process boundary and the
# backend mints no receipts, so the worker runs each request inside its OWN
# execution recorder and serializes the resulting scoped evidence; the parent
# merges it into its own scope.
#
# The recorder is worker-local by construction: `begin_request_scope` installs
# it as the ambient scope of THIS process, so the fine-grained `mark()` calls
# the Linux backend already makes at real primitive boundaries (DoAction,
# GrabFocus, setContents, scroll_to, Value set, xdotool verbs) feed it
# directly. Nothing is counted for merely entering a mutating method: a target
# lookup that fails before any primitive runs leaves the recorder at NO, which
# is the whole point of the boundary rule.
# The scope object itself is owned by the request loop in `main`.


def _respond(request_id: str, status: str, **kwargs: Any) -> None:
    message: Dict[str, Any] = {
        "id": request_id,
        "status": status,
        "generation": _GENERATION,
    }
    message.update(kwargs)
    sys.stdout.write(json.dumps(message, default=str) + "\n")
    sys.stdout.flush()


def _error_outcome(
    request: Dict[str, Any], exc: Exception, evidence: Optional[ExecutionEvidence] = None,
) -> str:
    """Classify a handled worker error without guessing a mutation succeeded.

    Transport loss remains ``unknown`` in the supervisor.  Inside a live
    worker, a narrow set of target/row lookup failures is known to happen
    before input dispatch and can safely enable selector or visual fallback.
    So is any failure of a request whose own recorder (``evidence``) measured
    nothing - no primitive, no effect, nothing unresolved: an ``unknown``
    over it contradicted the evidence the same reply carried, the reply was
    refused as inconsistent, and the harness stopped a model's run on that
    refusal. Every other handled mutation stays conservative.
    """
    explicit = getattr(exc, "outcome", None)
    if explicit in {"applied", "not_applied", "unknown"}:
        # An explicit ``not_applied`` from the helper that failed
        # last never erases an effect this request already applied or may
        # have applied (a preparatory expansion, a lost-reply write).
        return str(_authority.monotonic_outcome(str(explicit), _authority_effects(request)))

    op = str(request.get("op") or "")
    method = str(request.get("method") or "")
    mutating = op == "do_action" or (
        op == "backend_call" and method in _MUTATING_METHODS
    )
    if not mutating:
        return "not_applied"

    message = str(exc)
    if any(message.startswith(prefix) for prefix in _NOT_APPLIED_ERROR_PREFIXES) or (
        evidence is not None and evidence.is_empty()
    ):
        return str(_authority.monotonic_outcome("not_applied", _authority_effects(request)))
    return "unknown"


def _initialize_atspi() -> Dict[str, Any]:
    """Import and initialize GI before the parent accepts this worker."""
    os.environ["VTCU_ATSPI_WORKER"] = "1"
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    Atspi.init()
    Atspi.set_timeout(
        int(os.environ.get("VT_ATSPI_CALL_TIMEOUT_MS", "1000")),
        int(os.environ.get("VT_ATSPI_STARTUP_TIMEOUT_MS", "1000")),
    )
    return {
        "ready": True,
        "pid": os.getpid(),
        "atspi_version": getattr(Atspi, "_version", "2.0"),
        "worker_instance_id": _WORKER_INSTANCE_ID,
        "grant_protocol_version": _authority.PROTOCOL_VERSION,
    }


def _ensure_backend(
    pid: Optional[int] = None,
    window_id: Optional[str] = None,
    atspi_root: Optional[int] = None,
    atspi_path: Optional[List[int]] = None,
    atspi_title: Optional[str] = None,
    atspi_address: Optional[Dict[str, str]] = None,
) -> Any:
    global _BACKEND
    if _BACKEND is None:
        from src.backends.linux import LinuxBackend

        _BACKEND = LinuxBackend()
        _BACKEND._atspi = True
    if pid is not None:
        pid_int = int(pid)
        if getattr(_BACKEND, "_pid", None) != pid_int:
            _BACKEND._pid = pid_int
            _BACKEND._app_accessible = None
            _BACKEND._app_accessibles = None
            _BACKEND._walk_cache = None
            _BACKEND._scene_tree_cache = {}

    previous_window_id = getattr(_BACKEND, "_window_id", None)
    if window_id not in (None, ""):
        try:
            target_wid = int(str(window_id), 0)
        except (TypeError, ValueError):
            target_wid = int(window_id)
    else:
        target_wid = None

    if target_wid != previous_window_id:
        _BACKEND._window_id = target_wid
        _BACKEND._scene_tree_cache = {}

    # Propagate complete native top-level binding
    previous_root = getattr(_BACKEND, "_atspi_root", None)
    previous_path = getattr(_BACKEND, "_atspi_path", None)
    previous_title = getattr(_BACKEND, "_atspi_window_title", "")
    previous_address = getattr(_BACKEND, "_atspi_frame_address", None)

    new_root = int(atspi_root) if atspi_root is not None else None
    new_path = list(atspi_path) if atspi_path is not None else None
    new_title = str(atspi_title or "")
    new_address = dict(atspi_address) if atspi_address else None

    if (
        new_root != previous_root
        or new_path != previous_path
        or new_title != previous_title
        or new_address != previous_address
    ):
        _BACKEND._atspi_root = new_root
        _BACKEND._atspi_path = new_path
        _BACKEND._atspi_window_title = new_title
        _BACKEND._atspi_frame_address = new_address
        _BACKEND._app_accessible = None
        _BACKEND._app_accessibles = None
        _BACKEND._walk_cache = None
        _BACKEND._scene_tree_cache = {}

    # A pinned frame is proven fresh before any op runs, not only where a
    # walk starts at the frame: the snapshot scopes the whole application by
    # path position, and control lookups follow absolute scene paths from the
    # application root (_find_control_at_path) that begin with the frame's
    # index. After the bound frame closes its same-titled sibling inherits
    # that index, and the sibling's identical controls pass name/role
    # revalidation.
    if new_address and new_root is not None:
        _BACKEND._resolve_bound_frame()

    return _BACKEND


def _op_health(_params: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "alive": True,
        "pid": os.getpid(),
        "atspi_ready": True,
        "worker_instance_id": _WORKER_INSTANCE_ID,
        # This worker's end of its helper channel: a worker can be alive and
        # AT-SPI-ready while every covered helper it would run refuses.
        "helper_channel": _helper_domain.worker_channel_status(),
    }


def _top_level_extents(child: Any, Atspi: Any) -> Optional[Dict[str, Any]]:
    """A top level's AT-SPI size under each coordinate type that answers:
    ``{"window": [w, h], "screen": [w, h]}`` (GTK and Avalonia report one
    size under both; Qt 5's WINDOW size adds the frame's screen offset, its
    SCREEN size is the frame's). Read-only; ``None`` when neither is
    readable."""
    sizes: Dict[str, Any] = {}
    for label, coord in (("window", Atspi.CoordType.WINDOW), ("screen", Atspi.CoordType.SCREEN)):
        try:
            component = child.get_component_iface()
            if component is None:
                return None
            rect = component.get_extents(coord)
            width, height = int(rect.width), int(rect.height)
        except Exception:
            continue
        if width > 0 and height > 0:
            sizes[label] = [width, height]
    return sizes or None


#: Seconds of provider calls one ``list_apps`` read spends before it lists
#: the remaining applications by pid only (``read: "unread"``); the
#: application whose frames are being matched (``extents_pid``) is always
#: read. Keeps the read inside its caller's 5 s deadline however many
#: registered applications stop answering.
_LIST_APPS_BUDGET_S = 3.0

#: Times one ``list_apps`` read compares what it listed with the registry
#: before it gives up on a registry that never holds still.
_LIST_APPS_REGISTRY_PASSES = 4


def _call_timeout_s() -> float:
    try:
        return max(0.05, int(os.environ.get("VT_ATSPI_CALL_TIMEOUT_MS", "1000")) / 1000.0)
    except ValueError:
        return 1.0


def _op_list_apps(params: Dict[str, Any]) -> Dict[str, Any]:
    """The accessibility registry, one row per registered application.

    Every application is listed with its pid (which the bus daemon, not the
    application, answers). An application that stops answering costs one
    provider timeout, not one per field: its first unanswered call - an
    error answer or a call slower than most of the provider timeout - marks
    it ``read: "unresponsive"`` and nothing more is asked of it. Without
    that, each silent application cost a timeout per field read, two of them
    exceeded the caller's deadline, the worker was replaced and the replay
    timed out too (reproduced on the WSLg host bus with
    probe-owned stalled applications). A row whose read stopped is never
    dropped: absence from this list would read as "not registered".

    The registry is a list that changes while it is read: an application
    that exits shifts every later position, so walking it by position while
    asking applications questions skipped a live application and still
    answered as if the list were whole. The applications are
    therefore taken as objects from one stable sweep of the registry
    (:func:`_helpers._registry_applications`), read, and compared with a
    fresh sweep: one that registered meanwhile gets its row, one that left
    loses it, and the rows returned are exactly the registry as last swept,
    in its order. A registry that still differs after the last comparison
    raises - the caller sees a failed read, never a partial list presented
    as whole."""
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi
    from src.backends.linux._helpers import _accessible_address, _app_toolkit, _registry_applications
    from src.backends.roles import normalize_atspi_role

    # Only the application whose frame is being matched to a native window
    # pays for the extra extents read.
    raw_extents_pid = (params or {}).get("extents_pid")
    try:
        extents_pid = int(raw_extents_pid) if raw_extents_pid is not None else None
    except (TypeError, ValueError):
        extents_pid = None
    slow = 0.75 * _call_timeout_s()
    started = time.monotonic()
    desktop = Atspi.get_desktop(0)

    def read_row(app: Any) -> Dict[str, Any]:
        try:
            raw_pid = app.get_process_id()
            app_pid = int(raw_pid) if raw_pid is not None else None
        except Exception:
            app_pid = None
        row: Dict[str, Any] = {"name": "", "pid": app_pid, "child_count": -1, "toolkit": "",
                               "windows": [], "top_levels": [], "read": "complete"}
        target = extents_pid is not None and app_pid == extents_pid
        if not target and time.monotonic() - started > _LIST_APPS_BUDGET_S:
            row["read"] = "unread"
            return row
        try:
            call = time.monotonic()
            child_count = int(app.get_child_count())
            if child_count < 0 or time.monotonic() - call > slow:
                row["read"] = "unresponsive"
                return row
            row["child_count"] = child_count
            call = time.monotonic()
            row["name"] = app.get_name() or ""
            row["toolkit"] = _app_toolkit(app)
            if time.monotonic() - call > 2 * slow:
                row["read"] = "unresponsive"
                return row
        except Exception:
            row["read"] = "failed"
            return row
        windows = row["windows"]
        top_levels = row["top_levels"]
        for child_index in range(child_count):
            if row["read"] != "complete":
                break
            call = time.monotonic()
            try:
                child = app.get_child_at_index(child_index)
                if child is None:
                    continue
                child_name = child.get_name() or ""
                windows.append(child_name)

                # Gather visible top level facts conservatively
                state_set = None
                try:
                    state_set = child.get_state_set()
                except Exception:
                    pass

                is_visible = True
                is_modal = False
                is_focused = False
                focused_provenance = None
                if state_set is not None:
                    try:
                        if state_set.contains(Atspi.StateType.DEFUNCT):
                            continue
                    except Exception:
                        pass
                    try:
                        is_visible = bool(
                            state_set.contains(Atspi.StateType.VISIBLE)
                            or state_set.contains(Atspi.StateType.SHOWING)
                        )
                    except Exception:
                        is_visible = True
                    try:
                        is_modal = bool(state_set.contains(Atspi.StateType.MODAL))
                    except Exception:
                        pass
                    try:
                        if state_set.contains(Atspi.StateType.ACTIVE):
                            is_focused = True
                            focused_provenance = "top_level_active"
                        elif state_set.contains(Atspi.StateType.FOCUSED):
                            is_focused = True
                            focused_provenance = "top_level_focused"
                        elif is_modal:
                            # Only scan descendants for focused signal if top level is modal
                            queue = [child]
                            checked = 0
                            while queue and checked < 32:
                                curr = queue.pop(0)
                                checked += 1
                                if curr is not child:
                                    try:
                                        c_states = curr.get_state_set()
                                        if c_states and c_states.contains(Atspi.StateType.FOCUSED):
                                            is_focused = True
                                            desc_role = curr.get_role_name() or ""
                                            desc_name = curr.get_name() or ""
                                            focused_provenance = f"descendant:{desc_role}:{desc_name}"
                                            break
                                    except Exception:
                                        pass
                                try:
                                    cc = curr.get_child_count()
                                    for ci in range(min(cc, 16)):
                                        c_node = curr.get_child_at_index(ci)
                                        if c_node is not None:
                                            queue.append(c_node)
                                except Exception:
                                    pass
                    except Exception:
                        pass

                if not is_visible:
                    continue

                raw_role = ""
                try:
                    raw_role = child.get_role_name() or ""
                except Exception:
                    pass
                role = normalize_atspi_role(raw_role) or raw_role or "window"

                # Native window ownership cannot be proven across disparate identity
                # namespaces from AT-SPI accessible objects alone; retain unknown.
                owner = None
                entry = {
                    "title": child_name,
                    "role": role,
                    "modal": is_modal,
                    "focused": is_focused,
                    "focused_provenance": focused_provenance,
                    "atspi_root": 0,  # set from the final registry order below
                    "atspi_path": [child_index],
                    "owner": owner,
                    # The frame's D-Bus address: the one identity a
                    # positional atspi_path and a shared title lack.
                    "a11y_address": _accessible_address(child),
                }
                if target:
                    entry["extents"] = _top_level_extents(child, Atspi)
                top_levels.append(entry)
            except Exception:
                continue
            finally:
                # A top level that took most of a timeout means the
                # application stopped answering mid-read: what was read
                # stays, the rest is marked unread rather than waited for.
                if time.monotonic() - call > 2 * slow:
                    row["read"] = "unresponsive"
        return row

    # id() is a sound key here: every application object read stays
    # referenced by ``rows`` until the read returns.
    rows: Dict[int, Tuple[Any, Dict[str, Any]]] = {}
    for _ in range(_LIST_APPS_REGISTRY_PASSES):
        registered = _registry_applications(desktop)
        unvisited = [app for app in registered if id(app) not in rows]
        if not unvisited:
            break
        for app in unvisited:
            rows[id(app)] = (app, read_row(app))
    else:
        raise RuntimeError(
            "the accessibility registry changed during every one of "
            f"{_LIST_APPS_REGISTRY_PASSES} reads; no complete inventory was read"
        )
    apps = []
    pid_counts: Dict[int, int] = {}
    for app in registered:
        row = rows[id(app)][1]
        app_pid = row["pid"]
        if app_pid is not None:
            # Ordinal among the registrations sharing this pid, in the
            # order of the registry the rows describe.
            atspi_root = pid_counts.get(app_pid, 0)
            pid_counts[app_pid] = atspi_root + 1
            for entry in row["top_levels"]:
                entry["atspi_root"] = atspi_root
        apps.append(row)
    return {"apps": apps}


def _pause_events_for_fresh_read(backend: Any) -> bool:
    """Stop the in-worker event watcher so the read cannot go stale.

    With an AT-SPI listener registered, libatspi serves accessible state
    from its client-side cache, and in this main-loop-less RPC worker the
    invalidation signals are not reliably dispatched — reads freeze at
    whatever the cache held (proven live: sidebar selection stuck after
    navigation). Deregistering restores synchronous fresh reads, so a
    snapshot taken while the event stream is active must pause it first.
    Events can be missed during this gap. Snapshot receipts therefore mark
    themselves non-cacheable; callers must not infer stability merely because
    their parent-side event counter did not advance.
    """
    global _EVENT_WATCHER
    if _EVENT_WATCHER is None or not getattr(_EVENT_WATCHER, "active", False):
        return False
    try:
        _EVENT_WATCHER.stop()
        return True
    except Exception:
        return False


def _resume_events_after_read(backend: Any, paused: bool) -> None:
    global _EVENT_WATCHER, _WATCHER_EPOCH
    if not paused:
        return
    try:
        _EVENT_WATCHER = (
            backend.start_event_stream(_append_event, lightweight=True)
            if _EVENT_LIGHTWEIGHT
            else backend.start_event_stream(_append_event)
        )
        _WATCHER_EPOCH += 1
    except Exception:
        _EVENT_WATCHER = None


def _op_snapshot(params: Dict[str, Any]) -> Dict[str, Any]:
    pid = params.get("pid")
    if pid is None:
        raise ValueError("pid is required")
    mode = params.get("mode", "bfs")
    max_depth = int(params.get("max_depth", 8))
    visible_rect = params.get("visible_rect")

    from src.discover import linux as discover_linux
    from src.backends.linux.tree import _scope_native_controls, _sibling_frames

    backend = _ensure_backend(
        int(pid),
        params.get("window_id"),
        atspi_root=params.get("atspi_root"),
        atspi_path=params.get("atspi_path"),
        atspi_title=params.get("atspi_title"),
        atspi_address=params.get("atspi_address"),
    )
    watcher = _EVENT_WATCHER
    decline: Dict[str, Any]
    if watcher is not None and getattr(watcher, "active", False):
        # Attended read: keep the listener
        # registered and keep the libatspi cache fresh with accounted
        # pumps during the walk. A clean window yields a gap-free
        # revision certificate; any taint falls back to the paused read.
        attended, decline = _attended_snapshot(
            watcher, int(pid), mode, max_depth, visible_rect
        )
        if attended is not None:
            if params.get("atspi_root") is not None and params.get("atspi_path") is not None:
                bound = int(params["atspi_root"]), list(params["atspi_path"])
                attended["sibling_frames"] = _sibling_frames(attended["controls"], *bound)
                attended["controls"] = _scope_native_controls(attended["controls"], *bound)
                _prove_bound_frame(backend)
            return attended
    else:
        decline = {
            "reason": "listener_unavailable",
            "detail": "no active in-worker event authority",
        }
    paused = _pause_events_for_fresh_read(backend)
    try:
        if mode == "bfs":
            controls = discover_linux.discover_tree_bfs(
                pid=int(pid), visible_rect=visible_rect
            )
        else:
            controls = discover_linux.discover_tree(
                pid=int(pid), max_depth=max_depth
            )
    finally:
        _resume_events_after_read(backend, paused)
    atspi_root = params.get("atspi_root")
    atspi_path = params.get("atspi_path")
    sibling_frames: List[List[Dict[str, Any]]] = []
    if atspi_root is not None and atspi_path is not None:
        sibling_frames = _sibling_frames(controls, int(atspi_root), list(atspi_path))
        controls = _scope_native_controls(controls, int(atspi_root), list(atspi_path))
        _prove_bound_frame(backend)
    return {
        "controls": controls,
        # The application's other top levels, for the caller to tell a
        # popup's content from another window (``_admit_popup_frames``).
        "sibling_frames": sibling_frames,
        "walk_status": getattr(discover_linux, "_LAST_WALK_STATUS", None),
        # A live listener was stopped during the walk, so the worker cannot
        # prove that no application event occurred in the registration gap.
        # Even when there was no listener, there is no event stream proving
        # future stability. Production therefore fails closed on reuse.
        "cache_reusable": False,
        "certificate": None,
        "cache_decline": decline,
    }


def _prove_bound_frame(backend: Any) -> None:
    """Refuse a scoped scene whose path no longer names the pinned frame.

    The walk covers the whole application and ``_scope_native_controls``
    keeps one path position. After the bound frame closes a same-titled
    sibling inherits that position, so the scoped controls would be the
    sibling's under the bound frame's name. Checked after the walk: the
    frame at the path now must still be the one the attach pinned.
    """
    if getattr(backend, "_atspi_frame_address", None):
        backend._resolve_bound_frame()



def _attended_snapshot(
    watcher: Any,
    pid: int,
    mode: str,
    max_depth: int,
    visible_rect: Any,
) -> tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Fresh read against a live, pumped listener, with a certificate.

    Returns ``(None, decline)`` when certification is unavailable and the
    caller must perform a paused fresh read. Mid-walk or post-walk pump taint
    discards the attended result: only a provably fresh window may carry a
    certificate. The explicit decline receipt keeps live diagnostics from
    inferring authority from latency.
    """
    from src.discover import linux as discover_linux
    from src.backends.linux.revision_certificate import RevisionCertificate

    pumps = 0
    iterations = 0
    cap_exhausted = False
    pending_at_end = False
    tainted = False

    def _accounted_pump() -> None:
        nonlocal pumps, iterations, cap_exhausted, pending_at_end, tainted
        stats = _pump_main_context()
        pumps += 1
        iterations += stats["iterations"]
        if stats.get("cap_exhausted"):
            cap_exhausted = True
        if stats.get("pending_at_end"):
            pending_at_end = True
        if stats.get("error") or stats.get("pending_at_end"):
            tainted = True

    _accounted_pump()
    if tainted:
        return None, {
            "reason": "pre_walk_pump_unclean",
            "pumps": pumps,
            "pump_iterations": iterations,
            "cap_exhausted": cap_exhausted,
            "pending_at_end": pending_at_end,
        }
    pre_count = watcher.get_event_count()
    if mode != "bfs":
        # The interleaved pump hook exists only on the BFS walk; the DFS
        # walk cannot be attended, so it cannot be certified.
        return None, {
            "reason": "walk_mode_not_certifiable",
            "mode": mode,
        }
    controls = discover_linux.discover_tree_bfs(
        pid=pid, visible_rect=visible_rect, pump_hook=_accounted_pump
    )
    if tainted:
        return None, {
            "reason": "mid_walk_pump_unclean",
            "pumps": pumps,
            "pump_iterations": iterations,
            "cap_exhausted": cap_exhausted,
            "pending_at_end": pending_at_end,
        }
    _accounted_pump()
    if tainted:
        return None, {
            "reason": "post_walk_pump_unclean",
            "pumps": pumps,
            "pump_iterations": iterations,
            "cap_exhausted": cap_exhausted,
            "pending_at_end": pending_at_end,
        }
    post_count = watcher.get_event_count()
    if post_count != pre_count:
        # The interleaved walk may contain controls from both sides of the
        # event.  It is not merely non-reusable: it is not a coherent current
        # snapshot, so discard it and let the caller perform a paused read.
        return None, {
            "reason": "event_during_walk",
            "pre_event_count": pre_count,
            "post_event_count": post_count,
        }
    certificate = RevisionCertificate(
        watcher_epoch=_WATCHER_EPOCH,
        armed_before_walk=True,
        pre_event_count=pre_count,
        post_event_count=post_count,
        pumps=pumps,
        pump_iterations=iterations,
        pump_cap_exhausted=cap_exhausted,
        pending_at_end=pending_at_end,
        suspends=0,
        walked_nodes=len(controls),
    )
    reusable = certificate.gap_free()
    if not reusable:
        return None, {
            "reason": "certificate_invalid",
            "certificate": certificate.to_dict(),
        }
    return (
        {
            "controls": controls,
            "walk_status": getattr(discover_linux, "_LAST_WALK_STATUS", None),
            "cache_reusable": True,
            "certificate": certificate.to_dict(),
            "cache_decline": None,
        },
        {},
    )


def _op_discover(params: Dict[str, Any]) -> Dict[str, Any]:
    from src.discover.linux import discover

    return discover(
        pid=params.get("pid"),
        window_title=params.get("window_title"),
        max_depth=int(params.get("max_depth", 20)),
        timeout=float(params.get("timeout", 5.0)),
    )


#: Positional argument names of every allow-listed mutating method, in
#: order. The live backend signature is authoritative
#: (:func:`_positional_names`); this table is the pinned copy for a
#: backend that exposes a method through a ``*args`` wrapper, and the
#: contract suite asserts it equals the real signatures.
_POSITIONAL_FALLBACK: Dict[str, Tuple[str, ...]] = {
    "activate": (),
    "click": ("automation_id", "name", "name_re", "role", "text", "index", "visual", "confidence",
              "region", "multiscale", "coords", "bbox", "atspi_root_index", "atspi_index_path"),
    "click_tab": ("value", "automation_id", "name", "name_re", "role", "index"),
    "drag": ("x1", "y1", "x2", "y2"),
    "focus": (),
    "hover": ("automation_id", "name", "name_re", "role", "text", "index", "visual", "confidence",
              "region", "multiscale", "coords"),
    "invoke_menu_item": ("path",),
    "popup_selection_arm": ("receipt", "frame_sha256"),
    "popup_selection_close": ("token",),
    "popup_selection_dispatch": ("x", "y", "token"),
    "scroll_into_view": (),
    "select_cell": ("column", "column_index", "where", "row_text", "row_index"),
    "select_combo": ("value", "automation_id", "name", "name_re", "role", "index", "bbox"),
    "select_option": ("value",),
    "select_row": ("where", "row_text", "row_index"),
    "set_expanded": ("expanded",),
    "set_text": ("text", "automation_id", "name", "name_re", "role", "index"),
    "set_value": ("value",),
    "toggle": ("checked",),
}


def _positional_names(method: str) -> Tuple[str, ...]:
    """The parameter names a positional call to ``method`` fills, in order:
    the live backend method's own signature when it names them, else the
    pinned table. A ``*args`` wrapper names nothing, so the table decides
    and an argument beyond it refuses."""
    import inspect

    backend = _BACKEND
    target = getattr(backend, method, None) if backend is not None else None
    if target is not None:
        try:
            params = list(inspect.signature(target).parameters.values())
        except (TypeError, ValueError):
            params = []
        names = [
            p.name for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            and p.name not in ("self", "cls")
        ]
        if names:
            return tuple(names)
    return _POSITIONAL_FALLBACK.get(method, ())


def _request_material(params: Dict[str, Any]) -> Dict[str, Any]:
    """The material a worker request presents: EVERY argument of the
    backend call, positional ones by their parameter name and kwargs by
    name (``backend_call``), or its target selector and action name
    (``do_action``). Compared at ingress against the grant - a positional
    argument that changes the mutation (a toggle's ``checked``, a drag's
    corner) is bound like a keyword one. A positional argument the
    signature cannot name refuses rather than passing unbound."""
    material: Dict[str, Any] = {}
    if params.get("method"):
        method = str(params["method"])
        names = _positional_names(method)
        args = list(params.get("args") or [])
        if len(args) > len(names):
            raise AuthorityRefusedError(
                _authority.AUTHORITY_ARGUMENT_MISMATCH,
                f"the worker refused this input-capable request before running it: {method} was "
                f"called with {len(args)} positional argument(s) but only {len(names)} can be named "
                "and bound to the grant; unbound material is not admitted",
                receipt={"method": method, "positional": len(args), "bindable": list(names)},
            )
        for name, value in zip(names, args):
            material[name] = value
        for name, value in dict(params.get("kwargs") or {}).items():
            material[str(name)] = value
        if method == "drag":
            # The delta is the origin-invariant dimension of a drag whose
            # corners the executor may have resolved through a window
            # origin: present it whenever the named corners allow computing
            # it, so an altered delta is compared, not passed.
            corners = [material.get(name) for name in ("x1", "y1", "x2", "y2")]
            try:
                material["drag_delta"] = [int(corners[2]) - int(corners[0]), int(corners[3]) - int(corners[1])]
            except (TypeError, ValueError):
                pass
    else:
        # do_action: the four wire fields are ALWAYS presented, blank or
        # not. An admitted blank selector is a real value; a blanked one
        # must be compared against what the grant admitted, not vanish.
        for name in ("automation_id", "name", "role", "action_name"):
            material[name] = str(params.get(name) or "")
    # An absent selector is not a presented value; a present one is, blank
    # included - an admitted `text: ""` is a real write, and a blanked
    # selector must compare, not vanish.
    return {k: v for k, v in material.items() if v is not None}


@contextlib.contextmanager
def _operation_scope(params: Dict[str, Any], *, input_capable: bool):
    """Enter one request's authority for THIS request only.

    An input-capable request must carry a complete, strictly valid and
    coherent :class:`OperationGrant` bound to this worker instance and a
    fresh ``dispatch_id``; anything else - no grant, a malformed,
    incompatible or unqualified-exact record, another worker's grant, an
    expired or issuer-retired one, a replayed dispatch - refuses here,
    before the backend method runs. The request's own material (the
    coordinates, text, key, target it names) must be what the grant
    admitted, or a value derived from it through a relation re-verified
    here; a ``plan_index`` must be a forward step of the admitted plan.
    The grant is installed as the ambient authority the backend's effect
    sinks validate against, and nothing is reconstructed from the
    attachment the request names. A read-only request runs with NO
    authority installed, so nothing it reaches can produce an effect.
    """
    if not input_capable:
        with _authority.unauthorized():
            yield None
        return
    try:
        grant = _authority.grant_from_wire(params.get("operation_grant"))
    except _authority.GrantValidation as exc:
        raise AuthorityRefusedError(
            exc.code,
            "the worker refused this input-capable request before running it: "
            f"its operation grant is not usable ({exc.detail}). Absence is never "
            "read as permission and no earlier request's authority carries over",
        ) from exc
    _authority.validate_grant(
        grant,
        instance_id=_WORKER_INSTANCE_ID,
        instance_role="worker",
        provider_generation=None,
        binding_generation=None,
        environment=_authority.environment_identity(),
    )
    dispatch_id = params.get("dispatch_id")
    if not isinstance(dispatch_id, str) or not dispatch_id:
        raise AuthorityRefusedError(
            _authority.AUTHORITY_MALFORMED,
            "the worker refused this input-capable request: it names no dispatch_id, "
            "so a replay could not be told from a first dispatch",
        )
    _LEDGER.consume_dispatch(grant, dispatch_id)
    context = _authority.ExecutionContext(
        grant=grant,
        ledger=_LEDGER,
        origin="worker",
        provider_generation=lambda: None,
        binding_generation=lambda: None,
        environment=_authority.environment_identity,
        # Covered helpers of THIS dispatch run in the issuer's domain for the
        # grant, reached over this worker's helper channel and admitted there
        # only while this very dispatch is in flight; with no channel, or a
        # broken one, they refuse and say which.
        helper_domain=_helper_domain.worker_binding(grant.grant_id, dispatch_id),
    )
    execution = _LEDGER.execution_for(grant.grant_id)
    assert execution is not None
    first = len(execution.effects)
    token = _authority._CONTEXT.set(context)
    context.execution = execution
    try:
        # Plan context is WORKER-OWNED: the dispatch's `plan_index` is a
        # consistency assertion against the admitted plan, verified here -
        # its omission never widens authority to the whole plan and never
        # bypasses the forward-only cursor.
        raw = params.get("plan_index")
        if raw is not None and not (isinstance(raw, int) and not isinstance(raw, bool)):
            raise AuthorityRefusedError(
                _authority.AUTHORITY_MALFORMED,
                "the worker refused this input-capable request before running it: plan_index must be "
                f"an integer naming a step of the admitted plan; {raw!r} is caller metadata the worker "
                "cannot bind, and malformed context never widens authority",
                receipt={"grant": grant.summary(), "dispatch_id": dispatch_id, "plan_index": raw},
            )
        plan = grant.plan
        if plan is not None and raw is None:
            raise AuthorityRefusedError(
                _authority.AUTHORITY_PLAN_VIOLATION,
                f"the worker refused this input-capable request before running it: grant {grant.grant_id} "
                f"carries an admitted plan of {len(plan)} steps and the dispatch names no step; omission "
                "never widens authority to the whole plan and never bypasses the forward-only cursor",
                receipt={"grant": grant.summary(), "dispatch_id": dispatch_id},
            )
        method = params.get("method")
        ingress_method = str(method) if method else "do_action"
        complete_for = (
            frozenset(_positional_names(str(method))) if method
            # do_action: the four wire fields are its whole bindable surface.
            else frozenset(("automation_id", "name", "role", "action_name"))
        )
        with (_authority.plan_step(int(raw)) if raw is not None else contextlib.nullcontext()):
            # Recipient binding is NON-OPTIONAL: the request must name exactly
            # the complete recipient the grant bound (frame identity included),
            # or it refuses here - before `_ensure_backend` resolves anything.
            violation = _authority.recipient_violation(grant, params)
            if violation is not None:
                field = violation.get("argument")
                raise AuthorityRefusedError(
                    _authority.AUTHORITY_TARGET_MISMATCH,
                    "the worker refused this input-capable request before running it: "
                    + (f"its recipient field {field}={violation.get('presented')!r} does not match what grant "
                       f"{grant.grant_id} bound ({violation.get('intended')!r})" if field else
                       f"grant {grant.grant_id} binds no complete recipient ({violation['detail']})")
                    + "; an omitted, added, forged or unbound recipient never widens authority - "
                    "re-admit against the attachment you hold",
                    receipt={"grant": grant.summary(), "dispatch_id": dispatch_id,
                             "field": field, "mismatch": violation, "detail": violation["detail"]},
                )
            identity, _ = _authority.recipient_identity(grant.target_identity.get("intended"))
            recipient = _authority.recipient_digest(identity or {})
            presented = _request_material(params)
            _authority.accept_derivations(
                params.get("derived_material"),
                recipient=recipient,
                element=_authority.element_key(presented),
            )
            sources: Dict[str, str] = {}
            matched: Dict[str, Any] = {}
            mismatch = _authority.material_matches(
                _authority.bound_material_now(context), presented, _authority.derived_map(context, presented),
                complete_for=complete_for, ingress_method=ingress_method, sources_out=sources,
                location_observed=lambda element, x, y, obj=None: execution.has_location(
                    context.plan_index, recipient, element, x, y, obj),
                popup_worker_token=grant.anchor_context.get("popup_worker_token"),
                matched_out=matched,
            )
            if mismatch is not None:
                omitted = " (the field is omitted from the request, which is itself a mismatch)" \
                    if mismatch.get("omitted") else ""
                added = (" (the grant leaves this field unspecified, and unspecified is not "
                         "caller-authorized: no grant, worker resolution or protocol default "
                         "owns the value presented; a target/query/handle grant owns only "
                         "the node the session bound at admission)") \
                    if mismatch.get("detail") in ("caller_added_unfixed", "field_unclassified") else ""
                raise AuthorityRefusedError(
                    _authority.AUTHORITY_ARGUMENT_MISMATCH,
                    "the worker refused this input-capable request before running it: it presents "
                    f"{mismatch['argument']}={mismatch['presented']!r}, which this request's grant "
                    f"did not admit for this target{omitted}{added}; address the target exactly the "
                    "way it was admitted, or re-observe and admit the request again",
                    receipt={"grant": grant.summary(), "mismatch": mismatch, "dispatch_id": dispatch_id},
                )
            params["_authority_sources"] = dict(sources)
            # A reference the issuer bound to ONE node at
            # admission executes on exactly that node or refuses. The backend
            # lookup reads this and never falls back to discovery for it.
            context.bound_node = _authority.bound_node_identity(matched.get("tuple"))
            if context.bound_node is not None and not context.bound_node.get("provable"):
                raise AuthorityRefusedError(
                    _authority.AUTHORITY_TARGET_MISMATCH,
                    "the worker refused this input-capable request before running it: the node its "
                    f"grant {grant.grant_id} bound at admission carries no AT-SPI position the worker can "
                    "re-prove, and a bound node is never re-discovered by search; re-observe and address "
                    "a current element",
                    receipt={"grant": grant.summary(), "dispatch_id": dispatch_id,
                             "detail": "bound_node_unprovable"},
                )
            if context.bound_node is not None and any(
                effect.outcome != _authority.NOT_APPLIED for effect in execution.effects[:first]
            ):
                # An effect this grant already applied can move the nodes it
                # bound: text grows a composer and its submit button slides
                # down. Their admitted bounds describe the screen before that
                # effect, so they no longer say the binding is stale. The
                # object instance at the bound path stays the identity.
                context.bound_node["own_effect_applied"] = True
            if ingress_method not in _CONTENT_NEUTRAL_METHODS:
                execution.content_dispatched()
            yield context
    finally:
        _authority._CONTEXT.reset(token)
        # Permits this request left open become may_have_applied; the
        # execution itself stays open for the operation's later requests
        # (cleanup ownership is judged across them) until the issuer
        # retires the grant (``retire_grant``) or it expires.
        for permit in execution.permits:
            if permit.open:
                permit.uncertain("request_ended_without_acknowledgement")
        params["_authority_effects"] = [e.to_dict() for e in execution.effects[first:]]
        # A restriction this operation carries (an unresolved
        # effect latched it, in this request or an earlier one) crosses back
        # with the rows, so the issuer's own sinks honour it too.
        # The field is the worker's own: whatever a request carried under this
        # name is dropped, never echoed.
        params.pop("_authority_restriction", None)
        if execution.restriction is not None:
            params["_authority_restriction"] = dict(execution.restriction)


def _op_retire_grant(params: Dict[str, Any]) -> Dict[str, Any]:
    """The issuer ended the operation: its grant executes nothing further
    here, whatever dispatch id a later request carries. Idempotent; a
    grant this worker never saw is retired all the same."""
    grant_id = params.get("grant_id")
    if not isinstance(grant_id, str) or not grant_id:
        raise ValueError("retire_grant needs a grant_id")
    execution = _LEDGER.retire(grant_id, str(params.get("cause") or "issuer_retired"))
    return {
        "retired": True,
        "grant_id": grant_id,
        "effects": [e.to_dict() for e in execution.effects] if execution is not None else [],
        "owned": execution.owned_resources() if execution is not None else {},
    }


def _serve_revocations(read_fd: int, write_fd: int) -> None:
    """The worker end of the grant-revocation channel
    (``authority.REVOCATION_CHANNEL_PROTOCOL``), served by its own thread so
    that a revocation lands while the request loop is busy with the very
    dispatch it revokes. Each revocation is applied to this process's ledger
    first - :meth:`GrantLedger.revoke`, the linearization point against every
    sink here: an effect admitted before it settles its own outcome, none is
    admitted after it, and a later dispatch of the grant refuses at ingress -
    and only then acknowledged. Ends when the issuer closes its end."""
    try:
        reader = os.fdopen(read_fd, "r", encoding="utf-8", errors="replace")
        writer = os.fdopen(write_fd, "w", encoding="utf-8")
    except OSError:
        return
    with reader, writer:
        for line in reader:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict):
                continue
            grant_id = message.get("grant_id")
            reply: Dict[str, Any] = {"id": message.get("id")}
            if message.get("op") == "revoke_grant" and isinstance(grant_id, str) and grant_id:
                facts = {
                    "cause": str(message.get("cause") or _authority.REVOCATION_CANCELLED),
                    "reason": str(message.get("reason") or "")[:200],
                    "at": time.time(),
                }
                revoked = _LEDGER.revoke(grant_id, facts)
                reply.update(revoked=True, grant_id=grant_id,
                             effects_at_revocation=revoked.get("effects_at_revocation"))
            else:
                reply.update(revoked=False, error="not a revoke_grant request naming a grant_id")
            try:
                writer.write(json.dumps(reply) + "\n")
                writer.flush()
            except (OSError, ValueError):
                return


def _open_revocation_channel() -> bool:
    """Serve the revocation channel the parent passed at spawn
    (``authority.REVOCATION_CHANNEL_ENV``). ``True`` once it is served, so the
    init reply may name the protocol; without it the parent cannot revoke a
    grant here in flight and contains this worker instead."""
    spec = os.environ.pop(_authority.REVOCATION_CHANNEL_ENV, None)
    if not spec:
        return False
    try:
        read_fd, write_fd = (int(part) for part in spec.split(","))
        for fd in (read_fd, write_fd):
            os.fstat(fd)
            # Nothing this worker starts (xdotool, xclip) inherits the channel.
            os.set_inheritable(fd, False)
    except (ValueError, OSError):
        return False
    threading.Thread(
        target=_serve_revocations, args=(read_fd, write_fd), name="vtcu-grant-revocation", daemon=True,
    ).start()
    return True


def _authority_effects(params: Dict[str, Any]) -> List[Dict[str, Any]]:
    return list(params.get("_authority_effects") or [])


def _authority_restriction(params: Dict[str, Any]) -> Dict[str, Any]:
    """The reply field carrying this operation's restriction, if any."""
    restriction = params.get("_authority_restriction")
    return {"authority_restriction": dict(restriction)} if isinstance(restriction, dict) else {}


#: Mutating methods that cannot change an element's content: accepting one
#: leaves earlier reads current (the enter_text cascade focuses and reveals
#: its target between the preimage read and the write). Every other
#: accepted mutation retires all earlier observations of the execution.
_CONTENT_NEUTRAL_METHODS = frozenset({"focus", "scroll_into_view", "popup_selection_arm", "popup_selection_close"})

#: The one read whose result is a single element's own content: its value
#: and text are what a derivation's preimage may be. Tree snapshots return
#: many elements' labels at once, so none of their strings is any one
#: element's content and they record nothing.
_ELEMENT_CONTENT_READ = "get_control_state"
_ELEMENT_CONTENT_FIELDS = ("value", "text")
#: The one read whose result is a single element's screen point (its bounds'
#: centre): the only provenance a drag start not fixed by the grant may have.
_ELEMENT_LOCATION_READ = "control_coords"


def _element_location(result: Any) -> Optional[Tuple[int, int]]:
    point = result.get("value") if isinstance(result, Mapping) else None
    if not isinstance(point, Mapping):
        return None
    x, y = point.get("x"), point.get("y")
    if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int):
        return None
    return x, y


def _element_content_strings(result: Any) -> List[str]:
    """The element's own content from a control-state read: its ``value``
    and ``text`` strings, nothing else it reported (name, role, states)."""
    state = result.get("value") if isinstance(result, Mapping) else None
    if not isinstance(state, Mapping):
        return []
    return [str(state[key]) for key in _ELEMENT_CONTENT_FIELDS
            if isinstance(state.get(key), str) and state[key] != ""]


def _read_observation_scope(params: Dict[str, Any]) -> Optional[Tuple[_authority.GrantExecution, Optional[int], str, str]]:
    """The ``(execution, step_key, recipient, element)`` a successful read
    records its observation under, or ``None`` when nothing may be recorded.

    Best-effort by design: ANY failure skips recording and a read is never
    refused for its observation context; the absence of one never creates
    authority. Only an element-content read records; its grant must be
    valid for this worker, the read must name EXACTLY the complete
    recipient the grant bound (the same strict check a mutation passes -
    a read of another window records nothing), it must name an element,
    and its step claim must lie inside the plan and not behind the cursor
    (a planned grant records only a claimed step, a plan-less one only a
    claim-less read)."""
    if params.get("method") not in (_ELEMENT_CONTENT_READ, _ELEMENT_LOCATION_READ):
        return None
    try:
        grant = _authority.grant_from_wire(params.get("operation_grant"))
        _authority.validate_grant(
            grant,
            instance_id=_WORKER_INSTANCE_ID,
            instance_role="worker",
            provider_generation=None,
            binding_generation=None,
            environment=_authority.environment_identity(),
        )
        if _authority.recipient_violation(grant, params) is not None:
            return None
        identity, _ = _authority.recipient_identity(grant.target_identity.get("intended"))
        element = _authority.element_key(_request_material(params))
        if identity is None or element is None:
            return None
        execution = _LEDGER.open(grant, origin="worker")
    except Exception:
        return None
    claim = params.get("plan_index")
    plan = grant.plan
    recipient = _authority.recipient_digest(identity)
    if plan is None:
        return (execution, None, recipient, element) if claim is None else None
    if not (isinstance(claim, int) and not isinstance(claim, bool)):
        return None
    if not 0 <= claim < len(plan):
        return None
    if execution.plan_cursor is not None and claim < execution.plan_cursor:
        return None
    return execution, claim, recipient, element


def _ensure_request_backend(params: Dict[str, Any]) -> Any:
    return _ensure_backend(
        params.get("pid"),
        params.get("window_id"),
        atspi_root=params.get("atspi_root"),
        atspi_path=params.get("atspi_path"),
        atspi_title=params.get("atspi_title"),
        atspi_address=params.get("atspi_address"),
    )


def _op_backend_call(params: Dict[str, Any]) -> Dict[str, Any]:
    method = str(params.get("method") or "")
    if method not in _BACKEND_METHODS:
        raise ValueError(f"backend method is not worker-allow-listed: {method!r}")
    if method in _MUTATING_METHODS:
        # Authority first: the grant, the recipient and the material are
        # verified BEFORE the backend is (re)bound to whatever recipient
        # the request names, so a forged or omitted recipient refuses as
        # an authority refusal instead of steering `_ensure_backend`.
        with _operation_scope(params, input_capable=True), _authority.resolution_scope():
            backend = _ensure_request_backend(params)
            return _run_backend_call(backend, method, params)
    backend = _ensure_request_backend(params)
    # A read runs with NO authority installed. What it does carry is the
    # worker's own memory: an element-content read of the grant's bound
    # recipient records that element's content (digests only) as its
    # current content, so a derivation's `before` must be what THIS worker
    # read from THIS element of THIS recipient - provenance the caller
    # cannot describe into existence. A failed read records nothing.
    observation = _read_observation_scope(params)
    with _authority.unauthorized(), _authority.resolution_scope() as resolved:
        result = _run_backend_call(backend, method, params)
    # A read is provenance only for the ONE object instance
    # its lookup actually reached. Observing is broadly allowed; becoming a
    # preimage is not: the record carries that instance, and a derivation
    # made from it is admitted at the sink only for a write acting on that
    # same instance. A read that reached a twin (the bound node absent) or a
    # replacement at the old path seeds nothing for the admitted object. A
    # read that resolved no readable identity, or several objects, records
    # nothing at all.
    obj = _authority.single_resolved_object(resolved)
    if observation is not None and obj is not None:
        execution, step_key, recipient, element = observation
        if method == _ELEMENT_LOCATION_READ:
            point = _element_location(result)
            if point is not None:
                execution.observe_location(step_key, recipient, element, *point, obj=obj)
        else:
            execution.observe(step_key, recipient, element, _element_content_strings(result), obj=obj)
    return result


def _run_backend_call(backend: Any, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    operation = getattr(backend, method)
    # NOTHING is marked here. Entering a mutating method is not dispatch: a
    # `click` whose target lookup misses, a `select_row` that refuses its
    # selector shape, a `set_text` that cannot resolve the editable - none of
    # them invoke a primitive, and counting the entry published YES over an
    # untouched desktop. The backend marks its own primitives into this
    # process's ambient recorder (installed per request in `main`), so the
    # evidence comes from the boundary and only from the boundary.
    #
    # Reads pause the event stream (see _pause_events_for_fresh_read);
    # mutations keep it flowing so effects are observed.
    paused = _pause_events_for_fresh_read(backend) if method in _READ_METHODS else False
    try:
        value = operation(
            *list(params.get("args") or []),
            **dict(params.get("kwargs") or {}),
        )
    finally:
        _resume_events_after_read(backend, paused)
    return {"value": value}


def _op_do_action(params: Dict[str, Any]) -> Dict[str, Any]:
    """Compatibility action operation used by InputRouter."""
    # No counter: `_invoke_accessible_action` marks the recorder at its own
    # DoAction invocation, and a `_find_single` miss below must stay NO.
    # DoAction can fall back to a coordinate click: always input-capable,
    # and authority (recipient included) is verified before binding.
    with _operation_scope(params, input_capable=True), _authority.resolution_scope():
        backend = _ensure_request_backend(params)
        return _run_do_action(backend, params)


def _run_do_action(backend: Any, params: Dict[str, Any]) -> Dict[str, Any]:
    accessible = backend._find_single(
        automation_id=str(params.get("automation_id") or ""),
        name=str(params.get("name") or ""),
        role=str(params.get("role") or ""),
    )
    preferred = tuple(
        item
        for item in (str(params.get("action_name") or ""), "press", "click")
        if item
    )
    method = backend._invoke_accessible_action(
        accessible,
        preferred=preferred,
    )
    # Drop only VTCU-owned references after mutation.  Calling
    # Atspi.Accessible.clear_cache(root) here can block indefinitely after
    # the action has already applied, turning a successful mutation into an
    # unknown timeout and forcing a worker restart.  The next snapshot pauses
    # the listener and performs a non-cacheable fresh read, so native global
    # cache mutation is neither required nor safe at this boundary.
    _clear_app_cache(backend)
    return {"ok": True, "method": method}


def _clear_app_cache(backend: Any) -> None:
    """Invalidate VTCU references without invoking blocking libatspi cache APIs."""
    backend._app_accessible = None
    backend._app_accessibles = None
    backend._walk_cache = None
    scene_cache = getattr(backend, "_scene_tree_cache", None)
    if isinstance(scene_cache, dict):
        scene_cache.clear()
    backend._last_spliced_scene = None
    backend._last_spliced_rev = 0
    _pump_main_context()


def _append_event(event: Dict[str, Any]) -> None:
    with _EVENT_LOCK:
        _EVENTS.append(event)


def _op_start_events(params: Dict[str, Any]) -> Dict[str, Any]:
    global _EVENT_WATCHER, _EVENT_LIGHTWEIGHT, _WATCHER_EPOCH
    requested_lightweight = bool(params.get("lightweight", False))
    if _EVENT_WATCHER is not None and getattr(_EVENT_WATCHER, "active", False):
        if _EVENT_LIGHTWEIGHT == requested_lightweight:
            return {"active": True, "watcher_epoch": _WATCHER_EPOCH}
        _EVENT_WATCHER.stop()
    backend = _ensure_backend(params.get("pid"), params.get("window_id"))
    _EVENT_WATCHER = backend.start_event_stream(
        _append_event,
        lightweight=requested_lightweight,
    )
    _EVENT_LIGHTWEIGHT = requested_lightweight
    _WATCHER_EPOCH += 1
    return {
        "active": bool(getattr(_EVENT_WATCHER, "active", False)),
        "error": getattr(_EVENT_WATCHER, "error", None),
        "watcher_epoch": _WATCHER_EPOCH,
    }


def _op_event_status(params: Dict[str, Any]) -> Dict[str, Any]:
    """Reuse-time attestation channel.

    Reports the worker's current listener state and event count so the
    parent can attest a stored certificate against synchronous truth
    instead of its polled (up-to-20 ms stale) counters.
    """
    watcher = _EVENT_WATCHER
    active = watcher is not None and getattr(watcher, "active", False)
    requested_pid = params.get("pid")
    watcher_pid = getattr(watcher, "pid", None) if watcher is not None else None
    pid_matches = (
        requested_pid is None
        or (
            watcher_pid is not None
            and int(requested_pid) == int(watcher_pid)
        )
    )
    pump = _pump_main_context()
    return {
        "listener_active": bool(active and pid_matches),
        "event_count": watcher.get_event_count() if active and pid_matches else None,
        "watcher_epoch": _WATCHER_EPOCH,
        "target_pid": watcher_pid,
        "pid_matches": pid_matches,
        "pump": pump,
    }


def _op_poll_events(params: Dict[str, Any]) -> Dict[str, Any]:
    wait_seconds = max(0.0, min(0.25, int(params.get("wait_ms", 0)) / 1000.0))
    deadline = time.monotonic() + wait_seconds
    while wait_seconds and time.monotonic() < deadline:
        # The continuous poll loop is where the worker's main thread spends
        # most of its time; pump here so libatspi cache invalidations are
        # dispatched promptly instead of freezing read state.
        _pump_main_context()
        with _EVENT_LOCK:
            if _EVENTS:
                break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Interruptible hold: wait on stdin readability in short slices so
        # an incoming request (e.g. an event_status fence) preempts the
        # poll immediately instead of queueing behind a blind sleep. Each
        # slice boundary pumps the main context, tightening the libatspi
        # cache-invalidation cadence. select never consumes stdin — the
        # outer stdin loop remains the only reader, and the strict
        # request/response protocol means no buffered-ahead data can hide.
        ready, _, _ = select.select(
            [sys.stdin], [], [], min(0.004, remaining)
        )
        if ready:
            break
    with _EVENT_LOCK:
        events = list(_EVENTS)
        _EVENTS.clear()
    return {"events": events}


def _op_stop_events(_params: Dict[str, Any]) -> Dict[str, Any]:
    global _EVENT_WATCHER
    if _EVENT_WATCHER is not None:
        try:
            _EVENT_WATCHER.stop()
        finally:
            _EVENT_WATCHER = None
    return {"active": False}


def _op_test_crash(params: Dict[str, Any]) -> Dict[str, Any]:
    if os.environ.get("VTCU_ENABLE_WORKER_TEST_OPS") != "1":
        raise PermissionError("worker test operations are disabled")
    if params.get("marker"):
        with open(str(params["marker"]), "a", encoding="utf-8") as stream:
            stream.write("dispatched\n")
            stream.flush()
            os.fsync(stream.fileno())
    os._exit(int(params.get("exit_code", 86)))


_OPS = {
    "health": _op_health,
    "list_apps": _op_list_apps,
    "snapshot": _op_snapshot,
    "discover": _op_discover,
    "backend_call": _op_backend_call,
    "do_action": _op_do_action,
    "retire_grant": _op_retire_grant,
    "start_events": _op_start_events,
    "poll_events": _op_poll_events,
    "stop_events": _op_stop_events,
    "event_status": _op_event_status,
    "_test_crash": _op_test_crash,
}


def _pump_main_context(max_iterations: int = 20) -> Dict[str, Any]:
    """Dispatch pending GLib main-context work (AT-SPI cache invalidation).

    The worker is a synchronous stdin/stdout RPC loop with no GLib main
    loop. libatspi updates its accessible cache from D-Bus signals that are
    only dispatched when the default main context iterates — without a pump
    the cache serves stale states (e.g. sidebar selection after a
    navigation click). Pump non-blockingly before each op.

    Returns accounting stats: an attended read is
    only provably fresh when the accounting is clean — no error and no
    work left pending.
    """
    stats = {
        "iterations": 0,
        "cap_exhausted": False,
        "pending_at_end": False,
        "error": False,
    }
    try:
        from gi.repository import GLib

        context = GLib.MainContext.default()
        for _ in range(max_iterations):
            if not context.pending():
                break
            context.iteration(False)
            stats["iterations"] += 1
        stats["pending_at_end"] = bool(context.pending())
        stats["cap_exhausted"] = (
            stats["pending_at_end"] and stats["iterations"] >= max_iterations
        )
    except Exception:
        stats["error"] = True
        stats["pending_at_end"] = True
    return stats


def main() -> None:
    try:
        ready = _initialize_atspi()
    except Exception as exc:
        _respond(
            "init",
            "error",
            error=f"{type(exc).__name__}: {exc}",
            traceback=traceback.format_exc(),
        )
        return

    if _open_revocation_channel():
        ready["revocation_channel"] = _authority.REVOCATION_CHANNEL_PROTOCOL
    if _helper_domain.open_worker_channel():
        ready["helper_domain_channel"] = _helper_domain.PROTOCOL
    _respond("init", "ok", result=ready)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            _respond("parse_error", "error", error="invalid JSON")
            continue

        request_id = str(request.get("id", ""))
        op = str(request.get("op", ""))
        # Each request reports only its own evidence: a fresh worker-local
        # recorder is installed as THIS process's ambient scope, so the
        # backend's own primitive marks land in it and nothing from the
        # previous request can leak into this reply.
        from .dispatch_scope import begin_request_scope, end_request_scope

        scope, token = begin_request_scope()
        try:
            handler = _OPS.get(op)
            if handler is None:
                _respond(
                    request_id,
                    "error",
                    error=f"unknown op: {op!r}",
                    execution=scope.evidence().to_dict(),
                )
                continue
            _pump_main_context()
            try:
                # Bind the caller's journal destination for THIS request only.
                # The worker is shared, so ownership travels with the request.
                from ..backends.linux import _helpers as _focus_helpers
                _focus_helpers.set_focus_journal_request_path(
                    request.get("focus_journal"))
            except Exception:
                pass
            try:
                result = handler(request)
                # Serialized on the NORMAL path too: a read reports its honest
                # all-NO evidence rather than leaving the parent to infer it.
                _respond(
                    request_id,
                    "ok",
                    result=result,
                    execution=scope.evidence().to_dict(),
                    authority_effects=_authority_effects(request),
                    **_authority_restriction(request),
                    **({"authority_sources": dict(request["_authority_sources"])}
                       if isinstance(request.get("_authority_sources"), dict) else {}),
                )
            except Exception as exc:
                # A route refusal is a typed, terminal contract, not a crash.
                # Ship it as data so the parent can re-raise the same type;
                # a string would arrive as a retryable worker error (
                # double_click and type-focus said retry_allowed).
                # Any other InputError is likewise the backend's own verdict
                # (a selector shape it refused, a readback it could not
                # confirm), not a worker death: it crosses typed so the parent
                # never replays a certain refusal as a flake (
                # a select_row shape refusal was retried three
                # times with backoff before it was reported).
                refusal = None
                if isinstance(exc, AuthorityRefusedError):
                    # The grant guard refused: code, route and the facts it
                    # decided from cross typed, so the parent reports the
                    # same terminal denial and never replays it.
                    refusal = {
                        "code": exc.code, "route": exc.route,
                        "receipt": dict(exc.receipt), "authority": True,
                    }
                elif isinstance(exc, RouteUnavailableError):
                    refusal = {"code": exc.code, "route": exc.route}
                    if exc.keys:
                        refusal["keys"] = list(exc.keys)
                elif isinstance(exc, AttachedVisualInputRefused):
                    refusal = {"code": exc.code, "message": str(exc), "surface": exc.surface}
                authority = None
                if isinstance(exc, CoordinateAuthorityError):
                    # A recipient refusal keeps its code and receipt so the
                    # parent reports the same typed, terminal refusal.
                    authority = {"code": exc.code, "receipt": dict(exc.receipt)}
                _respond(
                    request_id,
                    "error",
                    error=f"{type(exc).__name__}: {exc}",
                    outcome=_error_outcome(request, exc, scope.evidence()),
                    traceback=traceback.format_exc(),
                    # An error that already dispatched is exactly the case
                    # that matters: the recorder's scoped evidence is the only
                    # honest answer, independent of the outcome label.
                    execution=scope.evidence().to_dict(),
                    authority_effects=_authority_effects(request),
                    **_authority_restriction(request),
                    **({"refusal": refusal} if refusal else {}),
                    **({"coordinate_authority": authority} if authority else {}),
                    **({"input_error": True} if isinstance(exc, InputError) else {}),
                )
        finally:
            end_request_scope(token)

    try:
        _op_stop_events({})
    except Exception:
        pass


if __name__ == "__main__":
    main()
