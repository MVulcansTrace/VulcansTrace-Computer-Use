"""Linux UI tree discovery via AT-SPI2.

Uses pyatspi2 (gi.repository.Atspi). Same output format as discover/win.py
so the AI can read either platform's tree identically.

Imports lazily so the code works on any platform at import time.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..backends.roles import (
    normalize_atspi_role, ATSPI_ROLE_MAP, is_actionable,
)


_HAS_ATSPI = False
_ATSPI_ERR = "AT-SPI is available only through the isolated worker"
Atspi = None


def _load_atspi_in_worker() -> None:
    """Load GI only inside ``src.platform.a11y_worker``.

    Pure helpers from this module are imported by the parent session, so a
    module-level GI import would defeat native-crash isolation.
    """
    global _HAS_ATSPI, _ATSPI_ERR, Atspi
    if _HAS_ATSPI:
        return
    if os.environ.get("VTCU_ATSPI_WORKER") != "1":
        raise RuntimeError(_ATSPI_ERR)
    try:
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi as _Atspi

        Atspi = _Atspi
        _HAS_ATSPI = True
        _ATSPI_ERR = ""
    except Exception as exc:
        _ATSPI_ERR = str(exc)
        Atspi = None
        raise


if os.environ.get("VTCU_ATSPI_WORKER") == "1":
    _load_atspi_in_worker()


def _env_int(name: str, default: int) -> int:
    """Read an integer env override, falling back to ``default`` on junk."""
    try:
        return int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    """Read a float env override, falling back to ``default`` on junk."""
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _walk_budget_seconds() -> float:
    """Wall-clock budget for one AT-SPI tree-walk attempt (seconds)."""
    return _env_float("VT_ATSPI_WALK_BUDGET_S", 75.0)


def _walk_max_nodes() -> int:
    """Maximum nodes visited per AT-SPI tree walk before truncation."""
    return _env_int("VT_ATSPI_WALK_MAX_NODES", 1500)


def walk_max_depth() -> int:
    """Maximum depth for agent-facing scene walks before truncation.

    The Avalonia test subject reaches depth ~28 (its Logs page); the default
    leaves headroom while the node cap and deadline remain the hard bounds.
    A walk that exceeds this latches ``status["reason"] == "max_depth"`` so
    the truncation is surfaced (``truncated``/``errors.ui_tree``) rather than
    silently dropping deep nodes.
    """
    return _env_int("VT_ATSPI_WALK_MAX_DEPTH", 40)


def _walk_max_dead_nodes() -> int:
    """Consecutive failed node reads before the walk declares peer_dead."""
    return _env_int("VT_ATSPI_WALK_MAX_DEAD_NODES", 8)


def _walk_threads() -> int:
    """Worker threads for top-level subtree walks (1 = serial).

    AT-SPI/GObject accessible proxies are not reliably thread-safe on Linux;
    concurrent reads have produced native SIGSEGV failures under live
    Avalonia dialog/grid churn. Keep production serial by default. The
    override remains available only for controlled backend experiments.
    """
    return max(1, _env_int("VT_ATSPI_WALK_THREADS", 1))


def _full_probes() -> bool:
    """VT_ATSPI_FULL_PROBES=1 or VT_PROBE_AUTOMATION_IDS=1 enables automation-id probing."""
    return (
        os.environ.get("VT_ATSPI_FULL_PROBES", "") == "1"
        or os.environ.get("VT_PROBE_AUTOMATION_IDS", "") == "1"
    )


def _provider_has_known_id_gap(roots: Sequence[Any]) -> bool:
    """True when every registration is from Avalonia's legacy id-less Linux peer.

    Avalonia 11 exposed a generic application-root id (currently ``"1"``) but
    did not surface control AutomationIds through AT-SPI on Linux. Avalonia 12
    and modern accessible providers support D-Bus AutomationId attributes.
    Probing is enabled whenever VT_PROBE_AUTOMATION_IDS=1 or
    VT_ATSPI_FULL_PROBES=1 is set, or for non-legacy providers.
    """
    if not roots or _full_probes():
        return False
    names: List[str] = []
    for root in roots:
        try:
            names.append(str(root.get_name() or "").strip().casefold())
        except Exception:
            return False
    # Avalonia's managed native dialogs can leave an empty second
    # registration named after the host executable (``dotnet``) after the
    # dialog closes. It belongs to the same pid and carries the same id gap;
    # do not let that residue turn eager probes back on for the main tree.
    return (
        "avalonia application" in names
        and all(name in {"avalonia application", "dotnet"} for name in names)
    )


def _has_active_avalonia_dialog_registration(roots: Sequence[Any]) -> bool:
    """True while Avalonia's same-pid managed dialog registration is live.

    Native managed dialogs are exposed beneath a second application root
    named after the host executable (``dotnet``). While that subtree is
    opening or closing, ATK can retain Component metadata for peers whose
    backing object has already been replaced. Semantic roles/names/states
    remain readable, but per-control GetExtents calls emit critical assertions
    in the target process. The empty post-dialog residue is not considered
    active, so normal geometry resumes immediately after its children clear.
    """
    for root in roots:
        try:
            name = str(root.get_name() or "").strip().casefold()
            if name == "dotnet" and int(root.get_child_count()) > 0:
                return True
        except Exception:
            continue
    return False


def _should_probe_actions(
    role: str,
    raw_role: str,
    *,
    avalonia_id_gap: bool,
) -> bool:
    """Return whether an action-interface D-Bus probe can add semantics.

    Keep the conservative eager behavior for GTK/Qt and unknown providers.
    Avalonia's Linux peer exposes actions on normalized actionable controls;
    scroll-capable containers are the only passive-role exception needed by
    scene ownership. Avoiding probes on its many layout/text/image peers also
    avoids stale ATK action assertions after managed dialogs are destroyed.
    """
    if not avalonia_id_gap:
        return True
    return bool(
        is_actionable(role)
        or role in {"pane", "list", "tree", "table", "data grid"}
        or str(raw_role or "").strip().casefold() == "scroll pane"
    )


# Per-(pid, role) latch for automation-id probe elision. Some toolkits
# (Avalonia) never expose ids, so ``get_attributes``/``get_id`` per node is
# pure cost there (~0.7 ms/node); GTK apps do expose ids. After each full
# walk, roles that yielded no automation_id anywhere are marked elided for
# that pid; roles with any id stay probed permanently, and unseen roles
# (later dialogs) default to probing. Residual risk: a role that gains an id
# only later is missed — VT_ATSPI_FULL_PROBES=1 restores eager probing.
_ID_PROBE_LATCH: Dict[int, Dict[str, bool]] = {}
_ID_PROBE_LATCH_LOCK = threading.Lock()


def _should_probe_ids(pid: Optional[int], role: str) -> bool:
    """True when automation-id probes are worthwhile for this pid/role."""
    if pid is None or _full_probes():
        return True
    with _ID_PROBE_LATCH_LOCK:
        roles = _ID_PROBE_LATCH.get(pid)
        if roles is None:
            return True
        return roles.get(role, True)


def _update_id_probe_latch(pid: Optional[int], controls: List[Dict[str, Any]]) -> None:
    """Record which roles carried automation ids in a completed walk."""
    if pid is None or _full_probes():
        return
    has_id: Dict[str, bool] = {}
    for c in controls:
        role = str(c.get("role") or "")
        has_id.setdefault(role, False)
        if c.get("automation_id"):
            has_id[role] = True
    with _ID_PROBE_LATCH_LOCK:
        roles = _ID_PROBE_LATCH.setdefault(pid, {})
        for role, found in has_id.items():
            if role not in roles:
                roles[role] = found
            elif found:
                roles[role] = True


def _configure_atspi_timeouts() -> None:
    """Bound every AT-SPI D-Bus method call so a slow peer fails fast.

    pyatspi calls are synchronous and otherwise inherit the default D-Bus
    reply timeout (~25s) with no upper bound; a starved peer (e.g. an app
    spinning a CPU core) then blocks the calling thread indefinitely. Setting
    a modest per-call timeout converts that hang into a catchable error. Safe
    to call repeatedly; the values are process-global in at-spi2-core.
    """
    if not _HAS_ATSPI or Atspi is None:
        return
    try:
        Atspi.set_timeout(
            _env_int("VT_ATSPI_CALL_TIMEOUT_MS", 1000),
            _env_int("VT_ATSPI_STARTUP_TIMEOUT_MS", 1000),
        )
    except Exception:
        pass


# Bound every AT-SPI call as soon as the bindings are importable.
_configure_atspi_timeouts()

# Status of the most recent tree walk. Read by the backend to surface
# truncation to the agent. Keys: nodes, reason, truncated, attempts,
# walk_seconds.
_LAST_WALK_STATUS: Dict[str, Any] = {}
def _lazy_probes_enabled() -> bool:
    """True unless disabled via VTCU_LAZY_PROBES=0 or full probes are requested."""
    return os.environ.get("VTCU_LAZY_PROBES", "").lower() != "0" and not _full_probes()


def _get_compact_node_identity(
    acc: Any,
    depth: int = 0,
    parent_id: str = "",
) -> Dict[str, Any]:
    """Fast identity plus truthful basic state, deferring expensive probes.

    Automation-id is a Tier-2 attribute: the identity walk
    never probes it, deferring ``get_attributes``/``get_id`` to hydration.
    Containers and layout peers never carry automation ids (verified across
    live Avalonia/GTK/Qt populations), so deferral is pure savings there;
    actionable/input nodes are hydrated in-walk and recover their ids.
    """
    name = acc.get_name() or ""
    raw_role = acc.get_role_name() or ""
    role = normalize_atspi_role(raw_role)
    states = _get_states(acc)
    return {
        "automation_id": "",
        "name": name,
        "provider_name": name,
        "role": role,
        "raw_role": raw_role,
        "bbox": {},
        "enabled": "enabled" in states or "sensitive" in states,
        "visible": "showing" in states if states else True,
        "states": states,
        "value": None,
        "actions": [],
        "depth": depth,
        "parent_id": parent_id,
        "_hydrated": False,
    }
def _hydrate_control_info(
    acc: Any,
    ctrl: Optional[Dict[str, Any]],
    skip_automation_ids: bool = False,
    skip_bounds: bool = False,
    fresh_states: bool = False,
    coord_type: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Hydrate deferred D-Bus attributes (bbox, states, actions, value) on demand.

    When *fresh_states* is True the caller guarantees ``ctrl["states"]`` was
    read moments ago (the identity walk) and the hydrator reuses it instead of
    issuing a second GetStateSet round-trip.  Walk-time hydration always passes
    True; dispatch-time hydration (seconds later) passes False to refresh.

    When *skip_automation_ids* is False (non-Avalonia providers: GTK, Qt),
    the interfaces probe is skipped and direct Component/Action calls are used.
    The interfaces guard exists to avoid Avalonia critical assertions on nodes
    without the advertised interface; GTK/Qt proxies handle missing interfaces
    gracefully via exception fallbacks, so the extra round-trip is pure cost.
    """
    if ctrl is None or acc is None or ctrl.get("_hydrated", True):
        return ctrl

    try:
        role = ctrl.get("role", "")
        raw_role = ctrl.get("raw_role", "")
        # Automation-id is a deferred Tier-2 attribute: probe it here (not in
        # the identity walk) so un-hydrated containers never pay for it.
        ctrl["automation_id"] = (
            _get_automation_id(acc) if not skip_automation_ids else ""
        )
        # Non-Avalonia providers: skip the interfaces probe and use direct
        # calls.  Saves get_interfaces + get_component round-trips per node.
        interfaces = None if not skip_automation_ids else _get_interfaces(acc)
        states = (
            list(ctrl.get("states") or [])
            if fresh_states
            else _get_states(acc)
        )
        probe_bounds = (
            not skip_bounds
            and (
                states is None
                or not skip_automation_ids
                or ("visible" in states and "showing" in states)
            )
        )
        bbox = (
            (
                _get_bounds(acc, coord_type=coord_type)
                if interfaces is None
                else _get_bounds(
                    acc, interfaces=interfaces, coord_type=coord_type
                )
            )
            if probe_bounds
            else None
        )
        value = _get_value(acc) if role in _TEXT_ROLES else None
        text_content, text_truncated = (
            _get_text_content_bounded(acc) if role in _TEXT_ROLES else (None, False)
        )
        actions = (
            (
                _get_actions(acc)
                if interfaces is None
                else _get_actions(acc, interfaces=interfaces)
            )
            if _should_probe_actions(
                role, raw_role, avalonia_id_gap=skip_automation_ids
            )
            else []
        )

        ctrl["bbox"] = bbox or {}
        ctrl["states"] = states
        ctrl["enabled"] = "enabled" in states or "sensitive" in states
        ctrl["visible"] = (
            "showing" in states
            if states
            else bool(bbox and bbox.get("width") and bbox.get("height"))
        )
        ctrl["value"] = value
        ctrl["actions"] = actions
        shortcut = _get_shortcut(acc, raw_role, actions, ctrl.get("name"))
        if shortcut:
            ctrl["shortcut"] = shortcut
        if role in ("edit", "text", "password edit") and text_content:
            ctrl["text"] = text_content
            if text_truncated:
                ctrl["text_truncated"] = True
            if not ctrl.get("name"):
                if "provider_name" not in ctrl:
                    ctrl["provider_name"] = ctrl.get("name") or ""
                ctrl["name"] = text_content[:80]
        elif role in ("edit", "text", "password edit") and not ctrl.get("name"):
            placeholder = _get_placeholder(acc) or _get_labelled_by(acc)
            if placeholder:
                if "provider_name" not in ctrl:
                    ctrl["provider_name"] = ""
                ctrl["name"] = placeholder
        elif role == "table cell" and not ctrl.get("name"):
            cell_text = _get_table_cell_text(acc)
            if cell_text:
                ctrl["name"] = cell_text[:120]
                ctrl["text"] = cell_text
        elif role in _LABELLED_ROLES and not ctrl.get("name"):
            label = _get_labelled_by(acc)
            if label:
                if "provider_name" not in ctrl:
                    ctrl["provider_name"] = ""
                ctrl["name"] = label
        ctrl["_hydrated"] = True
    except Exception:
        ctrl["_hydrated"] = True
    return ctrl


def _ensure_atspi():
    if not _HAS_ATSPI:
        if os.environ.get("VTCU_ATSPI_WORKER") == "1":
            _load_atspi_in_worker()
    if not _HAS_ATSPI:
        raise RuntimeError(
            f"AT-SPI not available: {_ATSPI_ERR}. "
            "Use the platform factory so discovery runs in the isolated worker."
        )


# ── State extraction ─────────────────────────────────────────────────

_STATE_NAMES = [
    "ENABLED", "VISIBLE", "SHOWING", "FOCUSABLE", "FOCUSED", "BUSY",
    "ACTIVE", "SELECTED", "EDITABLE", "SENSITIVE", "CHECKED",
    "PRESSED", "EXPANDED", "COLLAPSED", "READ ONLY", "MULTI LINE",
    "MULTISELECTABLE", "MODAL", "INVALID",
]


def _get_states(acc) -> List[str]:
    """Extract active state names from an AT-SPI accessible.

    The names in ``_STATE_NAMES``; a set holding none of them is returned
    whole, so an answer without SHOWING is not read as no answer, which
    would count the node as visible. FeatherPad disables its Encoding
    submenu once no document is open, and the submenu's popup then answers
    only RESIZABLE: read as empty, it was reported as a menu that had just
    opened, with nothing on screen.
    """
    states = []
    try:
        state_set = acc.get_state_set()
        if state_set:
            for s in _STATE_NAMES:
                try:
                    val = getattr(Atspi.StateType, s.replace(" ", "_"))
                    if state_set.contains(val):
                        states.append(s.lower().replace(" ", "_"))
                except AttributeError:
                    pass
            if not states:
                states = [
                    str(getattr(value, "value_nick", value)).lower().replace("-", "_")
                    for value in state_set.get_states() or ()
                ]
    except Exception:
        pass
    return states


def _get_interfaces(acc) -> Optional[frozenset[str]]:
    """Return normalized advertised AT-SPI interfaces, if available.

    Modern pyatspi mixes interface methods such as ``get_extents`` and
    ``get_n_actions`` into every Accessible proxy. Calling one on a node that
    does not actually advertise that interface reaches toolkit code anyway;
    Avalonia/ATK then emits critical assertions for otherwise harmless reads.
    ``None`` means the binding cannot report interfaces, so callers retain
    their compatibility probes. An empty set is authoritative.
    """
    getter = getattr(acc, "get_interfaces", None)
    if getter is None:
        return None
    try:
        normalized = set()
        for value in getter() or []:
            name = str(value or "").strip().casefold()
            if name:
                normalized.add(name.rsplit(".", 1)[-1])
        return frozenset(normalized)
    except Exception:
        return None


def _get_bounds(
    acc,
    *,
    interfaces: Optional[frozenset[str]] = None,
    coord_type: Optional[int] = None,
) -> Optional[Dict[str, int]]:
    """Get bounding box of an AT-SPI accessible.

    pyatspi proxies the Component interface on Accessible, so
    ``acc.get_extents`` does the same D-Bus call without the extra
    ``get_component()`` round trip (~0.8 ms/node saved, measured on an
    Avalonia peer; values verified identical). Falls back to the legacy
    path for peers where the proxy mix-in is unavailable. When the binding
    reports an interface set, do not call into toolkit Component code unless
    the node advertises it. For an advertised modern interface, obtain the
    Component proxy first; this provides a second live guard when a transient
    dialog node disappears after its interface list was read.

    ``coord_type`` pins the coordinate space of the returned box:
    ``Atspi.CoordType.SCREEN`` for screen-authoritative bounds or
    ``Atspi.CoordType.WINDOW`` for window-local bounds. The default
    (``None``) is *screen-first with a window-local fallback*: GTK4/Wayland
    providers answer every screen-space query with the degenerate
    ``(0, 0, width, height)`` origin while still answering window-local
    queries truthfully, so a (0, 0) screen answer with a non-origin window
    answer is re-read as window-local instead of returned as bogus screen
    geometry. Callers that need screen-authoritative coordinates only must
    pass ``coord_type=SCREEN``; on GTK4/Wayland that correctly reports
    unavailability (``None``) rather than the (0, 0) fiction.
    """
    if interfaces is not None and "component" not in interfaces:
        return None
    screen_coord = Atspi.CoordType.SCREEN if Atspi is not None else 0
    window_coord = getattr(getattr(Atspi, "CoordType", None), "WINDOW", None)
    pinned_screen = coord_type is not None and int(coord_type) == int(screen_coord)
    requested_coord = screen_coord if coord_type is None else int(coord_type)

    def _project(ext) -> Optional[Dict[str, int]]:
        if ext is None:
            return None
        # Unrealized/offscreen widgets (e.g. closed GTK menus) report INT_MIN
        # sentinels instead of a real bbox — treat as no bounds.
        sentinel = -(2 ** 31)
        if ext.x <= sentinel + 1000 or ext.y <= sentinel + 1000:
            return None
        return {
            "left": ext.x,
            "top": ext.y,
            "right": ext.x + ext.width,
            "bottom": ext.y + ext.height,
            "width": ext.width,
            "height": ext.height,
        }

    def _query(coord):
        if interfaces is not None:
            component_getter = getattr(acc, "get_component", None)
            if component_getter is not None:
                try:
                    component = component_getter()
                    if component is None:
                        return None
                    return _project(component.get_extents(coord))
                except AttributeError:
                    # A direct-only modern binding can advertise Component
                    # but omit the legacy proxy accessor; retain the
                    # mixed-in path.
                    pass
                except Exception:
                    return None
        try:
            return _project(acc.get_extents(coord))
        except Exception:
            pass
        try:
            comp = acc.get_component()
            if not comp:
                return None
            return _project(comp.get_extents(coord))
        except Exception:
            return None

    box = _query(requested_coord)
    if box is None:
        return None
    if (
        pinned_screen
        and box["left"] == 0
        and box["top"] == 0
        and box.get("width", 0) >= 0
    ):
        # An explicitly requested screen answer pinned to the origin is
        # unprovable from this call: either the control truly sits at the
        # screen origin or the provider does not implement screen space
        # (GTK4/Wayland). Report unavailability; authoritative-screen
        # callers cross-check via window geometry themselves.
        return None
    if coord_type is not None or window_coord is None:
        return box
    # A screen-space answer pinned to the origin is only believable while a
    # truthful window-local read agrees the control really sits at the
    # window origin; otherwise the provider does not implement screen
    # coordinates (GTK4/Wayland) and the window-local box is the only
    # truthful geometry it exposes.
    origin = box["left"] == 0 and box["top"] == 0
    if not origin:
        return box
    window_box = _query(window_coord)
    if window_box is not None and (window_box["left"] != 0 or window_box["top"] != 0):
        return window_box
    return box


def _window_local_disagrees(acc: Any, bbox: Dict[str, Any]) -> bool:
    """Whether the provider places ``acc`` elsewhere in window-local
    coordinates than at ``bbox``, the screen-first box a walk read.

    A provider that answers screen queries with window-local bounds (GTK 4
    and Qt here) gives a top level the same box under both coordinate
    types; one whose screen answer is genuine does not. GTK 3 counts a
    dialog's shadow into its window: a Save dialog whose client area sat at
    (6, 96) answered (-32, 37) on screen and (-38, -59) in its window, and
    read as window-local, every control it held was shifted by the
    shadow. ``False`` when the window-local box cannot be read: no evidence
    against the near-origin receipt.
    """
    window_coord = getattr(getattr(Atspi, "CoordType", None), "WINDOW", None)
    if window_coord is None:
        return False
    local = _get_bounds(acc, coord_type=window_coord)
    if not local:
        return False
    return (int(local.get("left", 0)), int(local.get("top", 0))) != (
        int(bbox.get("left", 0)), int(bbox.get("top", 0)))


def _get_value(acc) -> Optional[str]:
    """Extract value from an AT-SPI accessible's Value interface."""
    try:
        val_iface = acc.get_value()
        if val_iface:
            current = val_iface.get_current_value()
            return str(current)
    except Exception:
        pass
    return None


_TEXT_CONTENT_CAP = 500


def _get_text_content_bounded(acc) -> tuple[Optional[str], bool]:
    """Text content plus whether the cap hid the rest of it.

    The cap is a real payload-budget decision and stays. What was missing
    was any way to know it had bitten: a `find` over a 240-step document
    compared its query against the first 500 characters and then reported
    `verified_absent`, because nothing downstream could tell a whole
    buffer from a prefix of one.
    """
    try:
        from ..backends.linux import _text_character_count, _text_read

        n = _text_character_count(acc)
        if n and n > 0:
            return _text_read(acc, 0, min(n, _TEXT_CONTENT_CAP)), n > _TEXT_CONTENT_CAP
    except Exception:
        pass
    return None, False


def _get_text_content(acc) -> Optional[str]:
    """Extract text content from an AT-SPI accessible's Text interface.

    Delegates to the backend's shape-agnostic helpers so discover, the
    splice walker, and text-changed events all read text the same way
    (modern pyatspi >= 2.46 mixin first, legacy separate-Text-object
    fallback). Lazy import avoids a module-load cycle with the backend.
    """
    return _get_text_content_bounded(acc)[0]


def _get_table_cell_text(acc: Any) -> str:
    """Extract composite text from a multi-renderer table cell's children.

    In toolkits like GTK (GtkTreeView / GtkColumnView), composite cells
    (e.g. icon + text renderer) have an empty accessible name on the cell
    container itself, while child renderers carry the actual text.
    """
    try:
        n_children = int(acc.get_child_count() or 0)
    except Exception:
        return ""
    if n_children <= 0:
        return ""
    names: List[str] = []
    seen: set[str] = set()
    for i in range(min(n_children, 16)):
        try:
            child = acc.get_child_at_index(i)
            if child is None:
                continue
            child_name = str(child.get_name() or "").strip()
            if not child_name:
                child_text = _get_text_content(child)
                if child_text:
                    child_name = child_text.strip()
            if child_name and child_name not in seen:
                seen.add(child_name)
                names.append(child_name)
        except Exception:
            continue
    return " ".join(names)

_MAX_ACTIONS_PER_NODE = 64


def _get_actions(
    acc,
    *,
    interfaces: Optional[frozenset[str]] = None,
) -> List[str]:
    """List available action names on an AT-SPI accessible.

    Toolkit proxies can expose a stale/corrupt action count while virtualized
    controls rebuild. Real controls have only a small number of actions, so
    cap enumeration to keep one bad node from trapping a walk worker. Modern
    bindings mix Action methods into every Accessible; an authoritative
    interface set prevents invalid calls on nodes without Action.
    """
    if interfaces is not None and "action" not in interfaces:
        return []
    try:
        get_n = getattr(acc, "get_n_actions", None)
        if get_n is not None:
            count = max(0, min(int(get_n()), _MAX_ACTIONS_PER_NODE))
            names = []
            for i in range(count):
                name = acc.get_action_name(i)
                if name:
                    names.append(name)
            return names
        action = acc.get_action()
        if action:
            count = max(
                0,
                min(int(action.n_actions), _MAX_ACTIONS_PER_NODE),
            )
            names = []
            for i in range(count):
                name = action.get_name(i)
                if name:
                    names.append(name)
            return names
    except Exception:
        pass
    return []


#: Raw AT-SPI roles whose action key binding is a shortcut pressed from
#: anywhere in the window: a menu item's accelerator.
_MENU_ITEM_RAW_ROLES = frozenset({"menu item", "check menu item", "radio menu item"})

#: A published key name, as the keystroke grammar names the same key.
_SHORTCUT_KEY_NAMES = {
    "del": "Delete", "ins": "Insert", "esc": "Escape", "pgup": "Prior",
    "page_up": "Prior", "pgdown": "Next", "page_down": "Next",
    "backspace": "BackSpace", "space": "space", "enter": "Return",
    "+": "plus", "-": "minus", "=": "equal", ",": "comma", ".": "period",
    "/": "slash", "\\": "backslash", ";": "semicolon", "'": "apostrophe",
    "[": "bracketleft", "]": "bracketright", "`": "grave",
}
_SHORTCUT_MODIFIERS = {
    "ctrl": "Ctrl", "control": "Ctrl", "primary": "Ctrl", "shift": "Shift",
    "alt": "Alt", "mod1": "Alt", "meta": "Super", "super": "Super", "mod4": "Super",
}
_SHORTCUT_ORDER = ("Ctrl", "Alt", "Shift", "Super")
_KEYSTROKE = re.compile(r"^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$")


def keystroke_from_key_binding(binding: Any, label: Any = "") -> Optional[str]:
    """A published key binding as one keystroke ``press_key`` takes, or ``None``.

    Qt publishes a menu item's accelerator as ``Ctrl+Shift+Q``, a sequence
    of chords as ``Ctrl+K, Ctrl+C``, and, for an item with no accelerator,
    its mnemonic as ``Alt+C`` (the underlined letter of ``label``, which
    works only while its menu is open: FeatherPad unsets its accelerators
    while a dialog is open, and Close then reads ``Alt+C``). GTK 3 publishes
    ``mnemonic;path;accelerator``, the accelerator in GTK's own syntax
    (``<Primary><Shift>s``); GTK 4 publishes ``;;``, no accelerator. Only an
    accelerator that reads as modifiers and one key is a shortcut.
    """
    text = str(binding or "").strip()
    if not text:
        return None
    if ";" in text:
        parts = text.split(";")
        accelerator = parts[2].strip() if len(parts) >= 3 else ""
        modifiers = re.findall(r"<([^>]+)>", accelerator)
        key = re.sub(r"<[^>]+>", "", accelerator).strip()
    elif ", " in text:
        return None
    else:
        if text.endswith("++"):
            modifiers, key = [part for part in text[:-2].split("+") if part], "+"
        else:
            *modifiers, key = text.split("+")
        if (
            [modifier.strip().casefold() for modifier in modifiers] == ["alt"]
            and len(key) == 1
            and key.casefold() in str(label or "").casefold()
        ):
            return None
    if not key:
        return None
    names: List[str] = []
    for modifier in modifiers:
        name = _SHORTCUT_MODIFIERS.get(modifier.strip().casefold())
        if name is None:
            return None
        names.append(name)
    key = _SHORTCUT_KEY_NAMES.get(key.casefold(), key)
    if len(key) == 1 and key.isalpha():
        key = key.upper()
    keystroke = "+".join([*(name for name in _SHORTCUT_ORDER if name in names), key])
    return keystroke if _KEYSTROKE.match(keystroke) else None


def menu_path_from_key_binding(binding: Any) -> Optional[List[str]]:
    """The menu path a GTK 3 key binding publishes, as the keys ``press_key``
    takes in order, or ``None``.

    GTK 3 publishes ``mnemonic;path;accelerator``. The path is the menu bar
    mnemonic with its modifier, then one mnemonic per menu level: Mousepad's
    Toolbar item publishes ``t;<Alt>v:t;``, Alt+V and then t. The keys after
    the first are pressed alone and lower-case: in Mousepad's open View menu
    ``t`` toggled the toolbar, while ``T``, pressed with Shift, did nothing.
    """
    parts = str(binding or "").split(";")
    if len(parts) < 3:
        return None
    levels = [level.strip() for level in parts[1].split(":")]
    if len(levels) < 2:
        return None
    names = [_SHORTCUT_MODIFIERS.get(modifier.strip().casefold())
             for modifier in re.findall(r"<([^>]+)>", levels[0])]
    opener = re.sub(r"<[^>]+>", "", levels[0]).strip()
    letters = [level.casefold() for level in levels[1:]]
    if not names or None in names or not all(
        len(letter) == 1 and letter.isascii() and letter.isalnum() for letter in [opener, *letters]
    ):
        return None
    return ["+".join([*(name for name in _SHORTCUT_ORDER if name in names), opener.upper()]), *letters]


def _key_binding_reader(acc: Any) -> Any:
    """The provider's per-action key-binding read, across binding shapes, or
    ``None``. Raises what the provider raises."""
    read = getattr(acc, "get_key_binding", None)
    if read is None:
        action = acc.get_action()
        read = getattr(action, "get_key_binding", None) or getattr(action, "getKeyBinding", None)
    return read


def first_key_binding(acc: Any) -> str:
    """The key binding of ``acc``'s first action as its provider publishes
    it, or ``""`` when there is none or it cannot be read."""
    try:
        read = _key_binding_reader(acc)
        return str(read(0) or "") if read is not None else ""
    except Exception:
        return ""


def _get_shortcut(
    acc: Any, raw_role: str, actions: Sequence[str], label: Any = ""
) -> Optional[str]:
    """The shortcut menu item ``label`` publishes, as one keystroke, or ``None``.

    Read only for a menu item that advertises an action, where toolkits put
    the accelerator: one key-binding read per action until one names a key.
    A provider that cannot answer names none, as ``_get_actions`` does.
    """
    if not actions or str(raw_role or "").strip().casefold() not in _MENU_ITEM_RAW_ROLES:
        return None
    try:
        read = _key_binding_reader(acc)
        if read is None:
            return None
        for index in range(min(len(actions), 4)):
            shortcut = keystroke_from_key_binding(read(index), label)
            if shortcut:
                return shortcut
    except Exception:
        return None
    return None


def _attributes_dict(acc) -> Dict[str, str]:
    """Provider attributes as a dict across binding shapes (empty on failure).

    pyatspi ≥ 2.46 returns a dict; older versions a semicolon-delimited
    ``key:val`` string.
    """
    try:
        attrs = acc.get_attributes()
    except Exception:
        return {}
    if not attrs:
        return {}
    if isinstance(attrs, str):
        parsed: Dict[str, str] = {}
        for kv in attrs.split(";"):
            if ":" in kv:
                k, v = kv.split(":", 1)
                parsed[k.strip()] = v.strip()
        return parsed
    try:
        return {str(k): str(v) for k, v in dict(attrs).items()}
    except Exception:
        return {}


def _get_placeholder(acc) -> str:
    """Toolkit placeholder of an entry (GTK ``placeholder-text``), else ``""``.

    An empty GTK entry has no name and no text; its placeholder is the label
    the user sees. Papers' chooser location entry exposes only
    ``placeholder-text:Location``.
    """
    return _attributes_dict(acc).get("placeholder-text", "").strip()[:80]


def _get_labelled_by(acc) -> str:
    """Name of the accessible's ``LABELLED_BY`` target, else ``""``.

    GTK3's file chooser names its file-name entry only through a relation
    to the ``Name`` label; without this rung the
    entry is ``""`` to a name query. Several targets join with a space.
    """
    if Atspi is None:
        return ""
    try:
        relations = acc.get_relation_set() or []
    except Exception:
        return ""
    names: List[str] = []
    for relation in relations:
        try:
            if relation.get_relation_type() != Atspi.RelationType.LABELLED_BY:
                continue
            for index in range(relation.get_n_targets()):
                target = relation.get_target(index)
                label = str(target.get_name() or "").strip() if target is not None else ""
                if label:
                    names.append(label)
        except Exception:
            continue
    return " ".join(names)[:80]


def _get_automation_id(acc) -> str:
    """Try to extract an automation-id-like identifier.

    AT-SPI doesn't have a single universal "automation ID" property. We check:
    1. Custom D-Bus attributes (Avalonia 12, GTK4, Qt, UIA bridges):
       - Priority keys: automation-id, automation_id, AutomationId, id, xml-id, toolkit_id, tag, control-id, x:Name
       - Case-insensitive / normalized key matches (e.g. AutomationProperties.AutomationId)
    2. The accessible's "id" property (GTK/Qt sometimes)
    """
    try:
        attrs_dict = _attributes_dict(acc)
        if attrs_dict:
            # 1. Exact priority keys
            for key in (
                "automation-id",
                "automation_id",
                "AutomationId",
                "automationid",
                "id",
                "xml-id",
                "toolkit_id",
                "tag",
                "control-id",
                "x:Name",
            ):
                val = attrs_dict.get(key)
                if val and str(val).strip() not in {"", "-1", "0", "null", "none", "None"}:
                    return str(val).strip()

            # 2. Normalized keys (handles attached properties like AutomationProperties.AutomationId)
            for k, v in attrs_dict.items():
                norm_k = str(k).lower().replace("-", "").replace("_", "").replace(".", "")
                if "automationid" in norm_k or norm_k in ("xmlid", "toolkitid", "controlid", "xname"):
                    if v and str(v).strip() not in {"", "-1", "0", "null", "none", "None"}:
                        return str(v).strip()
    except Exception:
        pass

    # Fallback: check for an "id" property
    try:
        pid = acc.get_id()
        if pid and str(pid).strip() not in {"", "-1", "0", "null", "none", "None"}:
            return str(pid).strip()
    except Exception:
        pass
    return ""

# ── Tree walking ────────────────────────────────────────────────────

# Roles that actually carry the Text/Value interfaces; used to skip those
# expensive D-Bus reads on every other node during a walk.
_TEXT_ROLES = {"edit", "text", "password edit"}
# Widgets a toolkit names only through LABELLED_BY; unnamed panels and
# fillers are not worth a relation read each.
_LABELLED_ROLES = {
    "combo box", "spin button", "slider", "checkbox", "radio button",
    "toggle button", "list", "table", "tree", "progress bar", "scroll bar",
}


def _walk_tree(
    acc,
    depth: int,
    max_depth: int,
    results: List[Dict[str, Any]],
    parent_id: str = "",
    deadline: Optional[float] = None,
    budget: Optional[int] = None,
    status: Optional[Dict[str, Any]] = None,
    max_dead: Optional[int] = None,
    lock: Optional[threading.Lock] = None,
    pid: Optional[int] = None,
) -> None:
    """Walk the AT-SPI tree, appending normalized control dicts.

    ``deadline`` (a ``time.monotonic()`` timestamp), ``budget`` (max nodes),
    and ``max_depth`` bound the walk so a slow or spinning AT-SPI peer cannot
    stall an observation. When one trips, ``status["reason"]`` becomes
    ``"deadline"``, ``"node_cap"``, or ``"max_depth"`` and the walk stops
    early; otherwise it stays ``"done"``.

    A truly dead peer fails every node read (each after the AT-SPI call
    timeout), so the walk also tracks a "dead streak": consecutive failed
    node reads, reset by any successful read. When the streak reaches
    ``max_dead`` (default ``VT_ATSPI_WALK_MAX_DEAD_NODES``), the walk stops
    with ``status["reason"] == "peer_dead"`` — seconds instead of burning the
    whole deadline on a peer that will not answer.

    ``lock`` serializes shared ``status`` mutations when subtrees are walked
    on pool threads (see ``_walk_app``); a fresh lock is created for serial
    callers. ``pid`` feeds the per-role automation-id probe elision latch.
    """
    if status is None:
        status = {"nodes": 0, "reason": "done"}
    if lock is None:
        lock = threading.Lock()
    with lock:
        status.setdefault("dead_streak", 0)
    if max_dead is None:
        max_dead = _walk_max_dead_nodes()
    with lock:
        stopped = status.get("reason") != "done"
    if acc is None or stopped:
        return
    if depth > max_depth:
        # Surface the cutoff like node_cap/deadline so deep nodes are not
        # dropped silently (the Avalonia tree reaches depth ~28).
        with lock:
            if status.get("reason") == "done":
                status["reason"] = "max_depth"
        return
    if pid is None and depth == 0:
        try:
            pid = int(acc.get_process_id())
        except Exception:
            pid = None
    if deadline is not None and time.monotonic() >= deadline:
        with lock:
            status["reason"] = "deadline"
        return

    with lock:
        if budget is not None and status["nodes"] >= budget:
            status["reason"] = "node_cap"
            return
        status["nodes"] += 1

    try:
        name = acc.get_name() or ""
        raw_role = acc.get_role_name() or ""
        role = normalize_atspi_role(raw_role)
        automation_id = (
            _get_automation_id(acc) if _should_probe_ids(pid, role) else ""
        )
        interfaces = _get_interfaces(acc)
        # Default coord behavior: screen-first with window-local fallback
        # (GTK4/Wayland providers never answer screen space truthfully).
        bbox = (
            _get_bounds(acc)
            if interfaces is None
            else _get_bounds(acc, interfaces=interfaces)
        )
        states = _get_states(acc)
        value = _get_value(acc) if role in _TEXT_ROLES else None
        text_content = _get_text_content(acc) if role in _TEXT_ROLES else None
        actions = (
            _get_actions(acc)
            if interfaces is None
            else _get_actions(acc, interfaces=interfaces)
        )

        display_name = name
        if not display_name and text_content:
            display_name = text_content[:80]
        elif not display_name and role == "table cell":
            cell_text = _get_table_cell_text(acc)
            if cell_text:
                display_name = cell_text[:120]
        ctrl = {
            "automation_id": automation_id,
            "name": display_name,
            "provider_name": name,
            "role": role,
            "raw_role": raw_role,
            "bbox": bbox or {},
            "enabled": "enabled" in states or "sensitive" in states,
            "visible": (
                "showing" in states
                if states
                else bool(bbox and bbox.get("width") and bbox.get("height"))
            ),
            "states": states,
            "value": value,
            "actions": actions,
            "depth": depth,
            "parent_id": parent_id,
            "_hydrated": True,
        }
        shortcut = _get_shortcut(acc, raw_role, actions, ctrl.get("name"))
        if shortcut:
            ctrl["shortcut"] = shortcut

        if role in ("edit", "text", "password edit") and text_content:
            ctrl["text"] = text_content
        elif role == "table cell" and display_name and display_name != name:
            ctrl["text"] = display_name
        results.append(ctrl)
        with lock:
            status["dead_streak"] = 0  # the peer answered; streak resets
    except Exception as exc:
        with lock:
            status["dead_streak"] += 1
            if status["dead_streak"] >= max_dead:
                status["reason"] = "peer_dead"
        results.append({
            "depth": depth,
            "error": str(exc),
            "role": "unknown",
        })
        return
    try:
        n_children = acc.get_child_count()
    except Exception:
        n_children = 0

    for i in range(n_children):
        with lock:
            child_stopped = status.get("reason") != "done"
        if child_stopped:
            break
        if deadline is not None and time.monotonic() >= deadline:
            with lock:
                if status.get("reason") == "done":
                    status["reason"] = "deadline"
            break
        try:
            child = acc.get_child_at_index(i)
            _walk_tree(
                child, depth + 1, max_depth, results,
                parent_id=automation_id,
                deadline=deadline, budget=budget, status=status,
                max_dead=max_dead, lock=lock, pid=pid,
            )
        except Exception:
            with lock:
                status["child_read_errors"] = (
                    int(status.get("child_read_errors", 0)) + 1
                )
            break


def _walk_app(
    app,
    *,
    max_depth: int,
    results: List[Dict[str, Any]],
    deadline: Optional[float] = None,
    budget: Optional[int] = None,
    status: Optional[Dict[str, Any]] = None,
    max_dead: Optional[int] = None,
    workers: int = 1,
    pid: Optional[int] = None,
) -> None:
    """Walk an application tree, optionally parallelizing top-level subtrees.

    With ``workers > 1``, the root is read serially and each child subtree is
    walked on a pool thread into its own list; the lists are concatenated in
    child-index order, so ``results`` is byte-identical to the serial DFS.
    ui_tree.json, scene node ids, target dedup, and order-sensitive
    tree_change waits all depend on that ordering. Shared ``status``
    mutations are serialized through a lock (a side effect: which subtrees a
    node-cap/deadline stop cuts off becomes nondeterministic — both are
    safety valves, not data).

    Keep the root-read call signature aligned with ``discover``'s historical
    ``_walk_tree`` call — tests monkeypatch ``_walk_tree`` with fakes that
    accept only those arguments.
    """
    if workers <= 1:
        _walk_tree(
            app, 0, max_depth, results,
            deadline=deadline, budget=budget, status=status,
        )
        return
    if status is None:
        status = {"nodes": 0, "reason": "done"}
    lock = threading.Lock()
    root_list: List[Dict[str, Any]] = []
    _walk_tree(
        app, 0, 0, root_list,
        deadline=deadline, budget=budget, status=status,
    )
    results.extend(root_list)
    # The root-only read above uses max_depth=0 to avoid descending (children
    # are walked separately below). That intentional cutoff latches a
    # "max_depth" reason which must not poison the shared walk status — clear
    # it so the real child subtrees still walk. Genuine deadline/node_cap/
    # peer_dead stops are left intact, and the child walks re-latch max_depth
    # if the real bound is genuinely exceeded.
    with lock:
        if status.get("reason") == "max_depth":
            status["reason"] = "done"
    # Mirror the serial path: a failed root read walks no children.
    if not root_list or "error" in root_list[0]:
        return
    with lock:
        if status.get("reason") != "done":
            return
    try:
        n_children = app.get_child_count()
    except Exception:
        n_children = 0
    if n_children <= 0:
        return

    parent_id = str(root_list[0].get("automation_id") or "")
    indexed = []
    for i in range(n_children):
        try:
            indexed.append((i, app.get_child_at_index(i)))
        except Exception:
            continue
    sublists: Dict[int, List[Dict[str, Any]]] = {i: [] for i, _ in indexed}

    def _work(item) -> None:
        i, child = item
        try:
            _walk_tree(
                child, 1, max_depth, sublists[i],
                parent_id=parent_id,
                deadline=deadline, budget=budget, status=status,
                max_dead=max_dead, lock=lock, pid=pid,
            )
        except Exception as exc:
            with lock:
                status.setdefault("worker_errors", []).append(str(exc))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_work, indexed))
    for i, _ in indexed:
        results.extend(sublists[i])


def discover(
    pid: Optional[int] = None,
    window_title: Optional[str] = None,
    max_depth: int = 10,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Discover the UI tree of a Linux application via AT-SPI.

    Args:
        pid: Process ID of the target application. If None, searches by title.
        window_title: Regex pattern to match window title. Used if pid is None.
        max_depth: Maximum tree depth to walk.
        timeout: Seconds to wait for the app to appear in the AT-SPI registry.

    Returns:
        Dict with the same format as discover/win.py:
            {
                "version": 1,
                "app": {"pid": ..., "name": ...},
                "window": {"title": ..., "class": ...},
                "controls": [ {automation_id, name, role, bbox, ...}, ... ],
                "control_count": N,
            }
    """
    _ensure_atspi()

    deadline = time.time() + timeout
    apps: List[Any] = []
    last_error = None

    while time.time() < deadline:
        try:
            desktop = Atspi.get_desktop(0)
            n_apps = desktop.get_child_count()

            apps = []
            for i in range(n_apps):
                candidate = desktop.get_child_at_index(i)
                if not candidate:
                    continue

                if pid is not None:
                    try:
                        # One process can hold several AT-SPI registrations:
                        # Avalonia's managed file chooser lives under a
                        # second registration of the SAME pid, so collect
                        # them all instead of stopping at the first.
                        if candidate.get_process_id() == pid:
                            apps.append(candidate)
                    except Exception:
                        continue
                elif window_title:
                    try:
                        title = candidate.get_name() or ""
                        if re.search(window_title, title):
                            apps = [candidate]
                            break
                    except Exception:
                        continue

            if apps:
                break
        except Exception as exc:
            last_error = exc

        time.sleep(0.3)

    # Fallback: some toolkits (Avalonia) register a generic AT-SPI name
    # ("Avalonia Application") that doesn't match the window title.  Resolve
    # the title → PID via xdotool, then match AT-SPI registrations by PID.
    if not apps and window_title:
        try:
            raw = subprocess.check_output(
                ["xdotool", "search", "--name", window_title],
                text=True, timeout=3,
            ).strip()
            wids = [int(w) for w in raw.split() if w.isdigit()]
            if wids:
                pid_out = subprocess.check_output(
                    ["xdotool", "getwindowpid", str(wids[0])],
                    text=True, timeout=3,
                ).strip()
                if pid_out.isdigit():
                    resolved_pid = int(pid_out)
                    desktop = Atspi.get_desktop(0)
                    for i in range(desktop.get_child_count()):
                        candidate = desktop.get_child_at_index(i)
                        try:
                            if candidate and candidate.get_process_id() == resolved_pid:
                                apps.append(candidate)
                        except Exception:
                            continue
        except Exception:
            pass

    if not apps:
        raise RuntimeError(
            f"Could not find application in AT-SPI registry "
            f"(pid={pid}, title={window_title!r}). "
            f"Last error: {last_error}"
        )

    app = apps[0]

    # Extract app-level metadata
    try:
        app_name = app.get_name() or ""
        app_pid = app.get_process_id() or 0
    except Exception:
        app_name = ""
        app_pid = pid or 0

    # Walk the tree, bounded per attempt and retried when a slow/spinning
    # peer forces a deadline stop. Each attempt gets a fresh deadline so a
    # momentarily-busy app can recover between tries.
    budget_s = _walk_budget_seconds()
    max_nodes = _walk_max_nodes()
    retries = _env_int("VT_ATSPI_WALK_RETRIES", 2)
    backoff = _env_float("VT_ATSPI_WALK_RETRY_BACKOFF_S", 0.5)
    workers = _walk_threads()

    controls: List[Dict[str, Any]] = []
    status: Dict[str, Any] = {"nodes": 0, "reason": "done"}
    attempts = 0
    started = time.monotonic()
    for attempt in range(retries + 1):
        attempts = attempt + 1
        controls = []
        status = {"nodes": 0, "reason": "done"}
        # One shared deadline and one accumulating status across all
        # registrations: the node budget bounds the total, and the first
        # non-done reason latches, so a tripped safety valve honestly
        # truncates the whole observation (later registrations walk nothing).
        walk_deadline = time.monotonic() + budget_s
        for app_root in apps:
            _walk_app(
                app_root,
                max_depth=max_depth,
                results=controls,
                deadline=walk_deadline,
                budget=max_nodes,
                status=status,
                workers=workers,
                pid=pid,
            )
        if status["reason"] != "deadline" or attempt >= retries:
            break
        time.sleep(backoff)

    # Only a completed walk proves which roles carry automation ids.
    if status["reason"] == "done":
        _update_id_probe_latch(pid, controls)

    global _LAST_WALK_STATUS
    _LAST_WALK_STATUS = {
        **status,
        "truncated": status["reason"] != "done",
        "attempts": attempts,
        "walk_seconds": round(time.monotonic() - started, 3),
        "registrations": len(apps),
    }

    # Pick the best window-role node for window metadata: prefer the
    # focused/active one, fall back to the largest visible bbox, then
    # DFS-first. A flat DFS list with multiple top-level windows (main +
    # Log Diff dialog) would otherwise always report the first one found.
    window_candidates = [
        c for c in controls if c.get("role") in ("window", "dialog", "frame")
    ]
    window_title_found = ""
    if window_candidates:
        # Window-role candidates are hydrated during the walk when their
        # bbox matters for offset resolution; serialized controls carry no
        # live handles, so no post-walk hydration is possible here.
        def _window_rank(c: dict) -> tuple:
            states = set(c.get("states") or [])
            focused = 2 if ("focused" in states or "active" in states) else 0
            bbox = c.get("bbox") or {}
            area = int(bbox.get("width", 0)) * int(bbox.get("height", 0))
            return (focused, area)
        best = max(window_candidates, key=_window_rank)
        window_title_found = best.get("name", "")

    return {
        "version": 1,
        "platform": "linux",
        "app": {
            "pid": app_pid,
            "name": app_name,
        },
        "window": {
            "title": window_title_found,
            "class": "",
        },
        "controls": controls,
        "control_count": len(controls),
        "truncated": _LAST_WALK_STATUS["truncated"],
        "walk_status": dict(_LAST_WALK_STATUS),
    }


def discover_tree(pid: Optional[int] = None, max_depth: int = 10) -> List[Dict[str, Any]]:
    """Convenience: return just the controls list for smart-wait comparisons."""
    result = discover(pid=pid, max_depth=max_depth)
    return result.get("controls", [])


def discover_tree_bfs(
    pid: Optional[int] = None,
    visible_rect: Optional[Dict[str, int]] = None,
    pump_hook: Optional[Any] = None,
    pump_hook_interval: int = 25,
) -> List[Dict[str, Any]]:
    """BFS tree walk producing normalized control dicts.

    Unlike the DFS walk in ``discover``, BFS visits nodes level-by-level so
    deeply-nested interactive elements (e.g. sidebar list items at depth 25
    in Avalonia's tree) are captured within the node budget instead of being
    starved by deep content branches explored first in DFS order.

    ``visible_rect`` (screen-absolute ``{left, top, right, bottom}``) enables
    offscreen grid culling: children of row/table-cell nodes entirely outside
    the rect are not enqueued, saving D-Bus round-trips on large DataGrids.

    ``pump_hook`` (attended reads) is invoked every
    ``pump_hook_interval`` dequeued nodes so the caller can keep libatspi
    cache invalidations dispatched during the walk instead of deregistering
    the listener. ``None`` (default) preserves the plain walk exactly.

    Returns the same ``List[Dict]`` format as ``discover_tree`` so callers
    (scene graph, AGENT_BRIEF) work unchanged.
    """
    from collections import deque

    _ensure_atspi()

    deadline = time.monotonic() + _walk_budget_seconds()
    budget = _walk_max_nodes()
    max_dead = _walk_max_dead_nodes()

    desktop = Atspi.get_desktop(0)
    roots: List[Any] = []
    if pid is not None:
        for i in range(desktop.get_child_count()):
            try:
                app = desktop.get_child_at_index(i)
                if app and app.get_process_id() == pid:
                    roots.append(app)
            except Exception:
                continue
    else:
        for i in range(desktop.get_child_count()):
            try:
                app = desktop.get_child_at_index(i)
                if app:
                    roots.append(app)
            except Exception:
                continue

    if not roots:
        return []

    skip_automation_ids = _provider_has_known_id_gap(roots)
    skip_transient_bounds = (
        skip_automation_ids
        and _has_active_avalonia_dialog_registration(roots)
    )
    results: List[Dict[str, Any]] = []
    queue: deque = deque()
    for root_index, root in enumerate(roots):
        queue.append((root, 0, "", None, root_index, ()))
    started = time.monotonic()
    coordinate_offset: Optional[Tuple[int, int]] = None

    def _screen_aligned_bbox(
        bbox: Dict[str, int], role: str, depth: int, acc: Any
    ) -> Dict[str, int]:
        """Reconcile providers that expose window-local Component bounds.

        WSLg GTK can report the top-level window/panel at ``0,0`` even when
        EWMH places the native window elsewhere.  Comparing that local box to
        ``visible_rect`` (screen coordinates) falsely culls the whole subtree.
        A top-level near-origin box with approximately the window's dimensions
        is a sufficient receipt for one run-local translation; absent that
        receipt, retain the provider coordinates and avoid inventing one.

        A box the provider places elsewhere in window-local coordinates is
        no receipt (:func:`_window_local_disagrees`): its screen answer is
        genuine. GTK 4 and Qt answer both coordinate types alike; GTK 3 does
        not, and its dialog near the screen's top-left corner, shadow and
        all, sits within the near-origin tolerance on screen.
        """
        nonlocal coordinate_offset
        if not bbox or visible_rect is None:
            return bbox
        if coordinate_offset is None and depth <= 2 and role in {
            "window", "dialog", "panel", "pane", "unknown"
        }:
            visible_width = max(
                0, int(visible_rect.get("right", 0))
                - int(visible_rect.get("left", 0))
            )
            visible_height = max(
                0, int(visible_rect.get("bottom", 0))
                - int(visible_rect.get("top", 0))
            )
            width_close = abs(int(bbox.get("width", 0)) - visible_width) <= max(
                32, visible_width // 5
            )
            height_close = abs(int(bbox.get("height", 0)) - visible_height) <= max(
                64, visible_height // 3
            )
            provider_local = (
                abs(int(bbox.get("left", 0))) <= 32
                and abs(int(bbox.get("top", 0))) <= 64
                and (
                    abs(int(visible_rect.get("left", 0))) > 32
                    or abs(int(visible_rect.get("top", 0))) > 64
                )
            )
            if (
                provider_local and width_close and height_close
                and not _window_local_disagrees(acc, bbox)
            ):
                coordinate_offset = (
                    int(visible_rect.get("left", 0))
                    - int(bbox.get("left", 0)),
                    int(visible_rect.get("top", 0))
                    - int(bbox.get("top", 0)),
                )
        if coordinate_offset is None:
            return bbox
        dx, dy = coordinate_offset
        aligned = dict(bbox)
        aligned["left"] = int(bbox.get("left", 0)) + dx
        aligned["top"] = int(bbox.get("top", 0)) + dy
        aligned["right"] = int(bbox.get("right", 0)) + dx
        aligned["bottom"] = int(bbox.get("bottom", 0)) + dy
        return aligned

    dead_streak = 0
    walked_since_hook = 0
    while queue:
        if len(results) >= budget or time.monotonic() >= deadline:
            break
        if pump_hook is not None:
            walked_since_hook += 1
            if walked_since_hook >= pump_hook_interval:
                walked_since_hook = 0
                pump_hook()
        acc, depth, parent_id, parent_index, root_index, index_path = queue.popleft()
        try:
            if _lazy_probes_enabled():
                ctrl = _get_compact_node_identity(
                    acc,
                    depth=depth,
                    parent_id=parent_id,
                )
                role = str(ctrl.get("role") or "")
                need_bounds_for_offset = bool(
                    visible_rect is not None
                    and coordinate_offset is None
                    and depth <= 2
                    and role in {"window", "dialog", "panel", "pane", "unknown"}
                )
                raw_role = str(ctrl.get("raw_role") or "").strip().casefold()
                if (
                    need_bounds_for_offset
                    or is_actionable(role)
                    or raw_role == "scroll pane"
                    or role in {
                        "edit", "password edit", "data grid", "table",
                    }
                ):
                    ctrl = _hydrate_control_info(
                        acc,
                        ctrl,
                        skip_automation_ids=skip_automation_ids,
                        skip_bounds=skip_transient_bounds,
                        fresh_states=True,
                        coord_type=(
                            Atspi.CoordType.WINDOW
                            if Atspi is not None and coordinate_offset is not None
                            else None
                        ),
                    ) or ctrl
                automation_id = str(ctrl.get("automation_id") or "")
                hydrated_bbox = ctrl.get("bbox") or {}
                hydrated_bbox = _screen_aligned_bbox(
                    hydrated_bbox, role, depth, acc
                )
                if hydrated_bbox:
                    ctrl["bbox"] = hydrated_bbox
                bbox = ctrl.get("bbox") or {}
                is_offscreen_lite = bool(
                    visible_rect
                    and hydrated_bbox
                    and role in {
                        "panel", "unknown", "image", "separator",
                        "scroll bar", "header", "header item", "pane",
                    }
                    and hydrated_bbox.get("height", 0) > 0
                    and (
                        hydrated_bbox.get("top", 0)
                        + hydrated_bbox.get("height", 0)
                        <= visible_rect.get("top", 0)
                        or hydrated_bbox.get("top", 0)
                        >= visible_rect.get("bottom", 0)
                    )
                )
                if parent_index is not None:
                    ctrl["__parent_index"] = parent_index
            else:
                name = acc.get_name() or ""
                raw_role = acc.get_role_name() or ""
                role = normalize_atspi_role(raw_role)
                interfaces = _get_interfaces(acc)
                avalonia_states = (
                    _get_states(acc) if skip_automation_ids else None
                )
                probe_bounds = (
                    not skip_transient_bounds
                    and (
                        avalonia_states is None
                        or (
                            "visible" in avalonia_states
                            and "showing" in avalonia_states
                        )
                    )
                )
                if not probe_bounds:
                    bbox = None
                else:
                    window_enum = getattr(
                        getattr(Atspi, "CoordType", None), "WINDOW", None
                    )
                    walk_coord = (
                        window_enum
                        if window_enum is not None and coordinate_offset is not None
                        else None
                    )
                    bbox = (
                        _get_bounds(acc, coord_type=walk_coord)
                        if interfaces is None
                        else _get_bounds(
                            acc, interfaces=interfaces, coord_type=walk_coord
                        )
                    )
                if bbox:
                    bbox = _screen_aligned_bbox(bbox, role, depth, acc)

                _LITE_ROLES = frozenset((
                    "panel", "unknown", "image", "separator", "scroll bar",
                    "header", "header item", "pane",
                ))
                is_offscreen_lite = (
                    visible_rect is not None
                    and bbox
                    and role in _LITE_ROLES
                    and bbox.get("height", 0) > 0
                    and (bbox.get("top", 0) + bbox.get("height", 0) <= visible_rect.get("top", 0)
                         or bbox.get("top", 0) >= visible_rect.get("bottom", 0))
                )
                if is_offscreen_lite:
                    automation_id = ""
                    states = []
                    value = None
                    text_content = None
                    actions = []
                else:
                    automation_id = (
                        ""
                        if skip_automation_ids
                        else _get_automation_id(acc)
                    )
                    states = (
                        avalonia_states
                        if avalonia_states is not None
                        else _get_states(acc)
                    )
                    value = _get_value(acc) if role in _TEXT_ROLES else None
                    text_content = _get_text_content(acc) if role in _TEXT_ROLES else None
                    actions = (
                        (
                            _get_actions(acc)
                            if interfaces is None
                            else _get_actions(acc, interfaces=interfaces)
                        )
                        if _should_probe_actions(
                            role,
                            raw_role,
                            avalonia_id_gap=skip_automation_ids,
                        )
                        else []
                    )

                display_name = name
                if not display_name and text_content:
                    display_name = text_content[:80]
                elif not display_name and role in _TEXT_ROLES and not is_offscreen_lite:
                    display_name = _get_placeholder(acc) or _get_labelled_by(acc)
                elif not display_name and role == "table cell":
                    cell_text = _get_table_cell_text(acc)
                    if cell_text:
                        display_name = cell_text[:120]
                elif not display_name and role in _LABELLED_ROLES and not is_offscreen_lite:
                    display_name = _get_labelled_by(acc)

                ctrl = {
                    "automation_id": automation_id,
                    "name": display_name,
                    "provider_name": name,
                    "role": role,
                    "raw_role": raw_role,
                    "bbox": bbox or {},
                    "enabled": "enabled" in states or "sensitive" in states,
                    "visible": (
                        "showing" in states
                        if states
                        else bool(bbox and bbox.get("width") and bbox.get("height"))
                    ),
                    "states": states,
                    "value": value,
                    "actions": actions,
                    "depth": depth,
                    "parent_id": parent_id,
                    "_hydrated": True,
                }
                if parent_index is not None:
                    ctrl["__parent_index"] = parent_index
                shortcut = _get_shortcut(acc, raw_role, actions, ctrl.get("name"))
                if shortcut:
                    ctrl["shortcut"] = shortcut
                if role in ("edit", "text", "password edit") and text_content:
                    ctrl["text"] = text_content
                elif role == "table cell" and display_name and display_name != name:
                    ctrl["text"] = display_name
            # Retain the provider-native address used for this exact walk.
            # It is only a locator hint: action dispatch follows the path on
            # the live tree and must revalidate semantic identity before it
            # invokes anything.  The registration index is explicit because
            # one Avalonia process can publish multiple AT-SPI roots.
            ctrl["__atspi_root_index"] = root_index
            ctrl["__atspi_index_path"] = list(index_path)
            # The object instance at that position - libatspi
            # already holds the D-Bus bus name and object path (no D-Bus
            # call). A position names a slot; this names its occupant, so an
            # admission can bind the object and not just the slot.
            atspi_object = _atspi_object_address(acc)
            if atspi_object is not None:
                ctrl["__atspi_object"] = atspi_object
            if pid is not None:
                ctrl["__atspi_pid"] = pid
            my_index = len(results)
            results.append(ctrl)
            dead_streak = 0

            # Offscreen non-interactive nodes: skip children entirely.
            # Layout containers outside the viewport won't have interactive
            # descendants the user needs to target.
            if is_offscreen_lite:
                continue

            # Table cells: skip the verbose per-cell layout subtree only when
            # the cell already has its own native name. Composite cells with
            # empty native names (e.g. GTK cell renderers) walk their child
            # renderers so native targeting can reach the actual child item.
            if role == "table cell" and ctrl.get("provider_name"):
                continue

            # Offscreen grid culling: skip children of rows/cells outside view
            if visible_rect and role in ("row", "table cell") and bbox:
                if (bbox.get("top", 0) >= visible_rect.get("bottom", 0)
                        or bbox.get("left", 0) + bbox.get("width", 0) <= visible_rect.get("left", 0)):
                    continue

            try:
                n_children = acc.get_child_count()
            except Exception:
                n_children = 0
            for i in range(n_children):
                try:
                    child = acc.get_child_at_index(i)
                    if child:
                        queue.append((
                            child,
                            depth + 1,
                            automation_id,
                            my_index,
                            root_index,
                            index_path + (i,),
                        ))
                except Exception:
                    continue
        except Exception:
            dead_streak += 1
            if dead_streak >= max_dead:
                break
            continue

    global _LAST_WALK_STATUS
    reason = "done"
    if len(results) >= budget:
        reason = "node_cap"
    elif time.monotonic() >= deadline:
        reason = "deadline"
    elif dead_streak >= max_dead:
        reason = "peer_dead"
    _LAST_WALK_STATUS = {
        "nodes": len(results),
        "reason": reason,
        "dead_streak": dead_streak,
        "truncated": reason != "done",
        "attempts": 1,
        "walk_seconds": round(time.monotonic() - started, 3),
        "registrations": len(roots),
    }
    return results


# ── Subtree-splice support ───────────────────────────────────────────
#
# The incremental-observe splice path re-walks only the subtrees that
# structural events name, instead of the whole app tree. Subtrees are
# addressed by AT-SPI child-index paths computed from the retained flat
# DFS list (see ``_index_paths``); every navigation/read failure raises so
# callers fall back to a full walk instead of guessing.


def _index_paths(controls: List[Dict[str, Any]]) -> Dict[int, Tuple[int, ...]]:
    """AT-SPI child-index path (relative to the walk root) per flat index.

    The walk appends controls in DFS order with a ``depth`` field, so a
    node's path is its parent's path plus its sibling index under that
    parent. Error placeholders count as siblings: they were reached as
    children before their read failed, so they occupy an index slot.
    """
    paths: Dict[int, Tuple[int, ...]] = {}
    child_counts: Dict[Tuple[int, ...], int] = defaultdict(int)
    stack: List[Tuple[int, ...]] = []
    for index, ctrl in enumerate(controls):
        try:
            depth = int(ctrl.get("depth") or 0)
        except (TypeError, ValueError):
            depth = 0
        depth = min(depth, len(stack))
        if depth <= 0:
            paths[index] = ()
            stack = [()]
            continue
        parent = stack[depth - 1]
        path = parent + (child_counts[parent],)
        paths[index] = path
        child_counts[parent] += 1
        if len(stack) > depth:
            stack = stack[:depth]
        stack.append(path)
    return paths


def _common_ancestor_path(paths: Sequence[Sequence[int]]) -> Tuple[int, ...]:
    """Longest common prefix of the given index paths (``()`` when disjoint)."""
    ancestor: Optional[Tuple[int, ...]] = None
    for path in paths:
        current = tuple(int(i) for i in path)
        if ancestor is None:
            ancestor = current
            continue
        limit = min(len(ancestor), len(current))
        index = 0
        while index < limit and ancestor[index] == current[index]:
            index += 1
        ancestor = ancestor[:index]
        if not ancestor:
            break
    return ancestor or ()


def _find_apps_by_pid(pid: int, timeout: float) -> List[Any]:
    """Locate ALL application registrations in the AT-SPI registry by pid.

    One process can hold several registrations (Avalonia's managed file
    chooser lives under a second registration of the same pid), so callers
    that navigate child-index paths — which are relative to one specific
    registration root — must check the count instead of taking the first.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            desktop = Atspi.get_desktop(0)
            apps = []
            for i in range(desktop.get_child_count()):
                try:
                    candidate = desktop.get_child_at_index(i)
                except Exception:
                    continue
                if candidate is None:
                    continue
                try:
                    if candidate.get_process_id() == pid:
                        apps.append(candidate)
                except Exception:
                    continue
            if apps:
                return apps
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"application pid={pid} not found in AT-SPI registry")


def _find_app_by_pid(pid: int, timeout: float) -> Any:
    """Locate the single application registration for ``pid``.

    Raises when the pid holds several registrations: a child-index path is
    relative to ONE registration root, so navigating under ambiguity would
    risk landing in the wrong tree. Callers (splice) fall back to a full
    walk, which is the honest answer there.
    """
    apps = _find_apps_by_pid(pid, timeout)
    if len(apps) != 1:
        raise RuntimeError(
            f"ambiguous AT-SPI registrations for pid={pid}: {len(apps)}"
        )
    return apps[0]


def _navigate(app: Any, path: Tuple[int, ...]) -> Any:
    """Follow a child-index path from the application root."""
    node = app
    for index in path:
        try:
            node = node.get_child_at_index(index)
        except Exception as exc:
            raise RuntimeError(f"subtree navigation failed at {path}: {exc}")
        if node is None:
            raise RuntimeError(f"subtree navigation failed at {path}")
    return node


def discover_subtree(
    pid: Optional[int],
    index_path: Sequence[int],
    *,
    max_depth: int = 20,
    timeout: float = 5.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Re-walk one subtree addressed by its AT-SPI child-index path.

    Returns ``(span_controls, status)`` with absolute depths (the subtree
    root sits at ``len(index_path)``). Raises on any navigation or walk
    failure so splice callers fall back to a full walk honestly.
    """
    _ensure_atspi()
    if pid is None:
        raise ValueError("discover_subtree requires a pid")
    path = tuple(int(i) for i in index_path)
    if not path:
        raise ValueError("discover_subtree requires a non-empty index path")
    app = _find_app_by_pid(int(pid), timeout)
    node = _navigate(app, path)
    status: Dict[str, Any] = {"nodes": 0, "reason": "done"}
    results: List[Dict[str, Any]] = []
    _walk_tree(
        node, len(path), max_depth, results,
        deadline=time.monotonic() + _walk_budget_seconds(),
        budget=_walk_max_nodes(),
        status=status,
        pid=int(pid),
    )
    if status.get("reason") != "done":
        raise RuntimeError(f"subtree walk stopped: {status.get('reason')}")
    if not results or "error" in results[0]:
        raise RuntimeError("subtree root read failed")
    return results, status


def splice_subtree_controls(
    controls: List[Dict[str, Any]],
    target_path: Sequence[int],
    new_subtree: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Splice ``new_subtree`` into ``controls`` in place of the span matching ``target_path``.

    Raises ``ValueError`` or ``KeyError`` if parameters are invalid or ``target_path``
    is not found in the flat control list.
    """
    if not controls or not target_path:
        raise ValueError("controls and target_path must be non-empty")

    target_tuple = tuple(int(i) for i in target_path)
    target_len = len(target_tuple)
    paths_map = _index_paths(controls)

    start_idx = None
    for idx, path in paths_map.items():
        if path == target_tuple:
            start_idx = idx
            break

    if start_idx is None:
        raise KeyError(f"target_path {target_path} not found in control tree")

    end_idx = start_idx + 1
    while (
        end_idx in paths_map
        and len(paths_map[end_idx]) > target_len
        and paths_map[end_idx][:target_len] == target_tuple
    ):
        end_idx += 1

    return controls[:start_idx] + new_subtree + controls[end_idx:]


def _expected_child_counts(span: List[Dict[str, Any]]) -> List[int]:
    """Child count per node, derived from a span's depth profile."""
    depths = [int(c.get("depth") or 0) for c in span]
    counts = []
    for i, depth in enumerate(depths):
        count = 0
        j = i + 1
        while j < len(depths) and depths[j] > depth:
            if depths[j] == depth + 1:
                count += 1
            j += 1
        counts.append(count)
    return counts


def _refresh_tree(
    acc: Any,
    depth: int,
    max_depth: int,
    results: List[Dict[str, Any]],
    *,
    deadline: Optional[float],
) -> None:
    """Light DFS reading only child count, states, and bounds per node."""
    if depth > max_depth or acc is None:
        return
    if deadline is not None and time.monotonic() >= deadline:
        raise RuntimeError("soft refresh deadline exceeded")
    try:
        n_children = int(acc.get_child_count() or 0)
        states = _get_states(acc)
        bbox = _get_bounds(acc)
    except Exception as exc:
        raise RuntimeError(f"soft refresh read failed: {exc}")
    results.append({"child_count": n_children, "states": states, "bbox": bbox})
    for i in range(n_children):
        try:
            child = acc.get_child_at_index(i)
        except Exception as exc:
            raise RuntimeError(f"soft refresh child read failed: {exc}")
        if child is None:
            raise RuntimeError("soft refresh child vanished")
        _refresh_tree(child, depth + 1, max_depth, results, deadline=deadline)


def refresh_subtree_states(
    pid: Optional[int],
    index_path: Sequence[int],
    baseline_span: List[Dict[str, Any]],
    *,
    max_depth: int = 20,
    timeout: float = 5.0,
) -> List[Dict[str, Any]]:
    """Re-read states/bounds for a subtree whose structure is unchanged.

    Returns a refreshed copy of ``baseline_span``. Raises when the live
    structure diverges from the baseline (total node count or any per-node
    child count) — a soft refresh must never guess about added or removed
    nodes; a ``children-changed`` event carries those cases.
    """
    _ensure_atspi()
    if pid is None:
        raise ValueError("refresh_subtree_states requires a pid")
    path = tuple(int(i) for i in index_path)
    if not path:
        raise ValueError("refresh_subtree_states requires a non-empty index path")
    if not baseline_span:
        raise ValueError("refresh_subtree_states requires a baseline span")
    app = _find_app_by_pid(int(pid), timeout)
    node = _navigate(app, path)
    refreshed: List[Dict[str, Any]] = []
    _refresh_tree(
        node, len(path), max_depth, refreshed,
        deadline=time.monotonic() + _walk_budget_seconds(),
    )
    if len(refreshed) != len(baseline_span):
        raise RuntimeError(
            f"soft refresh structure changed: {len(refreshed)} live vs "
            f"{len(baseline_span)} baseline"
        )
    expected = _expected_child_counts(baseline_span)
    updated: List[Dict[str, Any]] = []
    for index, (baseline, live) in enumerate(zip(baseline_span, refreshed)):
        if live["child_count"] != expected[index]:
            raise RuntimeError(
                f"soft refresh child-count mismatch at span node {index}: "
                f"{live['child_count']} live vs {expected[index]} baseline"
            )
        merged = dict(baseline)
        merged["states"] = live["states"]
        if live.get("bbox"):
            merged["bbox"] = live["bbox"]
        updated.append(merged)
    return updated


def _atspi_object_address(acc: Any) -> Optional[Dict[str, str]]:
    """One accessible's D-Bus instance address (``bus_name`` +
    ``object_path``), or ``None`` when either half is unreadable. Mirrors
    ``backends.linux._helpers._accessible_address``, which dispatch uses to
    re-read the same identity; the two must agree field for field."""
    try:
        bus_name = getattr(getattr(acc, "app", None), "bus_name", None)
        object_path = getattr(acc, "path", None)
    except Exception:
        return None
    if not isinstance(bus_name, str) or not bus_name:
        return None
    if not isinstance(object_path, str) or not object_path.startswith("/"):
        return None
    return {"bus_name": bus_name, "object_path": object_path}


def _edit_window_target(acc: Any) -> Optional[List[Any]]:
    """Private timing key for this live accessible, never a dispatch selector.

    A WINDOW rectangle is comparable only for the same provider object. Do not
    infer its origin from a screen box, nor accept role and size as identity.
    """
    address = _atspi_object_address(acc)
    window = getattr(getattr(Atspi, "CoordType", None), "WINDOW", None)
    if window is None or not address or not address["bus_name"].startswith(":"):
        return None
    try:
        bounds = _get_bounds(acc, coord_type=window)
    except Exception:
        return None  # Optional geometry must not invalidate a completed write or event.
    if not bounds or bounds["width"] <= 0 or bounds["height"] <= 0:
        return None
    return [address["bus_name"], address["object_path"], bounds["left"], bounds["top"],
            bounds["width"], bounds["height"]]
