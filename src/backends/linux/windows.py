"""Window management mixin for the Linux backend."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import subprocess
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ...platform.contracts import (
    AccessibilityInventoryError,
    InputError,
    RouteUnavailableError,
    WindowRef,
)
from ...platform import authority as _authority
from ...platform.dispatch_scope import mark, record_effect
from . import _helpers, x11_native
from .pending_close import CloseCustodyLimit, CloseRecord, PendingCloseTable

#: Change-watched correspondence reads before a still-changing window set
#: keeps the correspondence unproven.
_CORRESPONDENCE_ATTEMPTS = 3
#: ``WM_TRANSIENT_FOR`` hops followed before an owner chain counts as not
#: reaching the attachment (the same bound as ``native_transient_lineage``).
_LINEAGE_HOPS = 6
#: The frame<->window geometry model. A toolkit draws its accessibility
#: frame into one native window and reports the frame in its own pixels:
#: device pixels divided by its scale. Measured on this host:
#: GTK 3 and GTK 4 report logical pixels at every integer GDK_SCALE (the
#: window is 2x the frame at 2, 3x at 3); Qt 5 reports logical pixels at any
#: positive QT_SCALE_FACTOR, fractional and below 1 included (0.05, 0.25,
#: 0.75, 1.5 and 2 measured); Avalonia reports device pixels. Guessing one
#: scale turns a toolkit's coordinate system into an exclusion - the frame's
#: own window "differs" and a decoy at the frame's logical size is the only
#: match left - so every scale from this floor up, fractional or
#: not and without an upper bound, is admitted. Below it a frame would be
#: drawn smaller than a toolkit's own 1x1-3x3 helper windows, which the model
#: can no longer tell from its window: that is the stated residual.
_MIN_SCALE = 1.0 / 20.0
#: ``_NET_WM_WINDOW_TYPE`` values the scene adopts as popup surfaces
#: (``_X11_POPUP_TYPES`` in ``src/scene.py``). Such a window can exist
#: before it shows - GTK 3 creates its combo boxes' popup windows unmapped -
#: so a row of one of these types carries its map state.
_POPUP_WINDOW_TYPES = frozenset({"popup_menu", "dropdown_menu", "combo", "tooltip", "notification"})


def _correspondence_gap(anchor: int, reason: str, **facts: Any) -> Dict[str, Any]:
    return {
        "exact": False,
        "reason": "exact_native_correspondence_unproven",
        "detail": reason,
        "anchor": anchor,
        **facts,
    }


def _application_unread(apps: Sequence[Mapping[str, Any]], pid: Any) -> bool:
    """Did the registry read list ``pid`` without reading its top levels?

    The worker lists an application that stopped answering (or that a
    read's budget left unread) with its pid and no top levels; zero frames
    there are an unread fact, never "no frame"."""
    for app in apps:
        try:
            if int(app.get("pid")) != int(pid):
                continue
        except (TypeError, ValueError):
            continue
        if str(app.get("read") or "complete") != "complete":
            return True
    return False


def _independent_frames(
    apps: Sequence[Mapping[str, Any]], pid: Any
) -> Optional[List[Dict[str, Any]]]:
    """The independent frames ``pid`` registers, ``None`` when it is unlisted.

    Independent: a titled, non-modal ``window``-role top level. A names-only
    registry row counts every titled name, which can only over-report
    ambiguity, never hide it (and such frames carry no geometry)."""
    frames: List[Dict[str, Any]] = []
    listed = False
    for app in apps:
        try:
            if int(app.get("pid")) != int(pid):
                continue
        except (TypeError, ValueError):
            continue
        listed = True
        top_levels = app.get("top_levels")
        if isinstance(top_levels, list):
            frames.extend(
                dict(tl)
                for tl in top_levels
                if isinstance(tl, dict)
                and str(tl.get("role") or "") == "window"
                and not tl.get("modal")
                and str(tl.get("title") or "").strip()
            )
        else:
            frames.extend(
                {"title": str(name)} for name in app.get("windows") or [] if str(name or "").strip()
            )
    return frames if listed else None


def _offer_frame_pairs(
    rows: Sequence[Dict[str, Any]],
    own_frames: Sequence[Mapping[str, Any]],
    frames: Sequence[Mapping[str, Any]],
) -> None:
    """Offer each X11 row its one own frame as a paired attach object.

    ``own_frames`` are the frames the desktop listing folds into an X11 row
    because they carry its pid and title (on X11 every listed window is also
    an AT-SPI top level); ``frames`` is every frame the read returned. A
    row's ``attach`` names its frame beside its ``window_id`` when exactly
    one own frame carries the row's pid and title, no other X11 row carries
    them, and the frame's address and title select it alone among
    ``frames`` - the resolution the paired attach repeats
    (``pin_atspi_frame``). One attach then binds both halves: key chords
    and native reads on the window, accessibility targets on the frame.
    ``_NET_WM_PID`` and a title are written by the client, so the pairing
    is offered, never proven, and the paired attach says so
    (``frame_pair_unproven``). Anything short of one candidate on every
    count leaves the row's ``window_id`` alone.
    """

    def key(row: Mapping[str, Any]) -> Optional[Tuple[int, str]]:
        title = str(row.get("title") or "").strip()
        if row.get("pid") is None or not title:
            return None
        return int(row["pid"]), title.casefold()

    windows_by_key: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
    for row in rows:
        if row.get("source") == "atspi" or row.get("window_id") is None:
            continue
        row_key = key(row)
        if row_key is not None:
            windows_by_key.setdefault(row_key, []).append(row)
    frames_by_key: Dict[Tuple[int, str], List[Mapping[str, Any]]] = {}
    for frame in own_frames:
        frame_key = key(frame)
        if frame_key is not None:
            frames_by_key.setdefault(frame_key, []).append(frame)
    for frame_key, matched in frames_by_key.items():
        windows = windows_by_key.get(frame_key) or []
        if len(windows) != 1 or len(matched) != 1:
            continue
        root, path = matched[0].get("atspi_root"), matched[0].get("atspi_path")
        if not isinstance(root, int) or isinstance(root, bool):
            continue
        if not isinstance(path, list) or not path:
            continue
        title = str(matched[0].get("title") or "").strip()
        pattern = f"^{re.escape(title)}$"
        selected = [
            frame
            for frame in frames
            if frame.get("atspi_root") == root
            and list(frame.get("atspi_path") or []) == path
            and re.search(pattern, str(frame.get("title") or "").strip(), re.IGNORECASE)
        ]
        if len(selected) != 1:
            continue
        windows[0]["attach"] = {
            "window_id": windows[0]["window_id"],
            "atspi_root": root,
            "atspi_path": list(path),
            "title": title,
        }


def _frame_sizes(frame: Mapping[str, Any]) -> Optional[List[Tuple[int, int]]]:
    """Every positive size the frame's AT-SPI extents report, ``None`` when
    none is readable.

    WINDOW and SCREEN extents are both kept: GTK and Avalonia report one
    size under both, but Qt 5's WINDOW size is not its window's size (it adds
    the frame's screen offset) while its SCREEN size is. Two sizes can only
    add candidates, never remove the frame's own window."""
    extents = frame.get("extents")
    if not isinstance(extents, Mapping):
        return None
    raw: List[Any] = [extents.get("window"), extents.get("screen")]
    if "width" in extents or "height" in extents:
        raw.append((extents.get("width"), extents.get("height")))
    sizes: List[Tuple[int, int]] = []
    for value in raw:
        if value is None:
            continue
        try:
            width, height = int(value[0]), int(value[1])
        except (IndexError, KeyError, TypeError, ValueError):
            return None
        if width > 0 and height > 0 and (width, height) not in sizes:
            sizes.append((width, height))
    return sizes or None


def _scale_bounds(native: int, logical: int) -> Tuple[float, float]:
    """Scales ``s`` under which ``native`` device pixels can render
    ``logical`` frame pixels, rounding included: ``|native - s*logical| <=
    1 + s`` (a toolkit rounds each edge to a whole logical pixel, which is
    ``s`` device pixels, plus one device pixel of its own rounding)."""
    low = (native - 1) / (logical + 1)
    high = float("inf") if logical <= 1 else (native + 1) / (logical - 1)
    return low, high


def _corresponds(frame_size: Tuple[int, int], native_size: Tuple[int, int]) -> bool:
    """Could a window of ``native_size`` draw a frame of ``frame_size`` at
    one admitted scale (the same in both dimensions)?"""
    if native_size[0] <= 0 or native_size[1] <= 0:
        return False
    low_w, high_w = _scale_bounds(native_size[0], frame_size[0])
    low_h, high_h = _scale_bounds(native_size[1], frame_size[1])
    return max(_MIN_SCALE, low_w, low_h) <= min(high_w, high_h)


def _native_sizes(x: Any, window: int, facts: Any) -> Optional[List[Tuple[int, int]]]:
    """The sizes one native window presents under each geometry convention a
    toolkit reports its frame in: the window's own size; that size less its
    client-side decoration margins (``_GTK_FRAME_EXTENTS``, GTK 4 under a
    compositor); that size plus its window-manager frame
    (``_NET_FRAME_EXTENTS``, which GTK 3 reads back when it reports); and,
    for a window another client has reparented, the size of the root's child
    that holds it (a window manager's frame, GTK 3's fallback when the
    manager publishes no extents). A window inside its own client's window
    is a child, not a frame's toplevel, and gets no such variant. The
    window's own size is always present, so no property write can remove
    it. ``None`` when an extents property or the ancestry is unreadable."""
    width, height = int(facts.width), int(facts.height)
    sizes = [(width, height)]
    for name, sign in (("_GTK_FRAME_EXTENTS", -1), ("_NET_FRAME_EXTENTS", 1)):
        values = x.cardinals(window, name)
        if values is None or len(values) not in (0, 4):
            return None
        if values:
            left, right, top, bottom = values
            sizes.append((width + sign * (left + right), height + sign * (top + bottom)))
    parent = x.parent(window)
    if parent is None:
        return None
    if parent != x.root and x.client_of(parent) != x.client_of(window):
        top_level = x.top_level(window)
        frame_facts = None if top_level is None else x.attributes(top_level)
        if frame_facts is None:
            return None
        sizes.append((int(frame_facts.width), int(frame_facts.height)))
    return sizes


def _could_draw(frame_sizes: Sequence[Tuple[int, int]],
                native_sizes: Sequence[Tuple[int, int]]) -> bool:
    return any(_corresponds(f, n) for f in frame_sizes for n in native_sizes)


class WindowMixin:
    """Window discovery, adoption, activation, and metadata."""

    # Outside the mutable attachment snapshot: a failed selection, a temporary
    # visit and a cache refresh cannot undo a possible external close. Each
    # entry is one ``CloseRecord`` (``pending_close.py``) keyed by its own
    # unguessable ``record_id``: the wire recipient, the selection the attempt
    # was made from, and the record's own passive destruction watch.
    _pending_native_closes: Optional[Dict[str, CloseRecord]] = None

    # ── Launch / window management ───────────────────────────────────

    def launch(
        self,
        exe: str,
        wait: float = 3.0,
        env: Optional[Dict[str, str]] = None,
        arguments: Optional[Sequence[str]] = None,
    ) -> int:
        """Launch the target application.

        Injects ``AVALONIA_ACCESSIBILITY=1`` so Avalonia (and other
        toolkits that honour the flag) expose their AT-SPI tree without
        requiring a global D-Bus accessibility service.

        When ``arguments`` is provided (the structured launch path), argv is
        constructed directly as ``[exe, *arguments]`` with no shell splitting.
        When omitted, ``exe`` is shell-split for legacy compatibility.
        """
        launch_env = {**os.environ, "AVALONIA_ACCESSIBILITY": "1", **(env or {})}
        try:
            prelaunch = self.list_desktop_windows()
        except AccessibilityInventoryError as exc:
            # Window ids are the X server's own; the unread registry names
            # no id that belongs in this set.
            prelaunch = exc.windows
        except Exception:
            prelaunch = []
        self._prelaunch_window_ids = {
            int(window["window_id"])
            for window in prelaunch
            if window.get("window_id") is not None
        }

        if arguments is not None:
            argv = [exe, *(str(a) for a in arguments)]
        else:
            argv = shlex.split(exe)

        # Process creation is the requested mutation of a launch and it
        # changes the host, so - as on Windows (owned_process.py,
        # CreateProcessW) - it is marked at invocation. Unmarked, a launch
        # cancelled or raised after spawning read `dispatched: false`,
        # `retry_safe: true` over a process that may exist. The material
        # binds what will be executed: the program and its arguments,
        # compared verbatim against the admitted request.
        permit = _authority.require_effect(
            _authority.PROCESS_LAUNCH, detail="subprocess.Popen",
            material={"exe": exe,
                      "arguments": list(arguments) if arguments is not None else []},
        )
        mark()
        # The ONE clean "no program ran" result has to be
        # established here, before the boundary, from the environment the
        # child would actually use - never inferred afterwards from an
        # exception's class. ``Popen`` raising ``OSError`` proves nothing:
        # fork, exec and the parent-side bookkeeping are one composite call,
        # so an ``OSError`` from any stage is the same class - and CPython
        # closes the errpipe in a ``finally`` that runs after the child
        # already exists. The old ``except OSError`` branch therefore
        # recorded ``not_applied`` under the cause "exec failed: no program
        # ran" over children that demonstrably ran, and left the operation
        # open for a second launch. Resolution is checked against
        # the child's own PATH; with no PATH to check against the sink proves
        # nothing and declines to guess, leaving the spawn to the lifecycle.
        path = launch_env.get("PATH")
        if path is not None and (not argv or shutil.which(argv[0], path=path) is None):
            record_effect("not_applied")
            permit.withheld("executable not resolvable: no program ran")
            raise FileNotFoundError(
                2, "No such file or directory", argv[0] if argv else exe)
        # From here the boundary is crossed and the lifecycle alone decides
        # the outcome - whatever raises, and whatever its class. Any
        # exception leaving this block finalizes the still-open permit
        # ``may_have_applied`` and latches the operation before control
        # reaches a caller able to launch again. The OS's own diagnosis still
        # reaches the caller on the exception; it is simply no longer
        # promoted into an authority fact this sink cannot prove.
        with _authority.invocation(permit):
            proc = subprocess.Popen(
                argv,
                shell=False,
                env=launch_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            permit.applied()
        self._proc = proc
        self._launch_pid = proc.pid
        self._pid = proc.pid
        self._launch_argv = list(argv)
        self._pid_provenance = {
            **(getattr(self, "_pid_provenance", {}) or {}),
            "launch_pid": "subprocess.Popen",
            "launch_argv": " ".join(argv),
        }
        # Poll for a window owned by the launched process tree within
        # the wait budget instead of sleeping the full budget. Cold
        # Avalonia starts take ~30s on slow hosts;
        # a fixed sleep either wastes time when warm or misses the
        # window when cold. Wrappers (``dotnet run``) spawn the real
        # app as a descendant, hence the process-tree ownership check.
        deadline = time.monotonic() + max(0.0, float(wait))
        while True:
            try:
                try:
                    listed = self.list_desktop_windows()
                except AccessibilityInventoryError as exc:
                    # An X11 window of the launch is still found, and so
                    # is a native one whose application was read; one
                    # that was not waits for a read that reaches it.
                    listed = exc.windows
                for window in listed:
                    wid = window.get("window_id")
                    if (
                        wid is None
                        and window.get("source") == "atspi"
                        and window.get("pid") is not None
                        and self._pid_owns_window(int(window["pid"]), proc.pid)
                    ):
                        return proc.pid
                    if wid is None:
                        continue
                    if self._pid_owns_window(int(wid)):
                        # The X11 window is up. Avalonia has a second
                        # window-tree phase before the AT-SPI tree is
                        # populated; ``_wait_for_atspi_ready`` polls
                        # for the AppStateNode sentinel (or a stable,
                        # non-trivial peer count) so the caller does
                        # not get back a half-loaded tree. The
                        # cold-start budget is layered on top of the
                        # X11-window wait so warm starts are
                        # unaffected.
                        self._wait_for_atspi_ready()
                        return proc.pid
            except Exception:
                pass
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.5, remaining))
        return proc.pid

    def _wait_for_atspi_ready(self) -> None:
        """Wait for the AT-SPI tree to populate after a cold launch.

        The X11 window appearing is not proof the app is interactive:
        Avalonia exposes its tree on a second phase that can take ~30s
        cold. Without this wait, ``launch()`` returns with a half-loaded
        tree and the first ``resolve_query`` of the next ``observe()``
        returns ``no_match`` for every name.

        Honors ``VTCU_COLD_START_BUDGET`` (default 60s). On exhaustion,
        logs a warning and returns — the launch is not failed, because
        some scenarios legitimately drive trees that never expose an
        AppStateNode (e.g. the no-setup launch scenarios that pass
        today). The campaign runner will surface the actual cause via
        the post-Step-1 diagnostic instead of the placeholder.
        """
        budget_env = os.environ.get("VTCU_COLD_START_BUDGET")
        try:
            budget = float(budget_env) if budget_env else 60.0
        except ValueError:
            budget = 60.0
        if budget <= 0:
            return
        deadline = time.monotonic() + budget
        # Settle threshold: require the peer count to be stable across
        # 2 polls ≥ 1s apart, OR an AppStateNode to appear (whichever
        # comes first). 100 peers is the same threshold the launch
        # recipe uses (BRIDGE_SETTLE_MIN_PEERS).
        last_count = -1
        stable_polls = 0
        poll_interval = 1.0
        while time.monotonic() < deadline:
            entries = self._walk_tree_entries()
            count = len(entries)
            app_state_seen = any(
                rec_name.startswith('{"view":')
                for _, _, rec_name, _ in entries
            )
            if app_state_seen:
                return
            if count >= 100 and count == last_count:
                stable_polls += 1
                if stable_polls >= 2:
                    return
            else:
                stable_polls = 0
            last_count = count
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
        # Budget exhausted. The launch still succeeds — warm starts
        # and no-AppStateNode scenarios are unaffected. The cold-start
        # warning is informational; the campaign runner's diagnostic
        # will name the real cause.
        import logging
        logging.getLogger(__name__).warning(
            "VTCU_COLD_START_BUDGET (%.1fs) exhausted without AppStateNode "
            "or stable peer count; the first resolve_query may no_match",
            budget,
        )

    @property
    def window_id(self) -> Optional[str]:
        """The native X11 window ID if find_window() succeeded."""
        wid = getattr(self, "_window_id", None)
        return str(wid) if wid else None

    def _window_pid(self, wid: int) -> Optional[int]:
        """Owning pid of an X11 window, or None when unresolvable."""
        try:
            out = _helpers._xdotool("getwindowpid", str(wid))
            return int(out) if out.strip().isdigit() else None
        except Exception:
            return None

    def _pid_owns_window(
        self, window_pid: int, target_pid: Optional[int] = None
    ) -> bool:
        """True when the window's process is our launched process or its child.

        Launchers that ``exec`` keep the launched pid; wrappers spawn the app
        as a descendant, so walk the /proc parent chain (bounded) instead of
        requiring exact equality.
        """
        root_pid = self._pid if target_pid is None else target_pid
        if root_pid is None:
            return False
        return _helpers._pid_relation(window_pid, root_pid) in {
            "same",
            "descendant",
        }

    def _window_map_state(self, wid: int) -> str:
        """xwininfo map state (``IsViewable``/``IsUnMapped``), "" on failure."""
        try:
            out = _helpers._xwininfo("-id", str(wid))
            m = re.search(r"Map State:\s*(\w+)", out)
            return m.group(1) if m else ""
        except Exception:
            return ""

    def _select_title_window(
        self,
        wids: List[int],
        *,
        target_pid: Optional[int] = None,
        foreign: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[int]:
        """Pick among title-matching windows, refusing foreign processes.

        A leaked instance from a previous run can hold a window with the same
        title; adopting it would attach the session to an app without the
        scenario environment. With a launched pid, only windows owned by that
        process tree are eligible and refused windows are recorded on
        ``_foreign_title_matches`` for diagnostics. Without a launched pid
        (pure attach), the first valid window wins as before.
        """
        valid: List[int] = []
        for wid in wids:
            try:
                _helpers._xdotool("getwindowname", str(wid))
                valid.append(wid)
            except Exception:
                continue
        if not valid:
            return None
        # Qt utility windows (selection owner, 1x1 helpers) share the app
        # title and are unmapped; the real top-level is IsViewable. Prefer
        # viewable candidates, keeping unmapped ones (e.g. minimized
        # windows under a real WM) as fallbacks.
        viewable = [w for w in valid if self._window_map_state(w) == "IsViewable"]
        ordered = viewable + [w for w in valid if w not in viewable]
        owner_pid = self._pid if target_pid is None else target_pid
        if owner_pid is None:
            eligible = viewable or ordered
            if len(eligible) == 1:
                return eligible[0]
            self._ambiguous_title_matches = [
                {
                    "window_id": wid,
                    "pid": self._window_pid(wid),
                    "relation": "unscoped",
                }
                for wid in eligible
            ]
            return None
        unknown: List[Dict[str, Any]] = []
        rejected: List[Dict[str, Any]] = []
        prelaunch = set(getattr(self, "_prelaunch_window_ids", set()) or set())
        matched_owned: List[int] = []
        for wid in ordered:
            wpid = self._window_pid(wid)
            relation = (
                _helpers._pid_relation(wpid, owner_pid)
                if wpid is not None
                else "unknown"
            )
            if relation in {"same", "descendant"}:
                matched_owned.append(wid)
                continue
            record = {
                "window_id": wid,
                "pid": wpid,
                "relation": relation,
            }
            if wid in prelaunch or relation == "different":
                if wid in prelaunch:
                    record["reason"] = "preexisting_before_launch"
                rejected.append(record)
            else:
                unknown.append(record)
        if matched_owned:
            viewable_owned = [w for w in matched_owned if w in viewable]
            eligible_owned = viewable_owned or matched_owned
            if len(eligible_owned) == 1:
                if foreign is not None:
                    foreign.extend(
                        {
                            key: item[key]
                            for key in ("window_id", "pid", "reason")
                            if key in item
                        }
                        for item in rejected + unknown
                    )
                return eligible_owned[0]
            self._ambiguous_title_matches = [
                {
                    "window_id": wid,
                    "pid": self._window_pid(wid),
                    "relation": _helpers._pid_relation(self._window_pid(wid), owner_pid),
                }
                for wid in eligible_owned
            ]
            return None
        self._unknown_title_matches = unknown
        if foreign is not None:
            foreign.extend(
                {
                    key: item[key]
                    for key in ("window_id", "pid", "reason")
                    if key in item
                }
                for item in rejected
            )
        return None

    def _snapshot_binding(self) -> Dict[str, Any]:
        """Capture transactional snapshot of session-usable binding state."""
        return {
            "_window_id": getattr(self, "_window_id", None),
            "_pid": getattr(self, "_pid", None),
            "_agent_pid": getattr(self, "_agent_pid", None),
            "_native_window_pid": getattr(self, "_native_window_pid", None),
            "_atspi_pid": getattr(self, "_atspi_pid", None),
            "_atspi_app_name": getattr(self, "_atspi_app_name", ""),
            "_atspi_window_title": getattr(self, "_atspi_window_title", ""),
            "_atspi_root": getattr(self, "_atspi_root", None),
            "_atspi_path": getattr(self, "_atspi_path", None),
            "_atspi_frame_address": getattr(self, "_atspi_frame_address", None),
            "_atspi_role": getattr(self, "_atspi_role", None),
            "_atspi_focused": getattr(self, "_atspi_focused", False),
            "_pid_provenance": dict(getattr(self, "_pid_provenance", {}) or {}),
            "_identity_warnings": list(getattr(self, "_identity_warnings", []) or []),
            "_pid_relations": dict(getattr(self, "_pid_relations", {}) or {}),
            "_find_title_re": getattr(self, "_find_title_re", ""),
            "_app_accessible": getattr(self, "_app_accessible", None),
            "_app_accessibles": getattr(self, "_app_accessibles", None),
            "_walk_cache": getattr(self, "_walk_cache", None),
            "_scene_tree_cache": dict(getattr(self, "_scene_tree_cache", {}) or {}),
        }

    def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
        """Restore transactional snapshot of session-usable binding state."""
        for key, val in snapshot.items():
            setattr(self, key, val)

    def _adopt_window(self, wid: int) -> None:
        """Record the window id and adopt its owning PID for AT-SPI lookups.

        When attaching to an already-running app by title, ``_pid`` is never
        set by ``launch()`` — but every AT-SPI path (``_get_root``,
        ``discover_tree``) keys off it. Resolve it from the window itself.
        Qt windows may carry no ``_NET_WM_PID``; fall back to matching the
        window title against AT-SPI registrations (via the worker, so GI
        stays out of this process).
        """
        self._window_id = wid
        self._atspi_window_title = ""
        self._atspi_app_name = ""
        self._atspi_root = None
        self._atspi_path = None
        self._atspi_frame_address = None
        self._atspi_role = ""
        self._atspi_focused = False
        self._event_stream_poll_only_reason = ""
        self._atspi_pid = None
        self._atspi_identity_candidates = []
        self._identity_warnings = []
        self._pid_relations = {}
        window_pid: Optional[int] = None
        try:
            pid_out = _helpers._xdotool("getwindowpid", str(wid))
            if pid_out.isdigit():
                window_pid = int(pid_out)
        except Exception:
            pass
        self._native_window_pid = window_pid
        self._pid_provenance = {
            **(getattr(self, "_pid_provenance", {}) or {}),
            "window_pid": "X11 _NET_WM_PID via xdotool",
        }
        try:
            title = _helpers._xdotool("getwindowname", str(wid)).strip()
        except Exception:
            title = ""
        self._reconcile_atspi_identity(title=title, window_pid=window_pid)
        self._pid = (
            getattr(self, "_atspi_pid", None)
            or window_pid
            or getattr(self, "_agent_pid", None)
            or getattr(self, "_launch_pid", None)
        )

    def _atspi_apps_with_frame_geometry(self, pid: Any) -> List[Dict[str, Any]]:
        """The registry read, with each top level of ``pid`` carrying its
        AT-SPI ``extents``. A read that cannot provide them (no worker) gives
        frames without geometry, which the correspondence rule refuses."""
        client = getattr(self, "_a11y_client", None)
        if client is not None and client.alive:
            return list(client.list_apps(extents_pid=int(pid)))
        return self._available_atspi_apps()

    def _coordinate_pointer_gap(self) -> Optional[str]:
        """Why an xdotool pointer click cannot be shown to land here, or ``None``.

        WSLg's shared XWayland measures its clients' pids in another pid
        namespace (the same fact ``native_attribution_unavailable`` rests
        on), and there pointer input injected through XTest is not
        delivered to the window under it. A server that cannot measure pids
        at all, or that cannot be reached, says nothing either way and
        refuses nothing. The display does not change under a backend, so
        the answer is read once.
        """
        if "_coordinate_pointer_gap_read" in self.__dict__:
            return self._coordinate_pointer_gap_read
        gap: Optional[str] = None
        try:
            with x11_native.connect() as x:
                pids = x.client_pids()
                if pids and not x.pids_comparable(pids):
                    gap = "shared_xwayland"
        except x11_native.X11Unavailable:
            gap = None
        self._coordinate_pointer_gap_read = gap
        return gap

    def current_window_ownership(self) -> Dict[str, Any]:
        """Say whether the bound window's AT-SPI frame is known exactly.

        An X11 ``window_id`` binding selects an AT-SPI *application*, and
        the scene walks every top level of it. On GTK4/XWayland sibling
        frames report identical origin-anchored extents and carry no
        native-window link, so when one application shows more than one
        independent frame nothing but a title could say which is the bound
        one - and a title is not identity. Exact means: an AT-SPI root and
        path were bound, or the bound window still exists and its application
        has at most one independent frame (a titled, non-modal
        ``window``-role top level; dialogs, choosers, alerts and unnamed popup
        windows are not independent). Under an exact X11 binding that one
        frame must also correspond to the bound window
        (:meth:`_exact_native_ownership`). A dialog is not a frame, but its
        controls are in the same walk: an X11 binding stays exact only while
        its process shows no dialog the attachment does not own
        (:meth:`_unassociated_dialogs`).
        """
        exact_anchor = getattr(self, "_exact_native_anchor", None)
        if (
            getattr(self, "_atspi_root", None) is not None
            and getattr(self, "_atspi_path", None) is not None
        ):
            # A pinned frame is an AT-SPI identity, not a correspondence to
            # an X11 anchor. This includes a paired binding - the frame the
            # agent chose, pinned beside a bound native window: the walk is
            # scoped to exactly that frame, while the native half keeps its
            # own exact-binding gate for native effects. The pairing itself
            # is the agent's choice from the addresses the tool published
            # and is published as unproven (the attach receipt says so);
            # the correspondence rule below would only re-litigate a claim
            # the contract never made.
            return {"exact": True, "basis": "atspi_frame"}
        pid = getattr(self, "_atspi_pid", None)
        if not getattr(self, "_window_id", None) or pid is None:
            return {"exact": True, "basis": "no_accessibility_application"}
        if exact_anchor is not None:
            return self._unless_unassociated_dialog(
                self._exact_native_ownership(int(exact_anchor), pid), pid
            )
        try:
            absent = self.native_window_liveness(self._window_id) == "absent"
        except Exception:
            absent = False
        if absent:
            # Counting frames says something about the bound window only
            # while it exists. The X server answered that it is gone, so the
            # frames its application still shows - a surviving sibling's -
            # belong to other windows, never to it (inconclusive is not gone).
            return {"exact": False, "reason": "bound_window_absent", "window_id": self._window_id}
        try:
            apps = self._available_atspi_apps()
        except Exception:
            return {"exact": False, "reason": "accessibility_registry_unavailable"}
        if _application_unread(apps, pid):
            # Listed but unanswered: its frames were not read, so "at most
            # one" would be a guess about an unread application.
            return {"exact": False, "reason": "accessibility_application_unresponsive"}
        frames = _independent_frames(apps, pid)
        if frames is None:
            # A read that does not list the bound application says nothing
            # about its frames; zero counted frames is not one frame.
            return {"exact": False, "reason": "accessibility_application_unlisted"}
        if len(frames) <= 1:
            return self._unless_unassociated_dialog(
                {"exact": True, "basis": "single_independent_frame"}, pid
            )
        return {
            "exact": False,
            "reason": "window_ownership_ambiguous",
            "independent_frames": len(frames),
        }

    def _unless_unassociated_dialog(self, verdict: Dict[str, Any], pid: Any) -> Dict[str, Any]:
        """An exact verdict stands only while no unowned dialog shares the walk.

        An unowned modal is not associated with the attachment, and the
        shared process does not authorize input to
        it. The scene of an X11 binding is the whole application, with no
        per-control window identity, so while such a dialog is shown its
        controls would read - and resolve - as the bound window's own.
        """
        if verdict.get("exact") is not True:
            return verdict
        dialogs = self._unassociated_dialogs(pid)
        if dialogs is None:
            return {
                "exact": False,
                "reason": "native_windows_unread",
                "detail": "the process's native windows could not be listed, so a "
                          "dialog the attachment does not own cannot be ruled out",
            }
        if dialogs:
            return {"exact": False, "reason": "unassociated_dialog", "dialogs": dialogs}
        return verdict

    def _unassociated_dialogs(self, pid: Any) -> Optional[List[Dict[str, Any]]]:
        """Shown dialogs of the bound window's process the attachment does not own.

        A window is the attachment's when it is the surface, the exact anchor
        or one of their owners, or when its ``WM_TRANSIENT_FOR`` chain reaches
        one of them. A modal (``_NET_WM_STATE_MODAL``) or dialog-typed window
        outside that set names no owner the attachment has: focus, modality
        and the shared process are not a link. Only a mapped one counts - an
        unmapped dialog shows nothing to act on. The process's windows are
        listed the way ``list_windows`` lists them, by the bound window's own
        ``_NET_WM_PID`` (``pid``, the accessibility application's, otherwise);
        a listing that misses the bound window does not describe its process,
        and like an unlistable one answers ``None``.
        """

        def xid(value: Any) -> Optional[int]:
            try:
                return int(str(value), 0)
            except (TypeError, ValueError):
                return None

        bound = xid(getattr(self, "_exact_native_anchor", None)) or xid(getattr(self, "_window_id", None))
        native_pid = getattr(self, "_native_window_pid", None) or pid
        facts = self._process_window_facts(native_pid)
        if facts is None or bound not in facts:
            return None
        attachment: set = set()
        for start in (getattr(self, "_window_id", None), getattr(self, "_exact_native_anchor", None)):
            current = xid(start)
            for _ in range(_LINEAGE_HOPS):
                if current is None or current in attachment:
                    break
                attachment.add(current)
                current = xid((facts.get(current) or {}).get("transient_for"))
        found: List[Dict[str, Any]] = []
        for window, row in sorted(facts.items()):
            if window in attachment:
                continue
            if not (row.get("modal") or row.get("window_type") == "dialog"):
                continue
            linked = False
            owner = xid(row.get("transient_for"))
            for _ in range(_LINEAGE_HOPS):
                if owner is None:
                    break
                if owner in attachment:
                    linked = True
                    break
                owner = xid((facts.get(owner) or {}).get("transient_for"))
            if linked or self._window_map_state(window) != "IsViewable":
                continue
            try:
                title = _helpers._xdotool("getwindowname", str(window))
            except Exception:
                title = ""
            found.append({"window_id": window, "title": title})
        return found

    def _process_window_facts(self, pid: Any) -> Optional[Dict[int, Dict[str, Any]]]:
        """Every native window publishing ``pid`` with its xprop facts; ``None`` unlisted."""
        if pid is None:
            return None
        try:
            listed = _helpers._xdotool("search", "--pid", str(pid))
        except Exception:
            return None
        facts: Dict[int, Dict[str, Any]] = {}
        for token in listed.split():
            try:
                window = int(token, 0)
            except ValueError:
                return None
            facts[window] = self._window_xprops(window)
        return facts

    def _exact_native_ownership(self, anchor: int, pid: Any) -> Dict[str, Any]:
        """Ownership under an exact X11 binding, read without a gap.

        Every fact the verdict rests on - A's, every inventory window's and
        the accessibility registry's - is read inside one X11 change watch
        (the root's substructure plus each window, selected before it is
        read). A read during which any of them changed, or a window
        appeared, is discarded and repeated, at most
        ``_CORRESPONDENCE_ATTEMPTS`` times, so the verdict always describes
        one consistent state rather than facts taken at different instants.
        """
        changed: List[Dict[str, int]] = []
        for _attempt in range(_CORRESPONDENCE_ATTEMPTS):
            try:
                with x11_native.connect() as x:
                    tracked: set = set()
                    verdict = self._exact_native_correspondence(anchor, pid, x, tracked)
                    changed = x.changes(tracked)
            except x11_native.X11Unavailable:
                return _correspondence_gap(anchor, "the X server's window facts are unreadable")
            if not changed:
                return verdict
        return _correspondence_gap(
            anchor,
            "the native windows changed during every correspondence read",
            changes=changed[:8],
        )

    def _exact_native_correspondence(
        self, anchor: int, pid: Any, x: Any, tracked: set
    ) -> Dict[str, Any]:
        """Gate-1: may the application's one AT-SPI frame be attributed to A?

        This stack has no X11<->AT-SPI identity link, and no native fact can
        show that a window is unable to own an accessibility frame: a
        toolkit keeps a frame alive and actionable while its window is
        unmapped, shrunk, retitled or stripped of every marker. Titles and
        ``_NET_WM_PID`` are properties any client writes, and the frame's
        size is in the toolkit's own pixels, not the window's. So:

        * Process identity comes from the X server: X-Resource client pids
          measured by the server, in this process's pid namespace, must
          attribute A's creating client to the accessibility application
          (whose pid the accessibility bus measured). Where the server's
          pids are not comparable - WSLg's shared XWayland reports another
          namespace's pids - no window of that display can be tied to any
          process, and the binding refuses ``native_attribution_unavailable``
          instead of reading client-written metadata as ownership.
        * Window identity inside that process has no link either, so the
          frame is attributed to A only when A is the ONLY window of the
          process that could have drawn it. "Could have drawn it" is decided
          by facts the frame's real window cannot fail under any scale or
          property write: an InputOutput window whose own size (or that size
          less its CSD margins, plus its manager frame, or its manager
          frame's size) renders the frame's AT-SPI size at some admitted
          scale (:data:`_MIN_SCALE` up, fractional, unbounded), or that
          carries the frame's title. Every InputOutput window of the
          process's inventory - any map state, title, size or markers - is
          tested; only the immutable InputOnly class exempts a window.
          A difference between AT-SPI and X11 geometry therefore never
          removes a candidate: a toolkit scale makes the frame's own window
          a candidate at that scale, beside any decoy at another.
        * A itself must be mapped, InputOutput, a toolkit toplevel publishing
          the application's pid, titled like the frame, and able to have
          drawn it.

        ``tracked`` collects every window read, for the caller's change
        watch. Anything unreadable keeps the correspondence unproven.
        """

        def gap(reason: str, **facts: Any) -> Dict[str, Any]:
            return _correspondence_gap(anchor, reason, **facts)

        if not (x.watch(x.root, substructure=True) and x.watch(anchor)):
            return gap("the exactly bound window is not readable")
        tracked.add(anchor)
        client_pids = x.client_pids()
        if not x.pids_comparable(client_pids):
            return {
                "exact": False,
                "reason": "native_attribution_unavailable",
                "detail": (
                    "this display's X server does not attribute its clients to processes in "
                    "this pid namespace (WSLg's shared XWayland measures pids in its own), so "
                    "no native window can be tied to the accessibility application; a "
                    "client-written title, _NET_WM_PID or size is not that identity"
                ),
                "anchor": anchor,
            }
        if not self._window_override_state(anchor).get("viewable"):
            return gap("the exactly bound window is not mapped")
        window_pid = self._window_xprops(anchor).get("pid")
        if window_pid is None:
            return gap("the exactly bound window publishes no _NET_WM_PID")
        try:
            if int(pid) != int(window_pid):
                return gap("the accessibility application is another process",
                           window_pid=window_pid, atspi_pid=pid)
            pid = int(pid)
        except (TypeError, ValueError):
            return gap("the accessibility application pid is unreadable")
        if self._toolkit_toplevel(anchor) is not True:
            return gap("the exactly bound window is not a readable toolkit toplevel")
        if client_pids.get(x.client_of(anchor)) != pid:
            return gap("the X server attributes the exactly bound window to another process",
                       window_client_pid=client_pids.get(x.client_of(anchor)))
        # The inventory is fixed and watched BEFORE the frame is read, so a
        # change to any of it after this point voids the whole read.
        try:
            listed = _helpers._xdotool("search", "--pid", str(pid))
        except Exception:
            return gap("the process's native windows could not be listed")
        claimants: List[int] = []
        for token in listed.split():
            try:
                claimants.append(int(token, 0))
            except ValueError:
                return gap("the process's native windows could not be parsed")
        everything = x.tree()
        if everything is None:
            return gap("the display's window tree could not be read")
        clients = {x.client_of(window) for window in claimants}
        clients |= {base for base, owner in client_pids.items() if owner == pid}
        inventory = sorted(
            (set(claimants) | {w for w in everything if x.client_of(w) in clients}) - {anchor}
        )
        for window in inventory:
            if not x.watch(window):
                return gap("a native window of the process could not be read", window=window)
            tracked.add(window)
        try:
            apps = self._atspi_apps_with_frame_geometry(pid)
        except Exception:
            return {"exact": False, "reason": "accessibility_registry_unavailable"}
        if _application_unread(apps, pid):
            return {"exact": False, "reason": "accessibility_application_unresponsive"}
        frames = _independent_frames(apps, pid)
        if frames is None:
            return {"exact": False, "reason": "accessibility_application_unlisted"}
        if len(frames) > 1:
            return {"exact": False, "reason": "window_ownership_ambiguous",
                    "independent_frames": len(frames)}
        if len(frames) != 1:
            return gap("the application exposes no single independent frame",
                       independent_frames=len(frames))
        frame_title = str(frames[0].get("title") or "").strip()
        frame_sizes = _frame_sizes(frames[0])
        if frame_sizes is None:
            return gap("the accessibility frame's size could not be read")
        anchor_facts = x.attributes(anchor)
        anchor_title = x.title(anchor)
        anchor_sizes = None if anchor_facts is None else _native_sizes(x, anchor, anchor_facts)
        if anchor_title is None or anchor_sizes is None:
            return gap("the exactly bound window's title or geometry could not be read")
        if anchor_facts.input_only:
            # The class every other candidate is exempted by cannot hold
            # the frame here either.
            return gap("the exactly bound window is InputOnly and draws no frame")
        if anchor_title.strip() != frame_title:
            return gap("the accessibility frame's title is not the exactly bound window's title",
                       frame_title=frame_title, window_title=anchor_title)
        if not _could_draw(frame_sizes, anchor_sizes):
            return gap("the exactly bound window's geometry cannot draw the accessibility "
                       "frame at any admitted scale",
                       frame_sizes=[list(s) for s in frame_sizes],
                       window_sizes=[list(s) for s in anchor_sizes])
        others: List[int] = []
        for window in inventory:
            facts = x.attributes(window)
            if facts is None:
                return gap("a native window of the process could not be read", window=window)
            if facts.input_only:
                continue
            title = x.title(window)
            sizes = _native_sizes(x, window, facts)
            if title is None or sizes is None:
                return gap("a native window of the process could not be read", window=window)
            if title.strip() == frame_title or _could_draw(frame_sizes, sizes):
                others.append(window)
        if others:
            return gap(
                "another native window of the process could also have drawn the "
                "accessibility frame (its title, or its geometry at some admitted scale), "
                "so the frame is not uniquely the bound window's",
                other_windows=others,
            )
        return {"exact": True, "basis": "corresponding_native_frame"}

    @staticmethod
    def _toolkit_toplevel(window_id: Any) -> Optional[bool]:
        """Does the window publish ``WM_STATE`` or ``_NET_WM_WINDOW_TYPE``?

        Toolkit toplevels keep ``_NET_WM_WINDOW_TYPE`` (and a ``Withdrawn``
        ``WM_STATE``) while hidden; a GTK client-leader window carries
        neither. ``None`` when unreadable.
        """
        try:
            output = _helpers._xprop("-id", str(window_id), "WM_STATE", "_NET_WM_WINDOW_TYPE")
        except Exception:
            return None
        lines = [line for line in output.splitlines() if line.strip()]
        if not lines:
            return None
        return any(
            line.startswith("WM_STATE(") or line.startswith("_NET_WM_WINDOW_TYPE(")
            for line in lines
        )

    def _available_atspi_apps(self) -> List[Dict[str, Any]]:
        """AT-SPI application registrations, without importing GI here.

        A read that fails raises :class:`AccessibilityInventoryError`; it is
        never an empty list. "The desktop registers no application" and
        "this read did not happen" are different facts, and every caller
        reasons about absence: a listing that reads ``[]`` after the worker
        refused a registry that would not settle omits a registered native
        window from an ordinary-looking inventory, and a
        reconciliation that reads ``[]`` after a wedged worker concludes no
        window opened while the dialog is plainly listed one call later
        (a GTK3 chooser enumerating 153 files).
        Each caller decides what an unread registry means for it.

        A read that succeeds may still list applications it did not read:
        the worker marks a member that stopped answering, or that the
        read's budget never reached, with ``read`` other than ``complete``
        and no top levels. Those rows are returned as the
        worker gave them. A caller that concludes anything from the frames
        it sees - an inventory, uniqueness, absence - asks
        :meth:`AccessibilityInventoryError.for_unread` about the members it
        depends on first.
        """
        client = getattr(self, "_a11y_client", None)
        try:
            if client is not None and client.alive:
                return list(client.list_apps())
            if not getattr(self, "_atspi", False):
                return []
            apps: List[Dict[str, Any]] = []
            desktop = _helpers.Atspi.get_desktop(0)
            # Objects from one stable sweep, never positions re-resolved
            # while applications are being asked.
            for app in _helpers._registry_applications(desktop):
                windows = []
                for child_index in range(app.get_child_count()):
                    try:
                        child = app.get_child_at_index(child_index)
                        if child is not None:
                            windows.append(child.get_name() or "")
                    except Exception:
                        continue
                apps.append(
                    {
                        "name": app.get_name() or "",
                        "pid": app.get_process_id(),
                        "windows": windows,
                    }
                )
            return apps
        except Exception as exc:
            raise AccessibilityInventoryError(
                "the accessibility registry could not be read: "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    def _refresh_provisional_atspi_identity(self) -> None:
        """Retry a provisional X11→AT-SPI mapping once the registry is live."""
        provenance = getattr(self, "_pid_provenance", {}) or {}
        if provenance.get("atspi_pid") != "provisional X11 window PID":
            return
        client = getattr(self, "_a11y_client", None)
        if not (
            (client is not None and client.alive)
            or getattr(self, "_atspi", False)
        ):
            return
        window_id = getattr(self, "_window_id", None)
        if window_id is None:
            return
        try:
            title = _helpers._xdotool(
                "getwindowname", str(window_id)
            ).strip()
        except Exception:
            title = ""
        self._reconcile_atspi_identity(
            title=title,
            window_pid=getattr(self, "_native_window_pid", None),
        )

    def _reconcile_atspi_identity(
        self, *, title: str, window_pid: Optional[int]
    ) -> None:
        """Select an AT-SPI registration without cross-namespace PID equality.

        Exact PID agreement is useful evidence when available.  A unique
        top-level window-title match is authoritative when the numeric PIDs
        differ, which is the expected sandbox namespace case.
        """
        try:
            apps = self._available_atspi_apps()
            unread = None
        except AccessibilityInventoryError as exc:
            # Not "no registration": nothing was read. The mapping stays
            # provisional (retried by _refresh_provisional_atspi_identity)
            # and says why.
            apps = []
            unread = str(exc)
        chosen, candidates, source = _helpers._select_atspi_identity(
            apps,
            title=title,
            window_pid=window_pid,
        )
        incomplete = AccessibilityInventoryError.for_unread(apps)
        if incomplete is not None and chosen is None and not candidates:
            # Listed applications were not read, so neither a title nor the
            # absence of a registration settles which one this window is.
            unread = str(incomplete)
        warnings = list(getattr(self, "_identity_warnings", []) or [])
        relations = dict(getattr(self, "_pid_relations", {}) or {})
        if chosen is not None:
            atspi_pid = chosen.get("pid")
            self._atspi_pid = int(atspi_pid) if atspi_pid else None
            self._atspi_app_name = str(chosen.get("name") or "")
            self._atspi_identity_candidates = []
            self._pid_provenance = {
                **(getattr(self, "_pid_provenance", {}) or {}),
                "atspi_pid": source,
            }
            if window_pid is not None and self._atspi_pid is not None:
                relation = _helpers._pid_relation(
                    self._atspi_pid, window_pid
                )
                if relation == "unknown" and self._atspi_pid != window_pid:
                    relation = "namespace_mismatch_reconciled_by_title"
                    warnings.append(
                        "X11 and AT-SPI report different PIDs; the unique "
                        "top-level window title reconciled the sandbox identity"
                    )
                elif relation == "different":
                    relation = "different_reconciled_by_unique_title"
                    warnings.append(
                        "X11 and AT-SPI identify different processes; the "
                        "unique top-level title selected the accessibility "
                        "registration"
                    )
                relations["window_pid_to_atspi_pid"] = relation
        elif candidates:
            self._atspi_pid = None
            self._atspi_identity_candidates = [
                {
                    "pid": app.get("pid"),
                    "name": app.get("name"),
                    "windows": app.get("windows") or [],
                }
                for app in candidates
            ]
            warnings.append(
                "AT-SPI identity is ambiguous; accessibility is disabled "
                "until the target window can be reconciled uniquely"
            )
        else:
            # Preserve compatibility for ordinary same-namespace toolkits
            # whose registration is not yet visible. A later attach/observe
            # can replace this provisional value from list_apps().
            self._atspi_pid = window_pid
            self._atspi_identity_candidates = []
            if window_pid is not None:
                self._pid_provenance = {
                    **(getattr(self, "_pid_provenance", {}) or {}),
                    "atspi_pid": "provisional X11 window PID",
                }
        self._identity_warnings = list(dict.fromkeys(warnings))
        self._pid_relations = relations
        if unread is not None:
            self._identity_warnings = list(dict.fromkeys([
                *self._identity_warnings,
                (
                    "the accessibility registry was not read completely"
                    if incomplete is not None
                    else "the accessibility registry could not be read"
                )
                + f", so the AT-SPI identity of this window is provisional ({unread})",
            ]))

    # ── Window identity (resolve / activate / find) ──────────────────

    def _build_window_ref(self, wid: int, source: str = "ewmh") -> WindowRef:
        """Construct a :class:`WindowRef` from an X11 window id.

        Reads title, geometry, and X11 properties.  Never raises — missing
        metadata degrades to empty/None fields.
        """
        title = ""
        try:
            title = _helpers._xdotool("getwindowname", str(wid)) or ""
        except Exception:
            pass

        pid: Optional[int] = None
        try:
            pid_out = _helpers._xdotool("getwindowpid", str(wid))
            if pid_out.strip().isdigit():
                pid = int(pid_out)
        except Exception:
            pass

        bbox: Optional[Dict[str, int]] = None
        try:
            geo = _helpers._xwininfo_geometry(str(wid))
            if geo is not None:
                bbox = {
                    "left": geo.get("x", 0),
                    "top": geo.get("y", 0),
                    "width": geo.get("width", 0),
                    "height": geo.get("height", 0),
                }
        except Exception:
            pass

        xprops = self._window_xprops(wid)
        owner = xprops.get("transient_for")

        focused = False
        try:
            focused = _helpers._xdotool("getactivewindow") == str(wid)
        except Exception:
            pass

        return WindowRef(
            platform="x11",
            native_id=str(wid),
            generation=getattr(self, "window_generation", 0),
            pid=pid,
            title=title,
            bbox=bbox,
            owner=str(owner) if owner is not None else None,
            modal=bool(xprops.get("modal", False)),
            focused=focused,
            source=source,
        )

    def resolve_window(
        self,
        title: str = "",
        title_re: str = "",
        pid: Optional[int] = None,
        _record_foreign: bool = False,
        **_kwargs: Any,
    ) -> List[WindowRef]:
        """Read-only window discovery — returns ranked candidates.

        EWMH (xdotool / xwininfo) is the authority for window existence.
        AT-SPI enriches but does not define.  This method never mutates
        backend state (no adoption, no activation, no cache clearing).

        Returns a list of :class:`WindowRef` ordered by confidence:
        title matches first (filtered by PID ownership), then PID matches.
        """
        target_pid = (
            pid
            if pid is not None
            else getattr(self, "_launch_pid", None)
            or getattr(self, "_agent_pid", None)
            or getattr(self, "_pid", None)
        )
        title_pattern = title_re or (f"^{re.escape(title)}$" if title else "")
        candidates: List[WindowRef] = []
        foreign: List[Dict[str, Any]] = []
        self._unknown_title_matches = []
        self._ambiguous_title_matches = []

        if title_pattern:
            # Strategy 1: xdotool search by title. Misses real Qt
            # top-levels, whose legacy WM_NAME is empty.
            title_wids: List[int] = []
            try:
                raw_wids = _helpers._xdotool("search", "--name", title_pattern).split()
                title_wids = [int(w) for w in raw_wids if w.isdigit()]
            except Exception:
                pass

            # Strategy 2: xwininfo root tree. Catches windows xdotool
            # --name misses (Qt real windows carry only _NET_WM_NAME)
            # and doubles as the headless Xvfb fallback.
            try:
                tree = subprocess.check_output(
                    ["xwininfo", "-root", "-tree"],
                    text=True,
                    timeout=5,
                )
                for line in tree.splitlines():
                    wid: Optional[int] = None
                    wm = re.match(r"^\s*(0x[0-9a-fA-F]+)\s+\"([^\"]*)\"", line)
                    if wm:
                        line_wid = int(wm.group(1), 16)
                        line_title = wm.group(2)
                        matched = False
                        if title:
                            matched = (line_title == title)
                        elif title_re:
                            matched = bool(
                                re.search(title_re, line_title, re.IGNORECASE)
                            )
                        if matched:
                            wid = line_wid
                    if wid is not None and wid not in title_wids:
                        title_wids.append(wid)
            except Exception:
                pass

            chosen = self._select_title_window(
                title_wids,
                target_pid=target_pid,
                foreign=foreign,
            )
            if chosen is not None:
                candidates.append(
                    self._build_window_ref(chosen, source="ewmh_title")
                )

        # Strategy 3: xdotool search by PID. A pid is not a window: it
        # resolves only when exactly one of its native windows is viewable.
        # Several viewable windows are ambiguous, and a process with only
        # hidden windows (client leaders, helpers, withdrawn frames) offers
        # nothing to bind - both are recorded, never guessed.
        if not candidates and target_pid and not title:
            try:
                wids = _helpers._xdotool("search", "--pid", str(target_pid)).split()
            except Exception:
                wids = []
            valid: List[int] = []
            for wid_str in wids:
                try:
                    _helpers._xdotool("getwindowname", wid_str)
                    valid.append(int(wid_str))
                except Exception:
                    continue
            viewable = [w for w in valid if self._window_map_state(w) == "IsViewable"]
            if len(viewable) == 1:
                candidates.append(self._build_window_ref(viewable[0], source="ewmh_pid"))
            elif valid:
                self._ambiguous_title_matches = [
                    {
                        "window_id": wid,
                        "pid": target_pid,
                        "relation": "pid_scoped",
                        "reason": (
                            "one of several viewable windows of this pid"
                            if viewable
                            else "a hidden window of this pid"
                        ),
                    }
                    for wid in (viewable or valid)
                ]
        unknown = list(getattr(self, "_unknown_title_matches", []) or [])
        if candidates and unknown:
            foreign.extend(
                {
                    key: item[key]
                    for key in ("window_id", "pid", "reason")
                    if key in item
                }
                for item in unknown
            )

        # A unique title-matching native window is a valid attachment anchor
        # even when its X11 PID cannot be related to the launcher/agent PID
        # through this sandbox's /proc view. Multiple unknown candidates are
        # never guessed.
        if not candidates and len(unknown) == 1:
            record = unknown[0]
            chosen = int(record["window_id"])
            candidates.append(
                self._build_window_ref(
                    chosen, source="ewmh_title_namespace_unverified"
                )
            )
            warnings = list(getattr(self, "_identity_warnings", []) or [])
            warnings.append(
                "window PID could not be compared with the supplied/launch "
                "PID across this sandbox; attached by unique native title"
            )
            self._identity_warnings = list(dict.fromkeys(warnings))
        elif not candidates and len(unknown) > 1:
            self._ambiguous_title_matches = unknown

        if _record_foreign:
            self._foreign_title_matches = foreign
        return candidates

    def activate_window(self, ref: WindowRef) -> None:
        """Adopt, activate, and focus the window described by *ref*.

        This is the state-changing half of window management: it records
        the window id, adopts the owning PID, clears stale AT-SPI caches,
        and brings the window to the foreground.
        """
        wid = int(ref.native_id, 0) if isinstance(ref.native_id, str) else int(ref.native_id)
        self._adopt_window(wid)
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None
        self._scene_tree_cache = {}
        _helpers._xdotool("windowactivate", str(self._window_id), check=False)
        _helpers._xdotool("windowfocus", str(self._window_id), check=False)

    def find_window(
        self,
        title: str = "",
        title_re: str = "",
        automation_id: str = "",
        name: str = "",
        role: str = "",
        index: int = 0,
        **kwargs,
    ) -> None:
        """Find and focus the target window.

        Compatibility facade over :meth:`resolve_window` (read-only
        discovery) and :meth:`activate_window` (state-changing adoption).
        All existing callers keep working unchanged.

        When no specific title is given, search by PID first so a stale
        titled window from a previous run does not shadow the current
        process's window.  When a title/title regex is supplied, title
        search takes precedence so secondary windows (e.g. the Log Diff
        dialog) can be targeted.
        """
        title_pattern = title_re or (f"^{re.escape(title)}$" if title else "")
        self._find_title_re = title_pattern or self._find_title_re

        # A new window search means the cached AT-SPI app tree may be stale
        # (e.g., a new top-level window was opened). Force re-discovery on the
        # next AT-SPI access so control searches target the current tree.
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None
        self._scene_tree_cache = {}
        self._foreign_title_matches = []
        self._unknown_title_matches = []
        self._ambiguous_title_matches = []

        is_explicit_atspi = (
            kwargs.get("atspi_root") is not None
            or kwargs.get("atspi_path") is not None
            or kwargs.get("source") == "atspi"
        )
        if is_explicit_atspi:
            if self._adopt_atspi_window(title=title, title_re=title_re, **kwargs):
                return
            foreign = getattr(self, "_foreign_title_matches", None) or []
            hint = ""
            ambiguous = getattr(self, "_ambiguous_title_matches", None) or []
            if ambiguous:
                choices = ", ".join(
                    f"window {item.get('window_id')} pid {item.get('pid')}"
                    for item in ambiguous
                )
                hint += f"; ambiguous title matches ({choices}) — attach by exact selector"
            raise RuntimeError(
                f"Could not find AT-SPI window (title={title!r}, title_re={title_re!r}, pid={self._pid}){hint}"
            )

        candidates = self.resolve_window(
            title=title,
            title_re=title_re,
            _record_foreign=True,
        )
        if candidates:
            self.activate_window(candidates[0])
            return

        # The native resolver saw several windows it could not choose between
        # (or only hidden helpers): that is an answer, not a miss. Falling
        # through to an XID-less accessibility adoption would bind "a" frame
        # of the process in place of a concrete window - refuse instead.
        native_ambiguous = [
            item for item in (getattr(self, "_ambiguous_title_matches", None) or [])
            if item.get("window_id") is not None
        ]
        if not native_ambiguous and self._adopt_atspi_window(
            title=title, title_re=title_re, **kwargs
        ):
            return
        if native_ambiguous:
            self._ambiguous_title_matches = native_ambiguous
        # AT-SPI fallback: no EWMH window found, but the app may still
        # have a registered accessible (e.g. minimised or not yet mapped).
        # Only allowed when no explicit title pattern was given!
        if not (title or title_re) and not native_ambiguous:
            accessibility_pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
            if self._atspi and accessibility_pid:
                try:
                    desktop = _helpers.Atspi.get_desktop(0)
                    for i in range(desktop.get_child_count()):
                        app = desktop.get_child_at_index(i)
                        if app and app.get_process_id() == accessibility_pid:
                            self._app_accessible = app
                            return
                except Exception:
                    pass
        foreign = getattr(self, "_foreign_title_matches", None) or []
        hint = ""
        if foreign:
            owners = ", ".join(
                f"window {item.get('window_id')} pid {item.get('pid')}" for item in foreign
            )
            hint = (
                f"; refused {len(foreign)} title-matching window(s) owned by other "
                f"processes ({owners}) — possible leaked app instance"
            )
        ambiguous = getattr(self, "_ambiguous_title_matches", None) or []
        if ambiguous:
            choices = ", ".join(
                f"window {item.get('window_id')} pid {item.get('pid')}"
                for item in ambiguous
            )
            hint += (
                f"; ambiguous title matches ({choices}) — "
                "attach by native window_id"
            )
        raise RuntimeError(
            f"Could not find window (title={title!r}, title_re={title_re!r}, pid={self._pid}){hint}"
        )

    def _adopt_atspi_window(
        self,
        *,
        title: str = "",
        title_re: str = "",
        atspi_root: Optional[int] = None,
        atspi_path: Optional[Sequence[int]] = None,
        **kwargs: Any,
    ) -> bool:
        """Attach to one accessibility-exposed native Wayland top level.

        AT-SPI does not expose a compositor-native surface handle.  This path
        therefore keeps the identity source explicit and requires a unique
        title or process relationship; it never invents a native window id.

        Raises :class:`AccessibilityInventoryError` when an application the
        selector could name was listed without its windows: "no such
        window" and "exactly this one" are then both claims about frames
        nobody read. A selector that pins a pid depends only on that
        process's registrations.
        """
        pattern = title_re or (f"^{re.escape(title)}$" if title else "")
        explicit_pid = (
            kwargs.get("pid")
            or getattr(self, "_launch_pid", None)
            or getattr(self, "_agent_pid", None)
        )
        target_pid = (
            explicit_pid
            if (pattern or atspi_root is not None or atspi_path is not None)
            else (explicit_pid or getattr(self, "_pid", None))
        )
        if atspi_root is None and kwargs.get("atspi_root") is not None:
            try:
                atspi_root = int(kwargs["atspi_root"])
            except (TypeError, ValueError):
                atspi_root = None
        if atspi_path is None and kwargs.get("atspi_path") is not None:
            try:
                atspi_path = list(kwargs["atspi_path"])
            except TypeError:
                atspi_path = None

        matches: List[Tuple[Dict[str, Any], str, Optional[Dict[str, Any]]]] = []
        in_scope: List[Dict[str, Any]] = []
        for app in self._available_atspi_apps():
            app_pid = app.get("pid")
            if target_pid is not None and app_pid is not None:
                if _helpers._pid_relation(int(app_pid), int(target_pid)) not in {"same", "descendant"}:
                    continue
            in_scope.append(app)

            top_levels = app.get("top_levels")
            if isinstance(top_levels, list):
                for tl in top_levels:
                    tl_title = str(tl.get("title") or "").strip()
                    tl_root = tl.get("atspi_root")
                    tl_path = tl.get("atspi_path")
                    if atspi_root is not None and tl_root != atspi_root:
                        continue
                    if atspi_path is not None and list(tl_path or []) != list(atspi_path):
                        continue
                    selected = False
                    if pattern:
                        try:
                            selected = bool(re.search(pattern, tl_title, re.IGNORECASE))
                        except re.error:
                            selected = False
                    elif atspi_root is not None or atspi_path is not None:
                        selected = True
                    elif target_pid is not None and app_pid is not None:
                        selected = True
                    if selected:
                        matches.append((app, tl_title, tl))
            else:
                if atspi_root is not None or atspi_path is not None:
                    continue
                names = [
                    str(value or "").strip()
                    for value in (app.get("windows") or [])
                    if str(value or "").strip()
                ]
                for window_title in names:
                    if pattern:
                        try:
                            selected = bool(re.search(pattern, window_title, re.IGNORECASE))
                        except re.error:
                            selected = False
                    elif target_pid is not None and app_pid is not None:
                        selected = True
                    else:
                        selected = False
                    if selected:
                        matches.append((app, window_title, None))

        incomplete = AccessibilityInventoryError.for_unread(in_scope)
        if incomplete is not None:
            raise incomplete
        if len(matches) != 1:
            if len(matches) > 1:
                self._atspi_identity_candidates = [
                    {
                        "pid": app.get("pid"),
                        "name": app.get("name"),
                        "title": window_title,
                        "source": "atspi",
                        **({"atspi_root": tl.get("atspi_root")} if tl and tl.get("atspi_root") is not None else {}),
                        **({"atspi_path": tl.get("atspi_path")} if tl and tl.get("atspi_path") is not None else {}),
                        **({"role": tl.get("role")} if tl and tl.get("role") is not None else {}),
                        **({"modal": tl.get("modal")} if tl and tl.get("modal") is not None else {}),
                        **({"toolkit": str(app["toolkit"])} if app.get("toolkit") else {}),
                    }
                    for app, window_title, tl in matches
                ]
                self._ambiguous_title_matches = list(self._atspi_identity_candidates)
            return False

        app, window_title, tl = matches[0]
        try:
            app_pid = int(app["pid"])
        except (KeyError, TypeError, ValueError):
            return False

        self._window_id = None
        self._native_window_pid = None
        self._atspi_pid = app_pid
        self._atspi_app_name = str(app.get("name") or "")
        self._event_stream_poll_only_reason = ""
        self._pid = app_pid
        self._atspi_window_title = window_title
        self._atspi_root = tl.get("atspi_root") if tl else None
        self._atspi_path = list(tl.get("atspi_path") or []) if tl and tl.get("atspi_path") is not None else None
        # The path is a position; the frame's D-Bus address is its identity.
        # Pinned from the very row the selector matched, so every later
        # resolution must reach this frame or refuse (never a sibling that
        # inherited the index).
        address = tl.get("a11y_address") if tl else None
        self._atspi_frame_address = (
            dict(address)
            if isinstance(address, dict)
            and address.get("bus_name")
            and address.get("object_path")
            else None
        )
        self._atspi_role = str(tl.get("role") or "") if tl and tl.get("role") is not None else ""
        self._atspi_focused = bool(tl.get("focused", False)) if tl else False
        self._atspi_identity_candidates = []
        provenance = dict(getattr(self, "_pid_provenance", {}) or {})
        provenance.pop("window_pid", None)
        provenance["atspi_pid"] = "AT-SPI registry native Wayland top level"
        self._pid_provenance = provenance
        self._pid_relations = {}
        if getattr(self, "_atspi", False):
            try:
                desktop = _helpers.Atspi.get_desktop(0)
                matching_apps = [
                    desktop.get_child_at_index(i)
                    for i in range(desktop.get_child_count())
                    if desktop.get_child_at_index(i) and desktop.get_child_at_index(i).get_process_id() == app_pid
                ]
                root_idx = self._atspi_root if self._atspi_root is not None else 0
                if matching_apps and root_idx < len(matching_apps):
                    acc = matching_apps[root_idx]
                    if self._atspi_path:
                        for child_idx in self._atspi_path:
                            acc = acc.get_child_at_index(child_idx)
                    self._app_accessible = acc
            except Exception:
                self._app_accessible = None

        self._walk_cache = None
        self._scene_tree_cache = {}
        warnings = list(getattr(self, "_identity_warnings", []) or [])
        warnings.append(
            "native Wayland attachment has no compositor window handle; "
            "identity is scoped to this live AT-SPI registration"
        )
        self._identity_warnings = list(dict.fromkeys(warnings))
        return True

    def pin_atspi_frame(
        self,
        *,
        atspi_root: int,
        atspi_path: Sequence[int],
        title: str = "",
        title_re: str = "",
        pid: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Pin the agent-chosen accessibility frame beside the native window.

        One half of a paired attach: the session has already bound the
        native window by its ``window_id``; the agent then names a frame
        with the very ``atspi_root``/``atspi_path`` an observation
        published. This method resolves that address against the live
        registry - exactly one top level must match, as ``_adopt_atspi_window``
        requires - and pins it WITHOUT clearing the native half: unlike
        every other adoption, ``_window_id``, ``_native_window_pid`` and
        the X11 provenance stay. Key chords keep going to the native
        window; tree walks root at the pinned frame (with the pinned
        D-Bus address checked on every resolution).

        The pairing is the one the agent sends - a frame an observation
        published, or the one a ``windows`` row offers because it alone
        carries the window's pid and title (``_offer_frame_pairs``) - and
        nothing here proves the frame is the native window; the identity
        warning below says so where receipts read.
        """
        try:
            root = int(atspi_root)
            path = [int(index) for index in atspi_path]
        except (TypeError, ValueError):
            raise RuntimeError(
                f"frame address (atspi_root={atspi_root!r}, "
                f"atspi_path={atspi_path!r}) is malformed; refusing to pair"
            ) from None
        pattern = title_re or (f"^{re.escape(title)}$" if title else "")

        matches: List[Tuple[Dict[str, Any], str, Optional[Dict[str, Any]]]] = []
        in_scope: List[Dict[str, Any]] = []
        for app in self._available_atspi_apps():
            app_pid = app.get("pid")
            if pid is not None and app_pid is not None:
                if _helpers._pid_relation(int(app_pid), int(pid)) not in {"same", "descendant"}:
                    continue
            in_scope.append(app)
            top_levels = app.get("top_levels")
            if not isinstance(top_levels, list):
                continue
            for tl in top_levels:
                if tl.get("atspi_root") != root:
                    continue
                if list(tl.get("atspi_path") or []) != path:
                    continue
                tl_title = str(tl.get("title") or "").strip()
                if pattern and not re.search(pattern, tl_title, re.IGNORECASE):
                    continue
                matches.append((app, tl_title, tl))

        incomplete = AccessibilityInventoryError.for_unread(in_scope)
        if incomplete is not None:
            raise incomplete
        if len(matches) != 1:
            if len(matches) > 1:
                self._atspi_identity_candidates = [
                    {
                        "pid": app.get("pid"),
                        "name": app.get("name"),
                        "title": window_title,
                        "source": "atspi",
                    }
                    for app, window_title, _tl in matches
                ]
            raise RuntimeError(
                f"the frame address (atspi_root={root}, atspi_path={path})"
                + (f" with title pattern {pattern!r}" if pattern else "")
                + f" names {len(matches)} listed frames, not exactly one; "
                "refusing to pair"
            )

        app, window_title, tl = matches[0]
        try:
            app_pid = int(app["pid"])
        except (KeyError, TypeError, ValueError):
            raise RuntimeError(
                "the listed frame's application carries no readable pid; "
                "refusing to pair"
            ) from None

        self._atspi_pid = app_pid
        self._atspi_app_name = str(app.get("name") or "")
        self._pid = app_pid
        self._atspi_window_title = window_title
        self._atspi_root = tl.get("atspi_root")
        self._atspi_path = list(tl.get("atspi_path") or [])
        # The path is a position; the frame's D-Bus address is its identity.
        address = tl.get("a11y_address") if tl else None
        self._atspi_frame_address = (
            dict(address)
            if isinstance(address, dict)
            and address.get("bus_name")
            and address.get("object_path")
            else None
        )
        self._atspi_role = str(tl.get("role") or "") if tl and tl.get("role") is not None else ""
        self._atspi_focused = bool(tl.get("focused", False)) if tl else False
        self._atspi_identity_candidates = []
        # The native half stays adopted: _window_id, _native_window_pid and
        # the window_pid provenance are untouched, so the keyboard route
        # and native reads keep addressing the bound X11 window.
        provenance = dict(getattr(self, "_pid_provenance", {}) or {})
        provenance["atspi_pid"] = "AT-SPI registry frame pinned beside the native window"
        self._pid_provenance = provenance
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None
        self._scene_tree_cache = {}
        warnings = list(getattr(self, "_identity_warnings", []) or [])
        warnings.append(
            "the pinned frame was chosen by the address the observation "
            "published; the pairing is the agent's choice and is not "
            "proven to be the native window"
        )
        self._identity_warnings = list(dict.fromkeys(warnings))
        return {
            "title": window_title,
            "atspi_root": self._atspi_root,
            "atspi_path": list(self._atspi_path),
            "pid": app_pid,
        }

    def _window_xprops(self, window_id: Any) -> Dict[str, Any]:
        """Return X11 modality/ownership/type/pid facts for one window.

        Reads ``_NET_WM_STATE``, ``WM_TRANSIENT_FOR``,
        ``_NET_WM_WINDOW_TYPE``, and ``_NET_WM_PID`` in a single xprop
        call. Always returns all four keys so downstream code never
        guesses: ``{"modal": bool, "transient_for": int | None,
        "window_type": str | None, "pid": int | None}``.
        ``window_type`` is the first type atom in short lower-case form
        (``popup_menu``, ``dropdown_menu``, ``tooltip``, ``normal``, ...),
        None when the property is unset or unreadable. ``pid`` comes from
        ``_NET_WM_PID`` — the same atom xdotool's ``getwindowpid`` reads.
        """
        props: Dict[str, Any] = {
            "modal": False,
            "transient_for": None,
            "window_type": None,
            "pid": None,
        }
        try:
            output = _helpers._xprop(
                "-id",
                str(window_id),
                "_NET_WM_STATE",
                "WM_TRANSIENT_FOR",
                "_NET_WM_WINDOW_TYPE",
                "_NET_WM_PID",
            )
        except Exception:
            return props
        for line in output.splitlines():
            if line.startswith("_NET_WM_STATE"):
                if "_NET_WM_STATE_MODAL" in line:
                    props["modal"] = True
            elif line.startswith("WM_TRANSIENT_FOR"):
                match = re.search(r"window id # (0x[0-9a-fA-F]+)", line)
                if match:
                    props["transient_for"] = int(match.group(1), 16)
            elif line.startswith("_NET_WM_WINDOW_TYPE") and "=" in line:
                first = line.split("=", 1)[1].split(",", 1)[0].strip()
                if first.startswith("_NET_WM_WINDOW_TYPE_"):
                    props["window_type"] = first[len("_NET_WM_WINDOW_TYPE_"):].lower()
            elif line.startswith("_NET_WM_PID") and "=" in line:
                digits = re.search(r"=\s*(\d+)", line)
                if digits:
                    props["pid"] = int(digits.group(1))
        return props

    def _window_override_state(self, window_id: Any) -> Dict[str, bool]:
        """Return override-redirect and map-state facts for one window.

        These are X11 window attributes, not properties, so xprop cannot see
        them — one ``xwininfo -id`` call answers both. Always returns both
        keys: ``{"override_redirect": bool, "viewable": bool}``. Any failure
        yields both False, so an unreadable window can never be mistaken for
        an override-redirect popup surface.
        """
        state = {"override_redirect": False, "viewable": False}
        try:
            output = _helpers._xwininfo("-id", str(window_id))
        except Exception:
            return state
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith("Override Redirect State:"):
                state["override_redirect"] = stripped.endswith("yes")
            elif stripped.startswith("Map State:"):
                state["viewable"] = stripped.endswith("IsViewable")
        return state

    def watch_native_anchor(self, window_id: Any) -> bool:
        """Hold a destruction watch on an exactly bound XID from the moment
        it is bound (:class:`x11_native.AnchorWatch`). False when it cannot
        be held; liveness of that XID is then inconclusive, never assumed."""
        try:
            xid = int(str(window_id), 0)
        except (TypeError, ValueError):
            return False
        # Recorded first: from here on this XID's liveness is the watch's
        # verdict or inconclusive, never a bare existence probe - also when
        # an interruption stops this call before the watch exists.
        requested = getattr(self, "_anchor_watch_requested", None)
        if requested is None:
            requested = self._anchor_watch_requested = set()
        requested.add(xid)
        watch = getattr(self, "_anchor_watch", None)
        if watch is None:
            watch = self._anchor_watch = x11_native.AnchorWatch()
        return watch.watch(xid)

    def rewatch_native_anchor(self, window_id: Any) -> bool:
        """Watch the window that now holds the number of a window this
        backend's anchor watch saw destroyed (:meth:`x11_native.AnchorWatch.rewatch`).
        False when there is no such watch or the destruction was not witnessed."""
        try:
            xid = int(str(window_id), 0)
        except (TypeError, ValueError):
            return False
        watch = getattr(self, "_anchor_watch", None)
        if watch is None or xid not in (getattr(self, "_anchor_watch_requested", None) or ()):
            return False
        return watch.rewatch(xid)

    def _native_attach_history(self, xid: int) -> str:
        """Consult the existing anchor for the attempted ID, not the focused window."""
        requested = getattr(self, "_anchor_watch_requested", None)
        watch = getattr(self, "_anchor_watch", None)
        retained = getattr(self, "_exact_native_anchor", None) == xid
        if requested is None:
            if watch is None and not retained:
                return "new"
        if not isinstance(requested, set):
            if watch is not None and watch.attachment_state(xid, requested=False) == "revoked":
                return "revoked"
            return "unknown"
        enrolled = xid in requested
        if watch is None:
            return "unknown" if enrolled or retained else "new"
        state = watch.attachment_state(xid, requested=enrolled)
        return "unknown" if retained and state == "new" else state

    def native_window_liveness(self, window_id: Any) -> str:
        """Fresh ``live``/``absent``/``inconclusive`` for one exact XID.

        Probes the XID it is given, never ``_window_id``: the exact-binding
        gate asks about the window the caller bound, whichever surface
        navigation has since installed. An XID whose binding holds a
        destruction watch is ``absent`` once that window was destroyed -
        even when the server has since given the number to another window
        (an existence probe alone answers ``live`` for the
        newcomer) - and ``inconclusive`` when its continuity is unknown.
        """
        try:
            xid = int(str(window_id), 0)
        except (TypeError, ValueError):
            xid = None
        if xid is not None and xid in (getattr(self, "_anchor_watch_requested", None) or ()):
            watch = getattr(self, "_anchor_watch", None)
            continuity = watch.status(xid) if watch is not None else "unknown"
            if continuity == "destroyed":
                return "absent"
            if continuity != "continuous":
                return "inconclusive"
        return _helpers._x11_window_liveness(window_id)

    def native_window_withdrawn(self, window_id: Any) -> Optional[bool]:
        """Whether the application took this window off the screen: it is
        unmapped, and no window manager holds it as minimized or on another
        desktop (``WM_STATE`` Iconic or Normal). ``None`` when the map state
        or the property could not be read.

        GTK hides a file chooser that Cancel closed and leaves the X window
        behind, still typed a modal dialog; it also keeps a leader window
        that is never mapped at all. Neither is a window anyone can use.
        Existence is another question (:meth:`native_window_liveness`): a
        withdrawn window is still ``live``.
        """
        try:
            state = self._window_map_state(int(str(window_id), 0))
        except (TypeError, ValueError):
            return None
        if not state:
            return None
        if state != "IsUnMapped":
            return False
        try:
            output = _helpers._xprop("-id", str(window_id), "WM_STATE")
        except Exception:
            return None
        if "WM_STATE" not in output:
            return None
        held = re.search(r"window state:\s*(\w+)", output)
        return held is None or held.group(1) == "Withdrawn"

    def native_transient_lineage(
        self, window_id: Any, owner_id: Any, *, max_hops: int = 6
    ) -> bool:
        """True only when fresh ``WM_TRANSIENT_FOR`` links lead to ``owner_id``.

        Same process, same title, focus, modality or a dialog window type
        are not lineage; an unreadable property is not either.
        """
        try:
            target = int(str(owner_id), 0)
            current = int(str(window_id), 0)
        except (TypeError, ValueError):
            return False
        seen = set()
        for _ in range(max_hops):
            if current in seen:
                return False
            seen.add(current)
            owner = self._window_xprops(current).get("transient_for")
            if owner is None:
                return False
            if int(owner) == target:
                return True
            current = int(owner)
        return False

    # The exact-native pointer transaction and the keyboard refusal that
    # lived here (Gate 1) are gone: under the exact-authority contract no
    # global X input route is qualified for exact execution, so admission
    # denies exact before any preparation and the sinks in ``_helpers``
    # refuse whatever admission did not grant. Global input survives only
    # as explicitly requested best-effort automation with no recipient
    # claim (:mod:`src.platform.authority`).

    def get_window_info(self) -> Dict[str, Any]:
        """Return metadata about the current target window.

        Uses xdotool/xwininfo so it works even when AT-SPI is unavailable.
        """
        info: Dict[str, Any] = {
            "window_id": self._window_id,
            "focused": False,
            "generation": int(getattr(self, "window_generation", 0)),
        }
        if not self._window_id:
            atspi_title = str(getattr(self, "_atspi_window_title", "") or "")
            if atspi_title:
                attach_dict = {
                    "title": atspi_title,
                    "pid": getattr(self, "_atspi_pid", None),
                }
                if getattr(self, "_atspi_root", None) is not None:
                    attach_dict["atspi_root"] = self._atspi_root
                if getattr(self, "_atspi_path", None) is not None:
                    attach_dict["atspi_path"] = list(self._atspi_path)
                info.update(
                    {
                        "title": atspi_title,
                        "pid": getattr(self, "_atspi_pid", None),
                        "pid_source": "atspi",
                        "source": "atspi",
                        "attach": attach_dict,
                    }
                )
                if getattr(self, "_atspi_root", None) is not None:
                    info["atspi_root"] = self._atspi_root
                if getattr(self, "_atspi_path", None) is not None:
                    info["atspi_path"] = list(self._atspi_path)
                if getattr(self, "_atspi_role", None):
                    info["role"] = self._atspi_role
                if getattr(self, "_atspi_focused", None) is not None:
                    info["focused"] = bool(self._atspi_focused)
            identity_fn = getattr(self, "application_identity", None)
            if identity_fn is not None:
                info["identity"] = identity_fn(title=atspi_title)
            return info

        wid = str(self._window_id)

        try:
            title = _helpers._xdotool("getwindowname", wid)
            info["title"] = title
        except Exception:
            pass

        try:
            active = _helpers._xdotool("getactivewindow")
            info["focused"] = active == wid
        except Exception:
            pass

        try:
            geo = _helpers._xwininfo_geometry(wid)
            if geo is not None:
                info["geometry"] = geo
            else:
                # xwininfo unavailable or failed — fall back to xdotool
                # (may include WM decoration offset, but better than nothing).
                raw = _helpers._xdotool("getwindowgeometry", wid)
                pos_match = re.search(r"Position:\s*(\d+),(\d+)", raw)
                size_match = re.search(r"Geometry:\s*(\d+)x(\d+)", raw)
                if pos_match and size_match:
                    info["geometry"] = {
                        "x": int(pos_match.group(1)),
                        "y": int(pos_match.group(2)),
                        "width": int(size_match.group(1)),
                        "height": int(size_match.group(2)),
                    }
        except Exception:
            pass

        info.update(self._window_xprops(wid))
        if (
            getattr(self, "_atspi_root", None) is not None
            and getattr(self, "_atspi_path", None) is not None
        ):
            # A paired binding: publish the pinned frame beside the native
            # identity, under the same keys a frame binding uses, so a
            # receipt shows both halves of what is bound.
            info["atspi_root"] = self._atspi_root
            info["atspi_path"] = list(self._atspi_path)
        window_pid_fn = getattr(self, "window_process_pid", None)
        window_pid = (
            window_pid_fn()
            if window_pid_fn is not None
            else getattr(self, "_pid", None)
        )
        if window_pid is not None:
            info["pid"] = window_pid
        identity_fn = getattr(self, "application_identity", None)
        if identity_fn is not None:
            info["identity"] = identity_fn(title=str(info.get("title") or ""))
        return info

    @staticmethod
    def _tree_key(raw_id: Any) -> int:
        """Normalize a window id (hex string, decimal string, or int) to int."""
        text = str(raw_id)
        return int(text, 16) if text.startswith("0x") else int(text)

    def _describe_window(
        self,
        raw_id: Any,
        *,
        active: str,
        stacking: Dict[int, int],
        tree: Optional[Dict[int, Dict[str, Any]]] = None,
        drop_withdrawn: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Describe one native window without adopting it.

        ``tree`` optionally supplies a parsed ``xwininfo -root -tree``
        snapshot: ids present in it take title and client geometry from the
        single shared exec, and ids absent from it (created in between, or
        unparseable output) fall back to the per-window probe chain.
        """
        entry = (tree or {}).get(self._tree_key(raw_id))
        if entry is not None:
            item: Dict[str, Any] = {
                "window_id": int(raw_id),
                "title": entry.get("title") or "",
                "focused": active == str(raw_id),
            }
            if entry.get("geometry"):
                item["geometry"] = dict(entry["geometry"])
        else:
            try:
                title = _helpers._xdotool("getwindowname", str(raw_id))
            except Exception:
                return None
            item = {
                "window_id": int(raw_id),
                "title": title,
                "focused": active == str(raw_id),
            }
        props = self._window_xprops(raw_id)
        window_pid = props.get("pid")
        if window_pid is None:
            # Rare: _NET_WM_PID unset or the xprop probe itself failed;
            # keep the xdotool read for compatibility.
            window_pid = self._window_pid(int(raw_id))
        if window_pid is not None:
            item["pid"] = window_pid
            item["pid_source"] = "x11"
        if "geometry" not in item:
            try:
                geo = _helpers._xwininfo_geometry(str(raw_id))
                if geo is not None:
                    item["geometry"] = geo
                else:
                    # xwininfo unavailable — fall back to xdotool (may be
                    # off by decoration size, but better than nothing).
                    raw = _helpers._xdotool(
                        "getwindowgeometry", "--shell", str(raw_id)
                    )
                    values = dict(
                        line.split("=", 1)
                        for line in raw.splitlines()
                        if "=" in line
                    )
                    item["geometry"] = {
                        "x": int(values.get("X", 0)),
                        "y": int(values.get("Y", 0)),
                        "width": int(values.get("WIDTH", 0)),
                        "height": int(values.get("HEIGHT", 0)),
                    }
            except Exception:
                pass
        geometry = item.get("geometry")
        if (
            isinstance(geometry, dict)
            and geometry.get("x") == -32768
            and geometry.get("y") == -32768
        ):
            # WSLg's XWM reparents raw X11 windows created without
            # override_redirect and parks them at exactly (-32768,-32768);
            # some WMs also park iconified windows there.  A window at the
            # sentinel is off every physical screen and is never an attach
            # candidate.
            return None
        item.update({k: v for k, v in props.items() if k != "pid"})
        on_screen = False
        if item.get("window_type") is None:
            # Suspect surface: override-redirect popups can be untyped
            # with or without a WM name. One xwininfo probe decides;
            # sparse keys mean ordinary titled windows still carry no
            # override noise when the probe reports False.
            override = self._window_override_state(raw_id)
            on_screen = override["viewable"]
            if override["override_redirect"]:
                item["override_redirect"] = True
                item["viewable"] = override["viewable"]
        elif item.get("window_type") in _POPUP_WINDOW_TYPES:
            # A typed popup decides by its map state: Mousepad's Save dialog
            # listed an unmapped GTK 3 combo popup as a dropdown that had just
            # opened. A probe that fails leaves the row as it was.
            state = self._window_map_state(int(raw_id))
            if state:
                item["viewable"] = state == "IsViewable"
        if (
            drop_withdrawn
            and not on_screen
            and not item.get("override_redirect")
            and item.get("window_type") not in _POPUP_WINDOW_TYPES
            and self.native_window_withdrawn(raw_id) is True
        ):
            # A window the application hid is not one of its windows any
            # more: a hidden dialog was listed as open and modal. A popup's
            # row stays, saying it is not viewable: a scene reads that.
            return None
        window_id = int(raw_id)
        if window_id in stacking:
            item["z_order"] = stacking[window_id]
        return item

    def list_desktop_windows(self) -> List[Dict[str, Any]]:
        """List XWayland windows plus accessibility-exposed native top levels.

        An X11 row whose one frame carries its pid and title offers that
        frame beside its window_id as a paired attach (``_offer_frame_pairs``).
        """
        active, stacking = _helpers._root_window_state()
        if not stacking and not active:
            # Merged root probe unparseable (bare WM, odd xprop): keep the
            # legacy per-query path.
            stacking = _helpers._window_stacking_order()
            try:
                active = _helpers._xdotool("getactivewindow")
            except Exception:
                active = ""
        window_ids = [
            str(window_id)
            for window_id, _ in sorted(
                stacking.items(), key=lambda pair: pair[1]
            )
        ]
        if not window_ids:
            try:
                window_ids = _helpers._xdotool(
                    "search", "--onlyvisible", "--name", ".*"
                ).split()
            except Exception:
                window_ids = []
        windows = []
        seen = set()
        tree = _helpers._xwininfo_window_tree()
        for raw_id in window_ids:
            if not str(raw_id).isdigit() or int(raw_id) in seen:
                continue
            seen.add(int(raw_id))
            item = self._describe_window(
                raw_id, active=active, stacking=stacking, tree=tree
            )
            if item is not None:
                if not (
                    str(item.get("title") or "").strip()
                    or item.get("pid") is not None
                    or item.get("window_type") is not None
                    or item.get("transient_for") is not None
                    or item.get("modal")
                    or item.get("override_redirect")
                ):
                    # xdotool's no-EWMH fallback can return the X root
                    # surface. It is visible but is not an application
                    # window and must never be offered as an attach target.
                    continue
                item["attach"] = {"window_id": item["window_id"]}
                windows.append(item)
        if stacking:
            windows.sort(key=lambda item: int(item.get("z_order", -1)))
        client = getattr(self, "_a11y_client", None)
        has_atspi = (
            (client is not None and getattr(client, "alive", False))
            or getattr(self, "_atspi", False)
        )
        if has_atspi:
            x11_keys = {
                (int(item["pid"]), str(item.get("title") or "").strip().casefold())
                for item in windows
                if item.get("pid") is not None and str(item.get("title") or "").strip()
            }
            incomplete: Optional[AccessibilityInventoryError] = None
            try:
                atspi_rows = self._atspi_desktop_windows()
            except AccessibilityInventoryError as exc:
                if not exc.unread_applications:
                    # The X rows are legitimate; the listing is not the
                    # desktop. Raised, not returned short: a caller that
                    # does not ask cannot take the X rows for the whole
                    # inventory.
                    raise AccessibilityInventoryError(str(exc), windows=windows) from exc
                # The registry was read and some members' windows were not.
                # The frames that were read are listed beside the X rows,
                # and the listing is raised the same way: it is not the
                # desktop either.
                atspi_rows = exc.windows
                incomplete = exc
            own_frames: List[Dict[str, Any]] = []
            for item in atspi_rows:
                item_pid = item.get("pid")
                item_title = str(item.get("title") or "").strip().casefold()
                if item_pid is not None and (int(item_pid), item_title) in x11_keys:
                    own_frames.append(item)
                    continue
                windows.append(item)
            if incomplete is not None:
                raise incomplete.with_windows(windows) from incomplete
            # Only a whole read can name one frame: an application it did
            # not read may show another.
            _offer_frame_pairs(windows, own_frames, atspi_rows)
        return windows

    def _atspi_desktop_windows(self) -> List[Dict[str, Any]]:
        """Return truthful AT-SPI attachment candidates for native Wayland.

        Raises :class:`AccessibilityInventoryError`, carrying the rows built
        from the applications that answered, when the read listed an
        application without reading its windows: a native window of that
        application has no other source, so the rows are not the registry's
        windows and must not be returned as if they were."""
        windows: List[Dict[str, Any]] = []
        apps = self._available_atspi_apps()
        for app in apps:
            try:
                pid = int(app["pid"])
            except (KeyError, TypeError, ValueError):
                continue

            top_levels = app.get("top_levels")
            if isinstance(top_levels, list):
                for tl in top_levels:
                    title = str(tl.get("title") or "").strip()
                    if not title:
                        continue
                    atspi_root = tl.get("atspi_root")
                    atspi_path = tl.get("atspi_path")
                    attach_dict: Dict[str, Any] = {"title": title, "pid": pid}
                    if atspi_root is not None:
                        attach_dict["atspi_root"] = atspi_root
                    if atspi_path is not None:
                        attach_dict["atspi_path"] = list(atspi_path)

                    row: Dict[str, Any] = {
                        "title": title,
                        "pid": pid,
                        "pid_source": "atspi",
                        "source": "atspi",
                        "native_window_id": None,
                        "focused": bool(tl.get("focused", False)),
                        "role": str(tl.get("role") or "frame"),
                        "modal": bool(tl.get("modal", False)),
                        "attach": attach_dict,
                        "identity_warning": (
                            "AT-SPI does not expose a compositor-native "
                            "Wayland window handle"
                        ),
                    }
                    if atspi_root is not None:
                        row["atspi_root"] = atspi_root
                    if atspi_path is not None:
                        row["atspi_path"] = list(atspi_path)
                    if app.get("toolkit"):
                        row["toolkit"] = str(app["toolkit"])
                    if tl.get("owner") is not None:
                        row["owner"] = tl["owner"]
                    windows.append(row)
            else:
                titles = [
                    str(value or "").strip()
                    for value in (app.get("windows") or [])
                    if str(value or "").strip()
                ]
                for value in titles:
                    windows.append(
                        {
                            "title": value,
                            "pid": pid,
                            "pid_source": "atspi",
                            "source": "atspi",
                            "native_window_id": None,
                            "focused": False,
                            "attach": {
                                "title": value,
                                "pid": pid,
                            },
                            "identity_warning": (
                                "AT-SPI does not expose a compositor-native "
                                "Wayland window handle"
                            ),
                        }
                    )
        incomplete = AccessibilityInventoryError.for_unread(apps, windows=windows)
        if incomplete is not None:
            raise incomplete
        return windows

    def list_windows(self) -> List[Dict[str, Any]]:
        """List top-level X11 windows owned by the attached native process."""
        window_pid_fn = getattr(self, "window_process_pid", None)
        process_pid = (
            window_pid_fn()
            if window_pid_fn is not None
            else getattr(self, "_pid", None)
        )
        if not self._window_id and getattr(self, "_atspi_window_title", ""):
            return [self.get_window_info()]
        if not process_pid:
            return [self.get_window_info()] if self._window_id else []
        try:
            window_ids = _helpers._xdotool(
                "search", "--pid", str(process_pid)
            ).split()
        except Exception:
            window_ids = []
        if not window_ids and getattr(self, "_atspi_window_title", ""):
            if self._window_id and self.native_window_liveness(self._window_id) == "absent":
                # The bound window is gone, and its process lists none:
                # after Mousepad quit, its closed window was listed from
                # memory, untitled, as if it were still open.
                return []
            return [self.get_window_info()]
        active, stacking = _helpers._root_window_state()
        if not stacking and not active:
            stacking = _helpers._window_stacking_order()
            try:
                active = _helpers._xdotool("getactivewindow")
            except Exception:
                active = ""
        tree = _helpers._xwininfo_window_tree()
        windows = []
        for raw_id in window_ids:
            item = self._describe_window(
                raw_id, active=active, stacking=stacking, tree=tree,
                drop_withdrawn=True,
            )
            if item is not None:
                windows.append(item)
        if stacking:
            windows.sort(key=lambda item: int(item.get("z_order", -1)))
        return windows

    def get_cursor_state(self) -> Dict[str, Any]:
        """Return the current X11 pointer position for session state."""
        output = _helpers._xdotool("getmouselocation", "--shell", check=True)
        values = dict(
            line.split("=", 1) for line in output.splitlines() if "=" in line
        )
        return {
            "x": int(values.get("X", 0)),
            "y": int(values.get("Y", 0)),
            "screen": int(values.get("SCREEN", 0)),
            "window_id": values.get("WINDOW"),
        }

    def get_clipboard_state(self, *, include_text: bool = False) -> Dict[str, Any]:
        """Return safe clipboard metadata; raw text is opt-in.

        Non-text clipboards are reported as ``format: "non-text"`` with the
        offered targets — their content is never read, so binary data is
        neither hashed nor decoded into mojibake.
        """
        targets = _helpers._clipboard_targets()
        if targets is None:
            return {"available": False, "selection": "clipboard"}
        if not _helpers._targets_offer_text(targets):
            return {
                "available": True,
                "selection": "clipboard",
                "format": "non-text",
                "targets": targets[:8],
            }
        text = _helpers._read_clipboard_text()
        if text is None:
            return {"available": False, "selection": "clipboard"}
        encoded = text.encode("utf-8", errors="replace")
        state: Dict[str, Any] = {
            "available": True,
            "selection": "clipboard",
            "format": "text/plain",
            "length": len(text),
            "bytes": len(encoded),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }
        if include_text:
            state["text"] = text
        return state

    def switch_window(
        self,
        window_id: Any = None,
        title: str = "",
        title_re: str = "",
        active: bool = False,
        index: int = 0,
        **kwargs: Any,
    ) -> str:
        """Focus a native window and make it the authoritative action target."""
        if active:
            try:
                window_id = _helpers._xdotool("getactivewindow")
            except Exception as exc:
                raise RuntimeError("Could not resolve the active window") from exc
        matches = []
        try:
            inventory = (
                self.list_desktop_windows()
                if window_id is not None or not self.window_process_pid()
                else self.list_windows()
            )
        except AccessibilityInventoryError as exc:
            if window_id is None:
                # The selector may name a window only the registry lists;
                # "not found" would be a claim about an unread inventory.
                raise
            # A native window id is matched against the X server's rows.
            inventory = exc.windows
        for window in inventory:
            if window_id is not None and str(window.get("window_id")) != str(window_id):
                continue
            if title and window.get("title") != title:
                continue
            if title_re and not re.search(title_re, str(window.get("title") or "")):
                continue
            if kwargs.get("atspi_root") is not None and window.get("atspi_root") != kwargs.get("atspi_root"):
                continue
            if kwargs.get("atspi_path") is not None and list(window.get("atspi_path") or []) != list(kwargs.get("atspi_path")):
                continue
            if kwargs.get("source") is not None and window.get("source") != kwargs.get("source"):
                continue
            matches.append(window)
        if index < 0 or index >= len(matches):
            raise RuntimeError(
                f"Window not found (window_id={window_id!r}, title={title!r}, "
                f"title_re={title_re!r}, index={index})"
            )
        target = matches[index]
        if target.get("source") == "atspi" or target.get("window_id") is None:
            attach_args = dict(target.get("attach") or {})
            adopted = self._adopt_atspi_window(
                title=target.get("title", ""),
                atspi_root=attach_args.get("atspi_root", target.get("atspi_root")),
                atspi_path=attach_args.get("atspi_path", target.get("atspi_path")),
                pid=target.get("pid"),
            )
            if not adopted:
                raise RuntimeError(
                    f"Could not adopt AT-SPI window {target.get('title')!r}"
                )
            self._app_accessibles = None
            self._walk_cache = None
            self._scene_tree_cache = {}
            return "atspi:focus"

        self._adopt_window(int(target["window_id"]))
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None
        self._scene_tree_cache = {}
        _helpers._xdotool("windowactivate", str(self._window_id), check=False)
        _helpers._xdotool("windowfocus", str(self._window_id), check=False)
        return "xdotool:windowfocus"

    def focus_bound_window(self) -> Optional[str]:
        """Bring the native window this backend is bound to forward.

        Not a selection: nothing is looked up, adopted or cleared, so a frame
        pinned beside the window by a paired attach stays pinned. ``None``
        when no native window is bound. An id that now names a window of
        another process is not brought forward in the bound window's place.
        """
        window_id = getattr(self, "_window_id", None)
        if not window_id:
            return None
        reused = self._attached_window_reused()
        if reused:
            raise InputError(f"{reused}; nothing was brought forward", outcome="not_applied")
        _helpers._xdotool("windowactivate", str(window_id), check=False)
        _helpers._xdotool("windowfocus", str(window_id), check=False)
        return "xdotool:windowfocus"

    def close_window(self) -> None:
        """Close the selected XID, not a window rediscovered by title or focus.

        Liveness and owner are preconditions of the request, not a lease
        across it. Their verification here is all this method does about
        the recipient; the request, its dispatch accounting and the
        confirmation of removal belong to the sink, which returns None only
        when removal of the exact XID was observed and otherwise raises
        :class:`InputError` with its own outcome.

        Each attempt is one :class:`~.pending_close.CloseRecord`, registered
        and given its own passive destruction watch before the sender runs.
        The record - not this call - is the fence: it outlives the return,
        keeps the selection it was made from, and retires only on its own
        genuine ``DestroyNotify`` or on the sender's positive removal witness
        for this attempt alone.
        """
        try:
            xid = int(str(getattr(self, "_window_id", None)), 0)
            if xid <= 0:
                raise ValueError
        except (TypeError, ValueError):
            raise InputError("No native X11 window to close") from None

        def liveness() -> str:
            try:
                return self.native_window_liveness(xid)
            except Exception:
                return "inconclusive"

        state = liveness()
        if state != "live":
            reason = "no longer exists" if state == "absent" else "could not be verified as live"
            raise InputError(f"The attached window {xid} {reason}; no close was dispatched")

        # native_window_liveness returns live for a watched XID only if its
        # own destruction watch is continuous. A watch on A says nothing
        # about a visited dialog B. Do not substitute an AT-SPI or launch PID.
        if xid not in (getattr(self, "_anchor_watch_requested", None) or ()):
            recorded = getattr(self, "_native_window_pid", None)
            if type(recorded) is not int or recorded <= 0:
                raise InputError(f"No owning PID was established for window {xid}; no close was dispatched")
            current = self._window_pid(xid)
            if type(current) is not int or current <= 0:
                raise InputError(f"Cannot read the current owning PID of window {xid}; no close was dispatched")
            if current != recorded:
                raise InputError(f"Window {xid} now belongs to PID {current}, not {recorded}; no close was dispatched")

        # Registered before entering the sender, including the interval in
        # which a released helper's reply can be lost.
        table = self._pending_close_table()
        grant = _authority.current_grant()
        origin = getattr(self, "_exact_native_anchor", None)
        if origin is None and grant is not None:
            # A named dismissal can visit a different XID even without an
            # exact anchor. Keep the grant's pre-visit selection as well.
            try:
                origin = int(str(grant.target_identity["intended"].get("window_id")), 0)
            except (TypeError, KeyError, ValueError):
                pass
        try:
            record = table.new_record(xid, origin or xid)
        except CloseCustodyLimit as exc:
            raise InputError(f"The close of {xid} was not dispatched: {exc}") from None
        try:
            # The attempt's own watch, armed before the request. The
            # attachment's anchor watch is never reused: its lifetime is the
            # binding's, and losing or re-arming it proves nothing about this
            # recipient.
            table.arm_watch(record)
        except BaseException:
            # Nothing was sent, so this attempt leaves no fence behind; a
            # proven pre-send refusal below does the same.
            record.inflight = False
            table.drop(record)
            raise
        try:
            _helpers._request_window_close(xid)
        except BaseException as exc:
            record.inflight = False
            if isinstance(exc, InputError) and exc.outcome == "not_applied":
                table.drop(record)  # This attempt only, never an earlier send.
            # Otherwise unresolved (or interrupted): the record stays.
            raise
        else:
            # Only the sender's positive, target-specific removal witness,
            # and only for this attempt: an earlier record for the same
            # numeric XID may have an observation gap.
            table.drop(record)
        finally:
            record.inflight = False

    def _pending_close_table(self) -> PendingCloseTable:
        """This backend's unresolved-close custody, created on first use.

        ``_pending_native_closes`` is that table's own mapping
        (``record_id -> record``), so a reader of the attribute and a caller
        of :meth:`pending_close_records` see the same records.
        """
        table = getattr(self, "_pending_close_store", None)
        if table is None:
            pending = getattr(self, "_pending_native_closes", None)
            if not isinstance(pending, dict):
                pending = self._pending_native_closes = {}
            table = self._pending_close_store = PendingCloseTable(pending)
        return table

    def _numeric_attach_close_records(self) -> Sequence[CloseRecord]:
        """Never read lost close custody as an empty set when offering a handoff."""
        table = getattr(self, "_pending_close_store", None)
        mapping = self._pending_native_closes
        if table is None and mapping is None:  # no close table has ever been needed
            return ()
        if not isinstance(mapping, dict) or table is None or table._records is not mapping:
            raise RuntimeError("inconsistent native close custody")
        records = self.pending_close_records()  # only a record's own watch can retire it
        if len(records) != len(mapping) or any(
            row is not stored or row.record_id != key
            or type(row.recipient) is not int or type(row.origin) is not int
            for row, (key, stored) in zip(records, mapping.items())
        ):
            raise RuntimeError("incomplete native close custody")
        return records

    def pending_close_records(self) -> List[CloseRecord]:
        """The unresolved close records still in force.

        Passive retirement first: a record whose own watch delivered a
        genuine ``DestroyNotify`` for its original recipient is removed. A
        record whose watch was lost, interrupted or never armed, or that
        reports only an unproven notification, stays - observation never
        invents a resolution.
        """
        table = getattr(self, "_pending_close_store", None)
        return [] if table is None else table.records()

    def close_app(self) -> None:
        """Refuse: terminating an application is not a window operation.

        The removed behaviour signalled a launched or attached process
        (SIGTERM, escalating to SIGKILL). That ends every window the
        process owns, cannot be confined to the selected surface, and the
        PID is client-published metadata rather than proof of identity.
        Nothing here sends a signal, records an effect, or releases launch
        custody.
        """
        raise RouteUnavailableError(
            "Linux close_app is not available: this backend will not signal "
            "an application process. Terminating the process is not a window "
            "operation - a window's removal is not application termination, "
            "and an X11/AT-SPI PID is not proof of identity - so no general "
            "force-close exists.",
            route=(
                "Select the window and close that one instead: windows, then "
                "attach its returned native row, then act "
                '{"type": "close_window"} (or dismiss_dialog with "close": true).'
            ),
        )

    def maximize(self) -> None:
        if self._window_id:
            # Alt+F10 is global keyboard input: admitted as a whole before
            # the activation that precedes it, best-effort only.
            _authority.check_effect(_authority.KEYBOARD_KEY, detail="maximize chord")
            _helpers._xdotool("windowactivate", str(self._window_id), check=False)
            _helpers._xdotool("key", "Alt+F10", check=False)

    def associate_popup_receipt(self, binding_generation: Optional[int] = None) -> Dict[str, Any]:
        """Exact popup-surface association receipt for the bound window.

        Runs inside the supervised a11y worker (AT-SPI isolation), bound
        to this backend's ``_window_id``. Returns the receipt as a
        JSON-safe dict; raises :class:`PopupAssociationError` when the
        exact relation cannot be proven. Read-only — never mutates the
        menu, the popup, or the parent attachment.
        """
        from .popup_association import PopupAssociationError, associate_popup

        window_id = getattr(self, "_window_id", None)
        if not window_id:
            raise PopupAssociationError(["backend has no bound native window id; refusing"])
        return associate_popup(window_id, binding_generation=binding_generation).to_dict()

    def popup_selection_hit_test(
        self, x: int, y: int, binding_generation: Optional[int] = None
    ) -> Dict[str, Any]:
        """Read-only WINDOW-coordinate mapping of popup-local (x, y).

        Runs inside the supervised a11y worker: re-derives the strict
        association, translates the popup-local point through the menu's
        verified WINDOW extents, and returns the unique actionable item's
        verified identity (provider path, role, extents). Never clicks.
        """
        from .popup_association import hit_test_popup_item

        window_id = getattr(self, "_window_id", None)
        if not window_id:
            from .popup_association import PopupAssociationError

            raise PopupAssociationError(
                ["backend has no bound native window id; refusing"]
            )
        return hit_test_popup_item(
            window_id, x=x, y=y, binding_generation=binding_generation
        )

    def popup_selection_arm(
        self, receipt: Dict[str, Any], frame_sha256: str
    ) -> Dict[str, Any]:
        """Arm the worker-owned one-slot popup selection watch.

        Bracketed arm inside the worker: read-only X lifetime watcher
        first, then association equality and fresh frame-hash equality,
        then a watcher drain. A newer arm replaces the slot; the worker
        restart clears it. Mutating classification: never auto-retried.
        """
        from .popup_association import arm_popup_watch

        window_id = getattr(self, "_window_id", None)
        if not window_id:
            from .popup_association import PopupAssociationError

            raise PopupAssociationError(
                ["backend has no bound native window id; refusing"]
            )
        return arm_popup_watch(window_id, receipt, frame_sha256)

    def popup_selection_dispatch(self, x: int, y: int, token: str) -> Dict[str, Any]:
        """Consume the armed watch: verify and click the mapped item.

        One worker round-trip that immediately before the exact
        accessible's do_action checks the lifetime watch, the full
        association, the frame hash, and the unique WINDOW-bounds
        mapping. Single-use — the slot is consumed even on refusal.
        """
        from .popup_association import dispatch_popup_selection

        window_id = getattr(self, "_window_id", None)
        if not window_id:
            from .popup_association import PopupAssociationError

            raise PopupAssociationError(
                ["backend has no bound native window id; refusing"]
            )
        return dispatch_popup_selection(window_id, x=x, y=y, token=token)

    def popup_selection_close(self, token: str) -> Dict[str, Any]:
        """Release the armed watch if present. Idempotent."""
        from .popup_association import close_popup_watch

        return close_popup_watch(token)
