"""AT-SPI control finding, text, and semantic action mixin."""

from __future__ import annotations

import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple
from ..roles import (
    ROW_SELECTABLE_ROLES,
    normalize_atspi_role,
    is_actionable,
    is_input,
)
from . import _helpers
from ._event_source import answered_no_such_object
from .walk_index import WalkIndexError, WalkNode, WalkTreeIndex
from ...platform.contracts import (
    ActionRefusedError,
    AuthorityRefusedError,
    InputError,
    RouteUnavailableError,
)
from ...platform import authority as _authority
from ...platform.dispatch_scope import auxiliary_scope, mark


# select_row climbs at most this many parents from a resolved node to find
# the row it sits in: cell -> row -> container covers GTK column views and
# tree tables without letting a form control reach a grid above the form.
_ROW_CLIMB_LIMIT = 3

#: The roles of an option, never a combo box a select_option chooses in
#: (normalized: a check, radio or tear-off menu item reads as menu item).
_OPTION_ROLES = frozenset({"list item", "menu item", "table cell", "tree item"})

#: Refusal code of a direct semantic text replacement aimed at a control
#: that exposes no EditableText interface (nothing was sent).
DIRECT_TEXT_ROUTE_UNAVAILABLE = "direct_text_route_unavailable"


class AtspiMixin:
    """AT-SPI tree walking, control finding, text, and semantic actions."""

    #: ``set_text(direct=True)`` is offered: exactly one object-addressed
    #: EditableText replacement on the resolved control, read back from that
    #: same object, with no focus, reveal or fallback tier around it.
    direct_text_replacement = True

    # ── AT-SPI tree access ──────────────────────────────────────────

    def _get_roots(self) -> List[Any]:
        """All AT-SPI application registrations for the attached pid.

        One process can hold several registrations — Avalonia's managed
        file chooser lives under a second registration of the SAME pid —
        so finds must seed from every registration, not the first match.
        Cached; invalidated alongside ``_app_accessible``.
        """
        if getattr(self, "_app_accessibles", None):
            return self._app_accessibles
        if not self._atspi:
            raise RuntimeError("AT-SPI not available")
        pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
        if pid:
            desktop = _helpers.Atspi.get_desktop(0)
            apps = []
            for i in range(desktop.get_child_count()):
                app = desktop.get_child_at_index(i)
                try:
                    if app and app.get_process_id() == pid:
                        apps.append(app)
                except Exception:
                    continue
            if apps:
                self._app_accessibles = apps
                return apps
        raise RuntimeError("No app accessible. Call launch() and find_window() first.")

    def _get_root(self):
        """Get the primary AT-SPI accessible for the app."""
        if getattr(self, "_app_accessible", None):
            return self._app_accessible
        if getattr(self, "_atspi_root", None) is not None:
            self._app_accessible = self._resolve_bound_frame()
            return self._app_accessible
        self._app_accessible = self._get_roots()[0]
        return self._app_accessible

    def _resolve_bound_frame(self):
        """Walk the bound ``atspi_root``/``atspi_path`` to the frame it names.

        The path is a position, not an identity: when the bound frame closes,
        a sibling inherits its index - measured live with two same-titled
        GNOME Text Editor frames, where the title cannot tell them apart
        either. When the attach pinned the
        frame's D-Bus address, the frame at the path must still carry it.
        """
        roots = self._get_roots()
        root_idx = getattr(self, "_atspi_root", None)
        if not isinstance(root_idx, int) or root_idx < 0 or root_idx >= len(roots):
            raise RuntimeError(
                f"AT-SPI root index {root_idx} is out of range (available: {len(roots)}); refusing stale identity"
            )
        acc = roots[root_idx]
        atspi_path = getattr(self, "_atspi_path", None)
        if atspi_path is not None:
            if not isinstance(atspi_path, (list, tuple)) or any(not isinstance(i, int) or i < 0 for i in atspi_path):
                raise RuntimeError(f"AT-SPI path {atspi_path!r} is malformed; refusing stale identity")
            for child_idx in atspi_path:
                try:
                    child = acc.get_child_at_index(child_idx)
                except Exception as exc:
                    raise RuntimeError(
                        f"AT-SPI path child index {child_idx} could not be resolved: {exc}"
                    ) from exc
                if child is None:
                    raise RuntimeError(
                        f"AT-SPI path child index {child_idx} is None (out of range); refusing stale identity"
                    )
                acc = child
        pinned = getattr(self, "_atspi_frame_address", None)
        if pinned:
            found = _helpers._accessible_address(acc)
            if found != pinned:
                raise RuntimeError(
                    f"AT-SPI root {root_idx} path {list(atspi_path or [])} no longer names "
                    f"the bound frame {pinned.get('object_path')!r} (it names "
                    f"{(found or {}).get('object_path')!r}); refusing stale identity"
                )
        return acc

    @property
    def _provider_family(self) -> str:
        cached = getattr(self, "_provider_family_cached", None)
        if cached:
            return cached
        try:
            from ...discover.linux import _provider_has_known_id_gap
            roots = self._get_roots()
            if _provider_has_known_id_gap(roots):
                self._provider_family_cached = "avalonia"
                return "avalonia"
            for root in roots:
                name = str(root.get_name() or "").casefold()
                if "kcalc" in name or "qt" in name:
                    self._provider_family_cached = "qt"
                    return "qt"
                if "gnome" in name or "gtk" in name or "gedit" in name:
                    self._provider_family_cached = "gtk"
                    return "gtk"
        except Exception:
            pass
        return "unknown"

    @_provider_family.setter
    def _provider_family(self, val: str) -> None:
        self._provider_family_cached = val

    def invalidate_caches(self, force: bool = False) -> None:
        """Drop cached AT-SPI state after a known UI mutation.

        Event revisions are advisory: Linux toolkits and compositors do not
        guarantee that every mutation emits an observable AT-SPI event.  A
        mutation boundary therefore always fails closed to a fresh walk.

        Under keep-alive authority, standard mutation boundaries clear
        cached tree structures but preserve the live event authority worker so
        subsequent snapshots avoid the worker spawn tax (~170ms/step). The
        authority is retired only when force=True, on backend teardown, or on
        PID/window mismatch.

        Do not authorize retention here from an action/provider pair. This
        method owns whole-scene caches; retaining them would require a
        span-addressed, gap-free certificate and targeted state refresh that
        this boundary does not receive. A future span implementation must use
        a separate API whose inputs identify the exact retained spans.
        """
        self._scene_tree_cache = {}
        self._walk_cache = None
        self._app_accessible = None
        self._app_accessibles = None
        self._cache_revision = -1
        # A mutation can be a maximize/restore/resize; never serve geometry
        # read before it.
        self._window_geometry_cache = None
        if force:
            retire_authority = getattr(self, "_retire_scene_cache_authority", None)
            if callable(retire_authority):
                retire_authority()
    def _try_subtree_splice(self, dirty_paths: List[List[int]]) -> bool:
        """Hierarchical subtree splice into the cached flat walk.

        Re-walks only event-named subtrees and atomically splices them into
        ``_walk_cache`` using ``WalkTreeIndex.replace()``. Fails closed
        (returns ``False``) on missing span metadata, invalid certificates,
        unproven change streams, dead peers, or when ``VTCU_WALK_CACHE=off``.
        """
        if os.environ.get("VTCU_WALK_CACHE", "").lower() == "off":
            return False
        cache = getattr(self, "_walk_cache", None)
        if not cache or len(cache) < 3:
            return False
        timestamp, old_entries, old_index = cache
        if old_index is None or not isinstance(old_index, WalkTreeIndex):
            return False
        if time.monotonic() - timestamp >= _helpers._TREE_CACHE_TTL:
            return False

        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is None or not getattr(watcher, "active", False):
            return False
        if not getattr(watcher, "certifies_gap_free_reads", False):
            return False
        if not dirty_paths:
            return False

        from collections import deque
        from ...discover.linux import (
            _common_ancestor_path,
            _get_automation_id,
            _provider_has_known_id_gap,
        )

        parsed_paths = [tuple(int(x) for x in p) for p in dirty_paths if p]
        if not parsed_paths:
            return False
        if len(parsed_paths) == 1:
            target_path = parsed_paths[0]
        else:
            target_path = _common_ancestor_path(parsed_paths)
        if not target_path:
            return False

        target_pos = old_index.position_of_path(target_path)
        if target_pos is None:
            return False

        roots = self._get_roots()
        root_idx = target_path[0]
        if root_idx >= len(roots):
            return False
        curr = roots[root_idx]
        for child_idx in target_path[1:]:
            try:
                if child_idx >= curr.get_child_count():
                    return False
                curr = curr.get_child_at_index(child_idx)
                if curr is None:
                    return False
            except Exception:
                return False

        skip_automation_ids = _provider_has_known_id_gap(roots)
        new_entries: List[Tuple[Any, str, str, str]] = []
        new_nodes: List[WalkNode] = []
        queue = deque([(curr, None)])

        while queue:
            node, rel_parent = queue.popleft()
            try:
                role = normalize_atspi_role(node.get_role_name() or "")
                name = node.get_name() or ""
                auto_id = (
                    _get_automation_id(node)
                    if (
                        not skip_automation_ids
                        and (is_actionable(role) or is_input(role))
                    )
                    else ""
                )
                pos = len(new_entries)
                new_entries.append((node, role, name, auto_id))
                new_nodes.append(
                    WalkNode(
                        parent=rel_parent,
                        role=role,
                        name=name,
                        auto_id=auto_id,
                    )
                )
                if role == "table cell":
                    continue
                for i in range(node.get_child_count()):
                    child = node.get_child_at_index(i)
                    if child:
                        queue.append((child, pos))
            except Exception:
                return False

        try:
            new_index = old_index.replace(target_pos, new_nodes)
        except Exception:
            return False

        doomed = set(old_index.descendant_positions(target_pos)) | {target_pos}
        kept_old = [p for p in range(len(old_entries)) if p not in doomed]
        insert_at = sum(1 for p in kept_old if p < target_pos)
        entries_kept = [old_entries[p] for p in kept_old]
        combined_entries = (
            entries_kept[:insert_at] + new_entries + entries_kept[insert_at:]
        )

        self._walk_cache = (time.monotonic(), combined_entries, new_index)
        if hasattr(watcher, "get_revision"):
            self._cache_revision = watcher.get_revision()
        return True

    def start_event_stream(self, callback, *, lightweight: bool = False):
        """Start native AT-SPI events for the attached application.

        The returned watcher owns a daemon event-loop thread and exposes
        ``stop()``, ``active``, and ``error``.  Session code degrades to full
        observations when AT-SPI is unavailable or registration fails.
        """
        if not self._atspi:
            raise RuntimeError("AT-SPI event stream is unavailable")
        from .events import LinuxAtspiEventWatcher

        pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
        if pid is None:
            raise RuntimeError("AT-SPI identity is unresolved")
        watcher = (
            LinuxAtspiEventWatcher(
                _helpers.Atspi,
                pid,
                callback,
                lightweight=True,
            )
            if lightweight
            else LinuxAtspiEventWatcher(_helpers.Atspi, pid, callback)
        ).start()
        if not watcher.active:
            raise RuntimeError(watcher.error or "AT-SPI event stream failed")
        self._semantic_event_watcher = watcher
        return watcher

    def _walk_tree_entries(self) -> List[Tuple[Any, str, str, str]]:
        """Flatten the AT-SPI tree once per TTL window.

        A full walk costs one DBus round trip per node per attribute (hundreds
        of nodes → tens of seconds). Semantic actions do several finds per
        call (focus, act, verify-poll), so the tree *structure* (node, role,
        name, automation id) is cached briefly; state is always read live
        from the cached accessible objects. Invalidated on find_window,
        window switches, and after every executed action.
        """
        now = time.monotonic()
        cache = getattr(self, "_walk_cache", None)
        watcher = getattr(self, "_semantic_event_watcher", None)
        watcher_active = watcher is not None and getattr(watcher, "active", False)
        if cache and now - cache[0] < _helpers._TREE_CACHE_TTL:
            return cache[1]
        if cache and watcher_active and (now - cache[0] < 10.0):
            if watcher.get_revision() == getattr(self, "_cache_revision", -1):
                return cache[1]
        from collections import deque
        from ...discover.linux import (
            _get_automation_id, _walk_budget_seconds, _walk_max_dead_nodes,
            _walk_max_nodes, _provider_has_known_id_gap,
        )

        roots = self._get_roots()
        # Avalonia's Linux provider has no AutomationId surface. Probing
        # get_attributes/get_id on every peer adds hundreds of synchronous
        # D-Bus calls and can turn one semantic click into a 30-second walk.
        # Scene discovery already applies this provider-qualified gap rule;
        # action selection must use the same rule. Unknown/GTK/Qt providers
        # continue to probe IDs normally.
        skip_automation_ids = _provider_has_known_id_gap(roots)
        # Bound the BFS itself so a dead/spinning peer cannot stall every
        # find.  Provider qualification above performs its own D-Bus reads;
        # charging those reads against a deadline captured before the probe
        # could exhaust the entire walk budget and return only the app/window
        # roots from a healthy GTK tree.
        deadline = time.monotonic() + _walk_budget_seconds()
        budget = _walk_max_nodes()
        max_dead = _walk_max_dead_nodes()
        entries: List[Tuple[Any, str, str, str]] = []
        nodes_meta: List[WalkNode] = []
        app_accessible = getattr(self, "_app_accessible", None)
        if app_accessible is not None:
            queue = deque([(app_accessible, None)])
        elif getattr(self, "_atspi_root", None) is not None:
            queue = deque([(self._resolve_bound_frame(), None)])
        else:
            queue = deque((root, None) for root in roots)
        dead_streak = 0
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None:
            watcher.suspend()
        try:
            while queue:
                if len(entries) >= budget or time.monotonic() >= deadline:
                    break
                node, parent_position = queue.popleft()
                try:
                    role = normalize_atspi_role(node.get_role_name() or "")
                    name = node.get_name() or ""
                    # Layout/application peers are never direct semantic
                    # mutation targets, and some GTK bridges block for their
                    # Attributes/Id calls even though child traversal is
                    # healthy.  Probe identifiers only where they can improve
                    # an actionable or input selector; name/role traversal of
                    # containers must not be held hostage by optional IDs.
                    auto_id = (
                        _get_automation_id(node)
                        if (
                            not skip_automation_ids
                            and (is_actionable(role) or is_input(role))
                        )
                        else ""
                    )
                    position = len(entries)
                    entries.append((node, role, name, auto_id))
                    nodes_meta.append(
                        WalkNode(
                            parent=parent_position,
                            role=role,
                            name=name,
                            auto_id=auto_id,
                        )
                    )
                    dead_streak = 0
                    # Table cells: skip child traversal only when the cell has its own
                    # native name. Composite cells with empty native names walk child
                    # renderers so native lookup resolves the actual child items.
                    if role == "table cell" and name:
                        continue
                    for i in range(node.get_child_count()):
                        child = node.get_child_at_index(i)
                        if child:
                            queue.append((child, position))
                except Exception:
                    # Consecutive failed reads mean the peer died; abort fast
                    # instead of paying the call timeout for every remaining node.
                    dead_streak += 1
                    if dead_streak >= max_dead:
                        break
                    continue
        finally:
            if watcher is not None:
                watcher.resume()
        self._walk_generation = getattr(self, "_walk_generation", 0) + 1
        if watcher_active:
            self._cache_revision = watcher.get_revision()
        else:
            self._cache_revision = -1
        try:
            walk_index = WalkTreeIndex.build(
                nodes_meta,
                generation=self._walk_generation,
                revision=self._cache_revision,
            )
        except WalkIndexError:
            # The index is advisory metadata; a malformed
            # capture must never break the walk itself.
            walk_index = None
        self._walk_cache = (now, entries, walk_index)
        return entries

    def _find_controls_at_bbox(
        self,
        bbox,
        *,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        text: str = "",
    ) -> List[Any]:
        """Resolve a fresh scene bbox to a live target through AT-SPI hit-test.

        The hit and its ancestor chain are validated against the semantic
        selector before use. Failure simply falls back to the bounded BFS;
        coordinates alone never authorize dispatch.
        """
        try:
            width = int(bbox.get("width") or 0)
            height = int(bbox.get("height") or 0)
            if width <= 0 or height <= 0:
                return []
            x = int(bbox["left"]) + width // 2
            y = int(bbox["top"]) + height // 2
        except (AttributeError, KeyError, TypeError, ValueError):
            return []
        del text  # Kept consistent with the legacy selector walk.
        # Scene bboxes are screen-space (the walk translates window-local
        # providers once, see discover._screen_aligned_bbox), so the
        # hit-test point is a screen coordinate. GTK4/Wayland providers
        # answer SCREEN hit-tests with the same fiction as get_extents —
        # the hit then simply misses and callers fall back to the bounded
        # BFS, which is the intended fail-closed path (no mutation from a
        # wrong-space point here; this is a read-only probe).
        pattern = re.compile(name_re, re.IGNORECASE) if name_re else None
        if _helpers.Atspi is None:
            return []
        coord_type = _helpers.Atspi.CoordType.SCREEN
        from ...discover.linux import _get_automation_id

        matches: List[Any] = []
        seen: set[int] = set()

        def consider(candidate: Any) -> None:
            current = candidate
            for _depth in range(24):
                if current is None or id(current) in seen:
                    break
                seen.add(id(current))
                try:
                    current_name = current.get_name() or ""
                    current_role = normalize_atspi_role(
                        current.get_role_name() or ""
                    )
                    current_id = (
                        _get_automation_id(current)
                        if automation_id
                        else ""
                    )
                    if (
                        (not automation_id or current_id == automation_id)
                        and (name is None or current_name == name)
                        and (pattern is None or pattern.search(current_name))
                        and (not role or current_role == role)
                    ):
                        matches.append(current)
                        if role or automation_id:
                            break
                except Exception:
                    pass
                try:
                    current = current.get_parent()
                except Exception:
                    break

        for root in self._get_roots():
            probes: List[Any] = []
            try:
                probes = [
                    root.get_child_at_index(index)
                    for index in range(min(8, root.get_child_count()))
                ]
            except Exception:
                pass
            # Application roots commonly do not implement Component and can
            # burn the full D-Bus timeout on get_accessible_at_point. Probe
            # their top-level windows first; retain the root as a bounded
            # compatibility fallback for providers that expose it directly.
            probes.append(root)
            for probe in probes:
                try:
                    consider(probe.get_accessible_at_point(x, y, coord_type))
                except Exception:
                    continue
                if matches and (role or automation_id):
                    return matches
        return matches

    def _find_control_at_path(
        self,
        *,
        atspi_root_index,
        atspi_index_path,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        text_discriminator: Optional[str] = None,
    ) -> List[Any]:
        """Follow a fresh provider path and revalidate semantic identity.

        Paths are cheap O(depth) locator hints emitted by the authoritative
        scene walk. They are deliberately insufficient on their own: a path
        that now resolves to a different name/role is rejected and the caller
        falls back to normal semantic lookup.
        """
        if not (automation_id or (name is not None) or name_re or role):
            return []
        try:
            root_index = int(atspi_root_index)
            path = tuple(int(value) for value in atspi_index_path)
        except (TypeError, ValueError):
            return []
        if root_index < 0 or len(path) > 64 or any(value < 0 for value in path):
            return []
        roots = self._get_roots()
        if root_index >= len(roots):
            return []
        candidate = roots[root_index]
        try:
            for child_index in path:
                candidate = candidate.get_child_at_index(child_index)
                if candidate is None:
                    return []
            candidate_name = candidate.get_name() or ""
            candidate_role = normalize_atspi_role(candidate.get_role_name() or "")
            candidate_id = ""
            if automation_id:
                from ...discover.linux import _get_automation_id
                candidate_id = _get_automation_id(candidate)
        except Exception:
            return []
        pattern = re.compile(name_re, re.IGNORECASE) if name_re else None
        if automation_id and candidate_id != automation_id:
            return []
        if name is not None and candidate_name != name:
            return []
        if pattern is not None and not pattern.search(candidate_name):
            return []
        if role and candidate_role != role:
            return []
        if text_discriminator is not None:
            from ...discover.linux import _get_text_content
            if (_get_text_content(candidate) or "") != text_discriminator:
                return []
        return [candidate]

    def _find_controls(
        self,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        text: str = "",
        index: int = 0,
    ) -> List[Any]:
        """Find AT-SPI accessibles matching selector criteria."""
        matches = []
        pattern = re.compile(name_re, re.IGNORECASE) if name_re else None
        for node, node_role, node_name, node_auto_id in self._walk_tree_entries():
            # Filter: skip nodes that don't match all given criteria
            skip = False
            if automation_id and node_auto_id != automation_id:
                skip = True
            elif name is not None and node_name != name:
                skip = True
            elif pattern and not pattern.search(node_name):
                skip = True
            elif role and node_role != role:
                skip = True
            if not skip:
                matches.append(node)

        return matches

    def _find_single(self, **kwargs) -> Any:
        """Find a single control. Raises if not found.

        When several accessibles match (e.g. a labelled container plus its
        inner text label), prefer the one that is actually actionable or has
        a valid bounding box, so clicks land on the intended target.

        Every resolution records, for the worker, the object instance it
        reached: provenance binds to that instance.
        """
        acc = self._locate_single(**kwargs)
        _authority.note_resolution(_helpers._accessible_address(acc))
        return acc

    def _locate_single(self, **kwargs) -> Any:
        index = kwargs.pop("index", 0)
        target_bbox = kwargs.pop("bbox", None)
        atspi_root_index = kwargs.pop("atspi_root_index", None)
        atspi_index_path = kwargs.pop("atspi_index_path", None)
        text_discriminator = kwargs.pop("text_discriminator", None)
        context = _authority.current_context()
        bound = getattr(context, "bound_node", None) if context is not None else None
        if bound is not None:
            # BOUND EXECUTION: the grant fixed ONE node at
            # admission. Discovery (bbox hit-test, global name/role search,
            # index choice among twins) never runs for it; the node is proven
            # at its bound position with its bound identity, or refused.
            return self._find_bound_node(bound)
        has_path = atspi_root_index is not None and atspi_index_path is not None
        results = (
            self._find_control_at_path(
                atspi_root_index=atspi_root_index,
                atspi_index_path=atspi_index_path,
                automation_id=kwargs.get("automation_id", ""),
                name=kwargs.get("name"),
                name_re=kwargs.get("name_re", ""),
                role=kwargs.get("role", ""),
                text_discriminator=text_discriminator,
            )
            if has_path
            else []
        )
        if not results:
            if has_path and kwargs.get("name") == "":
                raise RuntimeError(
                    f"Target control at path {atspi_index_path} failed identity validation; refusing stale dispatch"
                )
            results = (
                self._find_controls_at_bbox(target_bbox, **kwargs)
                if target_bbox
                else []
            )
        if not results:
            results = self._find_controls(**kwargs)
        if not results:
            raise RuntimeError(f"No control found matching {kwargs}")

        from ...discover.linux import _get_bounds

        def _score(acc):
            bbox = _get_bounds(acc) or {}
            width = bbox.get("width", 0) or 0
            height = bbox.get("height", 0) or 0
            left = bbox.get("left", 0) or 0
            top = bbox.get("top", 0) or 0
            valid = width > 0 and height > 0 and left >= 0 and top >= 0
            actionable = _helpers._action_count(acc) > 0
            if actionable and valid:
                return (3, width * height)
            if valid:
                return (2, width * height)
            return (1, 0)

        if target_bbox:
            def _distance(acc: Any) -> float:
                actual = self._authoritative_screen_bounds(acc) or {}
                if not actual.get("width") or not actual.get("height"):
                    return float("inf")
                actual_x = actual["left"] + actual["width"] / 2
                actual_y = actual["top"] + actual["height"] / 2
                target_x = target_bbox["left"] + target_bbox["width"] / 2
                target_y = target_bbox["top"] + target_bbox["height"] / 2
                return ((actual_x - target_x) ** 2 + (actual_y - target_y) ** 2) ** 0.5

            results = sorted(
                results,
                key=lambda acc: (
                    tuple(-value for value in _score(acc)),
                    _distance(acc),
                ),
            )
        else:
            results = sorted(results, key=_score, reverse=True)
        idx = min(index, len(results) - 1)
        return results[idx]

    @staticmethod
    def _bound_recipient() -> Optional[Dict[str, Any]]:
        """The node this request's grant bound at admission, or ``None``."""
        context = _authority.current_context()
        return getattr(context, "bound_node", None) if context is not None else None

    @staticmethod
    def _scoped_descendants(parent: Any, role: str, name: Optional[str] = None,
                            limit: int = 512) -> List[Any]:
        """The accessibles of normalized ``role`` (and ``name`` when given,
        the padding around a name aside) BENEATH ``parent`` in its own object
        graph - the only place a secondary lookup under an authorized
        recipient may look. A same-labelled control elsewhere in the tree is
        never a candidate."""
        return AtspiMixin._scoped_discovery(parent, role, name, limit)[0]

    @staticmethod
    def _scoped_discovery(parent: Any, role: str, name: Optional[str] = None,
                          limit: int = 512) -> Tuple[List[Any], List[str]]:
        """The ``_scoped_descendants`` walk, plus whether it
        is COMPLETE. ``gaps`` names every place the walk could not decide
        whether a node beneath ``parent`` is a match: a child count or a
        child it could not read, a node whose role it could not read, a node
        of ``role`` whose name it could not read, and a walk cut off at
        ``limit``. Matches already found are kept either way; only an empty
        ``gaps`` proves that no further match exists."""
        found: List[Any] = []
        gaps: List[str] = []
        queue: List[Any] = [parent]
        seen = 0
        while queue:
            if seen >= limit:
                gaps.append(f"the walk stopped at its {limit}-node limit with {len(queue)} node(s) unread")
                break
            node = queue.pop(0)
            seen += 1
            try:
                count = int(node.get_child_count() or 0)
            except Exception as exc:
                gaps.append(f"a child count could not be read ({type(exc).__name__})")
                continue
            for i in range(count):
                try:
                    child = node.get_child_at_index(i)
                    why = "none returned"
                except Exception as exc:
                    child, why = None, type(exc).__name__
                if child is None:
                    gaps.append(f"a child could not be read ({why})")
                    continue
                queue.append(child)
                try:
                    child_role = normalize_atspi_role(child.get_role_name() or "")
                except Exception as exc:
                    gaps.append(f"a node's role could not be read ({type(exc).__name__})")
                    continue
                if child_role != role:
                    continue
                try:
                    child_name = child.get_name() or ""
                except Exception as exc:
                    gaps.append(f"a {role}'s name could not be read ({type(exc).__name__})")
                    continue
                if name is not None and child_name.strip() != name.strip():
                    continue
                found.append(child)
        return found, gaps

    def _find_bound_node(self, bound: Dict[str, Any]) -> Any:
        """BOUND EXECUTION lookup: the ONE node the grant fixed
        at admission, proven at its bound AT-SPI position with its bound
        name/role/automation id/text and - when bound - its screen bounds.
        Its AT-SPI object instance (D-Bus bus name + object path) must be the
        one the admitting walk read; bounds are then only a
        stale-binding detector, never identity, and they detect nothing once
        an effect of this same grant applied (``own_effect_applied``): that
        effect may have moved the node, which is then still proven by its
        position and object instance.
        Anything short of that refuses ``not_applied`` before any effect: a
        same-named twin, a node now occupying the old path, a control now at
        the old bounds, and a rebuilt tree are never adopted. Recovery is
        re-observe and re-admit, never re-discovery."""
        def refuse(reason: str) -> InputError:
            return InputError(
                "bound node continuity failed: " + reason + "; the node this operation's grant bound "
                "at admission cannot be proven, and a bound node is never re-discovered by search "
                "(re-observe, then address a current element)",
                outcome="not_applied",
            )

        if not bound.get("provable"):
            raise refuse("the binding carries no AT-SPI position")
        name = bound.get("name")
        semantic = {
            "automation_id": str(bound.get("automation_id") or ""),
            "name": name if isinstance(name, str) else None,
            "role": str(bound.get("role") or ""),
        }
        if not (semantic["automation_id"] or semantic["name"] is not None or semantic["role"]):
            raise refuse("the binding names no identity to validate at its position")
        found = self._find_control_at_path(
            atspi_root_index=bound.get("atspi_root_index"),
            atspi_index_path=bound.get("atspi_index_path"),
            text_discriminator=bound.get("text_discriminator"),
            **semantic,
        )
        if len(found) != 1:
            raise refuse(f"no node with the bound identity is at path {bound.get('atspi_index_path')!r}")
        acc = found[0]
        # The slot is not the object. The walk that produced the
        # scene read the admitted node's D-Bus address; the node now at the
        # bound position must BE that object. A destroyed-and-recreated
        # control, or an identical replacement at the same path and bounds,
        # has a different object path and is refused.
        wanted = _authority.object_identity(bound.get(_authority.ATSPI_OBJECT_KEY))
        live = _authority.object_identity(_helpers._accessible_address(acc))
        if wanted is None or live is None or live != wanted:
            raise refuse("the node at the bound path is not the object instance admitted "
                         f"(admitted {wanted!r}, found {live!r})")
        box = bound.get("bbox")
        if box is not None and not bound.get("own_effect_applied"):
            live = self._authoritative_screen_bounds(acc)
            if live is None and not getattr(self, "_window_id", None):
                # No native window is bound, so no screen origin exists to
                # translate through: the walk that bound this node could only
                # read its window-local geometry (GTK4/Wayland answers every
                # screen query with a degenerate origin; see _get_bounds).
                # Continuity is judged in that same space. Identity was
                # already proven by the object instance above; bounds stay
                # the stale-binding detector they are.
                from ...discover.linux import _get_bounds

                live = _get_bounds(acc)
            if not _bounds_continuous(box, live):
                raise refuse("the node at the bound path is not at the bound screen bounds")
        return acc

    # ── Control info for selector scoring ────────────────────────────

    @staticmethod
    def _read_selected_value(acc: Any) -> Optional[str]:
        """Read a combo/list selection despite incomplete AT-SPI providers.

        Avalonia's Linux Selection provider can truthfully report one selected
        child while returning ``None`` for that child. Its collapsed combo
        presenter still exposes the selected item as a label descendant, so
        use that as a bounded fallback after the standard metadata paths.
        """
        try:
            attributes = acc.get_attributes() or {}
            if isinstance(attributes, dict):
                for key in ("item-status", "item_status", "value-text"):
                    value = str(attributes.get(key) or "").strip()
                    if value:
                        return value
        except Exception:
            pass

        try:
            selection = acc.get_selection()
            if selection:
                for index in range(selection.get_n_selected_children()):
                    child = selection.get_selected_child(index)
                    if child:
                        value = str(child.get_name() or "").strip()
                        if value:
                            return value
        except Exception:
            pass

        queue = [(acc, 0)]
        seen = {id(acc)}
        visited = 0
        while queue and visited < 32:
            node, depth = queue.pop(0)
            visited += 1
            if depth:
                try:
                    role = normalize_atspi_role(node.get_role_name() or "")
                    value = str(node.get_name() or "").strip()
                    if role in {"label", "text"} and value:
                        return value
                except Exception:
                    continue
            if depth >= 8:
                continue
            try:
                for index in range(node.get_child_count()):
                    child = node.get_child_at_index(index)
                    if child is not None and id(child) not in seen:
                        seen.add(id(child))
                        queue.append((child, depth + 1))
            except Exception:
                continue
        return None

    def _get_control_info(self, acc, max_chars: Optional[int] = None) -> Dict[str, Any]:
        """Extract a normalized info dict from an AT-SPI accessible.

        ``max_chars`` bounds the text read (``text`` carries at most that
        many characters, ``text_total`` the full count, ``text_truncated``
        says which); ``None`` keeps the unbounded read every internal
        caller already relies on."""
        from ...discover.linux import _get_automation_id, _get_states, _get_bounds

        states = _get_states(acc)
        info = {
            "automation_id": _get_automation_id(acc),
            "name": acc.get_name() or "",
            "role": normalize_atspi_role(acc.get_role_name() or ""),
            "bbox": _get_bounds(acc) or {},
            "states": states,
            "enabled": "enabled" in states or "sensitive" in states,
            "focused": "focused" in states,
            "selected": (
                True
                if "selected" in states
                else (False if "selectable" in states else None)
            ),
            "checked": True if "checked" in states else None,
            "pressed": True if "pressed" in states else None,
            "expanded": True if "expanded" in states else (
                False if "collapsed" in states else None
            ),
        }
        try:
            value_iface = acc.get_value()
            if value_iface:
                info["value"] = str(value_iface.get_current_value())
        except Exception:
            pass
        count = _helpers._text_character_count(acc)
        if count:
            end = count if max_chars is None else min(count, max(0, int(max_chars)))
            text = _helpers._text_read(acc, 0, end)
            if text:
                info["text"] = text
            if max_chars is not None and count > len(info.get("text") or ""):
                info["text_total"] = int(count)
                info["text_truncated"] = True
        elif count == 0 and (
            "editable" in states or info["role"] in {"edit", "password text"}
        ):
            # An emptied editable is a readable empty value, not an absent
            # one; without this a clearing write can only fail verification.
            info["text"] = ""
            if max_chars is not None:
                info["text_total"] = 0
                info["text_truncated"] = False
        if info["role"] in {"combo box", "list"}:
            selected_value = self._read_selected_value(acc)
            if selected_value:
                info["selected_value"] = selected_value
        return info

    def _window_geometry_ttl_s(self) -> float:
        """Cache TTL for :meth:`_window_geometry`; 0 disables caching.

        One ``xwininfo`` fork+exec per capture receipt is pure overhead in
        tight observe loops; a sub-second staleness window is bounded by
        the display-generation probe that already guards cached scenes.
        ``VTCU_WINDOW_GEOMETRY_TTL_MS`` overrides the default 1000 ms.
        """
        try:
            return max(
                0.0,
                float(os.environ.get("VTCU_WINDOW_GEOMETRY_TTL_MS", "1000"))
                / 1000.0,
            )
        except ValueError:
            return 1.0

    def _window_geometry(self) -> Dict[str, int]:
        """Return {x, y, width, height} of the managed window CLIENT area.

        Uses xwininfo because xdotool getwindowgeometry includes window-manager
        decorations.  xwd captures the client area, so the offset must match
        the client origin.

        Results are cached per window id for ``_window_geometry_ttl_s``
        seconds; failures are never cached.
        """
        if self._window_id:
            wid = str(self._window_id)
        elif getattr(self, "_atspi_window_title", ""):
            # Reached before the per-primitive refusals when an action
            # resolves coordinates first (scroll). Same impossibility, so it
            # must carry the same certainty: this once surfaced as an
            # untyped RuntimeError, which the finalizer read as mutation
            # uncertainty and published as terminal - a stop sign for a
            # dispatch that never happened.
            raise RouteUnavailableError(
                "native Wayland AT-SPI attachment has no X11 window "
                "geometry, so no screen coordinate can be derived",
                route=(
                    "Address controls semantically: act with "
                    '{"type": "click", "target": ...} or {"type": "click", '
                    '"name": ..., "role": ...}, and scroll_into_view to '
                    "bring one into view"
                ),
            )
        else:
            wid = _helpers._xdotool("getactivewindow")
            if not wid:
                raise RuntimeError("No window id set and no active window found")

        ttl = self._window_geometry_ttl_s()
        if ttl > 0:
            cache = getattr(self, "_window_geometry_cache", None)
            if (
                cache is not None
                and cache[0] == wid
                and time.monotonic() - cache[1] < ttl
            ):
                return dict(cache[2])

        geo = self._probe_window_geometry(wid)
        if ttl > 0:
            self._window_geometry_cache = (wid, time.monotonic(), geo)
        return dict(geo)

    def _fresh_window_geometry(self) -> Dict[str, int]:
        """Resolve geometry without authorizing a cached screen origin.

        Idle observation/tree work may use the bounded TTL above, but visual
        and OCR input translate a window-local match into a screen coordinate.
        Clear the cache at that authorization boundary so an external
        move/resize cannot turn a correct match into a wrong-target action.
        """
        self._window_geometry_cache = None
        return self._window_geometry()

    def _probe_window_geometry(self, wid: str) -> Dict[str, int]:
        """Freshly resolve the client-area geometry of ``wid``."""
        try:
            info = subprocess.run(
                ["xwininfo", "-id", wid],
                capture_output=True, text=True, timeout=5,
            )
            if info.returncode != 0:
                raise RuntimeError(info.stderr.strip() or "xwininfo failed")
            x = y = w = h = 0
            for line in info.stdout.splitlines():
                if "Absolute upper-left X:" in line:
                    x = int(line.split(":")[1].strip())
                elif "Absolute upper-left Y:" in line:
                    y = int(line.split(":")[1].strip())
                elif "Width:" in line:
                    w = int(line.split(":")[1].strip())
                elif "Height:" in line:
                    h = int(line.split(":")[1].strip())
            if w <= 0 or h <= 0:
                raise RuntimeError("xwininfo returned empty geometry")
            return {"x": x, "y": y, "width": w, "height": h}
        except (FileNotFoundError, RuntimeError, subprocess.SubprocessError, ValueError):
            # xwininfo not available — fall back to xdotool (may be off by
            # decoration size, but better than nothing)
            geo = _helpers._xdotool("getwindowgeometry", wid)
            x = y = w = h = 0
            for line in geo.splitlines():
                if "Position:" in line:
                    parts = line.split("Position:")[1].split("(")[0].strip()
                    x_str, y_str = parts.split(",")
                    x = int(x_str)
                    y = int(y_str)
                elif "Geometry:" in line:
                    parts = line.split("Geometry:")[1].strip()
                    w_str, h_str = parts.split("x")
                    w = int(w_str)
                    h = int(h_str)
            if w <= 0 or h <= 0:
                raise RuntimeError("Could not determine window geometry")
            return {"x": x, "y": y, "width": w, "height": h}

    def _authoritative_screen_bounds(self, acc: Any) -> Optional[Dict[str, int]]:
        """Return screen bounds, translating local bounds only with an X11 origin."""
        from ...discover.linux import _get_bounds

        atspi_mod = _helpers.Atspi
        if atspi_mod is None:
            raise RuntimeError("AT-SPI is not available in this process")
        screen_type = atspi_mod.CoordType.SCREEN
        window_type = atspi_mod.CoordType.WINDOW
        screen_box = _get_bounds(acc, coord_type=screen_type)
        if screen_box:
            return screen_box
        if not getattr(self, "_window_id", None):
            return None
        window_box = _get_bounds(acc, coord_type=window_type)
        if window_box is None:
            # No window-local answer either: nothing authoritative left.
            return None
        try:
            geo = self._fresh_window_geometry()
            dx, dy = int(geo["x"]), int(geo["y"])
            if int(geo["width"]) <= 0 or int(geo["height"]) <= 0:
                return None
        except Exception:
            # No authoritative screen origin to translate through: fail
            # closed rather than return window-local numbers as screen.
            return None
        # Window-local truth translated by the authoritative client-area
        # origin (dx == dy == 0 simply yields the same numbers).
        return {
            "left": int(window_box["left"]) + dx,
            "top": int(window_box["top"]) + dy,
            "right": int(window_box["right"]) + dx,
            "bottom": int(window_box["bottom"]) + dy,
            "width": int(window_box["width"]),
            "height": int(window_box["height"]),
        }

    def set_text(
        self,
        text: str = "",
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        index: int = 0,
        *,
        direct: bool = False,
        **kwargs,
    ) -> str | Dict[str, Any]:
        """Set text, retaining native post-write state when the provider exposes it.

        ``direct`` narrows the routes to one: the EditableText replacement on
        the control just resolved, then its readback from that same object
        (:meth:`_direct_text_write`). It never adds a route.
        """
        find_kwargs = dict(kwargs)
        if name is not None:
            find_kwargs["name"] = name
        acc = self._find_single(
            automation_id=automation_id,
            name_re=name_re,
            role=role,
            index=index,
            **find_kwargs,
        )
        if direct:
            return self._direct_text_write(acc, text)

        # Tier 1: AT-SPI EditableText interface (the correct write API).
        # The legacy Text.setContents path can silently no-op (Avalonia):
        # it returns without raising but leaves the content unchanged.
        # ``_editable_set_text`` answers False only when nothing applied (no
        # interface, or the provider declined); a write that may have landed
        # raises ``unknown`` and no later tier runs. The
        # receipt is read OUTSIDE any fallback handler: a failed readback of
        # an applied write is never a reason to write again.
        if _helpers._editable_set_text(acc, text):
            return self._text_write_receipt(acc, text, "atspi_editable_text")

        # An operation restricted by an earlier unresolved
        # effect (a GrabFocus that answered but whose focus never read back)
        # has exactly one write left - the direct EditableText call above, on
        # the object that focus addressed. Absent or declined, the write stops
        # here: the legacy setContents route and the click/keyboard tier are
        # further channels over an unresolved focus. The sinks refuse them
        # too; this names the stop at the route that owns it.
        _authority.stop_if_restricted(
            "set_text: the direct EditableText write was unavailable or declined, and the "
            "legacy Text.setContents and click/keyboard routes")

        # Tier 1b: legacy Text interface setContents (older toolkits). The
        # write is its own guarded effect and the provider's reply is
        # interpreted: False = declined, no reply = uncertain. Reading the
        # interface dispatches nothing; once setContents was dispatched a
        # raise is ``unknown`` and no keystroke tier follows.
        try:
            text_iface = acc.get_text()
            set_contents = getattr(text_iface, "setContents", None) if text_iface else None
        except Exception:
            set_contents = None
        if callable(set_contents):
            permit = _authority.require_effect(
                _authority.ATSPI_TEXT, detail="Text.setContents (legacy)",
                material={"text": text},
            )
            mark()  # setContents invocation is the dispatch fact.
            try:
                with permit.guarding():
                    legacy_result = set_contents(text)
            except Exception as exc:
                raise InputError(
                    f"Text.setContents was dispatched and its completion is unknown "
                    f"({type(exc).__name__}: {exc}); the text may be written. No other write route "
                    "was tried; re-observe before acting.",
                    outcome="unknown",
                ) from exc
            if legacy_result is False or legacy_result == 0:
                permit.declined("Text.setContents returned False")
            elif legacy_result is None:
                # A void reply names no fact about the write; the
                # readback receipt below is the real verdict.
                permit.uncertain("Text.setContents returned no interpretable reply")
            else:
                permit.applied("Text.setContents answered True")
            return self._text_write_receipt(acc, text, "atspi_text")

        self._refuse_xdotool_for_native_wayland(
            "set_text: no EditableText interface and xdotool keystroke "
            "injection cannot reach a Wayland-native window",
            route=(
                "This target is not a text control on this attachment: "
                "re-observe and type into one that reports an editable role, "
                "or act on the control that owns the value"
            ),
        )

        # Tier 2: click + keyboard entry. Coordinates must be
        # screen-authoritative, and the keystrokes may only flow after the
        # click verifiably left the FOCUSED state on the exact target — a
        # bad-coordinate click (or a click absorbed elsewhere) must fail
        # closed, never spray text at whatever grabbed focus instead.
        # Global keyboard input has no exact route: the whole
        # tier - focus click, clear chord, keystrokes - is admitted before
        # its first preparation effect, and only a best-effort grant lists
        # it. A grant that does not refuses here, before the click is sent.
        _authority.check_effect(_authority.POINTER_BUTTON, detail="set_text focus click")
        _authority.check_effect(_authority.KEYBOARD_KEY, detail="set_text clear chord")
        _authority.check_effect(_authority.KEYBOARD_TEXT, detail="text entry by keystroke")
        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            cx = bbox["left"] + bbox["width"] // 2
            cy = bbox["top"] + bbox["height"] // 2
            # The warp and the click exist to put focus on the target; they
            # are not the text write the caller asked for.
            with auxiliary_scope():
                _helpers._xdotool("mousemove", str(cx), str(cy), check=True)
                _helpers._xdotool("click", "1", check=True)
            time.sleep(0.1)
            if not _helpers._component_is_focused(acc):
                raise RuntimeError(
                    "set_text: click did not land on the target "
                    "(fresh FOCUSED state read-back failed); refusing to "
                    f"type {text!r} into an unverified focus owner"
                )
            # Clear existing text, then enter the new value. type_text uses
            # clipboard paste for long/multiline text so it cannot hit the
            # xdotool subprocess timeout.
            _helpers._xdotool("key", "ctrl+a", check=False)
            _helpers._xdotool("key", "Delete", check=False)
            return self.type_text(text)

        raise RuntimeError("Cannot set text: no text interface and no bbox")

    def _direct_text_write(self, acc: Any, text: str) -> Dict[str, Any]:
        """One object-addressed replacement, chosen before any preparation.

        The control was resolved freshly by the caller (a bound node is
        re-proven at the worker's ingress) and the text is bound to that
        object in the write's own effect material. Eligibility is read
        first and sends nothing: a control without EditableText refuses
        typed, naming the focus-and-keyboard route the caller may request
        instead. Then exactly one write: a declined write stops here, and a
        write that raised is ``unknown`` (``_editable_set_text``); no
        Text.setContents, focus, click or keystroke tier follows either.
        The receipt reads the written object itself, never a re-found peer.
        """
        if not _helpers._editable_text_available(acc):
            raise RouteUnavailableError(
                "type: the control exposes no EditableText interface, so the direct "
                "semantic replacement cannot write it; nothing was sent",
                route=(
                    "type with real_focus: true focuses the control first and may enter "
                    "the text by keyboard once that focus is verified"
                ),
                code=DIRECT_TEXT_ROUTE_UNAVAILABLE,
            )
        if not _helpers._editable_set_text(acc, text):
            raise InputError(
                "EditableText.set_text_contents answered False: the provider declined the "
                "direct replacement; no other route was tried",
                outcome="not_applied",
            )
        from ...discover.linux import _edit_window_target

        receipt = self._text_write_receipt(acc, text, "atspi_editable_text")
        key = _edit_window_target(acc)
        if key is not None:
            receipt["_edit_window_target"] = key
        return receipt

    def _text_write_receipt(self, acc: Any, expected: str, method: str) -> Dict[str, Any]:
        """Read the written peer, never re-find its possibly changed label."""
        state = None
        try:
            for attempt in range(3):
                clear = getattr(acc, "clear_cache", None)
                if callable(clear):
                    clear()
                state = self._get_control_info(acc)
                if "defunct" in state.get("states", []):
                    raise RuntimeError("The written accessible became defunct")
                values = [str(state[key]) for key in ("value", "text")
                          if state.get(key) is not None]
                if values and (all(value == "" for value in values) if expected == ""
                               else expected in values):
                    break
                if attempt < 2:
                    time.sleep(0.2)
        except Exception as exc:
            raise InputError(f"Native text readback failed after dispatch: {exc}", outcome="unknown") from exc
        return {"method": method, "control_state": state}

    def focus(self, **sel: Any) -> str:
        """Focus a control without invoking its primary action."""
        semantic_only = bool(sel.pop("semantic_only", False))
        acc = self._find_single(**sel)
        from ...discover.linux import _get_states

        # A control whose provider publishes a state set holding neither
        # FOCUSABLE nor FOCUSED cannot hold focus. GrabFocus on the
        # work-order fixture's confirmation text (GTK 4) raised an AT-SPI
        # error after dispatch, which reads as possibly applied, and the
        # round's stop gate refused every later call; a declined grab would
        # have fallen through to the click below. Nothing is sent. A state
        # set that cannot be read decides nothing.
        states = set(_get_states(acc))
        if states and not states & {"focusable", "focused"}:
            if semantic_only:
                # The caller's own EditableText write does not need focus.
                return "atspi_focus_unavailable"
            try:
                name = str(acc.get_name() or "")
                role = normalize_atspi_role(acc.get_role_name() or "")
            except Exception:
                name, role = "", "control"
            label = f"'{name}' ({role})" if name else f"this {role}"
            raise InputError(
                f"{label} cannot take keyboard focus: its provider lists no "
                "FOCUSABLE state, so no focus was sent and nothing was clicked",
                outcome="not_applied",
            )
        # Only a grab that left no applied or uncertain row
        # may hand over to the coordinate click below - whether it raised or
        # returned an unverified False; the ledger decides.
        watermark = _authority.effect_watermark()
        try:
            if _helpers._component_grab_focus(acc):
                return "atspi_focus"
        except Exception as exc:
            _authority.stop_if_uncertain_since(watermark, exc, "focus")
        if semantic_only:
            # No fallback channel follows: the caller's own EditableText write
            # does not need focus (GTK may publish FOCUSED a tick later).
            # A grab that answered (applied) or may have
            # applied and did not read back is NOT a clean miss. The operation
            # is restricted, for the rest of its life and in every process, to
            # the direct EditableText write on the very object this grab
            # addressed - the caller cannot fall through to pointer or keyboard
            # entry, whichever route it takes next. A declined grab or one that
            # never dispatched leaves no such row and keeps every route.
            unresolved = [row for row in _authority.effects_since(watermark)
                          if row.get("outcome") in (_authority.APPLIED, _authority.MAY_HAVE_APPLIED)]
            if unresolved:
                kinds = ", ".join(sorted({f"{r.get('kind')} ({r.get('outcome')})" for r in unresolved}))
                # A one-shot capability bound to this grant, plan
                # step, admitted material and object - consumed by the first
                # write the sink admits, never reusable.
                _authority.continuation_capability(
                    _authority.ATSPI_TEXT, _authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                    _authority.resolved_object_now(),
                    f"focus: {kinds} and the target's focus never read back",
                )
                return "atspi_focus_unverified"
            return "atspi_focus_unavailable"
        # The coordinate tier below IS a second channel.
        _authority.stop_if_uncertain_since(watermark, None, "focus")
        self._refuse_xdotool_for_native_wayland(
            "focus: grab_focus failed and the xdotool coordinate fallback "
            "cannot reach a Wayland-native window",
            # type calls this on its own target, so the route must never
            # name type back (two providers stalled
            # on 'type focuses its own target' after type was refused).
            route=(
                "this control refuses native focus (GrabFocus unsupported); "
                "act on a control that advertises an action, or in a cell "
                "started with --keyboard-input use compositor_focus and an "
                "advertised chord"
            ),
        )
        bbox = self._authoritative_screen_bounds(acc)
        if not bbox:
            raise RuntimeError(f"Control cannot be focused: {sel}")
        # Captured BEFORE the click: afterwards, "what the WM held when we
        # clicked" is unrecoverable, and that is the signal separating a
        # missed click from a compositor that focused nothing.
        wm_before = _helpers._focus_journal_wm_active()
        # A FRESH interval: the grab record already consumed and owns its
        # own events, and a persistent queue would otherwise let events
        # from before this click be read as its consequences.
        _helpers._focus_journal_arm_events()
        _helpers._focus_journal_drain()
        clicked_at = time.monotonic()
        click_abs_ms = _helpers._focus_journal_ms()
        self.click_at(
            bbox["left"] + bbox["width"] // 2,
            bbox["top"] + bbox["height"] // 2,
        )
        landed = _helpers._component_is_focused(acc)
        # Stamped HERE, not at write time below: computed after the poll it
        # reported ~986ms for a read that happened at ~475ms, leaving the
        # event list undecidable against it (measured).
        immediate_ms = round((time.monotonic() - clicked_at) * 1000, 2)
        if not landed:
            # Both grab legs already failed, so this click IS the focus
            # contract. Record what the refusal cannot say for itself -
            # whether the WM held focus anywhere, and whether focus
            # arrived after the read. The verdict below is unchanged.
            samples, first_true = _helpers._focus_journal_poll(acc, clicked_at)
            _helpers._focus_journal_write({
                "leg": "fallback_click",
                "bbox": dict(bbox),
                # Shares the event stream's base, so every event can be
                # placed relative to the click.
                "click_abs_ms": click_abs_ms,
                "immediate_focused": False,
                "immediate_ms": immediate_ms,
                "samples": samples,
                "first_true_ms": first_true,
                "wm_active_before": wm_before,
                "wm_active_after": _helpers._focus_journal_wm_active(),
                "events": _helpers._focus_journal_drain(),
            })
            raise RuntimeError(
                "Fallback focus could not be verified on the requested "
                "target. This failure does not establish its cause or "
                "invalidate the requested target. The requested action is "
                "stopped rather than proceeding without verified focus."
            )
        return "xdotool:focus"

    def toggle(self, checked: Optional[bool] = None, **sel: Any) -> Dict[str, Any]:
        """Toggle a checkable control, optionally to an idempotent state."""
        acc = self._find_single(**sel)
        before = self._get_control_info(acc)
        current = next(
            (
                before[key]
                for key in ("checked", "selected", "pressed", "expanded")
                if before.get(key) is not None
            ),
            None,
        )
        if checked is not None and current is not None and bool(current) == checked:
            return {"method": "noop:already_set", "before": bool(current)}
        refused = self._gtk3_menu_item_refusal(acc, sel.get("name"))
        if refused is not None:
            raise refused
        method = self._invoke_accessible_action(
            acc,
            preferred=("toggle", "check" if checked is not False else "uncheck", "click", "press"),
        )
        return {
            "method": method,
            "before": None if current is None else bool(current),
        }

    def set_expanded(self, expanded: bool, **sel: Any) -> Dict[str, Any]:
        """Expand or collapse a control to a requested state."""
        acc = self._find_single(**sel)
        before = self._get_control_info(acc).get("expanded")
        if before is not None and bool(before) == expanded:
            return {"method": "noop:already_set", "before": before}
        preferred = ("expand", "open", "show") if expanded else ("collapse", "close", "hide")
        method = self._invoke_accessible_action(acc, preferred=preferred + ("click", "press"))
        return {"method": method, "before": before}

    # ── Object-addressed scrolling on an AT-SPI frame binding ────────
    #
    # A frame binding claims no native window, so no wheel can be sent for
    # it, and GTK 4.22 answers ``Component.scroll_to`` with a provider error
    # (measured on the work-order fixture). The scroller's own scroll
    # bar does take an object-addressed write: ``Value.set_current_value``
    # on the bar that is a direct child of the scroll pane that is an
    # ANCESTOR OBJECT of the resolved target. Nothing is addressed by index
    # or by screen position: the bar is reached from the admitted target
    # through its own parents, the distance is the target's own overhang
    # read in window-local extents, and the effect counts only when the
    # bar's value is read back changed.

    #: Nested scrollers repaired in one call, innermost first.
    _SCROLLER_STEPS = 4

    @staticmethod
    def _window_box(acc: Any) -> Optional[Dict[str, int]]:
        """Window-local extents of ``acc``; ``None`` when unreadable or empty."""
        coord = getattr(getattr(_helpers.Atspi, "CoordType", None), "WINDOW", None)
        if coord is None:
            return None
        from ...discover.linux import _get_bounds

        box = _get_bounds(acc, coord_type=coord)
        if not box or box["width"] <= 0 or box["height"] <= 0:
            return None
        return box

    @staticmethod
    def _raw_role(acc: Any) -> str:
        try:
            return str(acc.get_role_name() or "").strip().casefold()
        except Exception:
            return ""

    def _in_view(self, acc: Any) -> bool:
        """Whether ``acc`` already lies inside every ancestor up to its
        top-level window, by window-local extents. Reads only.

        A proof, never an estimate: ``False`` when a parent or its extents
        cannot be read, when the chain does not end at an application, or
        when any ancestor's box does not contain the target's. A control a
        scroller clips sits outside that scroller's box, so it never passes."""
        target = self._window_box(acc)
        if target is None:
            return False
        current, window_seen = acc, False
        for _ in range(64):
            try:
                current = current.get_parent()
            except Exception:
                return False
            if current is None:
                return False
            if self._raw_role(current) == "application":
                return window_seen
            box = self._window_box(current)
            if box is None or not (box["left"] <= target["left"] and box["top"] <= target["top"]
                                   and box["right"] >= target["right"] and box["bottom"] >= target["bottom"]):
                return False
            window_seen = True
        return False

    def _scrollbar_step(self, acc: Any) -> Optional[Dict[str, Any]]:
        """The innermost ancestor scroll pane that clips ``acc``, with the
        axis and signed distance that would contain it. Reads only.

        What is contained is the target's row - the outermost ancestor below
        the scroll pane whose extents contain the target's and still fit the
        pane - because a toolkit's extents for a control nested in a padded
        row can sit a few pixels off what it paints (GTK 4.22: 2 px measured)
        while the row's are exact; the session proves the same unit
        (``SessionActMixin._frame_scroll_unit``). A target with no such
        ancestor is its own unit.

        ``None`` when the unit sits inside every ancestor scroll pane, has
        none, or any geometry on the way is unreadable (an unreadable
        viewport is never guessed around)."""
        target = self._window_box(acc)
        if target is None:
            return None
        ancestors: List[Dict[str, int]] = []
        current = acc
        for _ in range(64):
            try:
                current = current.get_parent()
            except Exception:
                return None
            if current is None:
                return None
            if self._raw_role(current) != "scroll pane":
                box = self._window_box(current)
                if box is not None:
                    ancestors.append(box)
                continue
            viewport = self._window_box(current)
            if viewport is None:
                return None
            unit = target
            for box in ancestors:
                if box["width"] > viewport["width"] or box["height"] > viewport["height"]:
                    break  # the scrolled content itself: nothing above is a row
                if (box["left"] <= unit["left"] and box["top"] <= unit["top"]
                        and box["right"] >= unit["right"] and box["bottom"] >= unit["bottom"]):
                    unit = box
            ancestors.append(viewport)
            if unit["bottom"] > viewport["bottom"]:
                axis, delta = "vertical", float(unit["bottom"] - viewport["bottom"])
            elif unit["top"] < viewport["top"]:
                axis, delta = "vertical", float(unit["top"] - viewport["top"])
            elif unit["right"] > viewport["right"]:
                axis, delta = "horizontal", float(unit["right"] - viewport["right"])
            elif unit["left"] < viewport["left"]:
                axis, delta = "horizontal", float(unit["left"] - viewport["left"])
            else:
                continue
            size = "height" if axis == "vertical" else "width"
            return {"scroller": current, "axis": axis, "delta": delta,
                    "oversized": unit[size] > viewport[size]}
        return None

    def _scroll_by_scrollbar(self, acc: Any, sel: Dict[str, Any], step: Dict[str, Any]) -> bool:
        """One verified scroll-bar write for ``step``. ``True`` when the
        bar's value was read back changed; a clean miss raises
        ``not_applied`` and an unresolved write ``unknown``. A miss marked
        ``scroll_bar_absent`` means this scroller offers no bar to write at
        all, as opposed to a bar that has nowhere left to go."""
        def miss(reason: str, *, absent: bool = False) -> InputError:
            error = InputError(
                f"Control cannot be scrolled into view: {sel} ({reason}); nothing was sent",
                outcome="not_applied",
            )
            error.scroll_bar_absent = absent
            return error

        if step["oversized"]:
            raise miss("it is larger than its scroller's viewport")
        state = "VERTICAL" if step["axis"] == "vertical" else "HORIZONTAL"
        scroller = step["scroller"]
        bars = []
        try:
            for index in range(min(int(scroller.get_child_count()), 32)):
                child = scroller.get_child_at_index(index)
                if (child is not None and self._raw_role(child) == "scroll bar"
                        and _helpers._live_states(child, state)):
                    bars.append(child)
        except Exception as exc:
            raise miss(f"its scroller's children could not be read: {type(exc).__name__}: {exc}",
                       absent=True) from exc
        if len(bars) != 1:
            raise miss(f"its scroller exposes {len(bars)} {step['axis']} scroll bars, not exactly one",
                       absent=True)
        bar = bars[0]
        try:
            getter = getattr(bar, "get_value_iface", None) or getattr(bar, "get_value", None)
            value = getter() if callable(getter) else None
            before = float(value.get_current_value())
            low, high = float(value.get_minimum_value()), float(value.get_maximum_value())
        except Exception as exc:
            raise miss(f"its scroll bar's Value interface could not be read: {type(exc).__name__}: {exc}",
                       absent=True) from exc
        wanted = min(high, max(low, before + float(step["delta"])))
        if abs(wanted - before) < 0.5:
            raise miss("its scroller is already at its limit in that direction")
        watermark = _authority.effect_watermark()
        answer: Optional[str] = None
        try:
            with _authority.effect(_authority.ATSPI_SCROLL, detail="Value.set_current_value") as permit:
                mark()  # set_current_value on the scroll bar is an AT-SPI write.
                try:
                    value.set_current_value(wanted)
                except Exception as exc:
                    # The provider's answer that it has no object at the bar's
                    # own path: it ran no handler, so nothing scrolled.
                    if not answered_no_such_object(exc, bar):
                        raise
                    answer = str(getattr(exc, "message", exc))
                    after = before
                    permit.declined(f"Value.set_current_value answered {answer!r}")
                else:
                    after = float(value.get_current_value())
                    # The read-back is the acknowledgement: a bar that did not
                    # move never records as an applied scroll.
                    if abs(after - before) >= 0.5:
                        permit.applied(f"scroll bar value {before:g} -> {after:g}")
                    else:
                        permit.declined(f"scroll bar value stayed {after:g}")
        except AuthorityRefusedError:
            raise
        except Exception as exc:
            _authority.stop_if_uncertain_since(watermark, exc, "scroll_into_view")
            raise miss(f"{type(exc).__name__}: {exc} before any scroll was dispatched") from exc
        if answer is not None:
            raise InputError(
                f"Control cannot be scrolled into view: {sel} (its scroll bar's "
                f"Value.set_current_value was answered {answer!r}, so no handler ran and nothing "
                "scrolled)",
                outcome="not_applied",
            )
        return abs(after - before) >= 0.5

    def scroll_into_view(self, **sel: Any) -> str:
        """Reveal a control through an object-addressed AT-SPI scroll.

        A control whose extents already lie inside every ancestor up to its
        window needs no reveal: nothing is sent (``noop:already_in_view``).
        GTK 4.22 answers every ``Component.scroll_to`` with a provider
        error, which would leave a scroll that never happened unresolved and
        end the caller's operation.

        On a frame binding whose target is clipped by an ancestor scroll
        pane, the pane's own scroll bar is written (see above), innermost
        scroller first. A scroller that offers no single bar to write
        leaves ``Component.scroll_to`` as before; a bar that is at its
        limit or did not move is a clean ``not_applied`` (``scroll_to``
        cannot pass a limit, and on GTK 4.22 it only turns that clean answer
        into an unresolved provider error); an unresolved write ends the
        call."""
        acc = self._find_single(**sel)
        if self._in_view(acc):
            return "noop:already_in_view"
        if not getattr(self, "_window_id", None):
            moved = 0
            for _ in range(self._SCROLLER_STEPS):
                step = self._scrollbar_step(acc)
                if step is None:
                    break
                try:
                    applied = self._scroll_by_scrollbar(acc, sel, step)
                except InputError as exc:
                    if moved and getattr(exc, "outcome", None) == "not_applied":
                        break  # scrolls already read back stand; the caller verifies
                    if getattr(exc, "scroll_bar_absent", False):
                        break
                    raise
                if not applied:
                    if moved:
                        break
                    raise InputError(
                        f"Control cannot be scrolled into view: {sel} (its scroll bar's value did "
                        "not change)",
                        outcome="not_applied",
                    )
                moved += 1
            if moved:
                return "atspi_scrollbar_value"
        watermark = _authority.effect_watermark()
        # A clean miss is typed ``not_applied`` HERE, where
        # it is known - an untyped error from a mutating method is classified
        # ``unknown`` at the worker boundary, and the caller's reveal would
        # then stop the whole write over a scroll that never happened. Reading
        # the Component interface dispatches nothing.
        try:
            component = acc.get_component()
            scroll_to = getattr(component, "scroll_to", None)
        except Exception as exc:
            raise InputError(
                f"Control cannot be scrolled into view: {sel} (its Component interface could not "
                f"be read: {type(exc).__name__}: {exc}); nothing was sent",
                outcome="not_applied",
            ) from exc
        if not callable(scroll_to):
            raise InputError(
                f"Control cannot be scrolled into view: {sel} (it exposes no Component.scroll_to); "
                "nothing was sent",
                outcome="not_applied",
            )
        scroll_type = getattr(getattr(_helpers.Atspi, "ScrollType", None), "ANYWHERE", 0)
        answer = "answered False"
        try:
            with _authority.effect(_authority.ATSPI_SCROLL, detail="Component.scroll_to") as permit:
                # At invocation, inside the admitted effect: a scroll the guard
                # refused was never invoked and leaves no dispatch fact.
                mark()  # Component.scroll_to is an AT-SPI write.
                try:
                    scrolled = bool(scroll_to(scroll_type))
                except Exception as exc:
                    # The provider's answer that it has no object at this
                    # control's own path: it ran no handler, so nothing
                    # scrolled. Qt 6 answers ScrollTo so on live, showing
                    # controls, since it does not implement it.
                    if not answered_no_such_object(exc, acc):
                        raise
                    scrolled = False
                    message = str(getattr(exc, "message", exc))
                    answer = f"was answered {message!r}, so no handler ran and nothing scrolled"
                    permit.declined(f"Component.scroll_to answered {message!r}")
                else:
                    # The provider's bool reply is the acknowledgement: a
                    # False never records as an applied scroll.
                    if scrolled:
                        permit.applied("Component.scroll_to answered True")
                    else:
                        permit.declined("Component.scroll_to returned False")
        except AuthorityRefusedError:
            raise
        except Exception as exc:
            # A scroll_to that raised after its sink admitted
            # it may have scrolled; say so, never the generic "cannot be
            # scrolled" a caller would treat as a clean miss and fall past.
            _authority.stop_if_uncertain_since(watermark, exc, "scroll_into_view")
            raise InputError(
                f"Control cannot be scrolled into view: {sel} ({type(exc).__name__}: {exc} before "
                "any scroll was dispatched)",
                outcome="not_applied",
            ) from exc
        if scrolled:
            return "atspi_component_scroll"
        # The provider ANSWERED: a declined effect, nothing scrolled.
        raise InputError(
            f"Control cannot be scrolled into view: {sel} (Component.scroll_to {answer})",
            outcome="not_applied",
        )

    def select_combo(
        self,
        value: str = "",
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        index: int = 0,
        bbox: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> str:
        """Select a value in a combo box."""
        find_kwargs = dict(kwargs)
        if name is not None:
            find_kwargs["name"] = name
        if bbox is not None:
            find_kwargs["bbox"] = bbox
        acc = self._find_single(
            automation_id=automation_id,
            name_re=name_re,
            role=role or "combo box",
            index=index,
            **find_kwargs,
        )
        # An option is not a combo box: the expansion click below would land
        # on it and choose it, and its subtree holds no option to select, so
        # the reply could only say the outcome is unknown. Refused before any
        # input; the session sends a select_option on an option of an open
        # list to that list's combo box.
        found_role = normalize_atspi_role(self._raw_role(acc))
        if found_role in _OPTION_ROLES:
            raise InputError(
                f"select_option chooses an option of a combo box, and the control it was sent "
                f"to is itself an option ({found_role}); nothing was clicked. Send it to the "
                "option's combo box, with the option's name as value.",
                outcome="not_applied",
            )

        def _one_option(candidates: List[Any], describe: Any, outcome: str = "not_applied",
                        note: str = "") -> None:
            # The grant admitted "this combo's option labelled
            # V". Two distinct options that match equally are two recipients;
            # neither is chosen by position or proximity.
            if len(candidates) > 1:
                raise InputError(
                    f"Option {value!r} is ambiguous in this combo: "
                    f"{len(candidates)} options match ({describe}); no option was selected." + note,
                    outcome=outcome,
                )

        def label_of(item: Any) -> str:
            try:
                return item.get_name() or ""
            except Exception:
                return ""

        def not_the_value(item: Any, outcome: str, note: str) -> InputError:
            # One contract for every tier: the grant admitted
            # the option labelled exactly ``value``; a ranked partial or
            # case-folded match is another string and is never selected.
            return InputError(
                f"The only option matching {value!r} is labelled {label_of(item)!r}, which is not "
                "the admitted value; no option was selected (name the option exactly)." + note,
                outcome=outcome,
            )

        # The Selection tier and the popup tier below are two
        # ways of DISCOVERING this combo's options, not two authorities, and
        # neither takes precedence. A value is unambiguous only when every
        # match either tier finds is ONE recipient, counted by its AT-SPI
        # object instance (D-Bus bus name + object path),
        # never by label, role, index or position. One object
        # seen through both tiers, or along two paths of one tier, is one
        # recipient; an object whose address cannot be read is only ever
        # itself. Two distinct objects refuse, whichever tier each came from.
        def distinct(matches: List[Tuple[str, Any]]) -> List[Tuple[str, Any]]:
            recipients: Dict[Any, Tuple[str, Any]] = {}
            for match in matches:
                identity = _authority.object_identity(_helpers._accessible_address(match[1]))
                recipients.setdefault(identity if identity is not None else id(match[1]), match)
            return list(recipients.values())

        # A tier that could not be read completely is never
        # read as a tier with no further option. Each tier returns what it
        # read AND every place it could not read (``gaps``); what it did read
        # is never discarded because a later read failed.
        #
        # Tier 1: the AT-SPI Selection interface on the combo's
        # own children. Its only write, ``Selection.select_child(i)``, names
        # the option by a mutable container index, and no AT-SPI primitive
        # binds that index to the option object, so it is never dispatched
        # (see _helpers._withhold_index_selection). The children are still
        # read: their matches are recipients like any other. The tier does
        # not apply only when the combo has no Selection interface (AT-SPI
        # answers None, or the object model has no accessor at all); an
        # interface read that RAISES leaves the tier unknown, not absent.
        def selection_tier() -> Tuple[List[tuple], List[str]]:
            getter = getattr(acc, "get_selection", None)
            if getter is None:
                return [], []
            try:
                selection = getter()
            except Exception as exc:
                return [], [f"the combo's Selection interface could not be read ({type(exc).__name__})"]
            if not selection:
                return [], []
            try:
                count = int(acc.get_child_count() or 0)
            except Exception as exc:
                return [], [f"the combo's child count could not be read ({type(exc).__name__})"]
            named: List[tuple] = []
            gaps: List[str] = []
            for i in range(count):
                try:
                    child = acc.get_child_at_index(i)
                    why = "none returned"
                except Exception as exc:
                    child, why = None, type(exc).__name__
                if not child:
                    gaps.append(f"Selection child {i} could not be read ({why})")
                    continue
                try:
                    label = child.get_name() or ""
                except Exception as exc:
                    gaps.append(f"Selection child {i}'s label could not be read ({type(exc).__name__})")
                    continue
                named.append((i, label, child))
            return named, gaps

        # Tier 2: the combo's own options, invoked by their own action.
        # An option is resolved ONLY in this combo's own object
        # graph (its descendants). The combo is the authorized recipient; an
        # item elsewhere in the tree - another combo's, a nav list's, a popup
        # whose ownership no AT-SPI relation proves, or an OCR pixel - is never
        # selected in its place, whether the grant bound the combo or named it.
        def popup_tier() -> Tuple[List[tuple], List[str]]:
            items, found_gaps = self._scoped_discovery(acc, "list item")
            named: List[tuple] = []
            gaps = list(found_gaps)
            for item in items:
                try:
                    label = item.get_name() or ""
                except Exception as exc:
                    gaps.append(f"an option's label could not be read ({type(exc).__name__})")
                    continue
                named.append((item, label, item))
            return named, gaps

        def matches(named: List[tuple]) -> List[Tuple[str, Any]]:
            return distinct([(label, obj) for _, label, obj in _helpers._match_options(named, value)])

        def unread(gaps: List[str]) -> str:
            return "; ".join(gaps[:3]) + (f"; and {len(gaps) - 3} more" if len(gaps) > 3 else "")

        def resolve(outcome: str, note: str) -> Tuple[List[Tuple[str, Any]], List[Tuple[str, Any]]]:
            """Both tiers' matches, refused unless each tier was read
            completely, each match is exact, and all of them together name at
            most one recipient."""
            selection_named, selection_gaps = selection_tier()
            option_named, option_gaps = popup_tier()
            gaps = selection_gaps + option_gaps
            if gaps:
                # An incomplete discovery is never proof that
                # no further candidate exists, and it never erases what was
                # read. Two distinct exact-label objects already read are an
                # established ambiguity; otherwise the recipient set is
                # unknown. Either way nothing is selected, and neither is a
                # "no such option".
                read = distinct([(label, obj) for _, label, obj in selection_named + option_named
                                 if label == value])
                if len(read) > 1:
                    raise InputError(
                        f"Option {value!r} is ambiguous in this combo: {len(read)} distinct objects "
                        "already read are labelled exactly that (neither tier is preferred), and "
                        f"discovery was also incomplete ({unread(gaps)}); an unread option never "
                        "erases one that was read. No option was selected." + note,
                        outcome=outcome,
                    )
                raise InputError(
                    f"Option {value!r} was not resolved in this combo: recipient discovery was "
                    f"incomplete ({unread(gaps)}), so whether another option carries that label is "
                    "unknown. This is not a no-match; no option was selected." + note,
                    outcome=outcome,
                )
            chosen = matches(selection_named)
            _one_option(chosen, "Selection children", outcome, note)
            if chosen and chosen[0][0] != value:
                raise not_the_value(chosen[0][1], outcome, note)
            options = matches(option_named)
            _one_option(options, "options of this combo", outcome, note)
            if options and options[0][0] != value:
                raise not_the_value(options[0][1], outcome, note)
            if len(distinct(chosen + options)) > 1:
                raise InputError(
                    f"Option {value!r} is ambiguous in this combo: a Selection child and a distinct "
                    "option in the combo's own subtree are both labelled exactly that (two "
                    "recipients; neither tier is preferred); no option was selected." + note,
                    outcome=outcome,
                )
            return chosen, options

        # Preflight, before any input: options the combo already exposes are
        # judged now, so an ambiguous or inexact value, or a discovery that
        # could not be completed, refuses with nothing dispatched.
        chosen, preflight = resolve("not_applied", "")
        if chosen and not preflight:
            # The option is reachable only through the withheld index write:
            # refuse before any input (no expansion click, no effect row).
            _helpers._withhold_index_selection("Selection.select_child")

        expanded_here = False
        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            expanded = self._get_control_info(acc).get("expanded") is True
            if not expanded:
                self.click_at(
                    bbox["left"] + bbox["width"] // 2,
                    bbox["top"] + bbox["height"] // 2,
                )
                expanded_here = True
                # The click just opened the popup; drop the cached walk so
                # the poll below can see the newly appeared list items.
                self.invalidate_caches()

        # After this operation's own expansion click the combo's state has
        # changed (its popup may be open): a later refusal is partial, never
        # "not applied".
        after = "unknown" if expanded_here else "not_applied"
        partial = (" The combo's own expansion click was dispatched and its popup may be "
                   "open; re-observe before acting.") if expanded_here else ""
        deadline = time.time() + 3.0
        attempts = 0
        # Guarantee at least two polls: the first may be a cold-cache walk
        # that outlives the deadline by itself. Each poll re-judges BOTH
        # tiers: the option is invoked only while the complete
        # set names one recipient, and only when both tiers were read
        # completely; an incomplete poll refuses at once with the
        # expansion's partial outcome. A Selection-only match stays
        # unaddressable and is never dispatched.
        while time.time() < deadline or attempts < 2:
            attempts += 1
            _chosen, items = resolve(after, partial)
            if items:
                label, option = items[0]
                try:
                    method = self._invoke_accessible_action(
                        option, preferred=("select", "click", "press", "activate"),
                        material={"value": label},
                    )
                except InputError as exc:
                    # After this operation's own expansion click
                    # an option that cannot be invoked is a partial outcome.
                    if expanded_here and getattr(exc, "outcome", None) == "not_applied":
                        raise InputError(str(exc) + "." + partial, outcome="unknown") from exc
                    raise
                return self._dismiss_selected_combo_popup(acc, method)
            time.sleep(0.15)
        raise InputError(
            f"Could not select {value!r} in combo box: no option with that label is in the "
            "combo's own AT-SPI subtree; an item elsewhere (another list, an unowned popup, "
            "screen text) is never selected in its place." + partial,
            outcome=after,
        )

    def _dismiss_selected_combo_popup(self, combo: Any, method: str) -> str:
        """Close a popup left open by a selection-only list-item action.

        Avalonia exposes dropdown items with only an AT-SPI ``select`` action.
        That action updates the value but leaves the popup expanded, unlike a
        physical click. The combo box's own collapse action closes it: it is
        addressed to the control this operation was admitted for. Escape,
        which goes to whatever holds the focus, is pressed only where the
        combo box publishes no such action, and a ``select_option`` grant
        admits no key, so on Avalonia it was refused and the list stayed
        open. Cleanup is best-effort because a failed dismissal must not turn
        a known-applied selection into a replayable failure; the method says
        which happened.
        """
        if not method.endswith(":select"):
            return method
        try:
            if self._get_control_info(combo).get("expanded") is not True:
                return method
            closing = ("collapse", "close", "hide")
            names = [str(name).casefold() for name in _helpers._action_names(combo)]
            if any(wanted in name for name in names for wanted in closing):
                # Never a click or a press: those would open a list that had
                # closed by itself.
                self._invoke_accessible_action(combo, preferred=closing)
                deadline = time.time() + 1.0
                while True:
                    self.invalidate_caches()
                    if self._get_control_info(combo).get("expanded") is not True:
                        return f"{method}+collapse"
                    if time.time() >= deadline:
                        return f"{method}+popup_open"
                    time.sleep(0.1)
            self.press_key("Escape")
            self.invalidate_caches()
            return f"{method}+escape"
        except Exception:
            return f"{method}+popup_open"

    def select_option(self, value: str = "", **sel: Any) -> str:
        """Semantic alias for combo-box selection."""
        return self.select_combo(value=value, **sel)

    def select_row(
        self,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
        **sel: Any,
    ) -> Dict[str, Any]:
        """Select a DataGrid/table row by visible descendant values.

        The selector names the container, and ``where``/``row_text``/
        ``row_index`` pick the row inside it. A selector that resolves to a
        row itself (a chooser sidebar ``list item``, a ``table row``) is
        also accepted with no row keys: the row's parent is the container
        and the resolved row is the one selected. That is the shape the
        native-Wayland click refusal advertises,
        so it has to work.
        """
        climbed_from = None
        try:
            grid = self._find_single(**sel)
            if not where and not row_text and row_index is None:
                climbed_from = grid
                grid, row_index = self._row_container(grid)
            index, row, text = self._find_row(
                grid, where=where, row_text=row_text, row_index=row_index
            )
        except Exception as exc:
            raise InputError(
                f"AT-SPI row lookup failed: {exc}", outcome="not_applied"
            ) from exc
        if climbed_from is not None and self._bound_recipient() is not None:
            # The row a bound row/cell selects IS that node or its
            # own ancestor - the same object instance, never another row that
            # merely shares its slot (index in parent) and name.
            chain = self._ancestor_objects(climbed_from)
            live = _authority.object_identity(_helpers._accessible_address(row))
            if live is None or live not in chain:
                raise InputError(
                    "the row selected is not the admission-bound row or the row containing the "
                    "admission-bound cell (a different object at the same slot); nothing was selected",
                    outcome="not_applied",
                )
        if not _helpers._is_accessible_enabled(row):
            raise ActionRefusedError("AT-SPI row selection target is not enabled")
        table = _helpers._table_interface(grid)
        # A Table or Selection container's selection is
        # addressed only by index, so that route refuses route_unqualified
        # before any read (_helpers._withhold_index_selection); it never
        # falls through. A row that is itself a cell of a table managing its
        # descendants is selected by addressing that object and proving it
        # (_helpers._select_addressed_cell); otherwise only a row with neither
        # interface is selected, by its own object-addressed action.
        method = None
        if table is not None:
            if _helpers._table_row_of_cell(row) is not None and _helpers._native_select(row):
                method = "atspi_selection"
            else:
                _helpers._select_table_row(table, index)
        if method is None:
            _helpers._native_select(row)
            method = self._invoke_accessible_action(
                row, preferred=("select", "click", "press", "activate")
            )
        try:
            selected = self._get_control_info(row).get("selected")
        except Exception:
            selected = None
        identity_verified = False
        try:
            verify_index, _, verify_text = self._find_row(
                grid, where=where, row_text=row_text, row_index=index
            )
            identity_verified = verify_index == index and verify_text == text
        except Exception:
            pass
        return {
            "method": method,
            "row_index": index,
            "row_text": text,
            "selected": selected,
            "row_identity_verified": identity_verified,
        }

    @staticmethod
    def _ancestor_objects(acc: Any) -> set:
        """Object instances of ``acc`` and its ancestors within the row climb."""
        found = set()
        node = acc
        for _ in range(_ROW_CLIMB_LIMIT + 1):
            identity = _authority.object_identity(_helpers._accessible_address(node))
            if identity is not None:
                found.add(identity)
            try:
                node = node.get_parent()
            except Exception:
                node = None
            if node is None:
                break
        return found

    def _row_container(self, acc: Any) -> tuple[Any, int]:
        """Resolve a selector that landed in a row to ``(container, row_index)``.

        A GTK column view names its cells, not its rows, so the address a
        ``find`` hands back for a file-chooser folder is the cell inside the
        row (proven model-free on Papers 50.2). Climb from the resolved node until an
        ancestor is a row of its own container, bounded so a stray control
        deep in a form never selects an unrelated grid row.

        Raises RuntimeError when no ancestor within the bound is a row the
        row walk recognises, so the caller's "row lookup failed" names it.
        """
        node = acc
        parent_role = "no parent"
        for _ in range(_ROW_CLIMB_LIMIT):
            try:
                parent = node.get_parent()
            except Exception:
                parent = None
            if parent is None:
                break
            parent_role = repr(normalize_atspi_role(parent.get_role_name() or ""))
            try:
                wanted = (int(node.get_index_in_parent()), str(node.get_name() or ""))
            except Exception:
                wanted = None
            for index, row in enumerate(self._accessible_rows(parent)):
                try:
                    seen = (int(row.get_index_in_parent()), str(row.get_name() or ""))
                except Exception:
                    continue
                if row is node or (wanted is not None and seen == wanted):
                    return parent, index
            node = parent
        raise RuntimeError(
            "select_row needs a container plus where/row_text/row_index, or a "
            "selector that resolves to a row or a cell inside one; this control "
            f"is not in a row of its parent ({parent_role})"
        )

    def _find_row(
        self,
        grid: Any,
        *,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
    ) -> tuple[int, Any, str]:
        """Locate a DataGrid/table row by visible descendant values.

        Returns ``(index, row_accessible, row_text)``; raises RuntimeError
        when no row matches.
        """
        table = _helpers._table_interface(grid)
        rows = self._accessible_rows(grid)
        column_count = table.get_n_columns() if table is not None else 0
        constraints = []
        for column, value in (where or {}).items():
            column_index = self._column_index_for(grid, str(column))
            if column_index is None:
                raise RuntimeError(
                    f"DataGrid column not found for where key {column!r} "
                    f"(headers: {self._column_headers(grid)})"
                )
            constraints.append((str(column), column_index, str(value).casefold()))

        candidates = []
        for index, row in enumerate(rows):
            if table is not None:
                cells = [row] + [
                    table.get_accessible_at(index, column)
                    for column in range(1, column_count)
                ]
                if any(cell is None for cell in cells):
                    raise RuntimeError(f"AT-SPI table row {index} has unavailable cells")
                text = " | ".join(dict.fromkeys(
                    self._accessible_text(cell) for cell in cells
                ))
            else:
                text = self._accessible_text(row)
                cells = self._row_cells(row)
            if constraints and any(
                column_index >= len(cells)
                or expected not in self._accessible_text(cells[column_index]).casefold()
                for _, column_index, expected in constraints
            ):
                continue
            if row_text and row_text.casefold() not in text.casefold():
                continue
            candidates.append((index, row, text))
        if row_index is not None:
            candidates = [item for item in candidates if item[0] == int(row_index)]
        if not candidates:
            raise RuntimeError(
                f"DataGrid row not found (where={where}, row_text={row_text!r}, "
                f"row_index={row_index})"
            )
        if len(candidates) > 1:
            raise RuntimeError(
                f"DataGrid row is ambiguous: {len(candidates)} rows matched "
                f"where={where}, row_text={row_text!r}; add row_index or "
                "more column constraints"
            )
        return candidates[0]

    def select_cell(
        self,
        column: Optional[str] = None,
        column_index: Optional[int] = None,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
        **sel: Any,
    ) -> Dict[str, Any]:
        """Select a DataGrid cell: row by value matchers, cell by column.

        The row is found exactly like :meth:`select_row`; the cell is then
        picked by ``column_index`` or by matching a ``column header``-role
        descendant's name (``column``). Avalonia exposes a DataGridRow as a
        ``table cell`` whose children are the cell peers, ordered by column.
        """
        try:
            grid = self._find_single(**sel)
            index, row, text = self._find_row(
                grid, where=where, row_text=row_text, row_index=row_index
            )
        except Exception as exc:
            raise InputError(
                f"AT-SPI row lookup failed: {exc}", outcome="not_applied"
            ) from exc
        cells = self._row_cells(row)
        if column_index is None:
            column_index = self._column_index_for(grid, str(column or ""))
            if column_index is None:
                raise RuntimeError(
                    f"DataGrid column not found: {column!r} "
                    f"(headers: {self._column_headers(grid)})"
                )
        column_index = int(column_index)
        if not 0 <= column_index < len(cells):
            raise RuntimeError(
                f"DataGrid column index {column_index} out of range "
                f"({len(cells)} cells in row {index})"
            )
        cell = cells[column_index]
        method = self._invoke_accessible_action(
            cell, preferred=("select", "click", "press", "activate")
        )
        try:
            selected = self._get_control_info(cell).get("selected")
        except Exception:
            selected = None
        return {
            "method": method,
            "row_index": index,
            "row_text": text,
            "column_index": column_index,
            "cell_text": self._accessible_text(cell),
            "selected": selected,
        }

    @staticmethod
    def _row_cells(row: Any) -> List[Any]:
        """Cells in native column order, or direct cells of a tree-backed row."""
        table_row = _helpers._table_row_of_cell(row)
        if table_row is not None:
            table, index = table_row
            cells = [
                table.get_accessible_at(index, column)
                for column in range(table.get_n_columns())
            ]
            if any(cell is None for cell in cells):
                raise RuntimeError(f"AT-SPI table row {index} has unavailable cells")
            return cells
        cells = []
        try:
            count = row.get_child_count()
        except Exception:
            return cells
        for i in range(count):
            try:
                child = row.get_child_at_index(i)
                if child is None:
                    continue
                role = normalize_atspi_role(child.get_role_name() or "")
            except Exception:
                continue
            if role == "table cell":
                cells.append(child)
        return cells

    def _column_headers(self, grid: Any) -> List[str]:
        """Column header names in tree order (empty when none are exposed)."""
        headers = []
        queue = [(grid, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 8 or current is None:
                continue
            if current is not grid:
                try:
                    role = normalize_atspi_role(current.get_role_name() or "")
                except Exception:
                    role = ""
                # ``normalize_atspi_role`` intentionally maps toolkit-specific
                # column-header roles to the cross-platform ``header item``.
                # Compare against that normalized vocabulary here.
                if role == "header item":
                    try:
                        headers.append(str(current.get_name() or ""))
                    except Exception:
                        headers.append("")
                    continue
            try:
                queue.extend(
                    (current.get_child_at_index(i), depth + 1)
                    for i in range(current.get_child_count())
                )
            except Exception:
                pass
        return headers

    def _column_index_for(self, grid: Any, column: str) -> Optional[int]:
        """Unique column index matching ``column`` (exact, then substring)."""
        needle = column.casefold()
        if not needle:
            return None
        headers = self._column_headers(grid)
        exact = [
            index for index, header in enumerate(headers)
            if header.casefold() == needle
        ]
        matches = exact or [
            index for index, header in enumerate(headers)
            if needle in header.casefold()
        ]
        if len(matches) > 1:
            raise RuntimeError(
                f"DataGrid column is ambiguous: {column!r} matched "
                f"{[headers[index] for index in matches]}"
            )
        if matches:
            return matches[0]
        return None

    def activate(self, **sel: Any) -> str:
        """Invoke a control's default action without a mouse (AT-SPI
        'activate'/'press' action; falls back to a bbox click). A GTK 3 push
        button is pressed with its keyboard focus and Space instead, as a
        click presses it (``_press_gtk3_button``), and a GTK 3 menu item is
        refused as a click is (``_gtk3_menu_item_refusal``)."""
        acc = self._find_single(**sel)
        pressed = self._press_gtk3_button(acc, sel.get("name"))
        if pressed is not None:
            return pressed
        refused = self._gtk3_menu_item_refusal(acc, sel.get("name"))
        if refused is not None:
            raise refused
        return self._invoke_accessible_action(
            acc, preferred=("activate", "press", "click", "select")
        )

    def _read_value_text(self, acc: Any, *, attempts: int = 3, delay: float = 0.2) -> Optional[str]:
        """Read a control's value/text with a bounded retry.

        Used for write verification: the AT-SPI tree can lag briefly after an
        EditableText/Value write (and a loaded peer can time out on a single
        read), so a one-shot read reports "unreadable" far too often. Reads
        through the accessible already in hand — no second tree walk. Returns
        None when the control genuinely exposes nothing after all attempts.
        """
        for attempt in range(max(1, attempts)):
            try:
                value_iface = acc.get_value()
                if value_iface:
                    return str(value_iface.get_current_value())
            except Exception:
                pass
            count = _helpers._text_character_count(acc)
            if count is not None:
                text = _helpers._text_read(acc, 0, count)
                if text is not None:
                    return text
            if attempt + 1 < attempts:
                time.sleep(delay)
        return None

    def set_value(self, value: Any = None, **sel: Any) -> Dict[str, Any]:
        """Set a control's value programmatically.

        Numeric values go through the AT-SPI Value interface (sliders,
        spinners, progress); anything else falls back to the text interface
        (same as :meth:`set_text`). Returns ``{"method": ..., "read_back": ...}``
        where ``read_back`` is the post-write value read through the same
        accessible (None when the control exposes no readable value).
        """
        acc = self._find_single(**sel)
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            numeric = None
        if numeric is not None:
            # Reading the Value interface dispatches nothing: a failure there
            # leaves the text path eligible. Once ``set_current_value`` was
            # dispatched, a raise means it MAY have applied and no second
            # write route runs; only an answered decline
            # falls through to the text interface.
            try:
                value_iface = acc.get_value()
            except Exception:
                value_iface = None
            if value_iface:
                accepted: Any = None
                try:
                    with _authority.effect(
                        _authority.ATSPI_VALUE, detail="Value.set_current_value",
                        # The verbatim admitted value, not the coerced float:
                        # the guard compares it against the request's own
                        # spelling of the same number.
                        material={"value": value},
                    ) as permit:
                        # At invocation, inside the admitted effect: a write the
                        # guard refused leaves no dispatch fact.
                        mark()  # set_current_value is an AT-SPI Value write.
                        accepted = value_iface.set_current_value(numeric)
                        if accepted is False or accepted == 0:
                            permit.declined("Value.set_current_value returned False")
                        elif accepted is None:
                            pass  # void reply: uninterpretable, stays may_have_applied
                        else:
                            permit.applied("Value.set_current_value answered True")
                except (AuthorityRefusedError, InputError):
                    raise
                except Exception as exc:
                    raise InputError(
                        f"Value.set_current_value({numeric!r}) was dispatched and its completion is unknown "
                        f"({type(exc).__name__}: {exc}); the value may be set. No other write route was "
                        "tried; re-observe before acting.",
                        outcome="unknown",
                    ) from exc
                if not (accepted is False or accepted == 0):
                    try:
                        read_back = self._read_value_text(acc)
                    except Exception:
                        read_back = None
                    return {"method": "atspi_value", "read_back": read_back}
                # The provider answered that it did not set the value: nothing
                # applied, so the text-interface path may run.
        written = self.set_text(text=str(value), **sel)
        if isinstance(written, dict):
            state = written["control_state"]
            return {"method": written["method"], "read_back": state.get("value", state.get("text"))}
        return {"method": written, "read_back": self._read_value_text(acc)}

    def invoke_menu_item(self, path: Optional[List[str]] = None, **kwargs: Any) -> Dict[str, Any]:
        """Invoke a (possibly nested) menu item by its label path.

        Each segment is found among visible ``menu``/``menu item``-role
        accessibles and invoked; between hops the caches are dropped and a
        short settle lets the popup appear. Raises naming the first segment
        that never appeared. A segment names its item as it reads, without
        the padding a toolkit may add around the name: Mousepad's are
        "Save As...      ".

        A path that ends at a GTK 3 menu item, on a binding with a native
        window, invokes nothing: the item is refused, naming the shortcut it
        publishes (``_gtk3_menu_item_refusal``). GTK 3 lists a menu's items
        while it is closed, so the whole path is found before anything runs.
        """
        segments = [str(segment).strip() for segment in (path or []) if str(segment).strip()]
        if not segments:
            raise RuntimeError("invoke_menu_item requires a non-empty path")
        refused = self._gtk3_menu_path_refusal(segments)
        if refused is not None:
            raise refused
        method = ""
        parent: Any = None
        for depth, segment in enumerate(segments):
            acc = None
            deadline = time.time() + 3.0
            while acc is None and time.time() < deadline:
                # Segment N+1 is looked up only beneath the
                # segment N the path already invoked. Every
                # segment - the first one tree-wide - must name ONE eligible
                # recipient across the whole eligible role set ("menu item"
                # and "menu" together); role order never picks between two
                # objects carrying the label.
                matches = self._menu_path_matches(segment, parent)
                if len(matches) > 1:
                    raise InputError(
                        f"Menu path segment {' > '.join(segments[:depth + 1])!r} is ambiguous: "
                        f"{len(matches)} menus/menu items carry that label"
                        + (" beneath the previous segment; the earlier path segments were invoked and "
                           "a menu may be open - re-observe before acting" if parent is not None
                           else "; nothing was invoked"),
                        outcome="not_applied" if depth == 0 else "unknown",
                    )
                if matches:
                    acc = matches[0]
                else:
                    time.sleep(0.15)
            if acc is None:
                # Segments before this one were invoked (a menu may be open):
                # partial, not "not applied".
                raise InputError(
                    f"Menu item not found: {' > '.join(segments[:depth + 1])!r}"
                    + ("; the earlier path segments were invoked and a menu may be open - "
                       "re-observe before acting" if depth else ""),
                    outcome="unknown" if depth else "not_applied",
                )
            parent = acc
            try:
                method = self._invoke_accessible_action(
                    acc, preferred=("press", "click", "select", "activate")
                )
            except InputError as exc:
                # A later segment that cannot be invoked after
                # earlier ones were is a partial outcome, never "not applied".
                if depth and getattr(exc, "outcome", None) == "not_applied":
                    raise InputError(
                        f"{exc} (menu path segment {' > '.join(segments[:depth + 1])!r}); the earlier "
                        "path segments were invoked and a menu may be open - re-observe before acting",
                        outcome="unknown",
                    ) from exc
                raise
            if depth + 1 < len(segments):
                self.invalidate_caches()
                time.sleep(0.15)
        return {"method": method, "path": segments}

    def _menu_path_matches(self, segment: str, parent: Any) -> List[Any]:
        """The ``menu item`` and ``menu`` accessibles named ``segment``,
        tree-wide for a path's first segment and beneath ``parent`` after it,
        each name read without the padding around it."""
        matches: List[Any] = []
        seen: set = set()
        for role in ("menu item", "menu"):
            found = (
                [node for node, node_role, node_name, _ in self._walk_tree_entries()
                 if node_role == role and node_name.strip() == segment]
                if parent is None else self._scoped_descendants(parent, role, name=segment)
            )
            for node in found:
                if id(node) not in seen:
                    seen.add(id(node))
                    matches.append(node)
        return matches

    def _gtk3_menu_path_refusal(self, segments: List[str]) -> Optional[RouteUnavailableError]:
        """The refusal of a menu path that ends at a GTK 3 menu item, found
        before any segment is invoked, or ``None`` and the path is invoked as
        before: no native window, not GTK 3, a segment missing or carried by
        two objects here (the invocation reports it), or a path that ends at
        something other than a menu item."""
        if not getattr(self, "_window_id", None):
            return None
        parent: Any = None
        for segment in segments:
            matches = self._menu_path_matches(segment, parent)
            if len(matches) != 1:
                return None
            if parent is None and not _helpers._gtk3_control(matches[0]):
                return None
            parent = matches[0]
        return self._gtk3_menu_item_refusal(parent, segments[-1])

    def resize_window(self, width: int, height: int) -> str:
        """Resize the managed window to width x height pixels. Returns 'xdotool'."""
        if not self._window_id:
            raise RuntimeError(
                "resize_window requires a managed window (find_window first)"
            )
        _helpers._xdotool(
            "windowsize", str(self._window_id),
            str(int(width)), str(int(height)), check=True,
        )
        return "xdotool"

    def _invoke_accessible_action(
        self, acc: Any, *, preferred: tuple[str, ...],
        material: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Invoke ``acc``'s preferred action. ``material``: what the DoAction
        sink presents instead of the accessible's own name/role - a combo
        option presents its label as the operation's admitted ``value``
        (the option is not the combo, and its label is not the
        combo's name)."""
        names = [name.casefold() for name in _helpers._action_names(acc)]
        if names:
            index = 0
            matched_preferred = False
            for wanted in preferred:
                match = next(
                    (
                        candidate_index
                        for candidate_index, name in enumerate(names)
                        if wanted in name
                    ),
                    None,
                )
                if match is not None:
                    index = match
                    matched_preferred = True
                    break

            if not _helpers._do_action(acc, index, material=material):
                raise RuntimeError(
                    "Control advertised an AT-SPI action but exposes no "
                    "callable action method"
                )
            if matched_preferred:
                return f"atspi_action:{names[index] or index}"
            return "atspi_action"

        # Only a genuinely absent Action interface may use coordinate input.
        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            self.click_at(
                bbox["left"] + bbox["width"] // 2,
                bbox["top"] + bbox["height"] // 2,
            )
            return "xdotool"
        raise InputError(
            "Control has no usable action or bounding box", outcome="not_applied",
        )

    def _accessible_rows(self, grid: Any) -> List[Any]:
        table = _helpers._table_interface(grid)
        if table is not None:
            rows = [
                table.get_accessible_at(index, 0)
                for index in range(table.get_n_rows())
            ]
            if any(row is None for row in rows):
                raise RuntimeError("AT-SPI table has unavailable rows")
            return rows
        rows = []
        queue = [(grid, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 8:
                continue
            try:
                role = normalize_atspi_role(current.get_role_name() or "")
            except Exception:
                role = "unknown"
            if current is not grid:
                try:
                    name = str(current.get_name() or "").casefold()
                except Exception:
                    name = ""
                is_avalonia_row = role == "table cell" and "datagridrow" in name
                if role in ROW_SELECTABLE_ROLES or is_avalonia_row:
                    rows.append(current)
                    continue
            try:
                children = [
                    current.get_child_at_index(i)
                    for i in range(current.get_child_count())
                ]
            except Exception:
                children = []
            queue.extend((child, depth + 1) for child in children if child is not None)
        return rows

    @staticmethod
    def _accessible_text(acc: Any) -> str:
        values = []
        queue = [(acc, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 5:
                continue
            try:
                name = current.get_name() or ""
                if name:
                    values.append(name)
            except Exception:
                pass
            count = _helpers._text_character_count(current)
            if count:
                value = _helpers._text_read(current, 0, min(count, 500))
                if value:
                    values.append(value)
            try:
                children = [
                    current.get_child_at_index(i)
                    for i in range(current.get_child_count())
                ]
            except Exception:
                children = []
            queue.extend((child, depth + 1) for child in children if child is not None)
        return " | ".join(dict.fromkeys(values))


def _box(value: Any) -> Optional[Tuple[float, float, float, float]]:
    """``(left, top, width, height)`` of a scene or provider box, else ``None``."""
    if not isinstance(value, dict):
        return None
    left = value.get("left", value.get("x"))
    top = value.get("top", value.get("y"))
    try:
        left, top = float(left), float(top)
        width, height = float(value.get("width")), float(value.get("height"))
    except (TypeError, ValueError):
        return None
    if width <= 0 or height <= 0:
        return None
    return left, top, width, height


def _bounds_continuous(bound: Any, live: Any) -> bool:
    """Whether a live box is the bound box's node still in place: each box's
    centre lies inside the other. A moved, resized-away or unreadable box is
    not continuity."""
    a, b = _box(bound), _box(live)
    if a is None or b is None:
        return False

    def centre_in(inner: Tuple[float, float, float, float], outer: Tuple[float, float, float, float]) -> bool:
        cx, cy = inner[0] + inner[2] / 2, inner[1] + inner[3] / 2
        return outer[0] <= cx <= outer[0] + outer[2] and outer[1] <= cy <= outer[1] + outer[3]

    return centre_in(a, b) and centre_in(b, a)

