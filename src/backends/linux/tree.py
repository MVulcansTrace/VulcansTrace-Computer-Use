"""Tree snapshot mixin for the Linux backend."""

from __future__ import annotations

import copy
import os
import time
from typing import Any, Dict, List, Mapping, Optional

from . import _helpers
from .revision_certificate import RevisionCertificate

_SCENE_TREE_CACHE_TTL = 5.0


def _scope_native_controls(
    controls: List[Dict[str, Any]], root: int, path: List[int]
) -> List[Dict[str, Any]]:
    """Project a native subtree, preserving flat-tree parent relationships."""
    selected = []
    indexes = {}
    for index, control in enumerate(controls):
        address = control.get("__atspi_index_path")
        if (
            control.get("__atspi_root_index") == root
            and isinstance(address, list)
            and address[:len(path)] == path
        ):
            indexes[index] = len(selected)
            selected.append(control)
    for index, control in enumerate(selected):
        if "__parent_index" not in control:
            continue
        old_parent = control["__parent_index"]
        parent = indexes.get(old_parent)
        if parent != old_parent:
            control = dict(control)
            if parent is None:
                control.pop("__parent_index")
            else:
                control["__parent_index"] = parent
            selected[index] = control
    return selected


# A popup is small. A sibling top level with more controls than this is a
# window of its own and is not carried across the worker boundary.
_POPUP_FRAME_CONTROL_LIMIT = 512
# A popup surface is undecorated: its accessible frame and its X11 window
# report the same box.
_POPUP_RECT_TOLERANCE = 2


def _sibling_frames(
    controls: List[Dict[str, Any]], root: int, path: List[int]
) -> List[List[Dict[str, Any]]]:
    """The other top levels of the bound frame's application, each as a flat
    tree of its own.

    A toolkit may publish a popup's content there and nowhere under the
    window that opened it: Avalonia's menus, flyouts and dropdowns are a
    second frame named ``PopupRoot``. Whether a sibling is a popup is decided
    by ``_admit_popup_frames``, where the X11 inventory is.
    """
    if len(path) != 1:
        return []
    firsts: List[int] = []
    for control in controls:
        address = control.get("__atspi_index_path")
        if (
            control.get("__atspi_root_index") == root
            and isinstance(address, list)
            and len(address) == 1
            and address != path
            and address[0] not in firsts
        ):
            firsts.append(address[0])
    frames = []
    for first in firsts:
        frame = _scope_native_controls(controls, root, [first])
        if (
            frame
            and len(frame) <= _POPUP_FRAME_CONTROL_LIMIT
            and frame[0].get("__atspi_index_path") == [first]
        ):
            frames.append(frame)
    return frames


def _box_surface(
    box: Any, windows: List[Dict[str, Any]], qualifies: Any
) -> Optional[Dict[str, Any]]:
    """The one mapped window that ``qualifies`` and whose box is ``box``."""
    if not isinstance(box, Mapping):
        return None
    try:
        wanted = tuple(int(box[key]) for key in ("left", "top", "width", "height"))
    except (KeyError, TypeError, ValueError):
        return None
    if wanted[2] <= 0 or wanted[3] <= 0:
        return None
    matches = []
    for window in windows:
        if (
            not isinstance(window, Mapping)
            or window.get("window_id") is None
            or not qualifies(window)
        ):
            continue
        geometry = window.get("geometry")
        if not isinstance(geometry, Mapping):
            continue
        try:
            rect = tuple(int(geometry[key]) for key in ("x", "y", "width", "height"))
        except (KeyError, TypeError, ValueError):
            continue
        if all(abs(a - b) <= _POPUP_RECT_TOLERANCE for a, b in zip(wanted, rect)):
            matches.append(window)
    return matches[0] if len(matches) == 1 else None


def _popup_surface(
    box: Any, windows: List[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """The one mapped override-redirect window whose box is ``box``."""
    return _box_surface(
        box, windows,
        lambda window: window.get("override_redirect") is True and window.get("viewable") is True,
    )


def _owned_dialog_surface(
    box: Any, windows: List[Dict[str, Any]], owner_window: Any
) -> Optional[Dict[str, Any]]:
    """The one window that names ``owner_window`` as the window it is
    transient for, is no popup surface, and whose box is ``box``."""
    if owner_window is None:
        return None
    return _box_surface(
        box, windows,
        lambda window: (
            window.get("transient_for") is not None
            and str(window.get("transient_for")) == str(owner_window)
            and window.get("override_redirect") is not True
            and window.get("viewable") is not False
        ),
    )


def _admit_popup_frames(
    controls: List[Dict[str, Any]],
    frames: Any,
    windows: List[Dict[str, Any]],
    owner_window: Any = None,
) -> List[Dict[str, Any]]:
    """``controls`` and, after them, each sibling frame that belongs with
    the bound window.

    A popup's content: the frame's box is that of exactly one mapped
    override-redirect window of the process, and its own control becomes a
    popup bound to that window. A dialog the bound window owns: the frame's
    box is that of exactly one window that names ``owner_window`` as the
    window it is transient for, and its own control keeps its role and is
    bound to that window. Avalonia's message windows are such a frame, with
    the title of the window that opened them; read from the inventory alone,
    by that title, they were described with the bound window's own text and
    buttons. A sibling that matches neither is another window of the
    application and stays out, as before."""
    admitted = list(controls)
    for frame in frames if isinstance(frames, list) else []:
        if not isinstance(frame, list) or not frame or not isinstance(frame[0], dict):
            continue
        box = frame[0].get("bbox")
        surface = _popup_surface(box, windows)
        popup = surface is not None
        if surface is None:
            surface = _owned_dialog_surface(box, windows, owner_window)
        if surface is None:
            continue
        offset = len(admitted)
        for index, control in enumerate(frame):
            control = dict(control)
            if "__parent_index" in control:
                control["__parent_index"] += offset
            if index == 0:
                if popup:
                    control["raw_role"] = str(control.get("role") or "")
                    control["role"] = "popup menu"
                control["window_id"] = surface["window_id"]
            admitted.append(control)
    return admitted


class TreeMixin:
    """AT-SPI tree snapshots and control state queries."""

    # ── Smart wait support ───────────────────────────────────────────

    def snapshot_tree(self) -> List[Dict[str, Any]]:
        """Return a flat list of control info for tree_change waits.

        When an isolated AT-SPI worker is attached, the walk runs in the
        worker subprocess so a native segfault cannot kill the session.
        """
        pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
        if pid is None:
            self._last_tree_status = {
                "reason": "identity_ambiguous",
                "truncated": True,
            }
            return []
        client = getattr(self, "_a11y_client", None)
        if client is not None and client.alive:
            watcher = getattr(self, "_semantic_event_watcher", None)
            suspend = getattr(watcher, "suspend", None)
            resume = getattr(watcher, "resume", None)
            suspended = False
            try:
                if callable(suspend):
                    suspend()
                    suspended = True
                result = client.snapshot(
                    pid=pid,
                    max_depth=8,
                    mode="dfs",
                    deadline_ms=90_000,
                )
                self._last_tree_status = result.get("walk_status")
                return result.get("controls", [])
            except Exception as exc:
                self._last_tree_status = {
                    "reason": "worker_snapshot_failed",
                    "truncated": True,
                    "error": str(exc),
                    "generation": getattr(client, "generation", None),
                }
                if getattr(self, "_platform_managed", False):
                    return []
            finally:
                if suspended and callable(resume):
                    try:
                        resume()
                    except Exception:
                        pass

        from ...discover import linux as discover_linux
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None:
            watcher.suspend()
        try:
            controls = discover_linux.discover_tree(pid=pid, max_depth=8)
        finally:
            if watcher is not None:
                watcher.resume()
        self._last_tree_status = getattr(
            discover_linux, "_LAST_WALK_STATUS", None
        )
        return controls

    def snapshot_scene_tree(self) -> List[Dict[str, Any]]:
        """Return the deeper tree used by agent-facing scene observations.

        When an isolated AT-SPI worker is attached, the walk runs in the
        worker subprocess so a native segfault cannot kill the session.
        """
        # This receipt is reset for every call and set only after a live
        # watcher successfully attests the stored revision certificate.
        self._last_scene_tree_cache_reused = False
        # A live qualification receipt must be able to prove that every
        # returned control came from one supervised worker generation.  This
        # is deliberately separate from the revision certificate: the latter
        # proves event continuity, while this receipt proves process/snapshot
        # coherence.  Unknown and in-process paths remain visibly unqualified.
        self._last_scene_tree_generation_receipt = {
            "source": "unavailable",
            "snapshot_generation": None,
            "current_generation": None,
            "coherent": False,
        }
        self._last_scene_tree_cache_authority_receipt = {
            "status": "unavailable",
            "provider": "none",
            "reason": "not_started",
        }
        pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
        if pid is None:
            self._last_tree_status = {
                "reason": "identity_ambiguous",
                "truncated": True,
            }
            return []
        # Provider-certified read cache. The independent event authority must
        # synchronously bracket the command worker's fresh snapshot. Parent
        # counters and a certificate transported by the command worker alone
        # are advisory and cannot authorize reuse.
        walk_cache_enabled = os.environ.get("VTCU_WALK_CACHE", "").lower() != "off"
        if not walk_cache_enabled:
            self._last_scene_tree_cache_authority_receipt = {
                "status": "disabled",
                "provider": "none",
                "reason": "walk_cache_disabled",
            }
        # VTCU_WALK_TIMING — additive diagnostic for the mandatory
        # post-mutation walk pool. Mirrors VTCU_AUTHORITY_TIMING pattern
        # (zero cost when off; one boolean env read per call). Stamps
        # ``walk_full_ms`` and ``walk_cache_reused`` into the existing
        # authority-receipt timing slot so the new field rides the
        # already-shipped sink.
        walk_timing_on = os.environ.get("VTCU_WALK_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        # VTCU_WALK_TIMING — function-level t0 for the cheap cache-reuse
        # path. The full-walk path has its own local t0 just before the
        # worker snapshot call.
        _walk_reuse_t0 = time.monotonic() if walk_timing_on else 0.0
        watcher = getattr(self, "_semantic_event_watcher", None)
        authority = None
        if (
            walk_cache_enabled
            and watcher is not None
            and getattr(watcher, "alive", False)
            and callable(getattr(watcher, "certify_snapshot", None))
            and callable(getattr(watcher, "authority_event_count", None))
            and callable(getattr(watcher, "attest_reuse", None))
        ):
            authority = watcher
        if authority is None and walk_cache_enabled:
            ensure_authority = getattr(self, "_ensure_scene_cache_authority", None)
            if callable(ensure_authority):
                authority = ensure_authority(int(pid))
                if authority is None:
                    self._last_scene_tree_cache_authority_receipt = {
                        "status": "declined",
                        "provider": "event_worker_bracket",
                        "reason": "authority_start_failed",
                        "detail": str(
                            getattr(self, "_scene_cache_authority_error", "")
                            or "authority unavailable"
                        ),
                    }

        ev_count = None
        fence_status: Optional[Dict[str, Any]] = None
        if authority is not None:
            fence_once = getattr(authority, "authority_fence_once", None)
            if callable(fence_once):
                # Single fence for the whole hit path: the cache-key count
                # and the reuse attestation read the same fence facts.
                try:
                    fence = fence_once()
                except Exception as exc:
                    self._last_scene_tree_cache_authority_receipt = {
                        "status": "declined",
                        "provider": "event_worker_bracket",
                        "reason": "authority_status_failed",
                        "detail": str(exc),
                    }
                    authority = None
                else:
                    if fence.get("decline") is not None:
                        self._last_scene_tree_cache_authority_receipt = {
                            "status": "declined",
                            "provider": "event_worker_bracket",
                            "reason": "authority_status_failed",
                            "detail": str(
                                fence["decline"].get("reason", "")
                            ),
                        }
                        authority = None
                    else:
                        fence_status = fence.get("status") or {}
                        ev_count = fence_status.get("event_count")
            else:
                try:
                    ev_count = authority.authority_event_count()
                except Exception as exc:
                    self._last_scene_tree_cache_authority_receipt = {
                        "status": "declined",
                        "provider": "event_worker_bracket",
                        "reason": "authority_status_failed",
                        "detail": str(exc),
                    }
                    authority = None
        try:
            _geo0 = self._window_geometry()
            _rect_key = (
                (_geo0["x"], _geo0["y"], _geo0["width"], _geo0["height"])
                if _geo0.get("width", 0) > 0
                else ()
            )
        except Exception:
            _rect_key = ()
        client = getattr(self, "_a11y_client", None)
        command_generation = int(
            getattr(client, "generation", getattr(self, "_a11y_generation", 0))
        )
        snapshot_provider = client
        provider_generation = int(getattr(snapshot_provider, "generation", 0))
        authority_generation = int(getattr(authority, "generation", 0))
        display_generation = getattr(
            getattr(self, "_capture_broker", None), "_display_generation", None
        )
        _cache_key = (
            pid,
            getattr(self, "_window_id", None),
            _rect_key,
            ev_count,
            command_generation,
            provider_generation,
            authority_generation,
            display_generation,
            id(client),
            id(authority),
        )
        cache = getattr(self, "_scene_tree_cache", None)
        if cache is None:
            cache = {}
            self._scene_tree_cache = cache
        if ev_count is not None and walk_cache_enabled and authority is not None:
            _entry = cache.get(_cache_key)
            if _entry is not None and (time.monotonic() - _entry[1]) < _SCENE_TREE_CACHE_TTL:
                # Reuse requires the stored certificate to attest against
                # the worker's synchronous current state; anything less
                # fails closed and the entry is dropped honestly.
                certificate = _entry[2] if len(_entry) > 2 else None
                attested = False
                if certificate is not None:
                    if fence_status is not None:
                        # Single-fence path: the clean fence taken for the
                        # cache key carries the same facts a fresh
                        # attest_reuse() fence would read — the local dict
                        # lookup between them does not touch worker state.
                        try:
                            attested = bool(
                                certificate.attest_against(
                                    watcher_epoch=fence_status.get(
                                        "watcher_epoch"
                                    ),
                                    current_event_count=fence_status.get(
                                        "event_count"
                                    ),
                                    listener_active=True,
                                )
                            )
                        except Exception:
                            attested = False
                    else:
                        attest = getattr(authority, "attest_reuse", None)
                        attested = (
                            callable(attest) and attest(certificate)
                        )
                if attested:
                    controls = copy.deepcopy(_entry[0])
                    stored_generation = (
                        _entry[3] if len(_entry) > 3 else provider_generation
                    )
                    current_generation = int(
                        getattr(snapshot_provider, "generation", 0)
                    )
                    coherent = (
                        type(stored_generation) is int
                        and stored_generation > 0
                        and stored_generation == current_generation
                    )
                    if not coherent:
                        cache.pop(_cache_key, None)
                    else:
                        self._last_scene_tree_generation_receipt = {
                            "source": "certified_cache",
                            "snapshot_generation": stored_generation,
                            "current_generation": current_generation,
                            "coherent": True,
                            "authority": "event_worker_bracket",
                        }
                        self._last_scene_tree_cache_authority_receipt = {
                            "status": "reused",
                            "provider": "event_worker_bracket",
                            "reason": "certificate_attested",
                        }
                        self._last_scene_tree_cache_reused = True
                        # VTCU_WALK_TIMING — cache reuse path; record the
                        # cheap attestation cost (vs full walk) so the
                        # post-mutation walk bucket has both legs measured.
                        if walk_timing_on:
                            _rt0 = _walk_reuse_t0
                            _rt1 = time.monotonic()
                            _rtiming = self._last_scene_tree_cache_authority_receipt.setdefault(
                                "timing", {}
                            )
                            _rtiming["walk_full_ms"] = round(
                                (_rt1 - _rt0) * 1000.0, 1
                            )
                            _rtiming["walk_cache_reused"] = True
                        return controls
                cache.pop(_cache_key, None)
                self._last_scene_tree_cache_authority_receipt = {
                    "status": "declined",
                    "provider": "event_worker_bracket",
                    "reason": "reuse_attestation_failed",
                }

        if snapshot_provider is not None and snapshot_provider.alive:
            suspend = getattr(watcher, "suspend", None)
            resume = getattr(watcher, "resume", None)
            suspended = False
            try:
                visible_rect = None
                try:
                    geo = self._window_geometry()
                    if geo.get("width", 0) > 0:
                        visible_rect = {
                            "left": geo["x"],
                            "top": geo["y"],
                            "right": geo["x"] + geo["width"],
                            "bottom": geo["y"] + geo["height"],
                        }
                except Exception:
                    pass
                certify_capable = bool(
                    authority is not None
                    and callable(getattr(authority, "certify_snapshot", None))
                    and getattr(authority, "certifies_gap_free_reads", False)
                )
                if not certify_capable and callable(suspend):
                    suspend()
                    suspended = True
                snapshot_kwargs = {
                    "pid": pid,
                    "mode": "bfs",
                    "visible_rect": visible_rect,
                    "deadline_ms": 90_000,
                    "atspi_root": getattr(self, "_atspi_root", None),
                    "atspi_path": getattr(self, "_atspi_path", None),
                    "atspi_title": getattr(self, "_atspi_window_title", ""),
                    "atspi_address": getattr(self, "_atspi_frame_address", None),
                }
                # VTCU_WALK_TIMING — start wall before the worker
                # snapshot. The end-wall is right after the call below;
                # it stamps ``walk_full_ms`` and ``walk_cache_reused``.
                _walk_t0 = time.monotonic() if walk_timing_on else 0.0
                if certify_capable:
                    result = authority.certify_snapshot(
                        snapshot_provider, **snapshot_kwargs
                    )
                else:
                    result = snapshot_provider.snapshot(**snapshot_kwargs)
                # VTCU_WALK_TIMING — measure the full-walk wall here; the
                # value is folded into the timing dict that the
                # VTCU_AUTHORITY_TIMING block below assembles. Mutating
                # the existing dict directly would be overwritten by the
                # new timing dict at line ~398 (the "fresh_snapshot_stored"
                # path), so the value is carried forward in a local.
                _walk_full_ms: Optional[float] = None
                if walk_timing_on:
                    _walk_t1 = time.monotonic()
                    _walk_full_ms = round((_walk_t1 - _walk_t0) * 1000.0, 1)
                # A3 diagnostic (L5R task-latency plan): flag-gated store wall.
                _timing_on = os.environ.get("VTCU_AUTHORITY_TIMING", "").strip().lower() in (
                    "1",
                    "true",
                    "on",
                    "yes",
                )
                _store_t0 = time.monotonic() if _timing_on else 0.0
                result_generation = result.get("worker_generation")
                current_generation = int(
                    getattr(snapshot_provider, "generation", 0)
                )
                coherent = (
                    type(result_generation) is int
                    and result_generation > 0
                    and result_generation == current_generation
                )
                self._last_scene_tree_generation_receipt = {
                    "source": "worker_snapshot",
                    "snapshot_generation": result_generation,
                    "current_generation": current_generation,
                    "coherent": coherent,
                    "authority": (
                        "event_worker_bracket"
                        if certify_capable
                        else "command_worker"
                    ),
                }
                # A real supervised worker always stamps its result.  If a
                # stamped result disagrees with the current supervisor, refuse
                # it before it can enter either the scene or the reuse cache.
                # Missing stamps are retained only for legacy/in-process test
                # doubles and remain explicitly unqualified above.
                if type(result_generation) is int and not coherent:
                    self._last_tree_status = {
                        "reason": "worker_generation_mismatch",
                        "truncated": True,
                        "snapshot_generation": result_generation,
                        "current_generation": current_generation,
                    }
                    return []
                self._last_tree_status = result.get("walk_status")
                controls = result.get("controls", [])
                atspi_root = getattr(self, "_atspi_root", None)
                atspi_path = getattr(self, "_atspi_path", None)
                if atspi_root is not None and atspi_path is not None:
                    controls = _scope_native_controls(
                        controls, int(atspi_root), list(atspi_path)
                    )
                    # After the scope, and before the cache keeps them: a
                    # reused read shows the popup its fresh read showed.
                    controls = self._with_popup_frames(
                        controls, result.get("sibling_frames")
                    )
                # The provider must explicitly certify that its snapshot was
                # observed under a gap-free change stream, proven by a valid
                # revision certificate — never by a bare flag or timeout.
                certificate = RevisionCertificate.from_dict(
                    result.get("certificate")
                )
                if (
                    walk_cache_enabled
                    and ev_count is not None
                    and certify_capable
                    and result.get("cache_reusable") is True
                    and certificate is not None
                    and certificate.gap_free()
                ):
                    certified_key = list(_cache_key)
                    certified_key[3] = certificate.post_event_count
                    cache.clear()
                    cache[tuple(certified_key)] = (
                        copy.deepcopy(controls),
                        time.monotonic(),
                        certificate,
                        result_generation,
                    )
                    self._last_scene_tree_cache_authority_receipt = {
                        "status": "certified",
                        "provider": "event_worker_bracket",
                        "reason": "fresh_snapshot_stored",
                    }
                else:
                    decline = result.get("cache_decline")
                    self._last_scene_tree_cache_authority_receipt = {
                        "status": "declined",
                        "provider": (
                            "event_worker_bracket"
                            if certify_capable
                            else "command_worker"
                        ),
                        "reason": (
                            str((decline or {}).get("reason") or "uncertified_snapshot")
                            if isinstance(decline, dict)
                            else "uncertified_snapshot"
                        ),
                    }
                    if isinstance(decline, dict):
                        self._last_scene_tree_cache_authority_receipt["detail"] = copy.deepcopy(
                            decline
                        )
                if _timing_on or walk_timing_on:
                    _merged = result.get("authority_timing") if _timing_on else {}
                    _merged = dict(_merged) if isinstance(_merged, dict) else {}
                if _timing_on:
                    _spawn_ms = getattr(self, "_scene_cache_authority_spawn_ms", None)
                    if _spawn_ms is not None:
                        _merged["authority_spawn_ms"] = _spawn_ms
                        # Attribute each spawn to exactly one walk.
                        self._scene_cache_authority_spawn_ms = None
                    _merged["store_ms"] = round(
                        (time.monotonic() - _store_t0) * 1000.0, 1
                    )
                # VTCU_WALK_TIMING is independent of authority profiling. A
                # full walk must not disappear merely because only the walk
                # flag was enabled.
                if walk_timing_on and _walk_full_ms is not None:
                    _merged["walk_full_ms"] = _walk_full_ms
                    _merged["walk_cache_reused"] = False
                if _timing_on or walk_timing_on:
                    self._last_scene_tree_cache_authority_receipt["timing"] = _merged
                return copy.deepcopy(controls)
            except Exception as exc:
                self._last_tree_status = {
                    "reason": "worker_snapshot_failed",
                    "truncated": True,
                    "error": str(exc),
                    "generation": getattr(snapshot_provider, "generation", None),
                }
                self._last_scene_tree_cache_authority_receipt = {
                    "status": "declined",
                    "provider": (
                        "event_worker_bracket"
                        if authority is not None
                        else "command_worker"
                    ),
                    "reason": "snapshot_failed",
                    "detail": str(exc),
                }
                if getattr(self, "_platform_managed", False):
                    return []
            finally:
                if suspended and callable(resume):
                    try:
                        resume()
                    except Exception:
                        pass

        from ...discover import linux as discover_linux

        cached_scene = getattr(self, "_last_spliced_scene", None)
        last_spliced_rev = getattr(self, "_last_spliced_rev", 0)

        if watcher is not None and cached_scene is not None and last_spliced_rev > 0:
            current_rev, dirty_paths = watcher.get_revision_snapshot(last_spliced_rev)
            if dirty_paths:
                target_path = (
                    dirty_paths[0]
                    if len(dirty_paths) == 1
                    else discover_linux._common_ancestor_path(dirty_paths)
                )
                if target_path:
                    try:
                        new_sub, sub_status = discover_linux.discover_subtree(pid, target_path)
                        spliced = discover_linux.splice_subtree_controls(
                            cached_scene, target_path, new_sub
                        )
                        self._last_spliced_scene = spliced
                        self._last_spliced_rev = current_rev
                        self._last_tree_status = {
                            "reason": "dirty_region_spliced",
                            "dirty_path": list(target_path),
                            "spliced_nodes": len(new_sub),
                            "total_nodes": len(spliced),
                        }
                        return copy.deepcopy(spliced)
                    except Exception:
                        pass

        if watcher is not None:
            watcher.suspend()
        try:
            visible_rect = None
            try:
                geo = self._window_geometry()
                if geo.get("width", 0) > 0:
                    visible_rect = {
                        "left": geo["x"],
                        "top": geo["y"],
                        "right": geo["x"] + geo["width"],
                        "bottom": geo["y"] + geo["height"],
                    }
            except Exception:
                pass
            controls = discover_linux.discover_tree_bfs(
                pid=pid, visible_rect=visible_rect,
            )
        finally:
            if watcher is not None:
                watcher.resume()
        self._last_tree_status = getattr(
            discover_linux, "_LAST_WALK_STATUS", None
        )
        if watcher is not None and hasattr(watcher, "get_revision"):
            self._last_spliced_scene = copy.deepcopy(controls)
            self._last_spliced_rev = watcher.get_revision()
        return controls

    def read_window_scene(
        self,
        window: Mapping[str, Any],
        *,
        deadline_ms: int = 5_000,
    ) -> Dict[str, Any]:
        """Read one exact known top level without changing attachment.

        Native AT-SPI reads retain PID/root/path and never widen to siblings
        in the shared portal process. X11 provider identity is reconciled
        before its title/bounds projection.
        """

        attached = str(getattr(self, "_window_id", "") or "")
        requested = str(window.get("window_id") or "")
        native = not requested and (
            window.get("source") == "atspi" or "atspi_root" in window
        )
        root = window.get("atspi_root")
        path = window.get("atspi_path")
        if native and (
            not isinstance(root, int) or isinstance(root, bool) or root < 0
            or not isinstance(path, list) or not path
            or any(not isinstance(item, int) or isinstance(item, bool) or item < 0 for item in path)
        ):
            raise RuntimeError("native AT-SPI window has no exact registration scope")
        attached_request = bool(attached and requested == attached)
        pid_value = window.get("pid")
        client = getattr(self, "_a11y_client", None)
        if client is None or not client.alive:
            raise RuntimeError("isolated AT-SPI provider is unavailable")
        if attached_request:
            provider_pid = getattr(self, "accessibility_process_pid", None)
            if callable(provider_pid):
                pid_value = provider_pid()
        elif not native:
            list_apps = getattr(client, "list_apps", None)
            if callable(list_apps):
                try:
                    inventory = list_apps()
                except Exception:
                    inventory = ()
                apps = [
                    dict(row)
                    for row in inventory
                    if isinstance(row, Mapping)
                ]
                try:
                    native_pid = int(pid_value)
                except (TypeError, ValueError):
                    native_pid = None
                chosen, candidates, _source = _helpers._select_atspi_identity(
                    apps,
                    title=str(window.get("title") or ""),
                    window_pid=native_pid,
                )
                if chosen is not None:
                    pid_value = chosen.get("pid")
                elif candidates:
                    raise RuntimeError(
                        "known X11 window has ambiguous AT-SPI provider identity"
                    )
        try:
            pid = int(pid_value)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("known X11 window has no exact provider PID") from exc
        geometry = window.get("geometry")
        visible_rect = None
        if isinstance(geometry, Mapping):
            try:
                left = int(geometry.get("x", 0))
                top = int(geometry.get("y", 0))
                width = int(geometry.get("width", 0))
                height = int(geometry.get("height", 0))
            except (TypeError, ValueError):
                width = height = 0
            if width > 0 and height > 0:
                visible_rect = {
                    "left": left,
                    "top": top,
                    "right": left + width,
                    "bottom": top + height,
                }
        # A read at the bound frame's own position carries the attach's pin,
        # so the worker proves the frame there is still that frame. The title
        # check below cannot: a same-titled sibling inherits a closed frame's
        # index.
        pinned = getattr(self, "_atspi_frame_address", None)
        bound_position = bool(
            native
            and pinned
            and pid == getattr(self, "_atspi_pid", None)
            and root == getattr(self, "_atspi_root", None)
            and list(path) == list(getattr(self, "_atspi_path", None) or [])
        )
        result = client.snapshot(
            pid=pid,
            mode="bfs",
            visible_rect=visible_rect,
            deadline_ms=max(1, int(deadline_ms)),
            **({
                "atspi_root": root,
                "atspi_path": path,
                "atspi_title": str(window.get("title") or ""),
                **({"atspi_address": dict(pinned)} if bound_position else {}),
            } if native else {}),
        )
        if not isinstance(result, dict):
            raise RuntimeError("AT-SPI provider returned a non-object snapshot")
        controls = result.get("controls")
        if not isinstance(controls, list):
            raise RuntimeError("AT-SPI provider snapshot omitted controls")
        if native:
            selected = _scope_native_controls(controls, root, path)
            if (
                not selected
                or selected[0].get("__atspi_index_path") != path
                or selected[0].get("name") != window.get("title")
            ):
                raise RuntimeError("native AT-SPI top level is absent or changed")
            if bound_position:
                selected = self._with_popup_frames(
                    selected, result.get("sibling_frames")
                )
        else:
            selected = (
                copy.deepcopy(controls)
                if attached_request
                else self._select_window_control_span(controls, window, pid=pid)
            )
        return {
            "controls": selected,
            "provider_status": copy.deepcopy(result.get("walk_status") or {}),
            "worker_generation": result.get("worker_generation"),
        }

    def _with_popup_frames(
        self, controls: List[Dict[str, Any]], frames: Any
    ) -> List[Dict[str, Any]]:
        """``controls`` of the bound frame and the content of its
        application's popups. The window inventory is read only when the
        application has another top level at all."""
        if not isinstance(frames, list) or not frames:
            return controls
        try:
            windows = self.list_windows()
        except Exception:
            return controls
        return _admit_popup_frames(
            controls, frames, windows, getattr(self, "_window_id", None)
        )

    @staticmethod
    def _select_window_control_span(
        controls: List[Dict[str, Any]],
        window: Mapping[str, Any],
        *,
        pid: int,
    ) -> List[Dict[str, Any]]:
        """Match an X11 top level, then project its addressed subtree from the PID walk."""
        title = str(window.get("title") or "").strip().casefold()
        geometry = window.get("geometry")
        expected = None
        if isinstance(geometry, Mapping):
            try:
                left = int(geometry.get("x", 0))
                top = int(geometry.get("y", 0))
                expected = (
                    left,
                    top,
                    left + int(geometry.get("width", 0)),
                    top + int(geometry.get("height", 0)),
                )
            except (TypeError, ValueError):
                expected = None
        candidates: List[int] = []
        for index, control in enumerate(controls):
            registration = control.get("__atspi_root_index")
            path = control.get("__atspi_index_path")
            row_pid = control.get("__atspi_pid")
            if (
                type(row_pid) is not int or row_pid != pid
                or type(registration) is not int or registration < 0
                or not isinstance(path, list)
                or any(type(slot) is not int or slot < 0 for slot in path)
            ):
                raise RuntimeError("AT-SPI window membership lacks valid provider ancestry")
            parent = control.get("__parent_index")
            if parent is not None and (
                type(parent) is not int or not 0 <= parent < index or not path
                or controls[parent]["__atspi_root_index"] != registration
                or controls[parent]["__atspi_index_path"] != path[:-1]
            ):
                raise RuntimeError("AT-SPI window membership has conflicting parent evidence")
            if len(path) != 1:  # registry top levels are immediate children of an application
                continue
            role = str(control.get("role") or "").strip().casefold()
            if role not in {"window", "frame", "dialog"}:
                continue
            name_match = bool(title) and str(
                control.get("name") or ""
            ).strip().casefold() == title
            bbox = control.get("bbox")
            box = None
            if isinstance(bbox, (list, tuple)) and len(bbox) == 4:
                try:
                    box = tuple(int(value) for value in bbox)
                except (TypeError, ValueError):
                    box = None
            elif isinstance(bbox, Mapping):
                try:
                    box = (
                        int(bbox["left"]),
                        int(bbox["top"]),
                        int(bbox["right"]),
                        int(bbox["bottom"]),
                    )
                except (KeyError, TypeError, ValueError):
                    box = None
            bounds_match = bool(
                expected
                and box
                and all(abs(box[pos] - expected[pos]) <= 4 for pos in range(4))
            )
            if name_match or bounds_match:
                candidates.append(index)
        if len(candidates) != 1:
            raise RuntimeError(
                "AT-SPI window root is "
                + ("absent" if not candidates else "ambiguous")
            )
        frame = controls[candidates[0]]
        registration = frame["__atspi_root_index"]
        frame_slot, = frame["__atspi_index_path"]
        # BFS interleaves sibling frames. Preserve walk order, but derive both
        # membership and the projected parent links from this registration's paths.
        selected: List[Dict[str, Any]] = []
        local_indexes: dict[tuple[int, ...], int] = {}
        for control in controls:
            path = control["__atspi_index_path"]
            if control["__atspi_root_index"] != registration or not path or path[0] != frame_slot:
                continue
            address = tuple(path)
            if address in local_indexes:
                raise RuntimeError("AT-SPI window membership has an ambiguous provider address")
            parent = local_indexes.get(address[:-1])
            if len(address) > 1 and parent is None:
                raise RuntimeError("AT-SPI window membership lacks a provider parent")
            row = copy.deepcopy(control)
            row["depth"] = len(address) - 1
            if parent is None:
                for key in ("__parent_index", "parent_id", "parent_automation_id"):
                    row.pop(key, None)
            else:
                row["__parent_index"] = parent
            local_indexes[address] = len(selected)
            selected.append(row)
        return selected

    def snapshot_subtree(self, index_path) -> List[Dict[str, Any]]:
        """Re-walk one subtree by child-index path (hard splice resync).

        Raises on navigation/walk failure — callers fall back to a full
        walk instead of guessing.
        """
        from ...discover import linux as discover_linux
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None:
            watcher.suspend()
        try:
            pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
            if pid is None:
                raise RuntimeError("AT-SPI identity is unresolved")
            controls, status = discover_linux.discover_subtree(
                pid, index_path, max_depth=discover_linux.walk_max_depth()
            )
        finally:
            if watcher is not None:
                watcher.resume()
        self._last_tree_status = status
        return controls

    def snapshot_subtree_refresh(
        self, index_path, baseline_span
    ) -> List[Dict[str, Any]]:
        """Re-read states/bounds of an unchanged subtree (soft splice).

        Raises when the live structure diverges from ``baseline_span``.
        """
        from ...discover import linux as discover_linux
        watcher = getattr(self, "_semantic_event_watcher", None)
        if watcher is not None:
            watcher.suspend()
        try:
            pid = getattr(self, "accessibility_process_pid", lambda: self._pid)()
            if pid is None:
                raise RuntimeError("AT-SPI identity is unresolved")
            updated = discover_linux.refresh_subtree_states(
                pid, index_path, baseline_span,
                max_depth=discover_linux.walk_max_depth(),
            )
        finally:
            if watcher is not None:
                watcher.resume()
        return updated

    def get_control_state(
        self,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        index: int = 0,
        bbox: Optional[Dict[str, Any]] = None,
        max_chars: Optional[int] = None,
        **kwargs,
    ) -> Optional[Dict[str, Any]]:
        """Get current state of a control. Returns None if not found.

        ``max_chars`` bounds the returned ``text`` (see
        :meth:`_get_control_info`); ``None`` reads it whole."""
        try:
            acc = self._find_single(
                automation_id=automation_id, name=name, name_re=name_re,
                role=role, index=index, bbox=bbox,
                atspi_root_index=kwargs.get("atspi_root_index"),
                atspi_index_path=kwargs.get("atspi_index_path"),
            )
            return self._get_control_info(acc, max_chars=max_chars)
        except RuntimeError:
            return None

    def probe_control_selected(
        self,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        atspi_root_index: Optional[int] = None,
        atspi_index_path: Optional[List[int]] = None,
        **kwargs,
    ) -> Optional[bool]:
        """Read only ``selected`` through a validated provider path.

        This deliberately has no bbox or whole-tree fallback. It is a cheap
        post-action timing hint: a missing, moved, or semantically different
        node returns ``None`` and the session keeps its normal settle path.
        """
        if atspi_root_index is None or not isinstance(atspi_index_path, list):
            return None
        matches = self._find_control_at_path(
            atspi_root_index=atspi_root_index,
            atspi_index_path=atspi_index_path,
            automation_id=automation_id,
            name=name,
            name_re=name_re,
            role=role,
        )
        if len(matches) != 1:
            return None
        try:
            from ...discover.linux import _get_states

            return "selected" in _get_states(matches[0])
        except Exception:
            return None
